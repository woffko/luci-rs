//! Places for work that lasts as long as a peer likes, such as sending a
//! large file or relaying a terminal session, and who has to leave when more
//! want something than there is room for.

use crate::security::{client_addr, client_key};
use futures_util::poll;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use tokio::sync::Notify;

/// How many places there are.
#[derive(Debug, Clone, Copy)]
pub struct SlotLimits {
    pub total: usize,
    /// Places for one network ([`client_key`]). Above `per_addr`, because the
    /// hosts of a LAN share an IPv6 /64; below `total`, so that one host with
    /// many addresses does not get everything.
    pub per_net: usize,
    /// Places for one address.
    pub per_addr: usize,
}

/// Counts work in progress and refuses what is above the limits. Nobody waits
/// for a place.
#[derive(Debug)]
pub struct ClientSlots {
    limits: SlotLimits,
    /// Places in use by address. An address without any has no entry.
    used: Mutex<HashMap<IpAddr, usize>>,
}

/// One place; dropping it gives the place back.
#[derive(Debug)]
pub struct ClientSlot {
    slots: Arc<ClientSlots>,
    addr: IpAddr,
}

impl ClientSlots {
    pub fn new(limits: SlotLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            used: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.used.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn in_use(&self) -> usize {
        self.lock().values().sum()
    }

    /// A place for the client at `peer`, or `None` when it has to be refused.
    pub fn try_acquire(self: &Arc<Self>, peer: IpAddr) -> Option<ClientSlot> {
        let addr = client_addr(peer);
        let net = client_key(addr);
        let mut used = self.lock();
        let (mut total, mut in_net) = (0, 0);
        for (other, n) in used.iter() {
            total += n;
            if client_key(*other) == net {
                in_net += n;
            }
        }
        let mine = used.get(&addr).copied().unwrap_or(0);
        if total >= self.limits.total
            || in_net >= self.limits.per_net
            || mine >= self.limits.per_addr
        {
            return None;
        }
        used.insert(addr, mine + 1);
        Some(ClientSlot {
            slots: Arc::clone(self),
            addr,
        })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut used = self.slots.lock();
        if let Some(n) = used.get_mut(&self.addr) {
            *n -= 1;
            if *n == 0 {
                used.remove(&self.addr);
            }
        }
    }
}

/// Which of `held` makes room for a newcomer. The ids grow, so the smallest
/// is the oldest.
///
/// The one to go belongs to the network ([`client_key`]) that holds most, if
/// that is more than the newcomer's own network holds; else to the newcomer's
/// network, if an address there holds more than the newcomer. Within the
/// network it is the oldest of the address that holds most. So a host does not
/// gain by having many addresses, and room is found for everybody who holds
/// nothing yet. `None`: the newcomer is refused.
pub(crate) fn makes_room(
    held: impl Iterator<Item = (u64, IpAddr)>,
    newcomer: IpAddr,
) -> Option<u64> {
    // Number and oldest entry of each holder. Of two holders with the same
    // number, the one with the older entry goes first.
    type Holding = (usize, Reverse<u64>);
    let mut by_net: HashMap<IpAddr, Holding> = HashMap::new();
    let mut by_addr: HashMap<IpAddr, Holding> = HashMap::new();
    for (id, addr) in held {
        let first = (0, Reverse(id));
        by_net.entry(client_key(addr)).or_insert(first).0 += 1;
        by_addr.entry(addr).or_insert(first).0 += 1;
    }
    let own_net = client_key(newcomer);
    let count = |holding: Option<&Holding>| holding.map_or(0, |h| h.0);
    let in_own_net = count(by_net.get(&own_net));
    let net = by_net
        .iter()
        .filter(|(_, holding)| holding.0 > in_own_net)
        .max_by_key(|(_, holding)| **holding)
        .map_or(own_net, |(net, _)| *net);
    let floor = if net == own_net {
        count(by_addr.get(&newcomer))
    } else {
        0
    };
    by_addr
        .iter()
        .filter(|(addr, holding)| client_key(**addr) == net && holding.0 > floor)
        .max_by_key(|(_, holding)| **holding)
        .map(|(_, (_, Reverse(oldest)))| *oldest)
}

/// Clients that wait for something of which there is little. Their number is
/// bounded, because each takes memory; when it is reached, [`makes_room`]
/// decides who leaves.
#[derive(Debug)]
pub struct Queue {
    room: usize,
    waiting: Mutex<Waiting>,
}

#[derive(Debug, Default)]
struct Waiting {
    list: BTreeMap<u64, (IpAddr, Arc<Notify>)>,
    next_id: u64,
}

/// A stay in the queue; dropping it ends the stay.
#[derive(Debug)]
struct Stay<'a> {
    queue: &'a Queue,
    id: u64,
    /// Signalled when somebody else got the room.
    displaced: Arc<Notify>,
}

impl Queue {
    pub fn new(room: usize) -> Self {
        Self {
            room,
            waiting: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Waits for `turn`. `None`: there was no room for `client`, or it had to
    /// leave for another one.
    pub async fn wait<F: Future>(&self, client: IpAddr, turn: F) -> Option<F::Output> {
        let mut turn = pin!(turn);
        if let Poll::Ready(out) = poll!(turn.as_mut()) {
            return Some(out);
        }
        let stay = self.enter(client)?;
        tokio::select! {
            biased;
            out = turn => Some(out),
            () = stay.displaced.notified() => None,
        }
    }

    fn enter(&self, client: IpAddr) -> Option<Stay<'_>> {
        let addr = client_addr(client);
        let mut waiting = self.lock();
        let Waiting { list, next_id } = &mut *waiting;
        if list.len() >= self.room {
            let id = makes_room(list.iter().map(|(id, (addr, _))| (*id, *addr)), addr)?;
            if let Some((_, displaced)) = list.remove(&id) {
                displaced.notify_one();
            }
        }
        let id = *next_id;
        *next_id += 1;
        let displaced = Arc::new(Notify::new());
        list.insert(id, (addr, Arc::clone(&displaced)));
        Some(Stay {
            queue: self,
            id,
            displaced,
        })
    }
}

impl Drop for Stay<'_> {
    fn drop(&mut self) {
        self.queue.lock().list.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Semaphore;

    /// One host with many requests, also from many addresses, is not in the
    /// way of a client that has one.
    #[tokio::test]
    async fn a_full_queue_makes_room_for_who_waits_least() {
        let queue = Arc::new(Queue::new(4));
        let places = Arc::new(Semaphore::new(0));
        let wait = |ip: &str| {
            let (queue, places, ip) = (Arc::clone(&queue), Arc::clone(&places), ip.parse());
            tokio::spawn(async move {
                let turn = async { places.acquire().await.expect("open").forget() };
                queue.wait(ip.expect("address"), turn).await.is_some()
            })
        };
        let mut flood = Vec::new();
        for ip in ["2001:db8::1", "2001:db8::2", "2001:db8::2", "2001:db8::3"] {
            flood.push(wait(ip));
            tokio::task::yield_now().await;
        }
        assert_eq!(queue.len(), 4);
        // Nothing for one more of the network that holds all of it, unless it
        // waits for less than an address there.
        assert!(!wait("2001:db8::2").await.expect("task"));
        let other = wait("192.0.2.1");
        assert!(!flood.remove(1).await.expect("task"), "had to leave");
        assert_eq!(queue.len(), 4);
        // Who leaves on their own gives the room back.
        flood.remove(0).abort();
        tokio::task::yield_now().await;
        assert_eq!(queue.len(), 3);
        places.add_permits(3);
        for served in flood.into_iter().chain([other]) {
            assert!(served.await.expect("task"));
        }
        assert!(queue.is_empty());
        // Nobody waits, and there is a place: no queue at all.
        places.add_permits(1);
        assert!(Queue::new(0)
            .wait("192.0.2.1".parse().expect("address"), places.acquire())
            .await
            .is_some());
    }

    #[test]
    fn places_are_capped_by_address_network_and_total() {
        let slots = ClientSlots::new(SlotLimits {
            total: 5,
            per_net: 3,
            per_addr: 2,
        });
        let take = |ip: &str| slots.try_acquire(ip.parse().expect("address"));
        let mut held: Vec<_> = ["2001:db8::1", "2001:db8::1", "2001:db8::2"]
            .map(|ip| take(ip).expect(ip))
            .into();
        // This address has its two places, and its network has its three.
        assert!(take("2001:db8::1").is_none());
        assert!(take("2001:db8::3").is_none());
        // An IPv4-mapped address is the IPv4 address.
        held.push(take("192.0.2.1").expect("another network"));
        held.push(take("::ffff:192.0.2.1").expect("its second place"));
        assert_eq!(slots.in_use(), 5);
        assert!(take("198.51.100.1").is_none(), "nothing is left");

        drop(held.remove(0));
        assert!(take("192.0.2.1").is_none(), "has two already");
        held.push(take("2001:db8::3").expect("the place that came back"));
        held.clear();
        assert_eq!(slots.in_use(), 0);
        assert!(slots.lock().is_empty());
    }
}
