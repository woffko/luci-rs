//! Places for work that lasts as long as a peer likes, such as sending a
//! large file or relaying a terminal session.

use crate::security::{client_addr, client_key};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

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

#[cfg(test)]
mod tests {
    use super::*;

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
