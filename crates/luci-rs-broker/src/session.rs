//! Server-side session table (broker-owned: `rpcd_sid` never leaves broker)
//! and concurrency-safe login/verify rate limiter.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(12 * 3600);
pub const MAX_SESSIONS: usize = 128;

const MAX_FAILURES_PER_WINDOW: u32 = 5;
const LOCKOUT_DURATION: Duration = Duration::from_secs(60);
const RETENTION_DURATION: Duration = Duration::from_secs(15 * 60);
const MAX_INFLIGHT_PER_IP: u32 = 2;
const MAX_TRACKED_IPS: usize = 1024;
/// Wrong-password attempts accepted from all clients together within
/// [`FAILURE_WINDOW`]; beyond that every attempt is refused until the window
/// has moved on. Bounds guessing spread over many source addresses.
const GLOBAL_MAX_FAILURES: usize = 40;
/// The same for the addresses of one IPv6 `/64`. One host has as many of them
/// as it likes, but so do its neighbours: a limit as low as that of a single
/// address would let any host of the LAN keep the others out.
const NETWORK_MAX_FAILURES: usize = 20;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// How long a client address counts as known after a successful log-in, and
/// how many are remembered. A known address is not refused because of the
/// wrong passwords of strangers: without this, anyone who can reach the log-in
/// page could keep the administrator out by guessing at a steady rate from
/// several addresses.
const KNOWN_CLIENT_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Room for the address of every live session.
const MAX_KNOWN_CLIENTS: usize = MAX_SESSIONS;

/// Non-secret session summary safe to display in `System -> Access`.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub mgmt_id: String,
    pub username: String,
    pub client_ip: String,
    pub user_agent: String,
    pub created_unix: u64,
    pub remaining_secs: u64,
    pub current: bool,
}

/// The rpcd session that a log-in has given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcdSession {
    pub sid: String,
    /// Made by a log-in of this broker, this one or an earlier one. While an
    /// apply waits for its confirmation, rpcd answers a log-in of the same
    /// account with the session that applied, and that may be one of stock
    /// LuCI, which is not ours to destroy.
    pub own: bool,
}

/// A web session that has ended, for the plugins that may still hold something
/// of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedSession {
    pub mgmt_id: String,
    pub plugins: BTreeSet<String>,
}

/// What the broker knows about an apply with rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyState {
    /// rpcd is at it, or the broker still checks that the files were written.
    Running,
    /// rpcd did not answer in time. It may have come about all the same.
    Unanswered,
    /// In force until rpcd puts the previous configuration back.
    Waiting,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apply {
    /// Chosen by the shell that sent it, which so knows it without an answer.
    pub id: String,
    pub username: String,
    /// The only session that rpcd takes the confirmation from.
    pub rpcd_sid: String,
    /// When rpcd puts the previous configuration back.
    pub until: Instant,
    pub state: ApplyState,
}

/// A tab that was left open may ask about an apply long after others followed.
const APPLIES_KEPT: usize = 16;

#[derive(Debug, Clone)]
pub struct Session {
    pub mgmt_id: String,
    pub rpcd_sid: String,
    /// See [`RpcdSession::own`].
    pub own_rpcd_sid: bool,
    pub username: String,
    pub csrf: String,
    pub client_ip: String,
    pub user_agent: String,
    pub created_at: Instant,
    pub created_unix: u64,
    pub last_seen: Instant,
    /// When the operator last entered the password again (`VerifyPassword`).
    pub last_verified_at: Option<Instant>,
    /// The plugins that a ticket was signed for. No other plugin can have
    /// anything open for this session.
    pub ticket_plugins: BTreeSet<String>,
    /// Configs touched by this session mapped to the `app_id` that staged them.
    pub staged_by_app: BTreeMap<String, BTreeSet<String>>,
}

impl Session {
    pub fn is_expired(&self, now: Instant, idle: Duration, absolute: Duration) -> bool {
        now.saturating_duration_since(self.last_seen) > idle
            || now.saturating_duration_since(self.created_at) > absolute
    }

    /// `true` when the operator has entered the password again within `limit`.
    pub fn verified_within(&self, limit: Duration, now: Instant) -> bool {
        self.last_verified_at
            .is_some_and(|at| now.saturating_duration_since(at) <= limit)
    }

    pub fn remaining(&self, now: Instant, idle: Duration, absolute: Duration) -> Duration {
        let idle_left = idle.saturating_sub(now.saturating_duration_since(self.last_seen));
        let abs_left = absolute.saturating_sub(now.saturating_duration_since(self.created_at));
        idle_left.min(abs_left)
    }
}

/// In-memory session store owned exclusively by `luci-rs-broker`.
#[derive(Debug)]
pub struct SessionStore {
    sessions: HashMap<String, Session>,
    /// The sessions with a ticket that ended since [`Self::take_ended`].
    ended: Vec<EndedSession>,
    /// The last applies with rollback, the newest at the end. rpcd refuses one
    /// while another waits.
    applies: VecDeque<Apply>,
    idle: Duration,
    absolute: Duration,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new(IDLE_TIMEOUT, ABSOLUTE_TIMEOUT)
    }
}

impl SessionStore {
    pub fn new(idle: Duration, absolute: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            ended: Vec::new(),
            applies: VecDeque::new(),
            idle,
            absolute,
        }
    }

    pub fn begin_apply(&mut self, apply: Apply) {
        if self.applies.len() == APPLIES_KEPT {
            self.applies.pop_front();
        }
        self.applies.push_back(apply);
    }

    pub fn set_apply_state(&mut self, id: &str, state: ApplyState, now: Instant) {
        if state == ApplyState::Waiting {
            // rpcd has taken this one, so an earlier one waited no longer. If
            // its time was not over, its changes are in force: rpcd was loaded
            // again and forgot the timer.
            for a in self.applies.iter_mut().filter(|a| a.id != id) {
                if a.state == ApplyState::Waiting && a.until > now {
                    a.state = ApplyState::Confirmed;
                }
            }
        }
        if let Some(a) = self.applies.iter_mut().rfind(|a| a.id == id) {
            a.state = state;
        }
    }

    /// rpcd refused it, or it was undone at once.
    pub fn forget_apply(&mut self, id: &str) {
        self.applies.retain(|a| a.id != id);
    }

    /// The apply `id` of this account, and whether it is the last one that rpcd
    /// may have taken: only that one can still wait.
    pub fn apply(&self, username: &str, id: &str) -> Option<(&Apply, bool)> {
        let at = self.applies.iter().rposition(|a| a.id == id)?;
        let later = self.applies.range(at + 1..);
        let last = later.clone().all(|a| a.state == ApplyState::Running);
        let apply = self.applies.get(at)?;
        (apply.username == username).then_some((apply, last))
    }

    /// The apply of this account that waits. Every session of the account may
    /// confirm it, as in stock LuCI: one that signs in at the new address of
    /// the device, or one that was signed in there before.
    pub fn waiting_apply(&self, username: &str, now: Instant) -> Option<&Apply> {
        self.applies
            .iter()
            .rfind(|a| a.state != ApplyState::Running)
            .filter(|a| a.username == username && a.until > now)
            .filter(|a| a.state != ApplyState::Confirmed)
    }

    /// Every session leaves the store through here. The rpcd session may still
    /// be in use: see [`crate::ubus_bridge::rpcd_destroy_unused`].
    fn end(&mut self, cookie: &str) -> Option<RpcdSession> {
        let session = self.sessions.remove(cookie)?;
        if !session.ticket_plugins.is_empty() {
            self.ended.push(EndedSession {
                mgmt_id: session.mgmt_id,
                plugins: session.ticket_plugins,
            });
        }
        Some(RpcdSession {
            sid: session.rpcd_sid,
            own: session.own_rpcd_sid,
        })
    }

    /// Ends every session, because the broker stops.
    pub fn end_all(&mut self) {
        let all: Vec<String> = self.sessions.keys().cloned().collect();
        for cookie in all {
            self.end(&cookie);
        }
    }

    /// Whether a session in the store has this rpcd session behind it.
    pub fn uses_rpcd_sid(&self, sid: &str) -> bool {
        self.sessions.values().any(|s| s.rpcd_sid == sid)
    }

    /// Notes that this session gets a ticket for a plugin.
    pub fn note_ticket(&mut self, cookie: &str, plugin_id: &str) {
        if let Some(session) = self.sessions.get_mut(cookie) {
            session.ticket_plugins.insert(plugin_id.to_owned());
        }
    }

    /// `mgmt_id` of every session with a ticket for this plugin that is in the
    /// store, or has ended without a call of [`Self::take_ended`] since.
    pub fn with_ticket_for(&self, plugin_id: &str) -> Vec<String> {
        let live = self
            .sessions
            .values()
            .map(|s| (&s.mgmt_id, &s.ticket_plugins));
        let ended = self.ended.iter().map(|e| (&e.mgmt_id, &e.plugins));
        live.chain(ended)
            .filter(|(_, plugins)| plugins.contains(plugin_id))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The sessions with a ticket that have ended since the last call,
    /// whatever ended them.
    pub fn take_ended(&mut self) -> Vec<EndedSession> {
        std::mem::take(&mut self.ended)
    }

    pub fn mark_verified(&mut self, cookie: &str, now: Instant) {
        if let Some(session) = self.sessions.get_mut(cookie) {
            session.last_verified_at = Some(now);
        }
    }

    /// Creates a new session, returning `(cookie_token, csrf_token, mgmt_id)` and
    /// the rpcd sessions of those that had to go for it.
    pub fn create(
        &mut self,
        rpcd: RpcdSession,
        username: String,
        client_ip: String,
        user_agent: String,
        now: Instant,
    ) -> std::io::Result<(String, String, String, Vec<RpcdSession>)> {
        // First what can fail: after that nothing is evicted in vain.
        let cookie = random_hex_256()?;
        let csrf = random_hex_256()?;
        let mgmt_id = random_hex_256()?;
        let mut evicted = self.sweep_expired(now);
        if self.sessions.len() >= MAX_SESSIONS {
            evicted.extend(self.surplus_session().and_then(|key| self.end(&key)));
        }
        let created_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        self.sessions.insert(
            cookie.clone(),
            Session {
                mgmt_id: mgmt_id.clone(),
                rpcd_sid: rpcd.sid,
                own_rpcd_sid: rpcd.own,
                username,
                csrf: csrf.clone(),
                client_ip,
                user_agent,
                created_at: now,
                created_unix,
                last_seen: now,
                last_verified_at: None,
                ticket_plugins: BTreeSet::new(),
                staged_by_app: BTreeMap::new(),
            },
        );
        Ok((cookie, csrf, mgmt_id, evicted))
    }

    /// The session to give up when the store is full: of the account with the
    /// most sessions the one that was used last the longest time ago. So an
    /// account that logs in again and again ends its own sessions only.
    fn surplus_session(&self) -> Option<String> {
        let mut count: HashMap<&str, usize> = HashMap::new();
        for session in self.sessions.values() {
            *count.entry(&session.username).or_default() += 1;
        }
        self.sessions
            .iter()
            .min_by_key(|(_, s)| {
                let of_account = count.get(s.username.as_str()).copied();
                (std::cmp::Reverse(of_account), s.last_seen)
            })
            .map(|(key, _)| key.clone())
    }

    /// Looks up a live session, optionally sliding its idle clock.
    /// Returns `(Some(session), None)` when live, `(None, Some(rpcd_session))`
    /// when expired so the caller can immediately call `rpcd session.destroy`.
    pub fn get(
        &mut self,
        cookie: &str,
        touch: bool,
        now: Instant,
    ) -> (Option<Session>, Option<RpcdSession>) {
        let expired = self
            .sessions
            .get(cookie)
            .is_some_and(|s| s.is_expired(now, self.idle, self.absolute));
        if expired {
            return (None, self.end(cookie));
        }
        if let Some(sess) = self.sessions.get_mut(cookie) {
            if touch {
                sess.last_seen = now;
            }
            return (Some(sess.clone()), None);
        }
        (None, None)
    }

    pub fn record_staged(&mut self, cookie: &str, app_id: &str, config: &str) {
        if let Some(sess) = self.sessions.get_mut(cookie) {
            sess.staged_by_app
                .entry(config.to_owned())
                .or_default()
                .insert(app_id.to_owned());
        }
    }

    pub fn clear_staged(&mut self, cookie: &str, config: Option<&str>) {
        if let Some(sess) = self.sessions.get_mut(cookie) {
            match config {
                Some(cfg) => {
                    sess.staged_by_app.remove(cfg);
                }
                None => sess.staged_by_app.clear(),
            }
        }
    }

    pub fn destroy(&mut self, cookie: &str) -> Option<RpcdSession> {
        self.end(cookie)
    }

    pub fn destroy_by_mgmt_id(&mut self, mgmt_id: &str) -> Option<RpcdSession> {
        let key = self
            .sessions
            .iter()
            .find(|(_, s)| ct_eq(s.mgmt_id.as_bytes(), mgmt_id.as_bytes()))
            .map(|(k, _)| k.clone())?;
        self.end(&key)
    }

    pub fn destroy_account_except(
        &mut self,
        username: &str,
        keep_mgmt_id: &str,
    ) -> Vec<RpcdSession> {
        let to_remove: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.username == username && s.mgmt_id != keep_mgmt_id)
            .map(|(k, _)| k.clone())
            .collect();
        to_remove.iter().filter_map(|k| self.end(k)).collect()
    }

    pub fn evict_by_rpcd_sid(&mut self, rpcd_sid: &str) {
        let gone: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.rpcd_sid == rpcd_sid)
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            self.end(&k);
        }
    }

    /// `true` while `cookie` names a session in the store.
    pub fn contains(&self, cookie: &str) -> bool {
        self.sessions.contains_key(cookie)
    }

    /// Limiter keys of the clients that hold a live session.
    pub fn live_client_keys(&self, now: Instant) -> HashSet<String> {
        self.sessions
            .values()
            .filter(|s| !s.is_expired(now, self.idle, self.absolute))
            .map(|s| normalize_client_key(&s.client_ip))
            .collect()
    }

    pub fn sweep_expired(&mut self, now: Instant) -> Vec<RpcdSession> {
        let expired_keys: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_expired(now, self.idle, self.absolute))
            .map(|(k, _)| k.clone())
            .collect();
        expired_keys.iter().filter_map(|k| self.end(k)).collect()
    }

    pub fn live_rpcd_sids(&mut self, now: Instant) -> (Vec<String>, Vec<RpcdSession>) {
        let expired = self.sweep_expired(now);
        let live = self.sessions.values().map(|s| s.rpcd_sid.clone()).collect();
        (live, expired)
    }

    /// The live sessions. An expired one stays for the next sweep, which has
    /// its rpcd session destroyed.
    pub fn summaries(&self, current_cookie: &str, now: Instant) -> Vec<SessionSummary> {
        let mut out: Vec<SessionSummary> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.is_expired(now, self.idle, self.absolute))
            .map(|(k, s)| SessionSummary {
                mgmt_id: s.mgmt_id.clone(),
                username: s.username.clone(),
                client_ip: s.client_ip.clone(),
                user_agent: s.user_agent.clone(),
                created_unix: s.created_unix,
                remaining_secs: s.remaining(now, self.idle, self.absolute).as_secs(),
                current: ct_eq(k.as_bytes(), current_cookie.as_bytes()),
            })
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.created_unix));
        out
    }
}

/// Constant-time equality comparison for CSRF tokens and session handles.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates 256 bits of CSPRNG hex from `/dev/urandom`.
pub fn random_hex_256() -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[derive(Debug, Clone)]
struct Bucket {
    failures: u32,
    inflight: u32,
    /// How many of `inflight` were accepted while the address was not known.
    /// It may become known before they end.
    inflight_unknown: u32,
    locked_until: Option<Instant>,
    last_activity: Instant,
}

/// The attempts of the unknown addresses of one IPv6 `/64`.
#[derive(Debug, Default)]
struct Network {
    failures: VecDeque<Instant>,
    inflight: usize,
}

/// Result of an authentication attempt, as far as the limiter is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// The credentials were accepted.
    Success,
    /// The backend answered and rejected the credentials.
    BadCredentials,
    /// The backend could not be asked (rpcd down, timeout). Says nothing
    /// about the credentials and is not held against the client.
    BackendError,
}

/// Login & password-verify rate limiter:
/// - Counts wrong passwords and attempts in flight per client address. The
///   latter stop a burst of parallel attempts, whose outcome is not known yet.
/// - Counts both per IPv6 `/64` as well, with a higher limit, because one host
///   can change its address at will.
/// - Caps wrong passwords over all addresses together.
/// - An address that logged in before (see [`KNOWN_CLIENT_RETENTION`]) is
///   exempt from the two shared limits. Its own limit applies, and known
///   addresses have a total of their own: whoever has an account must not get
///   an unlimited number of guesses at another one from many addresses.
/// - Strictly caps tracked keys (`MAX_TRACKED_IPS`) to prevent memory exhaustion;
///   a locked-out key is never dropped to make room.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: HashMap<String, Bucket>,
    networks: HashMap<String, Network>,
    /// Times of recent wrong passwords from unknown and from known addresses.
    unknown_failures: VecDeque<Instant>,
    known_failures: VecDeque<Instant>,
    /// Addresses with a successful log-in, and when it was.
    known_clients: HashMap<String, Instant>,
}

impl RateLimiter {
    pub fn try_acquire(&mut self, raw_ip: &str, now: Instant) -> bool {
        let key = normalize_client_key(raw_ip);
        self.prune(now);

        let known = self.known_clients.contains_key(&key);
        let total = if known {
            &self.known_failures
        } else {
            &self.unknown_failures
        };
        if total.len() >= GLOBAL_MAX_FAILURES {
            return false;
        }
        let network = if known { None } else { client_network(raw_ip) };
        if network
            .as_ref()
            .and_then(|n| self.networks.get(n))
            .is_some_and(|n| n.failures.len() + n.inflight >= NETWORK_MAX_FAILURES)
        {
            return false;
        }

        if let Some(b) = self.buckets.get_mut(&key) {
            if b.locked_until.is_some_and(|until| now < until) {
                return false;
            }
            if b.locked_until.is_some_and(|until| now >= until) {
                b.locked_until = None;
                b.failures = 0;
            }
            if b.inflight >= MAX_INFLIGHT_PER_IP {
                return false;
            }
        } else if self.buckets.len() >= MAX_TRACKED_IPS {
            // Make room by forgetting an idle key that is not locked out,
            // preferring the one with the fewest failures, then the oldest.
            // A locked-out key is never forgotten: that would lift its lockout.
            let victim = self
                .buckets
                .iter()
                .filter(|(_, b)| b.inflight == 0 && b.locked_until.is_none_or(|until| now >= until))
                .min_by_key(|(_, b)| (b.failures, b.last_activity))
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.buckets.remove(&k);
                }
                // Everything tracked is locked out or busy: refuse new keys.
                None => return false,
            }
        }
        let b = self.buckets.entry(key).or_insert(Bucket {
            failures: 0,
            inflight: 0,
            inflight_unknown: 0,
            locked_until: None,
            last_activity: now,
        });
        b.inflight += 1;
        b.inflight_unknown += u32::from(!known);
        b.last_activity = now;
        if let Some(n) = network {
            self.networks.entry(n).or_default().inflight += 1;
        }
        true
    }

    pub fn release(&mut self, raw_ip: &str, outcome: AttemptOutcome, now: Instant) {
        let key = normalize_client_key(raw_ip);
        // An attempt in flight keeps its bucket.
        let Some(b) = self.buckets.get_mut(&key) else {
            return;
        };
        let unknown = b.inflight_unknown > 0;
        b.inflight_unknown -= u32::from(unknown);
        b.inflight = b.inflight.saturating_sub(1);
        b.last_activity = now;
        match outcome {
            AttemptOutcome::Success => {
                b.failures = 0;
                b.locked_until = None;
            }
            AttemptOutcome::BadCredentials => {
                b.failures = b.failures.saturating_add(1);
                if b.failures >= MAX_FAILURES_PER_WINDOW {
                    b.locked_until = Some(now + LOCKOUT_DURATION);
                }
            }
            AttemptOutcome::BackendError => {}
        }
        if b.inflight == 0 && b.failures == 0 && b.locked_until.is_none() {
            self.buckets.remove(&key);
        }

        let failed = outcome == AttemptOutcome::BadCredentials;
        if failed {
            let total = if unknown {
                &mut self.unknown_failures
            } else {
                &mut self.known_failures
            };
            total.push_back(now);
            while total.len() > GLOBAL_MAX_FAILURES {
                total.pop_front();
            }
        }
        if let Some(name) = client_network(raw_ip).filter(|_| unknown) {
            if let Some(n) = self.networks.get_mut(&name) {
                n.inflight = n.inflight.saturating_sub(1);
                if failed {
                    n.failures.push_back(now);
                }
                if n.inflight == 0 && n.failures.is_empty() {
                    self.networks.remove(&name);
                }
            }
        }
    }

    /// Remembers an address after a successful log-in. `live` are the keys of
    /// the clients with a live session ([`SessionStore::live_client_keys`]).
    /// When there is no room, the oldest address without one is forgotten: the
    /// administrator who logged in this morning is not pushed out by a script
    /// that logs in every minute.
    pub fn remember_client(&mut self, raw_ip: &str, live: &HashSet<String>, now: Instant) {
        let key = normalize_client_key(raw_ip);
        if self.known_clients.len() >= MAX_KNOWN_CLIENTS && !self.known_clients.contains_key(&key) {
            let victim = self
                .known_clients
                .iter()
                .min_by_key(|(k, at)| (live.contains(*k), **at))
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                self.known_clients.remove(&k);
            }
        }
        self.known_clients.insert(key, now);
    }

    fn prune(&mut self, now: Instant) {
        let forget_old = |failures: &mut VecDeque<Instant>| {
            while failures
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= FAILURE_WINDOW)
            {
                failures.pop_front();
            }
        };
        self.buckets.retain(|_, b| {
            b.inflight > 0
                || b.locked_until.is_some_and(|until| now < until)
                || now.saturating_duration_since(b.last_activity) < RETENTION_DURATION
        });
        self.networks.retain(|_, n| {
            forget_old(&mut n.failures);
            n.inflight > 0 || !n.failures.is_empty()
        });
        forget_old(&mut self.unknown_failures);
        forget_old(&mut self.known_failures);
        self.known_clients
            .retain(|_, at| now.saturating_duration_since(*at) < KNOWN_CLIENT_RETENTION);
    }

    #[cfg(test)]
    fn tracks(&self, raw_ip: &str) -> bool {
        self.buckets.contains_key(&normalize_client_key(raw_ip))
    }
}

fn client_address(raw_ip: &str) -> Option<IpAddr> {
    let ip: IpAddr = raw_ip.trim().trim_matches(['[', ']']).parse().ok()?;
    Some(ip.to_canonical())
}

/// The limiter key of a client: its address, an IPv4-mapped one as IPv4.
pub fn normalize_client_key(raw_ip: &str) -> String {
    client_address(raw_ip).map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
}

/// The IPv6 `/64` that `raw_ip` belongs to.
fn client_network(raw_ip: &str) -> Option<String> {
    match client_address(raw_ip)? {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            Some(format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn try_and_fail(rl: &mut RateLimiter, ip: &str, now: Instant) -> bool {
        let accepted = rl.try_acquire(ip, now);
        if accepted {
            rl.release(ip, AttemptOutcome::BadCredentials, now);
        }
        accepted
    }

    fn own(sid: &str) -> RpcdSession {
        let sid = sid.to_owned();
        RpcdSession { sid, own: true }
    }

    #[test]
    fn an_apply_waits_for_its_account_and_for_its_time_only() {
        let mut store = SessionStore::default();
        let now = Instant::now();
        let secs = Duration::from_secs;
        let at = |id: &str, start| Apply {
            id: id.into(),
            username: "root".into(),
            rpcd_sid: "sid".into(),
            until: start + secs(90),
            state: ApplyState::Running,
        };
        let waiting =
            |store: &SessionStore, user, now| store.waiting_apply(user, now).map(|a| a.id.clone());
        store.begin_apply(at("a", now));
        assert_eq!(waiting(&store, "root", now), None, "not checked yet");
        store.set_apply_state("a", ApplyState::Waiting, now);
        let a = Some("a".to_owned());
        assert_eq!(waiting(&store, "root", now + secs(89)), a);
        assert_eq!(waiting(&store, "operator", now), None);
        assert_eq!(waiting(&store, "root", now + secs(90)), None);
        assert!(store.apply("operator", "a").is_none());

        // One that rpcd refuses changes nothing about the first.
        store.begin_apply(at("b", now));
        assert_eq!(waiting(&store, "root", now), a);
        assert!(store.apply("root", "a").unwrap().1);
        store.forget_apply("b");
        assert!(store.apply("root", "b").is_none());

        // One that rpcd takes shows that the first has ended.
        store.begin_apply(at("c", now + secs(100)));
        store.set_apply_state("c", ApplyState::Waiting, now + secs(100));
        let (first, last) = store.apply("root", "a").unwrap();
        assert_eq!((first.state, last), (ApplyState::Waiting, false));
        store.begin_apply(at("d", now + secs(110)));
        store.set_apply_state("d", ApplyState::Waiting, now + secs(110));
        let c = store.apply("root", "c").unwrap().0;
        assert_eq!(c.state, ApplyState::Confirmed, "its time was not over");
        store.set_apply_state("d", ApplyState::Confirmed, now);
        assert_eq!(waiting(&store, "root", now + secs(111)), None);

        for n in 0..40 {
            store.begin_apply(at(&n.to_string(), now));
        }
        assert_eq!(store.applies.len(), APPLIES_KEPT);
    }

    fn add_for(store: &mut SessionStore, user: &str, sid: &str, now: Instant) -> (String, String) {
        let (cookie, _, mgmt_id, _) = store
            .create(own(sid), user.into(), "192.0.2.1".into(), "".into(), now)
            .unwrap();
        (cookie, mgmt_id)
    }

    /// A session with a ticket for the plugin "console".
    fn add(store: &mut SessionStore, sid: &str, now: Instant) -> (String, String) {
        let ids = add_for(store, "root", sid, now);
        store.note_ticket(&ids.0, "console");
        ids
    }

    fn take_ended_ids(store: &mut SessionStore) -> Vec<String> {
        let console = BTreeSet::from(["console".to_owned()]);
        let ended = store.take_ended().into_iter().map(|e| {
            assert_eq!(e.plugins, console);
            e.mgmt_id
        });
        ended.collect()
    }

    #[test]
    fn every_way_out_of_the_store_is_noted() {
        let hour = Duration::from_secs(3600);
        let mut store = SessionStore::new(hour, 12 * hour);
        let now = Instant::now();
        let ids: Vec<_> = (0..6)
            .map(|i| add(&mut store, &format!("s{i}"), now))
            .collect();
        assert!(take_ended_ids(&mut store).is_empty());
        store.destroy(&ids[0].0);
        store.destroy_by_mgmt_id(&ids[1].1);
        store.evict_by_rpcd_sid("s2");
        let (_, kept) = add(&mut store, "kept", now + hour);
        // The others have expired: one is asked for, the rest are swept.
        let later = now + hour + Duration::from_secs(1);
        assert_eq!(store.get(&ids[3].0, true, later).1, Some(own("s3")));
        store.sweep_expired(later);
        let mut ended = take_ended_ids(&mut store);
        ended[4..].sort();
        let mut want: Vec<_> = ids.iter().map(|(_, id)| id.clone()).collect();
        want[4..].sort();
        assert_eq!(ended, want);
        assert!(take_ended_ids(&mut store).is_empty());
        // The password was changed from another session; then the store is full.
        let (_, mine) = add(&mut store, "mine", later);
        store.destroy_account_except("root", &mine);
        assert_eq!(take_ended_ids(&mut store), [kept]);
        for i in 0..MAX_SESSIONS {
            add(&mut store, &format!("n{i}"), later + Duration::from_secs(1));
        }
        assert_eq!(take_ended_ids(&mut store), [mine]);
        store.end_all();
        assert_eq!(store.take_ended().len(), MAX_SESSIONS);
        assert!(store.summaries("", later).is_empty());
    }

    #[test]
    fn a_plugin_has_to_do_only_with_the_sessions_it_got_a_ticket_for() {
        let mut store = SessionStore::default();
        let now = Instant::now();
        let (_, first) = add(&mut store, "s1", now);
        let (cookie, both) = add(&mut store, "s2", now);
        store.note_ticket(&cookie, "other");
        let (plain, _) = add_for(&mut store, "root", "s3", now);
        assert_eq!(store.with_ticket_for("other"), std::slice::from_ref(&both));
        assert_eq!(store.with_ticket_for("console").len(), 2);
        assert!(store.with_ticket_for("third").is_empty());

        // One that has just ended counts until it is taken.
        store.destroy(&plain);
        store.destroy(&cookie);
        assert_eq!(store.with_ticket_for("other"), std::slice::from_ref(&both));
        let ended = store.take_ended();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].mgmt_id, both);
        assert!(ended[0].plugins.iter().eq(["console", "other"]));
        assert_eq!(store.with_ticket_for("console"), [first]);
        assert!(store.with_ticket_for("other").is_empty());
    }

    /// Any account may log in as often as it likes.
    #[test]
    fn an_account_that_logs_in_again_and_again_ends_its_own_sessions_only() {
        let mut store = SessionStore::default();
        let t0 = Instant::now();
        let (admin, _) = add_for(&mut store, "root", "admin", t0);
        let logged_in: Vec<_> = (1..=2 * MAX_SESSIONS as u64)
            .map(|n| add_for(&mut store, "guest", "g", t0 + Duration::from_secs(n)))
            .collect();
        assert!(store.contains(&admin));
        // The oldest went, and there are not more than allowed.
        let live = |n: &usize| store.contains(&logged_in[*n].0);
        let first_live = MAX_SESSIONS + 1;
        assert!((first_live..2 * MAX_SESSIONS).all(|n| live(&n)));
        assert_eq!((0..first_live).filter(live).count(), 0);
        assert_eq!(store.sessions.len(), MAX_SESSIONS);
    }

    #[test]
    fn a_list_of_the_sessions_takes_no_expired_one_out_unseen() {
        let hour = Duration::from_secs(3600);
        let mut store = SessionStore::new(hour, 12 * hour);
        let now = Instant::now();
        add_for(&mut store, "root", "s1", now);
        let later = now + hour + Duration::from_secs(1);
        assert!(store.summaries("", later).is_empty());
        // Somebody has to destroy the rpcd session.
        assert_eq!(store.sweep_expired(later), [own("s1")]);
    }

    #[test]
    fn an_entered_password_counts_for_a_while() {
        let mut store = SessionStore::default();
        let now = Instant::now();
        let (cookie, _) = add(&mut store, "s", now);
        let limit = Duration::from_secs(120);
        let mut fresh = |at| {
            let session = store.get(&cookie, false, at).0.unwrap();
            session.verified_within(limit, at)
        };
        assert!(!fresh(now));
        store.mark_verified(&cookie, now);
        let mut fresh = |at| {
            let session = store.get(&cookie, false, at).0.unwrap();
            session.verified_within(limit, at)
        };
        assert!(fresh(now + limit));
        assert!(!fresh(now + limit + Duration::from_millis(1)));
    }

    /// A log-in that leaves no live session behind.
    fn log_in(rl: &mut RateLimiter, ip: &str, now: Instant) {
        assert!(rl.try_acquire(ip, now), "{ip}");
        rl.release(ip, AttemptOutcome::Success, now);
        rl.remember_client(ip, &HashSet::new(), now);
    }

    #[test]
    fn wrong_passwords_lock_out_the_address_and_not_its_neighbours() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        for (host, neighbour) in [
            ("2001:db8:1:2::1", "2001:db8:1:2::2"),
            ("192.0.2.1", "::ffff:192.0.2.2"),
        ] {
            // A third attempt in parallel is refused at once: the outcome of
            // the first two is not known yet.
            assert!(rl.try_acquire(host, now));
            assert!(rl.try_acquire(host, now));
            assert!(!rl.try_acquire(host, now));
            rl.release(host, AttemptOutcome::BadCredentials, now);
            rl.release(host, AttemptOutcome::BadCredentials, now);
            for _ in 0..3 {
                assert!(try_and_fail(&mut rl, host, now));
            }
            assert!(!rl.try_acquire(host, now), "five wrong passwords");
            assert!(rl.try_acquire(neighbour, now), "{neighbour}");
            rl.release(neighbour, AttemptOutcome::BackendError, now);
            let later = now + LOCKOUT_DURATION + Duration::from_secs(1);
            assert!(rl.try_acquire(host, later));
            rl.release(host, AttemptOutcome::BackendError, later);
        }
    }

    /// One host can take any address of its `/64`, for a guess each or for
    /// many at the same time.
    #[test]
    fn a_host_that_changes_its_address_reaches_the_limit_of_its_64() {
        let now = Instant::now();
        let ip = |n: usize| format!("2001:db8:1:2::{n:x}");

        let mut rl = RateLimiter::default();
        let accepted = (1..=200)
            .filter(|n| try_and_fail(&mut rl, &ip(*n), now))
            .count();
        assert_eq!(accepted, NETWORK_MAX_FAILURES);
        assert!(rl.try_acquire("2001:db8:1:3::1", now), "another network");
        let later = now + FAILURE_WINDOW + Duration::from_secs(1);
        assert!(rl.try_acquire(&ip(201), later));

        let mut rl = RateLimiter::default();
        let accepted = (1..=200).filter(|n| rl.try_acquire(&ip(*n), now)).count();
        assert_eq!(accepted, NETWORK_MAX_FAILURES, "in parallel");
        // Attempts that end without a verdict leave nothing behind.
        for n in 1..=accepted {
            rl.release(&ip(n), AttemptOutcome::BackendError, now);
        }
        assert!(rl.networks.is_empty() && rl.buckets.is_empty());
    }

    #[test]
    fn a_known_client_is_not_refused_for_the_failures_of_its_64() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        let admin = "2001:db8:1:2::10";
        // The second of two attempts ends after the first made the address
        // known; it was counted for the network and is taken off again.
        assert!(rl.try_acquire(admin, now));
        log_in(&mut rl, admin, now);
        rl.release(admin, AttemptOutcome::BackendError, now);
        assert!(rl.networks.is_empty());

        for n in 0..200 {
            try_and_fail(&mut rl, &format!("2001:db8:1:2::1:{n:x}"), now);
        }
        assert!(!rl.try_acquire("2001:db8:1:2::11", now), "a stranger");
        for _ in 0..MAX_FAILURES_PER_WINDOW {
            assert!(try_and_fail(&mut rl, admin, now));
        }
        assert!(!rl.try_acquire(admin, now), "its own limit holds");
    }

    /// Somebody with an account must not use it to guess the password of
    /// another one from many addresses.
    #[test]
    fn known_clients_have_a_failure_budget_of_their_own() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        let ip = |n: usize| format!("2001:db8:1:2::{n:x}");
        for n in 0..MAX_KNOWN_CLIENTS {
            log_in(&mut rl, &ip(n), now);
        }
        let accepted = (0..MAX_KNOWN_CLIENTS * 5)
            .filter(|n| try_and_fail(&mut rl, &ip(n % MAX_KNOWN_CLIENTS), now))
            .count();
        assert_eq!(accepted, GLOBAL_MAX_FAILURES);
        assert!(rl.try_acquire("192.0.2.1", now), "not used up by them");
    }

    /// R3-B9: other log-ins do not push out a client that is still logged in.
    #[test]
    fn a_client_with_a_live_session_stays_known() {
        let t0 = Instant::now();
        let at = |secs: usize| t0 + Duration::from_secs(secs as u64);
        let mut store = SessionStore::default();
        let mut rl = RateLimiter::default();
        let log_in = |store: &mut SessionStore, rl: &mut RateLimiter, ip: &str, now: Instant| {
            assert!(rl.try_acquire(ip, now));
            rl.release(ip, AttemptOutcome::Success, now);
            let (cookie, ..) = store
                .create(own("s"), "root".into(), ip.into(), "UA".into(), now)
                .unwrap();
            rl.remember_client(ip, &store.live_client_keys(now), now);
            cookie
        };
        let admin = log_in(&mut store, &mut rl, "[2001:db8:1:2::10]", at(0));
        let mut others = Vec::new();
        for n in 1..=MAX_KNOWN_CLIENTS * 2 {
            let ip = format!("10.0.{}.{}", n / 256, n % 256);
            others.push(log_in(&mut store, &mut rl, &ip, at(n)));
            // These log out again.
            if others.len() > 4 {
                store.destroy(&others.remove(0));
            }
        }
        assert_eq!(rl.known_clients.len(), MAX_KNOWN_CLIENTS);
        assert!(rl.known_clients.contains_key("2001:db8:1:2::10"));

        // Without the session the address is the oldest one and goes first.
        store.destroy(&admin);
        let now = at(MAX_KNOWN_CLIENTS * 2 + 1);
        rl.remember_client("192.0.2.1", &store.live_client_keys(now), now);
        assert!(!rl.known_clients.contains_key("2001:db8:1:2::10"));
        assert_eq!(rl.known_clients.len(), MAX_KNOWN_CLIENTS);

        // An expired session does not count as a live one.
        let expired = now + ABSOLUTE_TIMEOUT + Duration::from_secs(1);
        assert!(!store.live_client_keys(now).is_empty());
        assert!(store.live_client_keys(expired).is_empty());
    }

    #[test]
    fn backend_errors_are_not_counted_as_failed_logins() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        for _ in 0..50 {
            assert!(rl.try_acquire("192.0.2.1", now));
            rl.release("192.0.2.1", AttemptOutcome::BackendError, now);
        }
        assert!(!rl.tracks("192.0.2.1"), "no state is kept for it either");

        // Failures recorded before stay; an outage neither adds to nor clears them.
        for _ in 0..4 {
            assert!(rl.try_acquire("192.0.2.2", now));
            rl.release("192.0.2.2", AttemptOutcome::BadCredentials, now);
        }
        for _ in 0..10 {
            assert!(rl.try_acquire("192.0.2.2", now));
            rl.release("192.0.2.2", AttemptOutcome::BackendError, now);
        }
        assert!(rl.try_acquire("192.0.2.2", now));
        rl.release("192.0.2.2", AttemptOutcome::BadCredentials, now);
        assert!(
            !rl.try_acquire("192.0.2.2", now),
            "fifth wrong password locks"
        );
    }

    #[test]
    fn a_locked_out_key_is_never_evicted_to_make_room() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        let ip = |n: usize| format!("10.{}.{}.{}", n / 65536, (n / 256) % 256, n % 256);

        // Key 0 gets locked out, key 1 has one failure and is idle.
        for _ in 0..MAX_FAILURES_PER_WINDOW {
            assert!(rl.try_acquire(&ip(0), now));
            rl.release(&ip(0), AttemptOutcome::BadCredentials, now);
        }
        assert!(rl.try_acquire(&ip(1), now));
        rl.release(&ip(1), AttemptOutcome::BadCredentials, now);
        // The rest of the table is busy (attempts in flight).
        for n in 2..MAX_TRACKED_IPS {
            assert!(rl.try_acquire(&ip(n), now), "{n}");
        }
        assert_eq!(rl.buckets.len(), MAX_TRACKED_IPS);

        // A new key takes the place of the idle, unlocked one...
        assert!(rl.try_acquire(&ip(5000), now));
        assert!(!rl.tracks(&ip(1)));
        assert!(rl.tracks(&ip(0)));
        // ...and when only locked or busy keys are left, new keys are refused.
        assert!(!rl.try_acquire(&ip(5001), now));
        assert!(rl.tracks(&ip(0)));
        assert!(!rl.try_acquire(&ip(0), now), "still locked out");

        // A long lockout survives the idle-retention sweep as well.
        let mut rl = RateLimiter::default();
        assert!(rl.try_acquire("192.0.2.9", now));
        rl.release("192.0.2.9", AttemptOutcome::BadCredentials, now);
        if let Some(b) = rl.buckets.get_mut("192.0.2.9") {
            b.locked_until = Some(now + RETENTION_DURATION * 3);
        }
        let later = now + RETENTION_DURATION * 2;
        assert!(rl.try_acquire("192.0.2.10", later));
        assert!(!rl.try_acquire("192.0.2.9", later));
    }

    #[test]
    fn wrong_passwords_from_many_addresses_share_a_global_budget() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        for n in 0..GLOBAL_MAX_FAILURES {
            let ip = format!("198.51.100.{n}");
            assert!(rl.try_acquire(&ip, now), "{n}");
            rl.release(&ip, AttemptOutcome::BadCredentials, now);
        }
        // The budget is used up: a client that never failed is refused too.
        assert!(!rl.try_acquire("203.0.113.1", now));
        assert!(!rl.try_acquire("203.0.113.1", now + FAILURE_WINDOW / 2));
        // Once the window has moved on, attempts are accepted again.
        let later = now + FAILURE_WINDOW + Duration::from_secs(1);
        assert!(rl.try_acquire("203.0.113.1", later));
        rl.release("203.0.113.1", AttemptOutcome::Success, later);

        // Successful logins and backend errors do not use the budget.
        let mut rl = RateLimiter::default();
        for n in 0..(GLOBAL_MAX_FAILURES * 3) {
            let ip = format!("198.51.100.{}", n % 200);
            assert!(rl.try_acquire(&ip, now));
            let outcome = if n % 2 == 0 {
                AttemptOutcome::Success
            } else {
                AttemptOutcome::BackendError
            };
            rl.release(&ip, outcome, now);
        }
        assert!(rl.try_acquire("203.0.113.2", now));
    }

    /// Wrong passwords of other clients do not keep out a client that logged
    /// in before; its own wrong passwords still lock it out.
    #[test]
    fn a_known_client_is_not_refused_for_the_failures_of_others() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        let admin = "192.0.2.10";
        log_in(&mut rl, admin, now);

        let flood = |rl: &mut RateLimiter, at: Instant| {
            for n in 0..GLOBAL_MAX_FAILURES {
                let ip = format!("198.51.100.{n}");
                if rl.try_acquire(&ip, at) {
                    rl.release(&ip, AttemptOutcome::BadCredentials, at);
                }
            }
        };
        let later = now + Duration::from_secs(3600);
        flood(&mut rl, later);
        assert!(
            !rl.try_acquire("203.0.113.1", later),
            "a stranger is refused"
        );
        assert!(rl.try_acquire(admin, later), "the known client is not");
        rl.release(admin, AttemptOutcome::Success, later);

        // Its own limit still holds.
        for _ in 0..MAX_FAILURES_PER_WINDOW {
            assert!(rl.try_acquire(admin, later));
            rl.release(admin, AttemptOutcome::BadCredentials, later);
        }
        assert!(!rl.try_acquire(admin, later));

        // The memory of a successful log-in ends, and it is bounded.
        let much_later = later + KNOWN_CLIENT_RETENTION + Duration::from_secs(1);
        flood(&mut rl, much_later);
        assert!(!rl.try_acquire(admin, much_later));
        let mut rl = RateLimiter::default();
        for n in 0..(MAX_KNOWN_CLIENTS + 8) {
            let ip = format!("192.0.2.{n}");
            let at = now + Duration::from_secs(n as u64);
            log_in(&mut rl, &ip, at);
        }
        assert_eq!(rl.known_clients.len(), MAX_KNOWN_CLIENTS);
        assert!(!rl.known_clients.contains_key("192.0.2.7"));
        assert!(rl.known_clients.contains_key("192.0.2.8"));
    }

    #[test]
    fn session_store_enforces_idle_and_absolute_timeouts() {
        let mut store = SessionStore::new(Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        let (cookie, _csrf, _mgmt, _) = store
            .create(
                own("sid1"),
                "root".into(),
                "192.168.1.2".into(),
                "UA".into(),
                t0,
            )
            .expect("create");

        // Touch at t0 + 50s keeps alive
        let (s, exp) = store.get(&cookie, true, t0 + Duration::from_secs(50));
        assert!(s.is_some() && exp.is_none());
        // Peek at t0 + 100s still alive without sliding
        let (s, _) = store.get(&cookie, false, t0 + Duration::from_secs(100));
        assert!(s.is_some());
        // Absolute cap at t0 + 121s expires and returns rpcd_sid for immediate destroy
        let (s, exp) = store.get(&cookie, true, t0 + Duration::from_secs(121));
        assert!(s.is_none());
        assert_eq!(exp, Some(own("sid1")));
    }
}
