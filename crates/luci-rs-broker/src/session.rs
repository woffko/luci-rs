//! Server-side session table (broker-owned: `rpcd_sid` never leaves broker)
//! and concurrency-safe login/verify rate limiter with IPv6 `/64` bucketing.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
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
/// [`GLOBAL_FAILURE_WINDOW`]; beyond that every attempt is refused until the
/// window has moved on. Bounds guessing spread over many source addresses.
const GLOBAL_MAX_FAILURES: usize = 40;
const GLOBAL_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// How long a client key counts as known after a successful log-in, and how
/// many such keys are remembered. A known key is not refused because of the
/// wrong passwords of other clients: without this, anyone who can reach the
/// log-in page could keep the administrator out by guessing at a steady rate
/// from several addresses.
const KNOWN_CLIENT_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_KNOWN_CLIENTS: usize = 32;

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

#[derive(Debug, Clone)]
pub struct Session {
    pub mgmt_id: String,
    pub rpcd_sid: String,
    pub username: String,
    pub csrf: String,
    pub client_ip: String,
    pub user_agent: String,
    pub created_at: Instant,
    pub created_unix: u64,
    pub last_seen: Instant,
    /// Configs touched by this session mapped to the `app_id` that staged them.
    pub staged_by_app: BTreeMap<String, BTreeSet<String>>,
}

impl Session {
    pub fn is_expired(&self, now: Instant, idle: Duration, absolute: Duration) -> bool {
        now.saturating_duration_since(self.last_seen) > idle
            || now.saturating_duration_since(self.created_at) > absolute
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
            idle,
            absolute,
        }
    }

    /// Creates a new session, returning `(cookie_token, csrf_token, mgmt_id)` and
    /// any expired `rpcd_sid`s swept during insertion.
    pub fn create(
        &mut self,
        rpcd_sid: String,
        username: String,
        client_ip: String,
        user_agent: String,
        now: Instant,
    ) -> std::io::Result<(String, String, String, Vec<String>)> {
        let mut evicted = self.sweep_expired(now);
        if self.sessions.len() >= MAX_SESSIONS {
            // Evict oldest session by `last_seen` to keep memory strictly bounded.
            if let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| k.clone())
            {
                if let Some(old) = self.sessions.remove(&oldest_key) {
                    evicted.push(old.rpcd_sid);
                }
            }
        }

        let cookie = random_hex_256()?;
        let csrf = random_hex_256()?;
        let mgmt_id = random_hex_256()?;
        let created_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        self.sessions.insert(
            cookie.clone(),
            Session {
                mgmt_id: mgmt_id.clone(),
                rpcd_sid,
                username,
                csrf: csrf.clone(),
                client_ip,
                user_agent,
                created_at: now,
                created_unix,
                last_seen: now,
                staged_by_app: BTreeMap::new(),
            },
        );
        Ok((cookie, csrf, mgmt_id, evicted))
    }

    /// Looks up a live session, optionally sliding its idle clock.
    /// Returns `(Some(session), None)` when live, `(None, Some(expired_rpcd_sid))`
    /// when expired so the caller can immediately call `rpcd session.destroy`.
    pub fn get(
        &mut self,
        cookie: &str,
        touch: bool,
        now: Instant,
    ) -> (Option<Session>, Option<String>) {
        let expired = self
            .sessions
            .get(cookie)
            .is_some_and(|s| s.is_expired(now, self.idle, self.absolute));
        if expired {
            let sid = self.sessions.remove(cookie).map(|s| s.rpcd_sid);
            return (None, sid);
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

    pub fn destroy(&mut self, cookie: &str) -> Option<String> {
        self.sessions.remove(cookie).map(|s| s.rpcd_sid)
    }

    pub fn destroy_by_mgmt_id(&mut self, mgmt_id: &str) -> Option<String> {
        let key = self
            .sessions
            .iter()
            .find(|(_, s)| ct_eq(s.mgmt_id.as_bytes(), mgmt_id.as_bytes()))
            .map(|(k, _)| k.clone())?;
        self.sessions.remove(&key).map(|s| s.rpcd_sid)
    }

    pub fn destroy_account_except(&mut self, username: &str, keep_mgmt_id: &str) -> Vec<String> {
        let to_remove: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.username == username && s.mgmt_id != keep_mgmt_id)
            .map(|(k, _)| k.clone())
            .collect();
        let mut sids = Vec::with_capacity(to_remove.len());
        for k in to_remove {
            if let Some(s) = self.sessions.remove(&k) {
                sids.push(s.rpcd_sid);
            }
        }
        sids
    }

    pub fn evict_by_rpcd_sid(&mut self, rpcd_sid: &str) {
        self.sessions.retain(|_, s| s.rpcd_sid != rpcd_sid);
    }

    /// `true` while `cookie` names a session in the store.
    pub fn contains(&self, cookie: &str) -> bool {
        self.sessions.contains_key(cookie)
    }

    pub fn sweep_expired(&mut self, now: Instant) -> Vec<String> {
        let expired_keys: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_expired(now, self.idle, self.absolute))
            .map(|(k, _)| k.clone())
            .collect();
        let mut sids = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(s) = self.sessions.remove(&k) {
                sids.push(s.rpcd_sid);
            }
        }
        sids
    }

    pub fn live_rpcd_sids(&mut self, now: Instant) -> (Vec<String>, Vec<String>) {
        let expired = self.sweep_expired(now);
        let live = self.sessions.values().map(|s| s.rpcd_sid.clone()).collect();
        (live, expired)
    }

    pub fn summaries(&mut self, current_cookie: &str, now: Instant) -> Vec<SessionSummary> {
        let _ = self.sweep_expired(now);
        let mut out: Vec<SessionSummary> = self
            .sessions
            .iter()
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
    locked_until: Option<Instant>,
    last_activity: Instant,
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
/// - Tracks in-flight concurrent attempts per key (prevents parallel burst bypass).
/// - Buckets IPv6 addresses to `/64` (prevents SLAAC `/128` rotation bypass).
/// - Strictly caps tracked keys (`MAX_TRACKED_IPS`) to prevent memory exhaustion;
///   a locked-out key is never dropped to make room.
/// - Caps wrong-password attempts over all keys together, except for keys
///   that logged in successfully before (see [`KNOWN_CLIENT_RETENTION`]);
///   their own per-key limit still applies.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: HashMap<String, Bucket>,
    /// Times of recent wrong-password attempts from any key.
    recent_failures: VecDeque<Instant>,
    /// Keys with a successful log-in, and when it was.
    known_clients: HashMap<String, Instant>,
}

impl RateLimiter {
    pub fn try_acquire(&mut self, raw_ip: &str, now: Instant) -> bool {
        let key = normalize_client_key(raw_ip);
        self.prune(now);

        if self.recent_failures.len() >= GLOBAL_MAX_FAILURES
            && !self.known_clients.contains_key(&key)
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
            b.inflight += 1;
            b.last_activity = now;
            return true;
        }

        if self.buckets.len() >= MAX_TRACKED_IPS {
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
        self.buckets.insert(
            key,
            Bucket {
                failures: 0,
                inflight: 1,
                locked_until: None,
                last_activity: now,
            },
        );
        true
    }

    pub fn release(&mut self, raw_ip: &str, outcome: AttemptOutcome, now: Instant) {
        let key = normalize_client_key(raw_ip);
        if outcome == AttemptOutcome::BadCredentials {
            self.recent_failures.push_back(now);
            while self.recent_failures.len() > GLOBAL_MAX_FAILURES {
                self.recent_failures.pop_front();
            }
        }
        if outcome == AttemptOutcome::Success {
            if self.known_clients.len() >= MAX_KNOWN_CLIENTS
                && !self.known_clients.contains_key(&key)
            {
                let oldest = self
                    .known_clients
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.known_clients.remove(&k);
                }
            }
            self.known_clients.insert(key.clone(), now);
        }
        if let Some(b) = self.buckets.get_mut(&key) {
            b.inflight = b.inflight.saturating_sub(1);
            b.last_activity = now;
            match outcome {
                AttemptOutcome::Success => {
                    b.failures = 0;
                    b.locked_until = None;
                    if b.inflight == 0 {
                        self.buckets.remove(&key);
                    }
                }
                AttemptOutcome::BadCredentials => {
                    b.failures = b.failures.saturating_add(1);
                    if b.failures >= MAX_FAILURES_PER_WINDOW {
                        b.locked_until = Some(now + LOCKOUT_DURATION);
                    }
                }
                AttemptOutcome::BackendError => {
                    if b.inflight == 0 && b.failures == 0 && b.locked_until.is_none() {
                        self.buckets.remove(&key);
                    }
                }
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        self.buckets.retain(|_, b| {
            b.inflight > 0
                || b.locked_until.is_some_and(|until| now < until)
                || now.saturating_duration_since(b.last_activity) < RETENTION_DURATION
        });
        while self
            .recent_failures
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= GLOBAL_FAILURE_WINDOW)
        {
            self.recent_failures.pop_front();
        }
        self.known_clients
            .retain(|_, at| now.saturating_duration_since(*at) < KNOWN_CLIENT_RETENTION);
    }

    #[cfg(test)]
    fn tracks(&self, raw_ip: &str) -> bool {
        self.buckets.contains_key(&normalize_client_key(raw_ip))
    }
}

/// Buckets IPv6 addresses to `/64` prefix; leaves IPv4 as exact address.
pub fn normalize_client_key(raw_ip: &str) -> String {
    let trimmed = raw_ip.trim().trim_matches(['[', ']']);
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let segs = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            )
        }
        Err(_) => "unknown".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_blocks_parallel_bursts_and_buckets_ipv6_64() {
        let mut rl = RateLimiter::default();
        let now = Instant::now();
        // Two different hosts in the same IPv6 /64 share one bucket
        assert!(rl.try_acquire("2001:db8:1:2::1", now));
        assert!(rl.try_acquire("2001:db8:1:2::2", now));
        // 3rd parallel in-flight attempt is blocked immediately (anti-burst)
        assert!(!rl.try_acquire("2001:db8:1:2::3", now));

        rl.release("2001:db8:1:2::1", AttemptOutcome::BadCredentials, now);
        rl.release("2001:db8:1:2::2", AttemptOutcome::BadCredentials, now);
        for _ in 0..3 {
            assert!(rl.try_acquire("2001:db8:1:2::9", now));
            rl.release("2001:db8:1:2::9", AttemptOutcome::BadCredentials, now);
        }
        // Locked out after 5 failures
        assert!(!rl.try_acquire("2001:db8:1:2::99", now));
        // Unlocks after lockout window
        assert!(rl.try_acquire(
            "2001:db8:1:2::99",
            now + LOCKOUT_DURATION + Duration::from_secs(1)
        ));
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
        assert!(!rl.try_acquire("203.0.113.1", now + GLOBAL_FAILURE_WINDOW / 2));
        // Once the window has moved on, attempts are accepted again.
        let later = now + GLOBAL_FAILURE_WINDOW + Duration::from_secs(1);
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
        assert!(rl.try_acquire(admin, now));
        rl.release(admin, AttemptOutcome::Success, now);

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
            assert!(rl.try_acquire(&ip, at));
            rl.release(&ip, AttemptOutcome::Success, at);
        }
        assert_eq!(rl.known_clients.len(), MAX_KNOWN_CLIENTS);
        assert!(!rl.known_clients.contains_key("192.0.2.0"));
        assert!(rl.known_clients.contains_key("192.0.2.39"));
    }

    #[test]
    fn session_store_enforces_idle_and_absolute_timeouts() {
        let mut store = SessionStore::new(Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        let (cookie, _csrf, _mgmt, _) = store
            .create(
                "sid1".into(),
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
        assert_eq!(exp.as_deref(), Some("sid1"));
    }
}
