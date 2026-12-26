//! Server-side session table (broker-owned: `rpcd_sid` never leaves broker)
//! and concurrency-safe login/verify rate limiter with IPv6 `/64` bucketing.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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

/// Login & password-verify rate limiter:
/// - Tracks in-flight concurrent attempts per key (prevents parallel burst bypass).
/// - Buckets IPv6 addresses to `/64` (prevents SLAAC `/128` rotation bypass).
/// - Strictly caps tracked keys (`MAX_TRACKED_IPS`) to prevent memory exhaustion.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    pub fn try_acquire(&mut self, raw_ip: &str, now: Instant) -> bool {
        let key = normalize_client_key(raw_ip);
        self.prune(now);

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
            if let Some(oldest) = self
                .buckets
                .iter()
                .filter(|(_, b)| b.inflight == 0)
                .min_by_key(|(_, b)| b.last_activity)
                .map(|(k, _)| k.clone())
            {
                self.buckets.remove(&oldest);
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

    pub fn release(&mut self, raw_ip: &str, succeeded: bool, now: Instant) {
        let key = normalize_client_key(raw_ip);
        if let Some(b) = self.buckets.get_mut(&key) {
            b.inflight = b.inflight.saturating_sub(1);
            b.last_activity = now;
            if succeeded {
                b.failures = 0;
                b.locked_until = None;
                if b.inflight == 0 {
                    self.buckets.remove(&key);
                }
            } else {
                b.failures = b.failures.saturating_add(1);
                if b.failures >= MAX_FAILURES_PER_WINDOW {
                    b.locked_until = Some(now + LOCKOUT_DURATION);
                }
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        self.buckets.retain(|_, b| {
            b.inflight > 0 || now.saturating_duration_since(b.last_activity) < RETENTION_DURATION
        });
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

        rl.release("2001:db8:1:2::1", false, now);
        rl.release("2001:db8:1:2::2", false, now);
        for _ in 0..3 {
            assert!(rl.try_acquire("2001:db8:1:2::9", now));
            rl.release("2001:db8:1:2::9", false, now);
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
