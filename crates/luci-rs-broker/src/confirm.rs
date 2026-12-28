//! Broker-held one-time confirmations for high-risk operations.
//!
//! A request that needs the operator's confirmation is answered with status
//! 428 and a `confirm_id`. The identifier is bound to the session and to a
//! digest of the exact request. Only the Trusted Shell can approve it (through
//! a dedicated, CSRF-protected request that the sandbox bridge never issues);
//! the original request is then repeated with the identifier and runs once.
//!
//! Nothing a caller puts into a request can stand in for the approval: the
//! state lives in the broker.

use crate::session::ct_eq;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Lifetime of a pending or approved confirmation.
pub const CONFIRM_TTL: Duration = Duration::from_secs(120);
/// Pending confirmations kept per session; the oldest unapproved is evicted beyond this.
pub const MAX_PENDING_PER_SESSION: usize = 32;
/// Hard cap over all sessions.
const MAX_PENDING_TOTAL: usize = 1024;

#[derive(Debug)]
struct Pending {
    cookie: String,
    digest: [u8; 32],
    created: Instant,
    approved: bool,
}

/// Outcome of presenting (or not presenting) a confirmation for a request.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfirmOutcome {
    /// An approved confirmation for exactly this request was consumed.
    Confirmed,
    /// No usable confirmation: a new pending one was created with this id.
    Required(String),
    /// The presented confirmation was approved for a different request.
    Mismatch,
}

#[derive(Debug, Default)]
pub struct ConfirmStore {
    entries: HashMap<String, Pending>,
}

impl ConfirmStore {
    /// Evaluates a confirm-required request.
    ///
    /// `new_id` supplies a fresh random identifier; it is only called when a
    /// new pending confirmation has to be created.
    pub fn check(
        &mut self,
        cookie: &str,
        digest: [u8; 32],
        presented: Option<&str>,
        now: Instant,
        new_id: impl FnOnce() -> std::io::Result<String>,
    ) -> std::io::Result<ConfirmOutcome> {
        self.prune(now);

        if let Some(id) = presented {
            let owned = self
                .entries
                .get(id)
                .is_some_and(|p| ct_eq(p.cookie.as_bytes(), cookie.as_bytes()));
            if owned {
                // Presenting an identifier always uses it up, whatever the result.
                if let Some(p) = self.entries.remove(id) {
                    if p.approved {
                        return Ok(if ct_eq(&p.digest, &digest) {
                            ConfirmOutcome::Confirmed
                        } else {
                            ConfirmOutcome::Mismatch
                        });
                    }
                }
            }
        }

        // Keep the per-session and the global number of pending entries bounded.
        loop {
            let mine = self
                .entries
                .iter()
                .filter(|(_, p)| p.cookie == cookie)
                .count();
            let over_session = mine >= MAX_PENDING_PER_SESSION;
            let over_total = self.entries.len() >= MAX_PENDING_TOTAL;
            if !over_session && !over_total {
                break;
            }
            // An entry that is not approved goes before one that is. When all
            // sessions together have too many, those with the most give way,
            // and no other loses the question its operator is looking at.
            let mut held: HashMap<&str, usize> = HashMap::new();
            for p in self.entries.values() {
                *held.entry(&p.cookie).or_default() += 1;
            }
            let most = held.values().max().copied();
            let victim = self
                .entries
                .iter()
                .filter(|(_, p)| match over_session {
                    true => p.cookie == cookie,
                    false => held.get(p.cookie.as_str()).copied() == most,
                })
                .min_by_key(|(_, p)| (p.approved, p.created))
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }

        let id = new_id()?;
        self.entries.insert(
            id.clone(),
            Pending {
                cookie: cookie.to_owned(),
                digest,
                created: now,
                approved: false,
            },
        );
        Ok(ConfirmOutcome::Required(id))
    }

    /// Marks a pending confirmation of this session as approved. With
    /// `shown`, the digest of the request that the operator was shown, it has
    /// to be the confirmation of that request.
    pub fn approve(
        &mut self,
        cookie: &str,
        id: &str,
        shown: Option<&[u8; 32]>,
        now: Instant,
    ) -> bool {
        self.prune(now);
        match self.entries.get_mut(id) {
            Some(p)
                if ct_eq(p.cookie.as_bytes(), cookie.as_bytes())
                    && shown.is_none_or(|digest| ct_eq(&p.digest, digest)) =>
            {
                p.approved = true;
                true
            }
            _ => false,
        }
    }

    /// Drops every confirmation of a session (logout, expiry).
    pub fn drop_session(&mut self, cookie: &str) {
        self.entries.retain(|_, p| p.cookie != cookie);
    }

    /// Sessions that currently have confirmations.
    pub fn session_cookies(&self) -> Vec<String> {
        self.entries.values().map(|p| p.cookie.clone()).collect()
    }

    /// Keeps only the confirmations whose session `is_live` accepts.
    pub fn retain_sessions(&mut self, is_live: impl Fn(&str) -> bool) {
        self.entries.retain(|_, p| is_live(&p.cookie));
    }

    pub fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, p| now.saturating_duration_since(p.created) < CONFIRM_TTL);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Digest of the canonical form of a request description.
///
/// Object keys are emitted in sorted order, so the digest does not depend on
/// the order in which a client serialized them.
pub fn request_digest(description: &Value) -> [u8; 32] {
    let mut canonical = String::new();
    write_canonical(description, &mut canonical);
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                if let Some(child) = map.get(*k) {
                    write_canonical(child, out);
                }
            }
            out.push('}');
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, child) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(child, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ids() -> impl FnMut() -> std::io::Result<String> {
        let mut n = 0u32;
        move || {
            n += 1;
            Ok(format!("id-{n}"))
        }
    }

    #[test]
    fn confirmation_must_be_approved_and_is_single_use() {
        let mut store = ConfirmStore::default();
        let mut next = ids();
        let now = Instant::now();
        let d = request_digest(&json!(["rpc", "app", "system", "reboot", {}]));

        let ConfirmOutcome::Required(id) = store.check("c1", d, None, now, &mut next).unwrap()
        else {
            panic!("expected a pending confirmation");
        };

        // Presenting an unapproved id does not confirm; it yields a fresh one.
        let ConfirmOutcome::Required(id2) =
            store.check("c1", d, Some(&id), now, &mut next).unwrap()
        else {
            panic!("unapproved id must not confirm");
        };
        assert_ne!(id, id2);
        assert!(!store.approve("c1", &id, None, now), "a used id is gone");

        // Another session cannot approve or use it.
        assert!(!store.approve("c2", &id2, None, now));
        assert!(store.approve("c1", &id2, None, now));
        assert!(matches!(
            store.check("c2", d, Some(&id2), now, &mut next).unwrap(),
            ConfirmOutcome::Required(_)
        ));

        assert_eq!(
            store.check("c1", d, Some(&id2), now, &mut next).unwrap(),
            ConfirmOutcome::Confirmed
        );
        // Replay: the id was consumed.
        assert!(matches!(
            store.check("c1", d, Some(&id2), now, &mut next).unwrap(),
            ConfirmOutcome::Required(_)
        ));
    }

    #[test]
    fn approval_is_bound_to_the_exact_request_and_expires() {
        let mut store = ConfirmStore::default();
        let mut next = ids();
        let now = Instant::now();
        let d1 = request_digest(&json!(["rpc", "app", "uci", "set", {"config": "rpcd"}]));
        let d2 = request_digest(&json!(["rpc", "app", "system", "reboot", {}]));

        let ConfirmOutcome::Required(id) = store.check("c1", d1, None, now, &mut next).unwrap()
        else {
            panic!();
        };
        assert!(store.approve("c1", &id, None, now));
        assert_eq!(
            store.check("c1", d2, Some(&id), now, &mut next).unwrap(),
            ConfirmOutcome::Mismatch
        );
        // The mismatching use consumed it.
        assert!(matches!(
            store.check("c1", d1, Some(&id), now, &mut next).unwrap(),
            ConfirmOutcome::Required(_)
        ));

        let ConfirmOutcome::Required(id) = store.check("c1", d1, None, now, &mut next).unwrap()
        else {
            panic!();
        };
        assert!(store.approve("c1", &id, None, now));
        let later = now + CONFIRM_TTL + Duration::from_secs(1);
        assert!(matches!(
            store.check("c1", d1, Some(&id), later, &mut next).unwrap(),
            ConfirmOutcome::Required(_)
        ));
    }

    /// One account with many sessions could push the open question of every
    /// other operator out.
    #[test]
    fn sessions_with_many_questions_give_way_to_one_with_few() {
        let mut store = ConfirmStore::default();
        let mut next = ids();
        let now = Instant::now();
        let d = request_digest(&json!(["x"]));
        let ConfirmOutcome::Required(mine) = store.check("admin", d, None, now, &mut next).unwrap()
        else {
            panic!();
        };
        for i in 0..2 * MAX_PENDING_TOTAL {
            let other = format!("other-{}", i % 64);
            let later = now + Duration::from_millis(1 + i as u64);
            let _ = store.check(&other, d, None, later, &mut next).unwrap();
        }
        assert_eq!(store.len(), MAX_PENDING_TOTAL);
        assert!(store.approve("admin", &mine, None, now));
    }

    #[test]
    fn pending_entries_are_bounded_per_session() {
        let mut store = ConfirmStore::default();
        let mut next = ids();
        let now = Instant::now();
        let d = request_digest(&json!(["x"]));
        for i in 0..(MAX_PENDING_PER_SESSION as u64 + 5) {
            let _ = store
                .check("c1", d, None, now + Duration::from_millis(i), &mut next)
                .unwrap();
        }
        assert_eq!(store.len(), MAX_PENDING_PER_SESSION);
        let _ = store.check("c2", d, None, now, &mut next).unwrap();
        assert_eq!(store.len(), MAX_PENDING_PER_SESSION + 1);
        store.drop_session("c1");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn digest_ignores_object_key_order_but_not_values() {
        let a: Value = serde_json::from_str(r#"{"b": [1, {"y": 2, "x": 1}], "a": "s"}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a": "s", "b": [1, {"x": 1, "y": 2}]}"#).unwrap();
        let c: Value = serde_json::from_str(r#"{"a": "s", "b": [1, {"x": 1, "y": 3}]}"#).unwrap();
        assert_eq!(request_digest(&a), request_digest(&b));
        assert_ne!(request_digest(&a), request_digest(&c));
        // No ambiguity between a string and the same text as structure.
        assert_ne!(
            request_digest(&json!(["a", "b"])),
            request_digest(&json!(["a\",\"b"]))
        );
    }
}
