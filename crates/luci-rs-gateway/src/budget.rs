//! Memory budget for buffered request bodies.
//!
//! Only requests with a proven session get here (see [`crate::gate`]), so the
//! shares are counted per session, and neither an address nor a network plays
//! a role. The charge of a request follows what is known about its body:
//!
//! - while the body arrives: its declared `Content-Length`, or the largest
//!   body allowed when no length was declared;
//! - from then until the handler has answered: [`json_cost`] of the text that
//!   did arrive. That can be much less (a small body of unknown length) or
//!   much more (a document of many tiny elements).

use crate::gate::SessionKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Charge per body byte: the received text, the strings of the parsed
/// document and the request line for the broker.
pub const BODY_COST_FACTOR: usize = 5;

/// Heap taken by a JSON object with one entry, by an array with one element,
/// and by every further element. Measured with `serde_json` on a 64-bit
/// target, allocator overhead included; a 32-bit target needs less.
const OBJECT_COST: usize = 704;
const ARRAY_COST: usize = 160;
const ELEMENT_COST: usize = 128;

/// Limits of the request-body budget.
#[derive(Debug, Clone, Copy)]
pub struct BodyBudgetConfig {
    /// Charge that all requests together may hold.
    pub global_cost: usize,
    /// Charge that the requests of one session may hold.
    pub per_session_cost: usize,
    /// Largest JSON body. Stock LuCI takes 64 KiB (`uhttpd-mod-ubus`) or
    /// 100 KiB (its CGI fallback) per request, and one call to the broker may
    /// have 256 KiB; files go through the upload route.
    pub max_body_bytes: usize,
    /// Largest body of the log-in form. The broker takes a name of 64 and a
    /// password of 1024 bytes, 6.6 KiB when every character is escaped.
    pub max_login_body_bytes: usize,
    /// Time allowed for receiving one body.
    pub read_deadline: Duration,
}

impl Default for BodyBudgetConfig {
    fn default() -> Self {
        Self {
            global_cost: 24 * 1024 * 1024,
            per_session_cost: 4 * 1024 * 1024,
            max_body_bytes: 512 * 1024,
            max_login_body_bytes: 8 * 1024,
            read_deadline: Duration::from_secs(30),
        }
    }
}

/// Upper estimate of the memory a JSON text takes while its request is
/// handled.
///
/// The text alone says little: `{"":0},` is 7 bytes long and takes 100 times
/// as much when parsed, while a file of 200 KiB in one string takes little
/// more than its copies. So the brackets and commas outside strings are
/// charged as well.
pub fn json_cost(text: &[u8]) -> usize {
    let mut cost = text.len().saturating_mul(BODY_COST_FACTOR);
    let mut in_string = false;
    let mut escaped = false;
    for &byte in text {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        let extra = match byte {
            b'"' => {
                in_string = true;
                0
            }
            b'{' => OBJECT_COST,
            b'[' => ARRAY_COST,
            b',' => ELEMENT_COST,
            _ => 0,
        };
        cost = cost.saturating_add(extra);
    }
    cost
}

#[derive(Debug, Default)]
struct BudgetUse {
    total: usize,
    per_session: HashMap<SessionKey, usize>,
}

/// Shared accounting of the request-body budget.
#[derive(Debug)]
pub struct BodyBudget {
    cfg: BodyBudgetConfig,
    used: Mutex<BudgetUse>,
}

/// The charge of one request; dropping it returns the charge.
#[derive(Debug)]
pub struct BudgetPermit {
    budget: Arc<BodyBudget>,
    session: SessionKey,
    cost: usize,
}

impl BodyBudget {
    pub fn new(cfg: BodyBudgetConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            used: Mutex::new(BudgetUse::default()),
        })
    }

    pub fn config(&self) -> &BodyBudgetConfig {
        &self.cfg
    }

    /// Charge currently held by all requests.
    pub fn in_use(&self) -> usize {
        self.lock().total
    }

    fn lock(&self) -> MutexGuard<'_, BudgetUse> {
        self.used.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserves room for a body of `body_bytes` of `session`, or returns
    /// `None` when the session's share or the whole budget cannot cover it.
    pub fn try_reserve(
        self: &Arc<Self>,
        session: SessionKey,
        body_bytes: usize,
    ) -> Option<BudgetPermit> {
        let mut permit = BudgetPermit {
            budget: Arc::clone(self),
            session,
            cost: 0,
        };
        permit
            .settle(body_bytes.saturating_mul(BODY_COST_FACTOR))
            .then_some(permit)
    }
}

impl BudgetPermit {
    /// Changes the charge to `cost`. A lower charge always succeeds. A higher
    /// one fails, and leaves the charge as it was, when the session's share or
    /// the whole budget cannot cover it.
    #[must_use]
    pub fn settle(&mut self, cost: usize) -> bool {
        let mut used = self.budget.lock();
        let of_session = used.per_session.get(&self.session).copied().unwrap_or(0);
        let total = used.total.saturating_sub(self.cost).saturating_add(cost);
        let share = of_session.saturating_sub(self.cost).saturating_add(cost);
        let cfg = &self.budget.cfg;
        if cost > self.cost && (total > cfg.global_cost || share > cfg.per_session_cost) {
            return false;
        }
        used.total = total;
        if share == 0 {
            used.per_session.remove(&self.session);
        } else {
            used.per_session.insert(self.session, share);
        }
        self.cost = cost;
        true
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        let _ = self.settle(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SessionKey = [1; 32];
    const B: SessionKey = [2; 32];
    const C: SessionKey = [3; 32];

    fn budget() -> Arc<BodyBudget> {
        BodyBudget::new(BodyBudgetConfig {
            global_cost: 100 * BODY_COST_FACTOR,
            per_session_cost: 60 * BODY_COST_FACTOR,
            ..BodyBudgetConfig::default()
        })
    }

    #[test]
    fn reservations_are_capped_per_session_and_in_total_and_returned_on_drop() {
        let budget = budget();
        let a1 = budget.try_reserve(A, 40).expect("fits");
        assert!(budget.try_reserve(A, 30).is_none(), "session share is 60");
        let a2 = budget.try_reserve(A, 20).expect("fills the session share");
        let b1 = budget.try_reserve(B, 40).expect("another session");
        assert!(budget.try_reserve(C, 1).is_none(), "whole budget is used");
        assert_eq!(budget.in_use(), 100 * BODY_COST_FACTOR);

        drop(a1);
        assert!(budget.try_reserve(C, 40).is_some());
        drop(a2);
        drop(b1);
        assert_eq!(budget.in_use(), 0);
        assert!(budget.lock().per_session.is_empty());
        // An empty body costs nothing and leaves no entry behind.
        let zero = budget.try_reserve(A, 0).expect("free");
        assert!(budget.lock().per_session.is_empty());
        drop(zero);
    }

    #[test]
    fn a_charge_can_shrink_at_any_time_and_grow_as_far_as_there_is_room() {
        let budget = budget();
        let mut a = budget.try_reserve(A, 60).expect("fits");
        assert!(budget.try_reserve(A, 1).is_none());
        assert!(a.settle(50));
        assert_eq!(budget.in_use(), 50);
        let b = budget.try_reserve(A, 50).expect("the rest came back");
        assert_eq!(budget.in_use(), 300);
        assert!(!a.settle(51), "the share is used up");
        assert_eq!(budget.in_use(), 300, "a refused change changes nothing");
        drop(b);
        assert!(a.settle(300));
        assert!(!a.settle(301), "never above the share");
        drop(a);
        assert_eq!(budget.in_use(), 0);
        assert!(budget.lock().per_session.is_empty());
    }

    #[test]
    fn json_is_charged_by_its_structure_and_strings_by_their_length() {
        let text = br#"{"object":"a","params":{"x":["a,{[\\\"",1]}}"#;
        assert_eq!(
            json_cost(text),
            text.len() * BODY_COST_FACTOR + 2 * OBJECT_COST + ARRAY_COST + 2 * ELEMENT_COST
        );
        // What a string holds is not structure, escaped quotes included.
        let file = "0.0.0.0 \"a\",{b}\n".repeat(1000);
        let body = serde_json::json!({ "data": file }).to_string();
        assert_eq!(
            json_cost(body.as_bytes()),
            body.len() * BODY_COST_FACTOR + OBJECT_COST
        );
        let bomb = r#"{"":0},"#.repeat(1000);
        assert!(json_cost(bomb.as_bytes()) > 100 * bomb.len());
    }
}
