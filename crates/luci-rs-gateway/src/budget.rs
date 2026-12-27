//! Memory budget for buffered request bodies.
//!
//! Every JSON handler reads its whole body before it can check the session,
//! so an unauthenticated peer could otherwise park one body per HTTP/2 stream
//! on every connection it is allowed to open. The middleware in this module
//! reads the body itself, before the handler runs, and charges it to a budget
//! that is shared by all requests and capped per client:
//!
//! - a body larger than the limit of its route is refused (413);
//! - the declared `Content-Length` (or, without one, the limit of the route)
//!   is reserved before the first body byte is read; when the budget cannot
//!   cover it the request is refused (503) and nothing is read;
//! - the body has to arrive within a deadline (408);
//! - the reservation is held until the handler has answered, because the
//!   handler keeps the parsed body for that long.

use crate::security::client_key;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hyper::body::Body as _;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A parsed JSON document takes more memory than its text (a number that is
/// two characters long becomes a 32-byte value), so the budget charges every
/// body byte several times.
pub const BODY_COST_FACTOR: usize = 4;

/// Limits of the request-body budget.
#[derive(Debug, Clone, Copy)]
pub struct BodyBudgetConfig {
    /// Charge that all requests together may hold.
    pub global_cost: usize,
    /// Charge that the requests of one client may hold.
    pub per_client_cost: usize,
    /// Largest body of an ordinary route.
    pub max_body_bytes: usize,
    /// Largest body of the `/api/auth/*` routes, which are reachable without
    /// a session.
    pub max_auth_body_bytes: usize,
    /// Time allowed for receiving one body.
    pub read_deadline: Duration,
}

impl Default for BodyBudgetConfig {
    fn default() -> Self {
        Self {
            global_cost: 24 * 1024 * 1024,
            per_client_cost: 12 * 1024 * 1024,
            max_body_bytes: 2 * 1024 * 1024,
            max_auth_body_bytes: 16 * 1024,
            read_deadline: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Default)]
struct BudgetUse {
    total: usize,
    per_client: HashMap<IpAddr, usize>,
}

/// Shared accounting of the request-body budget.
#[derive(Debug)]
pub struct BodyBudget {
    cfg: BodyBudgetConfig,
    used: Mutex<BudgetUse>,
}

/// A reservation; dropping it returns the charge.
#[derive(Debug)]
pub struct BudgetPermit {
    budget: Arc<BodyBudget>,
    client: IpAddr,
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
        self.used.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    /// Reserves room for a body of `body_bytes` from `client`, or returns
    /// `None` when the client's share or the whole budget cannot cover it.
    pub fn try_reserve(
        self: &Arc<Self>,
        client: IpAddr,
        body_bytes: usize,
    ) -> Option<BudgetPermit> {
        let cost = body_bytes.saturating_mul(BODY_COST_FACTOR);
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let client_used = used.per_client.get(&client).copied().unwrap_or(0);
        if used.total.saturating_add(cost) > self.cfg.global_cost
            || client_used.saturating_add(cost) > self.cfg.per_client_cost
        {
            return None;
        }
        used.total += cost;
        if cost > 0 {
            used.per_client.insert(client, client_used + cost);
        }
        Some(BudgetPermit {
            budget: Arc::clone(self),
            client,
            cost,
        })
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap_or_else(|e| e.into_inner());
        used.total = used.total.saturating_sub(self.cost);
        if let Some(n) = used.per_client.get_mut(&self.client) {
            *n = n.saturating_sub(self.cost);
            if *n == 0 {
                used.per_client.remove(&self.client);
            }
        }
    }
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, Json(json!({"ok": false, "error": msg}))).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Reads the request body under the budget and hands the handler a buffered
/// copy. Requests without a body pass through untouched.
pub async fn body_budget_middleware(
    State(budget): State<Arc<BodyBudget>>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        || req.body().is_end_stream()
    {
        return next.run(req).await;
    }

    let cfg = *budget.config();
    let limit = if req.uri().path().starts_with("/api/auth/") {
        cfg.max_auth_body_bytes
    } else {
        cfg.max_body_bytes
    };
    let declared = match req.headers().get(header::CONTENT_LENGTH) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
            Some(n) => Some(n),
            None => return refuse(StatusCode::BAD_REQUEST, "invalid Content-Length"),
        },
    };
    if declared.is_some_and(|n| n > limit as u64) {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }
    let reserve = declared.map_or(limit, |n| n as usize);
    let client = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED), |ci| {
            client_key(ci.0.ip())
        });
    let Some(permit) = budget.try_reserve(client, reserve) else {
        let mut resp = refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many requests in progress; try again",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return resp;
    };

    let (parts, body) = req.into_parts();
    let bytes =
        match tokio::time::timeout(cfg.read_deadline, axum::body::to_bytes(body, limit)).await {
            Err(_) => {
                return refuse(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body not received in time",
                )
            }
            Ok(Err(e)) => {
                let too_large = std::error::Error::source(&e)
                    .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
                return if too_large {
                    refuse(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
                } else {
                    refuse(StatusCode::BAD_REQUEST, "request body could not be read")
                };
            }
            Ok(Ok(bytes)) => bytes,
        };

    let resp = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    drop(permit);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_are_capped_per_client_and_in_total_and_returned_on_drop() {
        let budget = BodyBudget::new(BodyBudgetConfig {
            global_cost: 100 * BODY_COST_FACTOR,
            per_client_cost: 60 * BODY_COST_FACTOR,
            ..BodyBudgetConfig::default()
        });
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let c: IpAddr = "192.0.2.3".parse().unwrap();

        let a1 = budget.try_reserve(a, 40).expect("fits");
        assert!(budget.try_reserve(a, 30).is_none(), "client share is 60");
        let a2 = budget.try_reserve(a, 20).expect("fills the client share");
        let b1 = budget.try_reserve(b, 40).expect("another client");
        assert!(budget.try_reserve(c, 1).is_none(), "whole budget is used");
        assert_eq!(budget.in_use(), 100 * BODY_COST_FACTOR);

        drop(a1);
        assert!(budget.try_reserve(c, 40).is_some());
        drop(a2);
        drop(b1);
        assert_eq!(budget.in_use(), 0);
        assert!(budget.used.lock().unwrap().per_client.is_empty());
        // An empty body costs nothing and leaves no entry behind.
        let zero = budget.try_reserve(a, 0).expect("free");
        assert!(budget.used.lock().unwrap().per_client.is_empty());
        drop(zero);
    }
}
