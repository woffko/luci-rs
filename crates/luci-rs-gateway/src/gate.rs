//! Admission of request bodies.
//!
//! Every handler checks the session through the broker, but the framework
//! hands it a parsed body first. Reading and parsing the body of somebody who
//! has no session is what an attacker needs: it takes memory and time before
//! anybody says no. So the middleware in this module goes first:
//!
//! 1. No byte of a body is read, charged or parsed unless the broker has
//!    confirmed, within the last [`PROOF_TTL`], that the cookie names a live
//!    session and that the CSRF token is the token of that session. A cookie
//!    and a token that merely are there prove nothing.
//! 2. The one route that needs a body without a session is the log-in form.
//!    Its bodies are small and limited per connection. They share nothing, so
//!    traffic on other connections cannot keep an operator from logging in.
//! 3. The bodies of one session take at most its share of the budget
//!    ([`crate::budget`]).
//!
//! The gate only decides whether a body is read. The handlers keep their own
//! checks and the broker still authorises every call. A session can end
//! without the gateway's knowledge: it expires, or another session revokes
//! it. Bodies that come with its cookie are then still read until the broker
//! has refused the first of these calls, or for the rest of [`PROOF_TTL`].

use crate::broker_client::BrokerClient;
use crate::budget::{json_cost, BodyBudget};
use crate::routes::{api_error, broker_json_response, extract_csrf, AppState};
use crate::security::{
    ct_eq, extract_session_cookie, sha256_bytes, validate_same_origin, RequestScheme,
};
use crate::serve::PeerConn;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use bytes::Bytes;
use hyper::body::Body as _;
use luci_rs_broker::protocol::BrokerRequest;
use luci_rs_broker::session::MAX_SESSIONS;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::time::Instant;

/// How long one confirmation of the broker is good for.
pub const PROOF_TTL: Duration = Duration::from_secs(60);

/// Time the broker has for a confirmation. The body waits meanwhile, partly
/// in the buffers of the connection.
const PROOF_TIMEOUT: Duration = Duration::from_secs(10);

/// Room for every session of the broker and as many that ended lately.
pub(crate) const MAX_PROOFS: usize = 2 * MAX_SESSIONS;

/// SHA-256 of a session cookie.
pub type SessionKey = [u8; 32];

#[derive(Debug, Clone, Copy)]
struct Proof {
    /// SHA-256 of the session's CSRF token.
    csrf: [u8; 32],
    until: Instant,
}

/// Sessions that the broker has confirmed lately.
///
/// Holds hashes only. Entries come from answers of the broker, never from a
/// request alone, so made-up cookies cannot fill it.
#[derive(Debug, Default)]
pub struct SessionProofs(Mutex<HashMap<SessionKey, Proof>>);

impl SessionProofs {
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionKey, Proof>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records what the broker said: `cookie` is a live session and `csrf` is
    /// its token.
    pub fn learn(&self, cookie: &str, csrf: &str) {
        let now = Instant::now();
        let key = sha256_bytes(cookie.as_bytes());
        let mut proofs = self.lock();
        proofs.retain(|_, p| p.until > now);
        if proofs.len() >= MAX_PROOFS && !proofs.contains_key(&key) {
            // Without an entry the session is asked for each time.
            return;
        }
        proofs.insert(
            key,
            Proof {
                csrf: sha256_bytes(csrf.as_bytes()),
                until: now + PROOF_TTL,
            },
        );
    }

    /// The session has ended.
    pub fn forget(&self, cookie: &str) {
        self.forget_key(&sha256_bytes(cookie.as_bytes()));
    }

    fn forget_key(&self, key: &SessionKey) {
        self.lock().remove(key);
    }

    /// `true` when the broker has confirmed this pair lately. `false` only
    /// means that it has to be asked.
    fn confirms(&self, key: &SessionKey, csrf: &[u8; 32]) -> bool {
        self.lock()
            .get(key)
            .is_some_and(|p| p.until > Instant::now() && ct_eq(&p.csrf, csrf))
    }

    /// `true` when the broker has lately confirmed that `cookie` is a live
    /// session.
    fn knows(&self, cookie: &str) -> bool {
        self.lock()
            .get(&sha256_bytes(cookie.as_bytes()))
            .is_some_and(|p| p.until > Instant::now())
    }
}

/// Notes a connection as one of a session, so that it keeps its place when
/// the listener is full. A request with the cookie of a session that is
/// remembered is enough; without one the connection waits for a handler or
/// the gate to ask the broker.
pub(crate) fn note_session(proofs: &SessionProofs, req: &Request) {
    let Some(conn) = req.extensions().get::<PeerConn>() else {
        return;
    };
    if !conn.is_proven() && extract_session_cookie(req.headers()).is_some_and(|c| proofs.knows(&c))
    {
        conn.set_proven();
    }
}

/// State of the middleware in this module.
#[derive(Debug)]
pub struct Gate<B: BrokerClient> {
    pub state: Arc<AppState<B>>,
    pub budget: Arc<BodyBudget>,
}

impl<B: BrokerClient> Clone for Gate<B> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            budget: Arc::clone(&self.budget),
        }
    }
}

fn busy(msg: &str) -> Response {
    let mut resp = api_error(StatusCode::SERVICE_UNAVAILABLE, msg);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

/// Checks origin, cookie and CSRF token of a request, in the order in which
/// the handlers do. Every "no" about a session comes from the broker itself,
/// not from what is remembered of it.
///
/// Takes the head only: a request with its body is not `Sync` and could not
/// be held across the question to the broker.
async fn prove<B: BrokerClient>(state: &AppState<B>, req: &Parts) -> Result<SessionKey, Response> {
    let key = check_session(state, req).await?;
    if let Some(conn) = req.extensions.get::<PeerConn>() {
        conn.set_proven();
    }
    Ok(key)
}

async fn check_session<B: BrokerClient>(
    state: &AppState<B>,
    req: &Parts,
) -> Result<SessionKey, Response> {
    let scheme = req
        .extensions
        .get::<RequestScheme>()
        .copied()
        .unwrap_or(RequestScheme::Https);
    let hosts = &state.config.allowed_hosts;
    if !validate_same_origin(&req.headers, &req.uri, scheme, hosts, false) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "cross-origin request blocked",
        ));
    }
    let (Some(cookie), Some(csrf)) = (
        extract_session_cookie(&req.headers),
        extract_csrf(&req.headers),
    ) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "missing session or CSRF token",
        ));
    };
    let key = sha256_bytes(cookie.as_bytes());
    let token = sha256_bytes(csrf.as_bytes());
    if state.proofs.confirms(&key, &token) {
        return Ok(key);
    }

    let question = state.broker.send(BrokerRequest::SessionInfo {
        cookie: cookie.clone(),
        touch: false,
    });
    let info = match tokio::time::timeout(PROOF_TIMEOUT, question).await {
        Ok(Ok(info)) => info,
        Ok(Err(e)) => return Err(api_error(StatusCode::BAD_GATEWAY, e.to_string())),
        Err(_) => return Err(busy("the session could not be checked in time")),
    };
    if !info.ok {
        state.proofs.forget_key(&key);
        return Err(broker_json_response(info));
    }
    let Some(expected) = csrf_of(info.result.as_ref()) else {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "malformed broker session answer",
        ));
    };
    state.proofs.learn(&cookie, expected);
    if !ct_eq(&sha256_bytes(expected.as_bytes()), &token) {
        return Err(api_error(StatusCode::FORBIDDEN, "invalid CSRF token"));
    }
    Ok(key)
}

/// The CSRF token in the broker's answer to a log-in or a session question.
pub(crate) fn csrf_of(result: Option<&Value>) -> Option<&str> {
    result?
        .get("csrf")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
}

/// Runs the handler of a proven request. After a 401 the proof is void: the
/// broker no longer knows the session. (It also answers 401 to a wrong
/// password at `/api/auth/verify`; then the next request just asks again.)
async fn run_proven<B: BrokerClient>(
    state: &AppState<B>,
    session: &SessionKey,
    req: Request,
    next: Next,
) -> Response {
    let resp = next.run(req).await;
    if resp.status() == StatusCode::UNAUTHORIZED {
        state.proofs.forget_key(session);
    }
    resp
}

/// Refuses a declared length above `limit`. Without a declaration the result
/// is `limit`: the body may turn out as large as that.
fn expected_length(headers: &HeaderMap, limit: usize) -> Result<usize, Response> {
    let Some(value) = headers.get(header::CONTENT_LENGTH) else {
        return Ok(limit);
    };
    let declared = value
        .to_str()
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    match declared {
        None => Err(api_error(StatusCode::BAD_REQUEST, "invalid Content-Length")),
        Some(n) if n > limit as u64 => Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        )),
        Some(n) => Ok(n as usize),
    }
}

async fn read_body(body: Body, limit: usize, deadline: Duration) -> Result<Bytes, Response> {
    match tokio::time::timeout(deadline, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(e)) => {
            let too_large = std::error::Error::source(&e)
                .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
            Err(if too_large {
                api_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
            } else {
                api_error(StatusCode::BAD_REQUEST, "request body could not be read")
            })
        }
        Err(_) => Err(api_error(
            StatusCode::REQUEST_TIMEOUT,
            "request body not received in time",
        )),
    }
}

/// The routes that only read and need a session: there is no body to protect,
/// and their handlers ask the broker themselves. They answer with success only
/// to a live session, so the connection is then noted as one of a session.
pub async fn session_read(req: Request, next: Next) -> Response {
    let conn = req.extensions().get::<PeerConn>().cloned();
    let resp = next.run(req).await;
    let status = resp.status();
    if status.is_success() || status == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(conn) = conn {
            conn.set_proven();
        }
    }
    resp
}

/// The JSON routes that need a session: proves it, reads the body under the
/// budget and hands the handler a buffered copy.
pub async fn session_body<B: BrokerClient>(
    State(gate): State<Gate<B>>,
    req: Request,
    next: Next,
) -> Response {
    // Some of these routes can also be read, and a method that a route does
    // not have gets its 405; neither looks at a body.
    if req.method() != Method::POST {
        return session_read(req, next).await;
    }
    let (parts, body) = req.into_parts();
    let session = match prove(&gate.state, &parts).await {
        Ok(key) => key,
        Err(resp) => return resp,
    };
    if body.is_end_stream() {
        let req = Request::from_parts(parts, body);
        return run_proven(&gate.state, &session, req, next).await;
    }

    let cfg = *gate.budget.config();
    let expected = match expected_length(&parts.headers, cfg.max_body_bytes) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let Some(mut permit) = gate.budget.try_reserve(session, expected) else {
        return busy("too many requests in progress; try again");
    };
    let bytes = match read_body(body, cfg.max_body_bytes, cfg.read_deadline).await {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };
    let cost = json_cost(&bytes);
    if cost > cfg.per_session_cost {
        // Would not fit into an empty budget either, so not a 503.
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body has too many elements",
        );
    }
    if !permit.settle(cost) {
        return busy("too many requests in progress; try again");
    }
    // The handler keeps the parsed body until it has answered.
    let req = Request::from_parts(parts, Body::from(bytes));
    let resp = run_proven(&gate.state, &session, req, next).await;
    drop(permit);
    resp
}

/// The upload route: its body is streamed to the broker and not buffered, but
/// the form around the file is parsed here, so the session comes first.
pub async fn session_stream<B: BrokerClient>(
    State(gate): State<Gate<B>>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::POST {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let session = match prove(&gate.state, &parts).await {
        Ok(key) => key,
        Err(resp) => return resp,
    };
    let req = Request::from_parts(parts, body);
    run_proven(&gate.state, &session, req, next).await
}

/// `POST /api/auth/login`, the only route that reads a body of somebody who
/// has no session.
pub async fn login_body<B: BrokerClient>(
    State(gate): State<Gate<B>>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::POST || req.body().is_end_stream() {
        return next.run(req).await;
    }
    let cfg = *gate.budget.config();
    let (parts, body) = req.into_parts();
    if let Err(resp) = expected_length(&parts.headers, cfg.max_login_body_bytes) {
        return resp;
    }
    let conn = parts
        .extensions
        .get::<PeerConn>()
        .cloned()
        .unwrap_or_default();
    let Some(slot) = conn.login_slot() else {
        return busy("too many log-in requests on this connection");
    };
    let bytes = match read_body(body, cfg.max_login_body_bytes, cfg.read_deadline).await {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };
    let resp = session_read(Request::from_parts(parts, Body::from(bytes)), next).await;
    drop(slot);
    resp
}
