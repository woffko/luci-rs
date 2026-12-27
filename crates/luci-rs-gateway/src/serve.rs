//! Connection acceptance and per-connection serving for the gateway listeners.
//!
//! Both the TLS listener and the plain-HTTP listener go through the same loop:
//!
//! - the number of live connections per listener is capped, in total and per
//!   client (an IPv4 address or an IPv6 /64);
//! - a failed `accept()` (for example `EMFILE`) is logged and retried after a
//!   short pause; it never ends the listener;
//! - a connection has to send a first request within a bounded time, HTTP/1
//!   request heads have a read timeout, and HTTP/2 connections are probed with
//!   keep-alive pings, so silent peers cannot hold connection slots;
//! - a request counts as in flight until its response body has ended, and a
//!   connection with requests in flight is closed only when no request or
//!   response body has moved for a bounded time. Frames that carry no body
//!   data (HTTP/2 PING, SETTINGS, WINDOW_UPDATE) do not count as movement;
//! - a request may be answered before its body has arrived. What is left of
//!   the body is read and thrown away for a bounded time, so that the answer
//!   reaches the peer.

use crate::security::{client_key, RequestScheme};
use crate::tls::TlsManager;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{header, Request, Response, Version};
use axum::Router;
use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tower::Service;
use tracing::{debug, warn};

/// Limits applied to every accepted connection of one listener.
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    /// Live connections per listener; further peers wait in the accept queue.
    pub max_connections: usize,
    /// Maximum concurrent live connections from a single client (an IPv4
    /// address or an IPv6 /64).
    pub max_connections_per_ip: usize,
    /// Time allowed for the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// A connection that has not delivered a first request by then is dropped.
    pub first_request_timeout: Duration,
    /// Time allowed for reading one HTTP/1 request head (also bounds how long
    /// an idle keep-alive connection is kept).
    pub header_read_timeout: Duration,
    /// Maximum idle time between requests (catches idle HTTP/2 peers that keep
    /// answering PINGs without issuing requests). A request is over when its
    /// response body has ended.
    pub idle_timeout: Duration,
    /// Maximum time a connection with requests in flight may go without any
    /// request or response body moving (bounds stalled request bodies and
    /// peers that stop reading a response; stays above the 120s exec limit).
    pub active_io_timeout: Duration,
    /// Time an HTTP/1 peer gets to finish sending a body that its request's
    /// handler did not read.
    pub unread_body_timeout: Duration,
    /// Requests one HTTP/2 connection may have in flight at the same time.
    pub h2_max_concurrent_streams: u32,
    /// Interval of HTTP/2 keep-alive pings.
    pub h2_keepalive_interval: Duration,
    /// An HTTP/2 connection whose ping is not answered in this time is closed.
    pub h2_keepalive_timeout: Duration,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_connections: 128,
            max_connections_per_ip: 32,
            tls_handshake_timeout: Duration::from_secs(10),
            first_request_timeout: Duration::from_secs(30),
            header_read_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(60),
            active_io_timeout: Duration::from_secs(150),
            unread_body_timeout: Duration::from_secs(10),
            h2_max_concurrent_streams: 32,
            h2_keepalive_interval: Duration::from_secs(20),
            h2_keepalive_timeout: Duration::from_secs(20),
        }
    }
}

/// Per-client live connection counter with RAII release. The caller passes
/// the key of the client ([`client_key`]), not the raw peer address.
#[derive(Debug, Default)]
struct PerIpLimiter {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct IpPermit {
    limiter: Arc<PerIpLimiter>,
    ip: IpAddr,
}

impl PerIpLimiter {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, cap: usize) -> Option<IpPermit> {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= cap.max(1) {
            return None;
        }
        *entry += 1;
        Some(IpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        let mut map = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Log-in bodies that one connection may have in progress.
const MAX_LOGIN_BODIES_PER_CONN: usize = 2;

/// What the middleware may know and note about the connection of a request.
/// An extension of every request; clones refer to the same connection.
#[derive(Debug, Clone, Default)]
pub struct PeerConn(Arc<PeerConnState>);

#[derive(Debug, Default)]
struct PeerConnState {
    login_bodies: AtomicUsize,
}

impl PeerConn {
    /// A place for one log-in request, or `None` when this connection has too
    /// many in progress. Other connections play no role.
    pub fn login_slot(&self) -> Option<LoginSlot> {
        self.0
            .login_bodies
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_LOGIN_BODIES_PER_CONN).then_some(n + 1)
            })
            .ok()?;
        Some(LoginSlot(self.clone()))
    }
}

/// See [`PeerConn::login_slot`]; dropping it gives the place back.
#[derive(Debug)]
pub struct LoginSlot(PeerConn);

impl Drop for LoginSlot {
    fn drop(&mut self) {
        let PeerConn(state) = &self.0;
        state.login_bodies.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Response data is handed to hyper in pieces of at most this size, so that
/// "the body has ended" stays close to "the peer has received it" even for a
/// response that the handler produced as one large buffer.
const RESPONSE_PIECE_BYTES: usize = 64 * 1024;

/// Read buffer of one HTTP/1 connection, and so the longest request head.
/// hyper's own limit is 408 KiB, which any peer can make it use up, on every
/// connection it may open.
const HTTP1_BUFFER_BYTES: usize = 64 * 1024;

/// After an idle connection was asked to shut down gracefully (HTTP/2 GOAWAY),
/// it gets this long to finish before it is dropped.
const GRACEFUL_CLOSE_WAIT: Duration = Duration::from_secs(5);

/// What the watchdog of one connection looks at.
#[derive(Debug)]
struct ConnActivity {
    origin: Instant,
    /// Requests whose response body has not ended yet.
    in_flight: AtomicUsize,
    /// Start of the last request or end of the last response body.
    last_req_ms: AtomicU64,
    /// Last time a request started, a response head was ready, or a request
    /// or response body frame moved.
    last_progress_ms: AtomicU64,
    saw_request: AtomicBool,
}

impl ConnActivity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            origin: Instant::now(),
            in_flight: AtomicUsize::new(0),
            last_req_ms: AtomicU64::new(0),
            last_progress_ms: AtomicU64::new(0),
            saw_request: AtomicBool::new(false),
        })
    }

    fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    fn progress(&self) {
        self.last_progress_ms
            .store(self.now_ms(), Ordering::Relaxed);
    }
}

/// Counts one request as in flight until it is dropped.
#[derive(Debug)]
struct InFlightGuard {
    activity: Arc<ConnActivity>,
}

impl InFlightGuard {
    fn new(activity: &Arc<ConnActivity>) -> Self {
        activity.saw_request.store(true, Ordering::Relaxed);
        activity.in_flight.fetch_add(1, Ordering::Relaxed);
        let now = activity.now_ms();
        activity.last_req_ms.store(now, Ordering::Relaxed);
        activity.last_progress_ms.store(now, Ordering::Relaxed);
        Self {
            activity: Arc::clone(activity),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.activity.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.activity
            .last_req_ms
            .store(self.activity.now_ms(), Ordering::Relaxed);
    }
}

/// A request or response body that reports every frame that moves through it.
///
/// Around a response body it also owns the request's [`InFlightGuard`], which
/// is released when the body ends, fails or is dropped, and it hands large
/// data frames out in pieces of [`RESPONSE_PIECE_BYTES`].
#[derive(Debug)]
struct TrackedBody<B> {
    inner: B,
    activity: Arc<ConnActivity>,
    guard: Option<InFlightGuard>,
    /// Rest of a data frame that is being handed out in pieces.
    rest: Bytes,
    /// Largest data frame handed out; 0 leaves frames as they are.
    piece: usize,
}

impl<B> HttpBody for TrackedBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if !this.rest.is_empty() {
            let n = this.rest.len().min(this.piece.max(1));
            this.activity.progress();
            return Poll::Ready(Some(Ok(Frame::data(this.rest.split_to(n)))));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.activity.progress();
                match frame.into_data() {
                    Ok(mut data) => {
                        if this.piece > 0 && data.len() > this.piece {
                            this.rest = data.split_off(this.piece);
                        }
                        Poll::Ready(Some(Ok(Frame::data(data))))
                    }
                    Err(other) => Poll::Ready(Some(Ok(other))),
                }
            }
            Poll::Ready(Some(Err(e))) => {
                this.guard = None;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.guard = None;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let inner = self.inner.size_hint();
        let rest = self.rest.len() as u64;
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(rest));
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper.saturating_add(rest));
        }
        hint
    }
}

/// A request body that is read to its end even if the handler does not.
///
/// When a handler answers without reading the body (401, 405, 413), hyper
/// closes an HTTP/1 connection right after the answer. Data that is still on
/// its way then meets a closed socket, the peer gets a reset, and on some
/// systems it loses the answer with it. Reading the rest avoids that and keeps
/// the connection usable. An HTTP/2 answer needs none of this: h2 ends the
/// one stream.
#[derive(Debug)]
struct RequestBody {
    inner: Option<Incoming>,
    /// Time for reading the rest; `None` leaves it to hyper.
    drain: Option<Duration>,
    /// The peer waits for `100 Continue`, which hyper sends as soon as the
    /// body is polled. Until then there is nothing on its way.
    held_back: bool,
}

impl RequestBody {
    fn new(req: Request<Incoming>, unread_body_timeout: Duration) -> Request<Self> {
        let drain = (req.version() < Version::HTTP_2).then_some(unread_body_timeout);
        let held_back = req.headers().contains_key(header::EXPECT);
        req.map(|body| Self {
            inner: Some(body),
            drain,
            held_back,
        })
    }
}

impl HttpBody for RequestBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.held_back = false;
        let Some(body) = self.inner.as_mut() else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(body).poll_frame(cx);
        if matches!(polled, Poll::Ready(None | Some(Err(_)))) {
            self.inner = None;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), HttpBody::size_hint)
    }
}

impl Drop for RequestBody {
    fn drop(&mut self) {
        let (Some(limit), false, false) = (self.drain, self.held_back, self.is_end_stream()) else {
            return;
        };
        let (Some(mut body), Ok(runtime)) =
            (self.inner.take(), tokio::runtime::Handle::try_current())
        else {
            return;
        };
        runtime.spawn(async move {
            let rest = async { while let Some(Ok(_)) = body.frame().await {} };
            let _ = tokio::time::timeout(limit, rest).await;
        });
    }
}

/// Marks every request with its peer and scheme, counts it as in flight until
/// its response body has ended, and reports body movement to the watchdog.
#[derive(Clone)]
struct ActivityService {
    inner: Router,
    peer: SocketAddr,
    scheme: RequestScheme,
    activity: Arc<ConnActivity>,
    conn: PeerConn,
    unread_body_timeout: Duration,
}

impl Service<Request<Incoming>> for ActivityService {
    type Response = Response<TrackedBody<Body>>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // An axum `Router` is always ready.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Incoming>) -> Self::Future {
        let guard = InFlightGuard::new(&self.activity);
        let activity = Arc::clone(&self.activity);
        let mut req = RequestBody::new(req, self.unread_body_timeout).map(|body| TrackedBody {
            inner: body,
            activity: Arc::clone(&activity),
            guard: None,
            rest: Bytes::new(),
            piece: 0,
        });
        req.extensions_mut().insert(ConnectInfo(self.peer));
        req.extensions_mut().insert(self.scheme);
        req.extensions_mut().insert(self.conn.clone());
        let fut = self.inner.call(req);
        Box::pin(async move {
            // If hyper drops this future (the peer went away), the guard goes
            // with it.
            let guard = guard;
            let resp = fut.await?;
            activity.progress();
            Ok(resp.map(|body| TrackedBody {
                inner: body,
                activity,
                guard: Some(guard),
                rest: Bytes::new(),
                piece: RESPONSE_PIECE_BYTES,
            }))
        })
    }
}

const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(100);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(500);

/// Serves `router` on `listener` until the task is cancelled.
///
/// With `tls` set, every connection performs a TLS handshake first and its
/// requests are marked [`RequestScheme::Https`]; otherwise they are marked
/// [`RequestScheme::Http`].
pub async fn serve_listener(
    listener: TcpListener,
    tls: Option<TlsManager>,
    router: Router,
    limits: ConnLimits,
) {
    serve_accept_loop(|| listener.accept(), tls, router, limits).await;
}

/// The accept loop behind [`serve_listener`], with the accept call abstracted
/// so that failures can be exercised in tests.
pub async fn serve_accept_loop<F, Fut>(
    mut accept: F,
    tls: Option<TlsManager>,
    router: Router,
    limits: ConnLimits,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<(TcpStream, SocketAddr)>>,
{
    let scheme = if tls.is_some() {
        RequestScheme::Https
    } else {
        RequestScheme::Http
    };
    let sem = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    let per_ip = Arc::new(PerIpLimiter::default());
    let mut backoff = ACCEPT_BACKOFF_MIN;

    loop {
        // Take a slot first: at the cap, new peers stay in the kernel queue.
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            return;
        };
        let (tcp, peer) = match accept().await {
            Ok(conn) => {
                backoff = ACCEPT_BACKOFF_MIN;
                conn
            }
            Err(e) => {
                drop(permit);
                // Client-side aborts (SYN+RST) are routine and must not throttle
                // subsequent accepts; only sleep on resource-exhaustion errors.
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                        | ErrorKind::WouldBlock
                ) {
                    debug!(?scheme, "transient client abort on accept: {e}");
                    continue;
                }
                warn!(?scheme, "accept failed: {e}; retrying in {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
        };

        let Some(ip_permit) =
            per_ip.try_acquire(client_key(peer.ip()), limits.max_connections_per_ip)
        else {
            debug!(%peer, "per-client connection cap reached; dropping connection");
            drop(tcp);
            drop(permit);
            continue;
        };

        let app = router.clone();
        let acceptor = tls.as_ref().map(TlsManager::acceptor);
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_permit = ip_permit;
            match acceptor {
                Some(acceptor) => {
                    let handshake =
                        tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(tcp));
                    match handshake.await {
                        Ok(Ok(stream)) => {
                            serve_connection(stream, app, peer, scheme, limits).await;
                        }
                        Ok(Err(e)) => debug!(%peer, "TLS handshake failed: {e}"),
                        Err(_) => debug!(%peer, "TLS handshake timed out"),
                    }
                }
                None => serve_connection(tcp, app, peer, scheme, limits).await,
            }
        });
    }
}

async fn serve_connection<I>(
    io: I,
    app: Router,
    peer: SocketAddr,
    scheme: RequestScheme,
    limits: ConnLimits,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let activity = ConnActivity::new();
    let svc = TowerToHyperService::new(ActivityService {
        inner: app,
        peer,
        scheme,
        activity: Arc::clone(&activity),
        conn: PeerConn::default(),
        unread_body_timeout: limits.unread_body_timeout,
    });

    let mut builder = AutoHttpBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .max_buf_size(HTTP1_BUFFER_BYTES)
        .header_read_timeout(limits.header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.h2_max_concurrent_streams.max(1))
        .keep_alive_interval(limits.h2_keepalive_interval)
        .keep_alive_timeout(limits.h2_keepalive_timeout);

    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), svc);
    tokio::pin!(conn);
    let first_request = tokio::time::sleep(limits.first_request_timeout);
    tokio::pin!(first_request);
    let mut waiting_for_first = true;

    let check_period = limits
        .idle_timeout
        .min(limits.active_io_timeout)
        .div_f32(4.0)
        .clamp(Duration::from_millis(50), Duration::from_secs(5));
    let mut watchdog = tokio::time::interval(check_period);
    watchdog.tick().await;
    // Set once the idle connection was asked to shut down gracefully.
    let mut close_by_ms: Option<u64> = None;

    loop {
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(e) = res {
                    debug!(%peer, "connection ended: {e}");
                }
                return;
            }
            () = first_request.as_mut(), if waiting_for_first => {
                waiting_for_first = false;
                if !activity.saw_request.load(Ordering::Relaxed) {
                    debug!(%peer, "closing connection: no request received in time");
                    return;
                }
            }
            _ = watchdog.tick() => {
                let now_ms = activity.now_ms();
                let active = activity.in_flight.load(Ordering::Relaxed);
                if active > 0 {
                    let last = activity.last_progress_ms.load(Ordering::Relaxed);
                    if Duration::from_millis(now_ms.saturating_sub(last)) >= limits.active_io_timeout {
                        debug!(%peer, "closing connection: request or response body stalled");
                        return;
                    }
                } else if let Some(deadline) = close_by_ms {
                    if now_ms >= deadline {
                        debug!(%peer, "closing idle connection that did not shut down");
                        return;
                    }
                } else if activity.saw_request.load(Ordering::Relaxed) {
                    let last = activity.last_req_ms.load(Ordering::Relaxed);
                    if Duration::from_millis(now_ms.saturating_sub(last)) >= limits.idle_timeout {
                        debug!(%peer, "closing idle keep-alive/HTTP2 connection");
                        // HTTP/2 peers get GOAWAY and may finish a request that
                        // is already on its way; HTTP/1 closes at once.
                        conn.as_mut().graceful_shutdown();
                        let wait = GRACEFUL_CLOSE_WAIT.as_millis().min(u64::MAX as u128) as u64;
                        close_by_ms = Some(now_ms.saturating_add(wait));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_in_places_belong_to_one_connection() {
        let (conn, other) = (PeerConn::default(), PeerConn::default());
        let first = conn.login_slot().expect("first");
        let _second = conn.clone().login_slot().expect("second");
        assert!(conn.login_slot().is_none());
        assert!(other.login_slot().is_some());
        drop(first);
        assert!(conn.login_slot().is_some());
    }
}
