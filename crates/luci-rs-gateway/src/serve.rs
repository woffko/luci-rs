//! Connection acceptance and per-connection serving for the gateway listeners.
//!
//! Both the TLS listener and the plain-HTTP listener go through the same loop:
//!
//! - the number of live connections per listener is capped, in total and per
//!   address. A listener that is full makes room for a newcomer at the cost of
//!   whoever holds most connections without a session, so one host cannot keep
//!   the others out, whatever number of addresses it has. A connection that
//!   has carried a session is never closed for a newcomer;
//! - a failed `accept()` (for example `EMFILE`) is logged and retried after a
//!   short pause; it never ends the listener;
//! - a connection has to send a first request within a bounded time, HTTP/1
//!   request heads have a read timeout, and HTTP/2 connections are probed with
//!   keep-alive pings, so silent peers cannot hold connection slots;
//! - a connection that never carries a session is asked to leave after a
//!   while, however busy it is;
//! - a request counts as in flight until its response body has ended, and a
//!   connection with requests in flight is closed only when no request or
//!   response body has moved for a bounded time. Frames that carry no body
//!   data (HTTP/2 PING, SETTINGS, WINDOW_UPDATE) do not count as movement;
//! - a request may be answered before its body has arrived. What is left of
//!   the body is read and thrown away for a bounded time, so that the answer
//!   reaches the peer.

use crate::security::{client_addr, client_key, RequestScheme};
use crate::tls::TlsManager;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{header, Request, Response, Version};
use axum::Router;
use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tower::Service;
use tracing::{debug, warn};

/// Limits applied to every accepted connection of one listener.
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    /// Live connections per listener. How a further peer gets a place is
    /// described at [`ConnTable`].
    pub max_connections: usize,
    /// Live connections of a single address. The hosts of a LAN share one
    /// IPv6 /64, so a cap on the prefix would let one of them lock out the
    /// others.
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
    /// Maximum time one HTTP/2 stream may wait for its peer without a body
    /// frame moving, whatever the other streams of the connection do. Longer
    /// than `active_io_timeout`, so that a connection of which nothing moves
    /// is still closed as a whole, and than the wait for the broker.
    pub stream_io_timeout: Duration,
    /// Time an HTTP/1 peer gets to finish sending a body that its request's
    /// handler did not read.
    pub unread_body_timeout: Duration,
    /// A connection on which no session was seen by then is shut down
    /// gracefully: requests in flight finish, new ones need a new connection.
    pub max_unproven_age: Duration,
    /// Requests one HTTP/2 connection may have in flight at the same time.
    pub h2_max_concurrent_streams: u32,
    /// Interval of HTTP/2 keep-alive pings.
    pub h2_keepalive_interval: Duration,
    /// An HTTP/2 connection whose ping is not answered in this time is closed.
    /// During a download the ping waits behind the data that is already on its
    /// way, which takes long on a slow line.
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
            stream_io_timeout: Duration::from_secs(160),
            unread_body_timeout: Duration::from_secs(10),
            max_unproven_age: Duration::from_secs(600),
            h2_max_concurrent_streams: 32,
            h2_keepalive_interval: Duration::from_secs(20),
            h2_keepalive_timeout: Duration::from_secs(90),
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
    proven: AtomicBool,
    login_bodies: AtomicUsize,
}

impl PeerConn {
    /// A request on this connection belonged to a live session.
    pub fn set_proven(&self) {
        self.0.proven.store(true, Ordering::Relaxed);
    }

    pub fn is_proven(&self) -> bool {
        self.0.proven.load(Ordering::Relaxed)
    }

    /// A place for one log-in request, or `None` when this connection has too
    /// many in progress. Other connections play no role.
    pub fn login_slot(&self) -> Option<LoginSlot> {
        // Not `fetch_update`: newer compilers call it deprecated, and its new
        // name is missing in the oldest one supported.
        let bodies = &self.0.login_bodies;
        let mut held = bodies.load(Ordering::Relaxed);
        while held < MAX_LOGIN_BODIES_PER_CONN {
            match bodies.compare_exchange_weak(held, held + 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Some(LoginSlot(self.clone())),
                Err(now) => held = now,
            }
        }
        None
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

/// The live connections of one listener.
///
/// A place is never waited for: a peer that has to wait would hold up all
/// peers behind it in the accept queue. When every place is taken, a newcomer
/// gets the place of a connection that has not carried a session, or none.
/// Only such connections count here. The one to go belongs to the network
/// ([`client_key`]) that holds most of them, if that is more than the
/// newcomer's own network holds; else to the newcomer's network, if an address
/// there holds more than the newcomer. Within the network it is the oldest
/// connection of the address that holds most. So:
///
/// - a peer without any connection gets one as long as there is a connection
///   without a session;
/// - a host does not gain by having many addresses in one IPv6 prefix, nor by
///   having one address in each of several;
/// - connections with a session, among them all uploads and downloads, stay.
///   (A WebSocket has left the table: its place is free after the upgrade.)
///
/// A flood of connections from ever new addresses is not covered.
#[derive(Debug, Default)]
struct ConnTable {
    places: Mutex<Places>,
}

#[derive(Debug, Default)]
struct Places {
    /// The keys grow, so the first entries are the oldest connections.
    taken: BTreeMap<u64, Place>,
    next_id: u64,
}

#[derive(Debug)]
struct Place {
    addr: IpAddr,
    conn: PeerConn,
    evicted: Arc<Notify>,
}

/// A connection's hold on its place; dropping it gives the place back.
#[derive(Debug)]
struct PlaceGuard {
    table: Arc<ConnTable>,
    id: u64,
    conn: PeerConn,
    /// Signalled when the place was given to somebody else.
    evicted: Arc<Notify>,
}

impl Drop for PlaceGuard {
    fn drop(&mut self) {
        self.table.lock().taken.remove(&self.id);
    }
}

impl ConnTable {
    fn lock(&self) -> MutexGuard<'_, Places> {
        self.places.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Admits a connection from `peer`, or returns `None` when it has to be
    /// closed.
    fn admit(self: &Arc<Self>, peer: IpAddr, limits: &ConnLimits) -> Option<PlaceGuard> {
        let addr = client_addr(peer);
        let mut table = self.lock();
        let Places { taken, next_id } = &mut *table;
        let held = taken.values().filter(|p| p.addr == addr).count();
        if held >= limits.max_connections_per_ip.max(1) {
            return None;
        }
        if taken.len() >= limits.max_connections.max(1) {
            let id = Self::victim(taken, addr)?;
            if let Some(victim) = taken.remove(&id) {
                debug!(addr = %victim.addr, "listener is full; closing a connection without a session");
                victim.evicted.notify_one();
            }
        }
        let id = *next_id;
        *next_id += 1;
        let conn = PeerConn::default();
        let evicted = Arc::new(Notify::new());
        taken.insert(
            id,
            Place {
                addr,
                conn: conn.clone(),
                evicted: Arc::clone(&evicted),
            },
        );
        Some(PlaceGuard {
            table: Arc::clone(self),
            id,
            conn,
            evicted,
        })
    }

    /// The connection that makes room for one from `newcomer`.
    fn victim(places: &BTreeMap<u64, Place>, newcomer: IpAddr) -> Option<u64> {
        // Number and oldest connection of each holder. Of two holders with
        // the same number, the one with the older connection goes first.
        type Holding = (usize, Reverse<u64>);
        let mut by_net: HashMap<IpAddr, Holding> = HashMap::new();
        let mut by_addr: HashMap<IpAddr, Holding> = HashMap::new();
        for (id, place) in places.iter().filter(|(_, p)| !p.conn.is_proven()) {
            let first = (0, Reverse(*id));
            by_net.entry(client_key(place.addr)).or_insert(first).0 += 1;
            by_addr.entry(place.addr).or_insert(first).0 += 1;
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
}

/// When something happened last. (32-bit MIPS has no 64-bit atomics, and 32
/// bits of milliseconds would wrap on a long connection.)
#[derive(Debug)]
struct Moment(Mutex<Instant>);

impl Moment {
    fn now() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    fn touch(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn elapsed(&self) -> Duration {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).elapsed()
    }
}

tokio::task_local! {
    /// The HTTP/2 stream whose task is running. Not set for HTTP/1, where the
    /// connection has one request at a time and its watchdog is enough.
    static STREAM: Arc<StreamWatch>;
}

/// Progress of one HTTP/2 stream.
#[derive(Debug)]
struct StreamWatch {
    /// The stream waits for its peer: for request data, or for room to send
    /// response data. Not set while the handler works.
    waiting: AtomicBool,
    last: Moment,
}

impl StreamWatch {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            waiting: AtomicBool::new(false),
            last: Moment::now(),
        })
    }

    /// Something moved; `waiting` tells whether the peer has to act next.
    fn moved(&self, waiting: bool) {
        self.last.touch();
        self.waiting.store(waiting, Ordering::Relaxed);
    }

    /// Nothing moved, and it is the peer's turn.
    fn wait(&self) {
        if !self.waiting.load(Ordering::Relaxed) {
            self.moved(true);
        }
    }

    /// Completes when the peer has kept the stream waiting for `limit`.
    async fn stalled(&self, limit: Duration) {
        loop {
            let idle = if self.waiting.load(Ordering::Relaxed) {
                self.last.elapsed()
            } else {
                Duration::ZERO
            };
            let Some(left) = limit.checked_sub(idle).filter(|d| !d.is_zero()) else {
                return;
            };
            tokio::time::sleep(left).await;
        }
    }
}

fn with_stream(f: impl FnOnce(&StreamWatch)) {
    let _ = STREAM.try_with(|w| f(w));
}

/// Runs the task of each HTTP/2 stream and ends it when the peer stalls it.
///
/// hyper does not poll a response body while the peer gives no window, so the
/// body itself cannot notice. Dropping the stream's future drops the handler
/// or the response body, and h2 then resets that stream only.
#[derive(Debug, Clone)]
struct StreamExecutor {
    limit: Duration,
    peer: SocketAddr,
}

impl<F> hyper::rt::Executor<F> for StreamExecutor
where
    F: Future + Send + 'static,
{
    fn execute(&self, fut: F) {
        let watch = StreamWatch::new();
        let Self { limit, peer } = *self;
        tokio::spawn(STREAM.scope(Arc::clone(&watch), async move {
            tokio::select! {
                biased;
                _ = fut => {}
                () = watch.stalled(limit) => debug!(%peer, "ending a stalled HTTP/2 stream"),
            }
        }));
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

/// After a connection was asked to shut down gracefully (HTTP/2 GOAWAY), it
/// gets this long to finish before it is dropped, and longer only while a
/// request is in flight.
const GRACEFUL_CLOSE_WAIT: Duration = Duration::from_secs(5);

/// What the watchdog of one connection looks at.
#[derive(Debug)]
struct ConnActivity {
    origin: Instant,
    /// Requests whose response body has not ended yet.
    in_flight: AtomicUsize,
    /// Start of the last request or end of the last response body.
    last_request: Moment,
    /// Last time a request started, a response head was ready, or a request
    /// or response body frame moved.
    last_progress: Moment,
    saw_request: AtomicBool,
}

impl ConnActivity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            origin: Instant::now(),
            in_flight: AtomicUsize::new(0),
            last_request: Moment::now(),
            last_progress: Moment::now(),
            saw_request: AtomicBool::new(false),
        })
    }

    fn progress(&self) {
        self.last_progress.touch();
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
        activity.last_request.touch();
        activity.last_progress.touch();
        Self {
            activity: Arc::clone(activity),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.activity.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.activity.last_request.touch();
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
            with_stream(|s| s.moved(true));
            return Poll::Ready(Some(Ok(Frame::data(this.rest.split_to(n)))));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.activity.progress();
                // A request frame is now the handler's to work on, a response
                // frame is the peer's to take.
                let is_response = this.piece > 0;
                with_stream(|s| s.moved(is_response));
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
                with_stream(|s| s.moved(false));
                this.guard = None;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                with_stream(|s| s.moved(false));
                this.guard = None;
                Poll::Ready(None)
            }
            Poll::Pending => {
                with_stream(StreamWatch::wait);
                Poll::Pending
            }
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
            with_stream(|s| s.moved(true));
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
    let table = Arc::new(ConnTable::default());
    let mut backoff = ACCEPT_BACKOFF_MIN;

    loop {
        let (tcp, peer) = match accept().await {
            Ok(conn) => {
                backoff = ACCEPT_BACKOFF_MIN;
                conn
            }
            Err(e) => {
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

        let Some(place) = table.admit(peer.ip(), &limits) else {
            debug!(%peer, "no place for this connection; closing it");
            continue;
        };

        // Small messages, such as the echo of a key, are not held back until
        // the peer has acknowledged the one before.
        let _ = tcp.set_nodelay(true);
        let app = router.clone();
        let acceptor = tls.as_ref().map(TlsManager::acceptor);
        tokio::spawn(async move {
            let serve = async {
                match acceptor {
                    Some(acceptor) => {
                        let handshake = tokio::time::timeout(
                            limits.tls_handshake_timeout,
                            acceptor.accept(tcp),
                        );
                        match handshake.await {
                            Ok(Ok(stream)) => {
                                serve_connection(stream, app, peer, scheme, limits, &place.conn)
                                    .await;
                            }
                            Ok(Err(e)) => debug!(%peer, "TLS handshake failed: {e}"),
                            Err(_) => debug!(%peer, "TLS handshake timed out"),
                        }
                    }
                    None => serve_connection(tcp, app, peer, scheme, limits, &place.conn).await,
                }
            };
            tokio::select! {
                () = serve => {}
                () = place.evicted.notified() => {
                    debug!(%peer, "connection closed to make room for another peer");
                }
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
    peer_conn: &PeerConn,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let activity = ConnActivity::new();
    let svc = TowerToHyperService::new(ActivityService {
        inner: app,
        peer,
        scheme,
        activity: Arc::clone(&activity),
        conn: peer_conn.clone(),
        unread_body_timeout: limits.unread_body_timeout,
    });

    let mut builder = AutoHttpBuilder::new(StreamExecutor {
        limit: limits.stream_io_timeout,
        peer,
    });
    builder
        .http1()
        .timer(TokioTimer::new())
        .max_buf_size(HTTP1_BUFFER_BYTES)
        .header_read_timeout(limits.header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.h2_max_concurrent_streams.max(1))
        // What is queued here is out of sight of the time limits above;
        // hyper's default is 400 KiB for each stream.
        .max_send_buf_size(RESPONSE_PIECE_BYTES)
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
        .min(limits.max_unproven_age)
        .div_f32(4.0)
        .clamp(Duration::from_millis(50), Duration::from_secs(5));
    let mut watchdog = tokio::time::interval(check_period);
    watchdog.tick().await;
    // Set once the connection was asked to shut down gracefully.
    let mut close_by: Option<Instant> = None;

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
                let active = activity.in_flight.load(Ordering::Relaxed);
                if close_by.is_none()
                    && activity.origin.elapsed() >= limits.max_unproven_age
                    && !peer_conn.is_proven()
                {
                    debug!(%peer, "closing connection: no session in time");
                    conn.as_mut().graceful_shutdown();
                    close_by = Some(Instant::now() + GRACEFUL_CLOSE_WAIT);
                }
                if active > 0 {
                    if activity.last_progress.elapsed() >= limits.active_io_timeout {
                        debug!(%peer, "closing connection: request or response body stalled");
                        return;
                    }
                } else if let Some(deadline) = close_by {
                    if Instant::now() >= deadline {
                        debug!(%peer, "closing connection that did not shut down");
                        return;
                    }
                } else if activity.saw_request.load(Ordering::Relaxed)
                    && activity.last_request.elapsed() >= limits.idle_timeout
                {
                    debug!(%peer, "closing idle keep-alive/HTTP2 connection");
                    // HTTP/2 peers get GOAWAY and may finish a request that
                    // is already on its way; HTTP/1 closes at once.
                    conn.as_mut().graceful_shutdown();
                    close_by = Some(Instant::now() + GRACEFUL_CLOSE_WAIT);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ping of a connection waits behind the data that is already on its
    /// way: at 256 kbit/s for more than half a minute.
    #[test]
    fn a_ping_may_be_late_on_a_slow_line() {
        let limits = ConnLimits::default();
        assert!(limits.h2_keepalive_timeout >= Duration::from_secs(60));
        let gone = limits.h2_keepalive_interval + limits.h2_keepalive_timeout;
        assert!(gone < limits.active_io_timeout);
    }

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

    /// Admits one connection from each address of `peers`, in this order.
    fn admit_all(table: &Arc<ConnTable>, cap: usize, peers: &[&str]) -> Vec<Option<PlaceGuard>> {
        let limits = ConnLimits {
            max_connections: cap,
            ..ConnLimits::default()
        };
        peers
            .iter()
            .map(|ip| table.admit(ip.parse().expect("address"), &limits))
            .collect()
    }

    /// Indices of the connections in `held` that still have their place.
    fn alive(table: &Arc<ConnTable>, held: &[Option<PlaceGuard>]) -> Vec<usize> {
        let places = table.lock();
        let has_place =
            |g: &Option<PlaceGuard>| g.as_ref().is_some_and(|g| places.taken.contains_key(&g.id));
        (0..held.len()).filter(|i| has_place(&held[*i])).collect()
    }

    #[test]
    fn a_full_table_makes_room_at_the_cost_of_the_heaviest_holder() {
        // Two connections of one host, three of another one in the same
        // prefix, one of a third host.
        let table = Arc::new(ConnTable::default());
        let peers = [
            "fe80::1",
            "fe80::1",
            "fe80::2",
            "fe80::2",
            "fe80::2",
            "192.0.2.1",
        ];
        let held = admit_all(&table, 6, &peers);
        assert_eq!(alive(&table, &held), [0, 1, 2, 3, 4, 5]);
        // The oldest of the heaviest address goes, then, among equals, the
        // oldest of all.
        let one = admit_all(&table, 6, &["192.0.2.7"]);
        assert_eq!(alive(&table, &held), [0, 1, 3, 4, 5]);
        let two = admit_all(&table, 6, &["2001:db8::7"]);
        assert_eq!(alive(&table, &held), [1, 3, 4, 5]);
        assert_eq!(
            (alive(&table, &one), alive(&table, &two)),
            (vec![0], vec![0])
        );

        // An IPv4-mapped address is the IPv4 address: this one now holds two,
        // and the prefix with its three connections has to give one up.
        drop((one, two));
        let mapped = admit_all(&table, 5, &["::ffff:192.0.2.1", "::ffff:192.0.2.1"]);
        assert_eq!(alive(&table, &mapped), [0, 1]);
        assert_eq!(alive(&table, &held), [1, 4, 5]);
        // Now it holds most itself, and gets no more.
        assert!(admit_all(&table, 5, &["192.0.2.1"])[0].is_none());
        assert_eq!(alive(&table, &held), [1, 4, 5]);
    }

    #[test]
    fn a_holder_of_as_many_connections_displaces_nobody() {
        let table = Arc::new(ConnTable::default());
        let held = admit_all(&table, 2, &["192.0.2.1", "192.0.2.2"]);
        let more = admit_all(&table, 2, &["192.0.2.1", "192.0.2.2"]);
        assert!(more.iter().all(Option::is_none));
        assert_eq!(alive(&table, &held), [0, 1]);
        // Places come back when connections end.
        drop(held);
        assert!(table.lock().taken.is_empty());
    }

    #[test]
    fn a_connection_with_a_session_is_never_displaced() {
        let table = Arc::new(ConnTable::default());
        let held = admit_all(&table, 4, &["192.0.2.1"; 4]);
        for i in [0, 1, 3] {
            held[i].as_ref().expect("held").conn.set_proven();
        }
        // Every newcomer finds the one place without a session.
        let mut last = Vec::new();
        for ip in ["192.0.2.2", "192.0.2.3", "fe80::1"] {
            let next = admit_all(&table, 4, &[ip]);
            assert_eq!(alive(&table, &held), [0, 1, 3], "{ip}");
            assert_eq!(alive(&table, &next), [0], "{ip}");
            last = next;
        }
        last[0].as_ref().expect("held").conn.set_proven();
        assert!(admit_all(&table, 4, &["192.0.2.9"])[0].is_none());
        assert_eq!(alive(&table, &held), [0, 1, 3]);
    }
}
