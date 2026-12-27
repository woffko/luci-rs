//! Connection acceptance and per-connection serving for the gateway listeners.
//!
//! Both the TLS listener and the plain-HTTP listener go through the same loop:
//!
//! - the number of live connections per listener is capped;
//! - a failed `accept()` (for example `EMFILE`) is logged and retried after a
//!   short pause; it never ends the listener;
//! - a connection has to send a first request within a bounded time, HTTP/1
//!   request heads have a read timeout, and HTTP/2 connections are probed with
//!   keep-alive pings, so silent peers cannot hold connection slots.

use crate::security::RequestScheme;
use crate::tls::TlsManager;
use axum::extract::connect_info::ConnectInfo;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use std::collections::HashMap;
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
use tower::{Service, ServiceExt};
use tracing::{debug, warn};

/// Limits applied to every accepted connection of one listener.
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    /// Live connections per listener; further peers wait in the accept queue.
    pub max_connections: usize,
    /// Maximum concurrent live connections from a single client IP.
    pub max_connections_per_ip: usize,
    /// Time allowed for the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// A connection that has not delivered a first request by then is dropped.
    pub first_request_timeout: Duration,
    /// Time allowed for reading one HTTP/1 request head (also bounds how long
    /// an idle keep-alive connection is kept).
    pub header_read_timeout: Duration,
    /// Maximum idle time between requests (catches idle HTTP/2 peers that keep
    /// answering PINGs without issuing requests).
    pub idle_timeout: Duration,
    /// Maximum time an in-flight request may sit with zero I/O progress
    /// (bounds stalled HTTP request bodies; stays above the 120s exec limit).
    pub active_io_timeout: Duration,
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
            h2_keepalive_interval: Duration::from_secs(20),
            h2_keepalive_timeout: Duration::from_secs(20),
        }
    }
}

/// Per-IP live connection counter with RAII release.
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

/// Tracks I/O progress on a connection so stalled request bodies cannot hold
/// a slot indefinitely.
struct ActivityIo<I> {
    inner: I,
    origin: Instant,
    last_io_ms: Arc<AtomicU64>,
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ActivityIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(&res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
            self.last_io_ms.store(ms, Ordering::Relaxed);
        }
        res
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ActivityIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(&res, Poll::Ready(Ok(n)) if *n > 0) {
            let ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
            self.last_io_ms.store(ms, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if matches!(&res, Poll::Ready(Ok(n)) if *n > 0) {
            let ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
            self.last_io_ms.store(ms, Ordering::Relaxed);
        }
        res
    }
}

/// Wraps a Tower service to count in-flight requests and timestamp the last
/// request start/finish (independent of HTTP/2 keepalive PING frames).
#[derive(Clone)]
struct ActivityService<S> {
    inner: S,
    origin: Instant,
    in_flight: Arc<AtomicUsize>,
    last_req_ms: Arc<AtomicU64>,
    saw_request: Arc<AtomicBool>,
}

struct InFlightGuard {
    in_flight: Arc<AtomicUsize>,
    origin: Instant,
    last_req_ms: Arc<AtomicU64>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        let ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_req_ms.store(ms, Ordering::Relaxed);
    }
}

impl<S, Req> Service<Req> for ActivityService<S>
where
    S: Service<Req>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        self.saw_request.store(true, Ordering::Relaxed);
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        let ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_req_ms.store(ms, Ordering::Relaxed);
        let guard = InFlightGuard {
            in_flight: Arc::clone(&self.in_flight),
            origin: self.origin,
            last_req_ms: Arc::clone(&self.last_req_ms),
        };
        let fut = self.inner.call(req);
        Box::pin(async move {
            let _guard = guard;
            fut.await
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

        let Some(ip_permit) = per_ip.try_acquire(peer.ip(), limits.max_connections_per_ip) else {
            debug!(%peer, "per-IP connection cap reached; dropping connection");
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
    let origin = Instant::now();
    let saw_request = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let last_req_ms = Arc::new(AtomicU64::new(0));
    let last_io_ms = Arc::new(AtomicU64::new(0));

    let tracked_io = TokioIo::new(ActivityIo {
        inner: io,
        origin,
        last_io_ms: Arc::clone(&last_io_ms),
    });

    let mapped = app.map_request(move |mut req: axum::http::Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        req.extensions_mut().insert(scheme);
        req
    });
    let svc = TowerToHyperService::new(ActivityService {
        inner: mapped,
        origin,
        in_flight: Arc::clone(&in_flight),
        last_req_ms: Arc::clone(&last_req_ms),
        saw_request: Arc::clone(&saw_request),
    });

    let mut builder = AutoHttpBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(limits.h2_keepalive_interval)
        .keep_alive_timeout(limits.h2_keepalive_timeout);

    let conn = builder.serve_connection_with_upgrades(tracked_io, svc);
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
                if !saw_request.load(Ordering::Relaxed) {
                    debug!(%peer, "closing connection: no request received in time");
                    return;
                }
            }
            _ = watchdog.tick() => {
                let now_ms = origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let active = in_flight.load(Ordering::Relaxed);
                if active == 0 && saw_request.load(Ordering::Relaxed) {
                    let idle_ms = now_ms.saturating_sub(last_req_ms.load(Ordering::Relaxed));
                    if Duration::from_millis(idle_ms) >= limits.idle_timeout {
                        debug!(%peer, "closing idle keep-alive/HTTP2 connection");
                        return;
                    }
                } else if active > 0 {
                    let stalled_ms = now_ms.saturating_sub(last_io_ms.load(Ordering::Relaxed));
                    if Duration::from_millis(stalled_ms) >= limits.active_io_timeout {
                        debug!(%peer, "closing stalled active connection");
                        return;
                    }
                }
            }
        }
    }
}
