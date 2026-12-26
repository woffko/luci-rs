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
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tracing::{debug, warn};

/// Limits applied to every accepted connection of one listener.
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    /// Live connections per listener; further peers wait in the accept queue.
    pub max_connections: usize,
    /// Time allowed for the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// A connection that has not delivered a first request by then is dropped.
    pub first_request_timeout: Duration,
    /// Time allowed for reading one HTTP/1 request head (also bounds how long
    /// an idle keep-alive connection is kept).
    pub header_read_timeout: Duration,
    /// Interval of HTTP/2 keep-alive pings.
    pub h2_keepalive_interval: Duration,
    /// An HTTP/2 connection whose ping is not answered in this time is closed.
    pub h2_keepalive_timeout: Duration,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_connections: 128,
            tls_handshake_timeout: Duration::from_secs(10),
            first_request_timeout: Duration::from_secs(30),
            header_read_timeout: Duration::from_secs(15),
            h2_keepalive_interval: Duration::from_secs(20),
            h2_keepalive_timeout: Duration::from_secs(20),
        }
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
                // Transient by nature (EMFILE, ENFILE, ECONNABORTED, ENOBUFS...):
                // pause briefly so a persistent condition does not spin the CPU.
                warn!(?scheme, "accept failed: {e}; retrying in {backoff:?}");
                drop(permit);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
        };

        let app = router.clone();
        let acceptor = tls.as_ref().map(TlsManager::acceptor);
        tokio::spawn(async move {
            let _permit = permit;
            match acceptor {
                Some(acceptor) => {
                    let handshake =
                        tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(tcp));
                    match handshake.await {
                        Ok(Ok(stream)) => {
                            serve_connection(TokioIo::new(stream), app, peer, scheme, limits).await;
                        }
                        Ok(Err(e)) => debug!(%peer, "TLS handshake failed: {e}"),
                        Err(_) => debug!(%peer, "TLS handshake timed out"),
                    }
                }
                None => serve_connection(TokioIo::new(tcp), app, peer, scheme, limits).await,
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
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let saw_request = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&saw_request);
    let svc = TowerToHyperService::new(app.map_request(
        move |mut req: axum::http::Request<hyper::body::Incoming>| {
            flag.store(true, Ordering::Relaxed);
            req.extensions_mut().insert(ConnectInfo(peer));
            req.extensions_mut().insert(scheme);
            req
        },
    ));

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

    let conn = builder.serve_connection_with_upgrades(io, svc);
    tokio::pin!(conn);
    let first_request = tokio::time::sleep(limits.first_request_timeout);
    tokio::pin!(first_request);
    let mut waiting_for_first = true;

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
        }
    }
}
