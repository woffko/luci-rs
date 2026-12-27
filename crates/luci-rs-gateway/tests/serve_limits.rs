//! Listener behaviour required by the 2026-12 security audit (MED-01, MED-02):
//! silent and stalled connections are dropped, the connection cap holds on
//! every listener, and accept errors do not end the listener.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::extract::ConnectInfo;
use axum::routing::get;
use axum::Router;
use luci_rs_gateway::security::RequestScheme;
use luci_rs_gateway::serve::{serve_accept_loop, serve_listener, ConnLimits};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn router() -> Router {
    Router::new().route(
        "/",
        get(
            |scheme: RequestScheme, ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                format!(
                    "scheme={scheme:?} peer-is-loopback={}",
                    peer.ip().is_loopback()
                )
            },
        ),
    )
}

fn limits() -> ConnLimits {
    ConnLimits {
        max_connections: 8,
        max_connections_per_ip: 8,
        tls_handshake_timeout: Duration::from_secs(5),
        first_request_timeout: Duration::from_secs(30),
        header_read_timeout: Duration::from_secs(30),
        idle_timeout: Duration::from_secs(30),
        active_io_timeout: Duration::from_secs(30),
        h2_keepalive_interval: Duration::from_secs(20),
        h2_keepalive_timeout: Duration::from_secs(20),
    }
}

async fn start(limits: ConnLimits) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(serve_listener(listener, None, router(), limits));
    (addr, task)
}

/// Reads until the server closes the connection; fails if it stays open.
async fn read_until_closed(stream: &mut TcpStream, within: Duration) -> Vec<u8> {
    let mut buf = Vec::new();
    tokio::time::timeout(within, stream.read_to_end(&mut buf))
        .await
        .expect("server must close the connection")
        .ok();
    buf
}

async fn get_root(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    String::from_utf8_lossy(&read_until_closed(&mut stream, Duration::from_secs(5)).await)
        .into_owned()
}

#[tokio::test]
async fn requests_are_served_and_marked_with_scheme_and_peer() {
    let (addr, task) = start(limits()).await;
    let resp = get_root(addr).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        resp.ends_with("scheme=Http peer-is-loopback=true"),
        "{resp}"
    );
    task.abort();
}

#[tokio::test]
async fn connection_without_a_request_is_dropped() {
    let (addr, task) = start(ConnLimits {
        first_request_timeout: Duration::from_millis(300),
        ..limits()
    })
    .await;
    let started = Instant::now();
    let mut silent = TcpStream::connect(addr).await.unwrap();
    let got = read_until_closed(&mut silent, Duration::from_secs(5)).await;
    assert!(got.is_empty());
    assert!(started.elapsed() >= Duration::from_millis(250));

    // A connection that did send its request in time is not cut by that timer.
    let resp = get_root(addr).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    task.abort();
}

#[tokio::test]
async fn stalled_request_head_is_dropped() {
    let (addr, task) = start(ConnLimits {
        header_read_timeout: Duration::from_millis(300),
        ..limits()
    })
    .await;
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nHost: te").await.unwrap();
    let got = read_until_closed(&mut slow, Duration::from_secs(5)).await;
    assert!(
        !String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200"),
        "an incomplete request must not be answered as a success"
    );
    task.abort();
}

#[tokio::test]
async fn connection_cap_applies_to_the_plain_listener() {
    let (addr, task) = start(ConnLimits {
        max_connections: 1,
        first_request_timeout: Duration::from_millis(400),
        ..limits()
    })
    .await;
    // The only slot is taken by a silent peer...
    let _hog = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // ...so the next request is served only once that peer has been dropped.
    let started = Instant::now();
    let resp = get_root(addr).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "served after {:?}",
        started.elapsed()
    );
    task.abort();
}

#[tokio::test]
async fn accept_errors_do_not_end_the_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let failures = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&failures);
    let task = tokio::spawn(async move {
        let listener = &listener;
        serve_accept_loop(
            move || {
                let fail = seen.fetch_add(1, Ordering::SeqCst) < 3;
                async move {
                    if fail {
                        // EMFILE: the classic transient accept failure.
                        Err(std::io::Error::from_raw_os_error(24))
                    } else {
                        listener.accept().await
                    }
                }
            },
            None,
            router(),
            limits(),
        )
        .await;
    });

    let resp = get_root(addr).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(failures.load(Ordering::SeqCst) >= 4);
    assert!(!task.is_finished());
    task.abort();
}

#[tokio::test]
async fn per_ip_cap_and_stalled_request_body_are_enforced() {
    let mut lim = limits();
    lim.max_connections = 8;
    lim.max_connections_per_ip = 2;
    lim.active_io_timeout = Duration::from_millis(250);
    let (addr, server) = start(lim).await;

    // 1. Stalled POST body is dropped once active_io_timeout elapses.
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\npartial")
        .await
        .unwrap();
    read_until_closed(&mut stalled, Duration::from_secs(2)).await;

    // 2. Per-IP cap rejects connections beyond max_connections_per_ip (2).
    let _c1 = TcpStream::connect(addr).await.unwrap();
    let _c2 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    read_until_closed(&mut c3, Duration::from_secs(1)).await;

    server.abort();
}
