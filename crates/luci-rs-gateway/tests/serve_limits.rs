//! Listener behaviour required by the 2026-12 security audit (MED-01, MED-02)
//! and its second round: silent and stalled connections are dropped, a
//! response that is still being sent is not, the connection cap holds on
//! every listener, and accept errors do not end the listener.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::extract::ws::{Message as WsFrame, WebSocketUpgrade};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use luci_rs_gateway::security::RequestScheme;
use luci_rs_gateway::serve::{serve_accept_loop, serve_listener, ConnLimits};
use luci_rs_gateway::tls::TlsManager;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Pieces of the `/slow` response and the pause before each of them.
const SLOW_PIECES: u8 = 6;
const SLOW_PIECE_PAUSE: Duration = Duration::from_millis(120);

/// A response body that takes `SLOW_PIECES * SLOW_PIECE_PAUSE` to produce.
async fn slow_body() -> Response {
    let pieces = futures_util::stream::unfold(0u8, |i| async move {
        if i == SLOW_PIECES {
            return None;
        }
        tokio::time::sleep(SLOW_PIECE_PAUSE).await;
        Some((
            Ok::<_, std::io::Error>(Bytes::from(format!("piece{i};"))),
            i + 1,
        ))
    });
    Response::new(Body::from_stream(pieces))
}

fn router() -> Router {
    Router::new()
        .route(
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
        // Reads its whole body before it answers, like the JSON handlers.
        .route(
            "/echo",
            post(|body: Bytes| async move { format!("got {}", body.len()) }),
        )
        // Reads its body, then works for longer than the peer may stall.
        .route(
            "/work",
            post(|_: Bytes| async {
                tokio::time::sleep(Duration::from_millis(900)).await;
                "done"
            }),
        )
        // Answers without a look at the body, like a refusal.
        .route("/refuse", post(|| async { StatusCode::UNAUTHORIZED }))
        .route("/empty", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/big-echo",
            post(|body: Body| async move {
                let body = axum::body::to_bytes(body, 8 << 20).await.unwrap();
                format!("got {}", body.len())
            }),
        )
        .route("/slow", get(slow_body))
        .route(
            "/ws",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(msg)) = socket.recv().await {
                        if let WsFrame::Text(text) = msg {
                            let reply = WsFrame::Text(format!("echo:{text}").into());
                            if socket.send(reply).await.is_err() {
                                break;
                            }
                        }
                    }
                })
            }),
        )
        // One large buffer, as the static file and JSON handlers produce.
        .route("/big", get(|| async { Bytes::from(vec![b'x'; BIG_BYTES]) }))
}

/// More than the socket buffers of a loopback connection take.
const BIG_BYTES: usize = 32 * 1024 * 1024;

fn limits() -> ConnLimits {
    ConnLimits {
        max_connections: 8,
        max_connections_per_ip: 8,
        tls_handshake_timeout: Duration::from_secs(5),
        first_request_timeout: Duration::from_secs(30),
        header_read_timeout: Duration::from_secs(30),
        idle_timeout: Duration::from_secs(30),
        active_io_timeout: Duration::from_secs(30),
        stream_io_timeout: Duration::from_secs(40),
        unread_body_timeout: Duration::from_secs(10),
        max_unproven_age: Duration::from_secs(60),
        h2_max_concurrent_streams: 32,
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

/// Starts a listener whose peers have the given addresses, in the order in
/// which they connect; the last address stands for all further peers.
async fn start_with_peers(
    limits: ConnLimits,
    tls: Option<TlsManager>,
    peers: Vec<&'static str>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = AtomicUsize::new(0);
    let task = tokio::spawn(async move {
        let listener = &listener;
        serve_accept_loop(
            move || {
                let i = accepted.fetch_add(1, Ordering::SeqCst);
                let ip = peers[i.min(peers.len() - 1)].parse().unwrap();
                async move {
                    let (stream, _) = listener.accept().await?;
                    Ok((stream, SocketAddr::new(ip, 1000)))
                }
            },
            tls,
            router(),
            limits,
        )
        .await;
    });
    (addr, task)
}

/// Opens connections that never send anything.
async fn silent(addr: SocketAddr, n: usize) -> Vec<TcpStream> {
    let mut held = Vec::new();
    for _ in 0..n {
        held.push(TcpStream::connect(addr).await.unwrap());
        // The accept order decides about the address.
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    held
}

/// `true` when a new connection gets its request answered.
async fn is_served(addr: SocketAddr) -> bool {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut got)).await;
    got.starts_with(b"HTTP/1.1 200")
}

#[tokio::test]
async fn connection_cap_applies_to_the_plain_listener() {
    let one = ConnLimits {
        max_connections: 1,
        ..limits()
    };
    let peers = vec!["192.0.2.1", "192.0.2.1", "192.0.2.2"];
    let (addr, task) = start_with_peers(one, None, peers).await;
    // The only place is taken by a silent peer. Its second connection gets
    // none...
    let mut hog = silent(addr, 1).await.remove(0);
    assert!(!is_served(addr).await);
    // ...a peer that has no connection takes over the place.
    assert!(is_served(addr).await);
    let got = read_until_closed(&mut hog, Duration::from_secs(1)).await;
    assert!(got.is_empty());
    task.abort();
}

/// Round 3 (G1): one host has several addresses at the same time (IPv4,
/// link-local, ULA, global). Together they must not keep everybody else out.
#[tokio::test]
async fn round3_one_host_cannot_fill_the_listener() {
    let mut peers = Vec::new();
    for ip in ["192.168.1.66", "fe80::66", "fd00::66", "2001:db8::66"] {
        peers.extend([ip; 32]);
    }
    let hogs = peers.len();
    peers.extend(["192.168.1.5", "fe80::5"]);
    let (addr, task) = start_with_peers(ConnLimits::default(), None, peers).await;
    let _held = silent(addr, hogs).await;
    assert!(is_served(addr).await, "an IPv4 newcomer");
    assert!(is_served(addr).await, "a neighbour in the same /64");
    task.abort();
}

/// Round 3 (G1): the same over TLS, where the peers that hold the listener
/// have not even begun their handshake.
#[cfg(feature = "ephemeral-cert")]
#[tokio::test]
async fn round3_tls_peers_are_served_although_silent_ones_fill_the_listener() {
    let none = std::path::Path::new("/nonexistent/luci-rs-test.pem");
    let manager = TlsManager::load_or_generate(none, none).unwrap();
    let peers = [vec!["192.0.2.1"; 4], vec!["192.0.2.2", "192.0.2.3"]].concat();
    let four = ConnLimits {
        max_connections: 4,
        ..limits()
    };
    let (addr, server) = start_with_peers(four, Some(manager), peers).await;
    let mut held = silent(addr, 4).await;

    let served = tokio::time::timeout(Duration::from_secs(2), async {
        let mut h1 = tls_connect(addr, b"http/1.1").await;
        h1.write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut got = String::new();
        // The server may end the stream without a close_notify.
        let _ = h1.read_to_string(&mut got).await;
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.contains("scheme=Https"), "{got}");

        let h2 = tls_connect(addr, b"h2").await;
        let (mut client, conn) = h2::client::handshake(h2).await.unwrap();
        let driver = tokio::spawn(conn);
        let get = Request::get("https://test/").body(()).unwrap();
        let (answer, _) = client.send_request(get, true).unwrap();
        assert_eq!(answer.await.unwrap().status(), 200);
        driver.abort();
    });
    served.await.expect("newcomers are served at once");
    // The oldest silent peer made room.
    let got = read_until_closed(&mut held[0], Duration::from_secs(1)).await;
    assert!(got.is_empty());
    server.abort();
}

/// A TLS client connection to a listener with a self-signed certificate.
#[cfg(feature = "ephemeral-cert")]
async fn tls_connect(
    addr: SocketAddr,
    protocol: &[u8],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{crypto, DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct AnyCertificate(crypto::CryptoProvider);

    impl ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            let algorithms = &self.0.signature_verification_algorithms;
            crypto::verify_tls12_signature(message, cert, dss, algorithms)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            let algorithms = &self.0.signature_verification_algorithms;
            crypto::verify_tls13_signature(message, cert, dss, algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[allow(deprecated)]
    let provider = crypto::ring::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![protocol.to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("test").unwrap(), tcp)
        .await
        .unwrap()
}

/// Round 3 (G1): a connection on which no session is ever seen has to leave
/// after a while, although it is busy. What it has begun is finished, and the
/// peer is welcome on a new connection: a log-in page may stay open for hours.
#[tokio::test]
async fn round3_a_connection_without_a_session_has_to_leave() {
    let (addr, server) = start(ConnLimits {
        max_unproven_age: Duration::from_millis(300),
        ..limits()
    })
    .await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let conn = tokio::spawn(conn);
    let get = |uri: &str| Request::get(format!("http://test{uri}")).body(()).unwrap();
    let started = Instant::now();
    let mut slow = None;
    // Requests go on without a pause; one of them is in the middle of its
    // answer when the time is up.
    while let Ok((answer, _)) = client.send_request(get("/empty"), true) {
        if answer.await.is_err() {
            break;
        }
        if slow.is_none() && started.elapsed() > Duration::from_millis(100) {
            slow = Some(client.send_request(get("/slow"), true).unwrap().0);
        }
        assert!(started.elapsed() < Duration::from_secs(3), "still served");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(started.elapsed() >= Duration::from_millis(300));
    let mut body = slow.expect("sent").await.unwrap().into_body();
    let mut got = Vec::new();
    while let Some(piece) = body.data().await {
        got.extend_from_slice(&piece.expect("the answer is finished"));
    }
    assert!(got.ends_with(format!("piece{};", SLOW_PIECES - 1).as_bytes()));
    drop(body);
    let closed = tokio::time::timeout(Duration::from_secs(2), conn).await;
    assert!(closed.is_ok(), "the connection must end after its requests");
    assert!(is_served(addr).await);
    server.abort();
}

/// Round 3 (G1): a WebSocket has left the table of connections and runs on
/// while others compete for the places.
#[tokio::test]
async fn round3_a_websocket_does_not_have_to_make_room() {
    let one = ConnLimits {
        max_connections: 1,
        ..limits()
    };
    let peers = vec!["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
    let (addr, server) = start_with_peers(one, None, peers).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    for _ in 0..3 {
        assert!(is_served(addr).await);
    }
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        "still".into(),
    ))
    .await
    .unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap(), "echo:still");
    server.abort();
}

/// Opens an HTTP/2 connection that gives each response `window` bytes at first.
async fn h2_with_window(
    addr: SocketAddr,
    window: u32,
) -> (h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (client, conn) = h2::client::Builder::new()
        .initial_window_size(window)
        .handshake(tcp)
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    (client, driver)
}

fn h2_get(uri: &str) -> Request<()> {
    Request::get(format!("http://test{uri}")).body(()).unwrap()
}

/// Round 3 (G3): a stream that its peer stalls ends alone and in time,
/// although other requests keep the connection busy. A handler that works
/// longer than that is not cut.
#[tokio::test]
async fn round3_a_stalled_http2_stream_ends_alone() {
    let (addr, server) = start(ConnLimits {
        active_io_timeout: Duration::from_millis(300),
        stream_io_timeout: Duration::from_millis(400),
        ..limits()
    })
    .await;
    let (mut client, driver) = h2_with_window(addr, 0).await;
    // One stream takes nothing of its answer, one stops in the middle of its
    // request, one has a handler that works.
    let (response, _) = client.send_request(h2_get("/big"), true).unwrap();
    let mut parked = response.await.unwrap().into_body();
    let post = |uri: &str| Request::post(format!("http://test{uri}")).body(()).unwrap();
    let (stalled, mut tx) = client.send_request(post("/echo"), false).unwrap();
    tx.send_data(Bytes::from_static(b"part"), false).unwrap();
    let (working, mut done) = client.send_request(post("/work"), false).unwrap();
    done.send_data(Bytes::from_static(b"all"), true).unwrap();

    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(1200) {
        let (response, _) = client.send_request(h2_get("/empty"), true).unwrap();
        assert_eq!(response.await.unwrap().status(), 204);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let soon = Duration::from_millis(100);
    let parked = tokio::time::timeout(soon, parked.data()).await;
    let parked = parked.expect("the parked stream must have ended").unwrap();
    assert_eq!(
        parked.unwrap_err().reason(),
        Some(h2::Reason::CANCEL),
        "answer not taken"
    );
    let stalled = tokio::time::timeout(soon, stalled).await;
    let stalled = stalled.expect("the stalled request must have ended");
    assert_eq!(
        stalled.unwrap_err().reason(),
        Some(h2::Reason::CANCEL),
        "request not finished"
    );
    assert_eq!(working.await.unwrap().status(), 200);
    driver.abort();
    server.abort();
}

/// Round 3 (G3): a peer that takes its answer slowly, but takes it, is not
/// stalled.
#[tokio::test]
async fn round3_a_slow_http2_reader_keeps_its_stream() {
    let (addr, server) = start(ConnLimits {
        active_io_timeout: Duration::from_millis(300),
        stream_io_timeout: Duration::from_millis(400),
        ..limits()
    })
    .await;
    let (mut client, driver) = h2_with_window(addr, 65_535).await;
    let (response, _) = client.send_request(h2_get("/big"), true).unwrap();
    let mut body = response.await.unwrap().into_body();
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(1500) {
        // About 64 KiB in each 100 ms.
        let mut taken = 0;
        while taken < 60_000 {
            let piece = body.data().await.unwrap().expect("still being read");
            taken += piece.len();
            body.flow_control().release_capacity(piece.len()).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    driver.abort();
    server.abort();
}

/// Round 3 (G3): the last piece of an answer may stay queued in h2, where the
/// stream's limit does not see it. The age limit ends that.
#[tokio::test]
async fn round3_answers_that_nobody_takes_do_not_stay_for_ever() {
    let (addr, server) = start(ConnLimits {
        active_io_timeout: Duration::from_millis(300),
        stream_io_timeout: Duration::from_millis(400),
        max_unproven_age: Duration::from_millis(600),
        ..limits()
    })
    .await;
    let (mut client, driver) = h2_with_window(addr, 1).await;
    let mut parked = Vec::new();
    for _ in 0..20 {
        let (response, _) = client.send_request(h2_get("/"), true).unwrap();
        parked.push(response.await.unwrap());
    }
    // Other requests go on until the server takes no more.
    let started = Instant::now();
    while let Ok((response, _)) = client.send_request(h2_get("/empty"), true) {
        if response.await.is_err() {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(3), "still served");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::timeout(Duration::from_secs(8), driver)
        .await
        .expect("the connection must be closed")
        .unwrap();
    drop(parked);
    server.abort();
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
async fn per_ip_cap_is_enforced() {
    let mut lim = limits();
    lim.max_connections = 8;
    lim.max_connections_per_ip = 2;
    let (addr, server) = start(lim).await;

    // Connections beyond max_connections_per_ip (2) are closed at once.
    let _c1 = TcpStream::connect(addr).await.unwrap();
    let _c2 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    read_until_closed(&mut c3, Duration::from_secs(1)).await;

    server.abort();
}

/// Round 3 (G1): the hosts of one LAN share one IPv6 /64. The cap counts
/// addresses, so a host that uses up its own does not lock out a neighbour.
#[tokio::test]
async fn round3_neighbours_in_one_ipv6_64_do_not_share_a_cap() {
    let two = ConnLimits {
        max_connections_per_ip: 2,
        ..limits()
    };
    let peers = vec!["fe80::10", "fe80::10", "fe80::10", "fe80::20"];
    let (addr, server) = start_with_peers(two, None, peers).await;
    let _held = silent(addr, 2).await;
    assert!(!is_served(addr).await, "the third of one address");
    assert!(is_served(addr).await, "its neighbour");
    server.abort();
}

/// A request whose body stops arriving is dropped once `active_io_timeout`
/// has passed, not earlier, and it gets no answer.
#[tokio::test]
async fn stalled_request_body_is_dropped() {
    let (addr, server) = start(ConnLimits {
        active_io_timeout: Duration::from_millis(300),
        ..limits()
    })
    .await;
    let started = Instant::now();
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\npartial")
        .await
        .unwrap();
    let got = read_until_closed(&mut stalled, Duration::from_secs(3)).await;
    assert!(
        got.is_empty(),
        "an incomplete request must not be answered: {}",
        String::from_utf8_lossy(&got)
    );
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "closed after {:?}",
        started.elapsed()
    );

    // The same request with its whole body is served.
    let mut whole = TcpStream::connect(addr).await.unwrap();
    whole
        .write_all(
            b"POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 7\r\n\r\npartial",
        )
        .await
        .unwrap();
    let got = read_until_closed(&mut whole, Duration::from_secs(3)).await;
    assert!(String::from_utf8_lossy(&got).ends_with("got 7"));
    server.abort();
}

/// Round 2 (gateway F2): HTTP/2 keep-alive pings and their answers are not
/// progress. A request body that stalls is dropped although the peer keeps
/// answering pings.
/// Reads one response head; fails when none arrives in time.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let read = async {
        while !head.ends_with(b"\r\n\r\n") {
            let byte = stream.read_u8().await.expect("the answer must arrive");
            head.push(byte);
        }
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("no answer in time");
    String::from_utf8(head).unwrap()
}

/// Round 3 (G1): a request is refused before its body has been read. The peer
/// can still finish sending, sees the answer, and goes on using the
/// connection. A peer that does not finish loses the connection.
#[tokio::test]
async fn round3_an_early_answer_arrives_and_keeps_the_connection() {
    let (addr, server) = start(ConnLimits {
        unread_body_timeout: Duration::from_millis(500),
        ..limits()
    })
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let part = vec![b'a'; 256 * 1024];
    for _ in 0..2 {
        stream
            .write_all(b"POST /refuse HTTP/1.1\r\nHost: t\r\nContent-Length: 4194304\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..16 {
            stream.write_all(&part).await.expect("still being read");
        }
        let head = read_head(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    }
    stream
        .write_all(b"GET /empty HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 204"), "{head}");

    stream
        .write_all(b"POST /refuse HTTP/1.1\r\nHost: t\r\nContent-Length: 4194304\r\n\r\n")
        .await
        .unwrap();
    stream.write_all(&part).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    let rest = read_until_closed(&mut stream, Duration::from_secs(3)).await;
    assert!(rest.is_empty());
    server.abort();
}

/// Round 3 (G1): a client that asks first (`Expect: 100-continue`) is told to
/// go on only by a handler that wants the body.
#[tokio::test]
async fn round3_expect_continue_is_answered_or_refused() {
    let (addr, server) = start(limits()).await;
    let ask = |path: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\n\
             Content-Length: 4194304\r\n\r\n"
        )
    };
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(ask("/refuse").as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    let rest = read_until_closed(&mut stream, Duration::from_secs(3)).await;
    assert!(rest.is_empty(), "{}", String::from_utf8_lossy(&rest));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(ask("/big-echo").as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 100"), "{head}");
    stream.write_all(&vec![b'a'; 4_194_304]).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    server.abort();
}

#[tokio::test]
async fn stalled_http2_request_body_is_dropped_although_pings_are_answered() {
    let (addr, server) = start(ConnLimits {
        active_io_timeout: Duration::from_millis(400),
        h2_keepalive_interval: Duration::from_millis(50),
        h2_keepalive_timeout: Duration::from_secs(10),
        ..limits()
    })
    .await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let started = Instant::now();
    // The connection task answers every PING of the server.
    let driver = tokio::spawn(conn);
    let req = Request::post("http://test/echo").body(()).unwrap();
    let (_response, mut body) = client.send_request(req, false).unwrap();
    body.send_data(Bytes::from_static(b"partial"), false)
        .unwrap();

    tokio::time::timeout(Duration::from_secs(4), driver)
        .await
        .expect("server must close the stalled connection")
        .ok();
    assert!(
        started.elapsed() >= Duration::from_millis(350),
        "closed after {:?}",
        started.elapsed()
    );
    server.abort();
}

/// Round 2 (gateway F3): a response that is still being sent keeps its
/// connection, however short the idle timeout is. Once the body has ended the
/// idle timeout applies again.
#[tokio::test]
async fn response_in_progress_is_not_cut_by_the_idle_timeout() {
    let (addr, server) = start(ConnLimits {
        idle_timeout: Duration::from_millis(200),
        ..limits()
    })
    .await;
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    // Keep-alive: only the idle timeout closes this connection.
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let got = read_until_closed(&mut stream, Duration::from_secs(5)).await;
    let got = String::from_utf8_lossy(&got);
    for i in 0..SLOW_PIECES {
        assert!(
            got.contains(&format!("piece{i};")),
            "piece {i} missing: {got}"
        );
    }
    assert!(got.ends_with("0\r\n\r\n"), "body must be complete: {got}");
    assert!(started.elapsed() >= SLOW_PIECE_PAUSE * u32::from(SLOW_PIECES));
    server.abort();
}

/// A response that the handler produced as one buffer is still being sent as
/// long as the peer has not taken it: a reader that pauses for longer than
/// the idle timeout gets the whole body.
#[tokio::test]
async fn large_response_to_a_slow_reader_is_not_cut_by_the_idle_timeout() {
    let (addr, server) = start(ConnLimits {
        idle_timeout: Duration::from_millis(200),
        ..limits()
    })
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /big HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    // Read nothing for several idle timeouts: the socket buffers fill up and
    // the rest of the body waits in the server.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let got = read_until_closed(&mut stream, Duration::from_secs(20)).await;
    let head_end = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head")
        + 4;
    assert!(got.starts_with(b"HTTP/1.1 200"));
    assert_eq!(got.len() - head_end, BIG_BYTES, "the body must be complete");
    server.abort();
}

/// The other side of it: a peer that asks for a response and never reads it
/// is dropped once nothing has moved for `active_io_timeout`.
#[tokio::test]
async fn response_that_nobody_reads_is_dropped() {
    let (addr, server) = start(ConnLimits {
        active_io_timeout: Duration::from_millis(300),
        ..limits()
    })
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /big HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    // Long enough for the socket buffers to fill and the timeout to pass.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // What is left in the socket buffers can still be read; then the
    // connection turns out to be closed, far short of the whole body.
    let got = read_until_closed(&mut stream, Duration::from_secs(10)).await;
    assert!(
        got.len() < BIG_BYTES / 2,
        "the server kept sending: {} bytes",
        got.len()
    );
    server.abort();
}

/// The same over HTTP/2, where the idle check used to cut a download whenever
/// no other request arrived on the connection.
#[tokio::test]
async fn http2_response_in_progress_is_not_cut_by_the_idle_timeout() {
    let (addr, server) = start(ConnLimits {
        idle_timeout: Duration::from_millis(200),
        ..limits()
    })
    .await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let driver = tokio::spawn(conn);
    let req = Request::get("http://test/slow").body(()).unwrap();
    let (response, _) = client.send_request(req, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("response head")
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.data())
        .await
        .expect("response body must keep coming")
    {
        let chunk = chunk.expect("the stream must not be reset");
        body.flow_control().release_capacity(chunk.len()).unwrap();
        got.extend_from_slice(&chunk);
    }
    let got = String::from_utf8_lossy(&got);
    for i in 0..SLOW_PIECES {
        assert!(
            got.contains(&format!("piece{i};")),
            "piece {i} missing: {got}"
        );
    }

    // With nothing in flight the idle connection is closed, with GOAWAY.
    tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .expect("idle connection must be closed")
        .unwrap()
        .expect("a graceful close is no connection error");
    server.abort();
}

/// Round 2 (gateway F1): the server announces a small number of concurrent
/// streams instead of hyper's default of 200.
#[tokio::test]
async fn http2_concurrent_streams_are_capped() {
    for (configured, expected) in [(None, 32), (Some(3), 3)] {
        let mut lim = limits();
        if let Some(n) = configured {
            lim.h2_max_concurrent_streams = n;
        } else {
            lim.h2_max_concurrent_streams = ConnLimits::default().h2_max_concurrent_streams;
        }
        let (addr, server) = start(lim).await;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        let driver = tokio::spawn(conn);
        // One round trip, so that the server's SETTINGS have been applied.
        let req = Request::get("http://test/").body(()).unwrap();
        let (response, _) = client.send_request(req, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("response head")
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(client.current_max_send_streams(), expected);
        driver.abort();
        server.abort();
    }
}

/// The request and response wrappers of the listener leave the protocol
/// upgrade alone: a WebSocket session is established and works.
#[tokio::test]
async fn websocket_upgrade_passes_through_the_listener() {
    use tokio_tungstenite::tungstenite::Message;

    let (addr, server) = start(ConnLimits {
        idle_timeout: Duration::from_millis(200),
        ..limits()
    })
    .await;
    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(format!("ws://{addr}/ws")),
    )
    .await
    .expect("handshake in time")
    .expect("upgrade");
    for text in ["one", "two"] {
        ws.send(Message::Text(text.into())).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("reply in time")
            .expect("open")
            .unwrap();
        assert_eq!(reply, Message::Text(format!("echo:{text}").into()));
        // The HTTP idle timeout is not the session's: its own timeouts apply.
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    server.abort();
}
