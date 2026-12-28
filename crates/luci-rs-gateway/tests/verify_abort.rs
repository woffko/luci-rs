//! The broker counts a password as entered only for somebody who still waits
//! for the answer. For that the gateway has to close its connection to the
//! broker as soon as the browser has given the request up.
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::http::Request;
use bytes::Bytes;
use luci_rs_broker::protocol::BrokerResponse;
use luci_rs_gateway::broker_client::UnixBrokerClient;
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_router, AppState};
use luci_rs_gateway::serve::{serve_listener, ConnLimits};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const PATH: &str = "/api/auth/verify";
const COOKIE: &str = "luci_rs_sid=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BODY: &str = r#"{"password":"pw"}"#;

/// Takes the check of the password and answers nothing. The gateway asks for
/// the session first.
async fn asked(broker: &UnixListener) -> BufReader<UnixStream> {
    loop {
        let (stream, _) = timeout(WAIT, broker.accept()).await.unwrap().unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        let read = timeout(WAIT, stream.read_line(&mut line)).await;
        read.unwrap().unwrap();
        if line.contains("verify-password") {
            return stream;
        }
        assert!(line.contains("session-info"), "{line}");
        let session = BrokerResponse::ok(json!({ "username": "root", "csrf": "t" }));
        let answer = serde_json::to_string(&session).unwrap() + "\n";
        stream.write_all(answer.as_bytes()).await.unwrap();
    }
}

async fn still_waits(stream: &mut BufReader<UnixStream>) -> bool {
    let read = stream.read_u8();
    timeout(Duration::from_millis(200), read).await.is_err()
}

/// Round 4 (S3): leaving the page is what takes the password back.
#[tokio::test]
async fn the_broker_sees_that_the_browser_gave_the_password_check_up() {
    let dir = std::env::temp_dir().join(format!("lrs-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("broker.sock");
    let broker = UnixListener::bind(&socket).unwrap();
    let config = GatewayConfig {
        secure_cookies: false,
        ..GatewayConfig::default()
    };
    let state = Arc::new(AppState::new(config, UnixBrokerClient::new(&socket), None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = ConnLimits::default();
    let server = tokio::spawn(serve_listener(listener, None, build_router(state), limits));

    // HTTP/1.1: the browser closes the connection.
    let mut browser = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST {PATH} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nCookie: {COOKIE}\r\n\
         X-CSRF-Token: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{BODY}",
        BODY.len()
    );
    browser.write_all(request.as_bytes()).await.unwrap();
    let mut at_broker = asked(&broker).await;
    assert!(still_waits(&mut at_broker).await);
    drop(browser);
    assert!(!still_waits(&mut at_broker).await);

    // HTTP/2: it resets the stream, the connection stays.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tcp).await.unwrap();
    let connection = tokio::spawn(connection);
    let request = Request::post(format!("http://{addr}{PATH}"))
        .header("Origin", format!("http://{addr}"))
        .header("Cookie", COOKIE)
        .header("X-CSRF-Token", "t")
        .header("Content-Type", "application/json")
        .body(())
        .unwrap();
    let (answer, mut body) = client.send_request(request, false).unwrap();
    body.send_data(Bytes::from_static(BODY.as_bytes()), true)
        .unwrap();
    let mut at_broker = asked(&broker).await;
    assert!(still_waits(&mut at_broker).await);
    body.send_reset(h2::Reason::CANCEL);
    drop(answer);
    assert!(!still_waits(&mut at_broker).await);
    assert!(!connection.is_finished());

    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

/// The same for a log-in, which makes no session then. It waits at the broker
/// in a task of its own.
#[tokio::test]
async fn the_broker_sees_that_the_browser_gave_the_log_in_up() {
    let dir = std::env::temp_dir().join(format!("lrs-login-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("broker.sock");
    let broker = UnixListener::bind(&socket).unwrap();
    let config = GatewayConfig {
        secure_cookies: false,
        ..GatewayConfig::default()
    };
    let state = Arc::new(AppState::new(config, UnixBrokerClient::new(&socket), None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = ConnLimits::default();
    let server = tokio::spawn(serve_listener(listener, None, build_router(state), limits));

    let body = r#"{"username":"root","password":"pw"}"#;
    let mut browser = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST /api/auth/login HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    browser.write_all(request.as_bytes()).await.unwrap();
    let (stream, _) = timeout(WAIT, broker.accept()).await.unwrap().unwrap();
    let mut at_broker = BufReader::new(stream);
    let mut line = String::new();
    let read = timeout(WAIT, at_broker.read_line(&mut line)).await;
    read.unwrap().unwrap();
    assert!(line.contains("\"login\""), "{line}");
    assert!(still_waits(&mut at_broker).await);
    drop(browser);
    assert!(!still_waits(&mut at_broker).await);

    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}
