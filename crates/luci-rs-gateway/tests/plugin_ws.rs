//! What the gateway does for a plugin with pages and a WebSocket: it serves
//! the pages, asks the broker for tickets and carries frames between the
//! browser and the daemon of the plugin.
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use futures_util::{SinkExt, StreamExt};
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_gateway::broker_client::{BoxFuture, BrokerClient, BrokerClientError};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_router, AppState};
use luci_rs_gateway::security::RequestScheme;
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::time::{timeout, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const WAIT: Duration = Duration::from_secs(5);
const OPEN: &[u8] = b"\x04{\"op\":\"open_session\",\"ticket\":\"a.b\"}";
const COOKIE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A broker with one session, which can be ended.
#[derive(Debug, Clone, Default)]
struct OneSession {
    ended: Arc<AtomicBool>,
    /// The operator has none of the groups of any plugin.
    no_groups: Arc<AtomicBool>,
    /// The answer to that question takes a while.
    slow: Arc<AtomicBool>,
    asked: Arc<Mutex<Vec<BrokerRequest>>>,
}

impl BrokerClient for OneSession {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>> {
        self.asked.lock().unwrap().push(req.clone());
        let live = !self.ended.load(Ordering::SeqCst);
        let no_groups = self.no_groups.load(Ordering::SeqCst);
        let slow = self.slow.load(Ordering::SeqCst);
        Box::pin(async move {
            if slow && matches!(req, BrokerRequest::AuthorizePluginWs { .. }) {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Ok(match req {
                BrokerRequest::SessionInfo { cookie, .. } if live && cookie == COOKIE => {
                    BrokerResponse::ok(json!({"username": "root", "csrf": "token"}))
                }
                BrokerRequest::SessionInfo { .. } => BrokerResponse::err(401, "session expired"),
                BrokerRequest::AuthorizePluginWs { cookie, .. } => {
                    if !live || cookie != COOKIE {
                        BrokerResponse::err(401, "session expired")
                    } else if no_groups {
                        BrokerResponse::err(403, "no access to this plugin")
                    } else {
                        BrokerResponse::ok(json!({"authorized": true}))
                    }
                }
                BrokerRequest::AuthorizePlugin { .. } => {
                    BrokerResponse::ok(json!({"username": "root", "write": true}))
                }
                BrokerRequest::IssuePluginWsTicket { confirm_id, .. } => match confirm_id {
                    Some(_) => BrokerResponse::ok(json!({"ticket": "a.b"})),
                    None => {
                        let mut resp = BrokerResponse::err(428, "enter your password again");
                        resp.result = Some(json!({"step_up_required": true}));
                        resp
                    }
                },
                BrokerRequest::ApproveConfirm { .. } => BrokerResponse::ok(Value::Null),
                other => panic!("{other:?}"),
            })
        })
    }
}

impl OneSession {
    /// How often it was told that somebody is there.
    fn touched(&self) -> usize {
        let asked = self.asked.lock().unwrap();
        let touch =
            |r: &&BrokerRequest| matches!(r, BrokerRequest::SessionInfo { touch: true, .. });
        asked.iter().filter(touch).count()
    }
}

struct Fixture {
    dir: PathBuf,
    addr: SocketAddr,
    broker: OneSession,
    state: Arc<AppState<OneSession>>,
    daemon: UnixListener,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

type Browser = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

impl Fixture {
    async fn new(name: &str) -> Self {
        Self::with(name, Duration::from_secs(30)).await
    }

    async fn with(name: &str, ws_ping_interval: Duration) -> Self {
        let dir = std::env::temp_dir().join(format!("lrs-gpw-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let www = dir.join("apps/native-console/www");
        fs::create_dir_all(www.join("lib")).unwrap();
        fs::create_dir_all(dir.join("sockets")).unwrap();
        let socket = dir.join("sockets/console.sock");
        let kind = |id: &str, socket: &PathBuf| {
            json!({
                "type": "socket", "socket_path": socket, "ws_socket": socket,
                "static_dir": dir.join("apps").join(id).join("www"),
                "ticket_key_path": "/var/run/luci-rs-broker-keys/console.key",
                "ws_profiles": { "view": { "acl": "console-view" } }
            })
        };
        let bare = json!({"type": "socket", "socket_path": dir.join("sockets/bare.sock")});
        for (id, kind) in [
            ("native-console", kind("native-console", &socket)),
            (
                "native-gone",
                kind("native-gone", &dir.join("sockets/gone.sock")),
            ),
            ("native-bare", bare),
        ] {
            let manifest = json!({
                "id": id, "title": id, "app_id": id,
                "route": format!("admin/services/{id}"), "kind": kind,
            });
            fs::write(dir.join(format!("apps/{id}.json")), manifest.to_string()).unwrap();
        }
        fs::write(www.join("index.html"), "<!doctype html>console").unwrap();
        fs::write(www.join("lib/app.js"), "// app").unwrap();
        fs::write(dir.join("secret.txt"), "secret").unwrap();
        fs::write(dir.join("apps/native-console/notes.txt"), "secret").unwrap();
        symlink(dir.join("secret.txt"), www.join("link.txt")).unwrap();

        let config = GatewayConfig {
            plugins_dir: dir.join("apps"),
            plugin_socket_root: dir.join("sockets"),
            secure_cookies: false,
            ws_session_check_interval: Duration::from_millis(100),
            ws_ping_interval,
            ..GatewayConfig::default()
        };
        let broker = OneSession::default();
        let state = Arc::new(AppState::new(config, broker.clone(), None));
        let router = build_router(Arc::clone(&state)).layer(axum::Extension(RequestScheme::Http));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let service = router.into_make_service_with_connect_info::<SocketAddr>();
            let _ = axum::serve(listener, service).await;
        });
        let daemon = UnixListener::bind(socket).unwrap();
        Self {
            dir,
            addr,
            broker,
            state,
            daemon,
            server,
        }
    }

    /// One request as it stands, without a client that tidies the path up.
    async fn http(&self, head: &str, body: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        let request = format!(
            "{head}\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            self.addr,
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        timeout(WAIT, stream.read_to_string(&mut answer))
            .await
            .unwrap()
            .unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status = head[9..12].parse().unwrap();
        (status, head.to_ascii_lowercase(), body.to_owned())
    }

    async fn page(&self, path: &str) -> (u16, String, String) {
        let head = format!("GET {path} HTTP/1.1\r\nCookie: luci_rs_sid={COOKIE}");
        self.http(&head, "").await
    }

    async fn connect(&self, plugin: &str, cookie: &str, origin: &str) -> Result<Browser, u16> {
        let url = format!("ws://{}/ws/app/{plugin}", self.addr);
        let mut req = url.into_client_request().unwrap();
        let h = req.headers_mut();
        h.insert("Origin", origin.parse().unwrap());
        h.insert("Cookie", format!("luci_rs_sid={cookie}").parse().unwrap());
        match tokio_tungstenite::connect_async(req).await {
            Ok((ws, _)) => Ok(ws),
            Err(WsError::Http(resp)) => Err(resp.status().as_u16()),
            Err(e) => panic!("{e}"),
        }
    }

    /// A browser and the end of the daemon, before the first frame.
    async fn pair(&self) -> (Browser, UnixStream) {
        let origin = format!("http://{}", self.addr);
        let browser = self.connect("native-console", COOKIE, &origin).await;
        let (daemon, _) = timeout(WAIT, self.daemon.accept()).await.unwrap().unwrap();
        (browser.unwrap(), daemon)
    }

    /// Every place has been given back.
    async fn all_ended(&self) {
        let free = async {
            while self.state.ws_slots.in_use() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(WAIT, free).await.expect("a session goes on");
    }

    /// The same with a session that is open.
    async fn session(&self) -> (Browser, UnixStream) {
        let (mut browser, mut daemon) = self.pair().await;
        say(&mut browser, OPEN).await;
        assert_eq!(take(&mut daemon).await[0], 0x04);
        (browser, daemon)
    }
}

async fn say(browser: &mut Browser, frame: &[u8]) {
    let frame = Message::Binary(frame.to_vec().into());
    browser.send(frame).await.unwrap();
}

async fn take(daemon: &mut UnixStream) -> Vec<u8> {
    let read = async {
        let mut frame = vec![0; daemon.read_u32().await.unwrap() as usize];
        daemon.read_exact(&mut frame).await.unwrap();
        frame
    };
    timeout(WAIT, read).await.unwrap()
}

/// The daemon's end sees that nobody is there, and nothing before that.
async fn left(daemon: &mut UnixStream) {
    let n = timeout(WAIT, daemon.read(&mut [0; 16])).await.unwrap();
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
}

async fn give(daemon: &mut UnixStream, frame: &[u8]) {
    daemon.write_u32(frame.len() as u32).await.unwrap();
    daemon.write_all(frame).await.unwrap();
}

async fn hear(browser: &mut Browser) -> Vec<u8> {
    match timeout(WAIT, browser.next()).await.unwrap() {
        Some(Ok(Message::Binary(frame))) => frame.to_vec(),
        other => panic!("{other:?}"),
    }
}

/// Code and reason that the browser is told at the end.
async fn told(browser: &mut Browser) -> (u16, String) {
    match timeout(WAIT, browser.next()).await.unwrap() {
        Some(Ok(Message::Close(Some(close)))) => (close.code.into(), close.reason.to_string()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn pages_are_for_a_session_and_stay_in_their_directory() {
    let f = Fixture::new("pages").await;
    for path in [
        "/app/native-console/",
        "/app/native-console/index.html?mode=luci-rs",
    ] {
        let (status, head, body) = f.page(path).await;
        assert_eq!((status, body.as_str()), (200, "<!doctype html>console"));
        for line in [
            "content-type: text/html",
            "cache-control: no-store",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "x-frame-options: sameorigin",
            "content-security-policy: default-src 'none'; script-src 'self'; style-src 'self' \
             'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; \
             frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
        ] {
            assert_eq!(head.matches(line).count(), 1, "{path}: {line}\n{head}");
        }
    }
    let (status, head, _) = f.page("/app/native-console/lib/app.js").await;
    assert!(
        status == 200 && head.contains("content-type: application/javascript"),
        "{head}"
    );

    for path in [
        "/app/native-console/missing.js",
        "/app/native-console/lib",
        "/app/native-console/link.txt",
        "/app/native-console/../notes.txt",
        "/app/native-console/..%2fnotes.txt",
        "/app/native-console/%2e%2e/notes.txt",
        "/app/native-console/lib/../../notes.txt",
        "/app/native-console/%2fetc/passwd",
        "/app/native-gone/index.html",
        "/app/native-bare/index.html",
        "/app/other/index.html",
        "/app/..%2f..%2f/secret.txt",
    ] {
        let (status, _, body) = f.page(path).await;
        assert_eq!(status, 404, "{path}: {body}");
        assert!(!body.contains("secret"), "{path}");
    }
    let (status, head, body) = f.http("GET /app/native-console/ HTTP/1.1", "").await;
    assert!(status == 401 && !body.contains("console"), "{body}");
    assert!(head.contains("content-security-policy: default-src 'none'"));
    f.broker.ended.store(true, Ordering::SeqCst);
    assert_eq!(f.page("/app/native-console/").await.0, 401);
}

#[tokio::test]
async fn the_shell_learns_what_a_plugin_has() {
    let f = Fixture::new("told").await;
    for (id, has) in [("native-console", true), ("native-bare", false)] {
        let (status, _, body) = f.page(&format!("/api/plugins/{id}/manifest")).await;
        let told: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(status, 200);
        assert_eq!(told["result"]["has_ws"], has, "{body}");
        assert_eq!(told["result"]["has_static_ui"], has, "{body}");
        assert_eq!(told["result"]["app_id"], id, "{body}");
        // Round 4 (G9): but not where the device keeps it.
        for path in [
            "socket_path",
            "ws_socket",
            "static_dir",
            "ticket_key",
            ".sock",
            "/www",
        ] {
            assert!(!body.contains(path), "{path}: {body}");
        }
    }
}

/// Round 4 (G9): the browser was told the path of the socket and the message
/// of the system.
#[tokio::test]
async fn an_action_that_fails_does_not_tell_the_paths() {
    let f = Fixture::new("action").await;
    let head = |id: &str| {
        format!(
            "POST /api/plugins/{id}/action HTTP/1.1\r\nOrigin: http://{}\r\n\
             Content-Type: application/json\r\nCookie: luci_rs_sid={COOKIE}\r\n\
             X-CSRF-Token: token",
            f.addr
        )
    };
    let (bare, console) = (head("native-bare"), head("native-console"));
    let status = r#"{"action":"status"}"#;
    let error = |body: &str| serde_json::from_str::<Value>(body).unwrap()["error"].clone();
    // The socket is not there, or a file, or nobody listens.
    let socket = f.dir.join("sockets/bare.sock");
    for step in 0..3 {
        match step {
            0 => {}
            1 => fs::write(&socket, "").unwrap(),
            _ => {
                fs::remove_file(&socket).unwrap();
                drop(UnixListener::bind(&socket).unwrap());
            }
        }
        let (code, _, body) = f.http(&bare, status).await;
        assert_eq!(
            (code, error(&body)),
            (502, json!("the plugin is not running"))
        );
    }
    // A daemon that answers, first with something else.
    for (answer, code, told) in [
        ("secret\n", 502, json!("the plugin gave no proper answer")),
        ("", 502, json!("the plugin gave no proper answer")),
        ("{\"ok\":false,\"error\":\"no\"}\n", 400, json!("no")),
        ("{\"ok\":true}\n", 200, Value::Null),
    ] {
        let daemon = async {
            let (mut stream, _) = f.daemon.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\n") {
                stream.read_buf(&mut request).await.unwrap();
            }
            stream.write_all(answer.as_bytes()).await.unwrap();
        };
        let ((), (got, _, body)) = tokio::join!(daemon, f.http(&console, status));
        assert_eq!((got, error(&body)), (code, told), "{answer}");
    }
}

/// Round 4: a signed-in page could open as many connections to a slow daemon
/// as the gateway has descriptors.
#[tokio::test]
async fn a_slow_daemon_does_not_take_all_connections() {
    let f = Fixture::new("slow-action").await;
    let head = format!(
        "POST /api/plugins/native-console/action HTTP/1.1\r\nOrigin: http://{}\r\n\
         Content-Type: application/json\r\nCookie: luci_rs_sid={COOKIE}\r\n\
         X-CSRF-Token: token",
        f.addr
    );
    let asked = 50;
    let ask = async {
        let one = |_| f.http(&head, r#"{"action":"status"}"#);
        futures_util::future::join_all((0..asked).map(one)).await
    };
    let daemon = async {
        let (mut open, mut most, mut answered) = (Vec::new(), 0, 0);
        while answered < asked {
            // Nobody else should come once all places are taken.
            let wait = if open.len() < 32.min(asked - answered) {
                Duration::from_secs(10)
            } else {
                Duration::from_millis(300)
            };
            match timeout(wait, f.daemon.accept()).await {
                Ok(next) => open.push(next.unwrap().0),
                Err(_) => {
                    most = most.max(open.len());
                    for mut stream in open.drain(..) {
                        stream.write_all(b"{\"ok\":true}\n").await.unwrap();
                        answered += 1;
                    }
                }
            }
        }
        most
    };
    let (answers, most) = tokio::join!(ask, daemon);
    assert_eq!(most, 32);
    assert!(answers.iter().all(|(status, ..)| *status == 200));
}

#[tokio::test]
async fn a_ticket_is_asked_for_from_the_same_origin_only() {
    let f = Fixture::new("ticket").await;
    let ask = |origin: &str, extra: &str| {
        format!(
            "POST /api/plugins/native-console/ws-ticket HTTP/1.1\r\nOrigin: {origin}\r\n\
             Content-Type: application/json{extra}"
        )
    };
    let own = format!("http://{}", f.addr);
    let proof = format!("\r\nCookie: luci_rs_sid={COOKIE}\r\nX-CSRF-Token: token");
    let plain = r#"{"requested_profile":"view","confirm_id":null}"#;
    let confirmed = r#"{"requested_profile":"view","confirm_id":"c1"}"#;

    let (status, _, body) = f.http(&ask(&own, &proof), plain).await;
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status, 428);
    assert_eq!(answer["result"]["step_up_required"], true, "{body}");
    let (status, head, body) = f.http(&ask(&own, &proof), confirmed).await;
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((status, &answer["result"]["ticket"]), (200, &json!("a.b")));
    assert!(head.contains("cache-control: no-store"), "{head}");
    let last = f.broker.asked.lock().unwrap().pop();
    let Some(BrokerRequest::IssuePluginWsTicket {
        cookie,
        csrf,
        plugin_id,
        requested_profile,
        confirm_id,
        client_ip,
    }) = last
    else {
        panic!("{last:?}");
    };
    assert_eq!(
        [&cookie, &csrf, &plugin_id, &client_ip],
        [COOKIE, "token", "native-console", "127.0.0.1"]
    );
    assert_eq!(requested_profile.as_deref(), Some("view"));
    assert_eq!(confirm_id.as_deref(), Some("c1"));

    let asked = |f: &Fixture| {
        let asked = f.broker.asked.lock().unwrap();
        let ticket = |r: &&BrokerRequest| matches!(r, BrokerRequest::IssuePluginWsTicket { .. });
        asked.iter().filter(ticket).count()
    };
    let before = asked(&f);
    let foreign = f.http(&ask("http://192.0.2.1", &proof), confirmed).await;
    assert_eq!(foreign.0, 403);
    let no_csrf = format!("\r\nCookie: luci_rs_sid={COOKIE}");
    for missing in ["", no_csrf.as_str()] {
        let (status, ..) = f.http(&ask(&own, missing), confirmed).await;
        assert!(status == 401 || status == 403, "{status}");
    }
    assert_eq!(asked(&f), before);
}

/// Round 4 (S1): the broker compares what the operator was shown with what the
/// confirmation stands for. It can do so only if it is told.
#[tokio::test]
async fn an_approval_names_what_the_operator_was_shown() {
    let f = Fixture::new("approve").await;
    let head = format!(
        "POST /api/confirm HTTP/1.1\r\nOrigin: http://{}\r\nContent-Type: application/json\r\n\
         Cookie: luci_rs_sid={COOKIE}\r\nX-CSRF-Token: token",
        f.addr
    );
    let shown = json!({"plugin_id": "native-console", "profile": "admin"});
    for (body, expected) in [
        (json!({"confirm_id": "c1", "plugin_ws": shown}), Some(shown)),
        (json!({"confirm_id": "c1"}), None),
    ] {
        let (status, _, answer) = f.http(&head, &body.to_string()).await;
        assert_eq!(status, 200, "{answer}");
        let last = f.broker.asked.lock().unwrap().pop();
        let Some(BrokerRequest::ApproveConfirm {
            confirm_id,
            plugin_ws,
            ..
        }) = last
        else {
            panic!("{last:?}");
        };
        assert_eq!(confirm_id, "c1");
        let told = plugin_ws.map(|p| json!({"plugin_id": p.plugin_id, "profile": p.profile}));
        assert_eq!(told, expected);
    }
    // Something else in its place is no "nothing was shown".
    let odd = json!({"confirm_id": "c1", "plugin_ws": {"plugin": "native-console"}});
    let (status, ..) = f.http(&head, &odd.to_string()).await;
    assert!((400..500).contains(&status), "{status}");
}

#[tokio::test]
async fn frames_go_both_ways_and_only_the_allowed_ones() {
    let f = Fixture::new("frames").await;
    let (mut browser, mut daemon) = f.pair().await;
    say(&mut browser, OPEN).await;
    let opened = take(&mut daemon).await;
    assert_eq!(opened[0], 0x04);
    let message: Value = serde_json::from_slice(&opened[1..]).unwrap();
    assert_eq!(message, json!({"op": "open_session", "ticket": "a.b"}));

    let mut largest = vec![0x41; 64 * 1024 + 1];
    largest[0] = 0x00;
    for frame in [
        b"\x00ls\n".as_slice(),
        b"\x01{\"cols\":80,\"rows\":24}",
        b"\x02\x01",
        &largest,
        b"\x04{\"op\":\"kill_session\"}",
    ] {
        say(&mut browser, frame).await;
        assert_eq!(take(&mut daemon).await, frame);
    }
    // To the browser: not the tags that only it may send.
    for frame in [b"\x01{}".as_slice(), b"\x02\x01", b"\x07x"] {
        give(&mut daemon, frame).await;
    }
    for frame in [
        largest.as_slice(),
        b"\x03{\"event\":\"ready\"}",
        b"\x04{\"op\":\"session_opened\"}",
        b"\x00",
    ] {
        give(&mut daemon, frame).await;
        assert_eq!(hear(&mut browser).await, frame);
    }
    // The last words arrive before the end.
    give(&mut daemon, b"\x00bye").await;
    drop(daemon);
    assert_eq!(hear(&mut browser).await, b"\x00bye");
    assert_eq!(told(&mut browser).await, (1000, String::new()));
}

#[tokio::test]
async fn what_a_browser_must_not_send_ends_the_session() {
    let f = Fixture::new("refuse").await;
    let revoke = b"\x04{\"op\":\"revoke_session\",\"signed_revoke\":\"a.b\"}".as_slice();
    // Before the session is open, then after it.
    for frame in [
        b"\x00ls\n".as_slice(),
        b"\x04{\"op\":\"kill_session\"}",
        revoke,
    ] {
        let (mut browser, mut daemon) = f.pair().await;
        say(&mut browser, frame).await;
        assert_eq!(told(&mut browser).await.0, 1008, "{frame:?}");
        left(&mut daemon).await;
    }
    for frame in [revoke, OPEN, b"\x03{}", b"\x09", b""] {
        let (mut browser, mut daemon) = f.session().await;
        say(&mut browser, frame).await;
        assert_eq!(told(&mut browser).await.0, 1008, "{frame:?}");
        left(&mut daemon).await;
    }
    let (mut browser, mut daemon) = f.session().await;
    browser.send(Message::Text("ls".into())).await.unwrap();
    assert_eq!(told(&mut browser).await.0, 1003);
    left(&mut daemon).await;
    // One byte too long, and a large paste in one message.
    for length in [64 * 1024 + 2, 512 * 1024] {
        let (mut browser, mut daemon) = f.session().await;
        say(&mut browser, &vec![0; length]).await;
        let reason = "message too long".to_owned();
        assert_eq!(told(&mut browser).await, (1008, reason), "{length}");
        left(&mut daemon).await;
    }
    // A daemon that breaks the rules.
    for length in [0u32, 64 * 1024 + 2] {
        let (mut browser, mut daemon) = f.session().await;
        daemon.write_u32(length).await.unwrap();
        assert_eq!(told(&mut browser).await.0, 1011, "{length}");
    }
}

/// Round 4 (G5): every one of them was parsed and went on to the daemon.
#[tokio::test]
async fn the_end_of_a_session_is_asked_for_once() {
    let f = Fixture::new("kill").await;
    let kill = b"\x04{\"op\":\"kill_session\"}";
    let (mut browser, mut daemon) = f.session().await;
    // Somebody clicks twice. That is no reason to cut off the last output.
    for _ in 0..3 {
        say(&mut browser, kill).await;
    }
    say(&mut browser, b"\x00x").await;
    assert_eq!(take(&mut daemon).await, kill);
    assert_eq!(take(&mut daemon).await, b"\x00x");
    give(&mut daemon, b"\x00bye").await;
    drop(daemon);
    assert_eq!(hear(&mut browser).await, b"\x00bye");
    assert_eq!(told(&mut browser).await, (1000, String::new()));
    // What it must not send ends the connection after that, too.
    let large = [kill.as_slice(), &[b' '; 1000]].concat();
    for frame in [large.as_slice(), OPEN] {
        let (mut browser, _daemon) = f.session().await;
        say(&mut browser, kill).await;
        say(&mut browser, frame).await;
        assert_eq!(told(&mut browser).await.0, 1008, "{frame:?}");
    }
}

#[tokio::test]
async fn a_session_ends_with_the_web_session() {
    let f = Fixture::new("ends").await;
    let (mut browser, mut daemon) = f.session().await;
    // Nobody types, so nobody is reported as being there.
    tokio::time::sleep(Duration::from_millis(300)).await;
    give(&mut daemon, b"\x00output").await;
    assert_eq!(hear(&mut browser).await, b"\x00output");
    assert_eq!(f.broker.touched(), 1);
    // Typing is told once, not for every key.
    for _ in 0..20 {
        say(&mut browser, b"\x00x").await;
        assert_eq!(take(&mut daemon).await, b"\x00x");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(f.broker.touched(), 2);

    // Ended while a session is open, and between the upgrade and the ticket.
    let (mut late, mut late_daemon) = f.pair().await;
    f.broker.ended.store(true, Ordering::SeqCst);
    say(&mut late, OPEN).await;
    let ended = (1008, "session ended".to_owned());
    assert_eq!(told(&mut late).await, ended);
    left(&mut late_daemon).await;
    assert_eq!(told(&mut browser).await, ended);
    left(&mut daemon).await;
}

/// More than the buffers of a Unix socket hold, less than the gateway keeps.
async fn paste(browser: &mut Browser, blocks: usize) {
    for _ in 0..blocks {
        say(browser, &[0; 64 * 1024]).await;
    }
}

#[tokio::test]
async fn a_daemon_that_takes_no_input_does_not_hold_the_session() {
    let f = Fixture::with("full", Duration::from_secs(30)).await;
    // The browser leaves.
    let (mut browser, _daemon) = f.session().await;
    paste(&mut browser, 12).await;
    drop(browser);
    f.all_ended().await;
    // The web session ends.
    let (mut browser, _daemon) = f.session().await;
    paste(&mut browser, 12).await;
    f.broker.ended.store(true, Ordering::SeqCst);
    assert_eq!(told(&mut browser).await.0, 1008);
    drop(browser);
    f.all_ended().await;

    let f = Fixture::with("full-end", Duration::from_millis(300)).await;
    // The operator ends the session.
    let (mut browser, _daemon) = f.session().await;
    paste(&mut browser, 12).await;
    say(&mut browser, b"\x04{\"op\":\"kill_session\"}").await;
    let told = async {
        loop {
            match browser.next().await {
                Some(Ok(Message::Close(Some(close)))) => return u16::from(close.code),
                Some(Ok(Message::Ping(_))) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    assert_eq!(timeout(WAIT, told).await.unwrap(), 1000);
    drop(browser);
    f.all_ended().await;
    // More than the gateway keeps. The browser learns why that is the end. It
    // comes some time after the last word that fitted, however long the daemon
    // has taken nothing before.
    let (mut browser, _daemon) = f.session().await;
    paste(&mut browser, 12).await;
    let quiet = async {
        loop {
            let next = browser.next().await;
            assert!(matches!(next, Some(Ok(Message::Ping(_)))), "{next:?}");
        }
    };
    assert!(timeout(Duration::from_millis(1200), quiet).await.is_err());
    let full = Instant::now();
    let (mut to_gateway, mut from_gateway) = browser.split();
    let flood = async {
        loop {
            let frame = Message::Binary(vec![0; 64 * 1024].into());
            if to_gateway.send(frame).await.is_err() {
                return std::future::pending::<()>().await;
            }
        }
    };
    let told = async {
        loop {
            match from_gateway.next().await {
                Some(Ok(Message::Close(Some(close)))) => return close,
                Some(Ok(Message::Ping(_))) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    let close = tokio::select! {
        () = flood => unreachable!(),
        close = timeout(WAIT, told) => close.expect("the flood goes on"),
    };
    assert_eq!(u16::from(close.code), 1011);
    assert_eq!(close.reason.as_str(), "the plugin takes no input");
    assert!(full.elapsed() >= Duration::from_millis(800));
    drop((to_gateway, from_gateway));
    f.all_ended().await;
}

/// Reads one message in so many milliseconds, up to the end.
async fn read_slowly(browser: &mut Browser, pause: u64) -> (usize, u16) {
    let mut bytes = 0;
    loop {
        match timeout(WAIT, browser.next()).await.expect("nothing comes") {
            Some(Ok(Message::Binary(frame))) => bytes += frame.len(),
            Some(Ok(Message::Ping(_))) => {}
            Some(Ok(Message::Close(Some(close)))) => return (bytes, close.code.into()),
            other => panic!("after {bytes} bytes: {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(pause)).await;
    }
}

#[tokio::test]
async fn a_slow_browser_gets_all_of_the_output() {
    let mut block = vec![0; 4 + 64 * 1024];
    block[..4].copy_from_slice(&(64 * 1024u32).to_be_bytes());
    // The daemon ends the session while much of its output, and pings in it,
    // are still on their way. The browser answers those.
    let f = Fixture::with("slow-end", Duration::from_millis(500)).await;
    let (mut browser, mut daemon) = f.session().await;
    let print = async {
        for _ in 0..160 {
            daemon.write_all(&block).await.unwrap();
        }
        drop(daemon);
    };
    let ((), read) = tokio::join!(print, read_slowly(&mut browser, 10));
    assert_eq!(read, (160 * 64 * 1024, 1000));
    f.all_ended().await;
    // Its answers to the pings come late, behind all the output before them.
    let f = Fixture::with("slow", Duration::from_millis(400)).await;
    let (mut browser, mut daemon) = f.session().await;
    let print = async {
        for _ in 0..200 {
            daemon.write_all(&block).await.unwrap();
        }
        drop(daemon);
    };
    let ((), read) = tokio::join!(print, read_slowly(&mut browser, 25));
    assert_eq!(read, (200 * 64 * 1024, 1000));
    f.all_ended().await;
}

/// Round 4 (G9): a browser that does not answer the end of a session kept its
/// place for 90 s, whether it had kept up with the output or not.
#[tokio::test]
async fn a_browser_that_does_not_answer_the_end_gives_its_place_back() {
    let f = Fixture::new("no-answer").await;
    let (_silent, mut daemon) = f.session().await;
    give(&mut daemon, b"\x00bye").await;
    drop(daemon);
    let (mut talks, daemon) = f.session().await;
    drop(daemon);
    let talk = async {
        loop {
            // Until the gateway closes the connection.
            let _ = talks.send(Message::Binary(b"\x00x".to_vec().into())).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let ended = async {
        while f.state.ws_slots.in_use() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        () = talk => unreachable!(),
        ended = timeout(2 * WAIT, ended) => ended.expect("a session goes on"),
    }
}

/// But the end of a long output takes as long as it takes.
#[tokio::test]
async fn a_browser_far_behind_gets_the_output_after_the_end() {
    let f = Fixture::new("far-behind").await;
    let (browser, mut daemon) = f.session().await;
    let block = [&(64 * 1024u32).to_be_bytes()[..], &[0; 64 * 1024]].concat();
    // Until everything is full.
    let mut sent = 0;
    let pause = Duration::from_millis(300);
    while let Ok(n) = timeout(pause, daemon.write(&block[sent % block.len()..])).await {
        sent += n.unwrap();
    }
    let rest = sent.next_multiple_of(block.len()) - sent;
    let (mut to_gateway, mut from_gateway) = browser.split();
    let print = async {
        let rest = &block[block.len() - rest..];
        daemon.write_all(rest).await.unwrap();
        drop(daemon);
    };
    let read = async {
        let mut bytes = 0;
        loop {
            match timeout(WAIT, from_gateway.next())
                .await
                .expect("nothing comes")
            {
                Some(Ok(Message::Binary(frame))) => bytes += frame.len(),
                Some(Ok(Message::Close(Some(close)))) => return (bytes, u16::from(close.code)),
                other => panic!("after {bytes} bytes: {other:?}"),
            }
            // The page has something to say meanwhile.
            to_gateway
                .send(Message::Binary(b"\x02\x00".to_vec().into()))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let ((), read) = tokio::join!(print, read);
    assert_eq!(read, ((sent + rest) / block.len() * 64 * 1024, 1000));
    drop((to_gateway, from_gateway));
    f.all_ended().await;
}

#[tokio::test]
async fn a_slow_browser_gets_the_last_output_of_a_session_that_is_ended() {
    // The browser takes nothing for longer than the daemon has for the end.
    let f = Fixture::with("slow-kill", Duration::from_millis(800)).await;
    let (mut browser, daemon) = f.session().await;
    let (mut from_gateway, mut to_gateway) = daemon.into_split();
    let block = [&(64 * 1024u32).to_be_bytes()[..], &[0; 64 * 1024]].concat();
    let print = async {
        let mut sent = 0;
        let pause = Duration::from_millis(100);
        while let Ok(n) = timeout(pause, to_gateway.write(&block[sent % block.len()..])).await {
            sent += n.unwrap();
        }
        // Everything is full. The daemon obeys at once, but it has to get rid
        // of what it has begun to say.
        let mut kill = [0; 4 + 22];
        from_gateway.read_exact(&mut kill).await.unwrap();
        let rest = sent.next_multiple_of(block.len()) - sent;
        to_gateway
            .write_all(&block[block.len() - rest..])
            .await
            .unwrap();
        to_gateway.write_all(b"\0\0\0\x03\x03{}").await.unwrap();
        drop((from_gateway, to_gateway));
        (sent + rest) / block.len()
    };
    let read = async {
        say(&mut browser, b"\x04{\"op\":\"kill_session\"}").await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let (mut blocks, mut states) = (0, 0);
        loop {
            match timeout(WAIT, browser.next()).await.unwrap() {
                Some(Ok(Message::Binary(frame))) if frame[0] == 0 => blocks += 1,
                Some(Ok(Message::Binary(_))) => states += 1,
                Some(Ok(Message::Ping(_))) => {}
                Some(Ok(Message::Close(Some(close)))) => {
                    return (blocks, states, u16::from(close.code))
                }
                other => panic!("after {blocks} blocks: {other:?}"),
            }
        }
    };
    let (sent, read) = tokio::join!(print, read);
    assert_eq!(read, (sent, 1, 1000));
}

#[tokio::test]
async fn the_last_input_of_a_browser_that_leaves_reaches_the_daemon() {
    let f = Fixture::new("last-input").await;
    let mut last = b"\x00reboot\n".to_vec();
    // The gateway sees the input and the close at the same time.
    for blocks in [0; 30].into_iter().chain([12]) {
        let (mut browser, mut daemon) = f.session().await;
        for _ in 0..blocks {
            let block = Message::Binary(vec![0; 64 * 1024].into());
            browser.feed(block).await.unwrap();
        }
        let word = Message::Binary(last.clone().into());
        browser.feed(word).await.unwrap();
        browser.close(None).await.unwrap();
        // The daemon is busy with something else, its own output above all.
        if blocks > 0 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            give(&mut daemon, &[0; 64 * 1024]).await;
        }
        let mut got = Vec::new();
        // It may be told that nobody has read its output.
        let _ = timeout(WAIT, daemon.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got.len(), blocks * (4 + 64 * 1024) + 4 + last.len());
        assert!(got.ends_with(&last));
    }
    f.all_ended().await;
    // Not when the web session is over.
    let (mut browser, mut daemon) = f.session().await;
    paste(&mut browser, 12).await;
    last = b"\x00too late\n".to_vec();
    f.broker.ended.store(true, Ordering::SeqCst);
    say(&mut browser, &last).await;
    assert_eq!(told(&mut browser).await.0, 1008);
    let mut got = Vec::new();
    let _ = timeout(WAIT, daemon.read_to_end(&mut got)).await.unwrap();
    assert!(!got.ends_with(&last));
}

#[tokio::test]
async fn a_browser_that_is_gone_or_reads_nothing_is_noticed() {
    let f = Fixture::with("quiet", Duration::from_millis(100)).await;
    // One that is there answers the pings and keeps its quiet session. A frame
    // of the daemon that comes in two parts, a ping between them, is whole.
    let (mut browser, mut daemon) = f.session().await;
    let slow = async {
        daemon.write_all(&[0, 0, 0, 4, 0, b'a']).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1000)).await;
        daemon.write_all(b"bc").await.unwrap();
    };
    let pings = async {
        let mut pings = 0;
        loop {
            match browser.next().await {
                Some(Ok(Message::Ping(_))) => pings += 1,
                Some(Ok(Message::Binary(frame))) => return (pings, frame),
                other => panic!("{other:?}"),
            }
        }
    };
    let ((), (pings, frame)) = timeout(WAIT, async { tokio::join!(slow, pings) })
        .await
        .unwrap();
    assert_eq!(frame.as_ref(), b"\x00abc");
    assert!(pings >= 3, "{pings}");
    drop(browser);
    f.all_ended().await;
    // One that says nothing any more, its connection still open.
    let (_browser, mut daemon) = f.session().await;
    left(&mut daemon).await;
    f.all_ended().await;
    // One that takes nothing while a program prints.
    let (_browser, mut daemon) = f.session().await;
    let mut block = vec![0; 4 + 64 * 1024];
    block[..4].copy_from_slice(&(64 * 1024u32).to_be_bytes());
    let print = async { while daemon.write_all(&block).await.is_ok() {} };
    timeout(WAIT, print).await.expect("the output goes on");
    f.all_ended().await;
}

#[tokio::test]
async fn a_browser_that_closes_properly_gets_an_answer() {
    let f = Fixture::new("close").await;
    let (mut browser, mut daemon) = f.session().await;
    browser.close(None).await.unwrap();
    let answer = timeout(WAIT, browser.next()).await.unwrap();
    assert!(
        matches!(answer, Some(Ok(Message::Close(_))) | None),
        "{answer:?}"
    );
    left(&mut daemon).await;
}

#[tokio::test]
async fn a_refusal_comes_before_the_upgrade() {
    let f = Fixture::new("before").await;
    let own = format!("http://{}", f.addr);
    let status = |r: Result<Browser, u16>| r.err();
    let foreign = f
        .connect("native-console", COOKIE, "http://192.0.2.1")
        .await;
    assert_eq!(status(foreign), Some(403));
    let stranger = f.connect("native-console", "nobody", &own).await;
    assert_eq!(status(stranger), Some(401));
    // Nobody without a right to the plugin takes a place or a connection of
    // the daemon.
    f.broker.no_groups.store(true, Ordering::SeqCst);
    for _ in 0..10 {
        let refused = f.connect("native-console", COOKIE, &own).await;
        assert_eq!(status(refused), Some(403));
        assert_eq!(f.state.ws_slots.in_use(), 0);
    }
    // Not for the time of the question either.
    f.broker.slow.store(true, Ordering::SeqCst);
    let mut waiting = Box::pin(f.connect("native-console", COOKIE, &own));
    let early = timeout(Duration::from_millis(150), &mut waiting).await;
    assert!(early.is_err(), "the question is still open");
    assert_eq!(f.state.ws_slots.in_use(), 0);
    assert_eq!(status(waiting.await), Some(403));
    f.broker.slow.store(false, Ordering::SeqCst);
    let reached = timeout(Duration::from_millis(100), f.daemon.accept()).await;
    assert!(reached.is_err(), "the daemon was reached");
    f.broker.no_groups.store(false, Ordering::SeqCst);
    // The place is given back when the browser goes away.
    let (browser, mut daemon) = f.session().await;
    assert_eq!(f.state.ws_slots.in_use(), 1);
    drop(browser);
    left(&mut daemon).await;
    f.all_ended().await;
    // Four for one address, like the other terminals.
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(f.session().await);
    }
    let fifth = f.connect("native-console", COOKIE, &own).await;
    assert_eq!(status(fifth), Some(503));
    drop(open);
    f.all_ended().await;
    // The daemon is not running.
    fs::remove_file(f.dir.join("sockets/console.sock")).unwrap();
    let nobody = f.connect("native-console", COOKIE, &own).await;
    assert_eq!(status(nobody), Some(502));
    assert_eq!(f.state.ws_slots.in_use(), 0);
}
