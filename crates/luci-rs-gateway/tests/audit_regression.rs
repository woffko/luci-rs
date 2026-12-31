//! Regression tests for the findings of the security audits of 2026-12 on the
//! gateway side.
//! Each test asserts the fixed behaviour.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use bytes::Bytes;
use http_body_util::BodyExt;
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse, Connection};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_gateway::broker_client::{
    BrokerClient, BrokerClientError, InProcessBrokerClient, UnixBrokerClient,
};
use luci_rs_gateway::budget::{BodyBudgetConfig, BODY_COST_FACTOR};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{
    build_plain_http_router, build_router, build_router_with_budget, AppState,
};
use luci_rs_gateway::serve::{serve_accept_loop, serve_listener, ConnLimits, PeerConn};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

type AccessFn = fn(&str, &str, &str) -> bool;

#[derive(Debug)]
struct MockUbus {
    access: Arc<Mutex<AccessFn>>,
    calls: Arc<Mutex<Vec<String>>>,
    /// ACL groups that `session list` reports for every session.
    groups: Arc<Mutex<Vec<String>>>,
}

impl UbusTransport for MockUbus {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{object}.{method}"));
        let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let out = match (object, method) {
            ("session", "login") => {
                if s("password") == "pw" {
                    json!({"ubus_rpc_session": "rpcd-sid"})
                        .as_object()
                        .cloned()
                        .unwrap()
                } else {
                    Map::new()
                }
            }
            ("session", "access") => {
                let access = *self.access.lock().unwrap();
                let ok = access(&s("scope"), &s("object"), &s("function"));
                json!({ "access": ok }).as_object().cloned().unwrap()
            }
            ("session", "list") => {
                let groups: Map<String, Value> = self
                    .groups
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|g| (g.clone(), json!(["read", "write"])))
                    .collect();
                json!({ "acls": { "access-group": groups } })
                    .as_object()
                    .cloned()
                    .unwrap()
            }
            _ => Map::new(),
        };
        Box::pin(async move { Ok(out) })
    }
}

struct Env {
    dir: PathBuf,
    dest: PathBuf,
    access: Arc<Mutex<AccessFn>>,
    calls: Arc<Mutex<Vec<String>>>,
    groups: Arc<Mutex<Vec<String>>>,
    state: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Env {
    fn count(&self, call: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == call)
            .count()
    }
}

fn allow_all(_: &str, _: &str, _: &str) -> bool {
    true
}

fn setup(tag: &str) -> Env {
    let dir = std::env::temp_dir().join(format!(
        "luci-rs-audit-gw-regression-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let www = dir.join("www");
    let res = www.join("luci-static").join("resources");
    let (menu_dir, acl_dir, lmo_dir, plug_dir, staging) = (
        dir.join("menu.d"),
        dir.join("acl.d"),
        dir.join("i18n"),
        dir.join("plugins"),
        dir.join("staging"),
    );
    for d in [&res, &menu_dir, &acl_dir, &lmo_dir, &plug_dir, &staging] {
        fs::create_dir_all(d).unwrap();
    }
    let dest = dir.join("uploaded.bin");
    // Kept short: Unix socket paths are limited to about 100 bytes.
    let sock_root = dir.join("s");
    fs::create_dir_all(&sock_root).unwrap();
    fs::write(
        plug_dir.join("native-demo.json"),
        format!(
            r#"{{ "id": "native-demo", "title": "Demo plugin",
                 "route": "admin/services/demo-plugin", "app_id": "luci-app-demo",
                 "required_acl": ["luci-app-demo", "luci-app-extra"],
                 "kind": {{ "type": "socket", "socket_path": "{}" }} }}"#,
            sock_root.join("d.sock").display()
        ),
    )
    .unwrap();
    fs::write(
        menu_dir.join("luci-app-demo.json"),
        r#"{ "admin/services/demo": { "title": "Demo",
             "action": { "type": "view", "path": "demo/overview" },
             "depends": { "acl": ["luci-app-demo"] } } }"#,
    )
    .unwrap();
    fs::write(
        acl_dir.join("luci-app-demo.json"),
        format!(
            r#"{{ "luci-app-demo": {{
            "read":  {{ "ubus": {{ "luci.demo": ["status"] }} }},
            "write": {{ "ubus": {{ "system": ["reboot"] }}, "uci": ["demo"], "cgi-io": ["upload"],
                        "file": {{ "{}": ["write"], "/etc/crontabs/*": ["write"] }} }} }} }}"#,
            dest.display()
        ),
    )
    .unwrap();

    let (acls, e1) = AclSet::load_dir(&acl_dir);
    assert!(e1.is_empty(), "{e1:?}");
    let (menus, e2) = MenuIndex::load_dir(&menu_dir);
    assert!(e2.is_empty(), "{e2:?}");
    let fw = CapabilityFirewall::new(acls, &menus, PolicyMode::Enforcing);
    let access: Arc<Mutex<AccessFn>> = Arc::new(Mutex::new(allow_all));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let groups = Arc::new(Mutex::new(Vec::new()));
    let ubus = MockUbus {
        access: Arc::clone(&access),
        calls: Arc::clone(&calls),
        groups: Arc::clone(&groups),
    };
    let engine = Arc::new(BrokerEngine::new(ubus, fw, &staging, None));
    let cfg = GatewayConfig {
        listen_https: None,
        listen_http: None,
        coexist: true,
        www_root: www,
        menu_dir,
        acl_dir,
        lmo_dir,
        plugins_dir: plug_dir,
        plugin_socket_root: sock_root,
        allowed_hosts: vec!["router.lan".into(), "127.0.0.1".into()],
        secure_cookies: true,
        redirect_http_to_https: false,
        ..Default::default()
    };
    let state = Arc::new(AppState::new(cfg, InProcessBrokerClient::new(engine), None));
    Env {
        dir,
        dest,
        access,
        calls,
        groups,
        state,
    }
}

async fn login(env: &Env) -> (String, String) {
    let r = env
        .state
        .broker
        .send(BrokerRequest::Login {
            username: "root".into(),
            password: "pw".into(),
            client_ip: "192.0.2.20".into(),
            user_agent: "regression".into(),
        })
        .await
        .unwrap();
    let res = r.result.unwrap();
    (
        res["cookie"].as_str().unwrap().to_owned(),
        res["csrf"].as_str().unwrap().to_owned(),
    )
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn post(uri: &str, cookie: &str, csrf: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "router.lan")
        .header(header::ORIGIN, "https://router.lan")
        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
        .header("X-CSRF-Token", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// HIGH-03: the confirmation travels as a broker-issued id that only
/// `POST /api/confirm` can approve; no request field asserts it.
#[tokio::test]
async fn high03_confirm_endpoint_and_one_time_confirm_id() {
    let env = setup("h03");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let rpc_uri = "/api/app/luci-app-demo/rpc";
    let reboot = json!({"object": "system", "method": "reboot", "params": {}});

    // A batch item that claims to be confirmed is still unconfirmed.
    let batch = app
        .clone()
        .oneshot(post(
            "/api/app/luci-app-demo/rpc-batch",
            &cookie,
            &csrf,
            json!({"calls": [{"id": 7, "object": "system", "method": "reboot", "params": {},
                              "shell_confirmed": true, "confirm_id": "00"}]}),
        ))
        .await
        .unwrap();
    assert_eq!(batch.status(), StatusCode::OK);
    let batch = body_json(batch).await;
    assert_eq!(batch["results"][0]["status"], json!(428));
    assert_eq!(batch["results"][0]["requires_confirm"], json!(true));
    assert!(batch["results"][0]["confirm_id"].is_string());
    assert_eq!(env.count("system.reboot"), 0);

    // Single call: 428 with a confirm_id.
    let mut flagged = reboot.clone();
    flagged["shell_confirmed"] = json!(true);
    let first = app
        .clone()
        .oneshot(post(rpc_uri, &cookie, &csrf, flagged))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::PRECONDITION_REQUIRED);
    let first = body_json(first).await;
    assert_eq!(first["requires_confirm"], json!(true));
    let id = first["confirm_id"].as_str().unwrap().to_owned();
    assert_eq!(env.count("system.reboot"), 0);

    // /api/confirm needs a same-origin Origin header, the session and its CSRF token.
    let no_origin = Request::builder()
        .method("POST")
        .uri("/api/confirm")
        .header(header::HOST, "router.lan")
        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
        .header("X-CSRF-Token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"confirm_id": id}).to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let null_origin = Request::builder()
        .method("POST")
        .uri("/api/confirm")
        .header(header::HOST, "router.lan")
        .header(header::ORIGIN, "null")
        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
        .header("X-CSRF-Token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"confirm_id": id}).to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(null_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let bad_csrf = app
        .clone()
        .oneshot(post(
            "/api/confirm",
            &cookie,
            "not-the-token",
            json!({"confirm_id": id}),
        ))
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
    let malformed = app
        .clone()
        .oneshot(post(
            "/api/confirm",
            &cookie,
            &csrf,
            json!({"confirm_id": "../x"}),
        ))
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    let unknown = app
        .clone()
        .oneshot(post(
            "/api/confirm",
            &cookie,
            &csrf,
            json!({"confirm_id": "00112233445566778899aabbccddeeff"}),
        ))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    // Approve and repeat with the id: runs exactly once.
    let approve = app
        .clone()
        .oneshot(post(
            "/api/confirm",
            &cookie,
            &csrf,
            json!({"confirm_id": id}),
        ))
        .await
        .unwrap();
    assert_eq!(approve.status(), StatusCode::OK);
    assert_eq!(body_json(approve).await, json!({"ok": true}));

    let mut confirmed = reboot.clone();
    confirmed["confirm_id"] = json!(id);
    let done = app
        .clone()
        .oneshot(post(rpc_uri, &cookie, &csrf, confirmed.clone()))
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(env.count("system.reboot"), 1);

    let replay = app
        .clone()
        .oneshot(post(rpc_uri, &cookie, &csrf, confirmed))
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(env.count("system.reboot"), 1);
    let _ = (&env.dest, &env.access);
}

/// MED-03: the Origin check compares scheme, host and effective port.
#[tokio::test]
async fn med03_origin_check_includes_scheme_and_port() {
    let env = setup("m03");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let call = |origin: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/app/luci-app-demo/rpc")
            .header(header::HOST, "router.lan:8443")
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header("X-CSRF-Token", &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"object": "luci.demo", "method": "status", "params": {}}).to_string(),
            ))
            .unwrap()
    };

    for foreign in [
        "https://router.lan",
        "https://router.lan:4443",
        "http://router.lan:8080",
        "http://router.lan:8443",
        "https://evil.example",
        "null",
    ] {
        let resp = app.clone().oneshot(call(foreign)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{foreign}");
    }
    assert_eq!(env.count("luci.demo.status"), 0);

    let resp = app
        .clone()
        .oneshot(call("https://router.lan:8443"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(env.count("luci.demo.status"), 1);
}

const BOUNDARY: &str = "XBOUNDARY";

fn text_part(name: &str, value: &str) -> String {
    format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
}

fn file_part_head() -> String {
    format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"filedata\"; \
         filename=\"f.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
}

fn upload_request(cookie: &str, csrf: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/app/luci-app-demo/upload")
        .header(header::HOST, "router.lan")
        .header(header::ORIGIN, "https://router.lan")
        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
        .header("X-CSRF-Token", csrf)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(body)
        .unwrap()
}

fn staged_files(env: &Env) -> Vec<String> {
    fs::read_dir(env.dir.join("staging"))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// MED-05: an upload is committed only when its body arrived completely and
/// well-formed; anything else is aborted and answered with a client error.
#[tokio::test]
async fn med05_broken_or_malformed_uploads_are_never_committed() {
    const ORIGINAL: &[u8] = b"ORIGINAL-COMPLETE-CONTENT-0123456789";
    let env = setup("m05");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    fs::write(&env.dest, ORIGINAL).unwrap();
    let dest = env.dest.display().to_string();

    // 1. The connection breaks in the middle of the file part.
    let chunks: Vec<Result<bytes::Bytes, std::io::Error>> = vec![
        Ok(bytes::Bytes::from(
            text_part("filename", &dest) + &file_part_head(),
        )),
        Ok(bytes::Bytes::from(vec![b'A'; 1000])),
        Err(std::io::Error::other("client connection lost")),
    ];
    let body = Body::from_stream(futures_util::stream::unfold(
        chunks.into_iter(),
        |mut it| async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            it.next().map(|item| (item, it))
        },
    ));
    let resp = app
        .clone()
        .oneshot(upload_request(&cookie, &csrf, body))
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());
    assert_eq!(fs::read(&env.dest).unwrap(), ORIGINAL);
    assert!(staged_files(&env).is_empty(), "{:?}", staged_files(&env));

    // 2. The body ends without the closing boundary.
    let truncated = text_part("filename", &dest) + &file_part_head() + "BBBBBBBB";
    let resp = app
        .clone()
        .oneshot(upload_request(&cookie, &csrf, Body::from(truncated)))
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());
    assert_eq!(fs::read(&env.dest).unwrap(), ORIGINAL);
    assert!(staged_files(&env).is_empty());

    // 3. A second file part.
    let twice = text_part("filename", &dest)
        + &file_part_head()
        + "FIRST\r\n"
        + &file_part_head()
        + "SECOND\r\n"
        + &format!("--{BOUNDARY}--\r\n");
    let resp = app
        .clone()
        .oneshot(upload_request(&cookie, &csrf, Body::from(twice)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fs::read(&env.dest).unwrap(), ORIGINAL);
    assert!(staged_files(&env).is_empty());

    // 4. A destination named after the file part cannot redirect the upload.
    let late = text_part("filename", &dest)
        + &file_part_head()
        + "DATA\r\n"
        + &text_part("filename", "/etc/shadow")
        + &format!("--{BOUNDARY}--\r\n");
    let resp = app
        .clone()
        .oneshot(upload_request(&cookie, &csrf, Body::from(late)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fs::read(&env.dest).unwrap(), ORIGINAL);
    assert!(staged_files(&env).is_empty());

    // 5. No file part at all.
    let none = text_part("filename", &dest) + &format!("--{BOUNDARY}--\r\n");
    let resp = app
        .clone()
        .oneshot(upload_request(&cookie, &csrf, Body::from(none)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fs::read(&env.dest).unwrap(), ORIGINAL);

    // 6. A complete, well-formed upload replaces the file.
    let good = text_part("filename", &dest)
        + &file_part_head()
        + "NEW-CONTENT\r\n"
        + &format!("--{BOUNDARY}--\r\n");
    let resp = app
        .clone()
        .oneshot(upload_request(&cookie, &csrf, Body::from(good)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(fs::read(&env.dest).unwrap(), b"NEW-CONTENT");
    assert!(staged_files(&env).is_empty());
}

/// MED-04: a socket-plugin action is authorized by the broker against every
/// ACL group the plugin requires, and a denial is a failure status. The plugin
/// socket is not contacted for a denied session.
#[tokio::test]
async fn med04_plugin_action_requires_every_acl_group() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let env = setup("m04");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;

    // A plugin that echoes what the gateway sent.
    let listener = tokio::net::UnixListener::bind(env.dir.join("s").join("d.sock")).unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&connections);
    let plugin = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_err() {
                continue;
            }
            let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            let resp = json!({"ok": true, "result": {"seen": req}}).to_string() + "\n";
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
        }
    });

    let action = || {
        post(
            "/api/plugins/native-demo/action",
            &cookie,
            &csrf,
            json!({"action": "status", "payload": {"x": 1}}),
        )
    };
    let set_access = |f: AccessFn| *env.access.lock().unwrap() = f;

    // rpcd denies everything.
    fn deny_all(_: &str, _: &str, _: &str) -> bool {
        false
    }
    set_access(deny_all);
    let resp = app.clone().oneshot(action()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // The grant the old probe asked for is not an authorization.
    fn only_uci_luci_read(scope: &str, object: &str, func: &str) -> bool {
        scope == "uci" && object == "luci" && func == "read"
    }
    set_access(only_uci_luci_read);
    let resp = app.clone().oneshot(action()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // One of the two required groups is not enough.
    fn only_demo_group(scope: &str, object: &str, _: &str) -> bool {
        scope == "access-group" && object == "luci-app-demo"
    }
    set_access(only_demo_group);
    let resp = app.clone().oneshot(action()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // A wrong CSRF token fails even with full access.
    set_access(allow_all);
    let resp = app
        .clone()
        .oneshot(post(
            "/api/plugins/native-demo/action",
            &cookie,
            "wrong",
            json!({"action": "status"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "plugin was contacted"
    );

    // Both groups held for reading only: allowed, flagged read-only.
    fn both_groups_read(scope: &str, object: &str, func: &str) -> bool {
        scope == "access-group"
            && matches!(object, "luci-app-demo" | "luci-app-extra")
            && func == "read"
    }
    set_access(both_groups_read);
    let resp = app.clone().oneshot(action()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let seen = body_json(resp).await["result"]["seen"].clone();
    assert_eq!(seen["plugin_id"], json!("native-demo"));
    assert_eq!(seen["action"], json!("status"));
    assert_eq!(seen["username"], json!("root"));
    assert_eq!(seen["readonly"], json!(true));
    assert_eq!(seen["payload"], json!({"x": 1}));

    // Both groups held for writing.
    set_access(allow_all);
    let resp = app.clone().oneshot(action()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        body_json(resp).await["result"]["seen"]["readonly"],
        json!(false)
    );
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    plugin.abort();
}

/// MED-12: only installed languages are served and cached; the cache is bounded.
#[tokio::test]
async fn med12_i18n_serves_installed_languages_only_and_bounds_the_cache() {
    use luci_rs_gateway::routes::MAX_CACHED_CATALOGS;

    let env = setup("m12");
    // Twenty installed languages (the files need no valid content for this).
    let lmo_dir = env.dir.join("i18n");
    fs::write(lmo_dir.join("base.zh_Hans.lmo"), b"").unwrap();
    for i in 0..19 {
        fs::write(lmo_dir.join(format!("base.l{i:02}.lmo")), b"").unwrap();
    }
    env.state.reload_metadata(None);
    let app = build_router(Arc::clone(&env.state));
    let cached = || env.state.catalogs.read().unwrap().len();
    let get = |lang: String| {
        Request::builder()
            .uri(format!("/api/i18n/{lang}"))
            .header(header::HOST, "router.lan")
            .body(Body::empty())
            .unwrap()
    };

    // Unknown codes: 404, and nothing is cached however many are asked for.
    for i in 0..200 {
        let resp = app.clone().oneshot(get(format!("x{i}"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
    assert_eq!(cached(), 0);
    let resp = app.clone().oneshot(get("..%2f..".into())).await.unwrap();
    assert!(resp.status().is_client_error());

    // English needs no catalog; installed languages are served (any letter case).
    let resp = app.clone().oneshot(get("en".into())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // They are cached once, however their name is written.
    for lang in ["zh_hans", "zh_Hans", "ZH_HANS", "zh-hans", "zh-Hans"] {
        let resp = app.clone().oneshot(get(lang.into())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{lang}");
        assert_eq!(body_json(resp).await["lang"], json!("zh-hans"));
    }
    assert_eq!((cached(), env.state.i18n_json.len()), (1, 1));

    // Every installed language asked for in turn: the cache stays bounded.
    for i in 0..19 {
        let resp = app.clone().oneshot(get(format!("l{i:02}"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(cached() <= MAX_CACHED_CATALOGS, "{}", cached());
    }
    assert_eq!(cached(), MAX_CACHED_CATALOGS);
}

/// Round 2: ttyd same-host port CSP, Overview 11_upgrades.js CSP, Logout CSRF,
/// and per-session ACL filtering in `/api/search`.
#[tokio::test]
async fn round2_csp_logout_csrf_and_search_acl_filtering() {
    let env = setup("r2-gw");
    fs::write(
        env.dir.join("menu.d/luci-app-ttyd.json"),
        r#"{ "admin/services/ttyd/ttyd": { "title": "Terminal",
             "action": { "type": "view", "path": "ttyd/term" } } }"#,
    )
    .unwrap();
    env.state.reload_metadata(None);
    let app = build_router(Arc::clone(&env.state));

    // 1. ttyd sandbox permits framing the validated same-host ttyd port (not `*`).
    let ttyd_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/app/luci-app-ttyd?route=admin/services/ttyd/ttyd&view=ttyd/term&nonce=abc")
                .header(header::HOST, "router.lan:8443")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ttyd_csp = ttyd_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        ttyd_csp.contains("frame-src 'self' https://router.lan:8443 https://router.lan:7681"),
        "ttyd CSP: {ttyd_csp}"
    );

    // 2. Overview allows downloads.openwrt.org ONLY when 11_upgrades.js exists.
    let ov_without = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/app/luci-mod-status-index?route=admin/status/overview&view=status/index&nonce=abc")
                .header(header::HOST, "router.lan:8443")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(ov_without
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("connect-src 'none'"));

    let inc_dir = env
        .dir
        .join("www/luci-static/resources/view/status/include");
    fs::create_dir_all(&inc_dir).unwrap();
    fs::write(inc_dir.join("11_upgrades.js"), b"// stub").unwrap();
    let ov_with = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/app/luci-mod-status-index?route=admin/status/overview&view=status/index&nonce=abc")
                .header(header::HOST, "router.lan:8443")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(ov_with
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("connect-src https://downloads.openwrt.org"));

    // 3. Logout blocks cross-port Origin and missing/wrong CSRF token (MED-05).
    let (cookie, csrf) = login(&env).await;
    let cross_port_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header(header::HOST, "router.lan:8443")
                .header(header::ORIGIN, "https://router.lan:443")
                .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_port_logout.status(), StatusCode::FORBIDDEN);

    let no_csrf_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header(header::HOST, "router.lan:8443")
                .header(header::ORIGIN, "https://router.lan:8443")
                .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_logout.status(), StatusCode::UNAUTHORIZED);

    let valid_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header(header::HOST, "router.lan:8443")
                .header(header::ORIGIN, "https://router.lan:8443")
                .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_logout.status(), StatusCode::OK);
}

/// Round 2 (gateway F4): the menu drops the whole subtree of a route the
/// session may not see; search must not find the pages below it either. Stock
/// menus put `depends.acl` on the entry point of an app only.
#[tokio::test]
async fn round2_search_hides_pages_below_a_route_the_session_may_not_see() {
    let env = setup("r2-search");
    fs::write(
        env.dir.join("menu.d/luci-app-demo-pages.json"),
        r#"{ "admin/services": { "title": "Services" },
             "admin/services/demo/tuning": { "title": "Tuning",
               "action": { "type": "view", "path": "demo/tuning" } } }"#,
    )
    .unwrap();
    let view = env.dir.join("www/luci-static/resources/view/demo");
    fs::create_dir_all(&view).unwrap();
    fs::write(
        view.join("tuning.js"),
        r#"'use strict';s.option(form.Flag,'turbo',_('Enable turbo boost'));"#,
    )
    .unwrap();
    env.state.reload_metadata(None);
    let app = build_router(Arc::clone(&env.state));
    let (cookie, _csrf) = login(&env).await;
    let search = |q: &'static str| {
        let app = app.clone();
        let cookie = cookie.clone();
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/search?q={q}"))
                        .header(header::HOST, "router.lan")
                        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let hits = body_json(resp).await["result"]["hits"].clone();
            hits.as_array()
                .unwrap()
                .iter()
                .map(|h| h["target"].as_str().unwrap().to_owned())
                .collect::<Vec<String>>()
        }
    };

    // The session holds no ACL group: `admin/services/demo` is denied, and
    // with it the page below, by its title and by its setting label.
    for q in ["turbo", "tuning", "demo"] {
        let hits = search(q).await;
        assert!(
            !hits
                .iter()
                .any(|t| t == "admin/services/demo" || t.starts_with("admin/services/demo/")),
            "{q}: {hits:?}"
        );
    }
    // A sibling whose name merely starts with the same letters is not hidden.
    assert!(search("demo")
        .await
        .contains(&"admin/services/demo-plugin".to_owned()));

    // With the group both are found.
    *env.groups.lock().unwrap() = vec!["luci-app-demo".to_owned()];
    assert_eq!(search("turbo").await, ["admin/services/demo/tuning"]);
    assert!(search("demo")
        .await
        .contains(&"admin/services/demo".to_owned()));
}

/// Round 2 (gateway F1, request side): a body is read under a budget before
/// the handler sees it. Too large: 413. Not arriving: 408. More in flight than
/// the session's share or the whole budget covers: 503, without reading.
#[tokio::test]
async fn round2_request_bodies_are_bounded_by_size_deadline_and_budget() {
    let env = setup("r2-budget");
    let deadline = Duration::from_millis(700);
    let app = build_router_with_budget(
        Arc::clone(&env.state),
        BodyBudgetConfig {
            global_cost: 100_000 * BODY_COST_FACTOR,
            per_session_cost: 60_000 * BODY_COST_FACTOR,
            max_body_bytes: 50_000,
            max_login_body_bytes: 100,
            read_deadline: deadline,
        },
    );
    // Three operators behind one address: the shares are per session.
    let sessions = [login(&env).await, login(&env).await, login(&env).await];
    let rpc = "/api/app/luci-app-demo/rpc";
    let from = |who: usize, uri: &str, declared: Option<usize>, body: Body| {
        let (cookie, csrf) = &sessions[who];
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, "https://router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header("X-CSRF-Token", csrf)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(n) = declared {
            req = req.header(header::CONTENT_LENGTH, n);
        }
        let mut req = req.body(body).unwrap();
        let peer: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        req
    };
    // A body of which nothing ever arrives.
    let never =
        || Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
    let padded = |len: usize| {
        let mut text = json!({"username": "root", "password": "pw"}).to_string();
        text.push_str(&" ".repeat(len.saturating_sub(text.len())));
        text
    };

    // Size: the login route takes 100 bytes, an ordinary route 50,000, whether
    // the length is declared or only found out while reading.
    for (uri, len, declared) in [
        ("/api/auth/login", 101, true),
        ("/api/auth/login", 101, false),
        (rpc, 50_001, true),
        (rpc, 50_001, false),
    ] {
        let text = padded(len);
        let resp = app
            .clone()
            .oneshot(from(0, uri, declared.then_some(len), Body::from(text)))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "{uri} {len} {declared}"
        );
    }
    let resp = app
        .clone()
        .oneshot(from(
            0,
            "/api/auth/login",
            Some(100),
            Body::from(padded(100)),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a body at the limit is served"
    );
    let resp = app
        .clone()
        .oneshot(from(0, rpc, None, Body::from(padded(101))))
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Budget: session A parks two bodies of 30,000 bytes (its share is 60,000).
    let started = Instant::now();
    let mut parked = Vec::new();
    for _ in 0..2 {
        parked.push(tokio::spawn(app.clone().oneshot(from(
            0,
            rpc,
            Some(30_000),
            never(),
        ))));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Its third is refused at once, although the whole budget has room.
    let resp = app
        .clone()
        .oneshot(from(0, rpc, Some(30_000), never()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "1");
    // Another session is still served: one body parked, the next would pass
    // the whole budget (100,000), a small one still fits.
    parked.push(tokio::spawn(app.clone().oneshot(from(
        1,
        rpc,
        Some(30_000),
        never(),
    ))));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = app
        .clone()
        .oneshot(from(1, rpc, Some(30_000), never()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let small = padded(60);
    let resp = app
        .clone()
        .oneshot(from(2, rpc, Some(small.len()), Body::from(small)))
        .await
        .unwrap();
    assert!(
        !matches!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::PAYLOAD_TOO_LARGE
        ),
        "{}",
        resp.status()
    );
    assert!(
        started.elapsed() < deadline,
        "checks ran while the bodies were parked"
    );

    // Deadline: the parked bodies end with 408 and give their share back.
    for task in parked {
        let resp = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("a parked body must be given up")
            .unwrap()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    }
    assert!(started.elapsed() >= deadline);
    let body = padded(30_000);
    let resp = app
        .clone()
        .oneshot(from(0, rpc, Some(30_000), Body::from(body)))
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // The default limits: a login body is small, a 2 MiB JSON body is not
    // accepted on a route that needs no session.
    let app = build_router(Arc::clone(&env.state));
    let big = padded(20 * 1024);
    let resp = app
        .clone()
        .oneshot(from(0, "/api/auth/login", Some(big.len()), Body::from(big)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let resp = app
        .clone()
        .oneshot(from(0, "/api/auth/verify", Some(2 * 1024 * 1024), never()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// A broker client that counts the questions about sessions and the calls of
/// pages, and can keep requests waiting or fail.
#[derive(Debug)]
struct SpyBroker {
    via: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    questions: Arc<AtomicUsize>,
    page_calls: Arc<AtomicUsize>,
    /// Both ends of the connection, as told with each `CgiExec`.
    ends: Arc<Mutex<Vec<Option<Connection>>>>,
    delay: fn(&BrokerRequest) -> Duration,
    down: Arc<AtomicBool>,
}

impl BrokerClient for SpyBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err(BrokerClientError::Timeout);
            }
            match req {
                BrokerRequest::SessionInfo { .. } => {
                    self.questions.fetch_add(1, Ordering::SeqCst);
                }
                BrokerRequest::CgiExec { connection, .. } => {
                    self.ends.lock().unwrap().push(connection);
                }
                BrokerRequest::AppRpc { .. } => {
                    self.page_calls.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            let delay = (self.delay)(&req);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.via.broker.send(req).await
        })
    }
}

/// A second gateway in front of the broker of `env`: it knows nothing of the
/// sessions, like one that has just been restarted.
fn spy(env: &Env, delay: fn(&BrokerRequest) -> Duration) -> Arc<AppState<SpyBroker>> {
    let broker = SpyBroker {
        via: Arc::clone(&env.state),
        questions: Arc::default(),
        page_calls: Arc::default(),
        ends: Arc::default(),
        delay,
        down: Arc::default(),
    };
    Arc::new(AppState::new(env.state.config.clone(), broker, None))
}

fn no_delay(_: &BrokerRequest) -> Duration {
    Duration::ZERO
}

/// A broker client that tells when it has the answer to a request of interest,
/// and can keep that answer back.
#[derive(Debug)]
struct HoldingBroker {
    via: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    watched: fn(&BrokerRequest) -> bool,
    answered: Arc<tokio::sync::Notify>,
    /// `None`: the answer is passed on at once.
    release: Option<Arc<tokio::sync::Notify>>,
}

impl BrokerClient for HoldingBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            let watched = (self.watched)(&req);
            let answer = self.via.broker.send(req).await;
            if watched {
                self.answered.notify_one();
                if let Some(release) = &self.release {
                    release.notified().await;
                }
            }
            answer
        })
    }
}

/// Round 3 (G7): the server drops a request whose client has left, at
/// whatever point it is. The staged upload, one of the few places the broker
/// has, must not stay behind.
#[tokio::test]
async fn round3_upload_is_aborted_when_its_request_is_dropped() {
    let env = setup("r3-abort");
    let (cookie, csrf) = login(&env).await;
    let dest = env.dest.display().to_string();
    let begin: fn(&BrokerRequest) -> bool = |r| matches!(r, BrokerRequest::UploadBegin { .. });
    let chunk = |r: &BrokerRequest| matches!(r, BrokerRequest::UploadChunk { .. });
    let finish = |r: &BrokerRequest| matches!(r, BrokerRequest::UploadFinish { .. });
    for (waits_for, watched, held) in [
        ("the answer to the begin", begin, true),
        ("the answer to a chunk", chunk, true),
        ("the rest of the body", chunk, false),
        ("the answer to the finish", finish, true),
    ] {
        let answered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let broker = HoldingBroker {
            via: Arc::clone(&env.state),
            watched,
            answered: Arc::clone(&answered),
            release: held.then(|| Arc::clone(&release)),
        };
        let app = build_router(Arc::new(AppState::new(
            env.state.config.clone(),
            broker,
            None,
        )));
        let finishes = waits_for.ends_with("finish");
        // One chunk for the broker, and a rest that stays in the gateway.
        let mut parts = vec![
            text_part("filename", &dest) + &file_part_head(),
            "A".repeat(200 * 1024),
        ];
        if finishes {
            parts.push(format!("\r\n--{BOUNDARY}--\r\n"));
        }
        let mut parts = parts.into_iter();
        let body = Body::from_stream(futures_util::stream::poll_fn(move |_| match parts.next() {
            Some(part) => Poll::Ready(Some(Ok::<_, std::io::Error>(Bytes::from(part)))),
            None if finishes => Poll::Ready(None),
            None => Poll::Pending,
        }));
        let request = tokio::spawn(app.oneshot(upload_request(&cookie, &csrf, body)));
        // The file is synced to the disk at the end, which can take a while.
        tokio::time::timeout(Duration::from_secs(30), answered.notified())
            .await
            .unwrap_or_else(|_| panic!("never waits for {waits_for}"));
        assert_eq!(
            staged_files(&env).len(),
            usize::from(!finishes),
            "{waits_for}"
        );

        request.abort();
        assert!(request.await.unwrap_err().is_cancelled(), "{waits_for}");
        release.notify_one();
        let gone_by = Instant::now() + Duration::from_secs(3);
        while !staged_files(&env).is_empty() {
            assert!(
                Instant::now() < gone_by,
                "left behind while waiting for {waits_for}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Only a complete file is ever put in place.
        assert_eq!(env.dest.exists(), finishes, "{waits_for}");
    }
}

/// A broker client whose answer about the menu the test decides.
#[derive(Debug)]
struct MenuBroker {
    via: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    menu: Arc<Mutex<Value>>,
}

impl BrokerClient for MenuBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            let menu = matches!(req, BrokerRequest::FilterMenuRoutes { .. })
                .then(|| self.menu.lock().unwrap().clone());
            let answer = self.via.broker.send(req).await?;
            Ok(menu.map_or(answer, BrokerResponse::ok))
        })
    }
}

/// Round 3 (G7): what search shows follows the broker's answer for this
/// session at this moment, also for the entries the shell adds itself.
#[tokio::test]
async fn round3_search_follows_the_present_rights_of_the_session() {
    let env = setup("r3-search");
    // The access rule of luci-rs itself; its settings page comes with it.
    fs::write(
        env.dir.join("acl.d/luci-rs.json"),
        r#"{ "luci-rs-admin": { "read": { "uci": ["luci-rs"] } } }"#,
    )
    .unwrap();
    let (cookie, _) = login(&env).await;
    let menu = Arc::new(Mutex::new(Value::Null));
    let broker = MenuBroker {
        via: Arc::clone(&env.state),
        menu: Arc::clone(&menu),
    };
    let app = build_router(Arc::new(AppState::new(
        env.state.config.clone(),
        broker,
        None,
    )));
    let get = |uri: &'static str| {
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move {
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            body_json(resp).await["result"].clone()
        }
    };
    let targets = |result: Value| -> Vec<String> {
        let hits = result["hits"].as_array().unwrap();
        hits.iter()
            .map(|h| h["target"].as_str().unwrap().to_owned())
            .collect()
    };
    let demo = "admin/services/demo".to_owned();
    let server = "open:server".to_owned();

    // A page load while the service of the demo page was off.
    *menu.lock().unwrap() = json!({ "excluded": ["admin/services/demo"], "denied": [] });
    get("/api/bootstrap").await;
    assert!(!targets(get("/api/search?q=demo").await).contains(&demo));
    // Now it is on: the page is found without another page load.
    *menu.lock().unwrap() = json!({ "excluded": [], "denied": [] });
    assert!(targets(get("/api/search?q=demo").await).contains(&demo));

    // The web server settings, for a session that may open them and for one
    // that may not.
    assert!(targets(get("/api/search?q=uhttpd").await).contains(&server));
    *menu.lock().unwrap() = json!({ "excluded": [], "denied": ["admin/services/luci-rs"] });
    assert!(!targets(get("/api/search?q=uhttpd").await).contains(&server));
}

/// A broker client that has no theme to give.
#[derive(Debug)]
struct ThemelessBroker(Arc<AppState<InProcessBrokerClient<MockUbus>>>);

impl BrokerClient for ThemelessBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            if matches!(req, BrokerRequest::GetTheme { .. }) {
                return Ok(BrokerResponse::err(502, "rpcd did not answer"));
            }
            self.0.broker.send(req).await
        })
    }
}

/// A theme that cannot be read is no reason to have no interface, and the
/// shell is told that it does not know the stored one.
#[tokio::test]
async fn round3_the_interface_starts_without_a_theme() {
    let env = setup("r3-themeless");
    let (cookie, _) = login(&env).await;
    let broker = ThemelessBroker(Arc::clone(&env.state));
    let config = env.state.config.clone();
    let app = build_router(Arc::new(AppState::new(config, broker, None)));
    let req = Request::builder()
        .uri("/api/bootstrap")
        .header(header::HOST, "router.lan")
        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let result = body_json(resp).await["result"].clone();
    assert_eq!(result["theme"], Value::Null);
    assert!(result["menu"].is_array() || result["menu"].is_object());
}

/// A body that counts how often it is read and never ends.
fn counted_body(read: &Arc<AtomicUsize>) -> Body {
    let read = Arc::clone(read);
    Body::from_stream(futures_util::stream::poll_fn(move |_| {
        if read.fetch_add(1, Ordering::SeqCst) < 100 {
            Poll::Ready(Some(Ok::<_, std::io::Error>(Bytes::from_static(
                &[b'x'; 1024],
            ))))
        } else {
            Poll::Pending
        }
    }))
}

/// Sends a request whose body never ends; returns the status and how often
/// the body was read. The answer must not wait for the body.
async fn status_without_the_body(
    app: &axum::Router,
    uri: &str,
    headers: &[(&'static str, String)],
) -> (StatusCode, usize) {
    let read = Arc::new(AtomicUsize::new(0));
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "router.lan");
    for (name, value) in headers {
        req = req.header(*name, value);
    }
    let answer = app.clone().oneshot(req.body(counted_body(&read)).unwrap());
    let resp = tokio::time::timeout(Duration::from_secs(2), answer)
        .await
        .unwrap_or_else(|_| panic!("{uri}: the answer waits for the body"))
        .unwrap();
    (resp.status(), read.load(Ordering::SeqCst))
}

/// Every route that takes a body, except the log-in.
const BODY_ROUTES: [&str; 18] = [
    "/api/auth/sessions/revoke",
    "/api/auth/verify",
    "/api/theme",
    "/api/server/mode",
    "/api/server/tls",
    "/api/server/config",
    "/api/uci/apply",
    "/api/uci/confirm",
    "/api/uci/revert",
    "/api/confirm",
    "/api/app/luci-app-demo/rpc",
    "/api/app/luci-app-demo/rpc-batch",
    "/api/app/luci-app-demo/exec",
    "/api/app/luci-app-demo/upload",
    "/api/app/luci-app-demo/download-ticket",
    "/api/app/luci-app-demo/inspect-backup",
    "/api/native/commands/run",
    "/api/plugins/native-demo/action",
];

/// Round 3 (G1, G5): without a session that the broker knows, no byte of a
/// body is read, whatever cookie and token the request carries. Such requests
/// do not keep anybody from logging in or working.
#[tokio::test]
async fn round3_no_body_is_read_without_a_proven_session() {
    let env = setup("r3-gate");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let json = ("content-type", "application/json".to_owned());
    let form = (
        "content-type",
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
    let forged = ("cookie", "luci_rs_sid=00ff".to_owned());
    let real = ("cookie", format!("luci_rs_sid={cookie}"));
    let token = |t: &str| ("x-csrf-token", t.to_owned());
    let foreign = ("origin", "https://evil.example".to_owned());
    for uri in BODY_ROUTES {
        let kind = if uri.ends_with("/upload") {
            &form
        } else {
            &json
        };
        for (headers, status) in [
            (vec![], StatusCode::UNAUTHORIZED),
            (vec![real.clone()], StatusCode::UNAUTHORIZED),
            (vec![forged.clone(), token("x")], StatusCode::UNAUTHORIZED),
            (vec![real.clone(), token("x")], StatusCode::FORBIDDEN),
            (
                vec![real.clone(), token(&csrf), foreign.clone()],
                StatusCode::FORBIDDEN,
            ),
        ] {
            let mut all = headers.clone();
            all.push(kind.clone());
            let got = status_without_the_body(&app, uri, &all).await;
            assert_eq!(got, (status, 0), "{uri} {headers:?}");
        }
    }
    // Routes that take no body do not read one either.
    let got = status_without_the_body(&app, "/", &[]).await;
    assert_eq!(got, (StatusCode::METHOD_NOT_ALLOWED, 0));
    let got = status_without_the_body(&app, "/api/auth/logout", &[]).await;
    assert_eq!(got, (StatusCode::OK, 0));

    // While requests with made-up sessions and log-ins that never end pile
    // up, a log-in and a session go on.
    let never =
        || Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
    let mut parked = Vec::new();
    for i in 0..64 {
        let mut rpc = post(BODY_ROUTES[10], &format!("{i:x}"), "x", json!({}));
        *rpc.body_mut() = never();
        let mut login = post("/api/auth/login", "00", "x", json!({}));
        *login.body_mut() = never();
        parked.push(tokio::spawn(app.clone().oneshot(rpc)));
        parked.push(tokio::spawn(app.clone().oneshot(login)));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let creds = json!({"username": "root", "password": "pw"});
    let resp = app
        .clone()
        .oneshot(post("/api/auth/login", "00", "x", creds))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let call = json!({"object": "luci.demo", "method": "status"});
    let resp = app
        .clone()
        .oneshot(post(BODY_ROUTES[10], &cookie, &csrf, call))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    for task in parked {
        task.abort();
    }
}

/// Round 3 (G1): the gate remembers what the broker has said about a session,
/// but every change on the broker's side counts.
#[tokio::test]
async fn round3_the_gate_follows_the_brokers_sessions() {
    let env = setup("r3-truth");
    let state = spy(&env, no_delay);
    let app = build_router(Arc::clone(&state));
    let questions = || state.broker.questions.load(Ordering::SeqCst);
    let rpc = "/api/app/luci-app-demo/rpc";
    let batch = "/api/app/luci-app-demo/rpc-batch";
    let call = json!({"object": "luci.demo", "method": "status"});
    let send = |uri: &str, (cookie, csrf): &(String, String), body: &Value| {
        let answer = app.clone().oneshot(post(uri, cookie, csrf, body.clone()));
        async { answer.await.unwrap() }
    };
    let refused_unread = |uri: &'static str, (cookie, csrf): &(String, String)| {
        let headers = [
            ("cookie", format!("luci_rs_sid={cookie}")),
            ("x-csrf-token", csrf.clone()),
        ];
        let app = app.clone();
        async move { status_without_the_body(&app, uri, &headers).await }
    };

    // The sessions are older than this gateway. The first request of each is
    // served after one question; the next ones need none.
    let (first, second) = (login(&env).await, login(&env).await);
    for (session, asked) in [(&first, 1), (&first, 1), (&second, 2), (&second, 2)] {
        assert_eq!(send(rpc, session, &call).await.status(), StatusCode::OK);
        assert_eq!(questions(), asked);
    }

    // Two sessions of one browser: the token of one does not open the other,
    // although both are remembered, and both go on.
    let mixed = (second.0.clone(), first.1.clone());
    let got = refused_unread(rpc, &mixed).await;
    assert_eq!(got, (StatusCode::FORBIDDEN, 0));
    for session in [&first, &second] {
        assert_eq!(send(rpc, session, &call).await.status(), StatusCode::OK);
    }

    // A log-out counts at once.
    let resp = send("/api/auth/logout", &first, &json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let got = refused_unread(rpc, &first).await;
    assert_eq!(got, (StatusCode::UNAUTHORIZED, 0));

    // A session that ends without the gateway (revoked by another one, idle
    // too long, password changed): the broker refuses the next call, and from
    // then on nothing is read.
    let end = |session: &(String, String)| {
        let (cookie, csrf) = session.clone();
        env.state
            .broker
            .send(BrokerRequest::Logout { cookie, csrf })
    };
    end(&second).await.unwrap();
    let resp = send(rpc, &second, &call).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let got = refused_unread(rpc, &second).await;
    assert_eq!(got, (StatusCode::UNAUTHORIZED, 0));

    // The same for a batch, which answers 200 and reports the 401 per call.
    let third = login(&env).await;
    let calls = json!({ "calls": [call] });
    assert_eq!(send(batch, &third, &calls).await.status(), StatusCode::OK);
    end(&third).await.unwrap();
    let resp = send(batch, &third, &calls).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["results"][0]["status"], 401);
    let got = refused_unread(batch, &third).await;
    assert_eq!(got, (StatusCode::UNAUTHORIZED, 0));

    // A log-in through this gateway needs no question.
    let before = questions();
    let creds = json!({"username": "root", "password": "pw"});
    let none = (String::from("00"), String::from("x"));
    let resp = send("/api/auth/login", &none, &creds).await;
    let set_cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap();
    let cookie = set_cookie
        .strip_prefix("luci_rs_sid=")
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_owned();
    let csrf = body_json(resp).await["result"]["csrf"].clone();
    let fourth = (cookie, csrf.as_str().unwrap().to_owned());
    assert_eq!(send(rpc, &fourth, &call).await.status(), StatusCode::OK);
    assert_eq!(questions(), before);

    // Without the broker nobody is let in, and nothing is read.
    state.broker.down.store(true, Ordering::SeqCst);
    let fifth = login(&env).await;
    let got = refused_unread(rpc, &fifth).await;
    assert_eq!(got, (StatusCode::BAD_GATEWAY, 0));
}

/// Round 3 (G1): one confirmation is good for a minute, and the broker has
/// ten seconds for it.
#[tokio::test(start_paused = true)]
async fn round3_a_confirmation_expires_and_does_not_wait_for_ever() {
    fn slow_questions(req: &BrokerRequest) -> Duration {
        match req {
            BrokerRequest::SessionInfo { .. } => Duration::from_secs(60),
            _ => Duration::ZERO,
        }
    }
    let env = setup("r3-ttl");
    let session = login(&env).await;
    let state = spy(&env, no_delay);
    let app = build_router(Arc::clone(&state));
    let theme = || post("/api/theme", &session.0, &session.1, json!({}));
    for (later, asked) in [(0, 1), (59, 1), (2, 2)] {
        tokio::time::advance(Duration::from_secs(later)).await;
        app.clone().oneshot(theme()).await.unwrap();
        assert_eq!(state.broker.questions.load(Ordering::SeqCst), asked);
    }

    let started = tokio::time::Instant::now();
    let app = build_router(spy(&env, slow_questions));
    let resp = app.oneshot(theme()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers()[header::RETRY_AFTER], "1");
    assert_eq!(started.elapsed().as_secs(), 10);
}

/// Round 3 (G4): once a body has arrived, it is charged by what it is. A small
/// body of unknown length does not keep others of its session out for as long
/// as its handler works.
#[tokio::test]
async fn round3_a_small_body_of_unknown_length_is_charged_as_small() {
    fn slow_commands(req: &BrokerRequest) -> Duration {
        match req {
            BrokerRequest::CgiExec { .. } => Duration::from_millis(500),
            _ => Duration::ZERO,
        }
    }
    let env = setup("r3-chunked");
    let (cookie, csrf) = login(&env).await;
    let app = build_router(spy(&env, slow_commands));
    let exec = || {
        let text = json!({"command": "/bin/true", "args": []}).to_string();
        let pieces = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(text))]);
        let mut req = post("/api/app/luci-app-demo/exec", &cookie, &csrf, Value::Null);
        *req.body_mut() = Body::from_stream(pieces);
        req
    };
    let started = Instant::now();
    let working: Vec<_> = (0..8)
        .map(|_| tokio::spawn(app.clone().oneshot(exec())))
        .collect();
    for task in working {
        let status = task.await.unwrap().unwrap().status();
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
    assert!(started.elapsed() < Duration::from_secs(2), "side by side");
}

/// Round 3 (G5): a body is charged by its structure. A document of tiny
/// elements that would take 100 times its size is refused before it is parsed;
/// the largest texts that stock pages save pass.
#[tokio::test]
async fn round3_a_document_of_tiny_elements_is_refused_before_it_is_parsed() {
    let env = setup("r3-tiny");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let rpc = "/api/app/luci-app-demo/rpc";
    let mut req = post(rpc, &cookie, &csrf, Value::Null);
    *req.body_mut() = Body::from(format!(
        r#"{{"object":"luci.demo","method":"status","params":{{"x":[{}0]}}}}"#,
        r#"{"":0},"#.repeat(20_000)
    ));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(env.count("luci.demo.status"), 0);

    let text = "0.0.0.0 \"example\", {com}\n".repeat(200 * 1024 / 25);
    let hosts: Vec<String> = (0..10_000).map(|i| format!("192.0.2.{i:05}")).collect();
    for params in [json!({ "data": text }), json!({ "values": hosts })] {
        let call = json!({"object": "luci.demo", "method": "status", "params": params});
        let resp = app
            .clone()
            .oneshot(post(rpc, &cookie, &csrf, call))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

/// Serves `app` on a real listener and returns its address.
async fn listen(app: axum::Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(serve_listener(listener, None, app, ConnLimits::default()));
    (addr, task)
}

/// The broker gets both ends of the connection of a command from the socket,
/// IPv4 addresses as such, and nothing that a page says about them.
#[tokio::test]
async fn a_command_goes_to_the_broker_with_both_ends_of_its_connection() {
    let env = setup("ends");
    let (cookie, csrf) = login(&env).await;
    let state = spy(&env, no_delay);
    let app = build_router(Arc::clone(&state));
    // Both families on one socket: IPv4 comes in its IPv6 form.
    let both = TcpListener::bind("[::]:0").await;
    let listener = match both {
        Ok(listener) => listener,
        Err(_) => TcpListener::bind("127.0.0.2:0").await.unwrap(),
    };
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(serve_listener(listener, None, app, ConnLimits::default()));

    let addr = SocketAddr::from(([127, 0, 0, 2], port));
    let forged = json!({"remote_addr": "198.51.100.1", "server_addr": "198.51.100.2"});
    let body = json!({"command": "/usr/bin/id", "args": [], "connection": forged}).to_string();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from(([127, 0, 0, 3], 0))).unwrap();
    let tcp = socket.connect(addr).await.unwrap();
    let (client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    let mut client = client.ready().await.unwrap();
    // The name of the gateway stays the one it accepts.
    let host = SocketAddr::from(([127, 0, 0, 1], port));
    let head = h2_post(host, "/api/app/luci-app-demo/exec", Some(&(cookie, csrf)));
    let (answer, mut tx) = client.send_request(head, false).unwrap();
    tx.send_data(Bytes::from(body), true).unwrap();
    let _ = answer.await.unwrap();
    let ends = state.broker.ends.lock().unwrap().clone();
    let expected = Connection {
        remote_addr: "127.0.0.3".parse().unwrap(),
        server_addr: "127.0.0.2".parse().unwrap(),
    };
    assert_eq!(ends, [Some(expected)]);
    server.abort();
}

async fn h2_client(addr: SocketAddr) -> h2::client::SendRequest<Bytes> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    client
}

/// A `POST` for an HTTP/2 client of [`listen`].
fn h2_post(addr: SocketAddr, uri: &str, session: Option<&(String, String)>) -> Request<()> {
    let mut req = Request::post(format!("http://{addr}{uri}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some((cookie, csrf)) = session {
        req = req
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header("x-csrf-token", csrf);
    }
    req.body(()).unwrap()
}

/// Round 3 (G1): requests that are refused early do not use up their HTTP/2
/// connection, and log-in bodies that never arrive block log-ins on their own
/// connection only.
#[tokio::test]
async fn round3_refused_and_stalled_requests_stay_with_their_connection() {
    let env = setup("r3-conn");
    let (addr, server) = listen(build_router(Arc::clone(&env.state))).await;
    let session = login(&env).await;
    let rpc = "/api/app/luci-app-demo/rpc";
    let call = Bytes::from(json!({"object": "luci.demo", "method": "status"}).to_string());
    let creds = Bytes::from(json!({"username": "root", "password": "pw"}).to_string());

    // 16 MiB of refused bodies, many times the window of the connection.
    let client = h2_client(addr).await;
    let forged = (String::from("00ff"), String::from("x"));
    for _ in 0..64 {
        let mut ready = client.clone().ready().await.unwrap();
        let (answer, mut tx) = ready
            .send_request(h2_post(addr, rpc, Some(&forged)), false)
            .unwrap();
        let _ = tx.send_data(Bytes::from(vec![b'x'; 256 * 1024]), true);
        let answer = tokio::time::timeout(Duration::from_secs(5), answer);
        assert_eq!(answer.await.unwrap().unwrap().status(), 401);
    }
    let mut ready = client.clone().ready().await.unwrap();
    let (answer, mut tx) = ready
        .send_request(h2_post(addr, rpc, Some(&session)), false)
        .unwrap();
    tx.send_data(call, true).unwrap();
    assert_eq!(answer.await.unwrap().status(), 200);

    // Two log-ins of one connection wait for their bodies, so it gets no
    // third. Everybody else logs in.
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut ready = client.clone().ready().await.unwrap();
        stalled.push(ready.send_request(h2_post(addr, "/api/auth/login", None), false));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let log_in = |client: h2::client::SendRequest<Bytes>| {
        let creds = creds.clone();
        async move {
            let mut ready = client.ready().await.unwrap();
            let (answer, mut tx) = ready
                .send_request(h2_post(addr, "/api/auth/login", None), false)
                .unwrap();
            let _ = tx.send_data(creds, true);
            answer.await.unwrap()
        }
    };
    let refused = log_in(client.clone()).await;
    assert_eq!(refused.status(), 503);
    assert_eq!(refused.headers()["retry-after"], "1");
    assert_eq!(log_in(h2_client(addr).await).await.status(), 200);
    // The places come back with the requests.
    drop(stalled);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(log_in(client).await.status(), 200);
    server.abort();
}

/// Round 3: the calls of a batch share one deadline, so a service that hangs
/// does not outlast the connection, and the answers that are there reach the
/// page.
#[tokio::test(start_paused = true)]
async fn round3_a_batch_ends_in_time() {
    fn slow_calls(req: &BrokerRequest) -> Duration {
        match req {
            BrokerRequest::AppRpc { .. } => Duration::from_secs(50),
            _ => Duration::ZERO,
        }
    }
    let env = setup("r3-batch");
    let session = login(&env).await;
    let state = spy(&env, slow_calls);
    let app = build_router(Arc::clone(&state));
    let calls: Vec<Value> = (0..5)
        .map(|id| json!({"id": id, "object": "luci.demo", "method": "status"}))
        .collect();
    let batch = |calls: &[Value]| {
        let uri = "/api/app/luci-app-demo/rpc-batch";
        post(uri, &session.0, &session.1, json!({ "calls": calls }))
    };

    let started = tokio::time::Instant::now();
    let resp = app.clone().oneshot(batch(&calls)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(started.elapsed().as_secs(), 120);
    let results = body_json(resp).await["results"].take();
    let field = |name: &str| -> Vec<Value> {
        let results = results.as_array().unwrap();
        results.iter().map(|r| r[name].clone()).collect()
    };
    assert_eq!(field("id"), [0, 1, 2, 3, 4]);
    assert_eq!(field("status"), [200, 200, 504, 504, 504]);
    // The third was on its way when the time was up; the others never left.
    assert_eq!(state.broker.page_calls.load(Ordering::SeqCst), 3);
    assert_ne!(field("error")[2], field("error")[3]);

    // A batch that fits in is not touched.
    let resp = app.oneshot(batch(&calls[..2])).await.unwrap();
    let body = body_json(resp).await;
    assert_eq!(body["results"][1]["status"], json!(200));
}

/// Round 3: a request line that is too long for the broker answers 413 however
/// long it is. The broker stops reading at its limit, so sending more ended in
/// a broken pipe.
#[tokio::test]
async fn round3_a_request_too_large_for_the_broker_is_a_413() {
    use luci_rs_broker::protocol::MAX_IPC_REQUEST_BYTES;
    use std::os::unix::fs::MetadataExt;

    let env = setup("r3-ipc");
    let socket = env.dir.join("b.sock");
    let uid = fs::metadata(&env.dir).unwrap().uid();
    let ubus = MockUbus {
        access: Arc::clone(&env.access),
        calls: Arc::clone(&env.calls),
        groups: Arc::clone(&env.groups),
    };
    let fw = CapabilityFirewall::new(
        AclSet::default(),
        &MenuIndex::default(),
        PolicyMode::Enforcing,
    );
    let engine = Arc::new(BrokerEngine::new(ubus, fw, env.dir.join("staging2"), None));
    let served = socket.clone();
    let broker = tokio::spawn(async move {
        luci_rs_broker::server::serve(&served, vec![uid], None, engine).await
    });
    while !socket.exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let client = UnixBrokerClient::new(&socket);
    let call = |padding: usize| BrokerRequest::AppRpc {
        cookie: "0".repeat(64),
        csrf: "0".repeat(64),
        app_id: "luci-app-demo".into(),
        object: "luci.demo".into(),
        method: "status".into(),
        params: Map::from_iter([("text".into(), "x".repeat(padding).into())]),
        confirm_id: None,
    };
    // The line ends with a newline, which counts.
    let rest = serde_json::to_vec(&call(0)).unwrap().len() + 1;
    let fits = MAX_IPC_REQUEST_BYTES - rest;
    for (padding, status) in [(0, 401), (fits, 401), (fits + 1, 413), (1536 * 1024, 413)] {
        let resp = client.send(call(padding)).await;
        assert_eq!(resp.expect("an answer").status, status, "{padding}");
    }
    broker.abort();
}

/// Round 3 (G1): a connection counts as one of a session only when the broker
/// knows the session. Otherwise a peer could make its connections immune
/// against giving way to others.
#[tokio::test]
async fn round3_only_a_live_session_protects_a_connection() {
    const READ_ROUTES: [&str; 13] = [
        "/api/auth/session",
        "/api/auth/sessions",
        "/api/bootstrap",
        "/api/search?q=demo",
        "/api/uci/pending",
        "/api/dhcp-backend",
        "/api/plugins",
        "/api/plugins/native-demo/manifest",
        "/api/download/0000",
        "/ws/app/luci-app-demo",
        "/api/theme",
        "/api/server/mode",
        "/api/server/tls",
    ];
    let env = setup("r3-protected");
    let (cookie, csrf) = login(&env).await;
    let app = build_router(spy(&env, no_delay));
    let proven_by = |method: &str, uri: &str, cookie: Option<&str>, body: Value| {
        let conn = PeerConn::default();
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, "https://router.lan")
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-CSRF-Token", &csrf)
            .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 9], 1000))))
            .extension(conn.clone());
        if let Some(cookie) = cookie {
            req = req.header(header::COOKIE, format!("luci_rs_sid={cookie}"));
        }
        let answer = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap());
        async move {
            let status = answer.await.unwrap().status();
            (conn.is_proven(), status)
        }
    };

    let forged = "0".repeat(64);
    let open_routes = ["/", "/api/health", "/api/i18n/en", "/nope"];
    for uri in READ_ROUTES.iter().chain(&open_routes) {
        for cookie in [None, Some(forged.as_str())] {
            for method in ["GET", "HEAD", "OPTIONS", "POST"] {
                let (proven, status) = proven_by(method, uri, cookie, json!({})).await;
                assert!(!proven, "{method} {uri} {cookie:?}: {status}");
            }
        }
    }
    let log_in = |password: &str| {
        let body = json!({"username": "root", "password": password});
        proven_by("POST", "/api/auth/login", None, body)
    };
    assert!(!log_in("wrong").await.0);
    assert!(log_in("pw").await.0);

    // The gateway has not met this session before; afterwards even a request
    // that needs none is recognised by its cookie.
    assert!(
        !proven_by("GET", "/api/health", Some(&cookie), json!({}))
            .await
            .0
    );
    assert!(
        proven_by("GET", "/api/auth/session", Some(&cookie), json!({}))
            .await
            .0
    );
    assert!(
        proven_by("GET", "/api/health", Some(&cookie), json!({}))
            .await
            .0
    );
}

/// Reads one HTTP/1.1 answer with a declared length and returns its status.
async fn read_answer(stream: &mut TcpStream) -> u16 {
    let read = async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("the connection was closed"));
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .map_or(0, |n| n.parse().unwrap());
        stream.read_exact(&mut vec![0; len]).await.unwrap();
        head[9..12].parse().unwrap()
    };
    // Long, for a machine that is busy with other builds.
    tokio::time::timeout(Duration::from_secs(30), read)
        .await
        .expect("no answer in time")
}

/// Round 3 (G1): whoever has shown a session on a connection keeps it when the
/// listener is full, whether by reading, by a call or by an upload that is
/// still going on; and it may stay for longer than one without a session.
#[tokio::test]
async fn round3_connections_with_a_session_keep_their_places() {
    let env = setup("r3-places");
    let (cookie, csrf) = login(&env).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // The operator holds most connections of all, each newcomer only one. The
    // gateway has just been restarted: nobody has a session it knows of.
    let accepted = AtomicUsize::new(0);
    let app = build_router(spy(&env, no_delay));
    let server = tokio::spawn(async move {
        let listener = &listener;
        let accept = move || {
            let i = accepted.fetch_add(1, Ordering::SeqCst);
            let last = if i < 4 { 1 } else { i };
            async move {
                let (stream, _) = listener.accept().await?;
                Ok((stream, format!("192.0.2.{last}:1000").parse().unwrap()))
            }
        };
        let limits = ConnLimits {
            max_connections: 4,
            max_unproven_age: Duration::from_millis(500),
            ..ConnLimits::default()
        };
        serve_accept_loop(accept, None, app, limits).await;
    });
    let auth = format!("Host: {addr}\r\nCookie: luci_rs_sid={cookie}\r\n");
    let connect = || async {
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream
    };

    let read = format!("GET /api/theme HTTP/1.1\r\n{auth}\r\n");
    let mut reader = connect().await;
    reader.write_all(read.as_bytes()).await.unwrap();
    assert_eq!(read_answer(&mut reader).await, 200);

    let body = json!({"object": "luci.demo", "method": "status"}).to_string();
    let call = format!(
        "POST /api/app/luci-app-demo/rpc HTTP/1.1\r\n{auth}X-CSRF-Token: {csrf}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut caller = connect().await;
    caller.write_all(call.as_bytes()).await.unwrap();
    assert_eq!(read_answer(&mut caller).await, 200);

    let start = format!(
        "{}{}first half, ",
        text_part("filename", &env.dest.display().to_string()),
        file_part_head()
    );
    let end = format!("second half\r\n--{BOUNDARY}--\r\n");
    let head = format!(
        "POST /api/app/luci-app-demo/upload HTTP/1.1\r\n{auth}X-CSRF-Token: {csrf}\r\n\
         Content-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {}\r\n\r\n",
        start.len() + end.len()
    );
    let mut upload = connect().await;
    upload.write_all(head.as_bytes()).await.unwrap();
    upload.write_all(start.as_bytes()).await.unwrap();

    // Every place is taken now, one of them by a connection without a session.
    // Each newcomer takes over the only place there is to take.
    let mut last = connect().await;
    for _ in 0..4 {
        let mut next = connect().await;
        next.write_all(format!("GET /api/i18n/en HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_answer(&mut next).await, 200);
        let closed = tokio::time::timeout(Duration::from_secs(1), last.read(&mut [0; 1])).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
        last = next;
    }
    tokio::time::sleep(Duration::from_millis(700)).await;

    upload.write_all(end.as_bytes()).await.unwrap();
    assert_eq!(read_answer(&mut upload).await, 200);
    assert_eq!(fs::read(&env.dest).unwrap(), b"first half, second half");
    caller.write_all(call.as_bytes()).await.unwrap();
    assert_eq!(read_answer(&mut caller).await, 200);
    reader.write_all(read.as_bytes()).await.unwrap();
    assert_eq!(read_answer(&mut reader).await, 200);
    // The one without a session had to leave meanwhile.
    let closed = tokio::time::timeout(Duration::from_secs(1), last.read(&mut [0; 1])).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    server.abort();
}

/// Round 2 (gateway F1, response side): the responses for one static file,
/// one wrapped module or one translation catalog share a single buffer, so
/// requests in flight (HTTP/2 streams that the peer does not read) do not
/// multiply the memory. A large file is read piece by piece.
#[tokio::test]
async fn round2_static_module_and_i18n_responses_share_one_buffer() {
    let env = setup("r2-shared");
    let res = env.dir.join("www/luci-static/resources");
    fs::write(res.join("small.css"), "body { color: red }").unwrap();
    fs::create_dir_all(res.join("demo")).unwrap();
    fs::write(res.join("demo/mod.js"), "'use strict';return 1;").unwrap();
    fs::write(res.join("luci.js"), "var LuCI={};window.LuCI=LuCI;").unwrap();
    let big: Vec<u8> = (0..(1024 * 1024 + 4096)).map(|i| (i % 251) as u8).collect();
    fs::write(res.join("big.bin"), &big).unwrap();
    fs::write(env.dir.join("i18n/base.zh_Hans.lmo"), b"").unwrap();
    env.state.reload_metadata(None);
    let app = build_router(Arc::clone(&env.state));
    let fetch = |uri: &'static str| {
        let app = app.clone();
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "router.lan")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            let mut frames = Vec::new();
            let mut body = resp.into_body();
            while let Some(frame) = body.frame().await {
                frames.push(frame.unwrap().into_data().unwrap());
            }
            frames
        }
    };

    for uri in [
        "/luci-static/resources/small.css",
        "/sandbox/mod/demo/mod.js",
        "/sandbox/luci.js",
        "/api/i18n/zh_hans",
    ] {
        let first = fetch(uri).await;
        let second = fetch(uri).await;
        assert_eq!(first.len(), 1, "{uri}");
        assert!(!first[0].is_empty(), "{uri}");
        assert_eq!(first[0], second[0], "{uri}");
        assert_eq!(
            first[0].as_ptr(),
            second[0].as_ptr(),
            "{uri}: both responses must refer to the same buffer"
        );
    }
    assert_eq!(env.state.static_cache.bytes(), "body { color: red }".len());

    // A changed file is read again.
    fs::write(res.join("small.css"), "body { color: blue; margin: 0 }").unwrap();
    let changed = fetch("/luci-static/resources/small.css").await;
    assert_eq!(&changed[0][..], b"body { color: blue; margin: 0 }");
    assert_eq!(env.state.static_cache.bytes(), changed[0].len());

    // A large file is not kept in memory: it comes in pieces of at most
    // 64 KiB, complete and in order.
    let pieces = fetch("/luci-static/resources/big.bin").await;
    assert!(pieces.len() >= big.len() / (64 * 1024), "{}", pieces.len());
    assert!(pieces.iter().all(|p| p.len() <= 64 * 1024));
    assert_eq!(pieces.concat(), big);
    assert_eq!(env.state.static_cache.bytes(), changed[0].len());

    // A reload drops the serialised catalogs with the catalogs.
    assert_eq!(env.state.i18n_json.len(), 1);
    env.state.reload_metadata(None);
    assert_eq!(env.state.i18n_json.len(), 0);
}

/// A request without a body from the given address.
async fn send_as(
    app: &axum::Router,
    client: &str,
    method: &str,
    uri: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "router.lan")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(client.parse().unwrap(), 40000)));
    app.clone().oneshot(req).await.unwrap()
}

/// The first data frame of a response, which keeps its buffer in memory.
async fn first_frame(app: &axum::Router, uri: &str) -> Bytes {
    let resp = send_as(app, "192.0.2.1", "GET", uri).await;
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    let frame = resp.into_body().frame().await.unwrap().unwrap();
    frame.into_data().unwrap()
}

/// Round 3 (G2): a response in flight and a later response for the same
/// content share one buffer although the cache gave the content up meanwhile.
#[tokio::test]
async fn round3_evicted_content_is_shared_with_responses_in_flight() {
    let env = setup("r3-evict");
    let res = env.dir.join("www/luci-static/resources");
    fs::create_dir_all(res.join("m")).unwrap();
    let mut held_uris = vec!["/sandbox/mod/m/0.js".to_owned()];
    for i in 0..8 {
        fs::write(res.join(format!("a{i}.css")), vec![b'a'; 400 * 1024]).unwrap();
        held_uris.push(format!("/luci-static/resources/a{i}.css"));
    }
    for i in 0..4 {
        fs::write(res.join(format!("b{i}.css")), vec![b'b'; 1024 * 1024]).unwrap();
    }
    for i in 0..300 {
        fs::write(res.join(format!("m/{i}.js")), format!("return {i};")).unwrap();
    }
    for i in 0..5 {
        fs::write(
            res.join(format!("m/large{i}.js")),
            vec![b' '; 1024 * 1024 - 1024],
        )
        .unwrap();
    }
    for i in 0..10 {
        fs::write(env.dir.join(format!("i18n/base.l{i}.lmo")), b"").unwrap();
        held_uris.push(format!("/api/i18n/l{i}"));
    }
    env.state.reload_metadata(None);
    let app = build_router(Arc::clone(&env.state));

    let mut held = Vec::new();
    for uri in &held_uris {
        held.push(first_frame(&app, uri).await);
    }
    // More than any of the caches keeps, in number and in bytes.
    for i in 0..4 {
        first_frame(&app, &format!("/luci-static/resources/b{i}.css")).await;
    }
    for i in 1..300 {
        first_frame(&app, &format!("/sandbox/mod/m/{i}.js")).await;
    }
    for i in 0..5 {
        first_frame(&app, &format!("/sandbox/mod/m/large{i}.js")).await;
    }
    assert!(env.state.static_cache.bytes() <= 4 * 1024 * 1024);
    for (uri, first) in held_uris.iter().zip(&held) {
        let second = first_frame(&app, uri).await;
        assert_eq!(first.as_ptr(), second.as_ptr(), "{uri}: a second copy");
    }
}

/// Round 3 (G2): the response for a large static file holds an open file for
/// as long as it lasts, so only a few are sent at the same time. The place
/// comes back when the body ends or is dropped; HEAD takes none.
#[tokio::test]
async fn round3_large_static_files_are_limited_and_give_their_place_back() {
    let env = setup("r3-streams");
    let res = env.dir.join("www/luci-static/resources");
    fs::write(res.join("big.bin"), vec![7u8; 1024 * 1024 + 1]).unwrap();
    fs::write(res.join("small.css"), "a{}").unwrap();
    let app = build_router(Arc::clone(&env.state));
    let big = "/luci-static/resources/big.bin";

    for _ in 0..40 {
        let head = send_as(&app, "192.0.2.1", "HEAD", big).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[header::CONTENT_LENGTH], "1048577");
    }
    let mut held = Vec::new();
    for _ in 0..8 {
        let resp = send_as(&app, "192.0.2.1", "GET", big).await;
        assert_eq!(resp.status(), StatusCode::OK);
        held.push(resp);
    }
    let refused = send_as(&app, "192.0.2.1", "GET", big).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers()[header::RETRY_AFTER], "1");
    assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");
    // Small files are not affected.
    let small = send_as(&app, "192.0.2.1", "GET", "/luci-static/resources/small.css").await;
    assert_eq!(small.status(), StatusCode::OK);
    // Nor is a neighbour in the same IPv6 /64, but the whole prefix gets no
    // more than half of the places.
    for (client, want) in [
        ("2001:db8::1", 8),
        ("2001:db8::2", 8),
        ("2001:db8::3", 0),
        ("192.0.2.2", 8),
        ("192.0.2.3", 0),
    ] {
        let mut got = 0;
        for _ in 0..9 {
            let resp = send_as(&app, client, "GET", big).await;
            if resp.status() == StatusCode::OK {
                got += 1;
                held.push(resp);
            }
        }
        assert_eq!(got, want, "{client}");
    }

    // One response is read to its end and one is dropped: two places.
    let whole = held.remove(0).into_body().collect().await.unwrap();
    assert_eq!(whole.to_bytes().len(), 1024 * 1024 + 1);
    drop(held.remove(0));
    for want in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let resp = send_as(&app, "192.0.2.1", "GET", big).await;
        assert_eq!(resp.status(), want);
        held.push(resp);
    }
}

/// Round 2: the shell may ask `/api/health` on the other of the two ports of
/// its own host (to follow the server it told to move), and no other origin
/// may read the answer.
#[tokio::test]
async fn round2_port_switch_probe_is_allowed_for_the_sibling_port_only() {
    let env = setup("r2-probe");
    let app = build_router(Arc::clone(&env.state));
    let shell = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "router.lan:8443")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csp = shell.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(
        csp.contains("connect-src 'self' https://router.lan:443 https://router.lan:8443;"),
        "{csp}"
    );
    assert!(csp.contains("script-src 'self';") && csp.contains("frame-ancestors 'none'"));

    let health = |host: &'static str, origin: Option<&'static str>| {
        let app = app.clone();
        async move {
            let mut req = Request::builder()
                .uri("/api/health")
                .header(header::HOST, host);
            if let Some(origin) = origin {
                req = req.header(header::ORIGIN, origin);
            }
            let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers()[header::VARY], "Origin");
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .map(|v| v.to_str().unwrap().to_owned())
        }
    };
    // The shell on 8443 asks the server that arrived on 443, and back.
    assert_eq!(
        health("router.lan", Some("https://router.lan:8443"))
            .await
            .as_deref(),
        Some("https://router.lan:8443")
    );
    assert_eq!(
        health("router.lan:8443", Some("https://router.lan"))
            .await
            .as_deref(),
        Some("https://router.lan")
    );
    // Another host, another port, plain HTTP, or no origin at all.
    for origin in [
        Some("https://evil.example:8443"),
        Some("https://router.lan:9443"),
        Some("http://router.lan:8443"),
        Some("https://router.lan.evil.example"),
        Some("null"),
        None,
    ] {
        assert_eq!(health("router.lan", origin).await, None, "{origin:?}");
    }
}

/// Round 2: a page that sends its own frame to another LuCI page lands on a
/// stub that asks the shell for that page, and a document a package ships
/// under /luci-static never runs in the origin of the interface.
#[tokio::test]
async fn round2_navigation_stub_and_static_documents() {
    let env = setup("r2-nav");
    let res = env.dir.join("www/luci-static/resources");
    fs::create_dir_all(res.join("view/demo")).unwrap();
    fs::write(
        res.join("view/demo/map.html"),
        "<script>fetch('/api/auth/session')</script>",
    )
    .unwrap();
    fs::write(
        res.join("view/demo/icon.svg"),
        "<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>",
    )
    .unwrap();
    fs::write(res.join("view/demo/plain.css"), "a{}").unwrap();
    let app = build_router(Arc::clone(&env.state));
    let get = |uri: &'static str| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "router.lan")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    for uri in [
        "/cgi-bin/luci",
        "/cgi-bin/luci/",
        "/cgi-bin/luci/admin/system/package-manager",
        "/sandbox/app/plugins/collectd",
    ] {
        let resp = get(uri).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(csp.contains("default-src 'none'"), "{uri}: {csp}");
        assert!(
            csp.contains("script-src 'self' https://router.lan;"),
            "{uri}: {csp}"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store", "{uri}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains("/assets/sandbox/nav.js"), "{uri}");
        // Nothing of the address is echoed into the document.
        assert!(!html.contains("package-manager") && !html.contains("collectd"));
    }
    let nav = get("/assets/sandbox/nav.js").await;
    assert_eq!(nav.status(), StatusCode::OK);
    // The page document of an app is still the page document.
    let page =
        get("/sandbox/app/luci-app-demo?route=admin/services/demo&view=demo/overview&nonce=n")
            .await;
    let body = page.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("/assets/sandbox/shim.js"));
    // ui.js creates the overlay itself; a second element with its id hid it
    // from getElementById.
    assert!(!html.contains("modal_overlay"));

    for uri in [
        "/luci-static/resources/view/demo/map.html",
        "/luci-static/resources/view/demo/icon.svg",
    ] {
        let resp = get(uri).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        // An SVG file gets no flag at all.
        assert!(csp.starts_with("sandbox"), "{uri}: {csp}");
        assert!(!csp.contains("allow-same-origin"), "{uri}: {csp}");
        assert!(csp.contains("default-src 'none'"), "{uri}: {csp}");
    }
    let css = get("/luci-static/resources/view/demo/plain.css").await;
    assert!(css.headers().get(header::CONTENT_SECURITY_POLICY).is_none());
}

/// Round 3 (G7): an app page can send its frame to a document that a package
/// ships, with data in the address. Such a document must not have more ways
/// to other hosts than the app page.
#[tokio::test]
async fn round3_static_documents_cannot_send_data_out() {
    let env = setup("r3-csp");
    let res = env.dir.join("www/luci-static/resources");
    for app in ["adblock", "banip", "other"] {
        fs::create_dir_all(res.join("view").join(app)).unwrap();
        fs::write(res.join("view").join(app).join("map.html"), "<p>").unwrap();
    }
    fs::write(res.join("icon.svg"), "<svg/>").unwrap();
    // Large files take another way through the handler.
    fs::write(res.join("large.htm"), vec![b' '; 1024 * 1024 + 1]).unwrap();
    let app = build_router(Arc::clone(&env.state));
    let policy = |uri: &'static str| {
        let app = app.clone();
        async move {
            let resp = send_as(&app, "192.0.2.1", "GET", uri).await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .to_owned();
            csp.split(';')
                .map(|d| {
                    let (name, value) = d.trim().split_once(' ').unwrap_or((d.trim(), ""));
                    (name.to_owned(), value.to_owned())
                })
                .collect::<std::collections::HashMap<_, _>>()
        }
    };

    let svg = policy("/luci-static/resources/icon.svg").await;
    let html = policy("/luci-static/resources/view/other/map.html").await;
    let large = policy("/luci-static/resources/large.htm").await;
    let adblock = policy("/luci-static/resources/view/adblock/map.html").await;
    let banip = policy("/luci-static/resources/view/banip/map.html").await;
    assert_eq!(html, large);
    assert_eq!(adblock, banip);

    let map_hosts = ["https://unpkg.com", "https://*.basemaps.cartocdn.com"];
    for (csp, sandbox, outside) in [
        (&svg, "", &[][..]),
        (&html, "allow-scripts", &[]),
        (&adblock, "allow-scripts", &map_hosts),
    ] {
        // Neither the interface's origin, nor pop-ups, nor forms.
        assert_eq!(csp["sandbox"], sandbox, "{csp:?}");
        for name in ["default-src", "base-uri", "form-action"] {
            assert_eq!(csp[name], "'none'", "{name}: {csp:?}");
        }
        for (name, value) in csp.iter().filter(|(name, _)| name.ends_with("-src")) {
            for source in value.split(' ').filter(|s| !outside.contains(s)) {
                assert!(
                    ["'none'", "'self'", "'unsafe-inline'", "data:", "blob:"].contains(&source),
                    "{name} {source}"
                );
            }
        }
    }
    assert!(!svg.contains_key("script-src"));
    assert_eq!(html["connect-src"], "'none'");
    assert_eq!(html["frame-ancestors"], "'self'");
    // The app page that frames a map has an opaque origin: with any value of
    // `frame-ancestors` the browser shows an error page instead of the map.
    assert!(!adblock.contains_key("frame-ancestors"));
    assert_eq!(adblock["script-src"], "'unsafe-inline' https://unpkg.com");
}

/// Round 2 (gateway F6): a new `allowed_hosts` list must still contain the
/// name the request came in under. The gateway restarts with the new list and
/// would refuse the operator's next request.
#[tokio::test]
async fn round2_server_config_must_keep_the_current_host_allowed() {
    let env = setup("r2-hosts");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let config = |hosts: Value| {
        json!({
            "listen_addr": "0.0.0.0",
            "policy_mode": "enforcing",
            "allowed_hosts": hosts,
            "ttyd_upstream": "ws://127.0.0.1:7681/ws",
        })
    };
    let broker_calls = || env.calls.lock().unwrap().len();

    // The request uses `router.lan`; a list without it is refused before the
    // broker is asked.
    let before = broker_calls();
    let resp = app
        .clone()
        .oneshot(post(
            "/api/server/config",
            &cookie,
            &csrf,
            config(json!(["other.lan", "192.0.2.1"])),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let error = body_json(resp).await["error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("allowed_hosts must contain router.lan"),
        "{error}"
    );
    assert_eq!(broker_calls(), before, "the broker must not be asked");

    // With the name (in any letter case), or with an empty list (every name
    // is accepted then), the request goes on to the broker.
    for hosts in [json!(["192.0.2.1", "Router.LAN"]), json!([]), json!([" "])] {
        let before = broker_calls();
        let resp = app
            .clone()
            .oneshot(post(
                "/api/server/config",
                &cookie,
                &csrf,
                config(hosts.clone()),
            ))
            .await
            .unwrap();
        let error = body_json(resp).await["error"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        assert!(
            !error.contains("allowed_hosts must contain"),
            "{hosts}: {error}"
        );
        assert!(broker_calls() > before, "{hosts}: the broker decides");
    }
}

/// Round 2 (gateway F10): a logout with a wrong CSRF token is refused and the
/// session stays.
#[tokio::test]
async fn round2_logout_with_a_wrong_csrf_token_keeps_the_session() {
    let env = setup("r2-logout");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let logout = |token: String| {
        Request::builder()
            .method("POST")
            .uri("/api/auth/logout")
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, "https://router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header("x-csrf-token", token)
            .body(Body::empty())
            .unwrap()
    };
    let session_alive = || {
        let app = app.clone();
        let cookie = cookie.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .uri("/api/auth/session")
                    .header(header::HOST, "router.lan")
                    .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
                == StatusCode::OK
        }
    };

    let wrong = "0".repeat(csrf.len());
    assert_ne!(wrong, csrf);
    let resp = app.clone().oneshot(logout(wrong)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(session_alive().await);

    let resp = app.clone().oneshot(logout(csrf.clone())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!session_alive().await);
}

/// A broker that does not answer one kind of request.
#[derive(Debug)]
struct SilentBroker {
    via: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    silent: fn(&BrokerRequest) -> bool,
}

impl BrokerClient for SilentBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            if (self.silent)(&req) {
                return Err(BrokerClientError::Timeout);
            }
            self.via.broker.send(req).await
        })
    }
}

/// Round 4 (G3): when the broker did not answer the question for the session,
/// the log-out went on without a look at the token.
#[tokio::test]
async fn round4_logout_needs_the_token_also_when_the_broker_is_slow() {
    let env = setup("r4-logout");
    let (cookie, csrf) = login(&env).await;
    let logout = |silent: fn(&BrokerRequest) -> bool, token: &str| {
        let broker = SilentBroker {
            via: Arc::clone(&env.state),
            silent,
        };
        let state = AppState::new(env.state.config.clone(), broker, None);
        let request = Request::builder()
            .method("POST")
            .uri("/api/auth/logout")
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, "https://router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header("x-csrf-token", token)
            .body(Body::empty())
            .unwrap();
        async move {
            let resp = build_router(Arc::new(state))
                .oneshot(request)
                .await
                .unwrap();
            let cleared = resp.headers().contains_key(header::SET_COOKIE);
            (resp.status(), cleared)
        }
    };
    let alive = || async {
        let info = BrokerRequest::SessionInfo {
            cookie: cookie.clone(),
            touch: false,
        };
        env.state.broker.send(info).await.unwrap().ok
    };
    let no_info = |r: &BrokerRequest| matches!(r, BrokerRequest::SessionInfo { .. });
    let wrong = "0".repeat(csrf.len());
    assert_eq!(
        logout(no_info, &wrong).await,
        (StatusCode::FORBIDDEN, false)
    );
    assert!(alive().await);
    // Without an answer the session may live on, and so does the cookie.
    let down = |_: &BrokerRequest| true;
    assert_eq!(logout(down, &csrf).await, (StatusCode::BAD_GATEWAY, false));
    assert!(alive().await);
    assert_eq!(logout(no_info, &csrf).await, (StatusCode::OK, true));
    assert!(!alive().await);
}

/// Round 2 (gateway F10): the state-changing routes added with the native
/// pages check the origin and need the CSRF token, like the older ones.
#[tokio::test]
async fn round2_native_page_routes_check_origin_and_csrf_token() {
    let env = setup("r2-csrf");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let routes = [
        ("/api/auth/sessions/revoke", json!({"mgmt_id": "00"})),
        ("/api/auth/verify", json!({"password": "pw"})),
        (
            "/api/app/luci-app-demo/inspect-backup",
            json!({"staged_path": "/tmp/x"}),
        ),
        ("/api/server/tls", json!({"source": "self-signed"})),
        (
            "/api/server/config",
            json!({"listen_addr": "0.0.0.0", "policy_mode": "enforcing",
                   "allowed_hosts": [], "ttyd_upstream": "ws://127.0.0.1:7681/ws"}),
        ),
        ("/api/server/mode", json!({"replace_luci": false})),
    ];
    let request = |uri: &str, origin: &str, token: Option<&str>, body: &Value| {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            req = req.header("X-CSRF-Token", token);
        }
        req.body(Body::from(body.to_string())).unwrap()
    };
    let broker_calls = || env.calls.lock().unwrap().len();
    let wrong = "0".repeat(csrf.len());

    for (uri, body) in &routes {
        // Another origin: refused by the gateway.
        let before = broker_calls();
        for origin in ["https://evil.example", "https://router.lan:9443", "null"] {
            let resp = app
                .clone()
                .oneshot(request(uri, origin, Some(&csrf), body))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri} from {origin}");
        }
        // No token: refused by the gateway.
        let resp = app
            .clone()
            .oneshot(request(uri, "https://router.lan", None, body))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{uri} without token"
        );
        assert_eq!(broker_calls(), before, "{uri}: nothing may reach rpcd");
        // A wrong token: refused by the broker.
        let resp = app
            .clone()
            .oneshot(request(uri, "https://router.lan", Some(&wrong), body))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{uri} with a wrong token"
        );
        assert_eq!(broker_calls(), before, "{uri}: nothing may reach rpcd");
    }
}

/// Round 3 (R3-S2): the policy of a page document follows from the app in its
/// address, so the address must name a view of that app. Otherwise a page
/// sends its own frame there and runs its own code under the wider policy of
/// another app.
#[tokio::test]
async fn round3_page_address_must_name_a_view_of_its_app() {
    let env = setup("r3-view");
    for (file, menu) in [
        (
            "luci-app-attendedsysupgrade.json",
            r#"{ "admin/system/attendedsysupgrade": { "title": "ASU", "action": { "type": "firstchild" } },
                 "admin/system/attendedsysupgrade/overview": { "title": "Overview",
                   "action": { "type": "view", "path": "attendedsysupgrade/overview" } } }"#,
        ),
        (
            "luci-app-uhttpd.json",
            r#"{ "admin/services/uhttpd": { "title": "uHTTPd",
                   "action": { "type": "view", "path": "uhttpd/uhttpd" } } }"#,
        ),
    ] {
        fs::write(env.dir.join("menu.d").join(file), menu).unwrap();
    }
    env.state.reload_metadata(None);
    let app = build_router(Arc::clone(&env.state));
    let get = |app_id: &str, route: &str, view: &str| {
        let app = app.clone();
        let uri = format!("/sandbox/app/{app_id}?route={route}&view={view}&lang=en&nonce=n");
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "router.lan")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .to_owned();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, csp, String::from_utf8_lossy(&body).into_owned())
        }
    };
    const ASU: &str = "luci-app-attendedsysupgrade";
    const ASU_ROUTE: &str = "admin/system/attendedsysupgrade/overview";

    // What the shell mounts, the page behind the uHTTPd notice included.
    for (app_id, route, view) in [
        ("luci-app-demo", "admin/services/demo", "demo/overview"),
        (ASU, ASU_ROUTE, "attendedsysupgrade/overview"),
        ("luci-app-uhttpd", "admin/services/uhttpd", "uhttpd/uhttpd"),
        (
            "luci-mod-status-index",
            "admin/status/overview",
            "status/index",
        ),
    ] {
        let (status, _, html) = get(app_id, route, view).await;
        assert_eq!(status, StatusCode::OK, "{app_id} {route} {view}");
        assert!(html.contains("/assets/common/i18n.js?v="));
        assert!(html.find("common/i18n.js") < html.find("sandbox/shim.js"));
        assert!(html.contains("/assets/sandbox/shim.js?v="), "{app_id}");
    }

    // Any other mix is refused, with a document that may do nothing.
    for (app_id, route, view) in [
        (ASU, "admin/services/demo", "demo/overview"),
        (ASU, ASU_ROUTE, "demo/overview"),
        (ASU, "system/system", "system/system"),
        (ASU, "", "demo/overview"),
        (ASU, ASU_ROUTE, ""),
        (
            "luci-mod-status-index",
            "admin/status/overview",
            "demo/overview",
        ),
        ("luci-app-ttyd", "admin/services/demo", "demo/overview"),
        (
            "luci-app-demo",
            "admin/system/attendedsysupgrade",
            "demo/overview",
        ),
    ] {
        let (status, csp, html) = get(app_id, route, view).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{app_id} {route} {view}");
        assert!(!html.contains("<script"), "{html}");
        assert!(!html.contains("demo/overview"), "{html}");
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(!csp.contains("connect-src https:"), "{csp}");
    }
}

/// Round 3 (R3-S2): the page document repeats route, view and nonce of its
/// address and needs no session, so they are bounded.
#[tokio::test]
async fn round3_page_address_is_bounded() {
    let env = setup("r3-long");
    let app = build_router(Arc::clone(&env.state));
    let demo = [
        ("route", "admin/services/demo".to_owned()),
        ("view", "demo/overview".to_owned()),
        ("nonce", "f".repeat(128)),
    ];
    let status = |over: Option<(&'static str, usize)>| {
        let app = app.clone();
        // "%22" is one byte that the document would hold as six.
        let query: Vec<String> = demo
            .iter()
            .map(|(name, value)| match over {
                Some((n, len)) if n == *name => format!("{name}={}", "%22".repeat(len)),
                _ => format!("{name}={value}"),
            })
            .collect();
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri(format!("/sandbox/app/luci-app-demo?{}", query.join("&")))
                        .header(header::HOST, "router.lan")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(body.len() < 2048, "{over:?}: {} bytes", body.len());
            status
        }
    };
    assert_eq!(status(None).await, StatusCode::OK);
    for (name, limit) in [("route", 1024), ("view", 256), ("nonce", 128)] {
        assert_eq!(
            status(Some((name, limit + 1))).await,
            StatusCode::BAD_REQUEST,
            "{name}"
        );
    }
}

/// Round 3 (R3-S12): an address below "/sandbox/app/" that no page has, and
/// the start page inside a frame, are answered with the stub that asks the
/// shell for the page.
#[tokio::test]
async fn round3_frame_addresses_without_a_page_get_the_stub() {
    let env = setup("r3-stub");
    let app = build_router(Arc::clone(&env.state));
    let get = |uri: &'static str, dest: &'static str| {
        let app = app.clone();
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "router.lan")
                        .header("sec-fetch-dest", dest)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .to_owned();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (csp, String::from_utf8_lossy(&body).into_owned())
        }
    };
    for uri in [
        "/sandbox/app/collectd",
        "/sandbox/app/luci-app-demo?server=x",
        "/sandbox/app/a:b",
        "/",
    ] {
        let (csp, html) = get(uri, "iframe").await;
        assert!(html.contains("/assets/sandbox/nav.js"), "{uri}");
        assert!(
            !html.contains("shim.js") && !html.contains("shell.js"),
            "{uri}"
        );
        assert!(csp.contains("frame-ancestors 'self'"), "{uri}: {csp}");
    }
    let (csp, html) = get("/", "document").await;
    assert!(html.contains("/assets/common/i18n.js?v="));
    assert!(html.find("common/i18n.js") < html.find("shell/shell.js"));
    assert!(html.contains("/assets/shell/shell.js?v="));
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
}

/// Round 3 (log-out): "ok" means that the session is closed. When the broker
/// cannot be asked, the browser keeps its cookie and is told.
#[tokio::test]
async fn round3_logout_that_did_not_reach_the_broker_is_no_success() {
    let env = setup("r3-logout");
    let away = UnixBrokerClient::new(env.dir.join("away.sock"));
    let app = build_router(Arc::new(AppState::new(
        env.state.config.clone(),
        away,
        None,
    )));
    let resp = app
        .oneshot(post(
            "/api/auth/logout",
            &"a".repeat(64),
            &"b".repeat(64),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(!resp.headers().contains_key(header::SET_COOKIE));
    assert_eq!(body_json(resp).await["ok"], json!(false));
}

/// Round 3 (R3-B3): each call of a batch that needs a confirmation names the
/// file it would really write, so that one dialog can list them.
#[tokio::test]
async fn round3_batch_confirmation_names_the_real_target() {
    let env = setup("r3-batch-target");
    let app = build_router(Arc::clone(&env.state));
    let (cookie, csrf) = login(&env).await;
    let resp = app
        .oneshot(post(
            "/api/app/luci-app-demo/rpc-batch",
            &cookie,
            &csrf,
            json!({"calls": [{"id": 1, "object": "file", "method": "write",
                              "params": {"path": "/etc/crontabs/round3", "data": "x"}}]}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    let item = &body["results"][0];
    assert_eq!(item["status"], json!(428), "{body}");
    assert_eq!(item["requires_confirm"], json!(true));
    assert!(item["confirm_id"].is_string());
    assert_eq!(item["result"]["path"], json!("/etc/crontabs/round3"));
}

#[derive(Debug)]
struct LanguageBroker {
    inner: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    setting: Option<&'static str>,
    delay: Duration,
    asked: Arc<AtomicUsize>,
}

impl BrokerClient for LanguageBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            if matches!(req, BrokerRequest::GetUiLanguage) {
                self.asked.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                let setting = self.setting.ok_or(BrokerClientError::Timeout)?;
                let answer = json!({"setting": setting, "hostname": "gw-test"});
                return Ok(BrokerResponse::ok(answer));
            }
            self.inner.broker.send(req).await
        })
    }
}

#[tokio::test]
async fn login_language_and_bootstrap_share_the_setting_and_luci_takes_priority() {
    use luci_rs_lmo::LmoArchive;
    let env = setup("language");
    let (cookie, _) = login(&env).await;
    let mut config = env.state.config.clone();
    config.shell_lmo_dir = env.dir.join("shell-i18n");
    fs::create_dir(&config.shell_lmo_dir).unwrap();
    let pack = LmoArchive::encode(
        &[
            (0, "ours".into()),
            (1, "shell".into()),
            (2, "fallback".into()),
        ]
        .into(),
    );
    fs::write(config.shell_lmo_dir.join("luci-rs.ru.lmo"), &pack).unwrap();
    fs::write(config.shell_lmo_dir.join("luci-rs.de.lmo"), &pack).unwrap();
    let router = |setting| {
        build_router(Arc::new(AppState::new(
            config.clone(),
            LanguageBroker {
                inner: env.state.clone(),
                setting,
                delay: Duration::ZERO,
                asked: Arc::default(),
            },
            None,
        )))
    };
    let lang = || {
        Request::builder()
            .uri("/api/ui/language")
            .header(header::HOST, "router.lan")
            .header(header::ACCEPT_LANGUAGE, "ru")
            .body(Body::empty())
            .unwrap()
    };
    let app = router(Some("ru"));
    let resp = app.clone().oneshot(lang()).await.unwrap();
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        body_json(resp).await,
        json!({"ok":true, "lang":"en", "setting":"ru", "hostname":"gw-test"})
    );
    // Install a LuCI pack after startup without sending SIGHUP.
    let dir = &config.lmo_dir;
    fs::write(
        dir.join("base.ru.lmo"),
        LmoArchive::encode(&[(0, "rule".into()), (2, "stock".into())].into()),
    )
    .unwrap();
    fs::File::open(dir)
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    let req = Request::builder()
        .uri("/api/bootstrap")
        .header(header::HOST, "router.lan")
        .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
        .header(header::ACCEPT_LANGUAGE, "en")
        .body(Body::empty())
        .unwrap();
    let boot = body_json(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(boot["result"]["lang"], "ru");
    assert_eq!(boot["result"]["hostname"], "gw-test");
    assert_eq!(boot["result"]["available_languages"], json!(["ru"]));
    assert_eq!(
        boot["result"]["i18n"],
        json!({"00000000":"rule", "00000001":"shell", "00000002":"stock"})
    );
    assert_eq!(
        body_json(app.oneshot(lang()).await.unwrap()).await,
        json!({"ok":true,"lang":"ru","setting":"ru","hostname":"gw-test"})
    );
    for (setting, told, name) in [
        (None, json!(null), json!(null)),
        (Some("../../private"), json!("auto"), json!("gw-test")),
        (Some("<script>"), json!("auto"), json!("gw-test")),
    ] {
        let resp = router(setting).oneshot(lang()).await.unwrap();
        assert_eq!(
            body_json(resp).await,
            json!({"ok":true,"lang":"ru","setting":told,"hostname":name})
        );
    }

    // The log-in page asks for the texts of luci-rs only.
    let texts = |uri: &'static str| {
        let app = router(Some("ru"));
        async move {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "router.lan")
                .body(Body::empty())
                .unwrap();
            body_json(app.oneshot(req).await.unwrap()).await["entries"].take()
        }
    };
    let pack = [(0, "rule".into()), (2, "stock".into()), (3, "page".into())];
    fs::write(dir.join("base.ru.lmo"), LmoArchive::encode(&pack.into())).unwrap();
    let shell = json!({"00000000":"rule", "00000001":"shell", "00000002":"stock"});
    assert_eq!(texts("/api/i18n/ru?part=shell").await, shell);
    assert_eq!(texts("/api/i18n/ru").await["00000003"], "page");
    // A language that luci-rs has no texts for gets what LuCI has.
    fs::remove_file(config.shell_lmo_dir.join("luci-rs.ru.lmo")).unwrap();
    assert_eq!(texts("/api/i18n/ru?part=shell").await["00000003"], "page");
}

/// The texts of luci-rs come in a package for each language, which may be
/// installed long after that of LuCI. A page that is loaded then has them, and
/// without them the interface works all the same.
#[tokio::test]
async fn a_catalog_of_luci_rs_that_is_installed_later_is_noticed() {
    use luci_rs_lmo::LmoArchive;
    let env = setup("shell-pack");
    let (cookie, _) = login(&env).await;
    let mut config = env.state.config.clone();
    config.shell_lmo_dir = env.dir.join("shell-i18n");
    fs::create_dir(&config.shell_lmo_dir).unwrap();
    let long_ago = std::time::SystemTime::now() - Duration::from_secs(60);
    let stamp =
        |dir: &std::path::Path, time| fs::File::open(dir).unwrap().set_modified(time).unwrap();
    let pack = |id, text: &str| LmoArchive::encode(&[(id, text.into())].into());
    fs::write(config.lmo_dir.join("base.ru.lmo"), pack(0, "stock")).unwrap();
    stamp(&config.lmo_dir, long_ago);
    stamp(&config.shell_lmo_dir, long_ago);
    let app = build_router(Arc::new(AppState::new(
        config.clone(),
        LanguageBroker {
            inner: env.state.clone(),
            setting: Some("ru"),
            delay: Duration::ZERO,
            asked: Arc::default(),
        },
        None,
    )));
    let texts = || {
        let req = Request::builder()
            .uri("/api/bootstrap")
            .header(header::HOST, "router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move {
            let boot = body_json(app.oneshot(req).await.unwrap()).await;
            assert_eq!(boot["result"]["lang"], "ru");
            boot["result"]["i18n"].clone()
        }
    };
    assert_eq!(texts().await, json!({"00000000":"stock"}));
    let file = config.shell_lmo_dir.join("luci-rs.ru.lmo");
    fs::write(&file, pack(1, "ours")).unwrap();
    assert_eq!(
        texts().await,
        json!({"00000000":"stock", "00000001":"ours"})
    );
    stamp(&config.shell_lmo_dir, long_ago);
    assert_eq!(texts().await["00000001"], "ours");
    fs::remove_file(&file).unwrap();
    assert_eq!(texts().await, json!({"00000000":"stock"}));
}

/// Round 4 (G6): who only asks for the language does not make the gateway look
/// at the catalog directory each time. New languages show up all the same.
#[tokio::test]
async fn round4_new_languages_are_looked_for_once_a_second_or_with_a_session() {
    let env = setup("r4-look");
    let (cookie, _) = login(&env).await;
    let dir = env.state.config.lmo_dir.clone();
    let install = |lang: &str| fs::write(dir.join(format!("base.{lang}.lmo")), b"").unwrap();
    let router = || {
        build_router(Arc::new(AppState::new(
            env.state.config.clone(),
            LanguageBroker {
                inner: env.state.clone(),
                setting: Some("auto"),
                delay: Duration::ZERO,
                asked: Arc::default(),
            },
            None,
        )))
    };
    let ask = |app: &axum::Router, uri: &str, lang: &str| {
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header(header::ACCEPT_LANGUAGE, lang)
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move { body_json(app.oneshot(req).await.unwrap()).await }
    };

    let started = Instant::now();
    let app = router();
    install("ru");
    let early = ask(&app, "/api/ui/language", "ru").await;
    // Nothing to see here if the machine was too slow.
    if started.elapsed() < Duration::from_secs(1) {
        assert_eq!(early["lang"], "en");
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(ask(&app, "/api/ui/language", "ru").await["lang"], "ru");
    // A page that is loaded right after an installation has it.
    install("pl");
    let boot = ask(&app, "/api/bootstrap", "pl").await;
    assert_eq!(boot["result"]["lang"], "pl");

    // A file system that counts in whole seconds: one more file, same stamp.
    let stamp = |time| fs::File::open(&dir).unwrap().set_modified(time).unwrap();
    let time = std::time::SystemTime::now();
    stamp(time);
    let app = router();
    let settled = time.elapsed().unwrap() > Duration::from_secs(2);
    install("de");
    stamp(time);
    let boot = ask(&app, "/api/bootstrap", "de").await;
    assert!(settled || boot["result"]["lang"] == "de", "{boot}");
}

/// A router that answers slowly keeps its language, and those who ask for it
/// without a session take one place in the broker together.
#[tokio::test]
async fn a_slow_answer_does_not_change_the_language_and_is_asked_for_once() {
    let env = setup("slowlang");
    let (cookie, _) = login(&env).await;
    let pack = luci_rs_lmo::LmoArchive::encode(&[(1, "text".into())].into());
    fs::write(env.state.config.lmo_dir.join("base.ru.lmo"), pack).unwrap();
    let asked = Arc::<AtomicUsize>::default();
    let app = build_router(Arc::new(AppState::new(
        env.state.config.clone(),
        LanguageBroker {
            inner: env.state.clone(),
            setting: Some("ru"),
            delay: Duration::from_millis(600),
            asked: Arc::clone(&asked),
        },
        None,
    )));
    let get = |uri: &str| {
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header(header::ACCEPT_LANGUAGE, "en")
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        tokio::spawn(async move { body_json(app.oneshot(req).await.unwrap()).await })
    };
    let many: Vec<_> = (0..200).map(|_| get("/api/ui/language")).collect();
    let boot = get("/api/bootstrap");
    for answer in many {
        // Not read in time, and never read before: the browser decides.
        assert_eq!(
            answer.await.unwrap(),
            json!({"ok":true,"lang":"en","setting":null,"hostname":null})
        );
    }
    let boot = boot.await.unwrap();
    assert_eq!(boot["result"]["lang"], "ru", "{boot}");
    assert_eq!(boot["result"]["language_setting"], "ru");
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // Later the log-in page has both although the answer is slow.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        get("/api/ui/language").await.unwrap(),
        json!({"ok":true,"lang":"ru","setting":null,"hostname":"gw-test"})
    );
}

/// Requests that a broker on a Unix socket has begun and not answered.
#[derive(Debug, Default)]
struct BrokerLoad {
    now: AtomicUsize,
    most: AtomicUsize,
}

/// A broker on a Unix socket with one session. It answers its operator at
/// once, and strangers for whom `held` is true only after `held` has changed.
fn slow_broker(
    socket: &std::path::Path,
    session: &(String, String),
    held: tokio::sync::watch::Receiver<fn(&str) -> bool>,
) -> Arc<BrokerLoad> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let load = Arc::<BrokerLoad>::default();
    let (session, strangers) = (session.clone(), Arc::clone(&load));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let ((cookie, csrf), mut held) = (session.clone(), held.clone());
            let load = Arc::clone(&strangers);
            tokio::spawn(async move {
                let mut line = String::new();
                let mut reader = tokio::io::BufReader::new(&mut stream);
                tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                    .await
                    .unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                let op = req["op"].as_str().unwrap().to_owned();
                let granted = json!({ "cookie": cookie, "csrf": csrf });
                let answer = if req["cookie"] == json!(cookie) || req["password"] == json!("pw") {
                    BrokerResponse::ok(granted)
                } else {
                    let now = load.now.fetch_add(1, Ordering::SeqCst) + 1;
                    load.most.fetch_max(now, Ordering::SeqCst);
                    held.wait_for(|held| !held(&op)).await.unwrap();
                    load.now.fetch_sub(1, Ordering::SeqCst);
                    match op.as_str() {
                        "ping" => BrokerResponse::ok(json!({ "pong": true })),
                        _ => BrokerResponse::err(401, "session expired or invalid"),
                    }
                };
                let mut answer = serde_json::to_vec(&answer).unwrap();
                answer.push(b'\n');
                let _ = stream.write_all(&answer).await;
            });
        }
    });
    load
}

/// Round 4 (G2): requests of nobody the broker knows took all places on the
/// way to it, and the operator waited behind them.
#[tokio::test]
async fn round4_strangers_hold_up_neither_a_session_nor_each_other() {
    let env = setup("r4-lanes");
    let session = ("ab".repeat(32), "cd".repeat(32));
    let nobody = ("00".repeat(32), "00".repeat(32));
    let socket = env.dir.join("s/b.sock");
    let (hold, held) = tokio::sync::watch::channel::<fn(&str) -> bool>(|_| false);
    let load = slow_broker(&socket, &session, held);
    let state = Arc::new(AppState::new(
        env.state.config.clone(),
        UnixBrokerClient::new(&socket),
        None,
    ));
    let app = build_router(Arc::clone(&state));
    let from = |ip: &str, mut req: Request<Body>| {
        let peer = SocketAddr::new(ip.parse().unwrap(), 40000);
        req.extensions_mut().insert(ConnectInfo(peer));
        let app = app.clone();
        tokio::spawn(async move { app.oneshot(req).await.unwrap().status().as_u16() })
    };
    let (flooder, operator) = ("198.51.100.66", "192.0.2.20");
    let get = |uri: &str, cookie: &str| {
        let mut req = post(uri, cookie, "", json!({}));
        *req.method_mut() = axum::http::Method::GET;
        req
    };
    let login = |password: &str| {
        let form = json!({ "username": "root", "password": password });
        post("/api/auth/login", "", "", form)
    };
    let soon = |task: tokio::task::JoinHandle<u16>| async {
        let answer = tokio::time::timeout(Duration::from_secs(5), task).await;
        answer.map_or(0, Result::unwrap)
    };
    let (cookie, csrf) = &session;
    assert_eq!(
        soon(from(operator, get("/api/auth/session", cookie))).await,
        200
    );

    // Everything that takes a cookie, with one that somebody made up.
    hold.send_replace(|op| op != "login" && op != "ping");
    let mut flood = Vec::new();
    for _ in 0..100 {
        let (cookie, csrf) = &nobody;
        for uri in ["/api/auth/session", "/api/uci/pending"] {
            flood.push(from(flooder, get(uri, cookie)));
        }
        for uri in ["/api/auth/logout", "/api/theme"] {
            flood.push(from(flooder, post(uri, cookie, csrf, json!({}))));
        }
        flood.push(from(flooder, get("/api/health", "")));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..30 {
        let theme = post("/api/theme", cookie, csrf, json!({}));
        assert_ne!(soon(from(operator, theme)).await, 0);
        let pending = get("/api/uci/pending", cookie);
        assert_eq!(soon(from(operator, pending)).await, 200);
    }
    // Neither the log-in form nor the question whether anybody is there.
    assert_eq!(soon(from(operator, login("pw"))).await, 200);
    assert_eq!(
        soon(from(operator, get("/api/health", "nothing"))).await,
        200
    );
    // One more stranger, for instance after the gateway has restarted, still
    // finds room, and the flood does not get more than there is.
    let late = from(operator, get("/api/auth/session", &"11".repeat(32)));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!late.is_finished());
    hold.send_replace(|op| op == "login");
    assert_eq!(soon(late).await, 401);
    let mut answers = Vec::new();
    for task in flood {
        answers.push(soon(task).await);
    }
    for expected in [200, 401, 503] {
        assert!(answers.contains(&expected), "{expected}: {answers:?}");
    }
    assert!(!answers.contains(&0), "{answers:?}");

    // Log-ins that take their time.
    let flood: Vec<_> = (0..100).map(|_| from(flooder, login("no"))).collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let pending = get("/api/uci/pending", cookie);
    assert_eq!(soon(from(operator, pending)).await, 200);
    let unknown = get("/api/auth/session", &nobody.0);
    assert_eq!(soon(from(operator, unknown)).await, 401);
    assert!(flood.iter().all(|task| !task.is_finished()));
    hold.send_replace(|_| false);
    for task in flood {
        assert_eq!(soon(task).await, 401);
    }

    // Challenges on port 80, which may come from the whole internet.
    hold.send_replace(|op| op == "acme-challenge");
    let port_80 = build_plain_http_router(state, 443);
    let challenge = |ip: &str| {
        let mut req = get("/.well-known/acme-challenge/some-token", "");
        let peer = SocketAddr::new(ip.parse().unwrap(), 40000);
        req.extensions_mut().insert(ConnectInfo(peer));
        let app = port_80.clone();
        tokio::spawn(async move { app.oneshot(req).await.unwrap().status().as_u16() })
    };
    let flood: Vec<_> = (0..300).map(|_| challenge(flooder)).collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(soon(from(operator, get("/api/health", ""))).await, 200);
    let authority = challenge("203.0.113.7");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!authority.is_finished(), "it has a place in the queue");
    assert_eq!(load.now.load(Ordering::SeqCst), 2);
    hold.send_replace(|_| false);
    assert_eq!(soon(authority).await, 404, "the broker was asked");
    for task in flood {
        assert_ne!(soon(task).await, 0);
    }
    assert!(load.most.load(Ordering::SeqCst) <= 6, "{load:?}");
}

/// A broker client that counts how often it is asked whether it is there.
#[derive(Debug)]
struct PingBroker {
    asked: Arc<AtomicUsize>,
    /// How long an answer takes; `None`: there is no broker.
    takes: Arc<Mutex<Option<Duration>>>,
}

impl BrokerClient for PingBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        assert!(matches!(req, BrokerRequest::Ping));
        self.asked.fetch_add(1, Ordering::SeqCst);
        let takes = *self.takes.lock().unwrap();
        Box::pin(async move {
            tokio::time::sleep(takes.ok_or(BrokerClientError::Timeout)?).await;
            Ok(BrokerResponse::ok(json!({ "pong": true })))
        })
    }
}

/// Round 4 (G2): anybody may ask for the health of the device. However many
/// do, the broker gets one question; its answer is told as it is and not
/// remembered for long.
#[tokio::test(start_paused = true)]
async fn round4_all_who_ask_for_the_health_share_one_question() {
    let env = setup("r4-health");
    let (asked, takes) = (Arc::<AtomicUsize>::default(), Arc::<Mutex<_>>::default());
    let broker = PingBroker {
        asked: Arc::clone(&asked),
        takes: Arc::clone(&takes),
    };
    let app = build_router(Arc::new(AppState::new(
        env.state.config.clone(),
        broker,
        None,
    )));
    let health = || {
        let req = Request::builder()
            .uri("/api/health")
            .header(header::HOST, "router.lan")
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        tokio::spawn(async move {
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            assert_eq!(body_json(resp).await["ok"], json!(status == 200));
            status
        })
    };
    let second = || tokio::time::advance(Duration::from_secs(1));

    let set = |takes_ms: Option<u64>| *takes.lock().unwrap() = takes_ms.map(Duration::from_millis);
    set(Some(300));
    let many: Vec<_> = (0..100).map(|_| health()).collect();
    for answer in many {
        assert_eq!(answer.await.unwrap(), 200);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // The broker is away, and then back.
    for (takes, status, questions) in [(None, 503, 2), (Some(0), 200, 3)] {
        set(takes);
        second().await;
        for _ in 0..3 {
            assert_eq!(health().await.unwrap(), status);
        }
        assert_eq!(asked.load(Ordering::SeqCst), questions);
    }
    // It hangs: nobody waits for ever, and nobody asks a second time.
    set(Some(60_000));
    second().await;
    let started = tokio::time::Instant::now();
    let many: Vec<_> = (0..10).map(|_| health()).collect();
    for answer in many {
        assert_eq!(answer.await.unwrap(), 503);
    }
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(asked.load(Ordering::SeqCst), 4);
}

/// A broker client that has no list of the routes a session may see.
#[derive(Debug)]
struct NoMenuBroker {
    via: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    answer: fn() -> Result<BrokerResponse, BrokerClientError>,
}

impl BrokerClient for NoMenuBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            if matches!(req, BrokerRequest::FilterMenuRoutes { .. }) {
                return (self.answer)();
            }
            self.via.broker.send(req).await
        })
    }
}

/// Round 4 (G7): without the broker's word on what a session may see, the
/// shell got the menu with everything in it.
#[tokio::test]
async fn round4_no_menu_without_the_rights_of_the_session() {
    let env = setup("r4-menu");
    let (cookie, _) = login(&env).await;
    let answers: [(fn() -> _, u16); 5] = [
        (|| Ok(BrokerResponse::err(500, "menu check failed")), 500),
        (
            || Ok(BrokerResponse::err(401, "session expired or invalid")),
            401,
        ),
        (|| Err(BrokerClientError::Timeout), 502),
        (|| Ok(BrokerResponse::ok(json!({ "excluded": [] }))), 502),
        (
            || {
                let denied = json!({ "excluded": [], "denied": ["admin/services/demo"] });
                Ok(BrokerResponse::ok(denied))
            },
            200,
        ),
    ];
    for (answer, status) in answers {
        let broker = NoMenuBroker {
            via: Arc::clone(&env.state),
            answer,
        };
        let state = AppState::new(env.state.config.clone(), broker, None);
        let app = build_router(Arc::new(state));
        for uri in ["/api/bootstrap", "/api/search?q=demo"] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), status, "{uri}");
            let told = body_json(resp).await;
            assert_eq!(told["ok"], json!(status == 200), "{uri}");
            let menu = told["result"]["menu"].to_string();
            assert!(!menu.contains("services/demo\""), "{uri}: {menu}");
        }
    }
}

/// Round 4 (S2): the shell learns with the menu where this server listens, so
/// that it can tell an address of its own from others before a page runs.
#[tokio::test]
async fn round4_the_shell_is_told_the_ports_in_use() {
    let env = setup("r4-ports");
    let (cookie, _) = login(&env).await;
    let addr = |port: u16| Some(SocketAddr::from(([0, 0, 0, 0], port)));
    for (coexist, https, http, ports) in [
        (true, addr(8443), None, (8443, 80)),
        (false, addr(443), addr(80), (443, 80)),
        (false, addr(4443), addr(8080), (4443, 8080)),
    ] {
        let mut config = env.state.config.clone();
        (config.coexist, config.listen_https, config.listen_http) = (coexist, https, http);
        let broker = SilentBroker {
            via: Arc::clone(&env.state),
            silent: |_| false,
        };
        let app = build_router(Arc::new(AppState::new(config, broker, None)));
        let result = |uri: &str| {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move { body_json(app.oneshot(req).await.unwrap()).await["result"].take() }
        };
        assert_eq!(
            result("/api/bootstrap").await["server"],
            json!({ "coexist": coexist, "https_port": ports.0, "http_port": ports.1 })
        );
        let mode = result("/api/server/mode").await;
        assert_eq!(mode["live_coexist"], json!(coexist));
        assert_eq!(mode["live_https_port"], json!(ports.0));
        assert_eq!(mode["live_http_port"], json!(ports.1));
    }
}

/// A broker client with one file to download, which another program writes to.
#[derive(Debug)]
struct GrowingFileBroker {
    via: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
    file: Arc<Mutex<Vec<u8>>>,
}

impl BrokerClient for GrowingFileBroker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> luci_rs_gateway::broker_client::BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>
    {
        Box::pin(async move {
            let mut file = self.file.lock().unwrap().clone();
            let answer = match req {
                BrokerRequest::AuthorizeDownload { path, .. } => {
                    json!({ "path": path, "size": file.len(), "dev": 1, "ino": 1 })
                }
                BrokerRequest::ReadDownloadChunk {
                    offset, max_len, ..
                } => {
                    let mut piece = file.split_off(offset as usize);
                    let eof = piece.len() <= max_len;
                    piece.truncate(max_len);
                    let data = base64::Engine::encode(&base64::prelude::BASE64_STANDARD, piece);
                    self.file.lock().unwrap().extend_from_slice(b"more\n");
                    json!({ "data_b64": data, "eof": eof })
                }
                _ => return self.via.broker.send(req).await,
            };
            Ok(BrokerResponse::ok(answer))
        })
    }
}

/// Round 4: a log that grew after the ticket was issued was sent with more
/// than the declared length, and browsers drop such a download over HTTP/2.
#[tokio::test]
async fn round4_a_download_has_the_declared_length() {
    let env = setup("r4-grow");
    let (cookie, csrf) = login(&env).await;
    for size in [10, 128 * 1024, 300_000] {
        let file = Arc::new(Mutex::new(vec![b'x'; size]));
        let broker = GrowingFileBroker {
            via: Arc::clone(&env.state),
            file: Arc::clone(&file),
        };
        let state = AppState::new(env.state.config.clone(), broker, None);
        let app = build_router(Arc::new(state));
        let ask = json!({ "path": "/var/log/messages" });
        let ticket = post(
            "/api/app/luci-app-demo/download-ticket",
            &cookie,
            &csrf,
            ask,
        );
        let ticket = body_json(app.clone().oneshot(ticket).await.unwrap()).await;
        let ticket = ticket["result"]["ticket"].as_str().unwrap().to_owned();
        file.lock().unwrap().extend_from_slice(b"another line\n");
        let mut get = post(&format!("/api/download/{ticket}"), &cookie, "", json!({}));
        *get.method_mut() = axum::http::Method::GET;
        let resp = app.oneshot(get).await.unwrap();
        assert_eq!(resp.headers()[header::CONTENT_LENGTH], size.to_string());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), size);
        assert!(body.iter().all(|b| *b == b'x'));
    }
}
