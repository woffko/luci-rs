//! Regression tests for the findings of the 2026-12 security audit
//! (`docs/AUDIT_REPORT.md`) on the gateway side. Each test asserts the fixed
//! behaviour.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use bytes::Bytes;
use http_body_util::BodyExt;
use luci_rs_broker::protocol::BrokerRequest;
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_gateway::broker_client::{BrokerClient, InProcessBrokerClient};
use luci_rs_gateway::budget::{BodyBudgetConfig, BODY_COST_FACTOR};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_router, build_router_with_budget, AppState};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
                        "file": {{ "{}": ["write"] }} }} }} }}"#,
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
    for lang in ["zh_hans", "zh_Hans", "ZH_HANS"] {
        let resp = app.clone().oneshot(get(lang.into())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{lang}");
        assert_eq!(body_json(resp).await["lang"], json!("zh_hans"));
    }
    assert_eq!(cached(), 1);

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
    let app = build_router(Arc::clone(&env.state));

    // 1. ttyd sandbox permits framing the validated same-host ttyd port (not `*`).
    let ttyd_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/app/luci-app-ttyd?route=admin/services/ttyd/term&view=ttyd/term&nonce=abc")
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
        ttyd_csp.contains("frame-src 'self' https://router.lan:7681"),
        "ttyd CSP: {ttyd_csp}"
    );

    // 2. Overview allows downloads.openwrt.org ONLY when 11_upgrades.js exists.
    let ov_without = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/app/luci-mod-status-index?route=overview&view=overview&nonce=abc")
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
                .uri("/sandbox/app/luci-mod-status-index?route=overview&view=overview&nonce=abc")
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
/// the client's share or the whole budget covers: 503, without reading.
#[tokio::test]
async fn round2_request_bodies_are_bounded_by_size_deadline_and_budget() {
    let env = setup("r2-budget");
    let deadline = Duration::from_millis(700);
    let app = build_router_with_budget(
        Arc::clone(&env.state),
        BodyBudgetConfig {
            global_cost: 1000 * BODY_COST_FACTOR,
            per_client_cost: 600 * BODY_COST_FACTOR,
            max_body_bytes: 500,
            max_auth_body_bytes: 100,
            read_deadline: deadline,
        },
    );
    let (cookie, csrf) = login(&env).await;
    let rpc = "/api/app/luci-app-demo/rpc";
    let from = |client: &str, uri: &str, declared: Option<usize>, body: Body| {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, "https://router.lan")
            .header(header::COOKIE, format!("luci_rs_sid={cookie}"))
            .header("X-CSRF-Token", &csrf)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(n) = declared {
            req = req.header(header::CONTENT_LENGTH, n);
        }
        let mut req = req.body(body).unwrap();
        let peer: SocketAddr = format!("{client}:40000").parse().unwrap();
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

    // Size: the login route takes 100 bytes, an ordinary route 500, whether
    // the length is declared or only found out while reading.
    for (uri, len, declared) in [
        ("/api/auth/login", 101, true),
        ("/api/auth/login", 101, false),
        (rpc, 501, true),
        (rpc, 501, false),
    ] {
        let text = padded(len);
        let resp = app
            .clone()
            .oneshot(from(
                "192.0.2.1",
                uri,
                declared.then_some(len),
                Body::from(text),
            ))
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
            "192.0.2.1",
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
        .oneshot(from("192.0.2.1", rpc, None, Body::from(padded(101))))
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Budget: client A parks two bodies of 300 bytes (its share is 600).
    let started = Instant::now();
    let mut parked = Vec::new();
    for _ in 0..2 {
        parked.push(tokio::spawn(app.clone().oneshot(from(
            "192.0.2.10",
            rpc,
            Some(300),
            never(),
        ))));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Its third is refused at once, although the whole budget has room.
    let resp = app
        .clone()
        .oneshot(from("192.0.2.10", rpc, Some(300), never()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "1");
    // Another client is still served: one body parked, the next would pass
    // the whole budget (1000), a small one still fits.
    parked.push(tokio::spawn(app.clone().oneshot(from(
        "192.0.2.11",
        rpc,
        Some(300),
        never(),
    ))));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = app
        .clone()
        .oneshot(from("192.0.2.11", rpc, Some(300), never()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let small = padded(60);
    let resp = app
        .clone()
        .oneshot(from(
            "192.0.2.12",
            rpc,
            Some(small.len()),
            Body::from(small),
        ))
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
    let body = padded(300);
    let resp = app
        .clone()
        .oneshot(from("192.0.2.10", rpc, Some(300), Body::from(body)))
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // The default limits: a login body is small, a 2 MiB JSON body is not
    // accepted on a route that needs no session.
    let app = build_router(Arc::clone(&env.state));
    let big = padded(20 * 1024);
    let resp = app
        .clone()
        .oneshot(from(
            "192.0.2.1",
            "/api/auth/login",
            Some(big.len()),
            Body::from(big),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let resp = app
        .clone()
        .oneshot(from(
            "192.0.2.1",
            "/api/auth/verify",
            Some(2 * 1024 * 1024),
            never(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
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
    assert_eq!(env.state.i18n_json.read().unwrap().len(), 1);
    env.state.reload_metadata(None);
    assert_eq!(env.state.i18n_json.read().unwrap().len(), 0);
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
        assert!(csp.contains("script-src 'self'"), "{uri}: {csp}");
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
    let page = get("/sandbox/app/luci-app-demo").await;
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
        assert!(csp.starts_with("sandbox "), "{uri}: {csp}");
        assert!(!csp.contains("allow-same-origin"), "{uri}: {csp}");
    }
    let css = get("/luci-static/resources/view/demo/plain.css").await;
    assert!(css.headers().get(header::CONTENT_SECURITY_POLICY).is_none());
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
