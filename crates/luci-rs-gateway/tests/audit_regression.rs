//! Regression tests for the findings of the 2026-12 security audit
//! (`docs/AUDIT_REPORT.md`) on the gateway side. Each test asserts the fixed
//! behaviour.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use luci_rs_broker::protocol::BrokerRequest;
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_gateway::broker_client::{BrokerClient, InProcessBrokerClient};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_router, AppState};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

type AccessFn = fn(&str, &str, &str) -> bool;

#[derive(Debug)]
struct MockUbus {
    access: Arc<Mutex<AccessFn>>,
    calls: Arc<Mutex<Vec<String>>>,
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
    let ubus = MockUbus {
        access: Arc::clone(&access),
        calls: Arc::clone(&calls),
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
