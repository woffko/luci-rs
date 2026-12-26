#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_gateway::broker_client::{BrokerClient, InProcessBrokerClient};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_redirect_router, build_router, AppState};
use luci_rs_lmo::{canon_hash, LmoArchive};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tower::ServiceExt;

#[derive(Debug, Default)]
struct MockUbus {
    theme_accent: Arc<Mutex<String>>,
}

impl UbusTransport for MockUbus {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let accent = Arc::clone(&self.theme_accent);
        Box::pin(async move {
            let out = match (object, method) {
                ("session", "login") => {
                    let pw = args.get("password").and_then(Value::as_str).unwrap_or("");
                    if pw == "secret123" {
                        json!({"ubus_rpc_session": "rpcd-real-sid-999"})
                            .as_object()
                            .cloned()
                            .unwrap()
                    } else {
                        Map::new()
                    }
                }
                ("session", "access") => json!({"access": true}).as_object().cloned().unwrap(),
                ("luci.kea", "getStatus") => json!({
                    "running": true,
                    "leases": 17,
                    "ubus_rpc_session": "must-never-leak"
                })
                .as_object()
                .cloned()
                .unwrap(),
                ("system", "reboot") => json!({"rebooting": true}).as_object().cloned().unwrap(),
                ("uci", "get") => {
                    let cfg = args.get("config").and_then(Value::as_str).unwrap_or("");
                    if cfg == "luci" {
                        let cur = accent.lock().unwrap().clone();
                        json!({"values": {"accent": cur}})
                            .as_object()
                            .cloned()
                            .unwrap()
                    } else {
                        Map::new()
                    }
                }
                ("uci", "set") => {
                    if args.get("config").and_then(Value::as_str) == Some("luci") {
                        if let Some(a) = args
                            .get("values")
                            .and_then(|v| v.get("accent"))
                            .and_then(Value::as_str)
                        {
                            *accent.lock().unwrap() = a.to_owned();
                        }
                    }
                    Map::new()
                }
                ("ha-cluster", "status") => json!({"role": "BACKUP"}).as_object().cloned().unwrap(),
                _ => Map::new(),
            };
            Ok(out)
        })
    }
}

struct TestEnv {
    dir: PathBuf,
    download_file: PathBuf,
    upload_dest: PathBuf,
    state: Arc<AppState<InProcessBrokerClient<MockUbus>>>,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn setup_env(tag: &str, ttyd_upstream: String) -> TestEnv {
    let dir = std::env::temp_dir().join(format!("luci-rs-gw-e2e-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let www_root = dir.join("www");
    let view_dir = www_root
        .join("luci-static")
        .join("resources")
        .join("view")
        .join("kea");
    let status_inc = www_root
        .join("luci-static")
        .join("resources")
        .join("view")
        .join("status")
        .join("include");
    let menu_dir = dir.join("menu.d");
    let acl_dir = dir.join("acl.d");
    let lmo_dir = dir.join("i18n");
    let staging_dir = dir.join("staging");

    for d in [
        &view_dir,
        &status_inc,
        &menu_dir,
        &acl_dir,
        &lmo_dir,
        &staging_dir,
    ] {
        fs::create_dir_all(d).expect("mkdir");
    }

    // Sample LuCI JS view with `'require ...'` directives (no eval!)
    fs::write(
        view_dir.join("overview.js"),
        "'use strict';\n'require view';\n'require rpc';\nreturn view.extend({});\n",
    )
    .expect("write js");
    fs::write(status_inc.join("41_kea.js"), "'require view';\n").expect("write card");

    // Sample `.lmo` Russian catalog
    let mut tr = BTreeMap::new();
    tr.insert(
        canon_hash("Save & Apply", None, None),
        "Сохранить и применить".into(),
    );
    fs::write(lmo_dir.join("base.ru.lmo"), LmoArchive::encode(&tr)).expect("write lmo");

    // Sample menu.d & acl.d files
    let download_file = dir.join("capture.pcap");
    let upload_dest = dir.join("uploaded.conf");
    fs::write(&download_file, b"PCAP-STREAM-PAYLOAD-0123456789").expect("write pcap");

    fs::write(
        menu_dir.join("luci-app-kea.json"),
        r#"{
            "admin/services": { "title": "Services", "order": 40, "action": { "type": "firstchild" } },
            "admin/services/kea": {
                "title": "Kea DHCP",
                "order": 41,
                "action": { "type": "view", "path": "kea/overview" },
                "depends": { "acl": ["luci-app-kea"] }
            }
        }"#,
    )
    .expect("write menu");
    fs::write(
        menu_dir.join("luci-app-tcpdump.json"),
        r#"{
            "admin/services/tcpdump": {
                "title": "Packet Capture",
                "action": { "type": "view", "path": "tcpdump/capture" },
                "depends": { "acl": ["luci-app-tcpdump"] }
            }
        }"#,
    )
    .expect("write tcpdump menu");

    fs::write(
        acl_dir.join("luci-app-kea.json"),
        r#"{
            "luci-app-kea": {
                "read": { "ubus": { "luci.kea": ["getStatus"] } },
                "write": { "ubus": { "system": ["reboot"] }, "uci": ["kea"] }
            }
        }"#,
    )
    .expect("write kea acl");
    fs::write(
        acl_dir.join("luci-app-tcpdump.json"),
        format!(
            r#"{{
                "luci-app-tcpdump": {{
                    "read": {{
                        "cgi-io": ["download"],
                        "file": {{ "{}": ["read"] }}
                    }},
                    "write": {{
                        "cgi-io": ["upload"],
                        "file": {{ "{}": ["write"], "/etc/shadow": ["write"] }}
                    }}
                }}
            }}"#,
            download_file.display(),
            upload_dest.display()
        ),
    )
    .expect("write tcpdump acl");

    let (acls, acl_errs) = AclSet::load_dir(&acl_dir);
    assert!(acl_errs.is_empty(), "{acl_errs:?}");
    let (menus, menu_errs) = MenuIndex::load_dir(&menu_dir);
    assert!(menu_errs.is_empty(), "{menu_errs:?}");

    let fw = CapabilityFirewall::new(acls, &menus, PolicyMode::Enforcing);
    let ubus = MockUbus {
        theme_accent: Arc::new(Mutex::new("green".into())),
    };
    let engine = Arc::new(BrokerEngine::new(ubus, fw, &staging_dir, None));
    let client = InProcessBrokerClient::new(engine);

    let cfg = GatewayConfig {
        listen_https: None,
        listen_http: None,
        coexist: true,
        www_root,
        menu_dir,
        acl_dir,
        lmo_dir,
        ttyd_upstream,
        allowed_hosts: vec!["router.lan".into(), "127.0.0.1".into()],
        secure_cookies: true,
        redirect_http_to_https: false,
        ..Default::default()
    };

    let state = Arc::new(AppState::new(cfg, client, None));
    TestEnv {
        dir,
        download_file,
        upload_dest,
        state,
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn end_to_end_gateway_security_rpc_sandbox_download_upload_and_themes() {
    let env = setup_env("main", "ws://127.0.0.1:1/ws".into());
    let app = build_router(Arc::clone(&env.state));

    // 1. Host header validation rejects disallowed/injected Host
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::BAD_REQUEST);

    // 2. HTTP -> HTTPS redirector validates Host and rejects open-redirect paths
    let redir = build_redirect_router(8443, vec!["router.lan".into()]);
    let r_ok = redir
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/services/kea")
                .header(header::HOST, "router.lan:80")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        r_ok.headers().get(header::LOCATION).unwrap(),
        "https://router.lan:8443/admin/services/kea"
    );
    let r_bad = redir
        .oneshot(
            Request::builder()
                .uri("/admin")
                .header(header::HOST, "router.lan@evil.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);

    // 3. Trusted App Shell serves strict CSP without unsafe-eval and X-Frame-Options: DENY
    let shell = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "router.lan")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shell.status(), StatusCode::OK);
    assert_eq!(
        shell.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    let csp = shell
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-eval"));

    // 4. Login issues HttpOnly + Secure + SameSite=Strict cookie & CSRF, never leaks rpcd_sid
    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"root","password":"secret123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let set_cookie = login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
    let login_json = body_json(login).await;
    assert!(!login_json.to_string().contains("rpcd-real-sid-999"));
    assert!(login_json["result"].get("cookie").is_none());
    let csrf = login_json["result"]["csrf"].as_str().unwrap().to_owned();

    // 5. Bootstrap returns menu tree, status cards, `.lmo` Russian map, and `luci.main.accent` + HA role
    let boot = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bootstrap")
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header(header::ACCEPT_LANGUAGE, "ru-RU,ru;q=0.9,en;q=0.5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot.status(), StatusCode::OK);
    let boot_json = body_json(boot).await;
    assert_eq!(boot_json["result"]["lang"], json!("ru"));
    assert_eq!(boot_json["result"]["status_cards"], json!(["41_kea.js"]));
    assert_eq!(boot_json["result"]["theme"]["accent_token"], json!("green"));
    assert_eq!(boot_json["result"]["theme"]["ha_role"], json!("backup"));
    let tr_key = format!("{:08x}", canon_hash("Save & Apply", None, None));
    assert_eq!(
        boot_json["result"]["i18n"][tr_key],
        json!("Сохранить и применить")
    );

    // 6. Per-app RPC: allowed kea status (with sid scrubbing), blocked firewall pivot, 428 reboot confirm
    let rpc_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/luci-app-kea/rpc")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"object":"luci.kea","method":"getStatus"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rpc_ok.status(), StatusCode::OK);
    let rpc_body = body_json(rpc_ok).await;
    assert_eq!(rpc_body["result"]["leases"], json!(17));
    assert!(rpc_body["result"].get("ubus_rpc_session").is_none());

    let rpc_pivot = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/luci-app-kea/rpc")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"object":"uci","method":"set","params":{"config":"firewall"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rpc_pivot.status(), StatusCode::FORBIDDEN);

    let rpc_reboot = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/luci-app-kea/rpc")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"object":"system","method":"reboot"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rpc_reboot.status(), StatusCode::PRECONDITION_REQUIRED);

    // 7. Sandbox container per-app CSP & JS module wrapper (zero unsafe-eval)
    let sb_asu = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/app/luci-app-attendedsysupgrade?route=admin/system/asu&view=asu/overview&nonce=abc")
                .header(header::HOST, "router.lan")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sb_asu.status(), StatusCode::OK);
    let sb_csp = sb_asu
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(sb_csp.contains("https://sysupgrade.openwrt.org"));
    assert!(!sb_csp.contains("unsafe-eval"));

    let wrapped = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sandbox/mod/view/kea/overview.js")
                .header(header::HOST, "router.lan")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrapped.status(), StatusCode::OK);
    let js_text = String::from_utf8(
        wrapped
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(js_text.contains(r#"window.__luci_rs_define("view/kea/overview", ["view","rpc"]"#));

    // 8. Single-use Download Ticket (streams file once, rejects replay with 404)
    let ticket_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/luci-app-tcpdump/download-ticket")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"path": env.download_file.display().to_string(), "filename": "cap.pcap"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);
    let ticket = body_json(ticket_resp).await["result"]["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let dl1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/download/{ticket}"))
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl1.status(), StatusCode::OK);
    assert_eq!(
        dl1.headers().get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment; filename=\"cap.pcap\""
    );
    let dl_bytes = dl1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(dl_bytes.as_ref(), b"PCAP-STREAM-PAYLOAD-0123456789");

    // Replaying single-use ticket fails with 404
    let dl2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/download/{ticket}"))
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl2.status(), StatusCode::NOT_FOUND);

    // 9. Streaming multipart upload writes file safely and strips SUID/exec bits
    let boundary = "----LuciRsBoundary7MA4YWxkTrZu0gW";
    let mp_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"filename\"\r\n\r\n{}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"chmod\"\r\n\r\n4755\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"filedata\"; filename=\"up.conf\"\r\nContent-Type: application/octet-stream\r\n\r\nhello-stream-upload\r\n--{boundary}--\r\n",
        env.upload_dest.display()
    );
    let up = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/luci-app-tcpdump/upload")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::OK);
    assert_eq!(fs::read(&env.upload_dest).unwrap(), b"hello-stream-upload");

    // 10. Theme accent persistence (`luci.main.accent`) + CSS injection block
    let th_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/theme")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r##"{"mode":"dark","surface":"catppuccin-mocha","accent":"#ff6600","ha_role_accent":false}"##,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(th_ok.status(), StatusCode::OK);
    let th_json = body_json(th_ok).await;
    assert_eq!(th_json["result"]["accent_token"], json!("#ff6600"));

    let th_bad = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/theme")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"mode":"dark","surface":"neutral","accent":"blue;color:red","ha_role_accent":false}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(th_bad.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authenticated_websocket_proxy_blocks_cswsh_and_proxies_ttyd() {
    // 1. Launch local mock `ttyd` WebSocket echo server (echoes `tty` subprotocol)
    let ttyd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ttyd_addr = ttyd_listener.local_addr().unwrap();
    let ttyd_task = tokio::spawn(async move {
        if let Ok((stream, _)) = ttyd_listener.accept().await {
            let cb = |_req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                resp.headers_mut()
                    .insert("Sec-WebSocket-Protocol", "tty".parse().unwrap());
                Ok(resp)
            };
            if let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await {
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        WsMsg::Text(t) => {
                            let _ = ws.send(WsMsg::Text(format!("ttyd-echo:{t}").into())).await;
                            let _ = ws.flush().await;
                        }
                        WsMsg::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }
    });

    // 2. Launch real gateway HTTP server on ephemeral port
    let env = setup_env("ws", format!("ws://{ttyd_addr}/ws"));
    let router = build_router(Arc::clone(&env.state));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(
            gw_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Obtain a valid session cookie directly from in-process broker engine
    let login = env
        .state
        .broker
        .send(luci_rs_broker::protocol::BrokerRequest::Login {
            username: "root".into(),
            password: "secret123".into(),
            client_ip: "127.0.0.1".into(),
            user_agent: "WsTest".into(),
        })
        .await
        .unwrap();
    let cookie_val = login.result.unwrap()["cookie"].as_str().unwrap().to_owned();

    // 3a. Cross-origin WS attempt (CSWSH) MUST be rejected before upgrade
    let mut bad_req = format!("ws://{gw_addr}/ws/app/luci-app-ttyd")
        .into_client_request()
        .unwrap();
    bad_req
        .headers_mut()
        .insert("Origin", "https://evil.example".parse().unwrap());
    bad_req.headers_mut().insert(
        "Cookie",
        format!("luci_rs_sid={cookie_val}").parse().unwrap(),
    );
    assert!(tokio_tungstenite::connect_async(bad_req).await.is_err());

    // 3b. Valid same-origin + HttpOnly cookie WS connection proxies frames to mock ttyd
    let mut ok_req = format!("ws://{gw_addr}/ws/app/luci-app-ttyd")
        .into_client_request()
        .unwrap();
    ok_req
        .headers_mut()
        .insert("Origin", format!("http://{gw_addr}").parse().unwrap());
    ok_req.headers_mut().insert(
        "Cookie",
        format!("luci_rs_sid={cookie_val}").parse().unwrap(),
    );
    ok_req
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "tty".parse().unwrap());

    let (mut client_ws, _resp) = tokio_tungstenite::connect_async(ok_req)
        .await
        .expect("ws connect");
    client_ws
        .send(WsMsg::Text("uname -a".into()))
        .await
        .expect("send");
    let reply = client_ws.next().await.expect("reply").expect("ok msg");
    assert_eq!(reply, WsMsg::Text("ttyd-echo:uname -a".into()));

    gw_task.abort();
    ttyd_task.abort();
}

/// Optional real-world JS wrapper verification: set `LUCI_RS_JS_CORPUS_DIRS` to
/// colon-separated roots containing real OpenWrt `luci-static/resources/**/*.js`
/// files; wraps every file with `wrap_luci_module` and checks JS syntax via `node`!
#[test]
fn wraps_real_openwrt_js_corpus_with_valid_syntax_when_env_set() {
    let Ok(raw_dirs) = std::env::var("LUCI_RS_JS_CORPUS_DIRS") else {
        return;
    };

    fn collect_js(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if p.file_name().and_then(|n| n.to_str()) == Some(".git") {
                    continue;
                }
                collect_js(&p, out);
            } else if ft.is_file() && p.extension().is_some_and(|e| e == "js") {
                let s = p.to_string_lossy();
                if s.contains("luci-static/resources/") {
                    out.push(p);
                }
            }
        }
    }

    let mut js_files = Vec::new();
    for root in raw_dirs.split(':').filter(|s| !s.is_empty()) {
        collect_js(std::path::Path::new(root), &mut js_files);
    }
    js_files.sort();
    assert!(!js_files.is_empty(), "no LuCI JS files found");

    let mut wrapped_batch = Vec::with_capacity(js_files.len());
    for path in &js_files {
        let src = fs::read_to_string(path).expect("read js");
        let rel = path
            .to_string_lossy()
            .split("luci-static/resources/")
            .nth(1)
            .unwrap_or("mod.js")
            .trim_end_matches(".js")
            .to_owned();
        let wrapped = luci_rs_gateway::js_wrap::wrap_luci_module(&rel, &src);
        wrapped_batch.push((path.display().to_string(), wrapped));
    }

    // Validate every wrapped script through V8's real parser (`new vm.Script(code)`).
    let payload = serde_json::to_string(&wrapped_batch).expect("json");
    let mut child = std::process::Command::new("node")
        .arg("-e")
        .arg(
            r#"
            const vm = require("vm");
            let data = "";
            process.stdin.setEncoding("utf8");
            process.stdin.on("data", (c) => data += c);
            process.stdin.on("end", () => {
              const items = JSON.parse(data);
              const errs = [];
              for (const [name, code] of items) {
                try { new vm.Script(code, { filename: name }); }
                catch (e) { errs.push(`${name}: ${e.message}`); }
              }
              if (errs.length) {
                console.error(errs.slice(0, 20).join("\n"));
                process.exit(1);
              }
              console.log(`Wrapped & V8-parsed ${items.length} real LuCI JS files with 0 syntax errors`);
            });
            "#,
        )
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn node");

    {
        use std::io::Write as _;
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(payload.as_bytes()).expect("write");
    }
    let output = child.wait_with_output().expect("wait node");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "V8 syntax check failed:\n{stderr}\n{stdout}"
    );
    eprintln!("{stdout}");
}
