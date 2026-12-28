#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use luci_rs_broker::protocol::BrokerRequest;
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
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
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
                    let sec = args.get("section").and_then(Value::as_str).unwrap_or("");
                    if cfg == "luci" && sec == "cmd_echo" {
                        json!({
                            "values": {
                                ".type": "command",
                                "name": "Echo Test",
                                "command": "echo hello-from-uci",
                                "param": "1"
                            }
                        })
                        .as_object()
                        .cloned()
                        .unwrap()
                    } else if cfg == "luci" {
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
    let plugins_dir = dir.join("plugins");
    let staging_dir = dir.join("staging");

    for d in [
        &view_dir,
        &status_inc,
        &menu_dir,
        &acl_dir,
        &lmo_dir,
        &plugins_dir,
        &staging_dir,
    ] {
        fs::create_dir_all(d).expect("mkdir");
    }

    fs::write(
        plugins_dir.join("avahi.json"),
        include_str!("../../../examples/plugins/avahi.json"),
    )
    .expect("write plugin manifest");

    // Sample LuCI JS view with `'require ...'` directives (no eval!)
    fs::write(
        view_dir.join("overview.js"),
        "'use strict';\n'require view';\n'require rpc';\nreturn view.extend({});\n",
    )
    .expect("write js");
    fs::write(
        www_root
            .join("luci-static")
            .join("resources")
            .join("luci.js"),
        "// placeholder luci.js marker\n",
    )
    .expect("write luci.js");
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
        menu_dir.join("luci-app-attendedsysupgrade.json"),
        r#"{
            "admin/system/attendedsysupgrade/overview": {
                "title": "Overview",
                "action": { "type": "view", "path": "attendedsysupgrade/overview" }
            }
        }"#,
    )
    .expect("write asu menu");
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
        menu_dir.join("luci-app-commands.json"),
        r#"{
            "admin/system": { "title": "System", "order": 20, "action": { "type": "firstchild" } },
            "admin/system/commands": { "title": "Custom Commands", "order": 80, "action": { "type": "firstchild" } },
            "admin/system/commands/dashboard": { "title": "Dashboard", "order": 1, "action": { "type": "template", "path": "commands" } }
        }"#,
    )
    .expect("write commands menu");
    fs::write(
        acl_dir.join("luci-app-openvpn.json"),
        r#"{
            "luci-app-openvpn": {
                "read": { "uci": ["openvpn", "openvpn_recipes"] },
                "write": { "uci": ["openvpn"], "cgi-io": ["upload"], "file": { "/etc/openvpn/*": ["write"] } }
            }
        }"#,
    )
    .expect("write openvpn acl");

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
        plugins_dir,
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

/// Redeems the ticket in a `download-ticket` answer so it does not stay pending.
async fn redeem_ticket_answer(app: &axum::Router, answer: Value, cookie_pair: &str) {
    let id = answer["result"]["ticket"].as_str().unwrap().to_owned();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/download/{id}"))
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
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
    // The tests are not built by the recipe of the package: there is no release.
    assert_eq!(
        boot_json["result"]["version"],
        json!(env!("CARGO_PKG_VERSION"))
    );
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
                .uri("/sandbox/app/luci-app-attendedsysupgrade?route=admin/system/attendedsysupgrade/overview&view=attendedsysupgrade/overview&nonce=abc")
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
    assert!(js_text.contains(
        r#"window.__luci_rs_define("view/kea/overview", ["view","rpc"], function(window, document, L, view, rpc)"#
    ));

    // 7b. Sandbox HTML loads `/luci-static/resources/luci.js` when present on disk
    let sb_kea = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(
                    "/sandbox/app/luci-app-kea?route=admin/services/kea&view=kea/overview&nonce=n1",
                )
                .header(header::HOST, "router.lan")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sb_html = String::from_utf8(
        sb_kea
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(sb_html.contains(r#"<script src="/sandbox/luci.js"></script>"#));

    // 7c. JSON-RPC batch enforces Capability Firewall per item (kea OK + uci.set(kea) OK + uci.set(firewall) 403)
    let batch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/luci-app-kea/rpc-batch")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "calls": [
                            {"id": 1, "object": "luci.kea", "method": "getStatus", "params": {}},
                            {"id": 2, "object": "uci", "method": "set", "params": {"config": "kea", "section": "main"}},
                            {"id": 3, "object": "uci", "method": "set", "params": {"config": "firewall", "section": "lan"}}
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_resp.status(), StatusCode::OK);
    let batch_json = body_json(batch_resp).await;
    let items = batch_json["results"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["ok"], json!(true));
    assert_eq!(items[1]["ok"], json!(true));
    assert_eq!(items[2]["ok"], json!(false));
    assert_eq!(items[2]["status"], json!(403));

    // 7d. Native built-in replacements (`commands` & `openvpn`) and declarative SDK plugin (`native-avahi`) appear in bootstrap menu
    let menu_str = boot_json["result"]["menu"].to_string();
    assert!(menu_str.contains("builtin-commands"), "menu: {menu_str}");
    assert!(menu_str.contains("builtin-openvpn"), "menu: {menu_str}");
    assert!(menu_str.contains("native-avahi"), "menu: {menu_str}");

    let plugins_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/plugins/native-avahi/manifest")
                .header(header::HOST, "router.lan")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plugins_resp.status(), StatusCode::OK);
    let p_json = body_json(plugins_resp).await;
    assert_eq!(p_json["result"]["app_id"], json!("luci-app-avahi"));

    // 7e. Native Custom Command execution requires confirmation (428) then executes UCI command safely
    let cmd_no_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/native/commands/run")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"section_id":"cmd_echo","extra_args":"world"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cmd_no_confirm.status(), StatusCode::PRECONDITION_REQUIRED);

    let cmd_confirm_id = body_json(cmd_no_confirm).await["confirm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cmd_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/confirm")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"confirm_id": cmd_confirm_id}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cmd_approve.status(), StatusCode::OK);

    let cmd_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/native/commands/run")
                .header(header::HOST, "router.lan")
                .header(header::ORIGIN, "https://router.lan")
                .header(header::COOKIE, &cookie_pair)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"section_id": "cmd_echo", "extra_args": "world",
                           "confirm_id": cmd_confirm_id})
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cmd_ok.status(), StatusCode::OK);
    let cmd_json = body_json(cmd_ok).await;
    assert_eq!(cmd_json["result"]["exitcode"], json!(0));
    assert_eq!(
        cmd_json["result"]["stdout"].as_str().unwrap().trim(),
        "hello-from-uci world"
    );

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

    // One session may hold only a few unredeemed tickets (audit LOW-09);
    // redeeming one makes room again.
    let ticket_request = || {
        Request::builder()
            .method("POST")
            .uri("/api/app/luci-app-tcpdump/download-ticket")
            .header(header::HOST, "router.lan")
            .header(header::ORIGIN, "https://router.lan")
            .header(header::COOKIE, &cookie_pair)
            .header("X-CSRF-Token", &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"path": env.download_file.display().to_string()}).to_string(),
            ))
            .unwrap()
    };
    let mut held = Vec::new();
    for _ in 0..luci_rs_gateway::security::MAX_TICKETS_PER_SESSION {
        let r = app.clone().oneshot(ticket_request()).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        held.push(
            body_json(r).await["result"]["ticket"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let over = app.clone().oneshot(ticket_request()).await.unwrap();
    assert_eq!(over.status(), StatusCode::TOO_MANY_REQUESTS);
    for (n, id) in held.iter().enumerate() {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/download/{id}"))
                    .header(header::HOST, "router.lan")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "ticket {n}");
        if n == 0 {
            let again = app.clone().oneshot(ticket_request()).await.unwrap();
            assert_eq!(again.status(), StatusCode::OK);
            redeem_ticket_answer(&app, body_json(again).await, &cookie_pair).await;
        }
    }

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
    // The listener marks its requests as plain HTTP, as the daemon does.
    let router = build_router(Arc::clone(&env.state)).layer(axum::Extension(
        luci_rs_gateway::security::RequestScheme::Http,
    ));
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

    // 3a'. Same host on another port, or the TLS origin of the same host and
    //      port, is a different origin and is rejected as well.
    for other in [
        format!(
            "http://127.0.0.1:{}",
            gw_addr.port().wrapping_add(1).max(1024)
        ),
        format!("https://{gw_addr}"),
        "http://127.0.0.1".to_owned(),
    ] {
        let mut req = format!("ws://{gw_addr}/ws/app/luci-app-ttyd")
            .into_client_request()
            .unwrap();
        req.headers_mut().insert("Origin", other.parse().unwrap());
        req.headers_mut().insert(
            "Cookie",
            format!("luci_rs_sid={cookie_val}").parse().unwrap(),
        );
        assert!(
            tokio_tungstenite::connect_async(req).await.is_err(),
            "{other}"
        );
    }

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

/// Round 2 (gateway F7): pings are not activity. A terminal session without
/// payload is closed after the idle time although ttyd and the client keep
/// exchanging pings.
#[tokio::test]
async fn idle_websocket_session_is_closed_although_pings_flow() {
    // A mock ttyd that pings every 40 ms and never sends payload.
    let ttyd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ttyd_addr = ttyd_listener.local_addr().unwrap();
    let ttyd_task = tokio::spawn(async move {
        if let Ok((stream, _)) = ttyd_listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                let mut tick = tokio::time::interval(Duration::from_millis(40));
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            if ws.send(WsMsg::Ping(Vec::new().into())).await.is_err() {
                                break;
                            }
                        }
                        msg = ws.next() => {
                            if !matches!(msg, Some(Ok(_))) {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let mut env = setup_env("ws-idle", format!("ws://{ttyd_addr}/ws"));
    {
        let state = Arc::get_mut(&mut env.state).expect("state is not shared yet");
        state.config.ws_idle_timeout = Duration::from_millis(300);
        state.config.ws_session_check_interval = Duration::from_millis(60);
    }
    let router = build_router(Arc::clone(&env.state)).layer(axum::Extension(
        luci_rs_gateway::security::RequestScheme::Http,
    ));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(
            gw_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let login = env
        .state
        .broker
        .send(luci_rs_broker::protocol::BrokerRequest::Login {
            username: "root".into(),
            password: "secret123".into(),
            client_ip: "127.0.0.1".into(),
            user_agent: "WsIdleTest".into(),
        })
        .await
        .unwrap();
    let cookie_val = login.result.unwrap()["cookie"].as_str().unwrap().to_owned();

    let mut req = format!("ws://{gw_addr}/ws/app/luci-app-ttyd")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Origin", format!("http://{gw_addr}").parse().unwrap());
    req.headers_mut().insert(
        "Cookie",
        format!("luci_rs_sid={cookie_val}").parse().unwrap(),
    );
    let (mut client_ws, _resp) = tokio_tungstenite::connect_async(req)
        .await
        .expect("ws connect");
    let started = std::time::Instant::now();

    // Only pings arrive (and are answered) until the proxy ends the session.
    let mut pings = 0;
    let ended = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match client_ws.next().await {
                Some(Ok(WsMsg::Ping(_))) => pings += 1,
                Some(Ok(WsMsg::Pong(_))) => {}
                Some(Ok(WsMsg::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(other)) => panic!("unexpected payload: {other:?}"),
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "an idle session must be closed");
    assert!(pings >= 2, "pings must have reached the client: {pings}");
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "closed after {:?}",
        started.elapsed()
    );

    gw_task.abort();
    ttyd_task.abort();
}

/// Serves the gateway of `env`; returns its address and a session cookie.
async fn start_ws_gateway(env: &TestEnv) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    let router = build_router(Arc::clone(&env.state)).layer(axum::Extension(
        luci_rs_gateway::security::RequestScheme::Http,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let login = env
        .state
        .broker
        .send(luci_rs_broker::protocol::BrokerRequest::Login {
            username: "root".into(),
            password: "secret123".into(),
            client_ip: "127.0.0.1".into(),
            user_agent: "WsRound3".into(),
        })
        .await
        .unwrap();
    let cookie = login.result.unwrap()["cookie"].as_str().unwrap().to_owned();
    (addr, cookie, task)
}

type WsClient =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens a terminal session; `Err` is the status of a refusal.
async fn open_terminal(addr: SocketAddr, cookie: &str) -> Result<WsClient, u16> {
    let mut req = format!("ws://{addr}/ws/app/luci-app-ttyd")
        .into_client_request()
        .unwrap();
    let h = req.headers_mut();
    h.insert("Origin", format!("http://{addr}").parse().unwrap());
    h.insert("Cookie", format!("luci_rs_sid={cookie}").parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

/// Waits until a session that was refused for want of a place is admitted.
async fn open_when_free(addr: SocketAddr, cookie: &str) -> WsClient {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match open_terminal(addr, cookie).await {
            Ok(ws) => return ws,
            Err(status) => assert_eq!(status, 503),
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the place never came back"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Round 3 (G6): the proxy relays keystrokes in clear text, so it connects to
/// this device only. An older configuration may name another host; the refusal
/// comes before the upgrade.
#[tokio::test]
async fn round3_terminal_proxy_stays_on_this_device() {
    for upstream in [
        "ws://192.0.2.1:7681/ws",
        "ws://router.lan:7681/ws",
        "wss://127.0.0.1:7681/ws",
        "ws://127.0.0.1@192.0.2.1:7681/ws",
    ] {
        let env = setup_env("ws-r3-remote", upstream.to_owned());
        let (addr, cookie, gw) = start_ws_gateway(&env).await;
        let refused = open_terminal(addr, &cookie).await.err();
        assert_eq!(refused, Some(403), "{upstream}");
        assert_eq!(env.state.ws_slots.in_use(), 0);
        gw.abort();
    }
}

/// Round 3 (G6): an upgraded connection has left the connection limits of its
/// listener, so terminal sessions have a limit of their own. What is above the
/// message limit, in either direction, ends the session without being buffered.
#[tokio::test]
async fn round3_terminal_sessions_and_messages_are_bounded() {
    // A mock ttyd that answers a number with a message of that length.
    let ttyd = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ttyd_addr = ttyd.local_addr().unwrap();
    let ttyd_task = tokio::spawn(async move {
        while let Ok((stream, _)) = ttyd.accept().await {
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                while let Some(Ok(msg)) = ws.next().await {
                    if let WsMsg::Text(t) = msg {
                        let n: usize = t.parse().unwrap();
                        let _ = ws.send(WsMsg::Binary(vec![1u8; n].into())).await;
                    }
                }
            });
        }
    });
    let env = setup_env("ws-r3-cap", format!("ws://{ttyd_addr}/ws"));
    let (addr, cookie, gw) = start_ws_gateway(&env).await;

    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(open_terminal(addr, &cookie).await.expect("session"));
    }
    assert_eq!(open_terminal(addr, &cookie).await.err(), Some(503));

    let ended = |next: Result<Option<_>, _>| match next {
        Ok(None | Some(Err(_)) | Some(Ok(WsMsg::Close(_)))) => true,
        Ok(Some(Ok(_))) | Err::<_, tokio::time::error::Elapsed>(_) => false,
    };
    let wait = Duration::from_secs(3);

    // From ttyd: a message of an allowed size passes, a larger one does not.
    let mut ws = open.remove(0);
    ws.send(WsMsg::Text("100000".into())).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap().len(), 100_000);
    ws.send(WsMsg::Text("2000000".into())).await.unwrap();
    assert!(ended(tokio::time::timeout(wait, ws.next()).await), "ttyd");
    // The session has given its place back, and there is only that one.
    open.push(open_when_free(addr, &cookie).await);
    assert_eq!(open_terminal(addr, &cookie).await.err(), Some(503));

    // From the browser: the header of a frame of 2 MB is enough.
    let mut ws = open.remove(0);
    let mut head = vec![0x82, 0x80 | 127];
    head.extend_from_slice(&2_000_000u64.to_be_bytes());
    head.extend_from_slice(&[0; 4]);
    tokio::io::AsyncWriteExt::write_all(ws.get_mut(), &head)
        .await
        .unwrap();
    assert!(
        ended(tokio::time::timeout(wait, ws.next()).await),
        "browser"
    );
    // A browser that just goes away frees its place as well.
    drop(open.remove(0));
    for _ in 0..2 {
        open.push(open_when_free(addr, &cookie).await);
    }
    assert_eq!(env.state.ws_slots.in_use(), 4);
    gw.abort();
    ttyd_task.abort();
}

/// Round 4: the browser learns how a terminal session has ended. The page of
/// ttyd opens a new shell at once unless the code is 1000, so without it an
/// `exit` never ended the terminal.
#[tokio::test]
async fn round4_terminal_sessions_end_with_a_reason() {
    // A mock ttyd whose shell knows one command.
    let ttyd = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ttyd_addr = ttyd.local_addr().unwrap();
    let ttyd_task = tokio::spawn(async move {
        while let Ok((stream, _)) = ttyd.accept().await {
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if msg == WsMsg::Text("exit".into()) {
                    ws.send(WsMsg::Binary(b"logout".to_vec().into()))
                        .await
                        .unwrap();
                    let code = CloseCode::Normal;
                    let reason = "".into();
                    let _ = ws.close(Some(CloseFrame { code, reason })).await;
                }
            }
        }
    });
    let with_idle_time = |name, idle| {
        let mut env = setup_env(name, format!("ws://{ttyd_addr}/ws"));
        let state = Arc::get_mut(&mut env.state).expect("state is not shared yet");
        state.config.ws_idle_timeout = idle;
        state.config.ws_session_check_interval = Duration::from_millis(50);
        env
    };
    let env = with_idle_time("ws-r4-end", Duration::from_secs(60));
    let (addr, cookie, gw) = start_ws_gateway(&env).await;
    let told = |next: Option<Result<WsMsg, _>>| match next {
        Some(Ok(WsMsg::Close(Some(close)))) => (u16::from(close.code), close.reason.to_string()),
        other => panic!("{other:?}"),
    };

    let mut ws = open_terminal(addr, &cookie).await.expect("session");
    ws.send(WsMsg::Text("exit".into())).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        WsMsg::Binary(b"logout".to_vec().into())
    );
    assert_eq!(told(ws.next().await), (1000, String::new()));

    // One that nobody uses.
    let idle = with_idle_time("ws-r4-idle", Duration::from_millis(200));
    let (idle_addr, idle_cookie, idle_gw) = start_ws_gateway(&idle).await;
    let mut ws = open_terminal(idle_addr, &idle_cookie)
        .await
        .expect("session");
    assert_eq!(
        told(ws.next().await),
        (1000, "idle for too long".to_owned())
    );

    // One that the browser closes gets its answer.
    let mut ws = open_terminal(addr, &cookie).await.expect("session");
    ws.close(None).await.unwrap();
    let answer = ws.next().await;
    assert!(
        matches!(answer, Some(Ok(WsMsg::Close(_))) | None),
        "{answer:?}"
    );

    // And one whose web session is over.
    let mut ws = open_terminal(addr, &cookie).await.expect("session");
    let info = BrokerRequest::SessionInfo {
        cookie: cookie.clone(),
        touch: false,
    };
    let info = env.state.broker.send(info).await.unwrap().result.unwrap();
    let csrf = info["csrf"].as_str().unwrap().to_owned();
    let logout = BrokerRequest::Logout { cookie, csrf };
    assert!(env.state.broker.send(logout).await.unwrap().ok);
    assert_eq!(told(ws.next().await), (1008, "session ended".to_owned()));

    // Without ttyd there is no session at all.
    ttyd_task.abort();
    let _ = ttyd_task.await;
    let (_, cookie, second_gw) = start_ws_gateway(&env).await;
    assert_eq!(open_terminal(addr, &cookie).await.err(), Some(502));
    let all_free = async {
        while env.state.ws_slots.in_use() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let all_free = tokio::time::timeout(Duration::from_secs(5), all_free).await;
    all_free.expect("a place is not given back");
    gw.abort();
    idle_gw.abort();
    second_gw.abort();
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
            r##"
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
            "##,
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

/// Optional real `luci-base` zero-eval runtime verification:
/// set `LUCI_RS_LUCI_BASE_DIR=/path/to/modules/luci-base/htdocs/luci-static/resources`
/// to execute REAL OpenWrt 25.12 `luci.js`, `rpc.js`, `uci.js`, and `fs.js` through
/// our `shim.js` + `wrap_luci_module` inside V8 with `codeGeneration: { strings: false }`
/// (physically forbidding `eval()` and `new Function()`, identical to `script-src 'self'`).
#[test]
fn executes_real_luci_base_under_v8_no_eval_when_env_set() {
    let Ok(base_dir_str) = std::env::var("LUCI_RS_LUCI_BASE_DIR") else {
        return;
    };
    let base_dir = std::path::Path::new(&base_dir_str);
    let cbi_js = fs::read_to_string(base_dir.join("cbi.js")).expect("read cbi.js");
    let luci_js = fs::read_to_string(base_dir.join("luci.js")).expect("read luci.js");
    let rpc_js = luci_rs_gateway::js_wrap::wrap_luci_module(
        "rpc",
        &fs::read_to_string(base_dir.join("rpc.js")).expect("read rpc.js"),
    );
    let uci_js = luci_rs_gateway::js_wrap::wrap_luci_module(
        "uci",
        &fs::read_to_string(base_dir.join("uci.js")).expect("read uci.js"),
    );
    let fs_js = luci_rs_gateway::js_wrap::wrap_luci_module(
        "fs",
        &fs::read_to_string(base_dir.join("fs.js")).expect("read fs.js"),
    );
    let val_js = luci_rs_gateway::js_wrap::wrap_luci_module(
        "validation",
        &fs::read_to_string(base_dir.join("validation.js")).expect("read validation.js"),
    );

    let payload = serde_json::to_string(&json!({
        "i18n": luci_rs_gateway::assets::I18N_JS,
        "shim": luci_rs_gateway::assets::SANDBOX_SHIM_JS,
        "cbi": cbi_js,
        "luci": luci_js,
        "modules": {
            "/sandbox/mod/rpc.js": rpc_js,
            "/sandbox/mod/uci.js": uci_js,
            "/sandbox/mod/fs.js": fs_js,
            "/sandbox/mod/validation.js": val_js,
        }
    }))
    .expect("json");

    let mut child = std::process::Command::new("node")
        .arg("-e")
        .arg(
            r##"
            const vm = require("vm");
            let raw = "";
            process.stdin.setEncoding("utf8");
            process.stdin.on("data", (c) => raw += c);
            process.stdin.on("end", async () => {
              const bundle = JSON.parse(raw);
              const posted = [];
              const listeners = {};

              // Minimal browser-like DOM/XHR/postMessage harness with `codeGeneration: { strings: false }`
              // so ANY call to `eval()` or `new Function()` throws `EvalError` immediately!
              class FakeEvent { constructor(type) { this.type = type; } }
              class FakeForm { submit() {} getAttribute() { return ""; } }
              class FakeElement {
                constructor(tag) {
                  this.tagName = tag.toUpperCase();
                  this.dataset = {};
                  this.style = { setProperty() {} };
                  this.children = [];
                  this.textContent = "";
                  this.attrs = {};
                }
                setAttribute(k, v) { this.attrs[k] = v; }
                removeAttribute(k) { delete this.attrs[k]; }
                getAttribute(k) { return this.attrs[k] || null; }
                appendChild(ch) {
                  this.children.push(ch);
                  if (ch.tagName === "SCRIPT" && ch.src && bundle.modules[ch.src]) {
                    vm.runInContext(bundle.modules[ch.src], ctx, { filename: ch.src });
                    if (typeof ch.onload === "function") ch.onload();
                  }
                  return ch;
                }
              }
              class BaseXHR {
                addEventListener(t, fn) { (this._l = this._l || {})[t] = fn; }
                dispatchEvent(ev) { if (this._l && this._l[ev.type]) this._l[ev.type](ev); }
                open() {} send() {} setRequestHeader() {} getResponseHeader() { return null; }
              }

              const docEl = new FakeElement("html");
              const head = new FakeElement("head");
              const body = new FakeElement("body");
              body.dataset = { app: "luci-app-kea", route: "admin/services/kea", view: "", nonce: "test-nonce-1" };
              const viewEl = new FakeElement("div");

              // What one end of the page's channel is given arrives at the other.
              class FakeChannel {
                constructor() {
                  const end = () => ({
                    postMessage(data) {
                      setTimeout(() => this.other.onmessage && this.other.onmessage({ data }), 0);
                    },
                  });
                  this.port1 = end();
                  this.port2 = end();
                  this.port1.other = this.port2;
                  this.port2.other = this.port1;
                }
              }
              const ctxObj = {
                MessageChannel: FakeChannel,
                console, setTimeout, clearTimeout, setInterval, clearInterval,
                Promise, URLSearchParams, TextEncoder, Uint8Array, ArrayBuffer, Blob,
                Event: FakeEvent, ProgressEvent: FakeEvent, CustomEvent: FakeEvent,
                Node: FakeElement,
                Element: FakeElement,
                DocumentFragment: FakeElement,
                DOMParser: class { parseFromString() { return { body: new FakeElement("body") }; } },
                HTMLFormElement: FakeForm,
                XMLHttpRequest: BaseXHR,
                FormData: class {},
                navigator: { userAgent: "Test" },
                location: { search: "?route=admin/services/kea&nonce=test-nonce-1&lang=en", protocol: "https:", host: "router.lan", pathname: "/sandbox/app/luci-app-kea" },
                document: {
                  readyState: "complete",
                  documentElement: docEl,
                  head,
                  body,
                  cookie: "",
                  createElement: (t) => new FakeElement(t),
                  createTextNode: (t) => new FakeElement("#text"),
                  createDocumentFragment: () => new FakeElement("#frag"),
                  getElementById: (id) => (id === "view" ? viewEl : null),
                  querySelector: () => viewEl,
                  querySelectorAll: () => [],
                  addEventListener: () => {},
                  dispatchEvent: () => {},
                },
                addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
                requestAnimationFrame: (fn) => setTimeout(fn, 0),
                parent: {
                  postMessage(msg, _target, ports) {
                    // Only the opening message goes to the window.
                    if (msg.type !== "sandbox.ready" || !ports || msg.nonce !== "test-nonce-1") {
                      throw new Error("unexpected window message " + msg.type);
                    }
                    const port = ports[0];
                    port.onmessage = (ev) => answer(ev.data, port);
                    answer(msg, port);
                  },
                },
              };
              const answer = (msg, port) => {
                posted.push(msg);
                let reply = { type: "reply", id: msg.id, ok: true };
                if (msg.type === "sandbox.ready") {
                  reply.i18n = {};
                } else if (msg.type === "rpc.call") {
                  if (msg.object === "luci.kea" && msg.method === "getStatus") {
                    reply.result = { running: true, leases: 42 };
                  } else if (msg.object === "uci" && msg.method === "get") {
                    reply.result = { values: { main: { ".type": "kea", enabled: "1" } } };
                  } else {
                    reply.result = {};
                  }
                } else if (msg.type === "rpc.batch") {
                  reply.results = msg.calls.map((c) => ({
                    id: c.id, ok: true, status: 200,
                    result: c.object === "luci.kea" ? { running: true, leases: 42 } : {},
                  }));
                }
                port.postMessage(reply);
              };
              ctxObj.window = ctxObj;
              ctxObj.self = ctxObj;

              // Strictly disable eval / new Function inside V8!
              const ctx = vm.createContext(ctxObj, { codeGeneration: { strings: false, wasm: false } });

              // Verify V8 truly blocks eval in this context
              let evalBlocked = false;
              try { vm.runInContext('eval("1+1")', ctx); } catch (e) { evalBlocked = e.name === "EvalError"; }
              if (!evalBlocked) throw new Error("Expected V8 to block eval!");

              // Load REAL cbi.js + luci.js + our shim.js (ALL with zero eval calls!)
              vm.runInContext(bundle.cbi, ctx, { filename: "cbi.js" });
              vm.runInContext(bundle.luci, ctx, { filename: "luci.js" });
              vm.runInContext(bundle.i18n, ctx, { filename: "i18n.js" });
              vm.runInContext(bundle.shim, ctx, { filename: "shim.js" });

              // Require REAL wrapped rpc.js, uci.js, fs.js, and validation.js via overridden `L.require`!
              const result = await vm.runInContext(`(async () => {
                const [rpc, uci, fsMod, valMod] = await Promise.all([
                  L.require("rpc"),
                  L.require("uci"),
                  L.require("fs"),
                  L.require("validation"),
                ]);
                const getStatus = rpc.declare({ object: "luci.kea", method: "getStatus" });
                const status = await getStatus();
                await uci.load("kea");
                const enabled = uci.get("kea", "main", "enabled");
                const ipv4Ok = Array.isArray(valMod.parseIPv4("192.168.1.1"));
                return {
                  hasRealLuCI: typeof window.LuCI === "function",
                  hasFormat: "%s=%d".format("leases", status.leases),
                  leases: status.leases,
                  uciEnabled: enabled,
                  hasFsRead: typeof fsMod.read === "function",
                  ipv4Ok,
                };
              })()`, ctx);

              if (!result.hasRealLuCI || result.leases !== 42 || result.uciEnabled !== "1" || !result.hasFsRead || !result.ipv4Ok || result.hasFormat !== "leases=42") {
                throw new Error("Unexpected runtime result: " + JSON.stringify(result));
              }
              console.log("REAL luci-base (cbi.js + luci.js + rpc.js + uci.js + fs.js + validation.js) executed under V8 NO-EVAL:", JSON.stringify(result));
            });
            "##,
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
        "Real luci-base no-eval execution failed:\n{stderr}\n{stdout}"
    );
    eprintln!("{stdout}");
}
