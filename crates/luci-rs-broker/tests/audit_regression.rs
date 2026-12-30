//! Regression tests for the findings of the security audits of 2026-12.
//! Each test asserts the fixed behaviour.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type AccessFn = fn(&str, &str, &str) -> bool;
type Calls = Arc<Mutex<Vec<(String, String, Map<String, Value>)>>>;

struct FakeUbus {
    access: AccessFn,
    calls: Calls,
    command_template: &'static str,
    /// JSON object: the options of `luci-rs.main` that `uci get` reports.
    luci_rs_main: &'static str,
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

impl UbusTransport for FakeUbus {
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
            .push((object.to_owned(), method.to_owned(), args.clone()));
        let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let out = match (object, method) {
            ("session", "login") => {
                if s("password") == "pw" {
                    obj(json!({"ubus_rpc_session": "rpcd-sid"}))
                } else {
                    Map::new()
                }
            }
            ("session", "access") => {
                let ok = (self.access)(&s("scope"), &s("object"), &s("function"));
                obj(json!({ "access": ok }))
            }
            ("uci", "get") if s("config") == "luci" && s("section") == "cmd_ping" => {
                obj(json!({"values": {
                    ".type": "command", "name": "Ping",
                    "command": self.command_template, "param": "1"
                }}))
            }
            ("uci", "get") if s("config") == "luci" && s("section") == "cmd_fixed" => {
                obj(json!({"values": {
                    ".type": "command", "name": "Fixed", "command": self.command_template
                }}))
            }
            ("uci", "get") if s("config") == "luci-rs" && s("section") == "main" => {
                let values: Value = serde_json::from_str(self.luci_rs_main).expect("json");
                obj(json!({ "values": values }))
            }
            // Stock behaviour: the call completes and reports the outcome.
            ("luci", "setPassword") => obj(json!({ "result": s("password") == "good" })),
            // Stock behaviour: no data; a failure is a ubus status.
            ("rpc-sys", "password_set") if s("password") != "good" => {
                let err = UbusError::Status(luci_rs_ubus::client::StatusError {
                    code: 9,
                    phase: luci_rs_ubus::client::Phase::Invoke,
                    call: "rpc-sys.password_set".into(),
                });
                return Box::pin(async move { Err(err) });
            }
            _ => Map::new(),
        };
        Box::pin(async move { Ok(out) })
    }
}

const DEMO_ACL: &str = r#"{
  "luci-app-demo": {
    "read":  { "ubus": { "luci.demo": ["status"] }, "file": { "/usr/bin/id": ["exec"] }, "cgi-io": ["exec"] },
    "write": { "ubus": { "system": ["reboot"] }, "uci": ["demo"] }
  }
}"#;

fn engine(
    tag: &str,
    access: AccessFn,
    tpl: &'static str,
) -> (BrokerEngine<FakeUbus>, Calls, std::path::PathBuf) {
    let calls: Calls = Arc::new(Mutex::new(Vec::new()));
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-demo", DEMO_ACL).expect("acl"));
    let mut menu = MenuIndex::default();
    for e in MenuIndex::parse_str(
        "luci-app-demo",
        r#"{ "admin/services/demo": { "title": "Demo",
              "action": { "type": "view", "path": "demo/overview" },
              "depends": { "acl": ["luci-app-demo"] } } }"#,
    )
    .expect("menu")
    {
        menu.insert(e);
    }
    let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
    let dir = std::env::temp_dir().join(format!(
        "luci-rs-audit-regression-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("staging")).expect("mkdir");
    let eng = BrokerEngine::new(
        FakeUbus {
            access,
            calls: Arc::clone(&calls),
            command_template: tpl,
            luci_rs_main: "{}",
        },
        fw,
        dir.join("staging"),
        None,
    );
    (eng, calls, dir)
}

async fn login(eng: &BrokerEngine<FakeUbus>) -> (String, String) {
    let r = eng
        .handle(BrokerRequest::Login {
            username: "operator".into(),
            password: "pw".into(),
            client_ip: "192.0.2.10".into(),
            user_agent: "regression".into(),
        })
        .await;
    assert!(r.ok, "{r:?}");
    let res = r.result.unwrap();
    (
        res["cookie"].as_str().unwrap().to_owned(),
        res["csrf"].as_str().unwrap().to_owned(),
    )
}

fn allow_all(_: &str, _: &str, _: &str) -> bool {
    true
}

/// Approves a pending confirmation the way the Trusted Shell does.
async fn approve(eng: &BrokerEngine<FakeUbus>, cookie: &str, csrf: &str, id: &str) -> bool {
    eng.handle(BrokerRequest::ApproveConfirm {
        cookie: cookie.to_owned(),
        csrf: csrf.to_owned(),
        confirm_id: id.to_owned(),
        plugin_ws: None,
    })
    .await
    .ok
}

/// Runs a configured command through the full confirmation flow.
async fn run_command_confirmed(
    eng: &BrokerEngine<FakeUbus>,
    cookie: &str,
    csrf: &str,
    section_id: &str,
    extra_args: &str,
) -> luci_rs_broker::protocol::BrokerResponse {
    let req = |confirm_id: Option<String>| BrokerRequest::RunConfiguredCommand {
        cookie: cookie.to_owned(),
        csrf: csrf.to_owned(),
        section_id: section_id.to_owned(),
        extra_args: extra_args.to_owned(),
        confirm_id,
    };
    let first = eng.handle(req(None)).await;
    if first.status != 428 {
        return first;
    }
    let id = first.confirm_id.expect("confirm_id");
    assert!(approve(eng, cookie, csrf, &id).await);
    eng.handle(req(Some(id))).await
}

/// HIGH-01: a grant on UCI `luci` alone must not authorize custom commands;
/// the `luci-app-commands` ACL group is required.
#[tokio::test]
async fn high01_commands_require_the_acl_group_not_uci_luci_write() {
    fn only_luci_write(scope: &str, object: &str, func: &str) -> bool {
        scope == "uci" && object == "luci" && func == "write"
    }
    let (eng, _, dir) = engine("h01-acl", only_luci_write, "echo ping");
    let (cookie, csrf) = login(&eng).await;
    let r = run_command_confirmed(&eng, &cookie, &csrf, "cmd_ping", "").await;
    assert_eq!(r.status, 403, "{r:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Round 2: the request for confirmation names the command line the broker
/// is about to run, read at that moment. The dialog of the shell shows it; a
/// definition the page loaded earlier may be a different one by then.
#[tokio::test]
async fn round2_command_confirmation_names_the_command_line() {
    fn commands_group(scope: &str, object: &str, func: &str) -> bool {
        scope == "access-group" && object == "luci-app-commands" && func == "read"
    }
    let (eng, _, dir) = engine("r2-cmdline", commands_group, "echo 'two words' ping");
    let (cookie, csrf) = login(&eng).await;
    let first = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            section_id: "cmd_ping".into(),
            extra_args: "-c1 host".into(),
            confirm_id: None,
        })
        .await;
    assert_eq!(first.status, 428, "{first:?}");
    assert!(first.requires_confirm);
    let shown = first
        .result
        .as_ref()
        .and_then(|r| r.get("command"))
        .and_then(Value::as_str)
        .expect("command line in the confirmation request");
    assert!(shown.starts_with("echo "), "{shown}");
    assert!(shown.contains("two words"), "{shown}");
    assert!(shown.ends_with("ping -c1 host"), "{shown}");
    // A refusal carries no such detail.
    let denied = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie,
            csrf,
            section_id: "cmd_fixed".into(),
            extra_args: "x".into(),
            confirm_id: None,
        })
        .await;
    assert_eq!(denied.status, 403, "{denied:?}");
    assert!(denied.result.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

/// HIGH-01: shell metacharacters in the extra arguments are plain argument
/// text; nothing is interpreted by a shell.
#[tokio::test]
async fn high01_extra_args_are_never_interpreted_by_a_shell() {
    fn commands_group(scope: &str, object: &str, func: &str) -> bool {
        scope == "access-group" && object == "luci-app-commands" && func == "read"
    }
    let (eng, _, dir) = engine("h01-inj", commands_group, "echo ping");
    let (cookie, csrf) = login(&eng).await;
    let proof = dir.join("proof");

    let extra = format!(
        "-c1 127.0.0.1; echo INJECTED-uid=$(id -u) | tee {} `id` && true > {}",
        proof.display(),
        proof.display()
    );
    let r = run_command_confirmed(&eng, &cookie, &csrf, "cmd_ping", &extra).await;
    assert!(r.ok, "{r:?}");
    let out = r.result.unwrap();
    let stdout = out["stdout"].as_str().unwrap();
    assert!(stdout.starts_with("ping -c1 127.0.0.1; echo INJECTED-uid=$(id -u) | tee "));
    assert!(
        stdout.contains("$(id"),
        "command substitution must stay literal"
    );
    assert!(!proof.exists(), "no shell redirection or pipeline may run");

    // Quoting groups words, as in the stock controller.
    let r = run_command_confirmed(&eng, &cookie, &csrf, "cmd_ping", r#"'a  b' "c d""#).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(
        r.result.unwrap()["stdout"].as_str().unwrap(),
        "ping a  b c d\n"
    );

    // Extra arguments stay rejected when the command does not allow them.
    let r = run_command_confirmed(&eng, &cookie, &csrf, "cmd_fixed", "x").await;
    assert_eq!(r.status, 403, "{r:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// HIGH-01: a pipeline in the configured template is refused instead of being
/// passed to a shell (and before the operator is asked to confirm anything).
#[tokio::test]
async fn high01_template_pipelines_are_refused() {
    let (eng, _, dir) = engine("h01-pipe", allow_all, "logread | tail -n 5");
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie,
            csrf,
            section_id: "cmd_fixed".into(),
            extra_args: String::new(),
            confirm_id: None,
        })
        .await;
    assert_eq!(r.status, 400, "{r:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// HIGH-03: the confirmation is broker state. A caller cannot assert it, an
/// unapproved or foreign identifier does nothing, an approval covers exactly
/// one request and is used up by it.
#[tokio::test]
async fn high03_confirmation_is_broker_held_bound_and_single_use() {
    let (eng, calls, dir) = engine("h03", allow_all, "true");
    let (cookie, csrf) = login(&eng).await;
    let reboots = |calls: &Calls| {
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "system" && c.1 == "reboot")
            .count()
    };
    let rpc = |method: &str, params: Value, confirm_id: Option<String>| BrokerRequest::AppRpc {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
        app_id: "luci-app-demo".into(),
        object: "system".into(),
        method: method.into(),
        params: obj(params),
        confirm_id,
    };

    // 1. No confirmation: 428 with a fresh id, nothing forwarded.
    let first = eng.handle(rpc("reboot", json!({}), None)).await;
    assert_eq!(first.status, 428, "{first:?}");
    assert!(first.requires_confirm);
    let id = first.confirm_id.clone().expect("confirm_id");
    assert_eq!(id.len(), 32);
    assert_eq!(reboots(&calls), 0);

    // 2. The legacy boolean is not part of the protocol any more: a request
    //    that carries it is still unconfirmed.
    let legacy: BrokerRequest = serde_json::from_value(json!({
        "op": "app-rpc", "cookie": cookie, "csrf": csrf, "app_id": "luci-app-demo",
        "object": "system", "method": "reboot", "params": {}, "shell_confirmed": true
    }))
    .unwrap();
    assert_eq!(eng.handle(legacy).await.status, 428);

    // 3. Presenting the id without approval does not confirm, and uses it up.
    let unapproved = eng.handle(rpc("reboot", json!({}), Some(id.clone()))).await;
    assert_eq!(unapproved.status, 428);
    assert!(!approve(&eng, &cookie, &csrf, &id).await, "used id is gone");
    assert_eq!(reboots(&calls), 0);

    // 4. Approval needs the session's CSRF token and the session's own id.
    let id = unapproved.confirm_id.expect("confirm_id");
    assert!(!approve(&eng, &cookie, "wrong-csrf", &id).await);
    let (cookie2, csrf2) = login(&eng).await;
    assert!(!approve(&eng, &cookie2, &csrf2, &id).await);
    assert!(approve(&eng, &cookie, &csrf, &id).await);

    // 5. An approved id presented by another session does nothing.
    let foreign = eng
        .handle(BrokerRequest::AppRpc {
            cookie: cookie2.clone(),
            csrf: csrf2.clone(),
            app_id: "luci-app-demo".into(),
            object: "system".into(),
            method: "reboot".into(),
            params: Map::new(),
            confirm_id: Some(id.clone()),
        })
        .await;
    assert_eq!(foreign.status, 428);
    assert_eq!(reboots(&calls), 0);

    // 6. The approval is bound to the exact request: different parameters are refused.
    let other = eng
        .handle(rpc("reboot", json!({"delay": 1}), Some(id.clone())))
        .await;
    assert_eq!(other.status, 403, "{other:?}");
    assert_eq!(reboots(&calls), 0);

    // 7. Approve again, run once, and a replay asks again.
    let again = eng.handle(rpc("reboot", json!({}), None)).await;
    let id = again.confirm_id.expect("confirm_id");
    assert!(approve(&eng, &cookie, &csrf, &id).await);
    let done = eng.handle(rpc("reboot", json!({}), Some(id.clone()))).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(reboots(&calls), 1);
    let replay = eng.handle(rpc("reboot", json!({}), Some(id))).await;
    assert_eq!(replay.status, 428);
    assert_eq!(reboots(&calls), 1);

    // Somebody without the token of the session cannot end it (R4-G3).
    for token in ["", "wrong"] {
        let logout = BrokerRequest::Logout {
            cookie: cookie.clone(),
            csrf: token.into(),
        };
        assert_eq!(eng.handle(logout).await.status, 403);
    }

    // 8. Logout drops the session's pending confirmations.
    let pending = eng.handle(rpc("reboot", json!({}), None)).await;
    let id = pending.confirm_id.expect("confirm_id");
    assert!(approve(&eng, &cookie, &csrf, &id).await);
    eng.handle(BrokerRequest::Logout {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
    })
    .await;
    assert_eq!(
        eng.handle(rpc("reboot", json!({}), Some(id))).await.status,
        401
    );
    // There is nothing left to end, and that is what the caller wants.
    let again = BrokerRequest::Logout {
        cookie: cookie.clone(),
        csrf: "whatever".into(),
    };
    assert!(eng.handle(again).await.ok);
    assert_eq!(reboots(&calls), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// MED-04: plugin authorization is a dedicated request that fails with a
/// real status when the session lacks a required ACL group.
#[tokio::test]
async fn med04_authorize_plugin_fails_closed() {
    fn demo_read_only(scope: &str, object: &str, func: &str) -> bool {
        scope == "access-group" && object == "luci-app-demo" && func == "read"
    }
    let (eng, _, dir) = engine("m04", demo_read_only, "true");
    let (cookie, csrf) = login(&eng).await;
    let authorize = |groups: &[&str], csrf: &str| BrokerRequest::AuthorizePlugin {
        cookie: cookie.clone(),
        csrf: csrf.to_owned(),
        required_acl: groups.iter().map(|g| (*g).to_owned()).collect(),
    };

    let ok = eng.handle(authorize(&["luci-app-demo"], &csrf)).await;
    assert!(ok.ok, "{ok:?}");
    let res = ok.result.unwrap();
    assert_eq!(res["username"], json!("operator"));
    assert_eq!(res["write"], json!(false));

    for (groups, status) in [
        (&["luci-app-demo", "luci-app-other"][..], 403),
        (&["luci-app-other"][..], 403),
        (&[][..], 403),
        (&["../etc"][..], 400),
    ] {
        let r = eng.handle(authorize(groups, &csrf)).await;
        assert!(!r.ok);
        assert_eq!(r.status, status, "{groups:?}: {r:?}");
    }
    assert_eq!(
        eng.handle(authorize(&["luci-app-demo"], "bad"))
            .await
            .status,
        403
    );
    let _ = std::fs::remove_dir_all(dir);
}

mod server_mode {
    use super::*;
    use luci_rs_broker::cutover::{CutoverHost, CutoverTimings, PortOwner, ServerMode};
    use std::collections::HashMap;

    /// Stands in for the router: records what the cutover does instead of
    /// running init scripts.
    #[derive(Debug, Default)]
    pub struct RecordingHost {
        pub ports: Mutex<HashMap<u16, PortOwner>>,
        pub log: Mutex<Vec<String>>,
    }

    impl CutoverHost for RecordingHost {
        fn has_service(&self, _service: &str) -> bool {
            true
        }
        fn service_action<'a>(
            &'a self,
            service: &'a str,
            action: &'a str,
        ) -> BoxFuture<'a, Option<i32>> {
            Box::pin(async move {
                self.log.lock().unwrap().push(format!("{service} {action}"));
                let mut ports = self.ports.lock().unwrap();
                match (service, action) {
                    ("uhttpd", "stop") => ports.retain(|_, o| *o != PortOwner::Uhttpd),
                    ("luci-rs", "restart") => {
                        ports.retain(|_, o| *o != PortOwner::Gateway);
                        for p in [443, 80] {
                            ports.entry(p).or_insert(PortOwner::Gateway);
                        }
                    }
                    _ => {}
                }
                Some(0)
            })
        }
        fn port_owner(&self, port: u16) -> BoxFuture<'_, PortOwner> {
            Box::pin(async move {
                self.ports
                    .lock()
                    .unwrap()
                    .get(&port)
                    .cloned()
                    .unwrap_or(PortOwner::Free)
            })
        }
        fn restore_mode(&self, _mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async move {
                self.log.lock().unwrap().push("uci restore".into());
                Ok(())
            })
        }
        /// Every address is the device's own but the documentation range
        /// 203.0.113.0/24.
        fn address_is_local(&self, ip: std::net::IpAddr) -> BoxFuture<'_, bool> {
            Box::pin(async move { !ip.to_string().starts_with("203.0.113.") })
        }
    }

    pub fn fast() -> CutoverTimings {
        CutoverTimings {
            settle: Duration::ZERO,
            poll_interval: Duration::from_millis(1),
            release_polls: 3,
            bind_polls: 3,
        }
    }
}

/// MED-10: ports are restricted, a port held by another program stops the
/// switch before anything changes, and the switch itself runs against the
/// injected host (never the real init scripts in tests).
#[tokio::test]
async fn med10_server_mode_checks_ports_before_and_after() {
    use luci_rs_broker::cutover::PortOwner;
    use server_mode::{fast, RecordingHost};

    let (eng, calls, dir) = engine("m10", allow_all, "true");
    let host = Arc::new(RecordingHost::default());
    let eng = eng.with_cutover_host(Arc::clone(&host) as Arc<_>, fast());
    let (cookie, csrf) = login(&eng).await;
    let uci_sets = |calls: &Calls| {
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "uci" && c.1 == "set")
            .count()
    };
    let set_mode =
        |https: u16, http: u16, confirm_id: Option<String>| BrokerRequest::SetServerMode {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            replace_luci: true,
            https_port: Some(https),
            http_port: Some(http),
            redirect_https: Some(true),
            confirm_id,
        };

    // Privileged ports other than the web ports are refused outright.
    for (https, http) in [(22, 80), (443, 53), (80, 8080), (8080, 8080)] {
        let r = eng.handle(set_mode(https, http, None)).await;
        assert_eq!(r.status, 400, "{https}/{http}: {r:?}");
    }

    // Port 443 belongs to another program: refused before any change and
    // before a confirmation is created.
    host.ports
        .lock()
        .unwrap()
        .insert(443, PortOwner::Other("nginx".into()));
    let r = eng.handle(set_mode(443, 80, None)).await;
    assert_eq!(r.status, 409, "{r:?}");
    assert!(r.error.unwrap().contains("nginx"));
    assert_eq!(uci_sets(&calls), 0);
    assert!(host.log.lock().unwrap().is_empty());

    // uhttpd holds the web ports: allowed, after confirmation.
    {
        let mut ports = host.ports.lock().unwrap();
        ports.insert(443, PortOwner::Uhttpd);
        ports.insert(80, PortOwner::Uhttpd);
        ports.insert(8443, PortOwner::Gateway);
    }
    let first = eng.handle(set_mode(443, 80, None)).await;
    assert_eq!(first.status, 428, "{first:?}");
    let id = first.confirm_id.unwrap();
    assert!(approve(&eng, &cookie, &csrf, &id).await);
    let done = eng.handle(set_mode(443, 80, Some(id))).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(uci_sets(&calls), 1);

    // Wait for the detached cutover to finish.
    for _ in 0..200 {
        let st = eng
            .handle(BrokerRequest::GetServerMode {
                cookie: cookie.clone(),
            })
            .await;
        if st.result.unwrap()["cutover_in_progress"] == json!(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let log = host.log.lock().unwrap().clone();
    let pos = |what: &str| {
        log.iter()
            .position(|l| l == what)
            .unwrap_or_else(|| panic!("{what} missing in {log:?}"))
    };
    assert!(pos("uhttpd stop") < pos("luci-rs restart"), "{log:?}");
    assert!(!log.contains(&"uci restore".to_owned()), "{log:?}");
    assert_eq!(
        host.ports.lock().unwrap().get(&443),
        Some(&PortOwner::Gateway)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// LOW-02: staged uploads do not outlive their session or a daemon restart.
#[tokio::test]
async fn low02_staged_uploads_are_swept() {
    fn staged(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir.join("staging"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
    let (eng, _, dir) = engine("l02", allow_all, "true");
    let dest = dir.join("upload-target.bin");
    let acl = format!(
        r#"{{ "luci-app-demo": {{ "write": {{ "cgi-io": ["upload"],
              "file": {{ "{}": ["write"] }} }} }} }}"#,
        dest.display()
    );
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-demo", &acl).unwrap());
    let mut menu = MenuIndex::default();
    for e in MenuIndex::parse_str(
        "luci-app-demo",
        r#"{ "admin/services/demo": { "title": "Demo",
              "action": { "type": "view", "path": "demo/overview" },
              "depends": { "acl": ["luci-app-demo"] } } }"#,
    )
    .unwrap()
    {
        menu.insert(e);
    }
    eng.reload_firewall(CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing))
        .await;

    let begin = |cookie: &str, csrf: &str| BrokerRequest::UploadBegin {
        cookie: cookie.to_owned(),
        csrf: csrf.to_owned(),
        app_id: "luci-app-demo".into(),
        dest_path: dest.display().to_string(),
        mode: None,
        confirm_id: None,
    };

    // Left over from an earlier run, plus files that are not staged uploads.
    let staging = dir.join("staging");
    let stale = format!("upload-{}.part", "ab".repeat(32));
    std::fs::write(staging.join(&stale), b"old").unwrap();
    std::fs::write(staging.join("upload-short.part"), b"keep").unwrap();
    std::fs::write(staging.join("backup.tar.gz"), b"keep").unwrap();
    assert_eq!(eng.purge_stale_staging(), 1);
    assert_eq!(staged(&dir), vec!["backup.tar.gz", "upload-short.part"]);

    // Logout discards the session's staged upload at once.
    let (cookie, csrf) = login(&eng).await;
    let r = eng.handle(begin(&cookie, &csrf)).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(staged(&dir).len(), 3);
    eng.handle(BrokerRequest::Logout {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
    })
    .await;
    assert_eq!(staged(&dir).len(), 2, "{:?}", staged(&dir));

    // A session that disappears otherwise (here: revoked from another
    // session) loses its staged upload at the next periodic sweep.
    let (cookie_a, csrf_a) = login(&eng).await;
    let (cookie_b, csrf_b) = login(&eng).await;
    let r = eng.handle(begin(&cookie_a, &csrf_a)).await;
    assert!(r.ok, "{r:?}");
    let sessions = eng
        .handle(BrokerRequest::ListSessions {
            cookie: cookie_b.clone(),
        })
        .await
        .result
        .unwrap();
    let other = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == json!(false))
        .unwrap()["mgmt_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let revoked = eng
        .handle(BrokerRequest::RevokeSession {
            cookie: cookie_b.clone(),
            csrf: csrf_b.clone(),
            mgmt_id: other,
        })
        .await;
    assert!(revoked.ok, "{revoked:?}");
    // Revoking a session immediately sweeps its staged uploads instead of
    // leaving them occupying global slots until the periodic tick.
    assert_eq!(staged(&dir).len(), 2, "{:?}", staged(&dir));
    eng.sweep_session_state().await;
    assert_eq!(staged(&dir).len(), 2, "{:?}", staged(&dir));

    // A live session's upload is left alone by the sweep.
    let r = eng.handle(begin(&cookie_b, &csrf_b)).await;
    assert!(r.ok, "{r:?}");
    eng.sweep_session_state().await;
    assert_eq!(staged(&dir).len(), 3);
    let _ = std::fs::remove_dir_all(dir);
}

/// LOW-04 (item 3): backup inspection asks rpcd for the grant that real ACLs
/// carry, `cgi-io upload` in the write section.
#[tokio::test]
async fn low04_inspect_backup_checks_the_write_grant() {
    fn upload_write(scope: &str, object: &str, func: &str) -> bool {
        scope == "cgi-io" && object == "upload" && func == "write"
    }
    fn upload_read(scope: &str, object: &str, func: &str) -> bool {
        scope == "cgi-io" && object == "upload" && func == "read"
    }
    for (access, expected) in [
        (upload_write as AccessFn, 422),
        (upload_read as AccessFn, 403),
    ] {
        let (eng, _, dir) = engine("l04", access, "true");
        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-app-demo",
                r#"{ "luci-app-demo": { "write": { "cgi-io": ["upload"] } } }"#,
            )
            .unwrap(),
        );
        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-demo",
            r#"{ "admin/services/demo": { "title": "Demo",
                  "action": { "type": "view", "path": "demo/overview" },
                  "depends": { "acl": ["luci-app-demo"] } } }"#,
        )
        .unwrap()
        {
            menu.insert(e);
        }
        eng.reload_firewall(CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing))
            .await;
        let (cookie, csrf) = login(&eng).await;
        let staged = dir.join("staging").join("backup.tar.gz");
        std::fs::write(&staged, b"not an archive").unwrap();
        let r = eng
            .handle(BrokerRequest::InspectBackup {
                cookie,
                csrf,
                app_id: "luci-app-demo".into(),
                staged_path: staged.display().to_string(),
            })
            .await;
        assert_eq!(r.status, expected, "{r:?}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// LOW-10: other sessions of an account end when its password really changed,
/// through either stock call, and not when the change failed.
#[tokio::test]
async fn low10_sessions_end_only_after_a_successful_password_change() {
    let (eng, calls, dir) = engine("l10", allow_all, "true");
    let mut acls = AclSet::default();
    acls.merge_file(
        AclSet::parse_str(
            "luci-app-demo",
            r#"{ "luci-app-demo": { "write": { "ubus": {
                  "luci": ["setPassword"], "rpc-sys": ["password_set"] } } } }"#,
        )
        .unwrap(),
    );
    let mut menu = MenuIndex::default();
    for e in MenuIndex::parse_str(
        "luci-app-demo",
        r#"{ "admin/services/demo": { "title": "Demo",
              "action": { "type": "view", "path": "demo/overview" },
              "depends": { "acl": ["luci-app-demo"] } } }"#,
    )
    .unwrap()
    {
        menu.insert(e);
    }
    eng.reload_firewall(CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing))
        .await;

    async fn login_as(eng: &BrokerEngine<FakeUbus>, user: &str) -> (String, String) {
        let r = eng
            .handle(BrokerRequest::Login {
                username: user.into(),
                password: "pw".into(),
                client_ip: "192.0.2.10".into(),
                user_agent: "regression".into(),
            })
            .await;
        assert!(r.ok, "{r:?}");
        let res = r.result.unwrap();
        (
            res["cookie"].as_str().unwrap().to_owned(),
            res["csrf"].as_str().unwrap().to_owned(),
        )
    }
    async fn alive(eng: &BrokerEngine<FakeUbus>, cookie: &str) -> bool {
        eng.handle(BrokerRequest::ListSessions {
            cookie: cookie.to_owned(),
        })
        .await
        .ok
    }
    /// Sends the call through the confirmation flow; returns the final
    /// status, or 0 when the call itself failed with a ubus status code
    /// (that is a result of the call, not a transport error).
    async fn call(
        eng: &BrokerEngine<FakeUbus>,
        cookie: &str,
        csrf: &str,
        object: &str,
        method: &str,
        params: Value,
    ) -> u16 {
        let rpc = |confirm_id: Option<String>| BrokerRequest::AppRpc {
            cookie: cookie.to_owned(),
            csrf: csrf.to_owned(),
            app_id: "luci-app-demo".into(),
            object: object.into(),
            method: method.into(),
            params: obj(params.clone()),
            confirm_id,
        };
        let first = eng.handle(rpc(None)).await;
        assert_eq!(first.status, 428, "{first:?}");
        let id = first.confirm_id.unwrap();
        assert!(approve(eng, cookie, csrf, &id).await);
        let last = eng.handle(rpc(Some(id))).await;
        if !last.ok
            && last
                .result
                .as_ref()
                .is_some_and(|r| r.get("ubus_status").is_some())
        {
            return 0;
        }
        last.status
    }

    let (me, csrf) = login_as(&eng, "operator").await;
    let (mine_too, _) = login_as(&eng, "operator").await;
    let (guest, _) = login_as(&eng, "guest").await;

    // A rejected change ends nothing, whichever call was used.
    let st = call(
        &eng,
        &me,
        &csrf,
        "luci",
        "setPassword",
        json!({"username": "operator", "password": "bad"}),
    )
    .await;
    assert_eq!(st, 200);
    let st = call(
        &eng,
        &me,
        &csrf,
        "rpc-sys",
        "password_set",
        json!({"user": "operator", "password": "bad"}),
    )
    .await;
    assert_eq!(st, 0);
    assert!(alive(&eng, &mine_too).await && alive(&eng, &guest).await);

    // rpc-sys password_set for another account ends that account's sessions.
    let st = call(
        &eng,
        &me,
        &csrf,
        "rpc-sys",
        "password_set",
        json!({"user": "guest", "password": "good"}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!alive(&eng, &guest).await);
    assert!(alive(&eng, &mine_too).await && alive(&eng, &me).await);

    // luci setPassword for the own account ends the other session, not this one.
    let st = call(
        &eng,
        &me,
        &csrf,
        "luci",
        "setPassword",
        json!({"username": "operator", "password": "good"}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!alive(&eng, &mine_too).await);
    assert!(alive(&eng, &me).await);

    // The same through rpc-sys password_set.
    let (third, _) = login_as(&eng, "operator").await;
    let st = call(
        &eng,
        &me,
        &csrf,
        "rpc-sys",
        "password_set",
        json!({"user": "operator", "password": "good"}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!alive(&eng, &third).await);
    assert!(alive(&eng, &me).await);
    // Round 4 (B4): all of them had the same rpcd session, which `me` needs.
    assert!(!calls.lock().unwrap().iter().any(|c| c.1 == "destroy"));
    let _ = std::fs::remove_dir_all(dir);
}

/// Round 2 HIGH-01: intermediate directory symlinks beneath an allowed prefix
/// cannot bypass CapabilityFirewall, rpcd ACL, or confirmation checks.
#[tokio::test]
async fn round2_high01_intermediate_dir_symlink_blocked_on_upload_and_download() {
    let root = std::env::temp_dir().join(format!(
        "luci-rs-audit-regression-{}-r2-h01",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&secret_dir).unwrap();
    let secret_file = secret_dir.join("shadow");
    std::fs::write(&secret_file, b"root:hash").unwrap();
    std::os::unix::fs::symlink(&secret_dir, allowed_dir.join("escape")).unwrap();

    let allowed_glob = format!("{}/*", allowed_dir.display());
    let acl_json = json!({
        "luci-app-narrow": {
            "read": { "file": { &allowed_glob: ["read"] }, "cgi-io": ["download"] },
            "write": { "file": { &allowed_glob: ["write"] }, "cgi-io": ["upload"] }
        }
    })
    .to_string();
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-narrow", &acl_json).unwrap());
    let menu = MenuIndex::default();
    let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
    let eng = BrokerEngine::new(
        FakeUbus {
            access: allow_all,
            calls: Arc::new(Mutex::new(Vec::new())),
            command_template: "true",
            luci_rs_main: "{}",
        },
        fw,
        root.join("staging"),
        None,
    );
    let (cookie, csrf) = login(&eng).await;

    let escape_path = allowed_dir.join("escape").join("shadow");
    let dl = eng
        .handle(BrokerRequest::AuthorizeDownload {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: "luci-app-narrow".into(),
            path: escape_path.display().to_string(),
        })
        .await;
    assert!(!dl.ok, "symlink traversal download must be denied: {dl:?}");
    assert_eq!(dl.status, 403);

    let ul = eng
        .handle(BrokerRequest::UploadBegin {
            cookie,
            csrf,
            app_id: "luci-app-narrow".into(),
            dest_path: escape_path.display().to_string(),
            mode: Some(0o600),
            confirm_id: None,
        })
        .await;
    assert!(!ul.ok, "symlink traversal upload must be denied: {ul:?}");
    assert_eq!(ul.status, 403);

    let _ = std::fs::remove_dir_all(root);
}

/// Round 2: a caller without a grant gets the same refusal for a path that
/// exists and for one that does not, from every handler that resolves a path.
/// Only a caller the policy lets through learns "not found".
#[tokio::test]
async fn round2_ungranted_paths_do_not_reveal_whether_they_exist() {
    let root = std::env::temp_dir().join(format!(
        "luci-rs-audit-regression-{}-r2-oracle",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let open_dir = root.join("open");
    let closed_dir = root.join("closed");
    std::fs::create_dir_all(&open_dir).unwrap();
    std::fs::create_dir_all(&closed_dir).unwrap();
    std::fs::write(closed_dir.join("there"), b"x").unwrap();
    let glob = format!("{}/*", open_dir.display());
    let acl_json = json!({
        "luci-app-narrow": {
            "read": { "file": { &glob: ["read", "exec"] }, "cgi-io": ["download", "exec"] },
            "write": { "file": { &glob: ["write"] }, "cgi-io": ["upload"] }
        }
    })
    .to_string();
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-narrow", &acl_json).unwrap());
    let eng = BrokerEngine::new(
        FakeUbus {
            access: allow_all,
            calls: Arc::new(Mutex::new(Vec::new())),
            command_template: "true",
            luci_rs_main: "{}",
        },
        CapabilityFirewall::new(acls, &MenuIndex::default(), PolicyMode::Enforcing),
        root.join("staging"),
        None,
    );
    let (cookie, csrf) = login(&eng).await;
    let app = "luci-app-narrow".to_string();

    // (path, expected status for download / chunk / exec / upload)
    let there = closed_dir.join("there").display().to_string();
    let absent = closed_dir.join("absent").display().to_string();
    let absent_dir = root.join("nowhere/deep/x").display().to_string();
    for path in [&there, &absent, &absent_dir] {
        let dl = eng
            .handle(BrokerRequest::AuthorizeDownload {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: app.clone(),
                path: path.clone(),
            })
            .await;
        assert_eq!(dl.status, 403, "download {path}: {dl:?}");
        let chunk = eng
            .handle(BrokerRequest::ReadDownloadChunk {
                cookie: cookie.clone(),
                app_id: app.clone(),
                path: path.clone(),
                expected_dev: 0,
                expected_ino: 0,
                offset: 0,
                max_len: 16,
            })
            .await;
        assert_eq!(chunk.status, 403, "chunk {path}: {chunk:?}");
        let exec = eng
            .handle(BrokerRequest::CgiExec {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: app.clone(),
                command: path.clone(),
                args: vec![],
                timeout_secs: Some(1),
                connection: None,
            })
            .await;
        assert_eq!(exec.status, 403, "exec {path}: {exec:?}");
        let up = eng
            .handle(BrokerRequest::UploadBegin {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: app.clone(),
                dest_path: path.clone(),
                mode: None,
                confirm_id: None,
            })
            .await;
        assert_eq!(up.status, 403, "upload {path}: {up:?}");
        assert_eq!(dl.error, chunk.error, "{path}");
    }

    // With a grant the caller is told that the file is not there.
    let missing = open_dir.join("absent").display().to_string();
    let dl = eng
        .handle(BrokerRequest::AuthorizeDownload {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: app.clone(),
            path: missing.clone(),
        })
        .await;
    assert_eq!(dl.status, 404, "{dl:?}");
    let exec = eng
        .handle(BrokerRequest::CgiExec {
            cookie,
            csrf,
            app_id: app,
            command: missing,
            args: vec![],
            timeout_secs: Some(1),
            connection: None,
        })
        .await;
    assert_eq!(exec.status, 404, "{exec:?}");
    let _ = std::fs::remove_dir_all(root);
}

/// Round 2 HIGH-03 & live nftables bug: CgiExec rejects spaces in `command`
/// and returns HTTP 404 (not 500) when an optional binary does not exist.
#[tokio::test]
async fn round2_high03_cgi_exec_rejects_spaces_and_maps_enoent_to_404() {
    let (eng, _, dir) = engine("r2-h03", allow_all, "true");
    let (cookie, csrf) = login(&eng).await;

    let spaced = eng
        .handle(BrokerRequest::CgiExec {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: "luci-app-demo".into(),
            command: "/usr/bin/id extra".into(),
            args: vec![],
            timeout_secs: Some(5),
            connection: None,
        })
        .await;
    assert_eq!(spaced.status, 400);

    // Grant wildcard exec under /usr/sbin for a test app to prove missing
    // executable returns 404 (not 500).
    let mut acls = AclSet::default();
    acls.merge_file(
        AclSet::parse_str(
            "luci-app-probe",
            r#"{"luci-app-probe":{"read":{"file":{"/usr/sbin/*":["exec"]},"cgi-io":["exec"]}}}"#,
        )
        .unwrap(),
    );
    let probe_eng = BrokerEngine::new(
        FakeUbus {
            access: allow_all,
            calls: Arc::new(Mutex::new(Vec::new())),
            command_template: "true",
            luci_rs_main: "{}",
        },
        CapabilityFirewall::new(acls, &MenuIndex::default(), PolicyMode::Enforcing),
        dir.join("staging"),
        None,
    );
    let (pc, pcsrf) = login(&probe_eng).await;
    let missing = probe_eng
        .handle(BrokerRequest::CgiExec {
            cookie: pc,
            csrf: pcsrf,
            app_id: "luci-app-probe".into(),
            command: "/usr/sbin/luci-rs-nonexistent-iptables-probe".into(),
            args: vec!["-V".into()],
            timeout_secs: Some(5),
            connection: None,
        })
        .await;
    assert_eq!(missing.status, 404, "{missing:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Network > Diagnostics runs `ping`, `traceroute` and `nslookup` by name
/// (`fs.exec_direct()`): cgi-io looks such a command up in the search path.
/// The broker does the same, and a caller who may not run the name cannot
/// tell from the answer whether a program of that name exists.
#[tokio::test]
async fn cgi_exec_looks_a_bare_program_name_up_in_the_search_path() {
    let root = std::env::temp_dir().join(format!(
        "luci-rs-audit-regression-{}-bare-exec",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // `true` and the missing name are granted in every directory of the
    // search path, as the ACL of the diagnostics page grants `ping`.
    let acl_json = json!({
        "luci-app-diag": {
            "read": {
                "file": {
                    "/usr/sbin/true": ["exec"], "/usr/bin/true": ["exec"],
                    "/sbin/true": ["exec"], "/bin/true": ["exec"],
                    "/usr/bin/luci-rs-no-such-program": ["exec"]
                },
                "cgi-io": ["exec"]
            }
        },
        "luci-app-other": {
            "read": { "file": { "/usr/bin/id": ["exec"] }, "cgi-io": ["exec"] }
        }
    })
    .to_string();
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-diag", &acl_json).unwrap());
    let eng = BrokerEngine::new(
        FakeUbus {
            access: allow_all,
            calls: Arc::new(Mutex::new(Vec::new())),
            command_template: "true",
            luci_rs_main: "{}",
        },
        CapabilityFirewall::new(acls, &MenuIndex::default(), PolicyMode::Enforcing),
        root.join("staging"),
        None,
    );
    let (cookie, csrf) = login(&eng).await;
    let run = |app: &str, command: &str| {
        eng.handle(BrokerRequest::CgiExec {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: app.into(),
            command: command.into(),
            args: vec![],
            timeout_secs: Some(5),
            connection: None,
        })
    };

    let ok = run("luci-app-diag", "true").await;
    assert!(ok.ok, "{ok:?}");
    assert_eq!(ok.result.as_ref().expect("result")["code"], json!(0));

    // Granted, but no such program: the caller may know.
    let missing = run("luci-app-diag", "luci-rs-no-such-program").await;
    assert_eq!(missing.status, 404, "{missing:?}");

    // Not granted: the same refusal for a name that exists and one that does not.
    let there = run("luci-app-other", "true").await;
    let absent = run("luci-app-other", "luci-rs-no-such-program-2").await;
    assert_eq!(there.status, 403, "{there:?}");
    assert_eq!(absent.status, 403, "{absent:?}");
    let reason = |r: &luci_rs_broker::protocol::BrokerResponse| {
        r.audit_violation
            .as_ref()
            .map(|v| v.reason.replace("luci-rs-no-such-program-2", "true"))
    };
    assert_eq!(reason(&there), reason(&absent));

    // A relative path is not a program name.
    for bad in ["../bin/true", "bin/true", ".", "..", "tr ue", ""] {
        let resp = run("luci-app-diag", bad).await;
        assert_eq!(resp.status, 400, "{bad:?}: {resp:?}");
    }
    let _ = std::fs::remove_dir_all(root);
}

/// Round 2 HIGH-04: `file.exec` rejects dangerous `params.env` variables
/// (`LD_PRELOAD`, `PATH`, `ENV`, `IFS`) while permitting benign `LANG`/`TZ`.
#[tokio::test]
async fn round2_high04_file_exec_sanitizes_env() {
    let (eng, _, dir) = engine("r2-h04", allow_all, "true");
    let (cookie, csrf) = login(&eng).await;

    for bad_key in ["LD_PRELOAD", "LD_LIBRARY_PATH", "PATH", "ENV", "IFS"] {
        let mut params = Map::new();
        params.insert("command".into(), json!("/usr/bin/id"));
        params.insert("env".into(), json!({ bad_key: "/tmp/evil.so" }));
        let resp = eng
            .handle(BrokerRequest::AppRpc {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-demo".into(),
                object: "file".into(),
                method: "exec".into(),
                params,
                confirm_id: None,
            })
            .await;
        assert_eq!(resp.status, 403, "env key {bad_key} must be rejected");
    }

    // What LuCI's fs.exec() sends when the view gave no environment, and a
    // value that is no object at all.
    for (env, want) in [
        (json!(null), 200),
        (json!("LD_PRELOAD=/x"), 403),
        (json!([]), 403),
    ] {
        let mut params = Map::new();
        params.insert("command".into(), json!("/usr/bin/id"));
        params.insert("params".into(), json!(null));
        params.insert("env".into(), env.clone());
        let resp = eng
            .handle(BrokerRequest::AppRpc {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-demo".into(),
                object: "file".into(),
                method: "exec".into(),
                params,
                confirm_id: None,
            })
            .await;
        assert_eq!(resp.status, want, "env {env}: {resp:?}");
    }

    let mut ok_params = Map::new();
    ok_params.insert("command".into(), json!("/usr/bin/id"));
    ok_params.insert("env".into(), json!({ "LANG": "C.UTF-8", "TZ": "UTC" }));
    let resp = eng
        .handle(BrokerRequest::AppRpc {
            cookie,
            csrf,
            app_id: "luci-app-demo".into(),
            object: "file".into(),
            method: "exec".into(),
            params: ok_params,
            confirm_id: None,
        })
        .await;
    assert!(resp.ok, "benign LANG/TZ env must pass: {resp:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Round 2: a TLS path that is not a plain file name in /etc/luci-rs is
/// refused, not replaced by the default (the init script would then delete
/// and rewrite the configured path as root).
#[tokio::test]
async fn round2_tls_paths_outside_the_managed_directory_are_refused() {
    use server_mode::{fast, RecordingHost};

    for main in [
        r#"{"tls_cert": "/etc/luci-rs/cert.pem", "tls_key": "/etc/luci-rs/../shadow"}"#,
        r#"{"tls_cert": "/etc/luci-rs/../passwd", "tls_key": "/etc/luci-rs/key.pem"}"#,
        r#"{"tls_cert": "/etc/luci-rs//cert.pem", "tls_key": "/etc/luci-rs/key.pem"}"#,
        r#"{"tls_cert": "/etc/ssl/cert.pem", "tls_key": "/etc/ssl/key.pem"}"#,
    ] {
        let dir = std::env::temp_dir().join(format!(
            "luci-rs-audit-regression-{}-r2-tls",
            std::process::id()
        ));
        let fw = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let eng = BrokerEngine::new(
            FakeUbus {
                access: allow_all,
                calls: Arc::new(Mutex::new(Vec::new())),
                command_template: "true",
                luci_rs_main: main,
            },
            fw,
            dir.join("staging"),
            None,
        );
        let host = Arc::new(RecordingHost::default());
        let eng = eng.with_cutover_host(Arc::clone(&host) as Arc<_>, fast());
        let (cookie, csrf) = login(&eng).await;
        for source in ["self-signed", "acme"] {
            let r = eng
                .handle(BrokerRequest::ApplyTlsCert {
                    cookie: cookie.clone(),
                    csrf: csrf.clone(),
                    source: source.into(),
                    acme_domain: Some("router.example.com".into()),
                    confirm_id: None,
                })
                .await;
            assert_eq!(r.status, 400, "{main} {source}: {r:?}");
        }
        assert!(
            host.log.lock().unwrap().is_empty(),
            "no init action may run: {:?}",
            host.log.lock().unwrap()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Round 2: the default paths pass, the new certificate is made before the
/// ACME setting is dropped, and a failed generation is reported.
#[tokio::test]
async fn round2_self_signed_regeneration_reports_the_outcome() {
    use luci_rs_broker::cutover::{CutoverHost, PortOwner, ServerMode};
    use server_mode::fast;

    #[derive(Debug)]
    struct Host {
        code: i32,
        log: Mutex<Vec<String>>,
    }
    impl CutoverHost for Host {
        fn has_service(&self, _service: &str) -> bool {
            true
        }
        fn service_action<'a>(
            &'a self,
            service: &'a str,
            action: &'a str,
        ) -> BoxFuture<'a, Option<i32>> {
            Box::pin(async move {
                self.log.lock().unwrap().push(format!("{service} {action}"));
                Some(self.code)
            })
        }
        fn port_owner(&self, _port: u16) -> BoxFuture<'_, PortOwner> {
            Box::pin(async { PortOwner::Free })
        }
        fn restore_mode(&self, _mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    for (code, want_ok) in [(0, true), (1, false)] {
        let (eng, calls, dir) = engine("r2-regen", allow_all, "true");
        let host = Arc::new(Host {
            code,
            log: Mutex::new(Vec::new()),
        });
        let eng = eng.with_cutover_host(Arc::clone(&host) as Arc<_>, fast());
        let (cookie, csrf) = login(&eng).await;
        let req = |confirm_id: Option<String>| BrokerRequest::ApplyTlsCert {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            source: "self-signed".into(),
            acme_domain: None,
            confirm_id,
        };
        let first = eng.handle(req(None)).await;
        assert_eq!(first.status, 428, "{first:?}");
        let id = first.confirm_id.unwrap();
        assert!(approve(&eng, &cookie, &csrf, &id).await);
        let done = eng.handle(req(Some(id))).await;
        assert_eq!(done.ok, want_ok, "exit code {code}: {done:?}");
        assert_eq!(
            host.log.lock().unwrap().as_slice(),
            ["luci-rs regen_cert"],
            "exit code {code}"
        );
        let commits = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "uci" && c.1 == "commit")
            .count();
        assert_eq!(commits, usize::from(want_ok), "exit code {code}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Round 2: settings that would take the web interface away are refused
/// before a confirmation is created.
#[tokio::test]
async fn round2_server_config_refuses_a_foreign_address_and_a_remote_terminal() {
    use server_mode::{fast, RecordingHost};

    let (eng, calls, dir) = engine("r2-cfg", allow_all, "true");
    let host = Arc::new(RecordingHost::default());
    let eng = eng.with_cutover_host(Arc::clone(&host) as Arc<_>, fast());
    let (cookie, csrf) = login(&eng).await;
    let req = |listen: &str, ttyd: &str| BrokerRequest::SetServerConfig {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
        listen_addr: listen.into(),
        policy_mode: "enforcing".into(),
        allowed_hosts: Vec::new(),
        ttyd_upstream: ttyd.into(),
        confirm_id: None,
    };
    let local_ttyd = "ws://127.0.0.1:7681/ws";

    let r = eng.handle(req("203.0.113.7", local_ttyd)).await;
    assert_eq!(r.status, 400, "{r:?}");
    assert!(r.error.unwrap().contains("not an address of this device"));

    for ttyd in [
        "ws://192.0.2.44:7681/ws",
        "ws://example.com/ws",
        "wss://127.0.0.1:7681/ws",
        "ws://127.0.0.1@192.0.2.44/ws",
        "ws://127.0.0.1:99999/ws",
    ] {
        let r = eng.handle(req("0.0.0.0", ttyd)).await;
        assert_eq!(r.status, 400, "{ttyd}: {r:?}");
    }
    assert!(calls.lock().unwrap().iter().all(|c| c.1 != "set"));

    for (listen, ttyd) in [
        ("0.0.0.0", local_ttyd),
        ("192.0.2.1", "ws://[::1]:7681/ws"),
        ("::", "ws://localhost:7681/ws"),
    ] {
        let r = eng.handle(req(listen, ttyd)).await;
        assert_eq!(r.status, 428, "{listen} {ttyd}: {r:?}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Round 2: a write that reaches a protected place through a link asks for
/// the same confirmation as the plain path, and a link out of the granted
/// directory is judged by the policy at the place it leads to.
#[tokio::test]
async fn round2_file_write_is_judged_where_it_lands() {
    let root = std::env::temp_dir().join(format!(
        "luci-rs-audit-regression-{}-r2-alias",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("plain")).unwrap();
    // A directory link into a tree that needs confirmation, and a file link.
    std::os::unix::fs::symlink("/usr", root.join("alias")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/env", root.join("plain/tool")).unwrap();
    std::os::unix::fs::symlink(root.join("nowhere/x"), root.join("plain/dangling")).unwrap();

    let engine_with = |grants: Value| {
        let acl = json!({ "luci-app-files": { "write": { "file": grants } } }).to_string();
        let mut acls = AclSet::default();
        acls.merge_file(AclSet::parse_str("luci-app-files", &acl).unwrap());
        let fw = CapabilityFirewall::new(acls, &MenuIndex::default(), PolicyMode::Enforcing);
        BrokerEngine::new(
            FakeUbus {
                access: allow_all,
                calls: Arc::new(Mutex::new(Vec::new())),
                command_template: "true",
                luci_rs_main: "{}",
            },
            fw,
            root.join("staging"),
            None,
        )
    };
    let write = |cookie: &str, csrf: &str, method: &str, path: String| BrokerRequest::AppRpc {
        cookie: cookie.to_owned(),
        csrf: csrf.to_owned(),
        app_id: "luci-app-files".into(),
        object: "file".into(),
        method: method.into(),
        params: obj(json!({ "path": path, "data": "x" })),
        confirm_id: None,
    };
    let p = |rel: &str| format!("{}/{rel}", root.display());

    // Everything granted, as for a file manager.
    let eng = engine_with(json!({ "/*": ["write"] }));
    let (cookie, csrf) = login(&eng).await;
    for (method, rel, want) in [
        ("write", "plain/note.txt", 200),
        ("write", "plain/new/dir/note.txt", 200),
        ("write", "alias/luci-rs-test-file", 428),
        ("remove", "alias/luci-rs-test-file", 428),
        ("write", "alias/new/dir/file", 428),
        ("write", "plain/tool", 428),
        // Removing a link removes the link, not its target.
        ("remove", "plain/tool", 200),
        ("write", "plain/dangling", 400),
    ] {
        let r = eng.handle(write(&cookie, &csrf, method, p(rel))).await;
        assert_eq!(r.status, want, "{method} {rel}: {r:?}");
    }

    // Only the own directory granted: the link leads out of it.
    let eng = engine_with(json!({ format!("{}/*", root.display()): ["write"] }));
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(write(&cookie, &csrf, "write", p("plain/note.txt")))
        .await;
    assert_eq!(r.status, 200, "{r:?}");
    let r = eng
        .handle(write(&cookie, &csrf, "write", p("alias/luci-rs-test-file")))
        .await;
    assert_eq!(r.status, 403, "{r:?}");

    let _ = std::fs::remove_dir_all(root);
}

/// Round 3: an engine over a directory of its own, for tests of what a path
/// or a program name leads to. The ACLs come from a function of that
/// directory; nothing is granted besides.
struct Fixture {
    root: std::path::PathBuf,
    calls: Calls,
    eng: BrokerEngine<FakeUbus>,
    cookie: String,
    csrf: String,
}

impl Fixture {
    async fn new(tag: &str, access: AccessFn, acl: impl Fn(&str) -> Value) -> Self {
        Self::in_mode(PolicyMode::Enforcing, tag, access, acl).await
    }

    async fn in_mode(
        mode: PolicyMode,
        tag: &str,
        access: AccessFn,
        acl: impl Fn(&str) -> Value,
    ) -> Self {
        // The answers are compared with resolved paths.
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "luci-rs-audit-regression-{}-{tag}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut acls = AclSet::default();
        for (app, spec) in acl(root.to_str().unwrap()).as_object().unwrap() {
            let text = json!({ app: spec }).to_string();
            acls.merge_file(AclSet::parse_str(app, &text).unwrap());
        }
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let eng = BrokerEngine::new(
            FakeUbus {
                access,
                calls: Arc::clone(&calls),
                command_template: "true",
                luci_rs_main: "{}",
            },
            CapabilityFirewall::new(acls, &MenuIndex::default(), mode),
            root.join("staging"),
            None,
        );
        let (cookie, csrf) = login(&eng).await;
        Self {
            root,
            calls,
            eng,
            cookie,
            csrf,
        }
    }

    fn p(&self, rel: &str) -> String {
        format!("{}/{rel}", self.root.display())
    }

    /// `file.<method>` as the page of `app` calls it.
    async fn rpc(
        &self,
        app: &str,
        method: &str,
        params: Value,
        confirm_id: Option<String>,
    ) -> luci_rs_broker::protocol::BrokerResponse {
        self.eng
            .handle(BrokerRequest::AppRpc {
                cookie: self.cookie.clone(),
                csrf: self.csrf.clone(),
                app_id: app.into(),
                object: "file".into(),
                method: method.into(),
                params: obj(params),
                confirm_id,
            })
            .await
    }

    /// `file.write` of a few bytes to `rel`, without a confirmation.
    async fn write(&self, app: &str, rel: &str) -> luci_rs_broker::protocol::BrokerResponse {
        let params = json!({ "path": self.p(rel), "data": "x" });
        self.rpc(app, "write", params, None).await
    }

    async fn remove(&self, app: &str, rel: &str) -> luci_rs_broker::protocol::BrokerResponse {
        let params = json!({ "path": self.p(rel) });
        self.rpc(app, "remove", params, None).await
    }

    async fn exec(&self, app: &str, command: &str) -> luci_rs_broker::protocol::BrokerResponse {
        let params = json!({ "command": command });
        self.rpc(app, "exec", params, None).await
    }

    async fn cgi(
        &self,
        app: &str,
        command: &str,
        args: &[&str],
    ) -> luci_rs_broker::protocol::BrokerResponse {
        self.eng
            .handle(BrokerRequest::CgiExec {
                cookie: self.cookie.clone(),
                csrf: self.csrf.clone(),
                app_id: app.into(),
                command: command.into(),
                args: args.iter().map(|s| (*s).to_owned()).collect(),
                timeout_secs: Some(5),
                connection: None,
            })
            .await
    }

    /// Parameters of the `file.<method>` calls that reached rpcd.
    fn sent(&self, method: &str) -> Vec<Map<String, Value>> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "file" && c.1 == method)
            .map(|c| c.2.clone())
            .collect()
    }

    fn file(&self, rel: &str, body: &str) {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
    }

    fn program(&self, rel: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        self.file(rel, body);
        let path = self.root.join(rel);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn link(&self, target: &str, rel: &str) {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// R3-B2: a link to a directory below a granted one leads `file.exec` out of
/// the grant no more than it does `cgi-exec`.
#[tokio::test]
async fn round3_file_exec_is_judged_by_the_real_directory() {
    let t = Fixture::new("r3-b2", allow_all, |r| {
        json!({ "luci-app-own": { "read": { "cgi-io": ["exec"],
            "file": { format!("{r}/own/*"): ["exec"] } } } })
    })
    .await;
    t.program("bin/sh", "#!/bin/sh\necho out\n");
    t.program("own/real/tool", "#!/bin/sh\necho in\n");
    t.link(&t.p("bin"), "own/sub");
    t.link("real", "own/dir");
    for (rel, want) in [("own/sub/sh", 403), ("own/dir/tool", 200)] {
        let r = t.exec("luci-app-own", &t.p(rel)).await;
        assert_eq!(r.status, want, "rpc {rel}: {r:?}");
        let r = t.cgi("luci-app-own", &t.p(rel), &[]).await;
        assert_eq!(r.status, want, "cgi {rel}: {r:?}");
        if want == 403 {
            // The page shows the reason; the path as written is granted.
            let reason = r.audit_violation.expect("violation").reason;
            assert!(reason.ends_with(&t.p("bin/sh")), "{reason}");
        }
    }
    let sent = t.sent("exec");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["command"], json!(t.p("own/real/tool")));
}

/// R3-B2: the session of the operator is asked about the real directory too.
#[tokio::test]
async fn round3_rpcd_is_asked_about_the_real_directory_of_a_program() {
    fn not_below_bin(scope: &str, object: &str, _: &str) -> bool {
        scope != "file" || !object.contains("/closed/")
    }
    let t = Fixture::new("r3-b2-rpcd", not_below_bin, |_| {
        json!({ "luci-app-any": { "read": { "cgi-io": ["exec"],
            "file": { "/*": ["exec"] } } } })
    })
    .await;
    t.program("closed/sh", "#!/bin/sh\n");
    t.link("../closed", "own/sub");
    let r = t.exec("luci-app-any", &t.p("own/sub/sh")).await;
    assert_eq!(r.status, 403, "{r:?}");
    let r = t.cgi("luci-app-any", &t.p("own/sub/sh"), &[]).await;
    assert_eq!(r.status, 403, "{r:?}");
    assert!(t.sent("exec").is_empty());
}

/// R3-B5: a page that may not run a program is not told whether it exists.
#[tokio::test]
async fn round3_ungranted_exec_does_not_reveal_what_exists() {
    let t = Fixture::new("r3-b5-exec", allow_all, |r| {
        json!({ "luci-app-one": { "read": { "cgi-io": ["exec"], "file": {
            format!("{r}/own/tool"): ["exec"], format!("{r}/own/gone"): ["exec"],
            "/usr/bin/luci-rs-no-such-program": ["exec"] } } } })
    })
    .await;
    t.program("own/tool", "#!/bin/sh\n");
    t.program("closed/there", "#!/bin/sh\n");
    t.file("closed/plain", "x");
    for cmd in [
        t.p("closed/there"),
        t.p("closed/absent"),
        t.p("closed/plain"),
        t.p("closed"),
        t.p("closed/there/x"),
        "true".into(),
        "luci-rs-no-such-program-2".into(),
    ] {
        let r = t.exec("luci-app-one", &cmd).await;
        assert_eq!(r.status, 403, "rpc {cmd}: {r:?}");
        let r = t.cgi("luci-app-one", &cmd, &[]).await;
        assert_eq!(r.status, 403, "cgi {cmd}: {r:?}");
    }
    assert!(t.sent("exec").is_empty());
    // A granted program that is not installed: ubus status 4, as rpcd says.
    for cmd in [t.p("own/gone"), "luci-rs-no-such-program".into()] {
        let r = t.exec("luci-app-one", &cmd).await;
        assert_eq!(r.status, 200, "{cmd}: {r:?}");
        assert_eq!(r.result, Some(json!({"ubus_status": 4})), "{cmd}");
        let r = t.cgi("luci-app-one", &cmd, &[]).await;
        assert_eq!(r.status, 404, "{cmd}: {r:?}");
    }
    // Without a command there is nothing to judge it by.
    let r = t
        .rpc("luci-app-one", "exec", json!({"command": 1}), None)
        .await;
    assert_eq!(r.status, 403, "{r:?}");
}

/// R3-B5: the target of a granted link stands for that link; another applet
/// of the same multi-call binary does not.
#[tokio::test]
async fn round3_a_sibling_applet_does_not_run_the_granted_one() {
    let t = Fixture::new("r3-b5-alias", allow_all, |r| {
        json!({
            "luci-app-sys": { "read": { "cgi-io": ["exec"], "file": {
                format!("{r}/sbin/reboot"): ["exec"] } } },
            "luci-app-two": { "read": { "cgi-io": ["exec"], "file": {
                format!("{r}/sbin/reboot"): ["exec"], format!("{r}/bin/ping"): ["exec"] } } } })
    })
    .await;
    t.program("bin/busybox", "#!/bin/sh\necho ran as ${0##*/}\n");
    t.link("../bin/busybox", "sbin/reboot");
    t.link("busybox", "bin/ping");
    t.link("busybox", "bin/sync");
    t.program("bin/other", "#!/bin/sh\n");
    for rel in ["bin/sync", "bin/other", "bin/absent"] {
        let r = t.cgi("luci-app-sys", &t.p(rel), &[]).await;
        assert_eq!(r.status, 403, "{rel}: {r:?}");
        let r = t.exec("luci-app-sys", &t.p(rel)).await;
        assert_eq!(r.status, 403, "{rel}: {r:?}");
    }
    let r = t.cgi("luci-app-sys", &t.p("bin/busybox"), &[]).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.result.unwrap()["stdout"], json!("ran as reboot\n"));
    // Two granted applets of one file: which one was meant is unknown.
    let r = t.cgi("luci-app-two", &t.p("bin/busybox"), &[]).await;
    assert_eq!(r.status, 403, "{r:?}");
}

/// R3-B1: a write through a link needs the grant of the file it reaches.
#[tokio::test]
async fn round3_file_write_through_a_file_link_needs_the_grant_of_its_target() {
    let t = Fixture::new(
        "r3-b1",
        allow_all,
        |r| json!({ "luci-app-own": { "write": { "file": { format!("{r}/own/*"): ["write"] } } } }),
    )
    .await;
    t.file("other/firewall", "keep");
    t.file("own/real", "x");
    t.link(&t.p("other/firewall"), "own/out");
    t.link("real", "own/in");

    let r = t.write("luci-app-own", "own/out").await;
    assert_eq!(r.status, 403, "{r:?}");
    let reason = r.audit_violation.expect("violation").reason;
    assert!(reason.ends_with(&t.p("other/firewall")), "{reason}");
    assert!(t.sent("write").is_empty());

    // A link that stays inside the grant works; rpcd gets the file itself.
    let r = t.write("luci-app-own", "own/in").await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(t.sent("write")[0]["path"], json!(t.p("own/real")));

    // A removal takes the link away, not its target.
    let r = t.remove("luci-app-own", "own/out").await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(t.sent("remove")[0]["path"], json!(t.p("own/out")));
}

/// R3-B1: the session of the operator is asked about the target too.
#[tokio::test]
async fn round3_rpcd_is_asked_about_the_target_of_a_file_link() {
    fn not_other(scope: &str, object: &str, _: &str) -> bool {
        scope != "file" || !object.contains("/other/")
    }
    let t = Fixture::new(
        "r3-b1-rpcd",
        not_other,
        |_| json!({ "luci-app-own": { "write": { "file": { "/*": ["write"] } } } }),
    )
    .await;
    t.file("other/firewall", "keep");
    t.link(&t.p("other/firewall"), "own/out");
    let r = t.write("luci-app-own", "own/out").await;
    assert_eq!(r.status, 403, "{r:?}");
    assert!(t.sent("write").is_empty());
}

/// R3-B1: learning mode lets the write pass and reports the missing grant,
/// the one of the target.
#[tokio::test]
async fn round3_learning_mode_reports_the_target_of_a_file_link() {
    let t = Fixture::in_mode(
        PolicyMode::Learning,
        "r3-b1-learn",
        allow_all,
        |r| json!({ "luci-app-own": { "write": { "file": { format!("{r}/own/*"): ["write"] } } } }),
    )
    .await;
    t.file("other/file", "x");
    t.link("../other/file", "own/out");
    let r = t.write("luci-app-own", "own/out").await;
    assert_eq!(r.status, 200, "{r:?}");
    let missing = r.audit_violation.expect("violation").suggested_acl_snippet;
    assert_eq!(missing, json!({ "file": { t.p("other/file"): ["write"] } }));
    assert_eq!(t.sent("write")[0]["path"], json!(t.p("other/file")));
}

/// R3-B3: the request for confirmation names the file that is written or
/// removed, whatever the caller called it.
#[tokio::test]
async fn round3_write_confirmation_names_the_real_file() {
    let t = Fixture::new(
        "r3-b3",
        allow_all,
        |_| json!({ "luci-app-files": { "write": { "file": { "/*": ["write"] } } } }),
    )
    .await;
    t.link("/etc", "conf");
    for (method, rel) in [
        ("write", "conf/luci-rs/x"),
        ("remove", "conf/luci-rs/x"),
        ("write", "conf/rc.common"),
    ] {
        let params = json!({"path": t.p(rel), "data": "x"});
        let real = format!("/etc/{}", rel.trim_start_matches("conf/"));
        // The shell compares the answers to equal requests.
        for _ in 0..2 {
            let r = t.rpc("luci-app-files", method, params.clone(), None).await;
            assert_eq!(r.status, 428, "{r:?}");
            assert_eq!(r.result, Some(json!({ "path": real })), "{method} {rel}");
        }
    }
    // The plain name of a file is named as well.
    let r = t
        .rpc(
            "luci-app-files",
            "write",
            json!({"path": "/etc//rc.common", "data": "x"}),
            None,
        )
        .await;
    assert_eq!(r.status, 428, "{r:?}");
    assert_eq!(r.result, Some(json!({ "path": "/etc/rc.common" })));
}

/// R3-B3: an approval covers the file the dialog named and no other.
#[tokio::test]
async fn round3_write_confirmation_is_bound_to_the_real_file() {
    let t = Fixture::new(
        "r3-b3-bound",
        allow_all,
        |_| json!({ "luci-app-files": { "write": { "file": { "/*": ["write"] } } } }),
    )
    .await;
    let params = json!({"path": t.p("accounts"), "data": "x"});
    t.link("/etc/passwd", "accounts");
    let first = t.rpc("luci-app-files", "write", params.clone(), None).await;
    assert_eq!(first.status, 428, "{first:?}");
    let id = first.confirm_id.unwrap();
    assert!(approve(&t.eng, &t.cookie, &t.csrf, &id).await);
    std::fs::remove_file(t.root.join("accounts")).unwrap();
    t.link("/etc/group", "accounts");
    let r = t
        .rpc("luci-app-files", "write", params.clone(), Some(id))
        .await;
    assert_eq!(r.status, 403, "{r:?}");
    assert!(t.sent("write").is_empty());

    // Nothing changed in between: the approved write goes to the named file.
    let r = t.rpc("luci-app-files", "write", params.clone(), None).await;
    let id = r.confirm_id.unwrap();
    assert!(approve(&t.eng, &t.cookie, &t.csrf, &id).await);
    let r = t.rpc("luci-app-files", "write", params, Some(id)).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(t.sent("write")[0]["path"], json!("/etc/group"));
}

/// R3-B5: a page that may not write a path is not told what is there.
#[tokio::test]
async fn round3_ungranted_writes_do_not_reveal_what_exists() {
    let t = Fixture::new("r3-b5-write", allow_all, |r| {
        json!({ "luci-app-none": { "read": { "uci": ["none"] } },
                "luci-app-own": { "write": { "file": { format!("{r}/closed/*"): ["write"] } } } })
    })
    .await;
    t.file("closed/file", "x");
    t.link("/nowhere/x", "closed/dangling");
    t.link("loop", "closed/loop");
    for rel in [
        "closed/file",
        "closed/absent",
        "closed/file/below/x",
        "closed/dangling",
        "closed/loop",
        "closed/loop/below",
        "absent/deep/x",
    ] {
        let r = t.write("luci-app-none", rel).await;
        assert_eq!(r.status, 403, "write {rel}: {r:?}");
        let r = t.remove("luci-app-none", rel).await;
        assert_eq!(r.status, 403, "remove {rel}: {r:?}");
    }
    // Who may write there is told that the path cannot be used.
    for rel in ["closed/file/below/x", "closed/dangling"] {
        let r = t.write("luci-app-own", rel).await;
        assert_eq!(r.status, 400, "{rel}: {r:?}");
    }
}

/// An upload replaces a regular file or creates one. A link, a directory or a
/// device is refused before anything is transferred or confirmed.
#[tokio::test]
async fn round3_upload_to_no_regular_file_is_refused_at_the_start() {
    let t = Fixture::new("r3-upload", allow_all, |r| {
        json!({ "luci-app-own": { "write": { "cgi-io": ["upload"],
            "file": { format!("{r}/own/*"): ["write"] } } } })
    })
    .await;
    t.file("own/file", "x");
    t.file("own/dir/file", "x");
    t.link("file", "own/link");
    t.link("/nowhere/x", "own/dangling");
    let begin = |app: &str, rel: &str| {
        t.eng.handle(BrokerRequest::UploadBegin {
            cookie: t.cookie.clone(),
            csrf: t.csrf.clone(),
            app_id: app.into(),
            dest_path: t.p(rel),
            mode: None,
            confirm_id: None,
        })
    };
    for rel in ["own/link", "own/dangling", "own/dir"] {
        let r = begin("luci-app-own", rel).await;
        assert_eq!(r.status, 400, "{rel}: {r:?}");
        // No word about it to a page that may not write there.
        let r = begin("luci-app-none", rel).await;
        assert_eq!(r.status, 403, "{rel}: {r:?}");
    }

    // What takes the place of the file during the transfer stays too.
    for rel in ["own/file", "own/new"] {
        let r = begin("luci-app-own", rel).await;
        assert_eq!(r.status, 200, "{rel}: {r:?}");
        let upload_id = r.result.unwrap()["upload_id"].as_str().unwrap().to_owned();
        let _ = std::fs::remove_file(t.root.join(rel));
        t.link("dir/file", rel);
        let r = t
            .eng
            .handle(BrokerRequest::UploadFinish {
                cookie: t.cookie.clone(),
                upload_id,
            })
            .await;
        assert_eq!(r.status, 400, "{rel}: {r:?}");
    }
    let kept = std::fs::read(t.root.join("own/dir/file")).unwrap();
    assert_eq!(kept, b"x");
}

/// R3-B9: the gateway takes no answer over 24 MiB. 16 MiB of output are three
/// times that when every byte is replaced by U+FFFD, and six times when every
/// byte is a control character.
#[tokio::test]
async fn round3_command_output_always_fits_the_answer() {
    const GATEWAY_LIMIT: usize = 24 * 1024 * 1024;
    let zeros = "head -c 16777216 /dev/zero";
    let ones = r#"sh -c 'head -c 16777216 /dev/zero | tr "\000" "\377"'"#;
    for (tag, tpl, cut) in [
        ("r3-out-nul", zeros, true),
        ("r3-out-ff", ones, true),
        ("r3-out-text", "echo ok", false),
    ] {
        let (eng, _, dir) = engine(tag, allow_all, tpl);
        let (cookie, csrf) = login(&eng).await;
        let r = run_command_confirmed(&eng, &cookie, &csrf, "cmd_fixed", "").await;
        assert_eq!(r.status, 200, "{tag}: {:?}", r.error);
        let size = serde_json::to_vec(&r).unwrap().len();
        assert!(size < GATEWAY_LIMIT, "{tag}: {size}");
        let result = r.result.unwrap();
        assert_eq!(result["exitcode"], json!(0), "{tag}");
        assert_eq!(result["truncated"] == json!(true), cut, "{tag}");
        assert!(result["stdout"].as_str().unwrap().len() > 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    // The output of a program that a page runs is complete: what does not fit
    // as text is sent as bytes.
    let (eng, _, dir) = engine("r3-out-cgi", allow_all, "true");
    let mut acls = AclSet::default();
    let acl = r#"{ "luci-app-demo": { "read": {
        "cgi-io": ["exec"], "file": { "/usr/bin/head": ["exec"] } } } }"#;
    acls.merge_file(AclSet::parse_str("luci-app-demo", acl).unwrap());
    let menu = MenuIndex::default();
    eng.reload_firewall(CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing))
        .await;
    let (cookie, csrf) = login(&eng).await;
    for (bytes, as_bytes) in [(16 * 1024 * 1024, true), (100, false)] {
        let r = eng
            .handle(BrokerRequest::CgiExec {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-demo".into(),
                command: "/usr/bin/head".into(),
                args: vec!["-c".into(), bytes.to_string(), "/dev/zero".into()],
                timeout_secs: Some(20),
                connection: None,
            })
            .await;
        assert_eq!(r.status, 200, "{bytes}: {:?}", r.error);
        let size = serde_json::to_vec(&r).unwrap().len();
        assert!(size < GATEWAY_LIMIT, "{bytes}: {size}");
        let result = r.result.unwrap();
        assert_eq!(result.get("stdout_b64").is_some(), as_bytes, "{bytes}");
        let (field, len) = if as_bytes {
            ("stdout_b64", usize::div_ceil(bytes, 3) * 4)
        } else {
            ("stdout", bytes)
        };
        assert_eq!(result[field].as_str().unwrap().len(), len);
    }
    let _ = std::fs::remove_dir_all(dir);
}

async fn login_from(eng: &BrokerEngine<FakeUbus>, ip: &str, password: &str) -> (u16, String) {
    let r = login_answer(eng, ip, password).await;
    let cookie = r.result.as_ref().and_then(|v| v["cookie"].as_str());
    (r.status, cookie.unwrap_or_default().to_owned())
}

async fn login_answer(eng: &BrokerEngine<FakeUbus>, ip: &str, password: &str) -> BrokerResponse {
    eng.handle(BrokerRequest::Login {
        username: "operator".into(),
        password: password.into(),
        client_ip: ip.into(),
        user_agent: "regression".into(),
    })
    .await
}

/// Five wrong passwords a minute from one host of the LAN kept everybody else
/// from logging in over IPv6.
#[tokio::test]
async fn round3_wrong_passwords_of_a_neighbour_do_not_lock_out_the_64() {
    let (eng, _, dir) = engine("r3-login64", allow_all, "true");
    for _ in 0..5 {
        assert_eq!(login_from(&eng, "2001:db8:1:2::bad", "x").await.0, 401);
    }
    assert_eq!(login_from(&eng, "2001:db8:1:2::bad", "pw").await.0, 429);
    assert_eq!(login_from(&eng, "2001:db8:1:2::10", "pw").await.0, 200);

    // With other addresses the host reaches the limit of the network. An
    // address that logged in before is not held to that one.
    for n in 0..15 {
        let ip = format!("2001:db8:1:2::1:{n:x}");
        assert_eq!(login_from(&eng, &ip, "x").await.0, 401, "{ip}");
    }
    assert_eq!(login_from(&eng, "2001:db8:1:2::2:1", "pw").await.0, 429);
    assert_eq!(login_from(&eng, "2001:db8:1:2::10", "pw").await.0, 200);
    assert_eq!(login_from(&eng, "2001:db8:1:3::1", "pw").await.0, 200);
    let _ = std::fs::remove_dir_all(dir);
}

/// R3-B9: log-ins of others (a script that logs in and out, say) do not make
/// the broker forget the administrator, who would then share the limit for
/// strangers while somebody guesses passwords.
#[tokio::test]
async fn round3_an_administrator_with_a_live_session_stays_known() {
    let (eng, _, dir) = engine("r3-known", allow_all, "true");
    let admin = "192.0.2.10";
    assert_eq!(login_from(&eng, admin, "pw").await.0, 200);
    for n in 0..300 {
        let ip = format!("10.0.{}.{}", n / 250, n % 250 + 1);
        let session = login_answer(&eng, &ip, "pw").await.result.expect("login");
        let text = |key: &str| session[key].as_str().unwrap().to_owned();
        let (cookie, csrf) = (text("cookie"), text("csrf"));
        let left = eng.handle(BrokerRequest::Logout { cookie, csrf }).await;
        assert!(left.ok, "{ip}: {left:?}");
    }
    for n in 0..40 {
        let ip = format!("198.51.100.{n}");
        assert_eq!(login_from(&eng, &ip, "x").await.0, 401, "{ip}");
    }
    assert_eq!(login_from(&eng, "203.0.113.1", "pw").await.0, 429);
    assert_eq!(login_from(&eng, admin, "pw").await.0, 200);
    let _ = std::fs::remove_dir_all(dir);
}

/// Round 4 (B1): every view may write into `/etc/luci-uploads`, and older
/// versions of rpcd create a file with the mode as it is in the call.
#[tokio::test]
async fn round4_file_write_makes_no_setuid_file_and_no_program_of_an_upload() {
    let t = Fixture::new("r4-mode", allow_all, |_| {
        json!({
            "luci-base": { "write": { "file": { "/etc/luci-uploads/*": ["write"] } } },
            "luci-app-files": { "write": { "file": { "/*": ["write"] } } },
        })
    })
    .await;
    t.link("/etc", "conf");
    let upload = "/etc/luci-uploads/luci-rs-test";
    let (elsewhere, linked) = (t.p("script.sh"), t.p("conf/luci-uploads/luci-rs-test"));
    // The type of a regular file in front, as `file.stat` reports the mode.
    let from_stat = 0o100_755;
    for (app, path, mode, sent) in [
        ("luci-app-any", upload, 0o4755, 0o644),
        ("luci-app-any", upload, 0o2755, 0o644),
        ("luci-app-any", upload, 0o755, 0o644),
        ("luci-app-any", upload, 0o600, 0o600),
        ("luci-app-files", &linked, 0o4755, 0o644),
        ("luci-app-files", "/etc//luci-uploads/x", 0o777, 0o666),
        ("luci-app-files", &elsewhere, 0o7755, 0o755),
        ("luci-app-files", &elsewhere, from_stat, 0o755),
        ("luci-app-files", &elsewhere, 0o600, 0o600),
        ("luci-app-files", &elsewhere, u32::MAX, 0o777),
    ] {
        let params = json!({ "path": path, "data": "x", "mode": mode });
        let r = t.rpc(app, "write", params, None).await;
        assert_eq!(r.status, 200, "{path} {mode:o}: {r:?}");
        let last = t.sent("write").pop().unwrap();
        assert_eq!(last["mode"], json!(sent), "{path} {mode:o}");
    }

    // No mode, as LuCI's rpc layer leaves it out, stays no mode.
    let count = t.sent("write").len();
    let null = json!({ "path": upload, "data": "x", "mode": null });
    assert_eq!(t.rpc("luci-app-any", "write", null, None).await.status, 200);
    assert_eq!(t.sent("write")[count]["mode"], Value::Null);
    // What rpcd would read as a number with every bit set, and what is none.
    for mode in [json!(-1), json!(i32::MIN), json!(493.5), json!("0755")] {
        for path in [upload, &elsewhere] {
            let params = json!({ "path": path, "data": "x", "mode": mode });
            let r = t.rpc("luci-app-files", "write", params, None).await;
            assert_eq!(r.status, 400, "{path} {mode}: {r:?}");
        }
    }
    assert_eq!(t.sent("write").len(), count + 1);

    // The operator confirms the call that rpcd then gets.
    let params = json!({ "path": "/etc/rc.local", "data": "x", "mode": 0o4755 });
    let write = |id| t.rpc("luci-app-files", "write", params.clone(), id);
    let id = write(None).await.confirm_id.expect("confirm_id");
    assert!(approve(&t.eng, &t.cookie, &t.csrf, &id).await);
    let r = write(Some(id)).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(t.sent("write").pop().unwrap()["mode"], json!(0o755));
}

/// Round 4: ubusd takes `rpc-sys*` for every object that begins like that, so
/// the name got past the checks that look for `rpc-sys`.
#[tokio::test]
async fn round4_an_object_name_is_no_pattern() {
    let nothing = |_: &str| json!({});
    let t = Fixture::in_mode(
        PolicyMode::AdminUnrestricted,
        "r4-pattern",
        allow_all,
        nothing,
    )
    .await;
    let call = |object: &str, method: &str, params: Value| {
        t.eng.handle(BrokerRequest::AppRpc {
            cookie: t.cookie.clone(),
            csrf: t.csrf.clone(),
            app_id: "luci-app-any".into(),
            object: object.into(),
            method: method.into(),
            params: obj(params),
            confirm_id: None,
        })
    };
    assert_eq!(call("rpc-sys", "factory", json!({})).await.status, 428);
    assert_eq!(call("session", "list", json!({})).await.status, 403);
    let before = t.calls.lock().unwrap().len();
    let write = json!({ "path": "/etc/passwd", "data": "x", "mode": 0o4755 });
    for (object, method, params) in [
        ("rpc-sys*", "factory", json!({})),
        ("session*", "list", json!({})),
        ("fil*", "write", write),
        ("*", "call", json!({})),
    ] {
        let r = call(object, method, params).await;
        assert_eq!(r.status, 400, "{object}: {r:?}");
    }
    assert_eq!(t.calls.lock().unwrap().len(), before);
}

/// "Save & Apply" of every page asks `luci-peeraddr` which interface the
/// browser comes in by. Neither its own grants nor the transport may stand in
/// the way, but the rights of the account and every other command line do.
/// The script is not on the machine of the tests: 404 is "let through".
#[tokio::test]
async fn every_page_may_ask_which_interface_the_browser_comes_in_by() {
    fn deny_exec(scope: &str, _: &str, function: &str) -> bool {
        (scope, function) != ("file", "exec")
    }
    const COMMAND: &str = "/usr/libexec/luci-peeraddr";
    if std::path::Path::new(COMMAND).exists() {
        return;
    }
    for (access, args, status) in [
        (allow_all as AccessFn, vec![], 404),
        (allow_all, vec!["x".to_owned()], 403),
        (deny_exec, vec![], 403),
    ] {
        let (eng, _, dir) = engine("peer-address", access, "true");
        let (cookie, csrf) = login(&eng).await;
        // The first has no ACL at all, so no grant for `cgi-io` either.
        for app_id in ["luci-app-without-acl", "luci-rs-shell", "luci-app-demo"] {
            let r = eng
                .handle(BrokerRequest::CgiExec {
                    cookie: cookie.clone(),
                    csrf: csrf.clone(),
                    app_id: app_id.into(),
                    command: COMMAND.into(),
                    args: args.clone(),
                    timeout_secs: Some(5),
                    connection: None,
                })
                .await;
            assert_eq!(r.status, status, "{app_id} {args:?}: {r:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// The session tells whether root has no password, as it is now, and nothing
/// else of the file.
#[tokio::test]
async fn the_session_tells_whether_root_has_no_password() {
    let (eng, _, dir) = engine("no-password", allow_all, "true");
    let shadow = dir.join("shadow");
    let eng = eng.with_shadow_file(&shadow);
    let (cookie, _) = login(&eng).await;
    for (text, empty) in [
        (None, false),
        (Some("root:::0:99999:7:::\n"), true),
        (Some("root:$1$salt$secrethash:1:0:99999:7:::\n"), false),
    ] {
        if let Some(text) = text {
            std::fs::write(&shadow, text).unwrap();
        }
        let request = BrokerRequest::SessionInfo {
            cookie: cookie.clone(),
            touch: false,
        };
        let r = eng.handle(request).await;
        assert!(r.ok, "{r:?}");
        assert!(!format!("{r:?}").contains("secrethash"));
        assert_eq!(r.result.unwrap()["root_password_empty"], empty, "{text:?}");
    }
    let unknown = BrokerRequest::SessionInfo {
        cookie: "00ff".into(),
        touch: false,
    };
    let r = eng.handle(unknown).await;
    assert_eq!(r.status, 401);
    assert!(!format!("{r:?}").contains("root_password_empty"));
    let _ = std::fs::remove_dir_all(dir);
}
