//! Regression tests for the findings of the 2026-12 security audit
//! (`docs/AUDIT_REPORT.md`). Each test asserts the fixed behaviour.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::protocol::BrokerRequest;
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

    // 8. Logout drops the session's pending confirmations.
    let pending = eng.handle(rpc("reboot", json!({}), None)).await;
    let id = pending.confirm_id.expect("confirm_id");
    assert!(approve(&eng, &cookie, &csrf, &id).await);
    eng.handle(BrokerRequest::Logout {
        cookie: cookie.clone(),
    })
    .await;
    assert_eq!(
        eng.handle(rpc("reboot", json!({}), Some(id))).await.status,
        401
    );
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
        fn restore_mode(&self, _mode: ServerMode) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.log.lock().unwrap().push("uci restore".into());
            })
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
    let (eng, _, dir) = engine("l10", allow_all, "true");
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
        })
        .await;
    assert_eq!(missing.status, 404, "{missing:?}");
    let _ = std::fs::remove_dir_all(dir);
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
