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
