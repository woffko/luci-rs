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

/// HIGH-01: a grant on UCI `luci` alone must not authorize custom commands;
/// the `luci-app-commands` ACL group is required.
#[tokio::test]
async fn high01_commands_require_the_acl_group_not_uci_luci_write() {
    fn only_luci_write(scope: &str, object: &str, func: &str) -> bool {
        scope == "uci" && object == "luci" && func == "write"
    }
    let (eng, _, dir) = engine("h01-acl", only_luci_write, "echo ping");
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie,
            csrf,
            section_id: "cmd_ping".into(),
            extra_args: String::new(),
            shell_confirmed: true,
        })
        .await;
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

    let r = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            section_id: "cmd_ping".into(),
            extra_args: format!(
                "-c1 127.0.0.1; echo INJECTED-uid=$(id -u) | tee {} `id` && true > {}",
                proof.display(),
                proof.display()
            ),
            shell_confirmed: true,
        })
        .await;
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
    let r = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            section_id: "cmd_ping".into(),
            extra_args: r#"'a  b' "c d""#.into(),
            shell_confirmed: true,
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(
        r.result.unwrap()["stdout"].as_str().unwrap(),
        "ping a  b c d\n"
    );

    // Extra arguments stay rejected when the command does not allow them.
    let r = eng
        .handle(BrokerRequest::RunConfiguredCommand {
            cookie,
            csrf,
            section_id: "cmd_fixed".into(),
            extra_args: "x".into(),
            shell_confirmed: true,
        })
        .await;
    assert_eq!(r.status, 403, "{r:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// HIGH-01: a pipeline in the configured template is refused instead of being
/// passed to a shell.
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
            shell_confirmed: true,
        })
        .await;
    assert_eq!(r.status, 400, "{r:?}");
    let _ = std::fs::remove_dir_all(dir);
}
