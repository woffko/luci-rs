//! Applying, confirming and reverting staged UCI changes (audit HIGH-04).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::protocol::BrokerRequest;
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::client::{Phase, StatusError};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Calls = Arc<Mutex<Vec<(String, String, Map<String, Value>)>>>;

/// rpcd stand-in: `staged` configs have changes; `awaiting_confirm` mirrors
/// rpcd's `apply_sid`.
struct FakeRpcd {
    calls: Calls,
    staged: Mutex<Vec<String>>,
    awaiting_confirm: Mutex<bool>,
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

impl UbusTransport for FakeRpcd {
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
        let out: Result<Map<String, Value>, UbusError> = match (object, method) {
            ("session", "login") => Ok(if s("password") == "pw" {
                obj(json!({"ubus_rpc_session": "rpcd-sid"}))
            } else {
                Map::new()
            }),
            // Like the stock `luci-base` ACL: a session may call `uci apply`
            // over ubus, but not `revert` or `commit`.
            ("session", "access") => {
                let denied = s("scope") == "ubus"
                    && s("object") == "uci"
                    && matches!(s("function").as_str(), "revert" | "commit");
                Ok(obj(json!({ "access": !denied })))
            }
            ("uci", "changes") => {
                let mut changes = Map::new();
                for cfg in self.staged.lock().unwrap().iter() {
                    changes.insert(cfg.clone(), json!([["set", "s", "o", "v"]]));
                }
                Ok(obj(json!({ "changes": changes })))
            }
            ("uci", "revert") | ("uci", "commit") => {
                let cfg = s("config");
                self.staged.lock().unwrap().retain(|c| *c != cfg);
                Ok(Map::new())
            }
            ("uci", "apply") => {
                self.staged.lock().unwrap().clear();
                if args.get("rollback").and_then(Value::as_bool) == Some(true) {
                    *self.awaiting_confirm.lock().unwrap() = true;
                }
                Ok(Map::new())
            }
            ("uci", "confirm") => {
                let mut waiting = self.awaiting_confirm.lock().unwrap();
                if *waiting {
                    *waiting = false;
                    Ok(Map::new())
                } else {
                    // UBUS_STATUS_NO_DATA: nothing to confirm.
                    Err(UbusError::Status(StatusError {
                        code: 5,
                        phase: Phase::Invoke,
                        call: "uci.confirm".into(),
                    }))
                }
            }
            _ => Ok(Map::new()),
        };
        Box::pin(async move { out })
    }
}

const ACL: &str = r#"{
  "luci-app-demo":   { "write": { "uci": ["demo"] } },
  "luci-app-viewer": { "read":  { "uci": ["demo"] } }
}"#;

fn engine(tag: &str, staged: &[&str]) -> (BrokerEngine<FakeRpcd>, Calls) {
    let calls: Calls = Arc::new(Mutex::new(Vec::new()));
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-demo", ACL).expect("acl"));
    let mut menu = MenuIndex::default();
    for (app, route) in [
        ("luci-app-demo", "admin/services/demo"),
        ("luci-app-viewer", "admin/services/viewer"),
    ] {
        let spec = format!(
            r#"{{ "{route}": {{ "title": "T",
                  "action": {{ "type": "view", "path": "demo/overview" }},
                  "depends": {{ "acl": ["{app}"] }} }} }}"#
        );
        for e in MenuIndex::parse_str(app, &spec).expect("menu") {
            menu.insert(e);
        }
    }
    let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
    let dir = std::env::temp_dir().join(format!("luci-rs-uci-apply-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("staging")).expect("mkdir");
    let eng = BrokerEngine::new(
        FakeRpcd {
            calls: Arc::clone(&calls),
            staged: Mutex::new(staged.iter().map(|s| (*s).to_owned()).collect()),
            awaiting_confirm: Mutex::new(false),
        },
        fw,
        dir.join("staging"),
        None,
    );
    (eng, calls)
}

async fn login(eng: &BrokerEngine<FakeRpcd>) -> (String, String) {
    let r = eng
        .handle(BrokerRequest::Login {
            username: "operator".into(),
            password: "pw".into(),
            client_ip: "192.0.2.10".into(),
            user_agent: "test".into(),
        })
        .await;
    assert!(r.ok, "{r:?}");
    let res = r.result.unwrap();
    (
        res["cookie"].as_str().unwrap().to_owned(),
        res["csrf"].as_str().unwrap().to_owned(),
    )
}

fn uci_calls(calls: &Calls) -> Vec<(String, Map<String, Value>)> {
    calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(o, m, _)| o == "uci" && m != "changes")
        .map(|(_, m, a)| (m.clone(), a.clone()))
        .collect()
}

#[tokio::test]
async fn apply_with_rollback_is_confirmed_by_a_second_request() {
    let (eng, calls) = engine("rollback", &["demo", "network"]);
    let (cookie, csrf) = login(&eng).await;

    let r = eng
        .handle(BrokerRequest::UciApply {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: "luci-rs-shell".into(),
            rollback: true,
        })
        .await;
    assert!(r.ok, "{r:?}");
    let res = r.result.unwrap();
    assert_eq!(res["applied"], json!(true));
    assert_eq!(res["rollback"], json!(true));
    assert_eq!(res["rollback_secs"], json!(90));

    // rpcd got one apply with rollback and a timeout, and no commit.
    let seen = uci_calls(&calls);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, "apply");
    assert_eq!(seen[0].1["rollback"], json!(true));
    assert_eq!(seen[0].1["timeout"], json!(90));
    assert_eq!(seen[0].1["ubus_rpc_session"], json!("rpcd-sid"));

    let r = eng
        .handle(BrokerRequest::UciConfirm {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["confirmed"], json!(true));

    // A second confirm finds nothing waiting: not an error, but not confirmed.
    let r = eng.handle(BrokerRequest::UciConfirm { cookie, csrf }).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["confirmed"], json!(false));
}

#[tokio::test]
async fn unchecked_apply_commits_every_config_first() {
    let (eng, calls) = engine("unchecked", &["demo", "network"]);
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::UciApply {
            cookie,
            csrf,
            app_id: "luci-rs-shell".into(),
            rollback: false,
        })
        .await;
    assert!(r.ok, "{r:?}");
    let seen = uci_calls(&calls);
    let methods: Vec<&str> = seen.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(methods, ["commit", "commit", "apply"]);
    assert_eq!(seen[0].1["config"], json!("demo"));
    assert_eq!(seen[1].1["config"], json!("network"));
    assert_eq!(seen[2].1["rollback"], json!(false));
    assert!(!seen[2].1.contains_key("timeout"));
}

#[tokio::test]
async fn apply_without_changes_does_not_call_rpcd_apply() {
    let (eng, calls) = engine("empty", &[]);
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::UciApply {
            cookie,
            csrf,
            app_id: "luci-rs-shell".into(),
            rollback: true,
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["applied"], json!(false));
    assert!(uci_calls(&calls).is_empty());
}

#[tokio::test]
async fn revert_names_every_config() {
    let (eng, calls) = engine("revert", &["demo", "network"]);
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::UciRevert {
            cookie,
            csrf,
            app_id: "luci-rs-shell".into(),
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["reverted"], json!(["demo", "network"]));
    let seen = uci_calls(&calls);
    assert_eq!(seen.len(), 2);
    for (i, cfg) in ["demo", "network"].iter().enumerate() {
        assert_eq!(seen[i].0, "revert");
        assert_eq!(seen[i].1["config"], json!(cfg));
    }
}

#[tokio::test]
async fn an_app_without_a_uci_write_grant_cannot_apply_or_revert() {
    let (eng, calls) = engine("viewer", &["demo"]);
    let (cookie, csrf) = login(&eng).await;
    for req in [
        BrokerRequest::UciApply {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: "luci-app-viewer".into(),
            rollback: true,
        },
        BrokerRequest::UciRevert {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            app_id: "luci-app-viewer".into(),
        },
    ] {
        let r = eng.handle(req).await;
        assert_eq!(r.status, 403, "{r:?}");
    }
    assert!(uci_calls(&calls).is_empty());

    // An app that may write a config may apply.
    let r = eng
        .handle(BrokerRequest::UciApply {
            cookie,
            csrf,
            app_id: "luci-app-demo".into(),
            rollback: true,
        })
        .await;
    assert!(r.ok, "{r:?}");
}

#[tokio::test]
async fn apply_needs_the_csrf_token() {
    let (eng, calls) = engine("csrf", &["demo"]);
    let (cookie, _) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::UciApply {
            cookie,
            csrf: "wrong".into(),
            app_id: "luci-rs-shell".into(),
            rollback: true,
        })
        .await;
    assert_eq!(r.status, 403, "{r:?}");
    assert!(uci_calls(&calls).is_empty());
}
