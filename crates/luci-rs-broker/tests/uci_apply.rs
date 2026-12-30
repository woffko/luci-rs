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
/// rpcd's `apply_sid`. Every log-in gets the session that applies, as while
/// an apply waits: for the account "in-luci" one that stock LuCI made.
struct FakeRpcd {
    calls: Calls,
    staged: Mutex<Vec<String>>,
    awaiting_confirm: Mutex<bool>,
    /// What an apply that waits has taken over.
    snapshot: Mutex<Vec<String>>,
    /// No block is left on the flash: a file that is written ends up empty.
    full: bool,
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
            ("session", "login") => Ok(match (s("password").as_str(), s("username").as_str()) {
                ("pw", "in-luci") => obj(json!({"ubus_rpc_session": "of-luci", "timeout": 3600})),
                ("pw", _) => {
                    obj(json!({"ubus_rpc_session": "rpcd-sid", "timeout": args["timeout"]}))
                }
                _ => Map::new(),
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
                    let ops = if cfg == "luci" {
                        json!([["set", "main", "lang", "de"]])
                    } else {
                        json!([["set", "s", "o", "v"]])
                    };
                    changes.insert(cfg.clone(), ops);
                }
                Ok(obj(json!({ "changes": changes })))
            }
            ("uci", "revert") | ("uci", "commit") => {
                let cfg = s("config");
                self.staged.lock().unwrap().retain(|c| *c != cfg);
                Ok(Map::new())
            }
            // The changes are gone from the session, whatever is in the file.
            ("uci", "apply") => {
                let mut staged = self.staged.lock().unwrap();
                *self.snapshot.lock().unwrap() = std::mem::take(&mut *staged);
                if args.get("rollback").and_then(Value::as_bool) == Some(true) {
                    *self.awaiting_confirm.lock().unwrap() = true;
                }
                Ok(Map::new())
            }
            ("uci", "rollback") => {
                *self.awaiting_confirm.lock().unwrap() = false;
                *self.staged.lock().unwrap() = self.snapshot.lock().unwrap().drain(..).collect();
                Ok(Map::new())
            }
            // A section without a name gets one from its place and contents,
            // so the name changes when the changes are written.
            ("uci", "get") => {
                let cfg = s("config");
                let staged = self.staged.lock().unwrap().contains(&cfg);
                let written = self.snapshot.lock().unwrap().contains(&cfg);
                Ok(obj(match (staged, written) {
                    (false, true) if self.full => json!({ "values": {} }),
                    (false, false) => json!({ "values": {
                        "s": { ".name": "s", ".anonymous": false, ".index": 0, "o": "old" },
                    }}),
                    _ => {
                        let new = if staged { "cfg02a1b2" } else { "cfg02c3d4" };
                        json!({ "values": {
                            new: { ".name": new, ".anonymous": true, ".index": 1, "p": "1" },
                            "s": { ".name": "s", ".anonymous": false, ".index": 0, "o": "v" },
                        }})
                    }
                }))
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
  "luci-app-viewer": { "read":  { "uci": ["demo"] } },
  "luci-mod-status-index": { "write": { "uci": ["dhcp"] } }
}"#;

fn engine(tag: &str, staged: &[&str]) -> (BrokerEngine<FakeRpcd>, Calls) {
    engine_with(tag, staged, false)
}

fn engine_with(tag: &str, staged: &[&str], full: bool) -> (BrokerEngine<FakeRpcd>, Calls) {
    let calls: Calls = Arc::new(Mutex::new(Vec::new()));
    let mut acls = AclSet::default();
    acls.merge_file(AclSet::parse_str("luci-app-demo", ACL).expect("acl"));
    let mut menu = MenuIndex::default();
    for (app, route) in [
        ("luci-app-demo", "admin/services/demo"),
        ("luci-app-viewer", "admin/services/viewer"),
        ("luci-mod-status-index", "admin/status/overview"),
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
            snapshot: Mutex::new(Vec::new()),
            full,
        },
        fw,
        dir.join("staging"),
        None,
    );
    (eng, calls)
}

async fn login(eng: &BrokerEngine<FakeRpcd>) -> (String, String) {
    login_as(eng, "operator").await
}

async fn login_as(eng: &BrokerEngine<FakeRpcd>, user: &str) -> (String, String) {
    let r = eng
        .handle(BrokerRequest::Login {
            username: user.into(),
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
        .filter(|(o, m, _)| o == "uci" && m != "changes" && m != "get")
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
    assert_eq!(res["language_staged"], false);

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

async fn waiting_secs<T: UbusTransport>(eng: &BrokerEngine<T>, cookie: &str) -> u64 {
    let r = eng
        .handle(BrokerRequest::SessionInfo {
            cookie: cookie.to_owned(),
            touch: true,
        })
        .await;
    r.result.unwrap()["apply_waiting_secs"].as_u64().unwrap()
}

/// The device got another address: the operator signs in there, and that
/// session has to know that the apply of the first one waits.
#[tokio::test]
async fn a_second_log_in_learns_of_the_apply_that_waits() {
    let (eng, _calls) = engine("second-login", &["network"]);
    let (first, csrf) = login(&eng).await;
    assert_eq!(waiting_secs(&eng, &first).await, 0);
    let apply = |rollback| BrokerRequest::UciApply {
        cookie: first.clone(),
        csrf: csrf.clone(),
        app_id: "luci-rs-shell".into(),
        rollback,
    };
    assert!(eng.handle(apply(true)).await.ok);
    let (second, second_csrf) = login(&eng).await;
    for cookie in [&first, &second] {
        let left = waiting_secs(&eng, cookie).await;
        assert!((80..=90).contains(&left), "{left}");
    }
    // Nothing is staged now: that apply changes nothing about the first one.
    assert!(eng.handle(apply(true)).await.ok);
    assert!(waiting_secs(&eng, &second).await > 0);
    let r = eng
        .handle(BrokerRequest::UciConfirm {
            cookie: second.clone(),
            csrf: second_csrf,
        })
        .await;
    assert_eq!(r.result.unwrap()["confirmed"], json!(true));
    for cookie in [&first, &second] {
        assert_eq!(waiting_secs(&eng, cookie).await, 0);
    }
}

#[tokio::test]
async fn an_unchecked_apply_is_confirmed_by_the_broker() {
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
    assert_eq!(r.result.unwrap()["applied"], json!(true));
    let seen = uci_calls(&calls);
    let methods: Vec<&str> = seen.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(methods, ["apply", "confirm"]);
    assert_eq!(seen[1].1, obj(json!({ "ubus_rpc_session": "rpcd-sid" })));
}

/// rpcd says "done" also when the flash is full, and has given the staged
/// changes up by then.
#[tokio::test]
async fn changes_that_were_not_written_are_not_reported_as_applied() {
    for rollback in [false, true] {
        let (eng, calls) = engine_with("full", &["demo", "network"], true);
        let (cookie, csrf) = login(&eng).await;
        let apply = || {
            eng.handle(BrokerRequest::UciApply {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-rs-shell".into(),
                rollback,
            })
        };
        let r = apply().await;
        assert_eq!((r.ok, r.status), (false, 507), "{r:?}");
        let why = r.error.unwrap();
        assert!(why.contains("demo") && why.contains("put back"), "{why}");
        let methods =
            |calls| -> Vec<String> { uci_calls(calls).into_iter().map(|(m, _)| m).collect() };
        assert_eq!(methods(&calls), ["apply", "rollback"]);
        // The changes are still staged: the operator can make room and go on.
        assert_eq!(apply().await.status, 507);
        assert_eq!(methods(&calls), ["apply", "rollback", "apply", "rollback"]);
    }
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

/// R3-B6: the Dashboard writes one option of another package's config, the
/// answer of the upgrade card, and nothing else of it.
#[tokio::test]
async fn round3_dashboard_stages_only_the_answer_of_the_upgrade_question() {
    let (eng, calls) = engine("upgrade-answer", &[]);
    let (cookie, csrf) = login(&eng).await;
    let call = |app: &str, method: &str, params: Value| BrokerRequest::AppRpc {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
        app_id: app.into(),
        object: "uci".into(),
        method: method.into(),
        params: obj(params),
        confirm_id: None,
    };
    let dashboard = "luci-mod-status-index";
    let client = |values: Value| json!({ "config": "attendedsysupgrade", "section": "client", "values": values });

    for answer in [json!(true), json!(false), json!("1")] {
        let params = client(json!({ "login_check_for_upgrades": answer }));
        let r = eng.handle(call(dashboard, "set", params)).await;
        assert!(r.ok, "{answer}: {r:?}");
        assert!(r.audit_violation.is_none());
    }
    let seen = uci_calls(&calls);
    assert_eq!(seen.len(), 3);
    assert_eq!(
        seen[0].1["values"],
        json!({ "login_check_for_upgrades": true })
    );

    let yes = json!({ "login_check_for_upgrades": true });
    let other_server = json!({ "url": "https://sysupgrade.example.com" });
    for (app, method, params) in [
        (
            dashboard,
            "set",
            client(json!({ "login_check_for_upgrades": true, "url": "x" })),
        ),
        (
            dashboard,
            "set",
            client(json!({ "login_check_for_upgrades": ["1"] })),
        ),
        (
            dashboard,
            "set",
            json!({ "config": "attendedsysupgrade", "section": "server", "values": other_server }),
        ),
        (
            dashboard,
            "set",
            json!({ "config": "attendedsysupgrade", "section": "client", "type": "server",
                    "values": yes }),
        ),
        (
            dashboard,
            "add",
            json!({ "config": "attendedsysupgrade", "type": "server", "values": other_server }),
        ),
        (
            dashboard,
            "delete",
            json!({ "config": "attendedsysupgrade", "section": "server" }),
        ),
        (
            dashboard,
            "rename",
            json!({ "config": "attendedsysupgrade", "section": "client", "name": "x" }),
        ),
        (
            dashboard,
            "order",
            json!({ "config": "attendedsysupgrade", "sections": ["client"] }),
        ),
        (
            dashboard,
            "commit",
            json!({ "config": "attendedsysupgrade" }),
        ),
        ("luci-app-demo", "set", client(yes.clone())),
    ] {
        let r = eng.handle(call(app, method, params.clone())).await;
        assert_eq!(r.status, 403, "{app} {method} {params}: {r:?}");
        assert!(r.audit_violation.is_some());
    }
    assert_eq!(uci_calls(&calls).len(), 3);
}

/// The staged answer is applied from the Dashboard like its own changes.
#[tokio::test]
async fn round3_dashboard_can_apply_the_staged_answer() {
    let (eng, _) = engine("upgrade-apply", &["attendedsysupgrade"]);
    let (cookie, csrf) = login(&eng).await;
    let r = eng
        .handle(BrokerRequest::UciApply {
            cookie,
            csrf,
            app_id: "luci-mod-status-index".into(),
            rollback: true,
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["applied"], json!(true));
}

#[tokio::test]
async fn apply_reports_a_language_write_in_the_staged_session() {
    let (eng, _) = engine("language", &["luci"]);
    let (cookie, csrf) = login(&eng).await;
    let reply = eng
        .handle(BrokerRequest::UciApply {
            cookie,
            csrf,
            app_id: "luci-rs-shell".into(),
            rollback: true,
        })
        .await;
    assert_eq!(reply.result.unwrap()["language_staged"], true);
}

/// Round 4 (B4): while an apply waits for its confirmation, rpcd gives the
/// session that applied to every log-in of the account. The first of them to
/// leave took it from the others.
#[tokio::test]
async fn round4_an_rpcd_session_in_use_is_not_destroyed() {
    let (eng, calls) = engine("shared", &["demo"]);
    let destroyed = || -> Vec<Value> {
        let calls = calls.lock().unwrap();
        let destroy = calls.iter().filter(|(_, method, _)| method == "destroy");
        destroy.map(|c| c.2["ubus_rpc_session"].clone()).collect()
    };
    let logout = |(cookie, csrf): (String, String)| {
        let eng = &eng;
        async move { assert!(eng.handle(BrokerRequest::Logout { cookie, csrf }).await.ok) }
    };

    let (cookie, csrf) = login(&eng).await;
    let apply = BrokerRequest::UciApply {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
        app_id: "luci-rs-shell".into(),
        rollback: true,
    };
    assert!(eng.handle(apply).await.ok);
    // From the new address, say. One leaves and one is thrown out.
    logout(login(&eng).await).await;
    let (other, _) = login(&eng).await;
    let info = BrokerRequest::SessionInfo {
        cookie: other,
        touch: false,
    };
    let other = eng.handle(info).await.result.unwrap();
    let revoke = BrokerRequest::RevokeSession {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
        mgmt_id: other["mgmt_id"].as_str().unwrap().into(),
    };
    assert!(eng.handle(revoke).await.ok);
    assert!(destroyed().is_empty(), "{:?}", destroyed());
    let confirm = BrokerRequest::UciConfirm {
        cookie: cookie.clone(),
        csrf: csrf.clone(),
    };
    let confirmed = eng.handle(confirm).await;
    assert_eq!(confirmed.result.unwrap()["confirmed"], true);

    // Whoever leaves last takes it along, not only the one it was made for.
    let last = login(&eng).await;
    logout((cookie, csrf)).await;
    assert!(destroyed().is_empty(), "{:?}", destroyed());
    logout(last).await;
    assert_eq!(destroyed(), ["rpcd-sid"]);

    // The one of stock LuCI is never ours to destroy.
    let guests = [
        login_as(&eng, "in-luci").await,
        login_as(&eng, "in-luci").await,
    ];
    for guest in guests {
        logout(guest).await;
    }
    assert_eq!(destroyed(), ["rpcd-sid"]);
}
