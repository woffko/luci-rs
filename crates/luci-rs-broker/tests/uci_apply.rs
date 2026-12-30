//! Applying, confirming and reverting staged UCI changes (audit HIGH-04).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::client::{Phase, StatusError};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FORGOTTEN: u64 = 77;
type Staged = Arc<Mutex<Vec<String>>>;
type Calls = Arc<Mutex<Vec<(String, String, Map<String, Value>)>>>;

/// rpcd stand-in: `staged` configs have changes; `awaiting_confirm` mirrors
/// rpcd's `apply_sid`. Every log-in gets the session that applies, as while
/// an apply waits: for the account "in-luci" one that stock LuCI made.
struct FakeRpcd {
    calls: Calls,
    staged: Staged,
    awaiting_confirm: Mutex<bool>,
    /// What an apply that waits has taken over.
    snapshot: Mutex<Vec<String>>,
    /// No block is left on the flash: a file that is written ends up empty.
    full: bool,
    /// The method of `uci` that gets no answer in time. rpcd does its work all
    /// the same, but for a rollback, which is not reached.
    silent: Option<&'static str>,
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
                ("pw-before", _) => {
                    obj(json!({"ubus_rpc_session": "older-sid", "timeout": args["timeout"]}))
                }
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
                // Without any time the timer is over at once.
                if args["timeout"] == json!(0) {
                    *staged = self.snapshot.lock().unwrap().clone();
                } else if args["timeout"] == json!(FORGOTTEN) {
                    // rpcd is loaded again right away and knows no timer.
                } else if args.get("rollback").and_then(Value::as_bool) == Some(true) {
                    *self.awaiting_confirm.lock().unwrap() = true;
                }
                Ok(Map::new())
            }
            ("uci", "rollback") if self.silent == Some("rollback") => Err(UbusError::Timeout),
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
                if *waiting && s("ubus_rpc_session") == "older-sid" {
                    // Not the session that applied: UBUS_STATUS_PERMISSION_DENIED.
                    Err(UbusError::Status(StatusError {
                        code: 6,
                        phase: Phase::Invoke,
                        call: "uci.confirm".into(),
                    }))
                } else if *waiting {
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
        let out = match self.silent {
            Some(silent) if object == "uci" && silent == method => Err(UbusError::Timeout),
            _ => out,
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
    engine_with(tag, staged, false, None)
}

fn engine_with(
    tag: &str,
    staged: &[&str],
    full: bool,
    silent: Option<&'static str>,
) -> (BrokerEngine<FakeRpcd>, Calls) {
    let staged = staged.iter().map(|s| (*s).to_owned()).collect();
    engine_on(tag, Arc::new(Mutex::new(staged)), full, silent)
}

/// The test can stage more later.
fn engine_on(
    tag: &str,
    staged: Staged,
    full: bool,
    silent: Option<&'static str>,
) -> (BrokerEngine<FakeRpcd>, Calls) {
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
            staged,
            awaiting_confirm: Mutex::new(false),
            snapshot: Mutex::new(Vec::new()),
            full,
            silent,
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
    login_with(eng, user, "pw").await
}

async fn login_with(eng: &BrokerEngine<FakeRpcd>, user: &str, password: &str) -> (String, String) {
    let r = eng
        .handle(BrokerRequest::Login {
            username: user.into(),
            password: password.into(),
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
            apply_id: None,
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
            apply_id: None,
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["confirmed"], json!(true));

    // A second confirm finds nothing waiting: not an error, but not confirmed.
    let r = eng
        .handle(BrokerRequest::UciConfirm {
            cookie,
            csrf,
            apply_id: None,
        })
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["confirmed"], json!(false));
}

/// `apply_waiting` of the session: the id and the seconds.
async fn waiting<T: UbusTransport>(eng: &BrokerEngine<T>, cookie: &str) -> Option<(String, u64)> {
    let r = eng
        .handle(BrokerRequest::SessionInfo {
            cookie: cookie.to_owned(),
            touch: true,
        })
        .await;
    let waits = r.result.unwrap()["apply_waiting"].clone();
    let id = waits["id"].as_str()?.to_owned();
    Some((id, waits["secs"].as_u64().unwrap()))
}

type Who = (String, String);

async fn apply_as<T: UbusTransport>(eng: &BrokerEngine<T>, who: &Who, id: &str) -> BrokerResponse {
    eng.handle(BrokerRequest::UciApply {
        cookie: who.0.clone(),
        csrf: who.1.clone(),
        app_id: "luci-rs-shell".into(),
        rollback: true,
        apply_id: Some(id.into()),
    })
    .await
}

/// What a shell learns when it confirms the apply `id`.
async fn confirm_as<T: UbusTransport>(eng: &BrokerEngine<T>, who: &Who, id: &str) -> Value {
    let r = eng
        .handle(BrokerRequest::UciConfirm {
            cookie: who.0.clone(),
            csrf: who.1.clone(),
            apply_id: Some(id.into()),
        })
        .await;
    assert!(r.ok, "{r:?}");
    r.result.unwrap()
}

const FIRST: &str = "00000000000000000000000000000001";
const SECOND: &str = "00000000000000000000000000000002";

/// The device got another address: the operator signs in there, and that
/// session has to know that the apply of the first one waits.
#[tokio::test]
async fn a_second_log_in_learns_of_the_apply_that_waits() {
    let (eng, _calls) = engine("second-login", &["network"]);
    let first = login(&eng).await;
    assert_eq!(waiting(&eng, &first.0).await, None);
    let r = apply_as(&eng, &first, FIRST).await;
    assert_eq!(r.result.unwrap()["apply_id"], json!(FIRST));
    let second = login(&eng).await;
    for who in [&first, &second] {
        let (id, left) = waiting(&eng, &who.0).await.unwrap();
        assert_eq!(id, FIRST);
        assert!((80..=90).contains(&left), "{left}");
    }
    // Nothing is staged now: that apply changes nothing about the first one.
    assert!(apply_as(&eng, &first, SECOND).await.ok);
    assert_eq!(waiting(&eng, &second.0).await.unwrap().0, FIRST);
    // Whoever comes later learns that it was confirmed, whoever did it.
    for who in [&second, &first, &second] {
        let said = confirm_as(&eng, who, FIRST).await;
        assert_eq!(said, json!({ "confirmed": true }));
        assert_eq!(waiting(&eng, &who.0).await, None);
    }
}

/// The operator was signed in under another name of the device before the
/// address was changed: no log-in comes there, and rpcd knows two sessions.
#[tokio::test]
async fn an_older_session_of_the_account_confirms_too() {
    let (eng, calls) = engine("older-session", &["network"]);
    let older = login_with(&eng, "operator", "pw-before").await;
    let stranger = login_with(&eng, "in-luci", "pw").await;
    let who = login(&eng).await;
    assert!(apply_as(&eng, &who, FIRST).await.ok);
    assert_eq!(waiting(&eng, &older.0).await.unwrap().0, FIRST);
    assert_eq!(waiting(&eng, &stranger.0).await, None, "another account");
    let said = confirm_as(&eng, &stranger, FIRST).await;
    assert_eq!(said, json!({ "confirmed": false, "outcome": "unknown" }));
    let said = confirm_as(&eng, &older, FIRST).await;
    assert_eq!(said, json!({ "confirmed": true }));
    let seen = uci_calls(&calls);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].1["ubus_rpc_session"], json!("rpcd-sid"));
}

/// A tab at the old address asks on. When it reaches the device again another
/// apply may wait: that one must keep its rollback.
#[tokio::test]
async fn an_apply_is_confirmed_by_its_own_id_only() {
    let staged = Staged::default();
    let (eng, calls) = engine_on("own-id", Arc::clone(&staged), false, None);
    staged.lock().unwrap().push("network".into());
    let who = login(&eng).await;
    assert!(apply_as(&eng, &who, FIRST).await.ok);
    confirm_as(&eng, &who, FIRST).await;
    staged.lock().unwrap().push("network".into());
    assert!(apply_as(&eng, &who, SECOND).await.ok);
    let before = uci_calls(&calls).len();
    let said = confirm_as(&eng, &who, FIRST).await;
    assert_eq!(said, json!({ "confirmed": true }), "it was, at that time");
    let said = confirm_as(&eng, &who, "00000000000000000000000000000003").await;
    assert_eq!(said, json!({ "confirmed": false, "outcome": "unknown" }));
    assert_eq!(uci_calls(&calls).len(), before, "rpcd heard nothing of it");
    assert_eq!(waiting(&eng, &who.0).await.unwrap().0, SECOND);
    let r = apply_as(&eng, &who, "../no id").await;
    assert_eq!(r.status, 400, "{r:?}");
}

/// rpcd has put the previous configuration back.
#[tokio::test]
async fn a_shell_learns_that_the_time_was_over() {
    let (eng, _calls) = engine("time-over", &["network"]);
    let eng = eng.with_rollback_secs(0);
    let older = login_with(&eng, "operator", "pw-before").await;
    let who = login(&eng).await;
    for id in [FIRST, SECOND] {
        assert!(apply_as(&eng, &who, id).await.ok);
        for (who, own) in [(&who, true), (&older, false)] {
            assert_eq!(waiting(&eng, &who.0).await, None);
            let said = confirm_as(&eng, who, id).await;
            let restored = json!({ "confirmed": false, "outcome": "restored", "own": own });
            assert_eq!(said, restored);
        }
    }
    let said = confirm_as(&eng, &who, FIRST).await;
    assert_eq!(said["outcome"], json!("restored"), "also after another one");
}

/// Nothing waits long before the time is over: the changes stay in force.
#[tokio::test]
async fn an_apply_whose_timer_was_forgotten_counts_as_confirmed() {
    let (eng, _calls) = engine("forgotten", &["network"]);
    let eng = eng.with_rollback_secs(FORGOTTEN);
    let who = login(&eng).await;
    assert!(apply_as(&eng, &who, FIRST).await.ok);
    assert_eq!(
        confirm_as(&eng, &who, FIRST).await,
        json!({ "confirmed": true })
    );
}

/// The answer of rpcd is lost, its timer runs: a new log-in has to know.
#[tokio::test]
async fn an_apply_without_an_answer_waits_as_well() {
    for (secs, said) in [
        (90, json!({ "confirmed": true })),
        // rpcd knows nothing of it: it may never have come about.
        (0, json!({ "confirmed": false, "outcome": "unknown" })),
    ] {
        let (eng, _calls) = engine_with("silent-apply", &["network"], false, Some("apply"));
        let eng = eng.with_rollback_secs(secs);
        let who = login(&eng).await;
        let r = apply_as(&eng, &who, FIRST).await;
        assert_eq!(r.status, 504, "{r:?}");
        let second = login(&eng).await;
        assert_eq!(waiting(&eng, &second.0).await.is_some(), secs > 0);
        assert_eq!(confirm_as(&eng, &second, FIRST).await, said);
    }
}

/// The files are damaged and only the timer of rpcd can repair them. Nobody
/// may confirm that, neither a shell that starts now nor the one that applied.
#[tokio::test]
async fn changes_that_were_not_written_wait_for_no_confirmation() {
    for silent in [None, Some("rollback")] {
        let (eng, calls) = engine_with("full-silent", &["network"], true, silent);
        let who = login(&eng).await;
        let r = apply_as(&eng, &who, FIRST).await;
        assert_eq!(r.status, 507, "{r:?}");
        assert_eq!(waiting(&eng, &who.0).await, None, "{silent:?}");
        let said = confirm_as(&eng, &who, FIRST).await;
        assert_eq!(said, json!({ "confirmed": false, "outcome": "unknown" }));
        assert!(uci_calls(&calls).iter().all(|(m, _)| m != "confirm"));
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
            apply_id: None,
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
        let (eng, calls) = engine_with("full", &["demo", "network"], true, None);
        let (cookie, csrf) = login(&eng).await;
        let apply = || {
            eng.handle(BrokerRequest::UciApply {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-rs-shell".into(),
                rollback,
                apply_id: None,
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
            apply_id: None,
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
            apply_id: None,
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
            apply_id: None,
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
            apply_id: None,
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
            apply_id: None,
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
            apply_id: None,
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
        apply_id: None,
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
        apply_id: None,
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
