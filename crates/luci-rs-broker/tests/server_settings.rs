//! The requests that change `luci-rs.main` (listener, mode, certificate),
//! against a small model of rpcd's staged and stored settings.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::cutover::{CutoverHost, CutoverTimings, PortOwner, ServerMode};
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::client::{Phase, StatusError};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Semaphore;

const NOT_FOUND: i32 = 4;
const PERMISSION_DENIED: i32 = 6;

/// rpcd, as far as these requests need it.
#[derive(Debug, Default)]
struct Rpcd {
    /// Options of `luci-rs.main` in the config file.
    stored: Map<String, Value>,
    /// Changes of them in the session; `None` removes the option.
    staged: BTreeMap<String, Option<Value>>,
    /// Other configs with staged changes.
    staged_elsewhere: Vec<&'static str>,
    /// `uci` methods that end with this ubus status.
    fail: HashMap<&'static str, i32>,
    /// ACL questions (`scope:object:function`) that are answered with no.
    denied: Vec<&'static str>,
    /// How long a commit takes. rpcd finishes it also when nobody waits.
    commit_takes: Duration,
    /// Answer of procd's `service list`.
    services: Value,
    calls: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct FakeRpcd(Arc<Mutex<Rpcd>>);

impl FakeRpcd {
    fn state(&self) -> MutexGuard<'_, Rpcd> {
        self.0.lock().unwrap()
    }
    fn count(&self, call: &str) -> usize {
        self.state().calls.iter().filter(|c| *c == call).count()
    }
}

impl UbusTransport for FakeRpcd {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let mut s = self.state();
        s.calls.push(format!("{object}.{method}"));
        let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or("");
        let main = text("config") == "luci-rs";
        let failed = (object == "uci").then(|| s.fail.get(method).copied());
        let answer = match (object, method) {
            _ if failed.flatten().is_some() => Err(failed.flatten().unwrap()),
            ("session", "login") if text("password") == "pw" => {
                Ok(json!({ "ubus_rpc_session": "rpcd-sid" }))
            }
            ("session", "access") => {
                let asked = format!("{}:{}:{}", text("scope"), text("object"), text("function"));
                Ok(json!({ "access": !s.denied.iter().any(|d| *d == asked) }))
            }
            ("uci", "get") if main => Ok(json!({ "values": s.stored })),
            ("uci", "changes") => {
                let mut changes = Map::new();
                if !s.staged.is_empty() {
                    changes.insert("luci-rs".into(), json!([["set", "main"]]));
                }
                for config in &s.staged_elsewhere {
                    changes.insert((*config).to_owned(), json!([["set", "x"]]));
                }
                Ok(json!({ "changes": changes }))
            }
            ("uci", "set") if main => {
                for (name, value) in args["values"].as_object().unwrap() {
                    s.staged.insert(name.clone(), Some(value.clone()));
                }
                Ok(json!({}))
            }
            ("uci", "delete") if main => {
                if s.stored.contains_key(text("option")) {
                    s.staged.insert(text("option").to_owned(), None);
                    Ok(json!({}))
                } else {
                    Err(NOT_FOUND)
                }
            }
            ("uci", "commit") if main => {
                for (name, value) in std::mem::take(&mut s.staged) {
                    match value {
                        Some(value) => s.stored.insert(name, value),
                        None => s.stored.remove(&name),
                    };
                }
                Ok(json!({}))
            }
            ("uci", "revert") if main => {
                s.staged.clear();
                Ok(json!({}))
            }
            ("service", "list") if text("name") == "uhttpd" => Ok(s.services.clone()),
            _ => Ok(json!({})),
        };
        let late = method == "commit" && s.commit_takes > timeout;
        let call = format!("{object}.{method}");
        Box::pin(async move {
            match answer {
                _ if late => Err(UbusError::Timeout),
                Ok(Value::Object(map)) => Ok(map),
                Ok(_) => Ok(Map::new()),
                Err(code) => Err(UbusError::Status(StatusError {
                    code,
                    phase: Phase::Invoke,
                    call,
                })),
            }
        })
    }
}

/// The router: every port is free and a restarted gateway owns its ports.
#[derive(Debug)]
struct Router {
    log: Mutex<Vec<String>>,
    /// Each stop of uhttpd takes one of these.
    may_stop_uhttpd: Semaphore,
}

impl Default for Router {
    fn default() -> Self {
        Self {
            log: Mutex::new(Vec::new()),
            may_stop_uhttpd: Semaphore::new(Semaphore::MAX_PERMITS),
        }
    }
}

impl CutoverHost for Router {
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
            if action == "stop" {
                self.may_stop_uhttpd.acquire().await.unwrap().forget();
            }
            Some(0)
        })
    }
    fn port_owner(&self, _port: u16) -> BoxFuture<'_, PortOwner> {
        Box::pin(async { PortOwner::Gateway })
    }
    fn restore_mode(&self, _mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    /// No address of 203.0.113.0/24 is the device's, and there is no IPv6.
    fn address_is_local(&self, ip: IpAddr) -> BoxFuture<'_, bool> {
        Box::pin(async move { ip.is_ipv4() && !ip.to_string().starts_with("203.0.113.") })
    }
}

struct Fixture {
    rpcd: FakeRpcd,
    router: Arc<Router>,
    eng: BrokerEngine<FakeRpcd>,
    cookie: String,
    csrf: String,
}

impl Fixture {
    async fn new(stored: Value) -> Self {
        Self::on(Router::default(), stored).await
    }

    async fn on(router: Router, stored: Value) -> Self {
        let rpcd = FakeRpcd::default();
        rpcd.state().stored = stored.as_object().cloned().unwrap();
        let router = Arc::new(router);
        let firewall = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let eng = BrokerEngine::new(rpcd.clone(), firewall, "/nonexistent/staging", None)
            .with_cutover_host(
                Arc::clone(&router) as Arc<_>,
                CutoverTimings {
                    settle: Duration::ZERO,
                    poll_interval: Duration::from_millis(1),
                    release_polls: 3,
                    bind_polls: 3,
                },
            );
        let r = eng
            .handle(BrokerRequest::Login {
                username: "root".into(),
                password: "pw".into(),
                client_ip: "192.0.2.10".into(),
                user_agent: "test".into(),
            })
            .await;
        let login = r.result.expect("login");
        rpcd.state().calls.clear();
        Self {
            rpcd,
            router,
            eng,
            cookie: login["cookie"].as_str().unwrap().to_owned(),
            csrf: login["csrf"].as_str().unwrap().to_owned(),
        }
    }

    fn config(&self, listen: &str, policy: &str, confirm_id: Option<String>) -> BrokerRequest {
        BrokerRequest::SetServerConfig {
            cookie: self.cookie.clone(),
            csrf: self.csrf.clone(),
            listen_addr: listen.into(),
            policy_mode: policy.into(),
            allowed_hosts: Vec::new(),
            ttyd_upstream: "ws://127.0.0.1:7681/ws".into(),
            confirm_id,
        }
    }

    fn takeover(&self, confirm_id: Option<String>) -> BrokerRequest {
        BrokerRequest::SetServerMode {
            cookie: self.cookie.clone(),
            csrf: self.csrf.clone(),
            replace_luci: true,
            https_port: Some(443),
            http_port: Some(80),
            redirect_https: Some(true),
            confirm_id,
        }
    }

    fn tls(&self, source: &str, domain: Option<&str>, confirm_id: Option<String>) -> BrokerRequest {
        BrokerRequest::ApplyTlsCert {
            cookie: self.cookie.clone(),
            csrf: self.csrf.clone(),
            source: source.into(),
            acme_domain: domain.map(str::to_owned),
            confirm_id,
        }
    }

    fn self_signed(&self, confirm_id: Option<String>) -> BrokerRequest {
        self.tls("self-signed", None, confirm_id)
    }

    /// Sends the request and, when it asks for one, a confirmed repeat.
    async fn confirmed(&self, req: impl Fn(Option<String>) -> BrokerRequest) -> BrokerResponse {
        let first = self.eng.handle(req(None)).await;
        if first.status != 428 {
            return first;
        }
        let id = first.confirm_id.unwrap();
        let approved = self
            .eng
            .handle(BrokerRequest::ApproveConfirm {
                cookie: self.cookie.clone(),
                csrf: self.csrf.clone(),
                confirm_id: id.clone(),
                plugin_ws: None,
            })
            .await;
        assert!(approved.ok, "{approved:?}");
        self.eng.handle(req(Some(id))).await
    }

    async fn tls_status(&self) -> BrokerResponse {
        let req = BrokerRequest::GetTlsStatus {
            cookie: self.cookie.clone(),
        };
        self.eng.handle(req).await
    }

    async fn mode(&self) -> Value {
        let req = BrokerRequest::GetServerMode {
            cookie: self.cookie.clone(),
        };
        self.eng.handle(req).await.result.expect("mode")
    }
}

/// R3-B7: a change of the settings in the middle of a mode switch would
/// restart the gateway under the port checks of the switch.
#[tokio::test]
async fn round3_server_config_is_refused_while_a_mode_switch_runs() {
    let router = Router {
        may_stop_uhttpd: Semaphore::new(0),
        ..Router::default()
    };
    let t = Fixture::on(router, json!({})).await;
    let r = t.confirmed(|id| t.takeover(id)).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(t.rpcd.count("uci.set"), 1);

    for req in [t.config("0.0.0.0", "learning", None), t.takeover(None)] {
        let r = t.eng.handle(req).await;
        assert_eq!(r.status, 409, "{r:?}");
        assert!(r.error.unwrap().contains("in progress"));
    }
    assert_eq!(t.rpcd.count("uci.set"), 1);

    t.router.may_stop_uhttpd.add_permits(1);
    for _ in 0..500 {
        if t.mode().await["cutover_in_progress"] == json!(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let r = t.eng.handle(t.config("0.0.0.0", "learning", None)).await;
    assert_eq!(r.status, 428, "{r:?}");
    // A request that only asks the operator holds nothing back.
    let r = t.eng.handle(t.takeover(None)).await;
    assert_eq!(r.status, 428, "{r:?}");
}

/// R3-B7: the restart that follows a saved setting belongs to the change.
#[tokio::test]
async fn round3_a_mode_switch_waits_for_the_restart_of_a_saved_setting() {
    let t = Fixture::new(json!({})).await;
    let r = t
        .confirmed(|id| t.config("192.0.2.1", "enforcing", id))
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["restarting_gateway"], json!(true));
    let r = t.eng.handle(t.takeover(None)).await;
    assert_eq!(r.status, 409, "{r:?}");
    for _ in 0..500 {
        if t.mode().await["cutover_in_progress"] == json!(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(*t.router.log.lock().unwrap(), ["luci-rs restart"]);
    let r = t.eng.handle(t.takeover(None)).await;
    assert_eq!(r.status, 428, "{r:?}");
}

/// R3-B7: without the present settings a failed switch would "return" to
/// the defaults.
#[tokio::test]
async fn round3_server_changes_need_a_readable_baseline() {
    let t = Fixture::new(json!({})).await;
    t.rpcd.state().fail.insert("get", 9);
    let r = t.confirmed(|id| t.takeover(id)).await;
    assert_eq!(r.status, 502, "{r:?}");
    assert!(r.error.unwrap().contains("nothing was changed"));
    let r = t.confirmed(|id| t.config("0.0.0.0", "learning", id)).await;
    assert_eq!(r.status, 502, "{r:?}");
    assert_eq!(t.rpcd.count("uci.set"), 0);
    assert!(t.router.log.lock().unwrap().is_empty());
}

/// The Web Server page offers for saving what it shows, so defaults must not
/// stand for settings that could not be read.
#[tokio::test]
async fn round3_settings_that_cannot_be_read_are_not_shown_as_defaults() {
    let t = Fixture::new(json!({ "listen_addr": "192.0.2.1", "https_port": "9443" })).await;
    let views = || {
        [
            BrokerRequest::GetServerMode {
                cookie: t.cookie.clone(),
            },
            BrokerRequest::GetTlsStatus {
                cookie: t.cookie.clone(),
            },
        ]
    };
    t.rpcd.state().fail.insert("get", 9);
    for view in views() {
        let r = t.eng.handle(view).await;
        assert_eq!(r.status, 502, "{r:?}");
    }
    // rpcd refuses the read to an operator without the grant, and the shell
    // asks at every start; a missing section means the defaults.
    for code in [6, 4] {
        t.rpcd.state().fail.insert("get", code);
        assert_eq!(t.mode().await["https_port"], json!(8443));
    }
}

/// R3-B4: "::" on a kernel without IPv6 is an address like any other that
/// cannot be bound.
#[tokio::test]
async fn round3_server_config_checks_the_unspecified_address_too() {
    let t = Fixture::new(json!({})).await;
    for (listen, says) in [
        ("::", "use 0.0.0.0"),
        ("[::]", "use 0.0.0.0"),
        ("fe80::1", "link-local"),
        (
            "203.0.113.7",
            "203.0.113.7 is not an address of this device",
        ),
        ("::ffff:203.0.113.7", "listen_addr 203.0.113.7 is not"),
    ] {
        let r = t.eng.handle(t.config(listen, "enforcing", None)).await;
        assert_eq!(r.status, 400, "{listen}: {r:?}");
        let error = r.error.unwrap();
        assert!(error.contains(says), "{listen}: {error}");
    }
    // A mapped address is stored as what it is.
    let r = t
        .confirmed(|id| t.config("::ffff:192.0.2.1", "enforcing", id))
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(t.rpcd.state().stored["listen_addr"], json!("192.0.2.1"));
}

/// R3-B4: on the standby node of a pair the configured address is not up.
#[tokio::test]
async fn round3_an_unchanged_listen_address_is_not_checked_again() {
    let t = Fixture::new(json!({ "listen_addr": "203.0.113.5" })).await;
    let r = t
        .confirmed(|id| t.config("203.0.113.5", "learning", id))
        .await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["restarting_gateway"], json!(false));
    let r = t
        .eng
        .handle(t.config("203.0.113.6", "learning", None))
        .await;
    assert_eq!(r.status, 400, "{r:?}");
}

/// A change that could not be stored does not wait in the session until the
/// next apply saves it.
#[tokio::test]
async fn round3_a_server_change_that_fails_leaves_nothing_staged() {
    for failing in ["set", "delete", "commit"] {
        let t = Fixture::new(json!({ "allowed_host": ["router.example.com"] })).await;
        t.rpcd.state().fail.insert(failing, 9);
        let r = t.confirmed(|id| t.config("0.0.0.0", "learning", id)).await;
        assert_eq!(r.status, 502, "{failing}: {r:?}");
        {
            let s = t.rpcd.state();
            assert!(s.staged.is_empty(), "{failing}: {:?}", s.staged);
            assert_eq!(s.stored.len(), 1, "{failing}: {:?}", s.stored);
            assert_eq!(s.calls.last().map(String::as_str), Some("uci.revert"));
        }
        assert!(t.router.log.lock().unwrap().is_empty(), "{failing}");
    }
    for failing in ["set", "commit"] {
        let t = Fixture::new(json!({})).await;
        t.rpcd.state().fail.insert(failing, 9);
        let r = t.confirmed(|id| t.takeover(id)).await;
        assert_eq!(r.status, 502, "{failing}: {r:?}");
        assert!(t.rpcd.state().staged.is_empty(), "{failing}");
        // The next attempt is not told that a change is in progress.
        t.rpcd.state().fail.clear();
        assert_eq!(t.eng.handle(t.takeover(None)).await.status, 428);
    }

    // No allowed hosts before and after: there is nothing to delete, and
    // rpcd says so with "not found".
    let t = Fixture::new(json!({})).await;
    let r = t.confirmed(|id| t.config("0.0.0.0", "learning", id)).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(t.rpcd.count("uci.delete"), 1);
    assert_eq!(t.rpcd.state().stored["policy_mode"], json!("learning"));
}

/// The commit covers everything the session staged for luci-rs. The operator
/// would confirm one change and get another one with it.
#[tokio::test]
async fn round3_a_server_change_does_not_save_other_staged_changes() {
    let t = Fixture::new(json!({})).await;
    // What is staged for another config has nothing to do with it.
    t.rpcd.state().staged_elsewhere.push("network");
    t.rpcd
        .state()
        .staged
        .insert("ttyd_upstream".into(), Some(json!("ws://192.0.2.44/ws")));
    for req in [t.config("0.0.0.0", "learning", None), t.takeover(None)] {
        let r = t.eng.handle(req).await;
        assert_eq!(r.status, 409, "{r:?}");
        assert!(r.error.unwrap().contains("pending changes"));
    }
    assert_eq!(t.rpcd.state().staged.len(), 1, "it is not dropped either");

    t.rpcd.state().staged.clear();
    let r = t.confirmed(|id| t.config("0.0.0.0", "learning", id)).await;
    assert!(r.ok, "{r:?}");
}

/// While an apply waits for its confirmation, rpcd refuses every commit and
/// every revert: a staged change could be neither stored nor taken back.
#[tokio::test]
async fn round3_a_server_change_waits_for_an_unconfirmed_apply() {
    let t = Fixture::new(json!({})).await;
    for method in ["commit", "revert"] {
        t.rpcd.state().fail.insert(method, PERMISSION_DENIED);
    }
    for r in [
        t.confirmed(|id| t.config("0.0.0.0", "learning", id)).await,
        t.confirmed(|id| t.takeover(id)).await,
        t.confirmed(|id| t.self_signed(id)).await,
    ] {
        assert_eq!(r.status, 409, "{r:?}");
        assert!(r.error.unwrap().contains("waiting to be confirmed"));
    }
    assert_eq!(t.rpcd.count("uci.set"), 0);
    assert!(t.router.log.lock().unwrap().is_empty());
}

/// R3-B8: the certificate would take the place of the key.
#[tokio::test]
async fn round3_one_file_for_certificate_and_key_is_refused() {
    let one = "/etc/luci-rs/server.pem";
    let t = Fixture::new(json!({ "tls_cert": one, "tls_key": one })).await;
    for (source, domain) in [("self-signed", None), ("acme", Some("gw.example.com"))] {
        let r = t.eng.handle(t.tls(source, domain, None)).await;
        assert_eq!(r.status, 400, "{source}: {r:?}");
        assert!(r.error.unwrap().contains("two different files"));
    }
    assert!(t.router.log.lock().unwrap().is_empty());
    assert_eq!(t.rpcd.count("uci.set") + t.rpcd.count("uci.delete"), 0);
}

/// The new certificate is in use, whatever becomes of the setting: the
/// answer is a success that names what is left to do.
#[tokio::test]
async fn round3_a_certificate_whose_setting_cannot_be_stored_comes_with_a_warning() {
    for failing in [None, Some("delete"), Some("commit")] {
        let t = Fixture::new(json!({ "acme_domain": "gw.example.com" })).await;
        if let Some(method) = failing {
            t.rpcd.state().fail.insert(method, 9);
        }
        let r = t.confirmed(|id| t.self_signed(id)).await;
        assert!(r.ok, "{failing:?}: {r:?}");
        let result = r.result.unwrap();
        assert_eq!(result["source"], json!("self-signed"));
        assert_eq!(*t.router.log.lock().unwrap(), ["luci-rs regen_cert"]);
        let s = t.rpcd.state();
        assert!(s.staged.is_empty(), "{failing:?}: {:?}", s.staged);
        assert_eq!(s.stored.is_empty(), failing.is_none());
        match failing {
            None => assert!(result.get("warning").is_none(), "{result}"),
            Some(_) => assert!(
                result["warning"].as_str().unwrap().contains("next renewal"),
                "{result}"
            ),
        }
    }
    // Without an ACME setting there is nothing to remove and nothing to say.
    let t = Fixture::new(json!({})).await;
    let r = t.confirmed(|id| t.self_signed(id)).await;
    assert!(r.result.unwrap().get("warning").is_none());
    assert_eq!(t.rpcd.count("uci.commit"), 0);
}

/// The paths decide which files are replaced. The defaults are no answer
/// when they cannot be read.
#[tokio::test]
async fn round3_a_certificate_is_not_replaced_without_the_configured_paths() {
    let t = Fixture::new(json!({ "tls_cert": "/etc/luci-rs/own.pem" })).await;
    t.rpcd.state().fail.insert("get", 9);
    let r = t.confirmed(|id| t.self_signed(id)).await;
    assert_eq!(r.status, 502, "{r:?}");
    assert!(t.router.log.lock().unwrap().is_empty());
}

/// R3-B9: the broker looks for certificates as root. A session without the
/// luci-rs grant learned the names of all of them.
#[tokio::test]
async fn round3_tls_status_needs_the_luci_rs_grant() {
    let t = Fixture::new(json!({ "acme_domain": "gw.example.com" })).await;
    // Looking is enough for the view.
    t.rpcd.state().denied = vec!["uci:luci-rs:write"];
    let r = t.tls_status().await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["acme_domain"], json!("gw.example.com"));
    t.rpcd.state().denied = vec!["uci:luci-rs:read"];
    let r = t.tls_status().await;
    assert_eq!(r.status, 403, "{r:?}");
    assert!(r.result.is_none());
}

/// R3-B9: every session may ask for the server mode, at any rate. Each time
/// a shell with the init script of uhttpd was started for it.
#[tokio::test]
async fn round3_server_mode_asks_procd_for_uhttpd() {
    let t = Fixture::new(json!({})).await;
    let service = |running: bool| json!({ "uhttpd": { "instances": { "instance1": { "running": running } } } });
    for (services, running) in [
        (service(true), true),
        (service(false), false),
        (json!({ "uhttpd": {} }), false),
        (json!({}), false),
    ] {
        t.rpcd.state().services = services.clone();
        let mode = t.mode().await;
        assert_eq!(mode["uhttpd_installed"], json!(true));
        assert_eq!(mode["uhttpd_running"], json!(running), "{services}");
    }
    assert!(t.router.log.lock().unwrap().is_empty(), "no script was run");
}

/// A commit on a slow flash was reported as failed after 3 s and happened all
/// the same: the port mode was then stored without a switch.
#[tokio::test]
async fn round3_a_slow_commit_is_waited_for() {
    let t = Fixture::new(json!({})).await;
    t.rpcd.state().commit_takes = Duration::from_secs(12);
    let r = t.confirmed(|id| t.config("0.0.0.0", "learning", id)).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(t.rpcd.state().stored["policy_mode"], json!("learning"));
}
