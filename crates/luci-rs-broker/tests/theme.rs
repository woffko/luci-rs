//! The theme: one colour for stock LuCI (`luci.main.accent`) and luci-rs
//! (`luci-rs.ui`), stored completely or not at all.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::client::{Phase, StatusError};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const NOT_FOUND: i32 = 4;
const PERMISSION_DENIED: i32 = 6;

type Options = BTreeMap<String, String>;

/// rpcd with one section per config.
#[derive(Debug, Default)]
struct Rpcd {
    stored: BTreeMap<String, Options>,
    staged: BTreeMap<String, Options>,
    /// `method:config` pairs that end with this ubus status.
    fail: BTreeMap<String, i32>,
    denied: Vec<&'static str>,
    calls: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct FakeRpcd(Arc<Mutex<Rpcd>>);

impl FakeRpcd {
    fn state(&self) -> MutexGuard<'_, Rpcd> {
        self.0.lock().unwrap()
    }
    fn option(&self, config: &str, name: &str) -> Option<String> {
        self.state().stored.get(config)?.get(name).cloned()
    }
}

impl UbusTransport for FakeRpcd {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let mut s = self.state();
        let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or("");
        let config = text("config").to_owned();
        let asked = format!("{method}:{config}");
        if object == "uci" {
            s.calls.push(asked.clone());
        }
        let answer = match (object, method) {
            ("uci", _) if s.fail.contains_key(&asked) => Err(s.fail[&asked]),
            ("session", "login") if text("password") == "pw" => {
                Ok(json!({ "ubus_rpc_session": "rpcd-sid" }))
            }
            ("session", "login") => Err(PERMISSION_DENIED),
            ("session", "access") => Ok(json!({ "access": !s.denied.contains(&text("object")) })),
            ("uci", "get") if text("option") == "lang" => {
                assert_eq!(args.len(), 3);
                assert_eq!((config.as_str(), text("section")), ("luci", "main"));
                Ok(
                    json!({"value": s.stored.get("luci").and_then(|m| m.get("lang")), "unrelated": "private"}),
                )
            }
            ("uci", "get") => Ok(json!({ "values": s.stored.get(&config) })),
            ("uci", "changes") => {
                let changed: Map<_, _> = s
                    .staged
                    .keys()
                    .map(|config| (config.clone(), json!([["set", "x"]])))
                    .collect();
                Ok(json!({ "changes": changed }))
            }
            ("uci", "set") if !s.stored.contains_key(&config) => Err(NOT_FOUND),
            ("uci", "add") => {
                assert_eq!((text("type"), text("name")), ("ui", "ui"));
                let values = args["values"].as_object().unwrap();
                let text = |v: &Value| v.as_str().unwrap().to_owned();
                let values = values.iter().map(|(k, v)| (k.clone(), text(v)));
                s.staged.insert(config, values.collect());
                Ok(json!({ "section": "ui" }))
            }
            ("uci", "set") => {
                let staged = s.staged.entry(config).or_default();
                for (name, value) in args["values"].as_object().unwrap() {
                    staged.insert(name.clone(), value.as_str().unwrap().to_owned());
                }
                Ok(json!({}))
            }
            ("uci", "commit") => {
                let staged = s.staged.remove(&config).unwrap_or_default();
                s.stored.entry(config).or_default().extend(staged);
                Ok(json!({}))
            }
            ("uci", "revert") => {
                s.staged.remove(&config);
                Ok(json!({}))
            }
            _ => Ok(json!({})),
        };
        let call = format!("{object}.{method}");
        Box::pin(async move {
            match answer {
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

struct Fixture {
    rpcd: FakeRpcd,
    eng: BrokerEngine<FakeRpcd>,
    cookie: String,
    csrf: String,
}

impl Fixture {
    async fn new(shared: Option<&str>, own: Option<&str>) -> Self {
        let rpcd = FakeRpcd::default();
        for (config, accent) in [("luci", shared), ("luci-rs", own)] {
            let options = accent.map(|a| ("accent".to_owned(), a.to_owned()));
            rpcd.state()
                .stored
                .insert(config.into(), options.into_iter().collect());
        }
        let firewall = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let eng = BrokerEngine::new(rpcd.clone(), firewall, "/nonexistent/staging", None);
        let login = eng
            .handle(BrokerRequest::Login {
                username: "root".into(),
                password: "pw".into(),
                client_ip: "192.0.2.10".into(),
                user_agent: "test".into(),
            })
            .await
            .result
            .expect("login");
        rpcd.state().calls.clear();
        Self {
            rpcd,
            eng,
            cookie: login["cookie"].as_str().unwrap().to_owned(),
            csrf: login["csrf"].as_str().unwrap().to_owned(),
        }
    }

    async fn accent(&self) -> String {
        let r = self.get().await;
        r.result.unwrap()["accent_token"].as_str().unwrap().into()
    }

    async fn get(&self) -> BrokerResponse {
        let cookie = self.cookie.clone();
        self.eng.handle(BrokerRequest::GetTheme { cookie }).await
    }

    async fn set(&self, accent: &str) -> BrokerResponse {
        self.eng
            .handle(BrokerRequest::SetTheme {
                cookie: self.cookie.clone(),
                csrf: self.csrf.clone(),
                mode: "dark".into(),
                surface: "sand".into(),
                accent: accent.into(),
                ha_role_accent: false,
                menu: Some("classic".into()),
            })
            .await
    }
}

/// The package ships `luci-rs.ui.accent`, so a colour chosen on the System
/// page of LuCI never showed in luci-rs.
#[tokio::test]
async fn a_colour_chosen_on_the_system_page_shows_in_luci_rs() {
    for name in ["green", "emerald", "crimson"] {
        assert_eq!(
            Fixture::new(Some(name), Some("blue")).await.accent().await,
            name
        );
    }
    assert_eq!(
        Fixture::new(None, Some("teal")).await.accent().await,
        "teal"
    );
}

#[tokio::test]
async fn a_colour_chosen_in_luci_rs_reaches_stock_luci_by_name() {
    let t = Fixture::new(Some("blue"), Some("blue")).await;
    let r = t.set("orange").await;
    assert!(r.ok, "{r:?}");
    assert_eq!(t.rpcd.option("luci", "accent").unwrap(), "orange");
    assert_eq!(t.rpcd.option("luci-rs", "accent").unwrap(), "orange");
    assert_eq!(t.rpcd.option("luci-rs", "menu").unwrap(), "classic");

    // Stock LuCI knows names only and shows blue for anything else.
    let r = t.set("#FF6600").await;
    assert_eq!(r.result.unwrap()["accent_token"], json!("#ff6600"));
    assert_eq!(t.rpcd.option("luci", "accent").unwrap(), "coral");
    assert_eq!(t.accent().await, "#ff6600", "the exact colour stays");
}

/// The commit covers the whole config: it used to store what a page had left
/// there unapplied.
#[tokio::test]
async fn staged_changes_of_a_page_are_not_stored_with_the_theme() {
    for config in ["luci", "luci-rs"] {
        let t = Fixture::new(Some("blue"), Some("blue")).await;
        let waiting = Options::from([("lang".to_owned(), "de".to_owned())]);
        t.rpcd.state().staged.insert(config.into(), waiting.clone());
        let r = t.set("orange").await;
        assert_eq!(r.status, 409, "{r:?}");
        assert!(r.error.unwrap().contains("pending changes"));
        assert_eq!(t.rpcd.state().staged[config], waiting, "nor lost");
        assert_eq!(t.rpcd.option(config, "lang"), None);
        assert_eq!(t.accent().await, "blue");
    }
    // Changes of other configs do not matter.
    let t = Fixture::new(Some("blue"), Some("blue")).await;
    t.rpcd
        .state()
        .staged
        .insert("network".into(), Options::new());
    assert!(t.set("orange").await.ok);
}

/// A failed step used to be answered with success.
#[tokio::test]
async fn a_theme_that_was_not_stored_is_no_success() {
    for step in ["set:luci", "set:luci-rs", "commit:luci-rs"] {
        let t = Fixture::new(Some("blue"), Some("blue")).await;
        t.rpcd.state().fail.insert(step.into(), 9);
        let r = t.set("orange").await;
        assert_eq!(r.status, 502, "{step}: {r:?}");
        assert!(t.rpcd.state().staged.is_empty(), "{step}");
        assert_eq!(t.accent().await, "blue", "{step}");
    }
    // An apply waits for its confirmation: rpcd refuses commit and revert.
    let t = Fixture::new(Some("blue"), Some("blue")).await;
    t.rpcd
        .state()
        .fail
        .insert("revert:luci".into(), PERMISSION_DENIED);
    let r = t.set("orange").await;
    assert_eq!(r.status, 409, "{r:?}");
    assert!(r.error.unwrap().contains("waiting to be confirmed"));
    assert!(!t.rpcd.state().calls.iter().any(|c| c.starts_with("set:")));

    for config in ["luci", "luci-rs"] {
        let t = Fixture::new(Some("blue"), Some("blue")).await;
        t.rpcd.state().denied.push(config);
        assert_eq!(t.set("orange").await.status, 403, "{config}");
        assert!(!t.rpcd.state().calls.iter().any(|c| c.starts_with("set:")));
    }
}

/// The shell sends all options with every change, so defaults that stand for
/// options nobody could read would be stored.
#[tokio::test]
async fn a_theme_that_cannot_be_read_is_not_shown_as_the_default() {
    for config in ["luci", "luci-rs"] {
        let t = Fixture::new(Some("teal"), Some("teal")).await;
        let get = format!("get:{config}");
        t.rpcd.state().fail.insert(get.clone(), 9);
        assert_eq!(t.get().await.status, 502, "{config}");
        // Refused, or not there: the defaults, for an account without the
        // grant as well.
        for code in [PERMISSION_DENIED, NOT_FOUND] {
            t.rpcd.state().fail.insert(get.clone(), code);
            assert!(t.get().await.ok, "{config} {code}");
        }
    }
}

#[tokio::test]
async fn a_configuration_without_the_section_gets_one() {
    let t = Fixture::new(Some("blue"), None).await;
    t.rpcd.state().stored.remove("luci-rs");
    let r = t.set("orange").await;
    assert!(r.ok, "{r:?}");
    assert_eq!(t.rpcd.option("luci-rs", "accent").unwrap(), "orange");
    assert_eq!(t.rpcd.option("luci", "accent").unwrap(), "orange");
}

#[tokio::test]
async fn language_before_login_exposes_only_a_valid_committed_option_and_the_host_name() {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let name = name.trim();
    let rpcd = FakeRpcd::default();
    let fw = CapabilityFirewall::new(
        AclSet::default(),
        &MenuIndex::default(),
        PolicyMode::Enforcing,
    );
    let engine = BrokerEngine::new(rpcd.clone(), fw, "/nonexistent/staging", None);
    for (value, expected) in [
        ("pt_br", "pt_br"),
        ("ru", "ru"),
        ("../ru", "auto"),
        ("ru\\n", "auto"),
    ] {
        rpcd.state().stored.insert(
            "luci".into(),
            Options::from([("lang".into(), value.into())]),
        );
        let result = engine
            .handle(BrokerRequest::GetUiLanguage)
            .await
            .result
            .unwrap();
        assert_eq!(result, json!({"setting": expected, "hostname": name}));
    }
    rpcd.state().fail.insert("get:luci".into(), NOT_FOUND);
    assert_eq!(
        engine
            .handle(BrokerRequest::GetUiLanguage)
            .await
            .result
            .unwrap(),
        json!({"setting": "auto", "hostname": name})
    );
    // An unread setting is not "auto": the interface keeps the one it knows.
    rpcd.state()
        .fail
        .insert("get:luci".into(), PERMISSION_DENIED);
    let unread = engine.handle(BrokerRequest::GetUiLanguage).await;
    assert!(!unread.ok && unread.result.is_none(), "{unread:?}");
}
