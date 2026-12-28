//! What the broker says about the menu of a session when rpcd is slow: "not
//! known" is no "no".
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

/// rpcd: the call named here is not answered in time.
#[derive(Clone, Default)]
struct Rpcd(Arc<Mutex<Option<(&'static str, &'static str)>>>);

impl UbusTransport for Rpcd {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let slow = *self.0.lock().unwrap() == Some((object, method));
        let text = |k: &str| args.get(k).and_then(Value::as_str);
        let answer = match (object, method) {
            _ if slow => Err(UbusError::Timeout),
            ("session", "login") if text("password") == Some("pw") => {
                Ok(json!({"ubus_rpc_session": "sid", "timeout": 301}))
            }
            ("session", "access") => Ok(json!({"access": true})),
            ("session", "list") => {
                Ok(json!({"acls": {"access-group": {"luci-app-demo": ["read"]}}}))
            }
            ("uci", "get") if text("config") == Some("demo") => {
                Ok(json!({"values": {"main": {".type": "demo", "enabled": "1"}}}))
            }
            // The package that brings this config is not installed.
            ("uci", "get") => Err(UbusError::Status(StatusError {
                code: 4,
                phase: Phase::Invoke,
                call: "uci.get".into(),
            })),
            _ => Ok(json!({})),
        };
        Box::pin(async move { answer.map(|v| v.as_object().cloned().unwrap()) })
    }
}

#[tokio::test]
async fn a_menu_that_cannot_be_checked_is_not_shown_without_its_pages() {
    let mut menu = MenuIndex::default();
    for (page, depends) in [
        (
            "demo",
            r#"{ "acl": ["luci-app-demo"], "uci": { "demo": true } }"#,
        ),
        ("other", r#"{ "acl": ["luci-app-other"] }"#),
        ("absent", r#"{ "uci": { "absent": true } }"#),
    ] {
        let spec = format!(
            r#"{{ "admin/services/{page}": {{ "title": "T", "depends": {depends},
                  "action": {{ "type": "view", "path": "{page}" }} }} }}"#
        );
        for entry in MenuIndex::parse_str(&format!("luci-app-{page}"), &spec).expect("menu") {
            menu.insert(entry);
        }
    }
    let firewall = CapabilityFirewall::new(AclSet::default(), &menu, PolicyMode::Enforcing);
    let rpcd = Rpcd::default();
    let staging = std::env::temp_dir().join(format!("lrs-menu-{}", std::process::id()));
    let engine = BrokerEngine::new(rpcd.clone(), firewall, staging, None);
    let login = BrokerRequest::Login {
        username: "root".into(),
        password: "pw".into(),
        client_ip: "192.0.2.10".into(),
        user_agent: "test".into(),
    };
    let session = engine.handle(login).await.result.expect("log-in");
    let cookie = session["cookie"].as_str().unwrap().to_owned();
    let ask = || {
        let cookie = cookie.clone();
        engine.handle(BrokerRequest::FilterMenuRoutes { cookie })
    };
    let known = json!({
        "excluded": ["admin/services/absent"],
        "denied": ["admin/services/other"],
    });
    assert_eq!(ask().await.result, Some(known.clone()));
    for call in [("session", "list"), ("uci", "get")] {
        *rpcd.0.lock().unwrap() = Some(call);
        let answer = ask().await;
        assert_eq!((answer.ok, answer.status), (false, 503), "{call:?}");
    }
    *rpcd.0.lock().unwrap() = None;
    assert_eq!(ask().await.result, Some(known));
}
