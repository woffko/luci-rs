//! WebSocket sessions of plugins: the tickets the broker signs and the notices
//! that a web session has ended.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse, PluginWsSession};
use luci_rs_broker::server::{serve_until, BrokerEngine};
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_plugin_sdk::{PluginRegistry, PluginRoots};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::client::{Phase, StatusError};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixSocket, UnixStream};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Notify;

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
const TICKET: &str = "luci-rs-plugin-ws-ticket-v1\n";
const REVOKE: &str = "luci-rs-plugin-ws-revoke-v1\n";

/// rpcd that knows the password "pw" and holds these ACL groups.
#[derive(Debug, Clone, Default)]
struct FakeRpcd {
    groups: Arc<Mutex<HashSet<&'static str>>>,
    /// Status of every `session.access`, and of renewing a session.
    broken: Arc<Mutex<Option<i32>>>,
    logins: Arc<AtomicUsize>,
    /// While set, an answer about a group waits: it tells the first that it was
    /// asked and goes on when the second says so.
    slow: Arc<Mutex<Option<[Arc<Notify>; 2]>>>,
    /// The same for the end of a session.
    slow_destroy: Arc<Mutex<Option<[Arc<Notify>; 2]>>>,
    /// The same for the check of a password.
    slow_login: Arc<Mutex<Option<[Arc<Notify>; 2]>>>,
    /// An apply waits for its confirmation: a log-in gets this session, which
    /// has this time limit.
    applying: Arc<Mutex<Option<(&'static str, u64)>>>,
    /// The decoy of a log-in gets no answer.
    no_decoy: Arc<Mutex<bool>>,
    destroyed: Arc<Mutex<Vec<String>>>,
}

impl UbusTransport for FakeRpcd {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or("");
        let answer = match (object, method) {
            ("session", "login") if text("password") == "pw" => {
                if let Some((sid, limit)) = *self.applying.lock().unwrap() {
                    let answer = json!({ "ubus_rpc_session": sid, "timeout": limit });
                    return Box::pin(async move { Ok(answer.as_object().unwrap().clone()) });
                }
                let n = self.logins.fetch_add(1, Ordering::SeqCst);
                let limit = args["timeout"].clone();
                Ok(json!({ "ubus_rpc_session": format!("rpcd-{n}"), "timeout": limit }))
            }
            ("session", "login") if *self.no_decoy.lock().unwrap() => Err(7),
            ("session", "login") => Err(6),
            ("session", "access") => match *self.broken.lock().unwrap() {
                Some(code) => Err(code),
                None if text("scope") == "access-group" => {
                    assert_eq!(text("function"), "read");
                    Ok(json!({"access": self.groups.lock().unwrap().contains(text("object"))}))
                }
                None => Ok(json!({"access": true})),
            },
            ("session", "destroy") => {
                let sid = text("ubus_rpc_session").to_owned();
                self.destroyed.lock().unwrap().push(sid);
                Ok(json!({}))
            }
            _ => Ok(json!({})),
        };
        let call = format!("{object}.{method}");
        let slow = match method {
            "destroy" => self.slow_destroy.lock().unwrap().clone(),
            "login" if !text("password").starts_with("luci-rs-probe-") => {
                self.slow_login.lock().unwrap().clone()
            }
            _ if text("scope") == "access-group" => self.slow.lock().unwrap().clone(),
            _ => None,
        };
        Box::pin(async move {
            if let Some([asked, go_on]) = slow {
                asked.notify_one();
                go_on.notified().await;
            }
            match answer {
                Ok(v) => Ok(v.as_object().cloned().unwrap_or_default()),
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
    dir: PathBuf,
    rpcd: FakeRpcd,
    eng: Arc<BrokerEngine<FakeRpcd>>,
}

struct Login {
    cookie: String,
    csrf: String,
    mgmt_id: String,
}

impl Login {
    fn logout(&self) -> BrokerRequest {
        BrokerRequest::Logout {
            cookie: self.cookie.clone(),
            csrf: self.csrf.clone(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    async fn new(name: &str) -> Self {
        Self::with(name, None, |eng| eng).await
    }

    /// `owner` is who has to own a key.
    async fn with(
        name: &str,
        owner: Option<u32>,
        adjust: fn(BrokerEngine<FakeRpcd>) -> BrokerEngine<FakeRpcd>,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("lrs-pw-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["apps", "sockets", "keys"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let rpcd = FakeRpcd::default();
        rpcd.groups.lock().unwrap().insert("console-view");
        let firewall = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let eng = BrokerEngine::new(rpcd.clone(), firewall, "/nonexistent/staging", owner);
        let eng = Arc::new(adjust(eng));
        let f = Self { dir, rpcd, eng };
        f.write_key(KEY);
        f.install(json!({
            "ws_acl_groups": ["console-view", "console-admin", "console-lab"],
            "require_step_up": true,
            "ws_profiles": {
                "view": { "acl": "console-view" },
                "admin": { "acl": "console-admin", "step_up": true, "confirm": true },
                "guest": { "acl": "console-guest", "confirm": true },
                "lab": { "acl": "console-lab", "step_up": true }
            }
        }))
        .await;
        f
    }

    fn write_key(&self, key: &[u8]) {
        let path = self.dir.join("keys/console.key");
        fs::write(&path, key).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("sockets/console.sock")
    }

    /// Installs the plugin "native-console" with these rules and reloads.
    async fn install(&self, rules: Value) {
        let mut kind = json!({
            "type": "socket",
            "socket_path": self.socket(),
            "ws_socket": self.socket(),
            "ticket_key_path": self.dir.join("keys/console.key"),
        });
        kind.as_object_mut()
            .unwrap()
            .extend(rules.as_object().unwrap().clone());
        let manifest = json!({
            "id": "native-console", "title": "Console", "app_id": "native-console",
            "route": "admin/services/console", "kind": kind,
        });
        fs::write(self.dir.join("apps/console.json"), manifest.to_string()).unwrap();
        self.reload().await;
    }

    async fn reload(&self) {
        let roots = PluginRoots {
            apps: self.dir.join("apps"),
            sockets: self.dir.join("sockets"),
            keys: self.dir.join("keys"),
        };
        let (plugins, errors) = PluginRegistry::load_with_roots(&roots);
        assert!(errors.is_empty(), "{errors:?}");
        self.eng.reload_plugins(plugins, roots).await;
    }

    async fn login(&self) -> Login {
        let answer = self
            .eng
            .handle(BrokerRequest::Login {
                username: "root".into(),
                password: "pw".into(),
                client_ip: "192.0.2.10".into(),
                user_agent: "test".into(),
            })
            .await
            .result
            .expect("login");
        let text = |key: &str| answer[key].as_str().unwrap().to_owned();
        Login {
            cookie: text("cookie"),
            csrf: text("csrf"),
            mgmt_id: text("mgmt_id"),
        }
    }

    /// Logs in and gets a ticket for the plugin, which may have a session of
    /// this one from then on.
    async fn enter(&self) -> Login {
        let me = self.login().await;
        ticket(&self.ask(&me, Some("view"), None).await);
        me
    }

    async fn ask(
        &self,
        by: &Login,
        profile: Option<&str>,
        confirm: Option<&str>,
    ) -> BrokerResponse {
        self.eng
            .handle(BrokerRequest::IssuePluginWsTicket {
                cookie: by.cookie.clone(),
                csrf: by.csrf.clone(),
                plugin_id: "native-console".into(),
                requested_profile: profile.map(str::to_owned),
                confirm_id: confirm.map(str::to_owned),
                client_ip: "2001:db8::7".into(),
            })
            .await
    }

    async fn enter_password(&self, by: &Login, password: &str) -> BrokerResponse {
        self.eng
            .handle(BrokerRequest::VerifyPassword {
                cookie: by.cookie.clone(),
                csrf: by.csrf.clone(),
                password: password.into(),
                client_ip: "192.0.2.10".into(),
            })
            .await
    }
}

/// Checks a token the way the daemon of a plugin does.
fn open(purpose: &str, token: &str) -> Value {
    let (payload, mac) = token.split_once('.').expect("two parts");
    let mut check = Hmac::<Sha256>::new_from_slice(KEY).unwrap();
    check.update(purpose.as_bytes());
    check.update(payload.as_bytes());
    check
        .verify_slice(&URL_SAFE_NO_PAD.decode(mac).unwrap())
        .expect("signature");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn ticket(resp: &BrokerResponse) -> Value {
    assert!(resp.ok, "{resp:?}");
    let token = &resp.result.as_ref().unwrap()["ticket"];
    open(TICKET, token.as_str().unwrap())
}

fn wants_password(resp: &BrokerResponse) -> bool {
    resp.status == 428
        && !resp.requires_confirm
        && resp.result == Some(json!({"step_up_required": true}))
}

#[tokio::test]
async fn a_ticket_names_what_the_operator_may_open_and_nothing_secret() {
    let f = Fixture::new("ticket").await;
    let me = f.login().await;
    f.rpcd.groups.lock().unwrap().insert("console-lab");
    let claims = ticket(&f.ask(&me, Some("view"), None).await);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let iat = claims["iat"].as_u64().unwrap();
    assert!(now - iat <= 5, "{claims}");
    let jti = claims["jti"].as_str().unwrap().to_owned();
    assert!(jti.len() == 32 && jti.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        claims,
        json!({
            "v": 1, "jti": jti, "plugin_id": "native-console", "session_id": me.mgmt_id,
            "username": "root", "client_ip": "2001:db8::7",
            "allowed_profiles": ["lab", "view"], "requested_profile": "view",
            "step_up": false, "iat": iat, "exp": iat + 30
        })
    );
    // Each ticket is another one.
    assert_ne!(ticket(&f.ask(&me, Some("view"), None).await)["jti"], *jti);
}

#[tokio::test]
async fn a_ticket_needs_the_session_the_token_and_the_group() {
    let f = Fixture::new("acl").await;
    let me = f.login().await;
    for profile in ["admin", "lab", "other", "", "console-view"] {
        let resp = f.ask(&me, Some(profile), None).await;
        assert_eq!(resp.status, 403, "{profile}: {resp:?}");
        assert!(resp.result.is_none());
    }
    // The only one granted does not have to be named.
    assert_eq!(
        ticket(&f.ask(&me, None, None).await)["requested_profile"],
        "view"
    );
    f.rpcd.groups.lock().unwrap().insert("console-lab");
    assert_eq!(f.ask(&me, None, None).await.status, 400);
    f.rpcd.groups.lock().unwrap().clear();
    assert_eq!(f.ask(&me, Some("view"), None).await.status, 403);
    assert_eq!(f.ask(&me, None, None).await.status, 403);

    // rpcd does not answer: no guess.
    f.rpcd.groups.lock().unwrap().insert("console-view");
    *f.rpcd.broken.lock().unwrap() = Some(2);
    assert_eq!(f.ask(&me, Some("view"), None).await.status, 503);
    *f.rpcd.broken.lock().unwrap() = None;

    let wrong = |cookie: &str, csrf: &str| Login {
        cookie: cookie.into(),
        csrf: csrf.into(),
        mgmt_id: String::new(),
    };
    let no_session = wrong("nobody", &me.csrf);
    assert_eq!(f.ask(&no_session, Some("view"), None).await.status, 401);
    let no_token = wrong(&me.cookie, "x");
    assert_eq!(f.ask(&no_token, Some("view"), None).await.status, 403);

    // Another plugin, one without a WebSocket, an address that is none.
    let request = |plugin: &str, client: &str| BrokerRequest::IssuePluginWsTicket {
        cookie: me.cookie.clone(),
        csrf: me.csrf.clone(),
        plugin_id: plugin.into(),
        requested_profile: Some("view".into()),
        confirm_id: None,
        client_ip: client.into(),
    };
    let other = f.eng.handle(request("other", "192.0.2.1")).await;
    assert_eq!(other.status, 404);
    let bad_ip = f.eng.handle(request("native-console", "x y")).await;
    assert_eq!(bad_ip.status, 400);
    let plain = r#"{"id": "plain", "title": "Plain", "route": "admin/plain", "app_id": "plain",
        "kind": {"type": "declarative"}}"#;
    let mut plugins = PluginRegistry::default();
    plugins.insert(PluginRegistry::parse_str("plain.json", plain).unwrap());
    f.eng.reload_plugins(plugins, PluginRoots::default()).await;
    let plain = f.eng.handle(request("plain", "192.0.2.1")).await;
    assert_eq!(plain.status, 400);
    // After the reload the first one is gone.
    assert_eq!(f.ask(&me, Some("view"), None).await.status, 404);
}

#[tokio::test]
async fn password_and_confirmation_are_asked_for_as_the_profile_says() {
    let f = Fixture::new("stepup").await;
    let me = f.login().await;
    let all = ["console-admin", "console-lab"];
    f.rpcd.groups.lock().unwrap().extend(all);

    // Logging in is not entering the password again, nor is a wrong one.
    assert!(wants_password(&f.ask(&me, Some("lab"), None).await));
    assert_eq!(f.enter_password(&me, "no").await.status, 401);
    assert!(wants_password(&f.ask(&me, Some("lab"), None).await));
    assert!(f.enter_password(&me, "pw").await.ok);
    assert_eq!(
        ticket(&f.ask(&me, Some("lab"), None).await)["step_up"],
        true
    );
    // It counts for this session only.
    let other = f.login().await;
    assert!(wants_password(&f.ask(&other, Some("lab"), None).await));

    // The question says what the broker knows, whatever the page claims.
    let asked = f.ask(&me, Some("admin"), None).await;
    assert_eq!(asked.status, 428);
    assert!(asked.requires_confirm);
    assert_eq!(
        asked.result,
        Some(json!({"plugin": "Console", "profile": "admin"}))
    );
    let id = asked.confirm_id.expect("confirm_id");
    let again = f.ask(&me, Some("admin"), Some(&id)).await;
    assert!(again.requires_confirm, "nobody has confirmed: {again:?}");
    let id = again.confirm_id.expect("confirm_id");
    let approve = |by: &Login, id: &str| BrokerRequest::ApproveConfirm {
        cookie: by.cookie.clone(),
        csrf: by.csrf.clone(),
        confirm_id: id.into(),
        plugin_ws: None,
    };
    assert_eq!(f.eng.handle(approve(&other, &id)).await.status, 404);
    // The operator was shown something else than what the id is for.
    let shown = |plugin: &str, profile: &str| {
        let mut request = approve(&me, &id);
        if let BrokerRequest::ApproveConfirm { plugin_ws, .. } = &mut request {
            *plugin_ws = Some(PluginWsSession {
                plugin_id: plugin.into(),
                profile: profile.into(),
            });
        }
        request
    };
    for (plugin, profile) in [("native-console", "view"), ("native-other", "admin")] {
        let answer = f.eng.handle(shown(plugin, profile)).await;
        assert_eq!(answer.status, 404, "{plugin} {profile}");
    }
    let still = f.ask(&me, Some("admin"), Some(&id)).await;
    assert!(still.requires_confirm, "nothing was approved: {still:?}");
    let id = still.confirm_id.expect("confirm_id");
    let approval = BrokerRequest::ApproveConfirm {
        cookie: me.cookie.clone(),
        csrf: me.csrf.clone(),
        confirm_id: id.clone(),
        plugin_ws: Some(PluginWsSession {
            plugin_id: "native-console".into(),
            profile: "admin".into(),
        }),
    };
    assert!(f.eng.handle(approval).await.ok);
    let claims = ticket(&f.ask(&me, Some("admin"), Some(&id)).await);
    assert_eq!(claims["requested_profile"], "admin");
    // Once.
    let used = f.ask(&me, Some("admin"), Some(&id)).await;
    assert!(used.requires_confirm);

    // Not for another profile.
    f.rpcd.groups.lock().unwrap().insert("console-guest");
    let id = f.ask(&me, Some("guest"), None).await.confirm_id.unwrap();
    assert!(f.eng.handle(approve(&me, &id)).await.ok);
    let other = f.ask(&me, Some("admin"), Some(&id)).await;
    assert_eq!((other.status, other.result), (403, None));
}

#[tokio::test]
async fn a_session_with_any_group_of_the_plugin_may_connect() {
    let f = Fixture::new("may-connect").await;
    let me = f.login().await;
    let ask = |cookie: &str, plugin: &str| {
        let request = BrokerRequest::AuthorizePluginWs {
            cookie: cookie.into(),
            plugin_id: plugin.into(),
        };
        let eng = Arc::clone(&f.eng);
        async move { eng.handle(request).await.status }
    };
    for group in ["console-view", "console-guest"] {
        *f.rpcd.groups.lock().unwrap() = HashSet::from([group]);
        assert_eq!(ask(&me.cookie, "native-console").await, 200, "{group}");
    }
    // A group of another plugin, then none at all.
    *f.rpcd.groups.lock().unwrap() = HashSet::from(["other-view"]);
    assert_eq!(ask(&me.cookie, "native-console").await, 403);
    f.rpcd.groups.lock().unwrap().clear();
    assert_eq!(ask(&me.cookie, "native-console").await, 403);
    // Where the plugin has profiles, its list of groups counts for nothing.
    f.rpcd.groups.lock().unwrap().insert("console-extra");
    f.install(json!({ "ws_acl_groups": ["console-extra"],
        "ws_profiles": { "view": { "acl": "console-view" } } }))
        .await;
    assert_eq!(ask(&me.cookie, "native-console").await, 403);
    f.install(json!({ "ws_acl_groups": ["console-extra"] }))
        .await;
    assert_eq!(ask(&me.cookie, "native-console").await, 200);

    *f.rpcd.broken.lock().unwrap() = Some(7);
    assert_eq!(ask(&me.cookie, "native-console").await, 503);
    assert_eq!(ask(&me.cookie, "native-other").await, 404);
    assert_eq!(ask(&"0".repeat(64), "native-console").await, 401);
}

/// While an apply waits, rpcd answers a log-in with the session that applied.
#[tokio::test]
async fn entering_the_password_does_not_destroy_a_session_in_use() {
    let f = Fixture::new("probe").await;
    let me = f.login().await;
    f.rpcd.groups.lock().unwrap().insert("console-lab");
    // One of this broker, and one of stock LuCI.
    for session in [("rpcd-0", 301), ("of-luci", 3600)] {
        *f.rpcd.applying.lock().unwrap() = Some(session);
        assert!(f.enter_password(&me, "pw").await.ok);
        // Nor when the check comes to nothing.
        *f.rpcd.no_decoy.lock().unwrap() = true;
        assert_eq!(f.enter_password(&me, "pw").await.status, 503);
        *f.rpcd.no_decoy.lock().unwrap() = false;
        assert!(f.rpcd.destroyed.lock().unwrap().is_empty(), "{session:?}");
    }
    ticket(&f.ask(&me, Some("lab"), None).await);
    // A session that was made for the check only does not stay.
    *f.rpcd.applying.lock().unwrap() = None;
    assert!(f.enter_password(&me, "pw").await.ok);
    assert_eq!(*f.rpcd.destroyed.lock().unwrap(), ["rpcd-1"]);
}

#[tokio::test]
async fn a_password_counts_for_a_limited_time() {
    let limit = Duration::from_millis(300);
    let f = Fixture::with("stale", None, |eng| {
        eng.with_step_up_fresh(Duration::from_millis(300))
    })
    .await;
    let me = f.login().await;
    f.rpcd.groups.lock().unwrap().insert("console-lab");
    assert!(f.enter_password(&me, "pw").await.ok);
    let entered = Instant::now();
    let soon = f.ask(&me, Some("lab"), None).await;
    assert!(soon.ok || entered.elapsed() >= limit, "{soon:?}");
    tokio::time::sleep(limit + Duration::from_millis(50)).await;
    assert!(wants_password(&f.ask(&me, Some("lab"), None).await));
    assert_eq!(
        ticket(&f.ask(&me, Some("view"), None).await)["step_up"],
        false
    );
}

#[tokio::test]
async fn no_ticket_for_a_session_that_ended_while_rpcd_was_asked() {
    let f = Fixture::new("late").await;
    let me = f.login().await;
    let (asked, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *f.rpcd.slow.lock().unwrap() = Some([Arc::clone(&asked), Arc::clone(&go_on)]);
    let leave = async {
        asked.notified().await;
        *f.rpcd.slow.lock().unwrap() = None;
        assert!(f.eng.handle(me.logout()).await.ok);
        go_on.notify_one();
    };
    let (resp, ()) = tokio::join!(f.ask(&me, Some("view"), None), leave);
    assert_eq!(resp.status, 401, "{resp:?}");
    assert!(resp.result.is_none());
}

#[tokio::test]
async fn a_plugin_without_profiles_has_one_for_each_group() {
    let f = Fixture::new("groups").await;
    let me = f.login().await;
    let groups = json!(["console-view", "console-admin"]);
    f.install(json!({"ws_acl_groups": groups})).await;
    let claims = ticket(&f.ask(&me, None, None).await);
    assert_eq!(claims["requested_profile"], "console-view");
    assert_eq!(claims["allowed_profiles"], json!(["console-view"]));
    f.install(json!({"ws_acl_groups": groups, "require_step_up": true}))
        .await;
    assert!(wants_password(&f.ask(&me, None, None).await));
    assert!(f.enter_password(&me, "pw").await.ok);
    assert_eq!(ticket(&f.ask(&me, None, None).await)["step_up"], true);
}

#[tokio::test]
async fn without_a_good_key_there_is_no_ticket_and_no_question() {
    let f = Fixture::new("key").await;
    let me = f.login().await;
    f.rpcd.groups.lock().unwrap().insert("console-admin");
    let path = f.dir.join("keys/console.key");
    let secret = String::from_utf8(KEY.to_vec()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    for _ in 0..2 {
        for profile in ["view", "admin"] {
            let resp = f.ask(&me, Some(profile), None).await;
            assert_eq!(resp.status, 503, "{resp:?}");
            let text = serde_json::to_string(&resp).unwrap();
            assert!(!text.contains(&secret) && !text.contains("console.key"));
        }
        let _ = fs::remove_file(&path);
    }
    // The daemon has made a new one.
    f.write_key(KEY);
    ticket(&f.ask(&me, Some("view"), None).await);
}

#[tokio::test]
async fn a_key_of_somebody_else_or_of_the_gateway_signs_nothing() {
    let probe = std::env::temp_dir().join(format!("lrs-pw-uid-{}", std::process::id()));
    fs::write(&probe, "").unwrap();
    let uid = fs::metadata(&probe).unwrap().uid();
    fs::remove_file(&probe).unwrap();
    let f = Fixture::with("owner", Some(uid + 1), |eng| eng).await;
    let me = f.login().await;
    assert_eq!(f.ask(&me, Some("view"), None).await.status, 503);

    let f = Fixture::with("group", Some(uid), |eng| eng).await;
    let me = f.login().await;
    ticket(&f.ask(&me, Some("view"), None).await);
    let f = Fixture::with("gateway", Some(uid), |eng| {
        let gid = fs::metadata(
            std::env::temp_dir().join(format!("lrs-pw-gateway-{}", std::process::id())),
        );
        eng.with_gateway_gid(Some(gid.unwrap().gid()))
    })
    .await;
    let me = f.login().await;
    assert_eq!(f.ask(&me, Some("view"), None).await.status, 503);
}

/// The daemon: takes one notice per connection and answers each.
fn listen(f: &Fixture) -> UnboundedReceiver<Value> {
    listen_slowly(f, Duration::ZERO)
}

/// Takes its time for each answer, but has several connections at once.
fn listen_slowly(f: &Fixture, pause: Duration) -> UnboundedReceiver<Value> {
    serve_notices(f.socket(), pause).0
}

/// Also tells the largest number of connections there were at a time.
fn serve_notices(socket: PathBuf, pause: Duration) -> (UnboundedReceiver<Value>, Arc<AtomicUsize>) {
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(socket).unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let most = Arc::new(AtomicUsize::new(0));
    let highest = Arc::clone(&most);
    let open_now = Arc::new(());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let mine = Arc::clone(&open_now);
            highest.fetch_max(Arc::strong_count(&open_now) - 1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut frame = vec![0; stream.read_u32().await.unwrap() as usize];
                stream.read_exact(&mut frame).await.unwrap();
                assert_eq!(frame[0], 0x04);
                let message: Value = serde_json::from_slice(&frame[1..]).unwrap();
                assert_eq!(message["op"], "revoke_session");
                let signed = message["signed_revoke"].as_str().unwrap();
                tokio::time::sleep(pause).await;
                tx.send(open(REVOKE, signed)).unwrap();
                // From the answer on the broker may open the next one.
                drop(mine);
                let answer = b"\x04{\"op\":\"revoked\"}";
                stream.write_u32(answer.len() as u32).await.unwrap();
                stream.write_all(answer).await.unwrap();
                // One frame, and nothing after it.
                assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
            });
        }
    });
    (rx, most)
}

/// Puts a second plugin next to the first and gives what its daemon is told.
async fn second_plugin(f: &Fixture) -> UnboundedReceiver<Value> {
    let socket = f.dir.join("sockets/other/plugin.sock");
    fs::create_dir(socket.parent().unwrap()).unwrap();
    let manifest = json!({
        "id": "native-other", "title": "Other", "app_id": "native-other",
        "route": "admin/services/other", "kind": {
            "type": "socket", "socket_path": socket, "ws_socket": socket,
            "ticket_key_path": f.dir.join("keys/console.key"),
            "ws_profiles": { "view": { "acl": "console-view" } },
        },
    });
    fs::write(f.dir.join("apps/other.json"), manifest.to_string()).unwrap();
    f.reload().await;
    serve_notices(socket, Duration::ZERO).0
}

/// The sessions named by the notices that have come so far.
fn told(notices: &mut UnboundedReceiver<Value>) -> HashSet<String> {
    let next = || notices.try_recv().ok();
    std::iter::from_fn(next)
        .map(|n| n["session_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn the_daemon_is_told_when_a_session_ends_whatever_ends_it() {
    let f = Fixture::new("revoke").await;
    let mut notices = listen(&f);
    let wait = Duration::from_secs(5);

    let first = f.enter().await;
    let logout = first.logout();
    assert!(f.eng.handle(logout.clone()).await.ok);
    let notice = tokio::time::timeout(wait, notices.recv()).await.unwrap();
    let notice = notice.unwrap();
    let iat = notice["iat"].as_u64().unwrap();
    let jti = notice["jti"].as_str().unwrap().to_owned();
    assert_eq!(jti.len(), 32);
    assert_eq!(
        notice,
        json!({
            "v": 1, "jti": jti, "plugin_id": "native-console",
            "session_id": first.mgmt_id, "iat": iat, "exp": iat + 30
        })
    );

    // Another session ends one, then rpcd loses the last one.
    let (admin, victim) = (f.enter().await, f.enter().await);
    let revoke = BrokerRequest::RevokeSession {
        cookie: admin.cookie.clone(),
        csrf: admin.csrf.clone(),
        mgmt_id: victim.mgmt_id.clone(),
    };
    assert!(f.eng.handle(revoke).await.ok);
    let notice = tokio::time::timeout(wait, notices.recv()).await.unwrap();
    assert_eq!(notice.unwrap()["session_id"], *victim.mgmt_id);
    *f.rpcd.broken.lock().unwrap() = Some(4);
    f.eng.renew_tick().await;
    let notice = tokio::time::timeout(wait, notices.recv()).await.unwrap();
    assert_eq!(notice.unwrap()["session_id"], *admin.mgmt_id);

    // A session that is gone already ends nothing.
    assert!(f.eng.handle(logout).await.ok);
    let more = tokio::time::timeout(Duration::from_millis(200), notices.recv()).await;
    assert!(more.is_err(), "{more:?}");
}

#[tokio::test]
async fn the_daemon_is_told_when_the_broker_stops() {
    let f = Fixture::new("stop").await;
    let mut notices = listen(&f);
    let sessions = [f.enter().await, f.enter().await];
    let stop = Arc::new(Notify::new());
    let stopped = Arc::clone(&stop);
    let socket = f.dir.join("broker.sock");
    let served = serve_until(&socket, vec![], None, Arc::clone(&f.eng), async move {
        stopped.notified().await;
    });
    stop.notify_one();
    served.await.unwrap();
    // Before it returned, not some time later.
    let told: HashSet<String> = [notices.try_recv(), notices.try_recv()]
        .map(|n| n.unwrap()["session_id"].as_str().unwrap().to_owned())
        .into();
    assert_eq!(told, sessions.map(|s| s.mgmt_id).into());

    // All of many, by a daemon that is slow to answer.
    let f = Fixture::new("stop-slow").await;
    let mut notices = listen_slowly(&f, Duration::from_millis(300));
    for _ in 0..12 {
        f.enter().await;
    }
    let socket = f.dir.join("broker.sock");
    let served = serve_until(&socket, vec![], None, Arc::clone(&f.eng), async {});
    served.await.unwrap();
    assert!((0..12).all(|_| notices.try_recv().is_ok()));

    // A daemon that does not answer holds the stop up for a short time only.
    let f = Fixture::new("stop-deaf").await;
    let _listener = UnixListener::bind(f.socket()).unwrap();
    for _ in 0..12 {
        f.enter().await;
    }
    let start = Instant::now();
    let socket = f.dir.join("broker.sock");
    let served = serve_until(&socket, vec![], None, Arc::clone(&f.eng), async {});
    served.await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn a_plugin_that_is_taken_out_loses_its_sessions() {
    let f = Fixture::new("gone").await;
    let mut notices = listen(&f);
    let me = f.enter().await;
    let soon = Duration::from_millis(200);
    // The same again changes nothing.
    f.reload().await;
    assert!(tokio::time::timeout(soon, notices.recv()).await.is_err());
    fs::remove_file(f.dir.join("apps/console.json")).unwrap();
    f.reload().await;
    let wait = Duration::from_secs(5);
    let notice = tokio::time::timeout(wait, notices.recv()).await.unwrap();
    assert_eq!(notice.unwrap()["session_id"], *me.mgmt_id);

    // Another key or another socket is another daemon.
    let one = json!({"ws_acl_groups": ["console-view"]});
    f.install(one.clone()).await;
    fs::copy(f.dir.join("keys/console.key"), f.dir.join("keys/other.key")).unwrap();
    for (what, name) in [
        ("ticket_key_path", "keys/other.key"),
        ("ws_socket", "sockets/other.sock"),
    ] {
        let mut other = one.clone();
        other[what] = json!(f.dir.join(name));
        f.install(other).await;
        let notice = tokio::time::timeout(wait, notices.recv()).await.unwrap();
        assert_eq!(notice.unwrap()["session_id"], *me.mgmt_id, "{what}");
        f.install(one.clone()).await;
        while tokio::time::timeout(soon, notices.recv()).await.is_ok() {}
    }
}

/// The plugin goes while rpcd is asked about its groups: the daemon has had its
/// last notice, so there is no ticket any more.
#[tokio::test]
async fn no_ticket_for_a_plugin_that_was_taken_out_meanwhile() {
    let f = Fixture::new("late-reload").await;
    let me = f.login().await;
    let [asked, go_on] = [(); 2].map(|()| Arc::new(Notify::new()));
    *f.rpcd.slow.lock().unwrap() = Some([asked.clone(), go_on.clone()]);
    let answer = f.ask(&me, Some("view"), None);
    let reload = async {
        asked.notified().await;
        *f.rpcd.slow.lock().unwrap() = None;
        fs::remove_file(f.dir.join("apps/console.json")).unwrap();
        f.reload().await;
        go_on.notify_one();
    };
    let (answer, ()) = tokio::join!(answer, reload);
    assert_eq!(answer.status, 404, "{answer:?}");
}

/// A reload between the end of a session and its notice.
#[tokio::test]
async fn a_session_that_ends_during_a_reload_is_not_forgotten() {
    let f = Fixture::new("logout-reload").await;
    let mut notices = listen(&f);
    let me = f.enter().await;
    let [asked, go_on] = [(); 2].map(|()| Arc::new(Notify::new()));
    *f.rpcd.slow_destroy.lock().unwrap() = Some([asked.clone(), go_on.clone()]);
    let logout = f.eng.handle(me.logout());
    let reload = async {
        asked.notified().await;
        fs::remove_file(f.dir.join("apps/console.json")).unwrap();
        f.reload().await;
        go_on.notify_one();
    };
    let (answer, ()) = tokio::join!(logout, reload);
    assert!(answer.ok, "{answer:?}");
    let notice = tokio::time::timeout(Duration::from_secs(5), notices.recv()).await;
    assert_eq!(notice.unwrap().unwrap()["session_id"], *me.mgmt_id);
}

#[tokio::test]
async fn a_notice_does_not_leave_the_directory_of_the_sockets() {
    let f = Fixture::new("link").await;
    let outside = f.dir.join("outside.sock");
    let listener = UnixListener::bind(&outside).unwrap();
    symlink(&outside, f.socket()).unwrap();
    let me = f.enter().await;
    assert!(f.eng.handle(me.logout()).await.ok);
    let came = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
    assert!(came.is_err(), "{came:?}");
}

#[tokio::test]
async fn a_daemon_that_does_not_answer_holds_no_logout_up() {
    let f = Fixture::new("deaf").await;
    // It takes the connection and says nothing.
    let _listener = UnixListener::bind(f.socket()).unwrap();
    let me = f.enter().await;
    let start = Instant::now();
    assert!(f.eng.handle(me.logout()).await.ok);
    assert!(start.elapsed() < Duration::from_millis(250));
}

/// Round 4 (B2): any account may log in and out as often as it likes. A plugin
/// was told of each of these sessions, whether it could have anything of it or
/// not.
#[tokio::test]
async fn a_plugin_hears_only_of_sessions_that_had_a_ticket_for_it() {
    let f = Fixture::new("no-ticket").await;
    let mut notices = listen(&f);
    // Another plugin, for which nobody asks for a ticket.
    let mut others = second_plugin(&f).await;
    let me = f.enter().await;
    for _ in 0..20 {
        let other = f.login().await;
        // It may ask, but its account has no right to this profile.
        assert_eq!(f.ask(&other, Some("lab"), None).await.status, 403);
        assert!(f.eng.handle(other.logout()).await.ok);
    }
    assert!(f.eng.handle(me.logout()).await.ok);
    let last = tokio::time::timeout(Duration::from_secs(5), notices.recv()).await;
    assert_eq!(last.unwrap().unwrap()["session_id"], *me.mgmt_id);
    let more = tokio::time::timeout(Duration::from_millis(200), notices.recv()).await;
    assert!(more.is_err(), "{more:?}");
    assert_eq!(told(&mut others), HashSet::new());
}

/// Round 4 (B2): each notice was a connection of its own at once, and enough
/// of them took every descriptor of the broker.
#[tokio::test]
async fn many_notices_wait_for_a_slow_daemon_and_none_is_lost() {
    const AT_ONCE: usize = 16;
    let f = Fixture::new("flood").await;
    let (mut notices, most) = serve_notices(f.socket(), Duration::from_millis(300));
    let mut sessions = Vec::new();
    for _ in 0..100 {
        sessions.push(f.enter().await);
    }
    for session in &sessions {
        assert!(f.eng.handle(session.logout()).await.ok);
    }
    // What could not be ended is not opened.
    let me = f.login().await;
    let refused = f.ask(&me, Some("view"), None).await;

    let mut heard = HashSet::new();
    let start = Instant::now();
    while heard.len() < sessions.len() && start.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        heard.extend(told(&mut notices));
    }
    assert_eq!(heard, sessions.into_iter().map(|s| s.mgmt_id).collect());
    let most = most.load(Ordering::SeqCst);
    assert!((2..=AT_ONCE).contains(&most), "{most}");
    assert_eq!(refused.status, 503, "{refused:?}");
    ticket(&f.ask(&me, Some("view"), None).await);
}

/// A daemon that does not answer takes the time of its own notices only, also
/// when the broker stops and has little of it.
#[tokio::test]
async fn a_deaf_daemon_does_not_keep_the_notices_of_another_one() {
    let f = Fixture::new("two").await;
    let _deaf = UnixListener::bind(f.socket()).unwrap();
    let mut notices = second_plugin(&f).await;
    let mut both = HashSet::new();
    for _ in 0..100 {
        let me = f.enter().await;
        let ask = BrokerRequest::IssuePluginWsTicket {
            cookie: me.cookie.clone(),
            csrf: me.csrf.clone(),
            plugin_id: "native-other".into(),
            requested_profile: None,
            confirm_id: None,
            client_ip: "192.0.2.10".into(),
        };
        assert!(f.eng.handle(ask).await.ok);
        both.insert(me.mgmt_id);
    }
    let start = Instant::now();
    let socket = f.dir.join("broker.sock");
    let served = serve_until(&socket, vec![], None, Arc::clone(&f.eng), async {});
    served.await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(told(&mut notices), both);
}

/// On a Unix socket a full queue is an error at once, and the queue of a small
/// daemon is short.
#[tokio::test]
async fn a_daemon_with_a_short_queue_hears_of_every_session() {
    let f = Fixture::new("queue").await;
    let socket = UnixSocket::new_stream().unwrap();
    socket.bind(f.socket()).unwrap();
    let listener = socket.listen(1).unwrap();
    // One after the other.
    let daemon = tokio::spawn(async move {
        let mut heard = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let mut frame = vec![0; stream.read_u32().await.unwrap() as usize];
            stream.read_exact(&mut frame).await.unwrap();
            stream
                .write_all(&[0, 0, 0, 3, 4, b'{', b'}'])
                .await
                .unwrap();
            heard += 1;
            if heard == 12 {
                return;
            }
        }
    });
    for _ in 0..12 {
        f.enter().await;
    }
    let socket = f.dir.join("broker.sock");
    let served = serve_until(&socket, vec![], None, Arc::clone(&f.eng), async {});
    served.await.unwrap();
    let all = tokio::time::timeout(Duration::from_millis(100), daemon).await;
    all.expect("all of them").unwrap();
}

/// The broker behind its socket, as the gateway reaches it.
struct Served {
    socket: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Served {
    async fn new(f: &Fixture) -> Self {
        let socket = f.dir.join("broker.sock");
        let uid = fs::metadata(&f.dir).unwrap().uid();
        let (path, eng) = (socket.clone(), Arc::clone(&f.eng));
        let task = tokio::spawn(async move {
            let never = std::future::pending();
            serve_until(&path, vec![uid], None, eng, never)
                .await
                .unwrap();
        });
        while !socket.exists() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Self { socket, task }
    }

    async fn send(&self, request: &BrokerRequest) -> UnixStream {
        let mut stream = UnixStream::connect(&self.socket).await.unwrap();
        let line = serde_json::to_string(request).unwrap() + "\n";
        stream.write_all(line.as_bytes()).await.unwrap();
        stream
    }
}

async fn answer(mut stream: UnixStream) -> BrokerResponse {
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    serde_json::from_slice(&answer).unwrap()
}

/// Round 4 (S3): the operator enters the password, closes the dialog and goes
/// away while rpcd still thinks about it. It counted as entered all the same.
#[tokio::test]
async fn a_password_does_not_count_for_somebody_who_has_left() {
    let f = Fixture::new("left").await;
    let me = f.login().await;
    f.rpcd.groups.lock().unwrap().insert("console-lab");
    let broker = Served::new(&f).await;
    let [asked, go_on] = [(); 2].map(|()| Arc::new(Notify::new()));
    *f.rpcd.slow_login.lock().unwrap() = Some([asked.clone(), go_on.clone()]);
    let enter = |password: &str| BrokerRequest::VerifyPassword {
        cookie: me.cookie.clone(),
        csrf: me.csrf.clone(),
        password: password.into(),
        client_ip: "192.0.2.10".into(),
    };
    let soon = Duration::from_millis(50);

    let dialog = broker.send(&enter("pw")).await;
    asked.notified().await;
    drop(dialog);
    tokio::time::sleep(soon).await;
    go_on.notify_one();
    tokio::time::sleep(soon).await;
    // The check itself came to its end and left nothing in rpcd.
    assert_eq!(*f.rpcd.destroyed.lock().unwrap(), ["rpcd-1"]);
    assert!(wants_password(&f.ask(&me, Some("lab"), None).await));

    // Whoever waits for the answer has entered it.
    let dialog = broker.send(&enter("pw")).await;
    asked.notified().await;
    tokio::time::sleep(soon).await;
    go_on.notify_one();
    assert!(answer(dialog).await.ok);
    assert!(f.ask(&me, Some("lab"), None).await.ok);

    // Leaving is no way to guess without being counted.
    for _ in 0..5 {
        let dialog = broker.send(&enter("no")).await;
        asked.notified().await;
        drop(dialog);
        tokio::time::sleep(soon).await;
        go_on.notify_one();
        tokio::time::sleep(soon).await;
    }
    let locked = answer(broker.send(&enter("pw")).await).await;
    assert_eq!(locked.status, 429, "{locked:?}");
}

/// Nobody has the cookie of such a session, but it was in the list of the
/// sessions for half an hour.
#[tokio::test]
async fn a_log_in_of_somebody_who_has_left_makes_no_session() {
    let f = Fixture::new("left-login").await;
    let me = f.login().await;
    let broker = Served::new(&f).await;
    let [asked, go_on] = [(); 2].map(|()| Arc::new(Notify::new()));
    *f.rpcd.slow_login.lock().unwrap() = Some([asked.clone(), go_on.clone()]);
    let login = BrokerRequest::Login {
        username: "root".into(),
        password: "pw".into(),
        client_ip: "192.0.2.10".into(),
        user_agent: "test".into(),
    };
    let sessions = || async {
        let cookie = me.cookie.clone();
        let list = f.eng.handle(BrokerRequest::ListSessions { cookie }).await;
        list.result.unwrap()["sessions"].as_array().unwrap().len()
    };
    for (stays, count) in [(false, 1), (true, 2)] {
        let form = broker.send(&login).await;
        asked.notified().await;
        let form = stays.then_some(form);
        tokio::time::sleep(Duration::from_millis(50)).await;
        go_on.notify_one();
        if let Some(form) = form {
            assert!(answer(form).await.ok);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sessions().await, count);
        assert_eq!(*f.rpcd.destroyed.lock().unwrap(), ["rpcd-1"]);
    }
}
