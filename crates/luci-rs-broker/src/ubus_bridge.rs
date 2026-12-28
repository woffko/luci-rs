//! Bridge from `luci-rs-broker` to OpenWrt `ubusd` / `rpcd`.
//!
//! Security invariants enforced here:
//! - Every session-scoped call ALWAYS injects `ubus_rpc_session = sid`.
//! - Login decoy probe is **fail-closed** (transport errors reject login rather
//!   than accepting an unverified passwordless account).
//! - Session renewal checks `Phase::Invoke && STATUS_NOT_FOUND` so momentary
//!   `rpcd` restarts (`Phase::Lookup`) never evict live operators.
//! - Responses are scrubbed so raw `ubus_rpc_session` values never leave the broker.

use crate::session::{random_hex_256, SessionStore};
use luci_rs_policy::{FilePerm, RpcCheck};
use luci_rs_ubus::client::{STATUS_NOT_FOUND, STATUS_PERMISSION_DENIED};
use luci_rs_ubus::{Client, Phase, StatusError, UbusError, DEFAULT_SOCKET, DEFAULT_TIMEOUT};
use serde_json::{Map, Value};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::Mutex;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport seam for `ubusd` / `rpcd` (real Unix socket in production, fake in tests).
pub trait UbusTransport: Send + Sync + 'static {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>>;
}

/// Real native binary `ubus` transport over `/var/run/ubus/ubus.sock`.
#[derive(Debug, Clone)]
pub struct NativeUbus {
    socket: PathBuf,
}

impl Default for NativeUbus {
    fn default() -> Self {
        Self::new(DEFAULT_SOCKET)
    }
}

impl NativeUbus {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

impl UbusTransport for NativeUbus {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let socket = self.socket.clone();
        Box::pin(async move { Client::call(&socket, object, method, &args, timeout).await })
    }
}

/// Authenticates `(username, password)` against `rpcd` `session.login`.
///
/// For non-empty passwords, probes with a fresh 256-bit decoy password and
/// **fails closed** on both permissive acceptance AND transport errors.
pub async fn rpcd_login<T: UbusTransport>(
    ubus: &T,
    username: &str,
    password: &str,
    store: &Mutex<SessionStore>,
) -> Result<RpcdSession, LoginError> {
    if username.is_empty()
        || username.len() > 64
        || username.bytes().any(|b| b < 0x20 || b == 0x7f)
        || password.len() > 1024
        || password.bytes().any(|b| b == 0)
    {
        return Err(LoginError::InvalidCredentials);
    }

    let session = call_login(ubus, username, password).await?;

    if !password.is_empty() {
        let decoy = format!(
            "luci-rs-probe-{}",
            random_hex_256().map_err(|_| LoginError::BackendUnavailable)?
        );
        match call_login(ubus, username, &decoy).await {
            // Decoy was rejected -> real password verification actually ran.
            Err(LoginError::InvalidCredentials) => {}
            // Decoy ALSO succeeded -> account has no password / accepts anything!
            Ok(probe) => {
                rpcd_destroy_probe(ubus, &session, store).await;
                rpcd_destroy_probe(ubus, &probe, store).await;
                return Err(LoginError::InvalidCredentials);
            }
            // Transport / lookup error -> fail closed and clean up first sid!
            Err(LoginError::BackendUnavailable) => {
                rpcd_destroy_probe(ubus, &session, store).await;
                return Err(LoginError::BackendUnavailable);
            }
        }
    }

    Ok(session)
}

/// What rpcd has answered to a log-in.
#[derive(Debug, PartialEq, Eq)]
pub struct RpcdSession {
    pub sid: String,
    /// Made for this log-in. While an apply waits for its confirmation, rpcd
    /// answers a log-in of the same account with the session that applied.
    new: bool,
}

/// The time limit in seconds that a log-in asks for. A new session has it; the
/// one of an apply, for instance of stock LuCI, has its own, usually 300 or
/// 3600.
const LOGIN_TIME_LIMIT: u64 = 301;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    InvalidCredentials,
    BackendUnavailable,
}

async fn call_login<T: UbusTransport>(
    ubus: &T,
    username: &str,
    password: &str,
) -> Result<RpcdSession, LoginError> {
    let mut args = Map::new();
    args.insert("username".into(), Value::String(username.to_owned()));
    args.insert("password".into(), Value::String(password.to_owned()));
    args.insert("timeout".into(), LOGIN_TIME_LIMIT.into());
    match ubus.call("session", "login", args, DEFAULT_TIMEOUT).await {
        Ok(res) => match res.get("ubus_rpc_session").and_then(Value::as_str) {
            Some(sid) if !sid.is_empty() => Ok(RpcdSession {
                sid: sid.to_owned(),
                new: res
                    .get("timeout")
                    .is_none_or(|limit| *limit == LOGIN_TIME_LIMIT),
            }),
            _ => Err(LoginError::InvalidCredentials),
        },
        Err(UbusError::Status(StatusError {
            code: STATUS_PERMISSION_DENIED,
            phase: Phase::Invoke,
            ..
        })) => Err(LoginError::InvalidCredentials),
        Err(_) => Err(LoginError::BackendUnavailable),
    }
}

/// Destroys the session of a log-in that was only a check, unless somebody
/// works with it. Those of `store` have the time limit of a new one.
pub async fn rpcd_destroy_probe<T: UbusTransport>(
    ubus: &T,
    session: &RpcdSession,
    store: &Mutex<SessionStore>,
) {
    if session.new && !store.lock().await.uses_rpcd_sid(&session.sid) {
        rpcd_destroy(ubus, &session.sid).await;
    }
}

/// Immediately destroys an `rpcd` session id (best-effort).
pub async fn rpcd_destroy<T: UbusTransport>(ubus: &T, sid: &str) {
    let mut args = Map::new();
    args.insert("ubus_rpc_session".into(), Value::String(sid.to_owned()));
    let _ = ubus
        .call("session", "destroy", args, Duration::from_secs(3))
        .await;
}

/// Touches `sid` in `rpcd` to reset its 300s inactivity timer.
/// Returns `false` ONLY when `rpcd` positively answers `STATUS_NOT_FOUND` on
/// `Phase::Invoke` (never on `Phase::Lookup` during an `rpcd` restart!).
pub async fn rpcd_renew<T: UbusTransport>(ubus: &T, sid: &str) -> bool {
    let mut args = Map::new();
    args.insert("ubus_rpc_session".into(), Value::String(sid.to_owned()));
    args.insert("scope".into(), Value::String("ubus".into()));
    args.insert("object".into(), Value::String("session".into()));
    args.insert("function".into(), Value::String("access".into()));
    !matches!(
        ubus.call("session", "access", args, Duration::from_secs(5))
            .await,
        Err(UbusError::Status(StatusError {
            code: STATUS_NOT_FOUND,
            phase: Phase::Invoke,
            ..
        }))
    )
}

/// Checks `rpcd` `session.access` for `(sid, scope, object, function)`.
/// Fail-closed: any error or missing `access: true` returns `Ok(false)` / `Err`.
pub async fn rpcd_access<T: UbusTransport>(
    ubus: &T,
    sid: &str,
    scope: &str,
    object: &str,
    function: &str,
) -> Result<bool, UbusError> {
    // rpcd `file.exec` and cgi-io accept an `exec` grant on the executable
    // alone (any arguments) before they look for one on the whole command line.
    if scope == "file" && function == "exec" {
        if let Some(exe) = object.split_whitespace().next().filter(|e| *e != object) {
            if rpcd_access_one(ubus, sid, scope, exe, function).await? {
                return Ok(true);
            }
        }
    }
    rpcd_access_one(ubus, sid, scope, object, function).await
}

async fn rpcd_access_one<T: UbusTransport>(
    ubus: &T,
    sid: &str,
    scope: &str,
    object: &str,
    function: &str,
) -> Result<bool, UbusError> {
    let mut args = Map::new();
    args.insert("ubus_rpc_session".into(), Value::String(sid.to_owned()));
    args.insert("scope".into(), Value::String(scope.to_owned()));
    args.insert("object".into(), Value::String(object.to_owned()));
    args.insert("function".into(), Value::String(function.to_owned()));
    let res = ubus
        .call("session", "access", args, Duration::from_secs(5))
        .await?;
    Ok(res.get("access").and_then(Value::as_bool).unwrap_or(false))
}

/// Extracts all Capability Firewall checks required by a `(object, method, params)` RPC.
///
/// Mirrors OpenWrt `rpcd` semantics:
/// - `uci.*` with a `config` parameter is authorized strictly at the `uci` config scope
///   (because real OpenWrt `acl.d/*.json` files grant `"uci": ["kea"]`, not `"ubus": {"uci": ["set"]}`).
/// - `file.*` with a `path`/`command` parameter is authorized strictly at the `file` path scope.
/// - Config-less `uci.{apply,commit,revert}` emits `ubus:uci.<method>`, which the firewall permits
///   only if the app holds at least one `write.uci` grant.
pub fn extract_rpc_checks(
    object: &str,
    method: &str,
    params: &Map<String, Value>,
) -> Vec<RpcCheck> {
    match object {
        "uci" => {
            let write = matches!(
                method,
                "set" | "add" | "delete" | "order" | "rename" | "revert" | "commit" | "apply"
            );
            // rpcd acts on the whole session for these and ignores a
            // `config` attribute. They are never the read of one config,
            // whatever the caller adds to the call.
            let whole_session =
                matches!(method, "apply" | "confirm" | "rollback" | "reload_config");
            if let Some(cfg) = params
                .get("config")
                .and_then(Value::as_str)
                .filter(|_| !whole_session)
            {
                return vec![RpcCheck::Uci {
                    config: cfg.to_owned(),
                    write,
                }];
            }
            vec![RpcCheck::Ubus {
                object: "uci".to_owned(),
                method: method.to_owned(),
            }]
        }
        "file" => {
            let perm = match method {
                "read" | "md5" => Some(FilePerm::Read),
                "write" => Some(FilePerm::Write),
                "list" => Some(FilePerm::List),
                "stat" | "lstat" => Some(FilePerm::Stat),
                "remove" => Some(FilePerm::Remove),
                "exec" => Some(FilePerm::Exec),
                _ => None,
            };
            if let Some(perm) = perm {
                if perm == FilePerm::Exec {
                    if let Some(cmd) = params.get("command").and_then(Value::as_str) {
                        let mut full = cmd.to_owned();
                        if let Some(arr) = params.get("params").and_then(Value::as_array) {
                            for arg in arr.iter().filter_map(Value::as_str) {
                                full.push(' ');
                                full.push_str(arg);
                            }
                        }
                        return vec![RpcCheck::File { path: full, perm }];
                    }
                } else if let Some(path) = params.get("path").and_then(Value::as_str) {
                    return vec![RpcCheck::File {
                        path: path.to_owned(),
                        perm,
                    }];
                }
            }
            // Fail-closed if required `path`/`command` is missing.
            vec![RpcCheck::Ubus {
                object: "file".to_owned(),
                method: method.to_owned(),
            }]
        }
        _ => vec![RpcCheck::Ubus {
            object: object.to_owned(),
            method: method.to_owned(),
        }],
    }
}

/// Maps an [`RpcCheck`] to the `(scope, object, function)` triple for `rpcd session.access`.
pub fn rpcd_access_triple(check: &RpcCheck) -> (&'static str, String, String) {
    match check {
        RpcCheck::Ubus { object, method } => ("ubus", object.clone(), method.clone()),
        RpcCheck::Uci { config, write } => (
            "uci",
            config.clone(),
            if *write { "write" } else { "read" }.to_owned(),
        ),
        // rpcd checks `file.stat` against `list` and `file.remove` against `write`.
        RpcCheck::File { path, perm } => {
            let function = match perm {
                FilePerm::Stat => "list",
                FilePerm::Remove => "write",
                other => other.as_str(),
            };
            ("file", path.clone(), function.to_owned())
        }
        // cgi-io asks for `write` on `upload` and for `read` on everything else.
        RpcCheck::CgiIo { op } => (
            "cgi-io",
            op.clone(),
            if op == "upload" { "write" } else { "read" }.to_owned(),
        ),
    }
}

/// Recursively strips any `ubus_rpc_session` key from RPC JSON responses so
/// raw `rpcd` session IDs can never leak out of `luci-rs-broker`.
pub fn scrub_sids(val: &mut Value) {
    match val {
        Value::Object(map) => {
            map.remove("ubus_rpc_session");
            for v in map.values_mut() {
                scrub_sids(v);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                scrub_sids(v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    /// A `config` attribute added to a call that rpcd applies to the whole
    /// session does not turn it into the read of that config.
    #[test]
    fn session_wide_uci_methods_are_judged_by_method() {
        let with_config = json!({ "config": "luci" });
        let params = with_config.as_object().unwrap();
        for method in ["apply", "confirm", "rollback", "reload_config"] {
            assert_eq!(
                extract_rpc_checks("uci", method, params),
                vec![RpcCheck::Ubus {
                    object: "uci".into(),
                    method: method.into(),
                }],
                "{method}"
            );
        }
        assert_eq!(
            extract_rpc_checks("uci", "get", params),
            vec![RpcCheck::Uci {
                config: "luci".into(),
                write: false,
            }]
        );
        assert_eq!(
            extract_rpc_checks("uci", "set", params),
            vec![RpcCheck::Uci {
                config: "luci".into(),
                write: true,
            }]
        );
    }

    /// `fs.lstat()` of LuCI needs the grant that `fs.stat()` needs: `list` on
    /// the path.
    #[test]
    fn lstat_is_judged_by_the_path_like_stat() {
        let params = json!({ "path": "/etc/hosts" });
        for method in ["stat", "lstat"] {
            let checks = extract_rpc_checks("file", method, params.as_object().unwrap());
            assert_eq!(
                checks,
                vec![RpcCheck::File {
                    path: "/etc/hosts".into(),
                    perm: FilePerm::Stat,
                }],
                "{method}"
            );
            assert_eq!(
                rpcd_access_triple(&checks[0]),
                ("file", "/etc/hosts".to_owned(), "list".to_owned()),
                "{method}"
            );
        }
    }

    type MockHandler = Box<
        dyn Fn(&str, &str, &Map<String, Value>) -> Result<Map<String, Value>, UbusError> + Send,
    >;

    struct MockUbus {
        handler: Arc<Mutex<MockHandler>>,
    }

    impl UbusTransport for MockUbus {
        fn call<'a>(
            &'a self,
            object: &'a str,
            method: &'a str,
            args: Map<String, Value>,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
            let res = (self.handler.lock().expect("lock"))(object, method, &args);
            Box::pin(async move { res })
        }
    }

    #[tokio::test]
    async fn decoy_probe_transport_error_fails_closed_and_destroys_sid() {
        let destroyed = Arc::new(Mutex::new(Vec::<String>::new()));
        let destroyed_c = Arc::clone(&destroyed);
        let calls = Arc::new(Mutex::new(0u32));
        let mock = MockUbus {
            handler: Arc::new(Mutex::new(Box::new(move |obj, meth, args| {
                if obj == "session" && meth == "login" {
                    let mut c = calls.lock().expect("lock");
                    *c += 1;
                    if *c == 1 {
                        return Ok(json!({"ubus_rpc_session": "real-sid-1"})
                            .as_object()
                            .cloned()
                            .unwrap());
                    }
                    // Second call (decoy probe) hits a transport error!
                    return Err(UbusError::Timeout);
                }
                if obj == "session" && meth == "destroy" {
                    if let Some(s) = args.get("ubus_rpc_session").and_then(Value::as_str) {
                        destroyed_c.lock().expect("lock").push(s.to_owned());
                    }
                    return Ok(Map::new());
                }
                Ok(Map::new())
            }))),
        };

        let res = rpcd_login(&mock, "root", "secret", &tokio::sync::Mutex::default()).await;
        assert_eq!(res, Err(LoginError::BackendUnavailable));
        assert_eq!(
            *destroyed.lock().expect("lock"),
            vec!["real-sid-1".to_owned()]
        );
    }

    #[tokio::test]
    async fn renew_keeps_session_on_rpcd_restart_lookup_miss_and_evicts_on_invoke_miss() {
        let mock_restart = MockUbus {
            handler: Arc::new(Mutex::new(Box::new(|_, _, _| {
                Err(UbusError::Status(StatusError {
                    code: STATUS_NOT_FOUND,
                    phase: Phase::Lookup,
                    call: "session".into(),
                }))
            }))),
        };
        assert!(rpcd_renew(&mock_restart, "sid-1").await);

        let mock_expired = MockUbus {
            handler: Arc::new(Mutex::new(Box::new(|_, _, _| {
                Err(UbusError::Status(StatusError {
                    code: STATUS_NOT_FOUND,
                    phase: Phase::Invoke,
                    call: "access".into(),
                }))
            }))),
        };
        assert!(!rpcd_renew(&mock_expired, "sid-1").await);
    }

    #[test]
    fn scrub_sids_removes_nested_session_ids() {
        let mut v = json!({
            "ubus_rpc_session": "top-secret",
            "nested": [{"ubus_rpc_session": "inner-secret", "ok": true}]
        });
        scrub_sids(&mut v);
        assert_eq!(v, json!({"nested": [{"ok": true}]}));
    }
}
