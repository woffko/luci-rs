//! Async Unix-socket broker server and request dispatcher.

use crate::fs_safe::{
    inspect_backup_tar_gz, run_bounded_command, DEFAULT_MAX_BACKUP_ENTRIES,
    DEFAULT_MAX_BACKUP_UNCOMPRESSED, DEFAULT_MAX_EXEC_OUTPUT,
};
use crate::peercred::{lchown_path, peer_credentials};
use crate::protocol::{BrokerRequest, BrokerResponse, MAX_IPC_REQUEST_BYTES};
use crate::session::{ct_eq, RateLimiter, SessionStore};
use crate::ubus_bridge::{
    extract_rpc_checks, rpcd_access, rpcd_access_triple, rpcd_destroy, rpcd_login, rpcd_renew,
    scrub_sids, LoginError, UbusTransport,
};
use luci_rs_policy::{
    requires_shell_confirm, CapabilityFirewall, Decision, FilePerm, RpcCheck, Violation,
};
use serde_json::{json, Map, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tracing::{error, info, warn};

const MAX_INFLIGHT_CONNS: usize = 32;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(95);
const RENEW_INTERVAL: Duration = Duration::from_secs(60);
const MAX_EXEC_TIMEOUT_SECS: u64 = 120;

/// Core stateful broker engine, decoupled from Unix sockets for clean testing.
#[derive(Debug)]
pub struct BrokerEngine<T: UbusTransport> {
    ubus: T,
    sessions: Mutex<SessionStore>,
    limiter: Mutex<RateLimiter>,
    firewall: RwLock<CapabilityFirewall>,
    /// Allowed root-owned staging directory for `InspectBackup`.
    staging_dir: std::path::PathBuf,
    staging_expected_uid: Option<u32>,
}

impl<T: UbusTransport> BrokerEngine<T> {
    pub fn new(
        ubus: T,
        firewall: CapabilityFirewall,
        staging_dir: impl Into<std::path::PathBuf>,
        staging_expected_uid: Option<u32>,
    ) -> Self {
        Self {
            ubus,
            sessions: Mutex::new(SessionStore::default()),
            limiter: Mutex::new(RateLimiter::default()),
            firewall: RwLock::new(firewall),
            staging_dir: staging_dir.into(),
            staging_expected_uid,
        }
    }

    pub async fn reload_firewall(&self, next: CapabilityFirewall) {
        *self.firewall.write().await = next;
    }

    /// Periodic maintenance tick: destroys expired `rpcd` SIDs and renews live ones.
    pub async fn renew_tick(&self) {
        let (live, expired) = {
            let mut store = self.sessions.lock().await;
            store.live_rpcd_sids(Instant::now())
        };
        for sid in expired {
            rpcd_destroy(&self.ubus, &sid).await;
        }
        for sid in live {
            if !rpcd_renew(&self.ubus, &sid).await {
                let mut store = self.sessions.lock().await;
                store.evict_by_rpcd_sid(&sid);
            }
        }
    }

    pub async fn handle(&self, req: BrokerRequest) -> BrokerResponse {
        match req {
            BrokerRequest::Ping => BrokerResponse::ok(json!({"pong": true})),
            BrokerRequest::Login {
                username,
                password,
                client_ip,
                user_agent,
            } => {
                self.handle_login(&username, &password, &client_ip, &user_agent)
                    .await
            }
            BrokerRequest::Logout { cookie } => self.handle_logout(&cookie).await,
            BrokerRequest::SessionInfo { cookie, touch } => {
                self.handle_session_info(&cookie, touch).await
            }
            BrokerRequest::ListSessions { cookie } => self.handle_list_sessions(&cookie).await,
            BrokerRequest::RevokeSession {
                cookie,
                csrf,
                mgmt_id,
            } => self.handle_revoke_session(&cookie, &csrf, &mgmt_id).await,
            BrokerRequest::VerifyPassword {
                cookie,
                csrf,
                password,
                client_ip,
            } => {
                self.handle_verify_password(&cookie, &csrf, &password, &client_ip)
                    .await
            }
            BrokerRequest::AppRpc {
                cookie,
                csrf,
                app_id,
                object,
                method,
                params,
                shell_confirmed,
            } => {
                self.handle_app_rpc(
                    &cookie,
                    &csrf,
                    &app_id,
                    &object,
                    &method,
                    params,
                    shell_confirmed,
                )
                .await
            }
            BrokerRequest::UciPending { cookie } => self.handle_uci_pending(&cookie).await,
            BrokerRequest::CgiExec {
                cookie,
                csrf,
                app_id,
                command,
                args,
                timeout_secs,
            } => {
                self.handle_cgi_exec(&cookie, &csrf, &app_id, &command, &args, timeout_secs)
                    .await
            }
            BrokerRequest::InspectBackup {
                cookie,
                csrf,
                app_id,
                staged_path,
            } => {
                self.handle_inspect_backup(&cookie, &csrf, &app_id, &staged_path)
                    .await
            }
        }
    }

    async fn handle_login(
        &self,
        username: &str,
        password: &str,
        client_ip: &str,
        user_agent: &str,
    ) -> BrokerResponse {
        let now = Instant::now();
        {
            let mut limiter = self.limiter.lock().await;
            if !limiter.try_acquire(client_ip, now) {
                return BrokerResponse::err(429, "too many login attempts");
            }
        }

        let login_res = rpcd_login(&self.ubus, username, password).await;
        {
            let mut limiter = self.limiter.lock().await;
            limiter.release(client_ip, login_res.is_ok(), Instant::now());
        }

        let rpcd_sid = match login_res {
            Ok(sid) => sid,
            Err(LoginError::InvalidCredentials) => {
                return BrokerResponse::err(401, "invalid username or password");
            }
            Err(LoginError::BackendUnavailable) => {
                return BrokerResponse::err(503, "authentication backend unavailable");
            }
        };

        let created = {
            let mut store = self.sessions.lock().await;
            store.create(
                rpcd_sid,
                username.to_owned(),
                client_ip.to_owned(),
                user_agent.chars().take(256).collect(),
                Instant::now(),
            )
        };
        let (cookie, csrf, mgmt_id, evicted) = match created {
            Ok(v) => v,
            Err(e) => {
                error!("failed to allocate session: {e}");
                return BrokerResponse::err(500, "session allocation failed");
            }
        };
        for old_sid in evicted {
            rpcd_destroy(&self.ubus, &old_sid).await;
        }
        BrokerResponse::ok(json!({
            "cookie": cookie,
            "csrf": csrf,
            "mgmt_id": mgmt_id,
            "username": username,
        }))
    }

    async fn handle_logout(&self, cookie: &str) -> BrokerResponse {
        let sid = {
            let mut store = self.sessions.lock().await;
            store.destroy(cookie)
        };
        if let Some(sid) = sid {
            rpcd_destroy(&self.ubus, &sid).await;
        }
        BrokerResponse::ok(json!({"logged_out": true}))
    }

    async fn lookup_session(
        &self,
        cookie: &str,
        touch: bool,
    ) -> Result<crate::session::Session, Box<BrokerResponse>> {
        let (sess, expired_sid) = {
            let mut store = self.sessions.lock().await;
            store.get(cookie, touch, Instant::now())
        };
        if let Some(sid) = expired_sid {
            rpcd_destroy(&self.ubus, &sid).await;
        }
        sess.ok_or_else(|| Box::new(BrokerResponse::err(401, "session expired or invalid")))
    }

    async fn lookup_authed_csrf(
        &self,
        cookie: &str,
        csrf: &str,
    ) -> Result<crate::session::Session, Box<BrokerResponse>> {
        let sess = self.lookup_session(cookie, true).await?;
        if !ct_eq(sess.csrf.as_bytes(), csrf.as_bytes()) {
            return Err(Box::new(BrokerResponse::err(403, "invalid CSRF token")));
        }
        Ok(sess)
    }

    async fn handle_session_info(&self, cookie: &str, touch: bool) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, touch).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let rem = sess
            .remaining(
                Instant::now(),
                crate::session::IDLE_TIMEOUT,
                crate::session::ABSOLUTE_TIMEOUT,
            )
            .as_secs();
        BrokerResponse::ok(json!({
            "username": sess.username,
            "mgmt_id": sess.mgmt_id,
            "csrf": sess.csrf,
            "remaining_secs": rem,
        }))
    }

    async fn handle_list_sessions(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let can_list_all = rpcd_access(&self.ubus, &sess.rpcd_sid, "ubus", "session", "list")
            .await
            .unwrap_or(false);
        let mut summaries = {
            let mut store = self.sessions.lock().await;
            store.summaries(cookie, Instant::now())
        };
        if !can_list_all {
            summaries.retain(|s| s.username == sess.username);
        }
        BrokerResponse::ok(json!({"sessions": summaries}))
    }

    async fn handle_revoke_session(
        &self,
        cookie: &str,
        csrf: &str,
        mgmt_id: &str,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        // Check target ownership or `session.destroy` grant before revoking.
        let target_owner = {
            let mut store = self.sessions.lock().await;
            store
                .summaries(cookie, Instant::now())
                .into_iter()
                .find(|s| ct_eq(s.mgmt_id.as_bytes(), mgmt_id.as_bytes()))
                .map(|s| s.username)
        };
        let Some(owner) = target_owner else {
            return BrokerResponse::err(404, "session not found");
        };
        if owner != sess.username {
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "ubus", "session", "destroy").await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(
                        403,
                        "not allowed to revoke another account's session",
                    )
                }
                Err(_) => return BrokerResponse::err(503, "ACL verification unavailable"),
            }
        }
        let sid = {
            let mut store = self.sessions.lock().await;
            store.destroy_by_mgmt_id(mgmt_id)
        };
        if let Some(sid) = sid {
            rpcd_destroy(&self.ubus, &sid).await;
            BrokerResponse::ok(json!({"revoked": true}))
        } else {
            BrokerResponse::err(404, "session not found")
        }
    }

    async fn handle_verify_password(
        &self,
        cookie: &str,
        csrf: &str,
        password: &str,
        client_ip: &str,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        {
            let mut limiter = self.limiter.lock().await;
            if !limiter.try_acquire(client_ip, Instant::now()) {
                return BrokerResponse::err(429, "too many verification attempts");
            }
        }
        let res = rpcd_login(&self.ubus, &sess.username, password).await;
        {
            let mut limiter = self.limiter.lock().await;
            limiter.release(client_ip, res.is_ok(), Instant::now());
        }
        match res {
            Ok(probe_sid) => {
                rpcd_destroy(&self.ubus, &probe_sid).await;
                BrokerResponse::ok(json!({"verified": true}))
            }
            Err(LoginError::InvalidCredentials) => BrokerResponse::err(401, "invalid password"),
            Err(LoginError::BackendUnavailable) => {
                BrokerResponse::err(503, "authentication backend unavailable")
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_app_rpc(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        object: &str,
        method: &str,
        mut params: Map<String, Value>,
        shell_confirmed: bool,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };

        // Special handling for `session.access`: evaluate BOTH `AppPolicy` AND
        // `rpcd session.access` so a sandboxed app sees only its intersected rights.
        if object == "session" && method == "access" {
            let scope = params.get("scope").and_then(Value::as_str).unwrap_or("");
            let obj = params.get("object").and_then(Value::as_str).unwrap_or("");
            let func = params.get("function").and_then(Value::as_str).unwrap_or("");
            let app_allows = {
                let fw = self.firewall.read().await;
                let probe_check = match scope {
                    "ubus" => Some(RpcCheck::Ubus {
                        object: obj.to_owned(),
                        method: func.to_owned(),
                    }),
                    "uci" => Some(RpcCheck::Uci {
                        config: obj.to_owned(),
                        write: func == "write",
                    }),
                    "file" => FilePerm::parse(func).map(|perm| RpcCheck::File {
                        path: obj.to_owned(),
                        perm,
                    }),
                    "cgi-io" => Some(RpcCheck::CgiIo { op: obj.to_owned() }),
                    _ => None,
                };
                probe_check.is_some_and(|c| fw.evaluate(app_id, &c).is_allowed())
            };
            if !app_allows {
                return BrokerResponse::ok(json!({"access": false}));
            }
            let rpcd_ok = rpcd_access(&self.ubus, &sess.rpcd_sid, scope, obj, func)
                .await
                .unwrap_or(false);
            return BrokerResponse::ok(json!({"access": rpcd_ok}));
        }

        // 1. Evaluate Per-App Capability Firewall on all extracted checks.
        let checks = extract_rpc_checks(object, method, &params);
        let mut audit_violation: Option<Violation> = None;
        {
            let fw = self.firewall.read().await;
            for check in &checks {
                match fw.evaluate(app_id, check) {
                    Decision::Allow => {}
                    Decision::AllowWithAudit(v) => {
                        warn!(
                            app = %v.app_id,
                            reason = %v.reason,
                            snippet = %v.suggested_acl_snippet,
                            "learning-mode ACL audit violation"
                        );
                        if audit_violation.is_none() {
                            audit_violation = Some(v);
                        }
                    }
                    Decision::Deny(v) => {
                        warn!(
                            app = %v.app_id,
                            reason = %v.reason,
                            "blocked by Capability Firewall"
                        );
                        return BrokerResponse::denied_policy(v);
                    }
                }
            }
        }

        // 2. Enforce out-of-iframe Trusted Shell confirmation on high-risk actions.
        if !shell_confirmed && checks.iter().any(requires_shell_confirm) {
            return BrokerResponse::confirm_required(
                "this privileged action requires confirmation in the main shell",
            );
        }

        // 3. Independently verify every check against the operator's `rpcd` session ACL.
        for check in &checks {
            let (scope, obj, func) = rpcd_access_triple(check);
            match rpcd_access(&self.ubus, &sess.rpcd_sid, scope, &obj, &func).await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied {scope}:{obj}.{func}"));
                }
                Err(_) => {
                    return BrokerResponse::err(503, "rpcd authorization check failed");
                }
            }
        }

        // 4. ALWAYS inject server-side `ubus_rpc_session` — never allow empty/forged sid.
        params.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );

        let timeout = if object == "uci" && method == "apply" {
            Duration::from_secs(35)
        } else {
            Duration::from_secs(15)
        };

        let mut raw = match self
            .ubus
            .call(object, method, params.clone(), timeout)
            .await
        {
            Ok(map) => Value::Object(map),
            Err(luci_rs_ubus::UbusError::Timeout) => {
                return BrokerResponse::err(504, "ubus call timed out");
            }
            Err(luci_rs_ubus::UbusError::Status(se)) => {
                let code = if se.code == luci_rs_ubus::client::STATUS_PERMISSION_DENIED {
                    403
                } else {
                    502
                };
                return BrokerResponse::err(code, se.to_string());
            }
            Err(e) => {
                return BrokerResponse::err(502, e.to_string());
            }
        };

        // 5. Track per-app staged UCI configs and clear other sessions on password change.
        if object == "uci" {
            if matches!(method, "set" | "add" | "delete" | "order" | "rename") {
                if let Some(cfg) = params.get("config").and_then(Value::as_str) {
                    let mut store = self.sessions.lock().await;
                    store.record_staged(cookie, app_id, cfg);
                }
            } else if matches!(method, "revert" | "commit" | "apply") {
                let cfg = params.get("config").and_then(Value::as_str);
                let mut store = self.sessions.lock().await;
                store.clear_staged(cookie, cfg);
            }
        } else if object == "luci" && method == "setPassword" {
            let target_user = params
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or(&sess.username);
            let evicted = {
                let mut store = self.sessions.lock().await;
                store.destroy_account_except(target_user, &sess.mgmt_id)
            };
            for old_sid in evicted {
                rpcd_destroy(&self.ubus, &old_sid).await;
            }
        }

        // 6. Never leak any `ubus_rpc_session` token back out of the broker.
        scrub_sids(&mut raw);
        match audit_violation {
            Some(v) => BrokerResponse::ok_with_audit(raw, v),
            None => BrokerResponse::ok(raw),
        }
    }

    async fn handle_uci_pending(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let mut args = Map::new();
        args.insert("ubus_rpc_session".into(), Value::String(sess.rpcd_sid));
        let changes = match self
            .ubus
            .call("uci", "changes", args, Duration::from_secs(5))
            .await
        {
            Ok(map) => Value::Object(map),
            Err(e) => return BrokerResponse::err(502, e.to_string()),
        };
        BrokerResponse::ok(json!({
            "changes": changes,
            "staged_by_app": sess.staged_by_app,
        }))
    }

    async fn handle_cgi_exec(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        command: &str,
        args: &[String],
        timeout_secs: Option<u64>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if !command.starts_with('/') || command.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return BrokerResponse::err(400, "command must be an absolute path");
        }
        let mut full_cmd = command.to_owned();
        for a in args {
            if a.bytes().any(|b| b == 0) {
                return BrokerResponse::err(400, "argument contains NUL");
            }
            full_cmd.push(' ');
            full_cmd.push_str(a);
        }

        let exec_check = RpcCheck::File {
            path: full_cmd.clone(),
            perm: FilePerm::Exec,
        };
        let cgi_check = RpcCheck::CgiIo { op: "exec".into() };
        let mut audit = None;
        {
            let fw = self.firewall.read().await;
            for check in [&cgi_check, &exec_check] {
                match fw.evaluate(app_id, check) {
                    Decision::Allow => {}
                    Decision::AllowWithAudit(v) => {
                        if audit.is_none() {
                            audit = Some(v);
                        }
                    }
                    Decision::Deny(v) => return BrokerResponse::denied_policy(v),
                }
            }
        }
        match rpcd_access(&self.ubus, &sess.rpcd_sid, "file", &full_cmd, "exec").await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied command execution"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }

        let timeout =
            Duration::from_secs(timeout_secs.unwrap_or(30).clamp(1, MAX_EXEC_TIMEOUT_SECS));
        match run_bounded_command(command, args, timeout, DEFAULT_MAX_EXEC_OUTPUT).await {
            Ok(out) => {
                let res = json!({
                    "code": out.code,
                    "stdout": String::from_utf8_lossy(&out.stdout),
                    "stderr": String::from_utf8_lossy(&out.stderr),
                });
                match audit {
                    Some(v) => BrokerResponse::ok_with_audit(res, v),
                    None => BrokerResponse::ok(res),
                }
            }
            Err(e) => BrokerResponse::err(500, e.to_string()),
        }
    }

    async fn handle_inspect_backup(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        staged_path: &str,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let p = Path::new(staged_path);
        if p.parent() != Some(self.staging_dir.as_path()) {
            return BrokerResponse::err(400, "backup path outside broker staging directory");
        }
        let check = RpcCheck::CgiIo {
            op: "upload".into(),
        };
        {
            let fw = self.firewall.read().await;
            if let Decision::Deny(v) = fw.evaluate(app_id, &check) {
                return BrokerResponse::denied_policy(v);
            }
        }
        match rpcd_access(&self.ubus, &sess.rpcd_sid, "cgi-io", "upload", "read").await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied backup upload inspection"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }
        match inspect_backup_tar_gz(
            p,
            self.staging_expected_uid,
            DEFAULT_MAX_BACKUP_UNCOMPRESSED,
            DEFAULT_MAX_BACKUP_ENTRIES,
        ) {
            Ok(entries) => BrokerResponse::ok(json!({"valid": true, "entries": entries})),
            Err(e) => BrokerResponse::err(422, e.to_string()),
        }
    }
}

/// Runs the Unix-socket broker daemon with `SO_PEERCRED` verification, bounded
/// concurrency (`Semaphore(32)`), and background `rpcd` session renewal.
pub async fn serve<T: UbusTransport>(
    socket_path: &Path,
    allowed_peer_uids: Vec<u32>,
    socket_gid: Option<u32>,
    engine: Arc<BrokerEngine<T>>,
) -> std::io::Result<()> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::remove_file(socket_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let listener = UnixListener::bind(socket_path)?;
    if let Some(gid) = socket_gid {
        lchown_path(socket_path, None, Some(gid))?;
    }
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))?;
    info!(socket = %socket_path.display(), "luci-rs-broker listening");

    // Background rpcd SID renewer & expired-session sweeper.
    let renew_engine = Arc::clone(&engine);
    let renew_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(RENEW_INTERVAL);
        interval.tick().await; // skip immediate tick
        loop {
            interval.tick().await;
            renew_engine.renew_tick().await;
        }
    });

    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_CONNS));
    let allowed = Arc::new(allowed_peer_uids);

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                info!("luci-rs-broker shutting down");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            warn!("broker at capacity ({MAX_INFLIGHT_CONNS}), shedding connection");
                            continue;
                        };
                        let eng = Arc::clone(&engine);
                        let uids = Arc::clone(&allowed);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_connection(stream, &uids, &eng).await {
                                warn!("broker connection error: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        error!("accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    renew_task.abort();
    let _ = fs::remove_file(socket_path);
    Ok(())
}

async fn handle_connection<T: UbusTransport>(
    mut stream: UnixStream,
    allowed_uids: &[u32],
    engine: &BrokerEngine<T>,
) -> std::io::Result<()> {
    let (uid, _gid, _pid) = peer_credentials(&stream)?;
    if !allowed_uids.contains(&uid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refused peer uid {uid}"),
        ));
    }

    let fut = async {
        let (read_half, mut write_half) = stream.split();
        let mut limited = BufReader::new(read_half.take(MAX_IPC_REQUEST_BYTES as u64 + 1));
        let mut line = String::new();
        let n = limited.read_line(&mut line).await?;
        let resp = if n == 0 {
            return Ok(());
        } else if line.len() > MAX_IPC_REQUEST_BYTES {
            BrokerResponse::err(413, "IPC request exceeds 256 KiB cap")
        } else {
            match serde_json::from_str::<BrokerRequest>(&line) {
                Ok(req) => engine.handle(req).await,
                Err(e) => BrokerResponse::err(400, format!("invalid IPC JSON: {e}")),
            }
        };
        let mut encoded = serde_json::to_vec(&resp)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await?;
        write_half.flush().await?;
        Ok(())
    };

    match tokio::time::timeout(IPC_IO_TIMEOUT, fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "IPC request deadline exceeded",
        )),
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = ctrl_c.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ubus_bridge::BoxFuture;
    use luci_rs_policy::{AclSet, MenuIndex, PolicyMode};
    use luci_rs_ubus::UbusError;
    use std::sync::Mutex as StdMutex;

    type CallLog = Arc<StdMutex<Vec<(String, String, Map<String, Value>)>>>;

    struct FakeUbus {
        log: CallLog,
    }

    impl UbusTransport for FakeUbus {
        fn call<'a>(
            &'a self,
            object: &'a str,
            method: &'a str,
            args: Map<String, Value>,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
            self.log.lock().expect("lock").push((
                object.to_owned(),
                method.to_owned(),
                args.clone(),
            ));
            let out = match (object, method) {
                ("session", "login") => {
                    let pw = args.get("password").and_then(Value::as_str).unwrap_or("");
                    if pw == "routerpass" {
                        json!({"ubus_rpc_session": "rpcd-secret-sid-42"})
                            .as_object()
                            .cloned()
                            .unwrap()
                    } else {
                        Map::new()
                    }
                }
                ("session", "access") => json!({"access": true}).as_object().cloned().unwrap(),
                ("luci.kea", "getStatus") => json!({
                    "running": true,
                    "ubus_rpc_session": "must-be-scrubbed"
                })
                .as_object()
                .cloned()
                .unwrap(),
                _ => Map::new(),
            };
            Box::pin(async move { Ok(out) })
        }
    }

    fn make_engine() -> (BrokerEngine<FakeUbus>, CallLog) {
        let log = Arc::new(StdMutex::new(Vec::new()));
        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-app-kea",
                r#"{
                    "luci-app-kea": {
                        "read": { "ubus": { "luci.kea": ["getStatus"] } },
                        "write": { "uci": ["kea"] }
                    }
                }"#,
            )
            .expect("acl"),
        );
        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-kea",
            r#"{
                "admin/services/kea": {
                    "title": "Kea",
                    "action": { "type": "view", "path": "kea/overview" },
                    "depends": { "acl": ["luci-app-kea"] }
                }
            }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
        let eng = BrokerEngine::new(
            FakeUbus {
                log: Arc::clone(&log),
            },
            fw,
            "/var/run/luci-rs-broker/staging",
            None,
        );
        (eng, log)
    }

    #[tokio::test]
    async fn end_to_end_login_capability_firewall_sid_injection_and_logout() {
        let (eng, log) = make_engine();

        // 1. Login -> returns opaque cookie & csrf (never rpcd_sid)
        let login = eng
            .handle(BrokerRequest::Login {
                username: "root".into(),
                password: "routerpass".into(),
                client_ip: "192.168.1.50".into(),
                user_agent: "TestBrowser".into(),
            })
            .await;
        assert!(login.ok, "{login:?}");
        let res = login.result.expect("login result");
        let cookie = res["cookie"].as_str().expect("cookie").to_owned();
        let csrf = res["csrf"].as_str().expect("csrf").to_owned();
        assert!(!res.to_string().contains("rpcd-secret-sid-42"));

        // 2. Allowed app RPC injects real rpcd_sid and scrubs sid from output
        let rpc = eng
            .handle(BrokerRequest::AppRpc {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-kea".into(),
                object: "luci.kea".into(),
                method: "getStatus".into(),
                params: Map::new(),
                shell_confirmed: false,
            })
            .await;
        assert!(rpc.ok, "{rpc:?}");
        let body = rpc.result.expect("rpc body");
        assert_eq!(body["running"], json!(true));
        assert!(body.get("ubus_rpc_session").is_none());

        // Verify broker injected real rpcd_sid on the wire to ubus
        assert!(log.lock().expect("lock").iter().any(|(o, m, p)| {
            o == "luci.kea"
                && m == "getStatus"
                && p.get("ubus_rpc_session").and_then(Value::as_str) == Some("rpcd-secret-sid-42")
        }));

        // 3. Cross-app escalation from luci-app-kea to firewall UCI write is DENIED
        let denied = eng
            .handle(BrokerRequest::AppRpc {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-kea".into(),
                object: "uci".into(),
                method: "set".into(),
                params: json!({"config": "firewall", "section": "lan", "values": {}})
                    .as_object()
                    .cloned()
                    .unwrap(),
                shell_confirmed: false,
            })
            .await;
        assert!(!denied.ok);
        assert_eq!(denied.status, 403);

        // 4. Immediate session.destroy on logout
        let out = eng
            .handle(BrokerRequest::Logout {
                cookie: cookie.clone(),
            })
            .await;
        assert!(out.ok);
        assert!(log.lock().expect("lock").iter().any(|(o, m, p)| {
            o == "session"
                && m == "destroy"
                && p.get("ubus_rpc_session").and_then(Value::as_str) == Some("rpcd-secret-sid-42")
        }));
    }
}
