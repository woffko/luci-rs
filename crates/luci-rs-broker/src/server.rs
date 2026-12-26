//! Async Unix-socket broker server and request dispatcher.

use crate::cmdline::{display_command_line, is_pipe_operator, split_command_line};
use crate::confirm::{request_digest, ConfirmOutcome, ConfirmStore};
use crate::cutover::{
    precheck, run_cutover, CutoverHost, CutoverOutcome, CutoverTimings, InertHost, ServerMode,
};
use crate::fs_safe::{
    commit_staged_file, create_staging_file, inspect_backup_tar_gz, open_regular_nofollow,
    read_regular_chunk_locked, run_bounded_command, SafeFsError, DEFAULT_MAX_BACKUP_ENTRIES,
    DEFAULT_MAX_BACKUP_UNCOMPRESSED, DEFAULT_MAX_EXEC_OUTPUT,
};
use crate::peercred::{lchown_path, peer_credentials};
use crate::protocol::{BrokerRequest, BrokerResponse, MAX_IPC_REQUEST_BYTES};
use crate::session::{ct_eq, random_hex_256, AttemptOutcome, RateLimiter, SessionStore};
use crate::ubus_bridge::{
    extract_rpc_checks, rpcd_access, rpcd_access_triple, rpcd_destroy, rpcd_login, rpcd_renew,
    scrub_sids, LoginError, UbusTransport,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use luci_rs_policy::accent::{Accent, HaRole, Surface, ThemeConfig, ThemeMode};
use luci_rs_policy::acl::canonical_clean_path;
use luci_rs_policy::{
    requires_shell_confirm, CapabilityFirewall, CspProfile, Decision, FilePerm, RpcCheck, Violation,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tracing::{error, info, warn};

const MAX_INFLIGHT_CONNS: usize = 32;
/// Time rpcd waits for `uci confirm` before it restores the configuration
/// (the default of LuCI's `luci.apply.rollback`).
const UCI_ROLLBACK_SECS: u64 = 90;
/// `UBUS_STATUS_NO_DATA`: rpcd has no apply waiting for a confirmation.
const UBUS_STATUS_NO_DATA: i32 = 5;

/// Maps a failed ubus call of a broker-driven operation to a response.
fn ubus_failure(what: &str, e: &luci_rs_ubus::UbusError) -> BrokerResponse {
    match e {
        luci_rs_ubus::UbusError::Timeout => BrokerResponse::err(504, format!("{what} timed out")),
        luci_rs_ubus::UbusError::Status(se)
            if se.code == luci_rs_ubus::client::STATUS_PERMISSION_DENIED =>
        {
            BrokerResponse::err(403, format!("{what}: permission denied"))
        }
        other => BrokerResponse::err(502, format!("{what} failed: {other}")),
    }
}

/// The answer for a call that ended with a ubus status code. That code is
/// the result of the call, not a transport failure: the page gets it as
/// LuCI's rpc layer expects it, e.g. 4 for a missing file.
fn ubus_status_response(code: i32) -> BrokerResponse {
    let mut resp = BrokerResponse::err(200, format!("ubus status {code}"));
    resp.result = Some(json!({ "ubus_status": code }));
    resp
}

const UBUS_STATUS_NOT_FOUND: i32 = 4;

/// Where `rpcd` looks for a `file.exec` command that is given without a
/// path: the `PATH` procd gives its services.
const RPCD_EXEC_PATH: &[&str] = &["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// What `rpcd` would run for the `command` of `file.exec`
/// (`rpc_file_exec_lookup`): the string itself when it is the absolute path
/// of an executable regular file, else the first such file of that name in
/// the search path. `None` is rpcd's "not found".
fn resolve_executable(command: &str, search: &[&str]) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    let is_executable_file = |path: &str| {
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o100 != 0)
    };
    if command.is_empty() || command.len() >= 4096 || command.contains('\0') {
        return None;
    }
    if command.starts_with('/') {
        return is_executable_file(command).then(|| command.to_owned());
    }
    search
        .iter()
        .map(|dir| format!("{dir}/{command}"))
        .find(|candidate| is_executable_file(candidate))
}

/// Deadline for one IPC request including its handling. Must exceed
/// `MAX_EXEC_TIMEOUT_SECS`; the gateway waits a little longer still.
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(130);
const RENEW_INTERVAL: Duration = Duration::from_secs(60);
const MAX_EXEC_TIMEOUT_SECS: u64 = 120;
const MAX_CHUNK_BYTES: usize = 128 * 1024;
const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONCURRENT_UPLOADS: usize = 8;
const UPLOAD_TTL: Duration = Duration::from_secs(5 * 60);
/// ACL group that stock LuCI requires for the Custom Commands pages.
const COMMANDS_ACL_GROUP: &str = "luci-app-commands";
const MAX_COMMAND_ARGS: usize = 256;
const MAX_PLUGIN_ACL_GROUPS: usize = 16;

/// The account whose password a completed ubus call has changed, if any.
///
/// - `luci setPassword {username, password}` always completes and reports the
///   outcome in `result`; only `true` is a change.
/// - `rpc-sys password_set {user, password}` returns no data and fails with a
///   ubus status, so reaching this point at all means it succeeded.
fn changed_password_account<'a>(
    object: &str,
    method: &str,
    params: &'a Map<String, Value>,
    result: &Value,
    caller: &'a str,
) -> Option<&'a str> {
    let user_from = |key: &str| params.get(key).and_then(Value::as_str);
    match (object, method) {
        ("luci", "setPassword") => (result.get("result") == Some(&Value::Bool(true)))
            .then(|| user_from("username").unwrap_or(caller)),
        ("rpc-sys", "password_set") => user_from("user"),
        _ => None,
    }
}

/// What a login attempt means for the rate limiter: only a rejection by the
/// backend counts against the client, an unreachable backend does not.
fn attempt_outcome<T>(res: &Result<T, LoginError>) -> AttemptOutcome {
    match res {
        Ok(_) => AttemptOutcome::Success,
        Err(LoginError::InvalidCredentials) => AttemptOutcome::BadCredentials,
        Err(LoginError::BackendUnavailable) => AttemptOutcome::BackendError,
    }
}

#[derive(Debug)]
struct StagedUpload {
    owner_cookie: String,
    dest_path: PathBuf,
    staged_path: PathBuf,
    mode: Option<u32>,
    written: u64,
    last_activity: Instant,
    committed: bool,
}

impl Drop for StagedUpload {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.staged_path);
        }
    }
}

#[derive(Debug, Default)]
struct UploadRegistry {
    uploads: HashMap<String, StagedUpload>,
}

impl UploadRegistry {
    fn prune(&mut self, now: Instant) {
        self.uploads
            .retain(|_, u| now.saturating_duration_since(u.last_activity) < UPLOAD_TTL);
    }
}

/// Core stateful broker engine, decoupled from Unix sockets for clean testing.
#[derive(Debug)]
pub struct BrokerEngine<T: UbusTransport> {
    ubus: T,
    sessions: Mutex<SessionStore>,
    limiter: Mutex<RateLimiter>,
    uploads: Mutex<UploadRegistry>,
    confirms: Mutex<ConfirmStore>,
    firewall: RwLock<CapabilityFirewall>,
    /// Allowed root-owned staging directory for uploads and `InspectBackup`.
    staging_dir: PathBuf,
    staging_expected_uid: Option<u32>,
    cutover_in_progress: Arc<AtomicBool>,
    cutover_host: Arc<dyn CutoverHost>,
    cutover_timings: CutoverTimings,
}

impl<T: UbusTransport> BrokerEngine<T> {
    pub fn new(
        ubus: T,
        firewall: CapabilityFirewall,
        staging_dir: impl Into<PathBuf>,
        staging_expected_uid: Option<u32>,
    ) -> Self {
        Self {
            ubus,
            sessions: Mutex::new(SessionStore::default()),
            limiter: Mutex::new(RateLimiter::default()),
            uploads: Mutex::new(UploadRegistry::default()),
            confirms: Mutex::new(ConfirmStore::default()),
            firewall: RwLock::new(firewall),
            staging_dir: staging_dir.into(),
            staging_expected_uid,
            cutover_in_progress: Arc::new(AtomicBool::new(false)),
            cutover_host: Arc::new(InertHost),
            cutover_timings: CutoverTimings::default(),
        }
    }

    /// Installs the host that the server-mode cutover acts on. Without this
    /// call the engine uses an inert host: no init script is run and nothing
    /// outside the process is touched (the state of unit tests).
    #[must_use]
    pub fn with_cutover_host(
        mut self,
        host: Arc<dyn CutoverHost>,
        timings: CutoverTimings,
    ) -> Self {
        self.cutover_host = host;
        self.cutover_timings = timings;
        self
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
        self.sweep_session_state().await;
    }

    /// Discards staged uploads and pending confirmations that timed out or
    /// whose session no longer exists (expired, revoked, evicted). Runs from
    /// the periodic tick, so an abandoned upload does not stay on disk until
    /// some later upload request happens to prune it.
    pub async fn sweep_session_state(&self) {
        let now = Instant::now();
        // Locks are taken one at a time. A session cookie is random and never
        // reused, so one that is gone when checked stays gone.
        let mut owners: Vec<String> = {
            let mut reg = self.uploads.lock().await;
            reg.prune(now);
            reg.uploads
                .values()
                .map(|u| u.owner_cookie.clone())
                .collect()
        };
        {
            let mut confirms = self.confirms.lock().await;
            confirms.prune(now);
            owners.extend(confirms.session_cookies());
        }
        let gone: std::collections::HashSet<String> = {
            let sessions = self.sessions.lock().await;
            owners
                .into_iter()
                .filter(|cookie| !sessions.contains(cookie))
                .collect()
        };
        if gone.is_empty() {
            return;
        }
        self.uploads
            .lock()
            .await
            .uploads
            .retain(|_, u| !gone.contains(&u.owner_cookie));
        self.confirms
            .lock()
            .await
            .retain_sessions(|cookie| !gone.contains(cookie));
    }

    /// Removes staged upload files left behind by an earlier run of the
    /// daemon (a crash or a kill mid-upload). Only files with the name
    /// pattern of staged uploads are touched; returns how many were removed.
    pub fn purge_stale_staging(&self) -> usize {
        let Ok(entries) = fs::read_dir(&self.staging_dir) else {
            return 0;
        };
        let mut removed = 0;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let is_staged_upload = name
                .strip_prefix("upload-")
                .and_then(|rest| rest.strip_suffix(".part"))
                .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
            // `symlink_metadata` does not follow links; only regular files go.
            let is_file = entry
                .path()
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_file());
            if is_staged_upload && is_file && fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
        removed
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
                confirm_id,
            } => {
                self.handle_app_rpc(
                    &cookie,
                    &csrf,
                    &app_id,
                    &object,
                    &method,
                    params,
                    confirm_id.as_deref(),
                )
                .await
            }
            BrokerRequest::AuthorizePlugin {
                cookie,
                csrf,
                required_acl,
            } => {
                self.handle_authorize_plugin(&cookie, &csrf, &required_acl)
                    .await
            }
            BrokerRequest::ApproveConfirm {
                cookie,
                csrf,
                confirm_id,
            } => {
                self.handle_approve_confirm(&cookie, &csrf, &confirm_id)
                    .await
            }
            BrokerRequest::UciPending { cookie } => self.handle_uci_pending(&cookie).await,
            BrokerRequest::UciApply {
                cookie,
                csrf,
                app_id,
                rollback,
            } => {
                self.handle_uci_apply(&cookie, &csrf, &app_id, rollback)
                    .await
            }
            BrokerRequest::UciConfirm { cookie, csrf } => {
                self.handle_uci_confirm(&cookie, &csrf).await
            }
            BrokerRequest::UciRevert {
                cookie,
                csrf,
                app_id,
            } => self.handle_uci_revert(&cookie, &csrf, &app_id).await,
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
            BrokerRequest::AuthorizeWs { cookie, app_id } => {
                self.handle_authorize_ws(&cookie, &app_id).await
            }
            BrokerRequest::AuthorizeDownload {
                cookie,
                csrf,
                app_id,
                path,
            } => {
                self.handle_authorize_download(&cookie, &csrf, &app_id, &path)
                    .await
            }
            BrokerRequest::ReadDownloadChunk {
                cookie,
                app_id,
                path,
                expected_dev,
                expected_ino,
                offset,
                max_len,
            } => {
                self.handle_read_download_chunk(
                    &cookie,
                    &app_id,
                    &path,
                    expected_dev,
                    expected_ino,
                    offset,
                    max_len,
                )
                .await
            }
            BrokerRequest::UploadBegin {
                cookie,
                csrf,
                app_id,
                dest_path,
                mode,
                confirm_id,
            } => {
                self.handle_upload_begin(
                    &cookie,
                    &csrf,
                    &app_id,
                    &dest_path,
                    mode,
                    confirm_id.as_deref(),
                )
                .await
            }
            BrokerRequest::UploadChunk {
                cookie,
                upload_id,
                data_b64,
            } => {
                self.handle_upload_chunk(&cookie, &upload_id, &data_b64)
                    .await
            }
            BrokerRequest::UploadFinish { cookie, upload_id } => {
                self.handle_upload_finish(&cookie, &upload_id).await
            }
            BrokerRequest::UploadAbort { cookie, upload_id } => {
                self.handle_upload_abort(&cookie, &upload_id).await
            }
            BrokerRequest::GetTheme { cookie } => self.handle_get_theme(&cookie).await,
            BrokerRequest::SetTheme {
                cookie,
                csrf,
                mode,
                surface,
                accent,
                ha_role_accent,
            } => {
                self.handle_set_theme(&cookie, &csrf, &mode, &surface, &accent, ha_role_accent)
                    .await
            }
            BrokerRequest::RunConfiguredCommand {
                cookie,
                csrf,
                section_id,
                extra_args,
                confirm_id,
            } => {
                self.handle_run_configured_command(
                    &cookie,
                    &csrf,
                    &section_id,
                    &extra_args,
                    confirm_id.as_deref(),
                )
                .await
            }
            BrokerRequest::FilterMenuRoutes { cookie } => {
                self.handle_filter_menu_routes(&cookie).await
            }
            BrokerRequest::GetServerMode { cookie } => self.handle_get_server_mode(&cookie).await,
            BrokerRequest::SetServerMode {
                cookie,
                csrf,
                replace_luci,
                https_port,
                http_port,
                redirect_https,
                confirm_id,
            } => {
                self.handle_set_server_mode(
                    &cookie,
                    &csrf,
                    replace_luci,
                    https_port,
                    http_port,
                    redirect_https,
                    confirm_id.as_deref(),
                )
                .await
            }
        }
    }

    /// Enforces a broker-held confirmation for a high-risk request.
    ///
    /// Returns `None` when an approved confirmation for exactly this request
    /// (`description`) was presented; it is consumed. Otherwise returns the
    /// response to send: 428 with a new pending `confirm_id`, or 403 when the
    /// presented confirmation was approved for a different request.
    async fn confirmation_gate(
        &self,
        cookie: &str,
        presented: Option<&str>,
        description: &Value,
        message: &str,
    ) -> Option<BrokerResponse> {
        let presented = presented.filter(|id| {
            !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
        });
        let digest = request_digest(description);
        let outcome = {
            let mut store = self.confirms.lock().await;
            store.check(cookie, digest, presented, Instant::now(), || {
                // 128 bits of the 256-bit CSPRNG value.
                random_hex_256().map(|mut id| {
                    id.truncate(32);
                    id
                })
            })
        };
        match outcome {
            Ok(ConfirmOutcome::Confirmed) => None,
            Ok(ConfirmOutcome::Required(id)) => Some(BrokerResponse::confirm_required(message, id)),
            Ok(ConfirmOutcome::Mismatch) => Some(BrokerResponse::err(
                403,
                "confirmation does not match this request",
            )),
            Err(e) => Some(BrokerResponse::err(
                500,
                format!("confirmation id allocation failed: {e}"),
            )),
        }
    }

    /// Approves a pending confirmation of the caller's own session. The
    /// gateway exposes this only to the Trusted Shell; the sandbox bridge has
    /// no message that reaches it.
    async fn handle_approve_confirm(
        &self,
        cookie: &str,
        csrf: &str,
        confirm_id: &str,
    ) -> BrokerResponse {
        if let Err(resp) = self.lookup_authed_csrf(cookie, csrf).await {
            return *resp;
        }
        let approved = {
            let mut store = self.confirms.lock().await;
            store.approve(cookie, confirm_id, Instant::now())
        };
        if approved {
            BrokerResponse::ok(json!({"approved": true}))
        } else {
            BrokerResponse::err(404, "confirmation not found or expired")
        }
    }

    /// Authorizes a socket-plugin action: the session must hold every ACL
    /// group the plugin requires (membership as rpcd reports it through the
    /// `access-group` scope). Fails closed: an empty list, a denied group or
    /// an rpcd error is a failure status.
    ///
    /// The result tells whether all groups are also held for writing, so the
    /// plugin can refuse state-changing actions to read-only operators.
    async fn handle_authorize_plugin(
        &self,
        cookie: &str,
        csrf: &str,
        required_acl: &[String],
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if required_acl.is_empty() {
            return BrokerResponse::err(403, "plugin declares no ACL group");
        }
        if required_acl.len() > MAX_PLUGIN_ACL_GROUPS {
            return BrokerResponse::err(400, "too many ACL groups");
        }
        let mut write = true;
        for group in required_acl {
            let valid = !group.is_empty()
                && group.len() <= 64
                && group
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !valid {
                return BrokerResponse::err(400, "invalid ACL group name");
            }
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "access-group", group, "read").await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied ACL group {group}"));
                }
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "access-group", group, "write").await {
                Ok(true) => {}
                Ok(false) => write = false,
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        BrokerResponse::ok(json!({
            "username": sess.username,
            "write": write,
        }))
    }

    async fn read_server_mode_uci(&self, rpcd_sid: &str) -> (bool, u16, u16, bool) {
        let mut coexist = true;
        let mut https_port: u16 = 8443;
        let mut http_port: u16 = 80;
        let mut redirect_https = true;

        let mut args = Map::new();
        args.insert(
            "ubus_rpc_session".into(),
            Value::String(rpcd_sid.to_owned()),
        );
        args.insert("config".into(), Value::String("luci-rs".into()));
        args.insert("section".into(), Value::String("main".into()));
        if let Ok(map) = self
            .ubus
            .call("uci", "get", args, Duration::from_secs(2))
            .await
        {
            if let Some(vals) = map.get("values").and_then(Value::as_object) {
                if let Some(c) = vals.get("coexist").and_then(Value::as_str) {
                    coexist = matches!(c, "1" | "true" | "yes" | "on");
                }
                if let Some(p) = vals
                    .get("https_port")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                {
                    https_port = p;
                }
                if let Some(p) = vals
                    .get("http_port")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                {
                    http_port = p;
                }
                if let Some(r) = vals.get("redirect_https").and_then(Value::as_str) {
                    redirect_https = matches!(r, "1" | "true" | "yes" | "on");
                }
            }
        }
        (coexist, https_port, http_port, redirect_https)
    }

    async fn handle_get_server_mode(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let (coexist, https_port, http_port, redirect_https) =
            self.read_server_mode_uci(&sess.rpcd_sid).await;
        let uhttpd_path = Path::new("/etc/init.d/uhttpd");
        let uhttpd_installed = uhttpd_path.is_file();
        let uhttpd_running = if uhttpd_installed {
            run_bounded_command(
                "/etc/init.d/uhttpd",
                &["running".to_owned()],
                Duration::from_secs(3),
                4096,
            )
            .await
            .is_ok_and(|out| out.code == Some(0))
        } else {
            false
        };
        BrokerResponse::ok(json!({
            "coexist": coexist,
            "https_port": https_port,
            "http_port": http_port,
            "redirect_https": redirect_https,
            "uhttpd_installed": uhttpd_installed,
            "uhttpd_running": uhttpd_running,
            "cutover_in_progress": self.cutover_in_progress.load(Ordering::Acquire),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_set_server_mode(
        &self,
        cookie: &str,
        csrf: &str,
        replace_luci: bool,
        https_port_opt: Option<u16>,
        http_port_opt: Option<u16>,
        redirect_https_opt: Option<bool>,
        confirm_id: Option<&str>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };

        // Verify operator rpcd ACL (must hold `luci-rs-admin` / superuser write rights).
        for (scope, obj, func) in [
            ("uci", "luci-rs", "write"),
            ("ubus", "luci", "setInitAction"),
        ] {
            match rpcd_access(&self.ubus, &sess.rpcd_sid, scope, obj, func).await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied {scope}:{obj}:{func}"));
                }
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }

        let target = ServerMode {
            coexist: !replace_luci,
            https_port: https_port_opt.unwrap_or(if replace_luci { 443 } else { 8443 }),
            http_port: http_port_opt.unwrap_or(80),
            redirect_https: redirect_https_opt.unwrap_or(true),
        };
        if let Err(msg) = target.validate() {
            return BrokerResponse::err(400, msg);
        }
        // Refuse before anything is changed (and before the operator is asked
        // to confirm) when a port luci-rs is to listen on belongs to another
        // program.
        if let Err(msg) = precheck(self.cutover_host.as_ref(), &target).await {
            return BrokerResponse::err(409, msg);
        }

        if let Some(resp) = self
            .confirmation_gate(
                cookie,
                confirm_id,
                &json!([
                    "server-mode",
                    replace_luci,
                    https_port_opt,
                    http_port_opt,
                    redirect_https_opt
                ]),
                "changing the WebUI listening port requires confirmation in the main shell",
            )
            .await
        {
            return resp;
        }

        if self
            .cutover_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return BrokerResponse::err(409, "port cutover is already in progress");
        }

        let (prev_coexist, prev_https, prev_http, prev_redirect) =
            self.read_server_mode_uci(&sess.rpcd_sid).await;
        let prev = ServerMode {
            coexist: prev_coexist,
            https_port: prev_https,
            http_port: prev_http,
            redirect_https: prev_redirect,
        };

        let mut set_args = Map::new();
        set_args.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        set_args.insert("config".into(), Value::String("luci-rs".into()));
        set_args.insert("section".into(), Value::String("main".into()));
        set_args.insert(
            "values".into(),
            json!({
                "coexist": if target.coexist { "1" } else { "0" },
                "https_port": target.https_port.to_string(),
                "http_port": target.http_port.to_string(),
                "redirect_https": if target.redirect_https { "1" } else { "0" },
            }),
        );
        if let Err(e) = self
            .ubus
            .call("uci", "set", set_args, Duration::from_secs(3))
            .await
        {
            self.cutover_in_progress.store(false, Ordering::Release);
            return BrokerResponse::err(502, format!("failed to update luci-rs UCI: {e}"));
        }

        let mut commit_args = Map::new();
        commit_args.insert("ubus_rpc_session".into(), Value::String(sess.rpcd_sid));
        commit_args.insert("config".into(), Value::String("luci-rs".into()));
        if let Err(e) = self
            .ubus
            .call("uci", "commit", commit_args, Duration::from_secs(3))
            .await
        {
            self.cutover_in_progress.store(false, Ordering::Release);
            return BrokerResponse::err(502, format!("failed to commit luci-rs UCI: {e}"));
        }

        // Perform the actual service restart & rollback check in a detached task AFTER
        // returning 200 OK so the browser receives the redirect instructions cleanly.
        if self.cutover_host.has_service("luci-rs") {
            let flag = Arc::clone(&self.cutover_in_progress);
            let host = Arc::clone(&self.cutover_host);
            let timings = self.cutover_timings;
            tokio::spawn(async move {
                struct FlagGuard(Arc<AtomicBool>);
                impl Drop for FlagGuard {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _guard = FlagGuard(flag);
                match run_cutover(host.as_ref(), prev, target, timings).await {
                    CutoverOutcome::Switched => info!(
                        coexist = target.coexist,
                        https_port = target.https_port,
                        "luci-rs port cutover succeeded"
                    ),
                    CutoverOutcome::RolledBack(reason) => warn!(
                        https_port = target.https_port,
                        "luci-rs port cutover rolled back: {reason}"
                    ),
                }
            });
        } else {
            self.cutover_in_progress.store(false, Ordering::Release);
        }

        BrokerResponse::ok(json!({
            "coexist": target.coexist,
            "https_port": target.https_port,
            "http_port": target.http_port,
            "redirect_https": target.redirect_https,
            "redirect_delay_ms": 2200,
        }))
    }

    /// Evaluates the `depends` of the menu entries the broker itself loaded
    /// from `menu.d` (the gateway supplies no paths), like LuCI's dispatcher:
    /// `fs` and `uci` with root's view of the system, `acl` against the ACL
    /// groups rpcd granted to the session.
    async fn handle_filter_menu_routes(&self, cookie: &str) -> BrokerResponse {
        const MAX_UCI_CONFIGS: usize = 64;

        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let depends = self.firewall.read().await.menu_depends().clone();

        // UCI configs named by any `depends.uci`, read once each.
        let mut configs: std::collections::BTreeMap<String, Option<Map<String, Value>>> =
            std::collections::BTreeMap::new();
        for dep in depends.values() {
            for name in dep.uci_configs() {
                if configs.len() < MAX_UCI_CONFIGS && !configs.contains_key(name) {
                    configs.insert(name.to_owned(), None);
                }
            }
        }
        for (name, slot) in &mut configs {
            let mut args = Map::new();
            args.insert("config".into(), Value::String(name.clone()));
            if let Ok(mut reply) = self
                .ubus
                .call("uci", "get", args, Duration::from_secs(2))
                .await
            {
                if let Some(Value::Object(sections)) = reply.remove("values") {
                    *slot = Some(sections);
                }
            }
        }

        // ACL groups of the session, as rpcd reports them.
        let mut args = Map::new();
        args.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        let granted = match self
            .ubus
            .call("session", "list", args, Duration::from_secs(2))
            .await
        {
            Ok(mut reply) => match reply.remove("acls") {
                Some(Value::Object(mut acls)) => match acls.remove("access-group") {
                    Some(Value::Object(groups)) => groups,
                    _ => Map::new(),
                },
                _ => Map::new(),
            },
            Err(_) => Map::new(),
        };

        let mut excluded = Vec::new();
        let mut denied = Vec::new();
        for (route, dep) in &depends {
            let satisfied = luci_rs_policy::menu::fs_clauses_satisfied(&dep.fs)
                && luci_rs_policy::menu::uci_alternatives_satisfied(&dep.uci, |name| {
                    configs.get(name).and_then(Option::as_ref)
                });
            if !satisfied {
                excluded.push(route.clone());
            } else if !luci_rs_policy::menu::acl_groups_satisfied(&dep.acl, &granted) {
                denied.push(route.clone());
            }
        }
        BrokerResponse::ok(json!({ "excluded": excluded, "denied": denied }))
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
            limiter.release(client_ip, attempt_outcome(&login_res), Instant::now());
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
        self.confirms.lock().await.drop_session(cookie);
        // Staged uploads of this session are discarded with it.
        self.uploads
            .lock()
            .await
            .uploads
            .retain(|_, u| !ct_eq(u.owner_cookie.as_bytes(), cookie.as_bytes()));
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
            limiter.release(client_ip, attempt_outcome(&res), Instant::now());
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
        confirm_id: Option<&str>,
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

        // `rpcd` resolves the executable of `file.exec` before it looks at
        // the ACL. A command that names no executable file is "not found"
        // there, not a permission problem (views probe optional tools this
        // way), and a bare name is checked under its full path.
        let mut resolved_params = None;
        if object == "file" && method == "exec" {
            if let Some(cmd) = params.get("command").and_then(Value::as_str) {
                let Some(resolved) = resolve_executable(cmd, RPCD_EXEC_PATH) else {
                    return ubus_status_response(UBUS_STATUS_NOT_FOUND);
                };
                if resolved != cmd {
                    let mut p = params.clone();
                    p.insert("command".into(), Value::String(resolved));
                    resolved_params = Some(p);
                }
            }
        }

        // 1. Evaluate Per-App Capability Firewall on all extracted checks.
        let checks =
            extract_rpc_checks(object, method, resolved_params.as_ref().unwrap_or(&params));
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
                            check = ?v.check,
                            reason = %v.reason,
                            "blocked by Capability Firewall"
                        );
                        return BrokerResponse::denied_policy(v);
                    }
                }
            }
        }

        // 2. Independently verify every check against the operator's `rpcd` session ACL.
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

        // 3. High-risk actions need a broker-held confirmation that the Trusted
        //    Shell approved for exactly this request (never a caller-set flag).
        if checks.iter().any(requires_shell_confirm) {
            let description = json!(["rpc", app_id, object, method, Value::Object(params.clone())]);
            if let Some(resp) = self
                .confirmation_gate(
                    cookie,
                    confirm_id,
                    &description,
                    "this privileged action requires confirmation in the main shell",
                )
                .await
            {
                return resp;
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
                // A ubus status code is the result of the call, not a
                // transport failure: hand it to the page as LuCI's rpc layer
                // expects it (`ubus_status`), e.g. 4 for a missing file.
                if se.code == luci_rs_ubus::client::STATUS_PERMISSION_DENIED {
                    return BrokerResponse::err(403, se.to_string());
                }
                return ubus_status_response(se.code);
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
        } else if let Some(target_user) =
            changed_password_account(object, method, &params, &raw, &sess.username)
        {
            // The password really changed: end every other session of that
            // account. The caller's own session stays.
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

    /// Names of the configs with staged changes in the rpcd session.
    async fn staged_configs(&self, rpcd_sid: &str) -> Result<Vec<String>, Box<BrokerResponse>> {
        let mut args = Map::new();
        args.insert(
            "ubus_rpc_session".into(),
            Value::String(rpcd_sid.to_owned()),
        );
        match self
            .ubus
            .call("uci", "changes", args, Duration::from_secs(5))
            .await
        {
            Ok(map) => Ok(map
                .get("changes")
                .and_then(Value::as_object)
                .map(|c| c.keys().cloned().collect())
                .unwrap_or_default()),
            Err(e) => Err(Box::new(BrokerResponse::err(502, e.to_string()))),
        }
    }

    /// Policy check for a config-less `uci.<method>` of `app_id`, and for
    /// `apply` the session's rpcd permission.
    ///
    /// The stock `luci-base` ACL lets a session call `uci apply` but neither
    /// `revert` nor `commit`: LuCI's dispatcher performs those itself for any
    /// signed-in session and rpcd checks the write permission of each named
    /// config. The broker does the same, so `revert` and the commits of an
    /// unchecked apply rely on rpcd's per-config check.
    async fn authorize_uci_op(
        &self,
        rpcd_sid: &str,
        app_id: &str,
        method: &str,
    ) -> Result<(), Box<BrokerResponse>> {
        let check = RpcCheck::Ubus {
            object: "uci".to_owned(),
            method: method.to_owned(),
        };
        {
            let fw = self.firewall.read().await;
            if let Decision::Deny(v) = fw.evaluate(app_id, &check) {
                return Err(Box::new(BrokerResponse::denied_policy(v)));
            }
        }
        if method != "apply" {
            return Ok(());
        }
        match rpcd_access(&self.ubus, rpcd_sid, "ubus", "uci", method).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Box::new(BrokerResponse::err(
                403,
                format!("rpcd denied ubus:uci.{method}"),
            ))),
            Err(_) => Err(Box::new(BrokerResponse::err(
                503,
                "rpcd authorization check failed",
            ))),
        }
    }

    /// Applies the staged changes of the session the way LuCI's
    /// `admin/uci/apply_rollback` and `admin/uci/apply_unchecked` do.
    ///
    /// With `rollback`, rpcd keeps a snapshot and restores it unless
    /// `uci confirm` arrives within `UCI_ROLLBACK_SECS`. The caller has to
    /// confirm (`UciConfirm`) once it reached the device again.
    async fn handle_uci_apply(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        rollback: bool,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if let Err(resp) = self.authorize_uci_op(&sess.rpcd_sid, app_id, "apply").await {
            return *resp;
        }
        let configs = match self.staged_configs(&sess.rpcd_sid).await {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        if configs.is_empty() {
            return BrokerResponse::ok(json!({ "applied": false, "configs": [] }));
        }

        let sid = Value::String(sess.rpcd_sid.clone());
        if !rollback {
            for config in &configs {
                let mut args = Map::new();
                args.insert("ubus_rpc_session".into(), sid.clone());
                args.insert("config".into(), Value::String(config.clone()));
                if let Err(e) = self
                    .ubus
                    .call("uci", "commit", args, Duration::from_secs(15))
                    .await
                {
                    return ubus_failure("uci commit", &e);
                }
            }
        }
        let mut args = Map::new();
        args.insert("ubus_rpc_session".into(), sid);
        args.insert("rollback".into(), Value::Bool(rollback));
        if rollback {
            args.insert("timeout".into(), Value::from(UCI_ROLLBACK_SECS));
        }
        if let Err(e) = self
            .ubus
            .call("uci", "apply", args, Duration::from_secs(35))
            .await
        {
            return ubus_failure("uci apply", &e);
        }
        {
            let mut store = self.sessions.lock().await;
            store.clear_staged(cookie, None);
        }
        info!(
            user = %sess.username,
            app = %app_id,
            rollback,
            configs = ?configs,
            "UCI changes applied"
        );
        BrokerResponse::ok(json!({
            "applied": true,
            "rollback": rollback,
            "rollback_secs": if rollback { UCI_ROLLBACK_SECS } else { 0 },
            "configs": configs,
        }))
    }

    /// Confirms the apply-with-rollback of the session. `confirmed: false`
    /// means rpcd has nothing to confirm: there was no such apply, or the
    /// rollback time is over and the previous configuration is back.
    async fn handle_uci_confirm(&self, cookie: &str, csrf: &str) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let mut args = Map::new();
        args.insert("ubus_rpc_session".into(), Value::String(sess.rpcd_sid));
        match self
            .ubus
            .call("uci", "confirm", args, Duration::from_secs(10))
            .await
        {
            Ok(_) => {
                info!(user = %sess.username, "UCI apply confirmed");
                BrokerResponse::ok(json!({ "confirmed": true }))
            }
            Err(luci_rs_ubus::UbusError::Status(se)) if se.code == UBUS_STATUS_NO_DATA => {
                BrokerResponse::ok(json!({ "confirmed": false }))
            }
            Err(e) => ubus_failure("uci confirm", &e),
        }
    }

    /// Discards every staged change of the session (`admin/uci/revert`).
    async fn handle_uci_revert(&self, cookie: &str, csrf: &str, app_id: &str) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if let Err(resp) = self
            .authorize_uci_op(&sess.rpcd_sid, app_id, "revert")
            .await
        {
            return *resp;
        }
        let configs = match self.staged_configs(&sess.rpcd_sid).await {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        for config in &configs {
            let mut args = Map::new();
            args.insert(
                "ubus_rpc_session".into(),
                Value::String(sess.rpcd_sid.clone()),
            );
            args.insert("config".into(), Value::String(config.clone()));
            if let Err(e) = self
                .ubus
                .call("uci", "revert", args, Duration::from_secs(10))
                .await
            {
                return ubus_failure("uci revert", &e);
            }
            let mut store = self.sessions.lock().await;
            store.clear_staged(cookie, Some(config));
        }
        BrokerResponse::ok(json!({ "reverted": configs }))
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
                let mut res = json!({
                    "code": out.code,
                    "stdout": String::from_utf8_lossy(&out.stdout),
                    "stderr": String::from_utf8_lossy(&out.stderr),
                });
                // Output that is not text (an image from rrdtool, an archive)
                // also travels unchanged, for `fs.exec_direct(…, 'blob')`.
                if std::str::from_utf8(&out.stdout).is_err() {
                    res["stdout_b64"] = Value::String(BASE64.encode(&out.stdout));
                }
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
        // Real ACLs grant `cgi-io: ["upload"]` in their `write` section, so
        // that is the function rpcd knows for it.
        match rpcd_access(&self.ubus, &sess.rpcd_sid, "cgi-io", "upload", "write").await {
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

    async fn handle_authorize_ws(&self, cookie: &str, app_id: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if !CspProfile::for_app(app_id).ws_proxy {
            return BrokerResponse::err(403, format!("app '{app_id}' is not allowed WS proxy"));
        }
        // Require write-level ACL on `ttyd` (interactive terminal must not open for read-only accounts).
        let (scope, obj, func) = match app_id {
            "luci-app-ttyd" => ("uci", "ttyd", "write"),
            _ => return BrokerResponse::err(403, "unsupported WS proxy app"),
        };
        match rpcd_access(&self.ubus, &sess.rpcd_sid, scope, obj, func).await {
            Ok(true) => BrokerResponse::ok(json!({
                "authorized": true,
                "username": sess.username,
                "app_id": app_id,
            })),
            Ok(false) => BrokerResponse::err(403, "rpcd denied WebSocket access"),
            Err(_) => BrokerResponse::err(503, "rpcd authorization check failed"),
        }
    }

    async fn handle_authorize_download(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        raw_path: &str,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let Some(canonical) = canonical_clean_path(raw_path) else {
            return BrokerResponse::err(400, "invalid download path");
        };
        let checks = [
            RpcCheck::CgiIo {
                op: "download".into(),
            },
            RpcCheck::File {
                path: canonical.clone(),
                perm: FilePerm::Read,
            },
        ];
        {
            let fw = self.firewall.read().await;
            for check in &checks {
                if let Decision::Deny(v) = fw.evaluate(app_id, check) {
                    return BrokerResponse::denied_policy(v);
                }
            }
        }
        for (scope, obj, func) in [
            ("cgi-io", "download", "read"),
            ("file", canonical.as_str(), "read"),
        ] {
            match rpcd_access(&self.ubus, &sess.rpcd_sid, scope, obj, func).await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied {scope}:{obj}.{func}"));
                }
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        let file = match open_regular_nofollow(Path::new(&canonical), None) {
            Ok(f) => f,
            Err(SafeFsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return BrokerResponse::err(404, "file not found");
            }
            Err(e) => return BrokerResponse::err(403, e.to_string()),
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(e) => return BrokerResponse::err(500, e.to_string()),
        };
        BrokerResponse::ok(json!({
            "path": canonical,
            "size": meta.len(),
            "dev": meta.dev(),
            "ino": meta.ino(),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_read_download_chunk(
        &self,
        cookie: &str,
        app_id: &str,
        raw_path: &str,
        expected_dev: u64,
        expected_ino: u64,
        offset: u64,
        max_len: usize,
    ) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let Some(canonical) = canonical_clean_path(raw_path) else {
            return BrokerResponse::err(400, "invalid download path");
        };
        // Re-verify policy and rpcd access on every chunk (defense in depth).
        {
            let fw = self.firewall.read().await;
            for check in [
                RpcCheck::CgiIo {
                    op: "download".into(),
                },
                RpcCheck::File {
                    path: canonical.clone(),
                    perm: FilePerm::Read,
                },
            ] {
                if let Decision::Deny(v) = fw.evaluate(app_id, &check) {
                    return BrokerResponse::denied_policy(v);
                }
            }
        }
        match rpcd_access(&self.ubus, &sess.rpcd_sid, "file", &canonical, "read").await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied file read"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }

        let capped = max_len.clamp(1, MAX_CHUNK_BYTES);
        match read_regular_chunk_locked(
            Path::new(&canonical),
            expected_dev,
            expected_ino,
            offset,
            capped,
        ) {
            Ok((bytes, eof)) => BrokerResponse::ok(json!({
                "data_b64": BASE64.encode(&bytes),
                "read": bytes.len(),
                "eof": eof,
            })),
            Err(SafeFsError::FileChanged) => {
                BrokerResponse::err(409, "file changed during download")
            }
            Err(SafeFsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                BrokerResponse::err(404, "file not found")
            }
            Err(e) => BrokerResponse::err(500, e.to_string()),
        }
    }

    async fn handle_upload_begin(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        raw_dest: &str,
        mode: Option<u32>,
        confirm_id: Option<&str>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let Some(canonical) = canonical_clean_path(raw_dest) else {
            return BrokerResponse::err(400, "invalid upload destination path");
        };
        let checks = [
            RpcCheck::CgiIo {
                op: "upload".into(),
            },
            RpcCheck::File {
                path: canonical.clone(),
                perm: FilePerm::Write,
            },
        ];
        {
            let fw = self.firewall.read().await;
            for check in &checks {
                if let Decision::Deny(v) = fw.evaluate(app_id, check) {
                    return BrokerResponse::denied_policy(v);
                }
            }
        }
        for (scope, obj, func) in [
            ("cgi-io", "upload", "write"),
            ("file", canonical.as_str(), "write"),
        ] {
            match rpcd_access(&self.ubus, &sess.rpcd_sid, scope, obj, func).await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied {scope}:{obj}.{func}"));
                }
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        if checks.iter().any(requires_shell_confirm) {
            if let Some(resp) = self
                .confirmation_gate(
                    cookie,
                    confirm_id,
                    &json!(["upload", app_id, canonical, mode]),
                    "overwriting this sensitive file requires confirmation in the main shell",
                )
                .await
            {
                return resp;
            }
        }

        let upload_id = match random_hex_256() {
            Ok(id) => id,
            Err(e) => return BrokerResponse::err(500, format!("random id failed: {e}")),
        };
        let staged_name = format!("upload-{upload_id}.part");

        let mut reg = self.uploads.lock().await;
        reg.prune(Instant::now());
        if reg.uploads.len() >= MAX_CONCURRENT_UPLOADS {
            return BrokerResponse::err(429, "too many concurrent uploads");
        }
        let staged_path = match create_staging_file(&self.staging_dir, &staged_name) {
            Ok(p) => p,
            Err(e) => return BrokerResponse::err(500, format!("staging failed: {e}")),
        };
        reg.uploads.insert(
            upload_id.clone(),
            StagedUpload {
                owner_cookie: cookie.to_owned(),
                dest_path: PathBuf::from(&canonical),
                staged_path,
                mode,
                written: 0,
                last_activity: Instant::now(),
                committed: false,
            },
        );
        BrokerResponse::ok(json!({
            "upload_id": upload_id,
            "max_bytes": MAX_UPLOAD_BYTES,
        }))
    }

    async fn handle_upload_chunk(
        &self,
        cookie: &str,
        upload_id: &str,
        data_b64: &str,
    ) -> BrokerResponse {
        if let Err(resp) = self.lookup_session(cookie, true).await {
            return *resp;
        }
        let decoded = match BASE64.decode(data_b64.as_bytes()) {
            Ok(b) => b,
            Err(_) => return BrokerResponse::err(400, "invalid base64 chunk"),
        };
        if decoded.len() > MAX_CHUNK_BYTES {
            return BrokerResponse::err(413, "chunk exceeds maximum size");
        }

        let mut reg = self.uploads.lock().await;
        reg.prune(Instant::now());
        let Some(entry) = reg.uploads.get_mut(upload_id) else {
            return BrokerResponse::err(404, "upload session not found or expired");
        };
        if !ct_eq(entry.owner_cookie.as_bytes(), cookie.as_bytes()) {
            return BrokerResponse::err(403, "upload belongs to another session");
        }
        let next_total = entry.written.saturating_add(decoded.len() as u64);
        if next_total > MAX_UPLOAD_BYTES {
            // Drop removes the staged file immediately.
            reg.uploads.remove(upload_id);
            return BrokerResponse::err(413, "upload exceeded maximum allowed size");
        }
        let write_res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&entry.staged_path)?;
            f.write_all(&decoded)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            reg.uploads.remove(upload_id);
            return BrokerResponse::err(500, format!("upload write failed: {e}"));
        }
        entry.written = next_total;
        entry.last_activity = Instant::now();
        BrokerResponse::ok(json!({"written": entry.written}))
    }

    async fn handle_upload_finish(&self, cookie: &str, upload_id: &str) -> BrokerResponse {
        if let Err(resp) = self.lookup_session(cookie, true).await {
            return *resp;
        }
        let mut entry = {
            let mut reg = self.uploads.lock().await;
            let Some(existing) = reg.uploads.get(upload_id) else {
                return BrokerResponse::err(404, "upload session not found or expired");
            };
            if !ct_eq(existing.owner_cookie.as_bytes(), cookie.as_bytes()) {
                return BrokerResponse::err(403, "upload belongs to another session");
            }
            match reg.uploads.remove(upload_id) {
                Some(e) => e,
                None => return BrokerResponse::err(404, "upload session not found"),
            }
        };
        match commit_staged_file(&entry.staged_path, &entry.dest_path, entry.mode) {
            Ok(size) => {
                entry.committed = true;
                BrokerResponse::ok(json!({
                    "path": entry.dest_path.display().to_string(),
                    "size": size,
                }))
            }
            Err(e) => BrokerResponse::err(500, format!("upload commit failed: {e}")),
        }
    }

    async fn handle_upload_abort(&self, cookie: &str, upload_id: &str) -> BrokerResponse {
        if let Err(resp) = self.lookup_session(cookie, false).await {
            return *resp;
        }
        let mut reg = self.uploads.lock().await;
        if let Some(existing) = reg.uploads.get(upload_id) {
            if !ct_eq(existing.owner_cookie.as_bytes(), cookie.as_bytes()) {
                return BrokerResponse::err(403, "upload belongs to another session");
            }
            reg.uploads.remove(upload_id);
        }
        BrokerResponse::ok(json!({"aborted": true}))
    }

    async fn handle_get_theme(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let mut cfg = ThemeConfig::default();

        // 1. Read `luci.main.accent` (100% compatible with `luci-color-patch`).
        let mut luci_args = Map::new();
        luci_args.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        luci_args.insert("config".into(), Value::String("luci".into()));
        luci_args.insert("section".into(), Value::String("main".into()));
        if let Ok(map) = self
            .ubus
            .call("uci", "get", luci_args, Duration::from_secs(2))
            .await
        {
            if let Some(accent_raw) = map
                .get("values")
                .and_then(|v| v.get("accent"))
                .and_then(Value::as_str)
            {
                cfg.accent = Accent::parse_or_default(accent_raw);
            }
        }

        // 2. Read `luci-rs.ui.{mode,surface,accent,ha_role_accent}` if present.
        let mut ui_args = Map::new();
        ui_args.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        ui_args.insert("config".into(), Value::String("luci-rs".into()));
        ui_args.insert("section".into(), Value::String("ui".into()));
        if let Ok(map) = self
            .ubus
            .call("uci", "get", ui_args, Duration::from_secs(2))
            .await
        {
            if let Some(vals) = map.get("values").and_then(Value::as_object) {
                if let Some(m) = vals.get("mode").and_then(Value::as_str) {
                    cfg.mode = ThemeMode::parse(m);
                }
                if let Some(s) = vals.get("surface").and_then(Value::as_str) {
                    cfg.surface = Surface::parse(s);
                }
                if let Some(a) = vals.get("accent").and_then(Value::as_str) {
                    if let Some(parsed) = Accent::parse(a) {
                        cfg.accent = parsed;
                    }
                }
                if let Some(ha) = vals.get("ha_role_accent").and_then(Value::as_str) {
                    cfg.ha_role_accent = matches!(ha, "1" | "true" | "yes" | "on");
                }
            }
        }

        // 3. Optionally probe `ha-cluster` role (`MASTER`/`BACKUP`/`MAINTENANCE`).
        let mut ha_args = Map::new();
        ha_args.insert("ubus_rpc_session".into(), Value::String(sess.rpcd_sid));
        let ha_role = match self
            .ubus
            .call("ha-cluster", "status", ha_args, Duration::from_secs(1))
            .await
        {
            Ok(map) => map
                .get("role")
                .or_else(|| map.get("state"))
                .and_then(Value::as_str)
                .and_then(|r| match r.to_ascii_lowercase().as_str() {
                    "master" | "primary" | "active" => Some(HaRole::Master),
                    "backup" | "standby" | "secondary" => Some(HaRole::Backup),
                    "maintenance" | "fault" | "degraded" => Some(HaRole::Maintenance),
                    _ => None,
                }),
            Err(_) => None,
        };

        let effective = cfg.effective_accent(ha_role);
        BrokerResponse::ok(json!({
            "config": cfg,
            "accent_token": cfg.accent.as_token(),
            "effective_accent": effective.as_token(),
            "palette": effective.palette(),
            "ha_role": ha_role,
        }))
    }

    async fn handle_set_theme(
        &self,
        cookie: &str,
        csrf: &str,
        mode_raw: &str,
        surface_raw: &str,
        accent_raw: &str,
        ha_role_accent: bool,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let Some(accent) = Accent::parse(accent_raw) else {
            return BrokerResponse::err(
                400,
                "invalid accent (must be a supported preset or #RRGGBB hex)",
            );
        };
        let mode = ThemeMode::parse(mode_raw);
        let surface = Surface::parse(surface_raw);

        match rpcd_access(&self.ubus, &sess.rpcd_sid, "uci", "luci", "write").await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied theme write"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }

        // Persist `luci.main.accent` for full compatibility with `luci-color-patch`.
        let mut set_luci = Map::new();
        set_luci.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        set_luci.insert("config".into(), Value::String("luci".into()));
        set_luci.insert("section".into(), Value::String("main".into()));
        set_luci.insert("values".into(), json!({"accent": accent.as_token()}));
        let _ = self
            .ubus
            .call("uci", "set", set_luci, Duration::from_secs(3))
            .await;

        let mut commit_luci = Map::new();
        commit_luci.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        commit_luci.insert("config".into(), Value::String("luci".into()));
        let _ = self
            .ubus
            .call("uci", "commit", commit_luci, Duration::from_secs(3))
            .await;

        // Best-effort persist extended preferences into `luci-rs.ui` if config exists.
        let mut set_ui = Map::new();
        set_ui.insert(
            "ubus_rpc_session".into(),
            Value::String(sess.rpcd_sid.clone()),
        );
        set_ui.insert("config".into(), Value::String("luci-rs".into()));
        set_ui.insert("section".into(), Value::String("ui".into()));
        set_ui.insert(
            "values".into(),
            json!({
                "mode": mode.as_str(),
                "surface": surface.as_str(),
                "accent": accent.as_token(),
                "ha_role_accent": if ha_role_accent { "1" } else { "0" },
            }),
        );
        if self
            .ubus
            .call("uci", "set", set_ui, Duration::from_secs(3))
            .await
            .is_ok()
        {
            let mut commit_ui = Map::new();
            commit_ui.insert("ubus_rpc_session".into(), Value::String(sess.rpcd_sid));
            commit_ui.insert("config".into(), Value::String("luci-rs".into()));
            let _ = self
                .ubus
                .call("uci", "commit", commit_ui, Duration::from_secs(3))
                .await;
        }

        let cfg = ThemeConfig {
            mode,
            surface,
            accent: accent.clone(),
            ha_role_accent,
        };
        BrokerResponse::ok(json!({
            "config": cfg,
            "accent_token": accent.as_token(),
            "effective_accent": accent.as_token(),
            "palette": accent.palette(),
        }))
    }

    async fn handle_run_configured_command(
        &self,
        cookie: &str,
        csrf: &str,
        section_id: &str,
        extra_args: &str,
        confirm_id: Option<&str>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if section_id.is_empty()
            || section_id.len() > 64
            || !section_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return BrokerResponse::err(400, "invalid command section_id");
        }
        if extra_args
            .bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r')
        {
            return BrokerResponse::err(400, "invalid characters in command arguments");
        }
        // Stock LuCI gates the Custom Commands pages on the `luci-app-commands`
        // ACL group (menu `depends.acl`). rpcd exposes group membership through
        // the `access-group` meta scope. A grant on UCI `luci` alone (which the
        // language/theme settings group also carries) is not enough.
        match rpcd_access(
            &self.ubus,
            &sess.rpcd_sid,
            "access-group",
            COMMANDS_ACL_GROUP,
            "read",
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied custom command execution"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }

        // Fetch the command definition directly from UCI on the broker (never trust client strings).
        let mut get_args = Map::new();
        get_args.insert("ubus_rpc_session".into(), Value::String(sess.rpcd_sid));
        get_args.insert("config".into(), Value::String("luci".into()));
        get_args.insert("section".into(), Value::String(section_id.to_owned()));
        let sec = match self
            .ubus
            .call("uci", "get", get_args, Duration::from_secs(3))
            .await
        {
            Ok(m) => m,
            Err(e) => return BrokerResponse::err(404, format!("command not found: {e}")),
        };
        let Some(vals) = sec.get("values").and_then(Value::as_object) else {
            return BrokerResponse::err(404, "command section not found");
        };
        if vals.get(".type").and_then(Value::as_str) != Some("command") {
            return BrokerResponse::err(404, "UCI section is not a custom command");
        }
        let Some(cmd_template) = vals.get("command").and_then(Value::as_str) else {
            return BrokerResponse::err(400, "command definition is empty");
        };
        let allow_params = vals
            .get("param")
            .and_then(Value::as_str)
            .is_some_and(|v| v == "1" || v == "true");
        let extra = extra_args.trim();
        if !extra.is_empty() && !allow_params {
            return BrokerResponse::err(403, "custom arguments are disabled for this command");
        }

        // No shell: split the template and the extra arguments into words with
        // the quoting rules of the stock controller and execute the argument
        // vector directly. Shell metacharacters are plain argument characters.
        if cmd_template.bytes().any(|b| b == 0) {
            return BrokerResponse::err(400, "command definition contains NUL");
        }
        let mut argv = split_command_line(cmd_template);
        if argv.is_empty() {
            return BrokerResponse::err(400, "command definition is empty");
        }
        if argv.iter().any(|w| is_pipe_operator(w)) {
            return BrokerResponse::err(
                400,
                "shell pipelines are not supported in command definitions; \
                 put the pipeline into a script and configure the script",
            );
        }
        argv.extend(split_command_line(extra));
        if argv.len() > MAX_COMMAND_ARGS {
            return BrokerResponse::err(400, "too many command arguments");
        }
        // The confirmation covers the configured command as it is right now and
        // the exact arguments: a template edited after the approval invalidates it.
        if let Some(resp) = self
            .confirmation_gate(
                cookie,
                confirm_id,
                &json!(["command", section_id, cmd_template, extra]),
                "executing a custom router command requires confirmation in the main shell",
            )
            .await
        {
            return resp;
        }

        let shown = display_command_line(&argv);
        let program = argv.remove(0);
        match run_bounded_command(
            &program,
            &argv,
            Duration::from_secs(30),
            DEFAULT_MAX_EXEC_OUTPUT,
        )
        .await
        {
            Ok(out) => BrokerResponse::ok(json!({
                "command": shown,
                "exitcode": out.code.unwrap_or(-1),
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            })),
            Err(SafeFsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                BrokerResponse::err(404, format!("command not found: {program}"))
            }
            Err(e) => BrokerResponse::err(500, e.to_string()),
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

    let stale = engine.purge_stale_staging();
    if stale > 0 {
        info!(stale, "removed staged uploads left by an earlier run");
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

    #[test]
    fn executable_lookup_follows_rpcd() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("luci-rs-exec-lookup-{}", std::process::id()));
        let (sbin, bin) = (dir.join("sbin"), dir.join("bin"));
        std::fs::create_dir_all(&sbin).expect("sbin");
        std::fs::create_dir_all(&bin).expect("bin");
        let make = |path: &std::path::Path, mode: u32| {
            std::fs::write(path, "#!/bin/sh\n").expect("write");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        };
        make(&sbin.join("logread"), 0o755);
        make(&bin.join("logread"), 0o755);
        make(&bin.join("data"), 0o644);
        std::fs::create_dir_all(bin.join("subdir")).expect("subdir");

        let (sbin_s, bin_s) = (sbin.to_str().expect("utf8"), bin.to_str().expect("utf8"));
        let search = [sbin_s, bin_s];

        // A bare name is the first executable file of that name in the path.
        assert_eq!(
            resolve_executable("logread", &search),
            Some(format!("{sbin_s}/logread"))
        );
        assert_eq!(
            resolve_executable("logread", &[bin_s]),
            Some(format!("{bin_s}/logread"))
        );
        // An absolute path stands for itself.
        let abs = format!("{bin_s}/logread");
        assert_eq!(resolve_executable(&abs, &search), Some(abs.clone()));
        // A whole command line in `command` names no file: not found.
        assert_eq!(resolve_executable("logread -e 'x'", &search), None);
        assert_eq!(resolve_executable(&format!("{abs} -e x"), &search), None);
        // Not executable, a directory, missing, empty, NUL.
        assert_eq!(resolve_executable("data", &search), None);
        assert_eq!(resolve_executable("subdir", &search), None);
        assert_eq!(resolve_executable("nothing", &search), None);
        assert_eq!(resolve_executable("", &search), None);
        assert_eq!(resolve_executable("log\0read", &search), None);

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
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

    /// Sends `unconfirmed`, expects 428 and approves the returned confirmation
    /// the way the Trusted Shell does.
    async fn approved_confirm_id(
        eng: &BrokerEngine<FakeUbus>,
        cookie: &str,
        csrf: &str,
        unconfirmed: BrokerRequest,
    ) -> String {
        let first = eng.handle(unconfirmed).await;
        assert_eq!(first.status, 428, "{first:?}");
        assert!(first.requires_confirm);
        let id = first.confirm_id.expect("confirm_id");
        let approve = eng
            .handle(BrokerRequest::ApproveConfirm {
                cookie: cookie.to_owned(),
                csrf: csrf.to_owned(),
                confirm_id: id.clone(),
            })
            .await;
        assert!(approve.ok, "{approve:?}");
        id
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
                confirm_id: None,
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
                confirm_id: None,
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

    #[tokio::test]
    async fn streaming_download_upload_ws_auth_and_theme_validation() {
        let dir = std::env::temp_dir().join(format!("luci-rs-broker-io-{}", std::process::id()));
        let staging = dir.join("staging");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&staging).expect("mkdir");

        let sample_file = dir.join("capture.pcap");
        fs::write(&sample_file, b"pcap-header-0123456789").expect("write");
        let upload_dest = dir.join("uploaded.conf");

        let log = Arc::new(StdMutex::new(Vec::new()));
        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-app-tcpdump",
                &format!(
                    r#"{{
                        "luci-app-tcpdump": {{
                            "read": {{
                                "cgi-io": ["download"],
                                "file": {{ "{}": ["read"] }}
                            }},
                            "write": {{
                                "cgi-io": ["upload"],
                                "file": {{ "{}": ["write"], "/etc/shadow": ["write"] }}
                            }}
                        }}
                    }}"#,
                    sample_file.display(),
                    upload_dest.display()
                ),
            )
            .expect("acl"),
        );
        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-tcpdump",
            r#"{
                "admin/network/tcpdump": {
                    "title": "Tcpdump",
                    "action": { "type": "view", "path": "tcpdump/capture" },
                    "depends": { "acl": ["luci-app-tcpdump"] }
                }
            }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
        let eng = BrokerEngine::new(FakeUbus { log }, fw, &staging, None);

        let login = eng
            .handle(BrokerRequest::Login {
                username: "root".into(),
                password: "routerpass".into(),
                client_ip: "127.0.0.1".into(),
                user_agent: "Test".into(),
            })
            .await
            .result
            .expect("login");
        let cookie = login["cookie"].as_str().expect("cookie").to_owned();
        let csrf = login["csrf"].as_str().expect("csrf").to_owned();

        // 1. AuthorizeDownload + ReadDownloadChunk + TOCTOU mismatch
        let dl = eng
            .handle(BrokerRequest::AuthorizeDownload {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-tcpdump".into(),
                path: sample_file.display().to_string(),
            })
            .await;
        assert!(dl.ok, "{dl:?}");
        let dl_res = dl.result.expect("dl");
        let dev = dl_res["dev"].as_u64().expect("dev");
        let ino = dl_res["ino"].as_u64().expect("ino");

        let chunk = eng
            .handle(BrokerRequest::ReadDownloadChunk {
                cookie: cookie.clone(),
                app_id: "luci-app-tcpdump".into(),
                path: sample_file.display().to_string(),
                expected_dev: dev,
                expected_ino: ino,
                offset: 0,
                max_len: 1024,
            })
            .await;
        assert!(chunk.ok, "{chunk:?}");
        let ch_res = chunk.result.expect("chunk");
        assert_eq!(ch_res["eof"], json!(true));
        let decoded = BASE64
            .decode(ch_res["data_b64"].as_str().expect("b64"))
            .expect("decode");
        assert_eq!(decoded, b"pcap-header-0123456789");

        // Wrong inode triggers TOCTOU 409 conflict
        let mismatch = eng
            .handle(BrokerRequest::ReadDownloadChunk {
                cookie: cookie.clone(),
                app_id: "luci-app-tcpdump".into(),
                path: sample_file.display().to_string(),
                expected_dev: dev,
                expected_ino: ino.wrapping_add(1),
                offset: 0,
                max_len: 1024,
            })
            .await;
        assert!(!mismatch.ok);
        assert_eq!(mismatch.status, 409);

        // 2. UploadBegin -> UploadChunk -> UploadFinish
        let begin = eng
            .handle(BrokerRequest::UploadBegin {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-tcpdump".into(),
                dest_path: upload_dest.display().to_string(),
                mode: Some(0o4755), // SUID + exec must be stripped to 0o644!
                confirm_id: None,
            })
            .await;
        assert!(begin.ok, "{begin:?}");
        let upload_id = begin.result.expect("begin")["upload_id"]
            .as_str()
            .expect("uid")
            .to_owned();

        let up_chunk = eng
            .handle(BrokerRequest::UploadChunk {
                cookie: cookie.clone(),
                upload_id: upload_id.clone(),
                data_b64: BASE64.encode(b"config uploaded '1'\n"),
            })
            .await;
        assert!(up_chunk.ok, "{up_chunk:?}");

        let fin = eng
            .handle(BrokerRequest::UploadFinish {
                cookie: cookie.clone(),
                upload_id,
            })
            .await;
        assert!(fin.ok, "{fin:?}");
        assert_eq!(
            fs::read(&upload_dest).expect("read"),
            b"config uploaded '1'\n"
        );
        let perm_bits = fs::metadata(&upload_dest)
            .expect("meta")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(perm_bits, 0o644);

        // Upload to sensitive /etc/shadow requires a broker-held confirmation (428)
        let sensitive = eng
            .handle(BrokerRequest::UploadBegin {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: "luci-app-tcpdump".into(),
                dest_path: "/etc/shadow".into(),
                mode: None,
                confirm_id: None,
            })
            .await;
        assert!(!sensitive.ok);
        assert_eq!(sensitive.status, 428);
        assert!(sensitive.requires_confirm);
        assert!(sensitive.confirm_id.is_some());

        // 3. AuthorizeWs allows luci-app-ttyd and blocks non-WS apps
        let ws_ok = eng
            .handle(BrokerRequest::AuthorizeWs {
                cookie: cookie.clone(),
                app_id: "luci-app-ttyd".into(),
            })
            .await;
        assert!(ws_ok.ok, "{ws_ok:?}");
        let ws_deny = eng
            .handle(BrokerRequest::AuthorizeWs {
                cookie: cookie.clone(),
                app_id: "luci-app-kea".into(),
            })
            .await;
        assert!(!ws_deny.ok);
        assert_eq!(ws_deny.status, 403);

        // 4. SetTheme accepts valid luci-color-patch accent and rejects CSS injection
        let theme_ok = eng
            .handle(BrokerRequest::SetTheme {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                mode: "dark".into(),
                surface: "tokyo-night".into(),
                accent: "orange".into(),
                ha_role_accent: true,
            })
            .await;
        assert!(theme_ok.ok, "{theme_ok:?}");
        assert_eq!(
            theme_ok.result.expect("theme")["accent_token"],
            json!("orange")
        );

        let theme_bad = eng
            .handle(BrokerRequest::SetTheme {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                mode: "dark".into(),
                surface: "neutral".into(),
                accent: "red; background:url(evil)".into(),
                ha_role_accent: false,
            })
            .await;
        assert!(!theme_bad.ok);
        assert_eq!(theme_bad.status, 400);

        // 5. ServerMode requires out-of-iframe confirmation (428) and switches coexist <-> takeover
        let srv_get = eng
            .handle(BrokerRequest::GetServerMode {
                cookie: cookie.clone(),
            })
            .await;
        assert!(srv_get.ok, "{srv_get:?}");

        let srv_unconfirmed = eng
            .handle(BrokerRequest::SetServerMode {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                replace_luci: true,
                https_port: Some(443),
                http_port: Some(80),
                redirect_https: Some(true),
                confirm_id: None,
            })
            .await;
        assert!(!srv_unconfirmed.ok);
        assert_eq!(srv_unconfirmed.status, 428);
        assert!(srv_unconfirmed.requires_confirm);

        assert!(srv_unconfirmed.confirm_id.is_some());

        // Invalid port combinations are rejected before any confirmation is created.
        let srv_bad_port = eng
            .handle(BrokerRequest::SetServerMode {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                replace_luci: true,
                https_port: Some(80),
                http_port: Some(80),
                redirect_https: Some(true),
                confirm_id: None,
            })
            .await;
        assert!(!srv_bad_port.ok);
        assert_eq!(srv_bad_port.status, 400);

        let takeover = |confirm_id: Option<String>| BrokerRequest::SetServerMode {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            replace_luci: true,
            https_port: Some(443),
            http_port: Some(80),
            redirect_https: Some(true),
            confirm_id,
        };
        let id = approved_confirm_id(&eng, &cookie, &csrf, takeover(None)).await;
        let srv_takeover = eng.handle(takeover(Some(id.clone()))).await;
        assert!(srv_takeover.ok, "{srv_takeover:?}");
        let res = srv_takeover.result.expect("takeover");
        assert_eq!(res["coexist"], json!(false));
        assert_eq!(res["https_port"], json!(443));

        // The confirmation was consumed: replaying it asks again.
        let replay = eng.handle(takeover(Some(id))).await;
        assert_eq!(replay.status, 428);

        let restore = |confirm_id: Option<String>| BrokerRequest::SetServerMode {
            cookie: cookie.clone(),
            csrf: csrf.clone(),
            replace_luci: false,
            https_port: Some(8443),
            http_port: Some(80),
            redirect_https: Some(true),
            confirm_id,
        };
        let id = approved_confirm_id(&eng, &cookie, &csrf, restore(None)).await;
        let srv_restore = eng.handle(restore(Some(id))).await;
        assert!(srv_restore.ok, "{srv_restore:?}");
        let res2 = srv_restore.result.expect("restore");
        assert_eq!(res2["coexist"], json!(true));
        assert_eq!(res2["https_port"], json!(8443));

        let _ = fs::remove_dir_all(&dir);
    }
}
