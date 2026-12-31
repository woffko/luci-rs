//! Async Unix-socket broker server and request dispatcher.

use crate::acme::{
    discover_acme_certs, install_tls_pair_atomic, is_managed_tls_path, is_valid_acme_domain,
    read_challenge, resolve_acme_cert_files, ACME_CHALLENGE_DIRS, DEFAULT_ACME_SSL_DIR,
    DEFAULT_ACME_STATE_DIR, DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_KEY_PATH,
};
use crate::cmdline::{
    display_command_line, split_command_line, split_command_words, unsupported_template_syntax,
};
use crate::confirm::{request_digest, ConfirmOutcome, ConfirmStore};
use crate::cutover::{
    precheck, run_cutover, CutoverHost, CutoverOutcome, CutoverTimings, InertHost, ServerMode,
};
use crate::fs_safe::{
    commit_staged_file, create_staging_file, inspect_backup_tar_gz, is_replaceable,
    open_regular_nofollow, outlives_the_broker, read_regular_chunk_locked, resolve_parent_realpath,
    resolve_write_target, run_session_command, sha256_hex, SafeFsError, WriteTarget,
    DEFAULT_MAX_BACKUP_ENTRIES, DEFAULT_MAX_BACKUP_UNCOMPRESSED,
};
use crate::peercred::{lchown_path, peer_credentials};
use crate::protocol::{
    BrokerRequest, BrokerResponse, Connection, PluginWsSession, MAX_IPC_REQUEST_BYTES,
};
use crate::session::{
    ct_eq, random_hex_256, Apply, ApplyState, AttemptOutcome, RateLimiter, RpcdSession,
    SessionStore,
};
use crate::ubus_bridge::{
    extract_rpc_checks, rpcd_access, rpcd_access_triple, rpcd_destroy_unused, rpcd_login,
    rpcd_renew, scrub_sids, LoginError, UbusTransport,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use luci_rs_policy::accent::{Accent, HaRole, MenuLayout, Surface, ThemeConfig, ThemeMode};
use luci_rs_policy::acl::canonical_clean_path;
use luci_rs_policy::{
    is_upgrade_question_answer, requires_shell_confirm, CapabilityFirewall, CspProfile, Decision,
    FilePerm, RpcCheck, Violation, BACKUP_COMMAND_LINE, PEER_ADDRESS_COMMAND,
};
use luci_rs_ubus::{Phase, UbusError};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};
use tracing::{debug, error, info, warn};

mod dhcp;
mod plugin_ws;

const MAX_INFLIGHT_CONNS: usize = 32;
/// Commands the broker runs itself at one time (`CgiExec`, configured
/// commands). Each holds one of the [`MAX_INFLIGHT_CONNS`] places for up to
/// two minutes; without a bound of their own, one operator's commands could
/// take every place and keep others from logging in.
const MAX_RUNNING_COMMANDS: usize = 8;
const TOO_MANY_COMMANDS: &str = "too many commands are running; try again when one has finished";
const PACKAGE_MANAGER_BUSY: &str = "the package manager is busy; try again when it has finished";
/// Time rpcd waits for `uci confirm` before it restores the configuration
/// (the default of LuCI's `luci.apply.rollback`).
const UCI_ROLLBACK_SECS: u64 = 90;
/// Time for `uci commit` and `uci revert`, which write to the flash.
const UCI_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// `UBUS_STATUS_NO_DATA`: rpcd has no apply waiting for a confirmation.
const UBUS_STATUS_NO_DATA: i32 = 5;

/// Maps a failed ubus call of a broker-driven operation to a response.
fn ubus_failure(what: &str, e: &UbusError) -> BrokerResponse {
    match e {
        UbusError::Timeout => BrokerResponse::err(504, format!("{what} timed out")),
        UbusError::Status(se) if se.code == luci_rs_ubus::client::STATUS_PERMISSION_DENIED => {
            BrokerResponse::err(403, format!("{what}: permission denied"))
        }
        other => BrokerResponse::err(502, format!("{what} failed: {other}")),
    }
}

/// The gateway shows no menu then, and the shell asks again. An answer that
/// takes "not known" for "no" would stay until the page is loaded anew.
fn menu_not_known(e: &UbusError) -> BrokerResponse {
    BrokerResponse::err(503, format!("the menu cannot be checked now: {e}"))
}

fn is_apply_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The section where stock LuCI keeps the colour of its interface.
const LUCI_MAIN: (&str, &str) = ("luci", "main");
/// The section with the settings of the web server.
const LUCI_RS_MAIN: (&str, &str) = ("luci-rs", "main");
/// The section with the theme of luci-rs.
const LUCI_RS_UI: (&str, &str) = ("luci-rs", "ui");

/// The name of the device as the kernel has it: what is in force, not what is
/// staged or was written by hand.
fn device_name() -> Option<String> {
    let name = fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let name = name.trim();
    (!name.is_empty() && name != "(none)").then(|| name.to_owned())
}

fn theme_response(cfg: &ThemeConfig, ha_role: Option<HaRole>) -> BrokerResponse {
    let effective = cfg.effective_accent(ha_role);
    BrokerResponse::ok(json!({
        "config": cfg,
        "accent_token": cfg.accent.as_token(),
        "effective_accent": effective.as_token(),
        "palette": effective.palette(),
        "ha_role": ha_role,
    }))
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

/// Programs that stock views run under a name their ACL does not grant,
/// with the granted name of the same program. Status > Firewall runs
/// `iptables-legacy-save`; where only the legacy tools are installed,
/// `iptables-save` is that very file.
const PROGRAM_SYNONYMS: &[(&str, &str)] = &[
    ("/usr/sbin/iptables-legacy-save", "/usr/sbin/iptables-save"),
    (
        "/usr/sbin/ip6tables-legacy-save",
        "/usr/sbin/ip6tables-save",
    ),
];

/// The names `app_id` may run with `args` and that could stand for
/// `command`: executables its own ACL groups name literally. Reads no file.
fn alias_candidates(
    fw: &CapabilityFirewall,
    app_id: &str,
    command: &str,
    args: &[&str],
) -> Vec<String> {
    fw.exec_grant_executables(app_id)
        .into_iter()
        .filter(|name| {
            name != command
                && matches!(
                    fw.evaluate(app_id, &exec_check(name, args)),
                    Decision::Allow
                )
        })
        .collect()
}

/// The granted spelling of `command`, an executable that is not granted
/// itself.
///
/// rpcd's `file.stat` reports the target of a symlink as `path`
/// (`/sbin/logread` -> `/usr/libexec/logread-ubox`), and views run the
/// program under that name, while the ACL of their package grants the link.
/// Stock LuCI gets away with it only where some other package holds a
/// catch-all grant. The caller must run the returned name, not `command`:
/// only command lines the ACL grants are ever executed, and a multi-call
/// binary still sees the applet name that was granted.
///
/// `command` must be the file a granted link leads to. Another link to the
/// same file is another program (`/bin/sync` and `/sbin/reboot` are both
/// BusyBox). For the same reason two different applets leave the question
/// open, and nothing is returned. Only the links of `candidates` are looked
/// up, never `command`, so the answer says nothing about other files.
fn granted_spelling(
    command: &str,
    candidates: Vec<String>,
    synonyms: &[(&str, &str)],
) -> Option<String> {
    if let Some((_, granted)) = synonyms.iter().find(|(name, _)| *name == command) {
        let same = std::fs::canonicalize(command)
            .and_then(|a| std::fs::canonicalize(granted).map(|b| a == b))
            .unwrap_or(false);
        return (same && candidates.iter().any(|c| c == granted)).then(|| (*granted).to_owned());
    }
    let mut names = candidates
        .into_iter()
        .filter(|name| std::fs::canonicalize(name).is_ok_and(|real| real == Path::new(command)));
    let first = names.next()?;
    let applet = Path::new(&first).file_name();
    names
        .all(|name| Path::new(&name).file_name() == applet)
        .then_some(first)
}

/// The firewall check for running `exe` with `args`, as rpcd spells it.
fn exec_check(exe: &str, args: &[&str]) -> RpcCheck {
    let mut line = exe.to_owned();
    for arg in args {
        line.push(' ');
        line.push_str(arg);
    }
    RpcCheck::File {
        path: line,
        perm: FilePerm::Exec,
    }
}

/// What `rpcd` would run for the `command` of `file.exec`
/// (`rpc_file_exec_lookup`): the string itself when it is the absolute path
/// of an executable regular file, else the first such file of that name in
/// the search path. `None` is rpcd's "not found".
fn resolve_executable(command: &str, search: &[&str]) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    let is_executable_file = |path: &str| {
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o100 != 0)
    };
    if command.is_empty()
        || command.len() >= 4096
        || command.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    if command.starts_with('/') {
        if canonical_clean_path(command).as_deref() != Some(command) {
            return None;
        }
        return is_executable_file(command).then(|| command.to_owned());
    }
    // Reject relative paths containing `/` (e.g. `../../bin/sh`).
    if command.contains('/') {
        return None;
    }
    search
        .iter()
        .map(|dir| format!("{dir}/{command}"))
        .find(|candidate| is_executable_file(candidate))
}

/// `true` for `ws://HOST[:PORT][/path]` whose host is the device itself.
fn is_loopback_ws_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("ws://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let port_ok = |p: &str| p.parse::<u16>().is_ok_and(|n| n != 0);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, "")) => h,
            Some((h, tail)) if tail.strip_prefix(':').is_some_and(port_ok) => h,
            _ => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if port_ok(p) => h,
            Some(_) => return false,
            None => authority,
        }
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Validates and restricts `params.env` for `ubus file.exec`.
///
/// `rpcd` passes every key/value in `params.env` directly to `setenv()` before
/// `execv()`. Only benign locale/display variables are permitted so an app
/// cannot inject `LD_PRELOAD`, `PATH`, `ENV`, `BASH_ENV`, or `IFS`.
fn validate_file_exec_env(params: &Map<String, Value>) -> Result<(), &'static str> {
    // LuCI's `fs.exec()` sends `"env": null` whenever the caller gave no
    // environment, which is nearly always.
    let Some(env_val) = params.get("env").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let Some(env_map) = env_val.as_object() else {
        return Err("file.exec env must be an object");
    };
    for key in env_map.keys() {
        let allowed = matches!(
            key.as_str(),
            "LANG" | "LANGUAGE" | "TZ" | "TERM" | "COLUMNS" | "LINES" | "NO_COLOR"
        ) || (key.starts_with("LC_")
            && key.len() <= 24
            && key.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
        if !allowed {
            return Err("disallowed environment variable in file.exec");
        }
    }
    Ok(())
}

/// The directory of the file upload field of LuCI. Every view may write there,
/// without a confirmation.
const UPLOAD_DIR: &str = "/etc/luci-uploads/";

/// Brings the `mode` of a `file.write` into the range that may go to rpcd. Not
/// every version of rpcd takes the setuid bits out itself, and none stops a
/// view from making a program of a file in [`UPLOAD_DIR`].
///
/// A type of file in front of the permissions, as `file.stat` reports it, goes
/// as well, so that a view can write a file back with the mode it had.
fn sanitize_write_mode(
    params: &mut Map<String, Value>,
    in_upload_dir: bool,
) -> Result<(), &'static str> {
    // LuCI's rpc layer sends `null` for an argument that was not given.
    let Some(mode) = params.get_mut("mode").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let bits = mode
        .as_u64()
        .ok_or("the mode of file.write must be a number and not negative")?;
    *mode = Value::from(bits & if in_upload_dir { 0o666 } else { 0o777 });
    Ok(())
}

/// Adds to a request for confirmation what the broker itself knows about the
/// action, for the dialog of the Trusted Shell. Any other response is
/// returned unchanged.
fn with_confirm_detail(mut resp: BrokerResponse, detail: Value) -> BrokerResponse {
    if resp.requires_confirm {
        resp.result = Some(detail);
    }
    resp
}

/// What rpcd is asked before the command line `full_cmd` runs: the file grant
/// on that line, or, for the configuration backup, the `cgi-io: backup` grant
/// that stands for it in stock LuCI.
fn rpcd_exec_question(full_cmd: &str) -> (&'static str, &str, &'static str) {
    if full_cmd == BACKUP_COMMAND_LINE {
        ("cgi-io", "backup", "read")
    } else {
        ("file", full_cmd, "exec")
    }
}

/// Whether this is LuCI's question for the interface the browser comes in by
/// (see [`PEER_ADDRESS_COMMAND`]).
fn asks_for_peer_address(command: &str, args: &[String]) -> bool {
    command == PEER_ADDRESS_COMMAND && args.is_empty()
}

/// What a command finds in its environment besides the fixed part. In stock
/// LuCI a command inherits all that the web server says of the request; only
/// this one looks at it, for the two ends of the connection.
fn request_env(
    command: &str,
    args: &[String],
    connection: Option<Connection>,
) -> Vec<(&'static str, String)> {
    match connection {
        Some(c) if asks_for_peer_address(command, args) => vec![
            ("REMOTE_ADDR", c.remote_addr.to_string()),
            ("SERVER_ADDR", c.server_addr.to_string()),
        ],
        _ => Vec::new(),
    }
}

/// Whether `root` has an empty password in the text of `/etc/shadow`: then
/// anybody can sign in.
fn root_password_is_empty(shadow: &[u8]) -> bool {
    shadow
        .split(|b| *b == b'\n')
        .find_map(|line| line.strip_prefix(b"root:"))
        .is_some_and(|rest| rest.starts_with(b":"))
}

/// Who starts the program once [`BrokerEngine::authorize_exec`] let it pass,
/// and in whose terms a program that is not there is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecVia {
    /// The broker itself, for `cgi-exec` (HTTP 400 / 404).
    CgiIo,
    /// rpcd, for `file.exec` (ubus status 4).
    Rpcd,
}

impl ExecVia {
    fn not_found(self) -> BrokerResponse {
        match self {
            Self::CgiIo => BrokerResponse::err(404, "command not found"),
            Self::Rpcd => ubus_status_response(UBUS_STATUS_NOT_FOUND),
        }
    }

    /// `command` is no program name at all. rpcd finds no file of that name.
    fn malformed(self) -> BrokerResponse {
        match self {
            Self::CgiIo => BrokerResponse::err(
                400,
                "command must be a program name or a clean absolute path",
            ),
            Self::Rpcd => ubus_status_response(UBUS_STATUS_NOT_FOUND),
        }
    }
}

/// A command line that policy and rpcd let pass.
struct AuthorizedExec {
    /// The name to give to rpcd: a granted spelling, or the resolved path
    /// when a directory link that is no OS alias is on the way.
    program: String,
    /// The same file with every directory link followed.
    resolved: String,
    audit: Option<Violation>,
}

/// RAII guard ensuring `RateLimiter::inflight` is always decremented even if
/// an async login/verify future is cancelled or times out mid-flight.
struct RateLimitGuard<'a> {
    limiter: &'a std::sync::Mutex<RateLimiter>,
    ip: String,
    released: bool,
}

impl<'a> RateLimitGuard<'a> {
    fn acquire(limiter: &'a std::sync::Mutex<RateLimiter>, ip: &str, now: Instant) -> Option<Self> {
        let ok = limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_acquire(ip, now);
        ok.then(|| Self {
            limiter,
            ip: ip.to_owned(),
            released: false,
        })
    }

    fn release(mut self, outcome: AttemptOutcome) {
        self.limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(&self.ip, outcome, Instant::now());
        self.released = true;
    }
}

impl Drop for RateLimitGuard<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .release(&self.ip, AttemptOutcome::BackendError, Instant::now());
        }
    }
}

/// Deadline for one IPC request including its handling. Must exceed
/// `MAX_EXEC_TIMEOUT_SECS`; the gateway waits a little longer still.
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(130);
const RENEW_INTERVAL: Duration = Duration::from_secs(60);
const MAX_EXEC_TIMEOUT_SECS: u64 = 120;
const MAX_CHUNK_BYTES: usize = 128 * 1024;
const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONCURRENT_UPLOADS: usize = 8;
const UPLOAD_NOT_REGULAR: &str = "the destination is a link or not a regular file";
const UPLOAD_TTL: Duration = Duration::from_secs(5 * 60);
/// Room for the output of a command in an answer, as JSON text. The gateway
/// takes no answer over 24 MiB; 16 MiB of output in base64 fit as well.
const MAX_JSON_STDOUT: usize = 16 * 1024 * 1024;
const MAX_JSON_STDERR: usize = 2 * 1024 * 1024;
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

/// Held while the listener settings are written and the gateway moves. One
/// change at a time: a second one would take the half-finished state of the
/// first for the one to return to, and restart the gateway in the middle of
/// its port checks.
#[derive(Debug)]
struct ServerChangeGuard(Arc<AtomicBool>);

impl Drop for ServerChangeGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn server_change_in_progress() -> BrokerResponse {
    BrokerResponse::err(
        409,
        "another change of the server settings is in progress; try again in a few seconds",
    )
}

/// Listener settings from the options of `luci-rs.main`. A missing or
/// unusable option has the default of the init script.
fn parse_server_mode(options: &Map<String, Value>) -> ServerMode {
    let text = |name: &str| options.get(name).and_then(Value::as_str);
    let flag = |name: &str| text(name).is_none_or(|v| matches!(v, "1" | "true" | "yes" | "on"));
    let port = |name: &str, default: u16| {
        text(name)
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(default)
    };
    ServerMode {
        coexist: flag("coexist"),
        https_port: port("https_port", 8443),
        http_port: port("http_port", 80),
        redirect_https: flag("redirect_https"),
    }
}

/// The settings of `luci-rs.main` that `SetServerConfig` changes.
#[derive(Debug)]
struct ServerConfig {
    listen_addr: String,
    policy_mode: String,
    allowed_hosts: Vec<String>,
    ttyd_upstream: String,
}

fn parse_server_config(options: &Map<String, Value>) -> ServerConfig {
    let text = |name: &str| {
        options
            .get(name)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let hosts: Vec<&str> = match options.get("allowed_host") {
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(line)) => line.split_whitespace().collect(),
        _ => Vec::new(),
    };
    ServerConfig {
        listen_addr: text("listen_addr").unwrap_or("0.0.0.0").to_owned(),
        policy_mode: options
            .get("policy_mode")
            .and_then(Value::as_str)
            .filter(|v| matches!(*v, "enforcing" | "learning" | "admin-unrestricted"))
            .unwrap_or("enforcing")
            .to_owned(),
        allowed_hosts: hosts
            .into_iter()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_owned)
            .collect(),
        ttyd_upstream: text("ttyd_upstream")
            .unwrap_or("ws://127.0.0.1:7681/ws")
            .to_owned(),
    }
}

/// Decodes `bytes` leniently, up to the point where the text would take more
/// than `max_encoded` bytes in a JSON answer. `true` when something was cut.
///
/// The size in memory says little: a byte that is not UTF-8 becomes three,
/// and a control character six.
fn bounded_json_text(bytes: &[u8], max_encoded: usize) -> (String, bool) {
    let mut text = String::with_capacity(bytes.len().min(max_encoded));
    let mut encoded = 0usize;
    for chunk in bytes.utf8_chunks() {
        let replacement = (!chunk.invalid().is_empty()).then_some(char::REPLACEMENT_CHARACTER);
        for c in chunk.valid().chars().chain(replacement) {
            encoded += match c {
                '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
                c if c < ' ' => 6,
                c => c.len_utf8(),
            };
            if encoded > max_encoded {
                return (text, true);
            }
            text.push(c);
        }
    }
    (text, false)
}

/// The TLS part of `luci-rs.main`.
#[derive(Debug)]
struct TlsOptions {
    tls_cert: String,
    tls_key: String,
    acme_domain: Option<String>,
}

/// The configured paths as they are: the init script reads the same options,
/// so a value that is not a clean path must be seen (and refused) by the
/// caller, not replaced by the default.
fn parse_tls_options(options: &Map<String, Value>) -> TlsOptions {
    let text = |name: &str| options.get(name).and_then(Value::as_str);
    TlsOptions {
        tls_cert: text("tls_cert").unwrap_or(DEFAULT_TLS_CERT_PATH).to_owned(),
        tls_key: text("tls_key").unwrap_or(DEFAULT_TLS_KEY_PATH).to_owned(),
        acme_domain: text("acme_domain")
            .map(str::trim)
            .filter(|d| is_valid_acme_domain(d))
            .map(str::to_owned),
    }
}

/// A `listen_addr`, with or without brackets. A mapped IPv4 address becomes
/// the IPv4 address it is.
fn parse_listen_addr(text: &str) -> Option<IpAddr> {
    let ip: IpAddr = text.trim().trim_matches(['[', ']']).parse().ok()?;
    Some(ip.to_canonical())
}

/// Why `ip` cannot be the address of the listener, once the host said so.
fn unusable_listen_addr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) if v6.is_unspecified() => {
            "IPv6 is not available on this device; use 0.0.0.0".to_owned()
        }
        // fe80::/10: it means nothing without the interface.
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80 => {
            "a link-local IPv6 address cannot be used as listen_addr".to_owned()
        }
        _ => format!("listen_addr {ip} is not an address of this device"),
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
    /// Takes out the uploads that `gone` names. Dropping one removes its file:
    /// pass them to [`BrokerEngine::discard_uploads`] after the lock.
    fn take(&mut self, gone: impl Fn(&StagedUpload) -> bool) -> Vec<StagedUpload> {
        let ids: Vec<String> = self
            .uploads
            .iter()
            .filter(|(_, u)| gone(u))
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter()
            .filter_map(|id| self.uploads.remove(id))
            .collect()
    }

    fn take_expired(&mut self, now: Instant) -> Vec<StagedUpload> {
        self.take(|u| now.saturating_duration_since(u.last_activity) >= UPLOAD_TTL)
    }
}

/// Core stateful broker engine, decoupled from Unix sockets for clean testing.
///
/// Whoever needs several of the locks takes them in this order: `plugins`,
/// `sessions`, `notices`. All others are taken alone.
#[derive(Debug)]
pub struct BrokerEngine<T: UbusTransport> {
    ubus: T,
    sessions: Mutex<SessionStore>,
    limiter: std::sync::Mutex<RateLimiter>,
    uploads: Mutex<UploadRegistry>,
    confirms: Mutex<ConfirmStore>,
    firewall: RwLock<CapabilityFirewall>,
    plugins: RwLock<plugin_ws::Plugins>,
    /// Notices to the daemons of plugins that are under way.
    notices: std::sync::Mutex<plugin_ws::Notices>,
    step_up_fresh: Duration,
    /// Allowed root-owned staging directory for uploads and `InspectBackup`.
    staging_dir: PathBuf,
    staging_expected_uid: Option<u32>,
    /// The passwords of the accounts of the system.
    shadow_file: PathBuf,
    dhcp: dhcp::DhcpBackend,
    rollback_secs: u64,
    cutover_in_progress: Arc<AtomicBool>,
    cutover_host: Arc<dyn CutoverHost>,
    cutover_timings: CutoverTimings,
    gateway_gid: Option<u32>,
    command_slots: Arc<Semaphore>,
    /// For the package manager, which goes on when its caller has left: such
    /// commands would wait for each other's lock and take all other places.
    package_slot: Arc<Semaphore>,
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
            limiter: std::sync::Mutex::new(RateLimiter::default()),
            uploads: Mutex::new(UploadRegistry::default()),
            confirms: Mutex::new(ConfirmStore::default()),
            firewall: RwLock::new(firewall),
            plugins: RwLock::default(),
            notices: std::sync::Mutex::default(),
            step_up_fresh: plugin_ws::STEP_UP_FRESH,
            staging_dir: staging_dir.into(),
            staging_expected_uid,
            shadow_file: PathBuf::from("/etc/shadow"),
            dhcp: dhcp::DhcpBackend::new("/"),
            rollback_secs: UCI_ROLLBACK_SECS,
            cutover_in_progress: Arc::new(AtomicBool::new(false)),
            cutover_host: Arc::new(InertHost),
            cutover_timings: CutoverTimings::default(),
            gateway_gid: None,
            command_slots: Arc::new(Semaphore::new(MAX_RUNNING_COMMANDS)),
            package_slot: Arc::new(Semaphore::new(1)),
        }
    }

    #[must_use]
    pub fn with_gateway_gid(mut self, gid: Option<u32>) -> Self {
        self.gateway_gid = gid;
        self
    }

    /// How long an entered password counts for a ticket of a plugin.
    #[must_use]
    pub fn with_step_up_fresh(mut self, limit: Duration) -> Self {
        self.step_up_fresh = limit;
        self
    }

    /// For tests: another file than `/etc/shadow`.
    #[must_use]
    pub fn with_shadow_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.shadow_file = file.into();
        self
    }

    /// For tests: another directory in place of `/`, where the files are that
    /// tell which DHCP server is at work.
    #[must_use]
    pub fn with_dhcp_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.dhcp = dhcp::DhcpBackend::new(root);
        self
    }

    /// For tests: less time than `UCI_ROLLBACK_SECS`.
    #[must_use]
    pub fn with_rollback_secs(mut self, secs: u64) -> Self {
        self.rollback_secs = secs;
        self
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
        self.destroy_rpcd(expired).await;
        for sid in live {
            if !rpcd_renew(&self.ubus, &sid).await {
                let mut store = self.sessions.lock().await;
                store.evict_by_rpcd_sid(&sid);
            }
        }
        self.sweep_session_state().await;
        self.announce_ended_sessions().await;
    }

    /// For the rpcd sessions of web sessions that have ended.
    async fn destroy_rpcd(&self, ended: impl IntoIterator<Item = RpcdSession>) {
        for session in ended {
            rpcd_destroy_unused(&self.ubus, &session, &self.sessions).await;
        }
    }

    /// Discards staged uploads and pending confirmations that timed out or
    /// whose session no longer exists (expired, revoked, evicted). Runs from
    /// the periodic tick, so an abandoned upload does not stay on disk until
    /// some later upload request happens to prune it.
    pub async fn sweep_session_state(&self) {
        self.discard_expired_uploads().await;
        let now = Instant::now();
        // Locks are taken one at a time. A session cookie is random and never
        // reused, so one that is gone when checked stays gone.
        let mut owners: Vec<String> = self
            .uploads
            .lock()
            .await
            .uploads
            .values()
            .map(|u| u.owner_cookie.clone())
            .collect();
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
        let orphans = self
            .uploads
            .lock()
            .await
            .take(|u| gone.contains(&u.owner_cookie));
        self.discard_uploads(orphans).await;
        self.confirms
            .lock()
            .await
            .retain_sessions(|cookie| !gone.contains(cookie));
    }

    /// Removes the files of these uploads, off the thread that serves
    /// everybody and without the lock: a file may have 64 MiB. When this
    /// returns, they are gone.
    async fn discard_uploads(&self, uploads: Vec<StagedUpload>) {
        if !uploads.is_empty() {
            let _ = tokio::task::spawn_blocking(move || drop(uploads)).await;
        }
    }

    async fn discard_upload(&self, upload_id: &str) {
        let removed = self.uploads.lock().await.uploads.remove(upload_id);
        self.discard_uploads(removed.into_iter().collect()).await;
    }

    async fn discard_expired_uploads(&self) {
        let expired = self.uploads.lock().await.take_expired(Instant::now());
        self.discard_uploads(expired).await;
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
        self.handle_while(req, &AtomicBool::new(true)).await
    }

    /// [`Self::handle`] for a caller who may leave: `waiting` is false from
    /// then on.
    async fn handle_while(&self, req: BrokerRequest, waiting: &AtomicBool) -> BrokerResponse {
        let resp = self.dispatch(req, waiting).await;
        // Whatever the request was: it may have found a session expired.
        self.announce_ended_sessions().await;
        resp
    }

    async fn dispatch(&self, req: BrokerRequest, waiting: &AtomicBool) -> BrokerResponse {
        match req {
            BrokerRequest::Ping => BrokerResponse::ok(json!({"pong": true})),
            BrokerRequest::Login {
                username,
                password,
                client_ip,
                user_agent,
            } => {
                self.handle_login(&username, &password, &client_ip, &user_agent, waiting)
                    .await
            }
            BrokerRequest::Logout { cookie, csrf } => self.handle_logout(&cookie, &csrf).await,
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
                self.handle_verify_password(&cookie, &csrf, &password, &client_ip, waiting)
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
                plugin_ws,
            } => {
                self.handle_approve_confirm(&cookie, &csrf, &confirm_id, plugin_ws.as_ref())
                    .await
            }
            BrokerRequest::IssuePluginWsTicket {
                cookie,
                csrf,
                plugin_id,
                requested_profile,
                confirm_id,
                client_ip,
            } => {
                self.handle_plugin_ws_ticket(
                    &cookie,
                    &csrf,
                    &plugin_id,
                    requested_profile.as_deref(),
                    confirm_id.as_deref(),
                    &client_ip,
                )
                .await
            }
            BrokerRequest::UciPending { cookie } => self.handle_uci_pending(&cookie).await,
            BrokerRequest::UciApply {
                cookie,
                csrf,
                app_id,
                rollback,
                apply_id,
            } => {
                self.handle_uci_apply(&cookie, &csrf, &app_id, rollback, apply_id)
                    .await
            }
            BrokerRequest::UciConfirm {
                cookie,
                csrf,
                apply_id,
            } => {
                self.handle_uci_confirm(&cookie, &csrf, apply_id.as_deref())
                    .await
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
                connection,
            } => {
                self.handle_cgi_exec(
                    &cookie,
                    &csrf,
                    &app_id,
                    &command,
                    &args,
                    timeout_secs,
                    connection,
                )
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
            BrokerRequest::AuthorizePluginWs { cookie, plugin_id } => {
                self.handle_authorize_plugin_ws(&cookie, &plugin_id).await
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
            BrokerRequest::GetUiLanguage => self.handle_ui_language().await,
            BrokerRequest::AcmeChallenge { token } => {
                match read_challenge(&ACME_CHALLENGE_DIRS, &token) {
                    Some(answer) => BrokerResponse::ok(json!({ "answer": answer })),
                    None => BrokerResponse::err(404, "no such challenge"),
                }
            }
            BrokerRequest::GetTheme { cookie } => self.handle_get_theme(&cookie).await,
            BrokerRequest::SetTheme {
                cookie,
                csrf,
                mode,
                surface,
                accent,
                ha_role_accent,
                menu,
            } => {
                self.handle_set_theme(
                    &cookie,
                    &csrf,
                    &mode,
                    &surface,
                    &accent,
                    ha_role_accent,
                    menu.as_deref(),
                )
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
            BrokerRequest::GetDhcpBackend { cookie } => self.handle_get_dhcp_backend(&cookie).await,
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
            BrokerRequest::GetTlsStatus { cookie } => self.handle_get_tls_status(&cookie).await,
            BrokerRequest::ApplyTlsCert {
                cookie,
                csrf,
                source,
                acme_domain,
                confirm_id,
            } => {
                self.handle_apply_tls_cert(
                    &cookie,
                    &csrf,
                    &source,
                    acme_domain.as_deref(),
                    confirm_id.as_deref(),
                )
                .await
            }
            BrokerRequest::SetServerConfig {
                cookie,
                csrf,
                listen_addr,
                policy_mode,
                allowed_hosts,
                ttyd_upstream,
                confirm_id,
            } => {
                self.handle_set_server_config(
                    &cookie,
                    &csrf,
                    &listen_addr,
                    &policy_mode,
                    &allowed_hosts,
                    &ttyd_upstream,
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
    /// no message that reaches it. The page of a plugin hands the shell an id
    /// and says what it is for: `plugin_ws` is that, and it must be true.
    async fn handle_approve_confirm(
        &self,
        cookie: &str,
        csrf: &str,
        confirm_id: &str,
        plugin_ws: Option<&PluginWsSession>,
    ) -> BrokerResponse {
        if let Err(resp) = self.lookup_authed_csrf(cookie, csrf).await {
            return *resp;
        }
        let shown =
            plugin_ws.map(|s| request_digest(&plugin_ws::description(&s.plugin_id, &s.profile)));
        let approved = {
            let mut store = self.confirms.lock().await;
            store.approve(cookie, confirm_id, shown.as_ref(), Instant::now())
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
            let can_read = match rpcd_access(
                &self.ubus,
                &sess.rpcd_sid,
                "access-group",
                group,
                "read",
            )
            .await
            {
                Ok(v) => v,
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            };
            let can_write =
                match rpcd_access(&self.ubus, &sess.rpcd_sid, "access-group", group, "write").await
                {
                    Ok(v) => v,
                    Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
                };
            if !can_read && !can_write {
                return BrokerResponse::err(403, format!("rpcd denied ACL group {group}"));
            }
            if !can_write {
                write = false;
            }
        }
        BrokerResponse::ok(json!({
            "username": sess.username,
            "write": write,
        }))
    }

    /// Taken by every request that may change `luci-rs.main`, before it looks
    /// at the present state. A request that ends with a question to the
    /// operator gives it back at once.
    fn try_begin_server_change(&self) -> Option<ServerChangeGuard> {
        self.cutover_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then(|| ServerChangeGuard(Arc::clone(&self.cutover_in_progress)))
    }

    /// A `uci` call on `luci-rs.main` in the operator's rpcd session.
    async fn call_uci_main(
        &self,
        rpcd_sid: &str,
        method: &str,
        extra: Option<(&str, Value)>,
    ) -> Result<Map<String, Value>, UbusError> {
        self.call_uci_section(rpcd_sid, method, LUCI_RS_MAIN, extra)
            .await
    }

    /// A `uci` call on one section, `(config, name)`.
    async fn call_uci_section(
        &self,
        rpcd_sid: &str,
        method: &str,
        (config, section): (&str, &str),
        extra: Option<(&str, Value)>,
    ) -> Result<Map<String, Value>, UbusError> {
        let mut args = Map::new();
        args.insert("ubus_rpc_session".into(), Value::from(rpcd_sid));
        args.insert("config".into(), Value::from(config));
        // `commit` and `revert` act on the whole config.
        if !matches!(method, "commit" | "revert") {
            args.insert("section".into(), Value::from(section));
        }
        if let Some((name, value)) = extra {
            args.insert(name.to_owned(), value);
        }
        // rpcd finishes a commit that nobody waits for any more. One that is
        // slow (worn flash, a lock on the file) must not be reported as
        // failed and be stored all the same.
        let limit = if matches!(method, "commit" | "revert") {
            UCI_WRITE_TIMEOUT
        } else {
            Duration::from_secs(3)
        };
        self.ubus.call("uci", method, args, limit).await
    }

    /// The options of `luci-rs.main`. Whoever writes settings has to know
    /// the present ones: a failed read must not pass for a device with the
    /// defaults.
    async fn read_main_options(&self, rpcd_sid: &str) -> Result<Map<String, Value>, UbusError> {
        let mut reply = self.call_uci_main(rpcd_sid, "get", None).await?;
        match reply.remove("values") {
            Some(Value::Object(options)) => Ok(options),
            _ => Err(UbusError::Protocol("the reply has no values".to_owned())),
        }
    }

    /// The options of a section for a view. rpcd refuses the read to an
    /// operator without the grant, and the section may be missing: both mean
    /// the defaults. Any other failure is reported, because the operator
    /// saves what the view shows.
    async fn read_options_to_show(
        &self,
        rpcd_sid: &str,
        section: (&str, &str),
    ) -> Result<Map<String, Value>, Box<BrokerResponse>> {
        match self.call_uci_section(rpcd_sid, "get", section, None).await {
            // rpcd answers a missing section with success and no values.
            Ok(mut reply) => match reply.remove("values") {
                Some(Value::Object(options)) => Ok(options),
                _ => Ok(Map::new()),
            },
            Err(UbusError::Status(se))
                if se.phase == Phase::Invoke
                    && [
                        UBUS_STATUS_NOT_FOUND,
                        luci_rs_ubus::client::STATUS_PERMISSION_DENIED,
                    ]
                    .contains(&se.code) =>
            {
                Ok(Map::new())
            }
            Err(e) => {
                warn!("reading {}.{} failed: {e}", section.0, section.1);
                Err(Box::new(BrokerResponse::err(
                    502,
                    "rpcd did not answer with the settings",
                )))
            }
        }
    }

    /// [`Self::read_main_options`] for a handler that is about to change
    /// something.
    async fn read_baseline(
        &self,
        rpcd_sid: &str,
    ) -> Result<Map<String, Value>, Box<BrokerResponse>> {
        self.read_main_options(rpcd_sid).await.map_err(|e| {
            warn!("reading luci-rs.main failed: {e}");
            Box::new(BrokerResponse::err(
                502,
                "cannot read the current server settings; nothing was changed",
            ))
        })
    }

    /// Checks, before anything is asked or changed, that a change of
    /// `luci-rs.main` can be stored and undone on its own.
    ///
    /// The commit covers whatever the session has staged for `luci-rs`. A
    /// change some page left there must neither be saved unseen nor be lost
    /// when this one is undone. While an apply waits for its confirmation,
    /// rpcd refuses every commit and every revert; the revert, which has
    /// nothing to do here, tells that in time.
    async fn ensure_luci_rs_is_free(&self, rpcd_sid: &str) -> Result<(), Box<BrokerResponse>> {
        self.ensure_configs_are_free(rpcd_sid, &["luci-rs"]).await
    }

    /// [`Self::ensure_luci_rs_is_free`] for a change of several configs.
    async fn ensure_configs_are_free(
        &self,
        rpcd_sid: &str,
        configs: &[&str],
    ) -> Result<(), Box<BrokerResponse>> {
        let (staged, _) = self.staged_configs(rpcd_sid).await?;
        for config in configs {
            if staged.iter().any(|c| c == config) {
                return Err(Box::new(BrokerResponse::err(
                    409,
                    format!(
                        "there are other changes of the {config} settings that are not saved yet; \
                         apply or revert the pending changes first"
                    ),
                )));
            }
        }
        for config in configs {
            match self
                .call_uci_section(rpcd_sid, "revert", (config, ""), None)
                .await
            {
                Ok(_) => {}
                Err(UbusError::Status(se))
                    if se.code == luci_rs_ubus::client::STATUS_PERMISSION_DENIED =>
                {
                    return Err(Box::new(BrokerResponse::err(
                        409,
                        "applied changes are still waiting to be confirmed; try again in a minute or two",
                    )));
                }
                Err(e) => return Err(Box::new(ubus_failure("uci revert", &e))),
            }
        }
        Ok(())
    }

    /// Stores `values` in `luci-rs.main`, removes the option `remove`, and
    /// commits. After a failed step nothing stays staged in the session, where
    /// a later apply would save it with something else.
    async fn store_main_options(
        &self,
        rpcd_sid: &str,
        values: Map<String, Value>,
        remove: Option<&str>,
    ) -> Result<(), String> {
        let result = async {
            let mut staged = false;
            if !values.is_empty() {
                self.call_uci_main(rpcd_sid, "set", Some(("values", Value::Object(values))))
                    .await
                    .map_err(|e| format!("failed to update luci-rs UCI: {e}"))?;
                staged = true;
            }
            if let Some(option) = remove {
                match self
                    .call_uci_main(rpcd_sid, "delete", Some(("option", Value::from(option))))
                    .await
                {
                    Ok(_) => staged = true,
                    // It was not set.
                    Err(UbusError::Status(se)) if se.code == UBUS_STATUS_NOT_FOUND => {}
                    Err(e) => return Err(format!("failed to update luci-rs UCI: {e}")),
                }
            }
            if staged {
                self.call_uci_main(rpcd_sid, "commit", None)
                    .await
                    .map_err(|e| format!("failed to commit luci-rs UCI: {e}"))?;
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            if let Err(e) = self.call_uci_main(rpcd_sid, "revert", None).await {
                warn!("a luci-rs change that was not stored stays in the session: {e}");
            }
        }
        result
    }

    /// The instances of a service, by name. Asks procd, like
    /// `/etc/init.d/NAME running`, but without a process: every session may
    /// ask, at any rate.
    async fn service_instances(&self, name: &str) -> Result<Map<String, Value>, UbusError> {
        let args = Map::from_iter([("name".to_owned(), Value::from(name))]);
        let mut services = self
            .ubus
            .call("service", "list", args, Duration::from_secs(2))
            .await?;
        let instances = services
            .get_mut(name)
            .and_then(|s| s.get_mut("instances"))
            .map(Value::take);
        Ok(match instances {
            Some(Value::Object(instances)) => instances,
            _ => Map::new(),
        })
    }

    async fn service_is_running(&self, name: &str) -> Result<bool, UbusError> {
        let instances = self.service_instances(name).await?;
        Ok(instances.values().any(|one| one["running"] == json!(true)))
    }

    async fn handle_get_server_mode(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let options = match self
            .read_options_to_show(&sess.rpcd_sid, LUCI_RS_MAIN)
            .await
        {
            Ok(options) => options,
            Err(resp) => return *resp,
        };
        let mode = parse_server_mode(&options);
        let config = parse_server_config(&options);
        let uhttpd_installed = self.cutover_host.has_service("uhttpd");
        let uhttpd_running =
            uhttpd_installed && self.service_is_running("uhttpd").await.unwrap_or(false);
        BrokerResponse::ok(json!({
            "coexist": mode.coexist,
            "https_port": mode.https_port,
            "http_port": mode.http_port,
            "redirect_https": mode.redirect_https,
            "listen_addr": config.listen_addr,
            "policy_mode": config.policy_mode,
            "allowed_hosts": config.allowed_hosts,
            "ttyd_upstream": config.ttyd_upstream,
            "uhttpd_installed": uhttpd_installed,
            "uhttpd_running": uhttpd_running,
            "cutover_in_progress": self.cutover_in_progress.load(Ordering::Acquire),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_set_server_config(
        &self,
        cookie: &str,
        csrf: &str,
        listen_addr_raw: &str,
        policy_mode_raw: &str,
        allowed_hosts_raw: &[String],
        ttyd_upstream_raw: &str,
        confirm_id: Option<&str>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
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

        let Some(guard) = self.try_begin_server_change() else {
            return server_change_in_progress();
        };
        let prev = match self.read_baseline(&sess.rpcd_sid).await {
            Ok(options) => parse_server_config(&options),
            Err(resp) => return *resp,
        };

        let Some(listen_ip) = parse_listen_addr(listen_addr_raw) else {
            return BrokerResponse::err(
                400,
                "listen_addr must be a valid IPv4 or IPv6 address (e.g. 0.0.0.0, ::, 192.168.1.1)",
            );
        };
        let listen_addr = listen_ip.to_string();
        let new_listen_addr = parse_listen_addr(&prev.listen_addr) != Some(listen_ip);
        // An address the gateway cannot bind makes it exit at every start,
        // and the interface is gone until someone repairs the config over
        // SSH. The present address may be one that is not up at the moment
        // (the standby node of a pair, an interface that is down): that must
        // not keep the other settings from being saved.
        if new_listen_addr && !self.cutover_host.address_is_local(listen_ip).await {
            return BrokerResponse::err(400, unusable_listen_addr(listen_ip));
        }

        let policy_mode = policy_mode_raw.trim();
        if !matches!(policy_mode, "enforcing" | "learning" | "admin-unrestricted") {
            return BrokerResponse::err(
                400,
                "policy_mode must be 'enforcing', 'learning', or 'admin-unrestricted'",
            );
        }

        let ttyd_upstream = ttyd_upstream_raw.trim();
        if ttyd_upstream.is_empty()
            || ttyd_upstream.len() > 128
            || !(ttyd_upstream.starts_with("ws://") || ttyd_upstream.starts_with("wss://"))
            || ttyd_upstream
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\'' | b'"' | b';' | b'$' | b'`'))
        {
            return BrokerResponse::err(
                400,
                "ttyd_upstream must be a valid ws:// or wss:// URL without whitespace",
            );
        }

        let mut allowed_hosts = Vec::new();
        if allowed_hosts_raw.len() > 32 {
            return BrokerResponse::err(400, "at most 32 allowed_host entries are supported");
        }
        for raw in allowed_hosts_raw {
            let h = raw.trim().trim_matches(['[', ']']);
            if h.is_empty() {
                continue;
            }
            let valid_ip = h.parse::<IpAddr>().is_ok();
            // As the gateway reads the `Host` of a request: LuCI lets a device
            // have a `_` in its name, and a full name may end in a dot.
            let name = h.strip_suffix('.').unwrap_or(h).replace('_', "u");
            let valid_dns = is_valid_acme_domain(&name);
            if !valid_ip && !valid_dns {
                return BrokerResponse::err(
                    400,
                    format!("invalid allowed_host entry '{h}' (must be a hostname or IP address)"),
                );
            }
            if !allowed_hosts
                .iter()
                .any(|x: &String| x.eq_ignore_ascii_case(h))
            {
                allowed_hosts.push(h.to_owned());
            }
        }

        // The gateway relays terminal WebSockets to this address. A new value
        // set through the web interface has to stay on the device itself; a
        // value an administrator wrote into the config is kept as it is.
        if ttyd_upstream != prev.ttyd_upstream && !is_loopback_ws_url(ttyd_upstream) {
            return BrokerResponse::err(
                400,
                "ttyd_upstream must be a ws:// URL on 127.0.0.1, [::1] or localhost",
            );
        }
        if let Err(resp) = self.ensure_luci_rs_is_free(&sess.rpcd_sid).await {
            return *resp;
        }

        if let Some(resp) = self
            .confirmation_gate(
                cookie,
                confirm_id,
                &json!([
                    "server-config",
                    listen_addr,
                    policy_mode,
                    allowed_hosts,
                    ttyd_upstream
                ]),
                "changing luci-rs listener or security policy settings requires confirmation in the main shell",
            )
            .await
        {
            return resp;
        }

        let mut values = Map::new();
        values.insert("listen_addr".into(), Value::from(listen_addr.as_str()));
        values.insert("policy_mode".into(), Value::from(policy_mode));
        values.insert("ttyd_upstream".into(), Value::from(ttyd_upstream));
        let remove = if allowed_hosts.is_empty() {
            Some("allowed_host")
        } else {
            values.insert("allowed_host".into(), Value::from(allowed_hosts.clone()));
            None
        };
        if let Err(e) = self
            .store_main_options(&sess.rpcd_sid, values, remove)
            .await
        {
            return BrokerResponse::err(502, e);
        }

        let need_broker_reload = prev.policy_mode != policy_mode;
        let need_gateway_restart = new_listen_addr
            || prev.allowed_hosts != allowed_hosts
            || prev.ttyd_upstream != ttyd_upstream;

        if need_broker_reload && self.cutover_host.has_service("luci-rs-broker") {
            let _ = self
                .cutover_host
                .service_action("luci-rs-broker", "reload")
                .await;
        }
        if need_gateway_restart && self.cutover_host.has_service("luci-rs") {
            let host = Arc::clone(&self.cutover_host);
            tokio::spawn(async move {
                // A switch of the mode that began in between would take the
                // restart for one of its own.
                let _guard = guard;
                tokio::time::sleep(Duration::from_millis(500)).await;
                let _ = host.service_action("luci-rs", "restart").await;
            });
        }

        BrokerResponse::ok(json!({
            "listen_addr": listen_addr,
            "policy_mode": policy_mode,
            "allowed_hosts": allowed_hosts,
            "ttyd_upstream": ttyd_upstream,
            "restarting_gateway": need_gateway_restart,
            "reloaded_broker": need_broker_reload,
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
        // Before the look at the ports, whose owners change during a switch.
        let Some(guard) = self.try_begin_server_change() else {
            return server_change_in_progress();
        };
        // Refuse before anything is changed (and before the operator is asked
        // to confirm) when a port luci-rs is to listen on belongs to another
        // program.
        if let Err(msg) = precheck(self.cutover_host.as_ref(), &target).await {
            return BrokerResponse::err(409, msg);
        }
        if let Err(resp) = self.ensure_luci_rs_is_free(&sess.rpcd_sid).await {
            return *resp;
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
        // What a rollback returns to.
        let prev = match self.read_baseline(&sess.rpcd_sid).await {
            Ok(options) => parse_server_mode(&options),
            Err(resp) => return *resp,
        };

        let flag = |on: bool| Value::from(if on { "1" } else { "0" });
        let mut values = Map::new();
        values.insert("coexist".into(), flag(target.coexist));
        values.insert("https_port".into(), target.https_port.to_string().into());
        values.insert("http_port".into(), target.http_port.to_string().into());
        values.insert("redirect_https".into(), flag(target.redirect_https));
        if let Err(e) = self.store_main_options(&sess.rpcd_sid, values, None).await {
            return BrokerResponse::err(502, e);
        }

        // Perform the actual service restart & rollback check in a detached task AFTER
        // returning 200 OK so the browser receives the redirect instructions cleanly.
        if self.cutover_host.has_service("luci-rs") {
            let host = Arc::clone(&self.cutover_host);
            let timings = self.cutover_timings;
            tokio::spawn(async move {
                let _guard = guard;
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
        }

        BrokerResponse::ok(json!({
            "coexist": target.coexist,
            "https_port": target.https_port,
            "http_port": target.http_port,
            "redirect_https": target.redirect_https,
            "redirect_delay_ms": 2200,
        }))
    }

    async fn read_acme_uci(&self, rpcd_sid: &str) -> Option<Map<String, Value>> {
        let mut args = Map::new();
        args.insert(
            "ubus_rpc_session".into(),
            Value::String(rpcd_sid.to_owned()),
        );
        args.insert("config".into(), Value::String("acme".into()));
        self.ubus
            .call("uci", "get", args, Duration::from_secs(2))
            .await
            .ok()
            .and_then(|mut m| m.remove("values"))
            .and_then(|v| match v {
                Value::Object(o) => Some(o),
                _ => None,
            })
    }

    async fn handle_get_tls_status(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        // The certificates are looked up as root. Their names are for the
        // administrator of luci-rs, like the rest of this view.
        match rpcd_access(&self.ubus, &sess.rpcd_sid, "uci", "luci-rs", "read").await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied uci:luci-rs:read"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }
        let TlsOptions {
            tls_cert,
            tls_key,
            acme_domain,
        } = match self
            .read_options_to_show(&sess.rpcd_sid, LUCI_RS_MAIN)
            .await
        {
            Ok(options) => parse_tls_options(&options),
            Err(resp) => return *resp,
        };
        let acme_uci = self.read_acme_uci(&sess.rpcd_sid).await;
        let active_clone = acme_domain.clone();
        let acme_has_uci = acme_uci.is_some();

        let (acme_installed, state_dir, acme_certs) = tokio::task::spawn_blocking(move || {
            let installed = acme_has_uci
                || Path::new("/etc/init.d/acme").is_file()
                || Path::new("/etc/config/acme").is_file()
                || Path::new(DEFAULT_ACME_SSL_DIR).is_dir();
            let (sd, certs) = discover_acme_certs(
                acme_uci.as_ref(),
                active_clone.as_deref(),
                Path::new(DEFAULT_ACME_STATE_DIR),
                Path::new(DEFAULT_ACME_SSL_DIR),
            );
            (installed, sd, certs)
        })
        .await
        .unwrap_or_else(|_| (false, PathBuf::from(DEFAULT_ACME_STATE_DIR), Vec::new()));

        let tls_source = if acme_domain.is_some() {
            "acme"
        } else if tls_cert != DEFAULT_TLS_CERT_PATH || tls_key != DEFAULT_TLS_KEY_PATH {
            "custom"
        } else {
            "self-signed"
        };

        BrokerResponse::ok(json!({
            "tls_cert": tls_cert,
            "tls_key": tls_key,
            "tls_source": tls_source,
            "acme_domain": acme_domain,
            "acme_installed": acme_installed,
            "acme_state_dir": state_dir.display().to_string(),
            "acme_certs": acme_certs,
        }))
    }

    async fn handle_apply_tls_cert(
        &self,
        cookie: &str,
        csrf: &str,
        source: &str,
        acme_domain: Option<&str>,
        confirm_id: Option<&str>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        if !matches!(source, "acme" | "self-signed" | "reload") {
            return BrokerResponse::err(400, "source must be 'acme', 'self-signed', or 'reload'");
        }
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

        if source == "reload" {
            let code = self.cutover_host.service_action("luci-rs", "sighup").await;
            return BrokerResponse::ok(json!({ "reloaded": code == Some(0) }));
        }

        let Some(_change) = self.try_begin_server_change() else {
            return server_change_in_progress();
        };
        let options = match self.read_baseline(&sess.rpcd_sid).await {
            Ok(options) => options,
            Err(resp) => return *resp,
        };
        let TlsOptions {
            tls_cert, tls_key, ..
        } = parse_tls_options(&options);
        // The broker and the init script replace TLS files only directly
        // inside `/etc/luci-rs/`.
        if !is_managed_tls_path(&tls_cert) || !is_managed_tls_path(&tls_key) {
            return BrokerResponse::err(
                400,
                "managed TLS installation requires tls_cert and tls_key to be plain file names directly inside /etc/luci-rs/",
            );
        }
        // Both files would be renamed to the one name, the certificate last:
        // the key would be gone.
        if tls_cert == tls_key {
            return BrokerResponse::err(
                400,
                "tls_cert and tls_key must be two different files; nothing was changed",
            );
        }
        if let Err(resp) = self.ensure_luci_rs_is_free(&sess.rpcd_sid).await {
            return *resp;
        }

        if source == "acme" {
            let Some(domain) = acme_domain
                .map(str::trim)
                .filter(|d| is_valid_acme_domain(d))
            else {
                return BrokerResponse::err(400, "valid acme_domain is required");
            };
            let acme_uci = self.read_acme_uci(&sess.rpcd_sid).await;
            let domain_owned = domain.to_owned();
            let resolved = tokio::task::spawn_blocking(move || {
                let (state_dir, _) = discover_acme_certs(
                    acme_uci.as_ref(),
                    None,
                    Path::new(DEFAULT_ACME_STATE_DIR),
                    Path::new(DEFAULT_ACME_SSL_DIR),
                );
                resolve_acme_cert_files(&domain_owned, &state_dir, Path::new(DEFAULT_ACME_SSL_DIR))
            })
            .await
            .ok()
            .flatten();
            let Some((cert_src, key_src)) = resolved else {
                return BrokerResponse::err(
                    404,
                    format!(
                        "issued ACME certificate for '{domain}' was not found; issue it first in Services -> ACME"
                    ),
                );
            };

            if let Some(resp) = self
                .confirmation_gate(
                    cookie,
                    confirm_id,
                    &json!(["tls-cert", "acme", domain]),
                    "installing an ACME TLS certificate requires confirmation in the main shell",
                )
                .await
            {
                return resp;
            }

            let dest_cert = PathBuf::from(&tls_cert);
            let dest_key = PathBuf::from(&tls_key);
            let gid = self.gateway_gid;
            let install_res = tokio::task::spawn_blocking(move || {
                install_tls_pair_atomic(&cert_src, &key_src, &dest_cert, &dest_key, gid)
            })
            .await;
            match install_res {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => return BrokerResponse::err(422, msg),
                Err(e) => return BrokerResponse::err(500, format!("TLS install failed: {e}")),
            }

            // The certificate stays in place when its choice cannot be stored:
            // it is valid, and only the takeover of renewals needs the option.
            let values = Map::from_iter([("acme_domain".to_owned(), Value::from(domain))]);
            let stored = self.store_main_options(&sess.rpcd_sid, values, None).await;
            let reloaded = self.cutover_host.service_action("luci-rs", "sighup").await == Some(0);
            info!(
                domain,
                reloaded, "installed ACME TLS certificate and signalled luci-rs reload"
            );
            let mut result = json!({
                "source": "acme",
                "acme_domain": domain,
                "reloaded": reloaded,
            });
            if let Err(e) = stored {
                warn!(domain, "acme_domain was not stored: {e}");
                result["warning"] = Value::from(format!(
                    "The certificate is installed, but the choice of {domain} could not be stored. \
                     Renewed certificates will not be taken over until it is installed again."
                ));
            }
            return BrokerResponse::ok(result);
        }

        // source == "self-signed"
        if let Some(resp) = self
            .confirmation_gate(
                cookie,
                confirm_id,
                &json!(["tls-cert", "self-signed"]),
                "regenerating a self-signed TLS certificate requires confirmation in the main shell",
            )
            .await
        {
            return resp;
        }
        // The certificate first: if it cannot be made, the old one stays in
        // place and the ACME setting is left as it was.
        let code = self
            .cutover_host
            .service_action("luci-rs", "regen_cert")
            .await;
        if code != Some(0) {
            warn!(?code, "regenerating the self-signed TLS certificate failed");
            return BrokerResponse::err(
                500,
                "creating a new self-signed certificate failed; the previous certificate is still in use (see the system log)",
            );
        }

        let stored = self
            .store_main_options(&sess.rpcd_sid, Map::new(), Some("acme_domain"))
            .await;
        info!("reverted to self-signed TLS certificate and signalled luci-rs reload");
        let mut result = json!({
            "source": "self-signed",
            "reloaded": true,
        });
        if let Err(e) = stored {
            warn!("acme_domain was not removed: {e}");
            result["warning"] = Value::from(
                "The self-signed certificate is in use, but the ACME setting could not be removed. \
                 The next renewal of the ACME certificate will replace it.",
            );
        }
        BrokerResponse::ok(result)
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
            match self
                .ubus
                .call("uci", "get", args, Duration::from_secs(2))
                .await
            {
                Ok(mut reply) => {
                    if let Some(Value::Object(sections)) = reply.remove("values") {
                        *slot = Some(sections);
                    }
                }
                // There is no such config. (That rpcd itself was not found
                // means nothing: it leaves the bus for a moment at a reload.)
                Err(UbusError::Status(se)) if se.phase == Phase::Invoke => {}
                // Not known: the menu would lack pages until it is loaded anew.
                Err(e) => return menu_not_known(&e),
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
            Err(e) => {
                if rpcd_renew(&self.ubus, &sess.rpcd_sid).await {
                    return menu_not_known(&e);
                }
                // rpcd was started anew and knows no session of before.
                let mut store = self.sessions.lock().await;
                store.evict_by_rpcd_sid(&sess.rpcd_sid);
                return BrokerResponse::err(401, "session expired or invalid");
            }
        };

        // Looks at the file system, off the thread that serves everybody.
        let evaluated = tokio::task::spawn_blocking(move || {
            let fs_ok: Vec<bool> = depends
                .values()
                .map(|dep| luci_rs_policy::menu::fs_clauses_satisfied(&dep.fs))
                .collect();
            (depends, fs_ok)
        })
        .await;
        let (depends, fs_ok) = match evaluated {
            Ok(v) => v,
            Err(e) => return BrokerResponse::err(500, format!("menu check failed: {e}")),
        };

        let mut excluded = Vec::new();
        let mut denied = Vec::new();
        for ((route, dep), fs_ok) in depends.iter().zip(fs_ok) {
            let satisfied = fs_ok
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
        waiting: &AtomicBool,
    ) -> BrokerResponse {
        let Some(guard) = RateLimitGuard::acquire(&self.limiter, client_ip, Instant::now()) else {
            return BrokerResponse::err(429, "too many login attempts");
        };

        let login_res = rpcd_login(&self.ubus, username, password, &self.sessions).await;
        guard.release(attempt_outcome(&login_res));

        let rpcd = match login_res {
            Ok(session) => session,
            Err(LoginError::InvalidCredentials) => {
                return BrokerResponse::err(401, "invalid username or password");
            }
            Err(LoginError::BackendUnavailable) => {
                return BrokerResponse::err(503, "authentication backend unavailable");
            }
        };
        if !waiting.load(Ordering::Relaxed) {
            // Nobody would ever get to know the cookie.
            self.destroy_rpcd([rpcd]).await;
            return BrokerResponse::err(400, "the client has left");
        }

        let created = {
            let mut store = self.sessions.lock().await;
            store.create(
                rpcd.clone(),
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
                self.destroy_rpcd([rpcd]).await;
                return BrokerResponse::err(500, "session allocation failed");
            }
        };
        self.destroy_rpcd(evicted).await;
        self.remember_client(client_ip).await;
        BrokerResponse::ok(json!({
            "cookie": cookie,
            "csrf": csrf,
            "mgmt_id": mgmt_id,
            "username": username,
        }))
    }

    /// Notes a client whose password was accepted. The session store is read
    /// before the limiter is locked; no code holds both.
    async fn remember_client(&self, client_ip: &str) {
        let now = Instant::now();
        let live = self.sessions.lock().await.live_client_keys(now);
        self.limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remember_client(client_ip, &live, now);
    }

    /// Ends the session, if there is one: else what the caller wants is so
    /// already.
    async fn handle_logout(&self, cookie: &str, csrf: &str) -> BrokerResponse {
        let ended = {
            let mut store = self.sessions.lock().await;
            let (sess, expired) = store.get(cookie, false, Instant::now());
            if sess.is_some_and(|s| !ct_eq(s.csrf.as_bytes(), csrf.as_bytes())) {
                return BrokerResponse::err(403, "invalid CSRF token");
            }
            expired.or_else(|| store.destroy(cookie))
        };
        self.destroy_rpcd(ended).await;
        self.confirms.lock().await.drop_session(cookie);
        // Staged uploads of this session are discarded with it.
        let own = self
            .uploads
            .lock()
            .await
            .take(|u| ct_eq(u.owner_cookie.as_bytes(), cookie.as_bytes()));
        self.discard_uploads(own).await;
        BrokerResponse::ok(json!({"logged_out": true}))
    }

    async fn lookup_session(
        &self,
        cookie: &str,
        touch: bool,
    ) -> Result<crate::session::Session, Box<BrokerResponse>> {
        let (sess, expired) = {
            let mut store = self.sessions.lock().await;
            store.get(cookie, touch, Instant::now())
        };
        self.destroy_rpcd(expired).await;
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
        let now = Instant::now();
        let waiting = {
            let store = self.sessions.lock().await;
            store
                .waiting_apply(&sess.username, now)
                .map(|a| json!({ "id": a.id, "secs": (a.until - now).as_secs() }))
        };
        BrokerResponse::ok(json!({
            "username": sess.username,
            "mgmt_id": sess.mgmt_id,
            "csrf": sess.csrf,
            "remaining_secs": rem,
            "apply_waiting": waiting,
            "root_password_empty": self.root_password_is_empty().await,
        }))
    }

    /// Stock LuCI warns of this on every page. Only the answer leaves the
    /// broker. A file that cannot be read is no reason to warn.
    async fn root_password_is_empty(&self) -> bool {
        let file = self.shadow_file.clone();
        let read = tokio::task::spawn_blocking(move || std::fs::read(file)).await;
        match read.unwrap_or_else(|e| Err(std::io::Error::other(e))) {
            Ok(text) => root_password_is_empty(&text),
            Err(e) => {
                debug!("cannot read {}: {e}", self.shadow_file.display());
                false
            }
        }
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
            let store = self.sessions.lock().await;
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
            let store = self.sessions.lock().await;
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
        let ended = {
            let mut store = self.sessions.lock().await;
            store.destroy_by_mgmt_id(mgmt_id)
        };
        if ended.is_some() {
            self.destroy_rpcd(ended).await;
            self.sweep_session_state().await;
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
        waiting: &AtomicBool,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let Some(guard) = RateLimitGuard::acquire(&self.limiter, client_ip, Instant::now()) else {
            return BrokerResponse::err(429, "too many verification attempts");
        };
        let res = rpcd_login(&self.ubus, &sess.username, password, &self.sessions).await;
        guard.release(attempt_outcome(&res));
        match res {
            Ok(probe) => {
                self.destroy_rpcd([probe]).await;
                self.remember_client(client_ip).await;
                // An operator who closed the dialog in the meantime has taken
                // the password back.
                if waiting.load(Ordering::Relaxed) {
                    self.note_password_entered(cookie).await;
                }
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

        // ubusd takes a name that ends with `*` for a pattern and answers with
        // the objects that begin like it. The checks below compare names, so
        // `rpc-sys*` would be another object for them than `rpc-sys`.
        if object.ends_with('*') {
            return BrokerResponse::err(400, "invalid ubus object name");
        }

        let mut audit_violation: Option<Violation> = None;
        let mut checks = extract_rpc_checks(object, method, &params);
        // `file.exec` names a program, not a path. `authorize_exec` is the
        // whole answer for it, and says which file rpcd is to run.
        if object == "file" && method == "exec" {
            if let Err(msg) = validate_file_exec_env(&params) {
                return BrokerResponse::err(403, msg);
            }
            if let Some(cmd) = params.get("command").and_then(Value::as_str) {
                // rpcd skips arguments that are no strings.
                let argv: Vec<String> = params
                    .get("params")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                match self
                    .authorize_exec(&sess.rpcd_sid, app_id, cmd, &argv, ExecVia::Rpcd)
                    .await
                {
                    Ok(exec) => {
                        audit_violation = exec.audit;
                        params.insert("command".into(), Value::String(exec.program));
                    }
                    Err(resp) => return *resp,
                }
                checks.clear();
            }
        }

        // 1. Evaluate Per-App Capability Firewall on all extracted checks. The
        //    one exception depends on the parameters, which a check does not
        //    carry.
        if !is_upgrade_question_answer(app_id, object, method, &params) {
            for check in &checks {
                match self.ask_policy(app_id, check).await {
                    Ok(found) => audit_violation = audit_violation.or(found),
                    Err(resp) => return *resp,
                }
            }
        }

        // 2. Independently verify every check against the operator's `rpcd` session ACL.
        for check in &checks {
            let (scope, obj, func) = rpcd_access_triple(check);
            if let Err(resp) = self.ask_rpcd(&sess.rpcd_sid, scope, &obj, &func).await {
                return *resp;
            }
        }

        // 3. rpcd opens the path it is given and follows every link on the
        //    way. The caller may use the path as written; the place the
        //    request really reaches is judged as well, and rpcd gets that
        //    place, so that a link changed in the meantime leads nowhere else.
        //    Reads (`file.read`, `file.md5`) are judged as written only.
        let mut landing: Option<WriteTarget> = None;
        if object == "file" {
            if let Some(RpcCheck::File {
                path,
                perm: perm @ (FilePerm::Write | FilePerm::Remove),
            }) = checks.first().cloned()
            {
                let (target, found) = match self
                    .authorize_landing(&sess.rpcd_sid, app_id, &path, perm)
                    .await
                {
                    Ok(pair) => pair,
                    Err(resp) => return *resp,
                };
                audit_violation = audit_violation.or(found);
                if let Some(real) = target.elsewhere() {
                    params.insert("path".into(), Value::String(real.to_owned()));
                }
                // The confirmation rule looks at every name of the file
                // (/lib64/functions.sh is /lib/functions.sh).
                for real in [Some(&target.path), target.link_target.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    checks.push(RpcCheck::File {
                        path: real.clone(),
                        perm,
                    });
                }
                landing = Some(target);
            }
        }
        // Before the confirmation: it holds for the call as rpcd gets it.
        if object == "file" && method == "write" {
            let in_upload_dir = checks.iter().any(|check| {
                matches!(check, RpcCheck::File { path, .. }
                    if canonical_clean_path(path).is_some_and(|p| p.starts_with(UPLOAD_DIR)))
            });
            if let Err(msg) = sanitize_write_mode(&mut params, in_upload_dir) {
                return BrokerResponse::err(400, msg);
            }
        }

        // 4. High-risk actions need a broker-held confirmation that the Trusted
        //    Shell approved for exactly this request (never a caller-set flag).
        //    For a file the dialog names the real one, and the approval holds
        //    for that one only.
        if checks.iter().any(requires_shell_confirm) {
            let resolved = landing.as_ref().map(|t| (&t.path, &t.link_target));
            let description = json!([
                "rpc",
                app_id,
                object,
                method,
                Value::Object(params.clone()),
                resolved
            ]);
            if let Some(resp) = self
                .confirmation_gate(
                    cookie,
                    confirm_id,
                    &description,
                    "this privileged action requires confirmation in the main shell",
                )
                .await
            {
                return match &landing {
                    Some(target) => with_confirm_detail(resp, json!({ "path": target.lands_at() })),
                    None => resp,
                };
            }
        }

        // 5. ALWAYS inject server-side `ubus_rpc_session` — never allow empty/forged sid.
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
            Err(UbusError::Timeout) => {
                return BrokerResponse::err(504, "ubus call timed out");
            }
            Err(UbusError::Status(se)) => {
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

        // 6. Track per-app staged UCI configs and clear other sessions on password change.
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
            self.destroy_rpcd(evicted).await;
            self.sweep_session_state().await;
        }

        // 7. Never leak any `ubus_rpc_session` token back out of the broker.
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

    /// Changed configs and whether this apply includes the UI language.
    async fn staged_configs(
        &self,
        rpcd_sid: &str,
    ) -> Result<(Vec<String>, bool), Box<BrokerResponse>> {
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
            Ok(map) => {
                let changes = map.get("changes").and_then(Value::as_object);
                let configs = changes
                    .map(|c| c.keys().cloned().collect())
                    .unwrap_or_default();
                let language = changes
                    .and_then(|m| m.get("luci"))
                    .and_then(Value::as_array)
                    .is_some_and(|list| {
                        list.iter().any(|change| {
                            change[1] == "main"
                                && (change[2] == "lang"
                                    || (change[0] == "remove" && change[2].is_null()))
                        })
                    });
                Ok((configs, language))
            }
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

    /// The sections of a config in their order, with the staged changes of the
    /// session. A section without a name of its own gets a new one when the
    /// file is written, so that is left out.
    async fn config_as_seen(&self, rpcd_sid: &str, config: &str) -> Result<Vec<Value>, UbusError> {
        let mut args = Map::new();
        args.insert("ubus_rpc_session".into(), rpcd_sid.into());
        args.insert("config".into(), config.into());
        let mut reply = self
            .ubus
            .call("uci", "get", args, Duration::from_secs(5))
            .await?;
        let sections = match reply.remove("values") {
            Some(Value::Object(sections)) => sections,
            _ => Map::new(),
        };
        let mut sections: Vec<(u64, Value)> = sections
            .into_iter()
            .map(|(_, mut section)| {
                let mut place = 0;
                if let Some(section) = section.as_object_mut() {
                    place = section
                        .remove(".index")
                        .and_then(|i| i.as_u64())
                        .unwrap_or_default();
                    if section.get(".anonymous") == Some(&Value::Bool(true)) {
                        section.remove(".name");
                    }
                }
                (place, section)
            })
            .collect();
        sections.sort_by_key(|(place, _)| *place);
        Ok(sections.into_iter().map(|(_, section)| section).collect())
    }

    /// Applies the staged changes of the session, as LuCI's
    /// `admin/uci/apply_rollback` and `admin/uci/apply_unchecked` do.
    ///
    /// rpcd keeps a snapshot and restores it unless `uci confirm` arrives
    /// within `UCI_ROLLBACK_SECS`. With `rollback`, the caller has to confirm
    /// (`UciConfirm`) once it reached the device again. Without, the broker
    /// does, as soon as it has seen that the changes are in the files.
    async fn handle_uci_apply(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        rollback: bool,
        apply_id: Option<String>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let id = match apply_id.map_or_else(random_hex_256, Ok) {
            Ok(id) if is_apply_id(&id) => id,
            Ok(_) => return BrokerResponse::err(400, "invalid id of the apply"),
            Err(e) => return BrokerResponse::err(500, format!("no random id: {e}")),
        };
        if let Err(resp) = self.authorize_uci_op(&sess.rpcd_sid, app_id, "apply").await {
            return *resp;
        }
        let (configs, language) = match self.staged_configs(&sess.rpcd_sid).await {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        if configs.is_empty() {
            return BrokerResponse::ok(json!({ "applied": false, "configs": [] }));
        }

        let mut wanted = Vec::with_capacity(configs.len());
        for config in &configs {
            wanted.push(self.config_as_seen(&sess.rpcd_sid, config).await.ok());
        }
        let call = |method: &'static str, mut args: Map<String, Value>| {
            let sid = Value::String(sess.rpcd_sid.clone());
            args.insert("ubus_rpc_session".into(), sid);
            self.ubus.call("uci", method, args, Duration::from_secs(35))
        };
        let mut args = Map::new();
        args.insert("rollback".into(), Value::Bool(true));
        args.insert("timeout".into(), Value::from(self.rollback_secs));
        // An unchecked one is confirmed here, no shell has to know of it.
        if rollback {
            let mut store = self.sessions.lock().await;
            store.begin_apply(Apply {
                id: id.clone(),
                username: sess.username.clone(),
                rpcd_sid: sess.rpcd_sid.clone(),
                until: Instant::now() + Duration::from_secs(self.rollback_secs),
                state: ApplyState::Running,
            });
        }
        if let Err(e) = call("apply", args).await {
            let mut store = self.sessions.lock().await;
            match e {
                UbusError::Status(_) => store.forget_apply(&id),
                _ => store.set_apply_state(&id, ApplyState::Unanswered, Instant::now()),
            }
            return ubus_failure("uci apply", &e);
        }
        // libuci does not say when it could not write a file, and leaves an
        // empty one when the flash is full. Nobody may confirm that: until
        // this is checked no session learns that an apply waits.
        for (config, wanted) in configs.iter().zip(wanted) {
            let Some(wanted) = wanted else { continue };
            let written = match self.config_as_seen(&sess.rpcd_sid, config).await {
                Ok(written) => written == wanted,
                Err(UbusError::Status(se)) => se.phase == Phase::Lookup,
                Err(_) => true,
            };
            if written {
                continue;
            }
            error!(%config, "the device did not write the UCI changes");
            self.sessions.lock().await.forget_apply(&id);
            // Files and staged changes are as before then.
            let end = match call("rollback", Map::new()).await {
                Ok(_) => "the previous settings were put back".to_owned(),
                Err(_) => format!(
                    "the previous settings come back in {} s",
                    self.rollback_secs
                ),
            };
            return BrokerResponse::err(
                507,
                format!("the changes to {config} could not be written (is the flash full?); {end}"),
            );
        }
        if !rollback {
            if let Err(e) = call("confirm", Map::new()).await {
                return ubus_failure("uci confirm", &e);
            }
        }
        {
            let mut store = self.sessions.lock().await;
            store.clear_staged(cookie, None);
            store.set_apply_state(&id, ApplyState::Waiting, Instant::now());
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
            "language_staged": language,
            "rollback": rollback,
            "rollback_secs": if rollback { self.rollback_secs } else { 0 },
            "apply_id": if rollback { Some(id) } else { None },
            "configs": configs,
        }))
    }

    /// Confirms an apply with rollback, or tells what became of it: a shell
    /// asks about its own one until it knows, also long after others followed.
    /// It can therefore never confirm another one than it names.
    ///
    /// `confirmed: false` comes with an `outcome`: `restored` (the time was
    /// over, the previous configuration is back; `own`: the changes are staged
    /// in this session again) or `unknown`.
    async fn handle_uci_confirm(
        &self,
        cookie: &str,
        csrf: &str,
        apply_id: Option<&str>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let confirmed = || BrokerResponse::ok(json!({ "confirmed": true }));
        let unknown = || BrokerResponse::ok(json!({ "confirmed": false, "outcome": "unknown" }));
        let restored = |a: &Apply| {
            let own = a.rpcd_sid == sess.rpcd_sid;
            BrokerResponse::ok(json!({ "confirmed": false, "outcome": "restored", "own": own }))
        };
        let found = {
            let store = self.sessions.lock().await;
            match apply_id {
                Some(id) => store
                    .apply(&sess.username, id)
                    .map(|(a, last)| (a.clone(), last)),
                None => store
                    .waiting_apply(&sess.username, Instant::now())
                    .filter(|a| a.rpcd_sid == sess.rpcd_sid)
                    .map(|a| (a.clone(), true)),
            }
        };
        let Some((apply, last)) = found else {
            return unknown();
        };
        match apply.state {
            ApplyState::Confirmed => return confirmed(),
            ApplyState::Running => return BrokerResponse::err(503, "the apply still runs"),
            ApplyState::Waiting if !last => return restored(&apply),
            ApplyState::Unanswered if !last => return unknown(),
            ApplyState::Waiting | ApplyState::Unanswered => {}
        }
        let mut args = Map::new();
        let sid = Value::String(apply.rpcd_sid.clone());
        args.insert("ubus_rpc_session".into(), sid);
        let done = self
            .ubus
            .call("uci", "confirm", args, Duration::from_secs(10))
            .await;
        let now = Instant::now();
        let mut store = self.sessions.lock().await;
        match done {
            Ok(_) => {
                info!(user = %sess.username, "UCI apply confirmed");
            }
            // rpcd waits for no confirmation, or for that of another session.
            Err(UbusError::Status(se))
                if se.code == UBUS_STATUS_NO_DATA
                    || se.code == luci_rs_ubus::client::STATUS_PERMISSION_DENIED =>
            {
                match store.apply(&sess.username, &apply.id) {
                    // By another request, meanwhile.
                    Some((a, _)) if a.state == ApplyState::Confirmed => {}
                    _ if apply.state == ApplyState::Unanswered => return unknown(),
                    _ if apply.until <= now => return restored(&apply),
                    // Too early for the timer: rpcd was loaded again and forgot
                    // it, or somebody confirmed past the broker.
                    _ => {}
                }
            }
            Err(e) => return ubus_failure("uci confirm", &e),
        }
        store.set_apply_state(&apply.id, ApplyState::Confirmed, now);
        confirmed()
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
        let (configs, _) = match self.staged_configs(&sess.rpcd_sid).await {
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

    /// Asks the policy about one check. Returns the violation to report in
    /// learning mode.
    async fn ask_policy(
        &self,
        app_id: &str,
        check: &RpcCheck,
    ) -> Result<Option<Violation>, Box<BrokerResponse>> {
        match self.firewall.read().await.evaluate(app_id, check) {
            Decision::Allow => Ok(None),
            Decision::AllowWithAudit(v) => {
                warn!(
                    app = %v.app_id,
                    reason = %v.reason,
                    snippet = %v.suggested_acl_snippet,
                    "learning-mode ACL audit violation"
                );
                Ok(Some(v))
            }
            Decision::Deny(v) => {
                warn!(
                    app = %v.app_id,
                    check = ?v.check,
                    reason = %v.reason,
                    "blocked by Capability Firewall"
                );
                Err(Box::new(BrokerResponse::denied_policy(v)))
            }
        }
    }

    /// Asks rpcd whether the operator's session holds a grant.
    async fn ask_rpcd(
        &self,
        rpcd_sid: &str,
        scope: &str,
        object: &str,
        function: &str,
    ) -> Result<(), Box<BrokerResponse>> {
        match rpcd_access(&self.ubus, rpcd_sid, scope, object, function).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Box::new(BrokerResponse::err(
                403,
                format!("rpcd denied {scope}:{object}.{function}"),
            ))),
            Err(_) => Err(Box::new(BrokerResponse::err(
                503,
                "rpcd authorization check failed",
            ))),
        }
    }

    /// Asks the policy and rpcd about `check`, which is for the place `real`
    /// that the links in the path of a request lead to. The caller was let
    /// pass for the path as written, so a refusal says where that leads.
    async fn authorize_real(
        &self,
        rpcd_sid: &str,
        app_id: &str,
        real: &str,
        check: &RpcCheck,
    ) -> Result<Option<Violation>, Box<BrokerResponse>> {
        let audit = self.ask_policy(app_id, check).await.map_err(|resp| {
            Box::new(match resp.audit_violation {
                Some(mut v) => {
                    v.reason = format!("{}: the path leads to {real}", v.reason);
                    BrokerResponse::denied_policy(v)
                }
                None => *resp,
            })
        })?;
        let (scope, object, function) = rpcd_access_triple(check);
        self.ask_rpcd(rpcd_sid, scope, &object, &function).await?;
        Ok(audit)
    }

    /// Finds the file that a write to, or a removal of, `path` reaches and,
    /// when a link leads there, asks the policy and rpcd about it. The caller
    /// must have been let pass for `path` itself: what is answered here
    /// depends on the file system.
    async fn authorize_landing(
        &self,
        rpcd_sid: &str,
        app_id: &str,
        path: &str,
        perm: FilePerm,
    ) -> Result<(WriteTarget, Option<Violation>), Box<BrokerResponse>> {
        let unusable = || Box::new(BrokerResponse::err(400, "invalid file path"));
        let clean = canonical_clean_path(path).ok_or_else(unusable)?;
        // `unlink()` takes the link away, `open()` follows it.
        let follow_final = perm == FilePerm::Write;
        let looked_up =
            tokio::task::spawn_blocking(move || resolve_write_target(&clean, follow_final)).await;
        let target = match looked_up {
            Ok(Ok(target)) => target,
            Ok(Err(_)) => return Err(unusable()),
            Err(e) => {
                return Err(Box::new(BrokerResponse::err(
                    500,
                    format!("path check failed: {e}"),
                )))
            }
        };
        let mut audit = None;
        if let Some(real) = target.elsewhere() {
            let check = RpcCheck::File {
                path: real.to_owned(),
                perm,
            };
            audit = self.authorize_real(rpcd_sid, app_id, real, &check).await?;
        }
        Ok((target, audit))
    }

    /// The granted name of `command` when the policy does not allow it as
    /// asked (see [`granted_spelling`]). The symlink lookups run off the
    /// runtime.
    async fn granted_alias(&self, app_id: &str, command: &str, args: &[&str]) -> Option<String> {
        let candidates = {
            let fw = self.firewall.read().await;
            if matches!(
                fw.evaluate(app_id, &exec_check(command, args)),
                Decision::Allow
            ) {
                return None;
            }
            alias_candidates(&fw, app_id, command, args)
        };
        if candidates.is_empty() {
            return None;
        }
        let command = command.to_owned();
        tokio::task::spawn_blocking(move || {
            granted_spelling(&command, candidates, PROGRAM_SYNONYMS)
        })
        .await
        .ok()
        .flatten()
    }

    /// The program that runs for a command given without a path: the first
    /// executable file of that name in the search path, as cgi-io and rpcd
    /// find it.
    ///
    /// The policy is asked before any file is looked at. A caller who may not
    /// run the name gets one refusal, whether a program of that name exists
    /// or not. "Not found" is told only to a caller whom the policy and rpcd
    /// would let run it from the search path.
    async fn lookup_program(
        &self,
        rpcd_sid: &str,
        app_id: &str,
        name: &str,
        args: &[&str],
        via: ExecVia,
    ) -> Result<String, Box<BrokerResponse>> {
        let allowed: Vec<String> = {
            let fw = self.firewall.read().await;
            RPCD_EXEC_PATH
                .iter()
                .map(|dir| format!("{dir}/{name}"))
                .filter(|exe| fw.evaluate(app_id, &exec_check(exe, args)).is_allowed())
                .collect()
        };
        // The refusal of the name as written.
        let refusal = || async {
            match self.ask_policy(app_id, &exec_check(name, args)).await {
                Err(resp) => resp,
                Ok(_) => Box::new(BrokerResponse::err(403, "command not permitted")),
            }
        };
        if allowed.is_empty() {
            return Err(refusal().await);
        }
        let owned = name.to_owned();
        let found = tokio::task::spawn_blocking(move || resolve_executable(&owned, RPCD_EXEC_PATH))
            .await
            .ok()
            .flatten();
        if let Some(exe) = found {
            return if allowed.contains(&exe) {
                Ok(exe)
            } else {
                Err(refusal().await)
            };
        }
        let mut denied = None;
        for exe in allowed {
            let (scope, line, function) = rpcd_access_triple(&exec_check(&exe, args));
            match self.ask_rpcd(rpcd_sid, scope, &line, &function).await {
                Ok(()) => return Err(Box::new(via.not_found())),
                Err(resp) if resp.status == 403 => denied = Some(resp),
                Err(resp) => return Err(resp),
            }
        }
        Err(match denied {
            Some(resp) => resp,
            None => refusal().await,
        })
    }

    /// The one gate for running a program, for `cgi-exec` and for
    /// `file.exec`: which file runs, and may this app and this session run it
    /// with these arguments?
    ///
    /// Nothing about the file system is told before both have agreed to the
    /// command line. Then a directory link on the way that is no OS alias has
    /// the command line judged once more with the directory it leads to.
    async fn authorize_exec(
        &self,
        rpcd_sid: &str,
        app_id: &str,
        command: &str,
        args: &[String],
        via: ExecVia,
    ) -> Result<AuthorizedExec, Box<BrokerResponse>> {
        // The form of the request alone decides this; it is no answer about
        // the file system.
        let bare = !command.contains('/');
        if command.is_empty()
            || command.len() >= 4096
            || command == "."
            || command == ".."
            || command.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || (!bare && canonical_clean_path(command).as_deref() != Some(command))
        {
            return Err(Box::new(via.malformed()));
        }
        if args.iter().any(|a| a.contains('\0')) {
            return Err(Box::new(BrokerResponse::err(400, "argument contains NUL")));
        }
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut audit = None;
        // The one program that every page may run needs no grant for another.
        if via == ExecVia::CgiIo && !asks_for_peer_address(command, args) {
            let transport = RpcCheck::CgiIo { op: "exec".into() };
            audit = self.ask_policy(app_id, &transport).await?;
        }

        // cgi-io and rpcd look a command given without a path up in the search
        // path of the service; stock views rely on it (Network > Diagnostics
        // runs `ping`, `traceroute` and `nslookup` by name). A path may be the
        // target of a granted link, as `file.stat` reported it to the page.
        let mut program = if bare {
            self.lookup_program(rpcd_sid, app_id, command, &argv, via)
                .await?
        } else {
            self.granted_alias(app_id, command, &argv)
                .await
                .unwrap_or_else(|| command.to_owned())
        };
        let check = exec_check(&program, &argv);
        let found = self.ask_policy(app_id, &check).await?;
        audit = audit.or(found);
        let (scope, line, function) = rpcd_access_triple(&check);
        // rpcd authorises the configuration backup by the `cgi-io: backup`
        // grant (see `BACKUP_COMMAND_LINE`); no ACL names its command line.
        let (scope, object, function) = match via {
            ExecVia::CgiIo => rpcd_exec_question(&line),
            ExecVia::Rpcd => (scope, line.as_str(), function.as_str()),
        };
        self.ask_rpcd(rpcd_sid, scope, object, function).await?;

        // From here on the caller may know what is there. The links of the
        // directory are followed (HIGH-01), the last component is not: it is
        // the applet name of a multi-call binary, and ACLs name the link.
        let wanted = program.clone();
        let looked_up = tokio::task::spawn_blocking(move || {
            resolve_executable(&wanted, &[]).map(|exe| resolve_parent_realpath(&exe))
        })
        .await;
        let (resolved, untrusted_link) = match looked_up {
            Ok(Some(Ok(pair))) => pair,
            Ok(None) => return Err(Box::new(via.not_found())),
            Ok(Some(Err(SafeFsError::Io(e)))) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Box::new(via.not_found()))
            }
            Ok(Some(Err(e))) => return Err(Box::new(BrokerResponse::err(400, e.to_string()))),
            Err(e) => {
                return Err(Box::new(BrokerResponse::err(
                    500,
                    format!("path check failed: {e}"),
                )))
            }
        };
        if untrusted_link {
            let found = self
                .authorize_real(rpcd_sid, app_id, &resolved, &exec_check(&resolved, &argv))
                .await?;
            audit = audit.or(found);
            program.clone_from(&resolved);
        }
        Ok(AuthorizedExec {
            program,
            resolved,
            audit,
        })
    }

    /// The place of a command among those that run, or the refusal.
    fn command_place(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<OwnedSemaphorePermit, Box<BrokerResponse>> {
        let (places, full) = if outlives_the_broker(program, args) {
            (&self.package_slot, PACKAGE_MANAGER_BUSY)
        } else {
            (&self.command_slots, TOO_MANY_COMMANDS)
        };
        let place = Arc::clone(places).try_acquire_owned();
        place.map_err(|_| Box::new(BrokerResponse::err(503, full)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_cgi_exec(
        &self,
        cookie: &str,
        csrf: &str,
        app_id: &str,
        command: &str,
        args: &[String],
        timeout_secs: Option<u64>,
        connection: Option<Connection>,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let exec = match self
            .authorize_exec(&sess.rpcd_sid, app_id, command, args, ExecVia::CgiIo)
            .await
        {
            Ok(exec) => exec,
            Err(resp) => return *resp,
        };

        let timeout =
            Duration::from_secs(timeout_secs.unwrap_or(30).clamp(1, MAX_EXEC_TIMEOUT_SECS));
        let place = match self.command_place(&exec.resolved, args) {
            Ok(place) => place,
            Err(resp) => return *resp,
        };
        let env = request_env(command, args, connection);
        match run_session_command(&exec.resolved, args, &env, timeout, place).await {
            Ok(out) => {
                // Bytes that are not text, and text that JSON would blow up
                // (a control character takes six bytes), go as base64. That
                // is a third more than the output and always fits.
                let is_utf8 = std::str::from_utf8(&out.stdout).is_ok();
                let text = is_utf8
                    .then(|| bounded_json_text(&out.stdout, MAX_JSON_STDOUT))
                    .and_then(|(text, truncated)| (!truncated).then_some(text));
                let is_text = text.is_some();
                let mut res = json!({
                    "code": out.code,
                    "stdout": text.unwrap_or_default(),
                    "stderr": bounded_json_text(&out.stderr, MAX_JSON_STDERR).0,
                });
                if !is_text {
                    res["stdout_b64"] = Value::String(BASE64.encode(&out.stdout));
                }
                match exec.audit {
                    Some(v) => BrokerResponse::ok_with_audit(res, v),
                    None => BrokerResponse::ok(res),
                }
            }
            Err(SafeFsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                BrokerResponse::err(404, "command not found")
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
        let p_owned = p.to_path_buf();
        let expected_uid = self.staging_expected_uid;
        match tokio::task::spawn_blocking(move || {
            inspect_backup_tar_gz(
                &p_owned,
                expected_uid,
                DEFAULT_MAX_BACKUP_UNCOMPRESSED,
                DEFAULT_MAX_BACKUP_ENTRIES,
            )
        })
        .await
        {
            Ok(Ok(entries)) => BrokerResponse::ok(json!({"valid": true, "entries": entries})),
            Ok(Err(e)) => BrokerResponse::err(422, e.to_string()),
            Err(e) => BrokerResponse::err(500, format!("backup inspection failed: {e}")),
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
        // The path as the caller wrote it is authorised first. Only a caller
        // who may read it learns from the answer whether the file exists.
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
        let can_for_res = canonical.clone();
        let (resolved, has_untrusted_symlink) = match tokio::task::spawn_blocking(move || {
            resolve_parent_realpath(&can_for_res)
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(SafeFsError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {
                return BrokerResponse::err(404, "file not found");
            }
            Ok(Err(e)) => return BrokerResponse::err(403, e.to_string()),
            Err(e) => return BrokerResponse::err(500, format!("path check failed: {e}")),
        };
        if has_untrusted_symlink {
            let resolved_check = RpcCheck::File {
                path: resolved.clone(),
                perm: FilePerm::Read,
            };
            if let Decision::Deny(v) = self.firewall.read().await.evaluate(app_id, &resolved_check)
            {
                return BrokerResponse::denied_policy(v);
            }
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "file", &resolved, "read").await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied file:{resolved}.read"));
                }
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        let open_path = PathBuf::from(&resolved);
        let meta = match tokio::task::spawn_blocking(move || {
            let file = open_regular_nofollow(&open_path, None)?;
            file.metadata().map_err(SafeFsError::Io)
        })
        .await
        {
            Ok(Ok(m)) => m,
            Ok(Err(SafeFsError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {
                return BrokerResponse::err(404, "file not found");
            }
            Ok(Err(e)) => return BrokerResponse::err(403, e.to_string()),
            Err(e) => return BrokerResponse::err(500, e.to_string()),
        };
        // The caller's own spelling goes back: every chunk is authorised
        // again from it, and an ACL that names /var/... does not cover the
        // /tmp/... the path resolves to. Files of /proc and /sys report a
        // size that says nothing about their content.
        let pseudo = resolved.starts_with("/proc/") || resolved.starts_with("/sys/");
        BrokerResponse::ok(json!({
            "path": canonical,
            "size": if pseudo { 0 } else { meta.len() },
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
        // Re-verify policy and rpcd access on every chunk (defense in depth),
        // the caller's spelling first and before the path is looked at.
        {
            let fw = self.firewall.read().await;
            let checks = [
                RpcCheck::CgiIo {
                    op: "download".into(),
                },
                RpcCheck::File {
                    path: canonical.clone(),
                    perm: FilePerm::Read,
                },
            ];
            for check in &checks {
                if let Decision::Deny(v) = fw.evaluate(app_id, check) {
                    return BrokerResponse::denied_policy(v);
                }
            }
        }
        match rpcd_access(&self.ubus, &sess.rpcd_sid, "file", &canonical, "read").await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(403, "rpcd denied file read"),
            Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
        }
        let can_for_res = canonical.clone();
        let (resolved, has_untrusted_symlink) = match tokio::task::spawn_blocking(move || {
            resolve_parent_realpath(&can_for_res)
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(SafeFsError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {
                return BrokerResponse::err(404, "file not found");
            }
            Ok(Err(e)) => return BrokerResponse::err(403, e.to_string()),
            Err(e) => return BrokerResponse::err(500, format!("path check failed: {e}")),
        };
        if has_untrusted_symlink {
            let resolved_check = RpcCheck::File {
                path: resolved.clone(),
                perm: FilePerm::Read,
            };
            if let Decision::Deny(v) = self.firewall.read().await.evaluate(app_id, &resolved_check)
            {
                return BrokerResponse::denied_policy(v);
            }
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "file", &resolved, "read").await {
                Ok(true) => {}
                Ok(false) => return BrokerResponse::err(403, "rpcd denied resolved file read"),
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }

        let capped = max_len.clamp(1, MAX_CHUNK_BYTES);
        let read_path = PathBuf::from(&resolved);
        match tokio::task::spawn_blocking(move || {
            read_regular_chunk_locked(&read_path, expected_dev, expected_ino, offset, capped)
        })
        .await
        {
            Ok(Ok((bytes, eof))) => BrokerResponse::ok(json!({
                "data_b64": BASE64.encode(&bytes),
                "read": bytes.len(),
                "eof": eof,
            })),
            Ok(Err(SafeFsError::FileChanged)) => {
                BrokerResponse::err(409, "file changed during download")
            }
            Ok(Err(SafeFsError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {
                BrokerResponse::err(404, "file not found")
            }
            Ok(Err(e)) => BrokerResponse::err(500, e.to_string()),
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
        // The destination as the caller wrote it is authorised first. Only a
        // caller who may write there learns whether its directory exists.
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
        // Resolve intermediate parent-directory symlinks (HIGH-01) so a symlink
        // under an allowed prefix cannot traverse into a sensitive directory.
        let can_for_res = canonical.clone();
        let (resolved, has_untrusted_symlink) = match tokio::task::spawn_blocking(move || {
            resolve_parent_realpath(&can_for_res)
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(SafeFsError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {
                return BrokerResponse::err(400, "upload parent directory does not exist");
            }
            Ok(Err(e)) => return BrokerResponse::err(403, e.to_string()),
            Err(e) => return BrokerResponse::err(500, format!("path check failed: {e}")),
        };
        if has_untrusted_symlink {
            let resolved_check = RpcCheck::File {
                path: resolved.clone(),
                perm: FilePerm::Write,
            };
            if let Decision::Deny(v) = self.firewall.read().await.evaluate(app_id, &resolved_check)
            {
                return BrokerResponse::denied_policy(v);
            }
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "file", &resolved, "write").await {
                Ok(true) => {}
                Ok(false) => {
                    return BrokerResponse::err(403, format!("rpcd denied file:{resolved}.write"));
                }
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        // `commit_staged_file` refuses such a destination as well, but only
        // after the whole transfer and a possible confirmation.
        let dest = PathBuf::from(&resolved);
        match tokio::task::spawn_blocking(move || is_replaceable(&dest)).await {
            Ok(true) => {}
            Ok(false) => return BrokerResponse::err(400, UPLOAD_NOT_REGULAR),
            Err(e) => return BrokerResponse::err(500, format!("path check failed: {e}")),
        }
        let resolved_confirm_check = RpcCheck::File {
            path: resolved.clone(),
            perm: FilePerm::Write,
        };
        if checks.iter().any(requires_shell_confirm)
            || requires_shell_confirm(&resolved_confirm_check)
        {
            if let Some(resp) = self
                .confirmation_gate(
                    cookie,
                    confirm_id,
                    &json!(["upload", app_id, resolved, mode]),
                    "overwriting this sensitive file requires confirmation in the main shell",
                )
                .await
            {
                // The file the confirmation is bound to, not the caller's
                // spelling of it ("/tmp/x/../../etc/...", a linked directory).
                return with_confirm_detail(resp, json!({ "path": resolved }));
            }
        }

        let upload_id = match random_hex_256() {
            Ok(id) => id,
            Err(e) => return BrokerResponse::err(500, format!("random id failed: {e}")),
        };
        let staged_name = format!("upload-{upload_id}.part");

        self.discard_expired_uploads().await;
        if self.uploads.lock().await.uploads.len() >= MAX_CONCURRENT_UPLOADS {
            return BrokerResponse::err(429, "too many concurrent uploads");
        }
        let staging_dir = self.staging_dir.clone();
        let staged_path = match tokio::task::spawn_blocking(move || {
            create_staging_file(&staging_dir, &staged_name)
        })
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return BrokerResponse::err(500, format!("staging failed: {e}")),
            Err(e) => return BrokerResponse::err(500, format!("staging failed: {e}")),
        };
        // From here on the file goes with the entry, whatever happens.
        let entry = StagedUpload {
            owner_cookie: cookie.to_owned(),
            dest_path: PathBuf::from(&resolved),
            staged_path,
            mode,
            written: 0,
            last_activity: Instant::now(),
            committed: false,
        };
        let surplus = {
            let mut reg = self.uploads.lock().await;
            if reg.uploads.len() >= MAX_CONCURRENT_UPLOADS {
                Some(entry)
            } else {
                reg.uploads.insert(upload_id.clone(), entry)
            }
        };
        if let Some(entry) = surplus {
            self.discard_uploads(vec![entry]).await;
            return BrokerResponse::err(429, "too many concurrent uploads");
        }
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

        // Reserve bytes and extract path under the lock, then perform file I/O
        // off the single-threaded Tokio worker so other sessions never stall.
        self.discard_expired_uploads().await;
        let reserved = {
            let mut reg = self.uploads.lock().await;
            let Some(entry) = reg.uploads.get_mut(upload_id) else {
                return BrokerResponse::err(404, "upload session not found or expired");
            };
            if !ct_eq(entry.owner_cookie.as_bytes(), cookie.as_bytes()) {
                return BrokerResponse::err(403, "upload belongs to another session");
            }
            let next_total = entry.written.saturating_add(decoded.len() as u64);
            if next_total > MAX_UPLOAD_BYTES {
                None
            } else {
                entry.written = next_total;
                entry.last_activity = Instant::now();
                Some((entry.staged_path.clone(), next_total))
            }
        };
        let Some((staged_path, next_total)) = reserved else {
            self.discard_upload(upload_id).await;
            return BrokerResponse::err(413, "upload exceeded maximum allowed size");
        };

        let write_res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&staged_path)?;
            f.write_all(&decoded)?;
            Ok(())
        })
        .await;

        match write_res {
            Ok(Ok(())) => BrokerResponse::ok(json!({"written": next_total})),
            Ok(Err(e)) => {
                self.discard_upload(upload_id).await;
                BrokerResponse::err(500, format!("upload write failed: {e}"))
            }
            Err(e) => {
                self.discard_upload(upload_id).await;
                BrokerResponse::err(500, format!("upload write failed: {e}"))
            }
        }
    }

    async fn handle_upload_finish(&self, cookie: &str, upload_id: &str) -> BrokerResponse {
        if let Err(resp) = self.lookup_session(cookie, true).await {
            return *resp;
        }
        self.discard_expired_uploads().await;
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
        let staged = entry.staged_path.clone();
        let dest = entry.dest_path.clone();
        let mode = entry.mode;
        let commit_res = tokio::task::spawn_blocking(move || {
            // Re-verify parent directory realpath has not been swapped since UploadBegin.
            if let Some(dest_str) = dest.to_str() {
                let (recheck, _) = resolve_parent_realpath(dest_str)?;
                if recheck != dest_str {
                    return Err(SafeFsError::FileChanged);
                }
            }
            // LuCI asks the operator to compare it before flashing.
            let sum = sha256_hex(&staged)?;
            Ok((commit_staged_file(&staged, &dest, mode)?, sum))
        })
        .await;
        let failed = match commit_res {
            Ok(Ok((size, sum))) => {
                entry.committed = true;
                return BrokerResponse::ok(json!({
                    "path": entry.dest_path.display().to_string(),
                    "size": size,
                    "sha256sum": sum,
                }));
            }
            Ok(Err(SafeFsError::NotRegularFile)) => BrokerResponse::err(400, UPLOAD_NOT_REGULAR),
            Ok(Err(e)) => BrokerResponse::err(500, format!("upload commit failed: {e}")),
            Err(e) => BrokerResponse::err(500, format!("upload commit failed: {e}")),
        };
        self.discard_uploads(vec![entry]).await;
        failed
    }

    async fn handle_upload_abort(&self, cookie: &str, upload_id: &str) -> BrokerResponse {
        if let Err(resp) = self.lookup_session(cookie, false).await {
            return *resp;
        }
        let foreign = self
            .uploads
            .lock()
            .await
            .uploads
            .get(upload_id)
            .is_some_and(|u| !ct_eq(u.owner_cookie.as_bytes(), cookie.as_bytes()));
        if foreign {
            return BrokerResponse::err(403, "upload belongs to another session");
        }
        self.discard_upload(upload_id).await;
        BrokerResponse::ok(json!({"aborted": true}))
    }

    async fn handle_ui_language(&self) -> BrokerResponse {
        // No rpcd session: read only the committed option, never staged changes.
        let args = Map::from_iter([
            ("config".into(), json!("luci")),
            ("section".into(), json!("main")),
            ("option".into(), json!("lang")),
        ]);
        let answer = self
            .ubus
            .call("uci", "get", args, Duration::from_secs(3))
            .await;
        let value = match &answer {
            Ok(map) => map.get("value").and_then(Value::as_str).unwrap_or_default(),
            // The option is not set.
            Err(UbusError::Status(se))
                if se.phase == Phase::Invoke && se.code == UBUS_STATUS_NOT_FOUND =>
            {
                ""
            }
            // Not known, which is not the same as "auto".
            Err(e) => return ubus_failure("reading the language", e),
        };
        let setting = luci_rs_lmo::negotiate::language_setting(value);
        BrokerResponse::ok(json!({"setting": setting, "hostname": device_name()}))
    }

    async fn handle_get_theme(&self, cookie: &str) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let mut read = [Map::new(), Map::new()];
        for (options, section) in read.iter_mut().zip([LUCI_MAIN, LUCI_RS_UI]) {
            *options = match self.read_options_to_show(&sess.rpcd_sid, section).await {
                Ok(options) => options,
                Err(resp) => return *resp,
            };
        }
        let [shared, own] = read;
        fn text<'a>(options: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
            options.get(name).and_then(Value::as_str)
        }
        let cfg = ThemeConfig {
            mode: text(&own, "mode").map(ThemeMode::parse).unwrap_or_default(),
            surface: text(&own, "surface")
                .map(Surface::parse)
                .unwrap_or_default(),
            accent: Accent::in_force(text(&shared, "accent"), text(&own, "accent")),
            ha_role_accent: matches!(
                text(&own, "ha_role_accent"),
                Some("1" | "true" | "yes" | "on")
            ),
            menu: text(&own, "menu")
                .map(MenuLayout::parse)
                .unwrap_or_default(),
        };
        let ha_role = self.probe_ha_role(&sess.rpcd_sid).await;
        theme_response(&cfg, ha_role)
    }

    /// The role of this device in an `ha-cluster`, if there is one.
    async fn probe_ha_role(&self, rpcd_sid: &str) -> Option<HaRole> {
        let args = Map::from_iter([("ubus_rpc_session".to_owned(), Value::from(rpcd_sid))]);
        let reply = self
            .ubus
            .call("ha-cluster", "status", args, Duration::from_secs(1))
            .await
            .ok()?;
        let role = reply.get("role").or_else(|| reply.get("state"))?.as_str()?;
        match role.to_ascii_lowercase().as_str() {
            "master" | "primary" | "active" => Some(HaRole::Master),
            "backup" | "standby" | "secondary" => Some(HaRole::Backup),
            "maintenance" | "fault" | "degraded" => Some(HaRole::Maintenance),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_set_theme(
        &self,
        cookie: &str,
        csrf: &str,
        mode_raw: &str,
        surface_raw: &str,
        accent_raw: &str,
        ha_role_accent: bool,
        menu_raw: Option<&str>,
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
        let menu_new = match menu_raw {
            None => None,
            Some("sidebar") => Some(MenuLayout::Sidebar),
            Some("classic") => Some(MenuLayout::Classic),
            Some(_) => {
                return BrokerResponse::err(400, "invalid menu layout (sidebar or classic)");
            }
        };
        for (config, _) in [LUCI_MAIN, LUCI_RS_UI] {
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "uci", config, "write").await {
                Ok(true) => {}
                Ok(false) => return BrokerResponse::err(403, "rpcd denied theme write"),
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        let Some(_change) = self.try_begin_server_change() else {
            return server_change_in_progress();
        };
        if let Err(resp) = self
            .ensure_configs_are_free(&sess.rpcd_sid, &[LUCI_MAIN.0, LUCI_RS_UI.0])
            .await
        {
            return *resp;
        }

        // A request without a menu layout (an older page still open in a
        // browser) leaves the stored one alone.
        let menu = match menu_new {
            Some(layout) => layout,
            None => match self.read_options_to_show(&sess.rpcd_sid, LUCI_RS_UI).await {
                Ok(own) => own
                    .get("menu")
                    .and_then(Value::as_str)
                    .map(MenuLayout::parse)
                    .unwrap_or_default(),
                Err(resp) => return *resp,
            },
        };
        let cfg = ThemeConfig {
            mode: ThemeMode::parse(mode_raw),
            surface: Surface::parse(surface_raw),
            accent,
            ha_role_accent,
            menu,
        };
        if let Err(e) = self
            .store_theme(&sess.rpcd_sid, &cfg, menu_new.is_some())
            .await
        {
            warn!("the theme was not stored: {e}");
            return BrokerResponse::err(502, format!("storing the theme failed: {e}"));
        }

        // The role palette shows at once when `ha_role_accent` was switched on.
        let ha_role = if ha_role_accent {
            self.probe_ha_role(&sess.rpcd_sid).await
        } else {
            None
        };
        theme_response(&cfg, ha_role)
    }

    /// Stores the theme in `luci-rs.ui` and its colour, by name, also in
    /// `luci.main.accent`, where stock LuCI looks for it. Either both are
    /// stored or, up to a failure of the last commit, neither.
    async fn store_theme(
        &self,
        rpcd_sid: &str,
        cfg: &ThemeConfig,
        with_menu: bool,
    ) -> Result<(), UbusError> {
        let mut own = json!({
            "mode": cfg.mode.as_str(),
            "surface": cfg.surface.as_str(),
            "accent": cfg.accent.as_token(),
            "ha_role_accent": if cfg.ha_role_accent { "1" } else { "0" },
        });
        if with_menu {
            own["menu"] = Value::from(cfg.menu.as_str());
        }
        let shared = json!({ "accent": cfg.accent.nearest_preset().as_str() });
        let result = async {
            match self
                .call_uci_section(rpcd_sid, "set", LUCI_RS_UI, Some(("values", own.clone())))
                .await
            {
                // A configuration from before the section existed.
                Err(UbusError::Status(se)) if se.code == UBUS_STATUS_NOT_FOUND => {
                    let args = json!({
                        "ubus_rpc_session": rpcd_sid,
                        "config": LUCI_RS_UI.0,
                        "type": LUCI_RS_UI.1,
                        "name": LUCI_RS_UI.1,
                        "values": own,
                    });
                    let args = args.as_object().cloned().unwrap_or_default();
                    self.ubus
                        .call("uci", "add", args, Duration::from_secs(3))
                        .await?;
                }
                other => {
                    other?;
                }
            }
            self.call_uci_section(rpcd_sid, "set", LUCI_MAIN, Some(("values", shared)))
                .await?;
            for section in [LUCI_RS_UI, LUCI_MAIN] {
                self.call_uci_section(rpcd_sid, "commit", section, None)
                    .await?;
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            for section in [LUCI_RS_UI, LUCI_MAIN] {
                if let Err(e) = self
                    .call_uci_section(rpcd_sid, "revert", section, None)
                    .await
                {
                    warn!("a theme change that was not stored stays in the session: {e}");
                }
            }
        }
        result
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
        let template_words = split_command_words(cmd_template);
        if template_words.is_empty() || template_words[0].value.is_empty() {
            return BrokerResponse::err(400, "command definition is empty");
        }
        if let Some(kind) = template_words.iter().find_map(unsupported_template_syntax) {
            return BrokerResponse::err(
                400,
                format!(
                    "{kind} are not supported in command definitions; \
                     put the shell command into a script and configure the script"
                ),
            );
        }
        let mut argv: Vec<String> = template_words.into_iter().map(|w| w.value).collect();
        argv.extend(split_command_line(extra));
        if argv.len() > MAX_COMMAND_ARGS {
            return BrokerResponse::err(400, "too many command arguments");
        }
        // The confirmation covers the configured command as it is right now and
        // the exact arguments: a template edited after the approval invalidates it.
        // The request for it carries the command line as the broker reads it,
        // so the dialog shows what will run and not what a page loaded earlier.
        let shown = display_command_line(&argv);
        if let Some(resp) = self
            .confirmation_gate(
                cookie,
                confirm_id,
                &json!(["command", section_id, cmd_template, extra]),
                "executing a custom router command requires confirmation in the main shell",
            )
            .await
        {
            return with_confirm_detail(resp, json!({ "command": shown }));
        }

        let program = argv.remove(0);
        let place = match self.command_place(&program, &argv) {
            Ok(place) => place,
            Err(resp) => return *resp,
        };
        match run_session_command(&program, &argv, &[], Duration::from_secs(30), place).await {
            Ok(out) => {
                let (stdout, stdout_cut) = bounded_json_text(&out.stdout, MAX_JSON_STDOUT);
                let (stderr, stderr_cut) = bounded_json_text(&out.stderr, MAX_JSON_STDERR);
                let mut res = json!({
                    "command": shown,
                    "exitcode": out.code.unwrap_or(-1),
                    "stdout": stdout,
                    "stderr": stderr,
                });
                if stdout_cut || stderr_cut {
                    res["truncated"] = Value::Bool(true);
                }
                BrokerResponse::ok(res)
            }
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
    let stop = shutdown_signal();
    serve_until(socket_path, allowed_peer_uids, socket_gid, engine, stop).await
}

/// [`serve`] until `stop` is done instead of until a signal.
pub async fn serve_until<T: UbusTransport>(
    socket_path: &Path,
    allowed_peer_uids: Vec<u32>,
    socket_gid: Option<u32>,
    engine: Arc<BrokerEngine<T>>,
    stop: impl std::future::Future<Output = ()>,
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
    tokio::pin!(stop);

    loop {
        tokio::select! {
            () = &mut stop => {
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
    engine.end_all_sessions().await;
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
                // A command nobody waits for any more is stopped: the
                // gateway closes the socket when its client has gone.
                // Other requests run to their end, half of a change is
                // worse than an answer nobody reads.
                Ok(req) if runs_a_command(&req) => {
                    tokio::select! {
                        resp = engine.handle(req) => resp,
                        () = peer_gone(limited.get_mut().get_mut()) => {
                            debug!("client left; its command was stopped");
                            return Ok(());
                        }
                    }
                }
                // The check of a password runs to its end as well, a wrong one
                // has to be counted. A right one is of use only to somebody
                // who still waits for the answer.
                Ok(req @ (BrokerRequest::VerifyPassword { .. } | BrokerRequest::Login { .. })) => {
                    let waiting = AtomicBool::new(true);
                    let answer = engine.handle_while(req, &waiting);
                    tokio::pin!(answer);
                    tokio::select! {
                        // In this order: if both are ready, the client has left.
                        biased;
                        () = peer_gone(limited.get_mut().get_mut()) => {
                            waiting.store(false, Ordering::Relaxed);
                            answer.await
                        }
                        resp = &mut answer => resp,
                    }
                }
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

/// Requests whose handler runs a program and waits for it.
fn runs_a_command(req: &BrokerRequest) -> bool {
    matches!(
        req,
        BrokerRequest::CgiExec { .. } | BrokerRequest::RunConfiguredCommand { .. }
    )
}

/// Completes when the peer has closed its end of the socket.
async fn peer_gone<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) {
    let mut scratch = [0u8; 64];
    loop {
        match reader.read(&mut scratch).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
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

    #[test]
    fn only_the_question_for_the_interface_gets_the_addresses() {
        let connection = Some(Connection {
            remote_addr: "192.0.2.7".parse().expect("address"),
            server_addr: "2001:db8::1".parse().expect("address"),
        });
        assert_eq!(
            request_env(PEER_ADDRESS_COMMAND, &[], connection),
            [
                ("REMOTE_ADDR", "192.0.2.7".to_owned()),
                ("SERVER_ADDR", "2001:db8::1".to_owned())
            ]
        );
        assert!(request_env(PEER_ADDRESS_COMMAND, &[], None).is_empty());
        assert!(request_env(PEER_ADDRESS_COMMAND, &["x".into()], connection).is_empty());
        assert!(request_env("/usr/bin/id", &[], connection).is_empty());
    }

    #[test]
    fn an_empty_root_password_is_told_from_every_other_state() {
        for text in [
            "root:::0:99999:7:::\ndaemon:*:0:0:99999:7:::\n",
            "daemon:*:0:0:99999:7:::\nroot::19700:0:99999:7:::",
        ] {
            assert!(root_password_is_empty(text.as_bytes()), "{text}");
        }
        for text in [
            "root:$1$salt$hash:19700:0:99999:7:::\n",
            "root:*:0:0:99999:7:::\nguest:::0:99999:7:::\n",
            "root:!::0:99999:7:::\n",
            "toor:::0:99999:7:::\nxroot:::0:99999:7:::\n",
            "#root:::0:99999:7:::\n",
            "root:",
            "root",
            "",
        ] {
            assert!(!root_password_is_empty(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn rpcd_is_asked_for_the_backup_grant_only_for_the_backup_command() {
        assert_eq!(
            rpcd_exec_question("/sbin/sysupgrade --create-backup -"),
            ("cgi-io", "backup", "read")
        );
        for line in [
            "/sbin/sysupgrade --create-backup /tmp/x",
            "/sbin/sysupgrade --create-backup - -n",
            "/sbin/sysupgrade",
            "/usr/bin/id",
        ] {
            assert_eq!(rpcd_exec_question(line), ("file", line, "exec"));
        }
    }
    use crate::ubus_bridge::BoxFuture;

    #[test]
    fn a_symlink_target_runs_under_the_granted_name() {
        use luci_rs_policy::{AclSet, MenuIndex, PolicyMode};

        let dir = std::fs::canonicalize(std::env::temp_dir())
            .expect("temp dir")
            .join(format!("luci-rs-exec-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("logread-ubox");
        let link = dir.join("logread");
        let sibling = dir.join("sibling");
        let other = dir.join("other");
        let missing = dir.join("missing");
        std::fs::write(&target, "#!/bin/sh\n").expect("target");
        std::fs::write(&other, "#!/bin/sh\n").expect("other");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        std::os::unix::fs::symlink(&target, &sibling).expect("symlink");
        let (target_s, link_s, sibling_s, other_s, missing_s) = (
            target.to_str().expect("utf8"),
            link.to_str().expect("utf8"),
            sibling.to_str().expect("utf8"),
            other.to_str().expect("utf8"),
            missing.to_str().expect("utf8"),
        );

        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-app-unbound",
                &format!(
                    r#"{{ "luci-app-unbound": {{ "read": {{ "file": {{
                        "{link_s} -e unbound:": ["exec"] }} }} }} }}"#
                ),
            )
            .expect("acl"),
        );
        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-unbound",
            r#"{ "admin/services/unbound": { "title": "Unbound",
                 "action": { "type": "view", "path": "unbound/status" },
                 "depends": { "acl": ["luci-app-unbound"] } } }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);

        let spelling = |app: &str, exe: &str, args: &[&str]| {
            granted_spelling(exe, alias_candidates(&fw, app, exe, args), &[])
        };
        let unbound = ["-e", "unbound:"];

        // The target of the granted link, with the granted arguments.
        assert_eq!(
            spelling("luci-app-unbound", target_s, &unbound),
            Some(link_s.to_owned())
        );
        // Other arguments are not granted under either name.
        assert_eq!(spelling("luci-app-unbound", target_s, &["-f"]), None);
        assert_eq!(spelling("luci-app-other", target_s, &unbound), None);
        // Another link to the same file is another program.
        for exe in [sibling_s, other_s, missing_s] {
            assert_eq!(spelling("luci-app-unbound", exe, &unbound), None, "{exe}");
        }

        // A fixed second name of a granted program, only while both are one
        // file.
        let second_name = |name: &str| {
            let candidates = alias_candidates(&fw, "luci-app-unbound", name, &unbound);
            granted_spelling(name, candidates, &[(name, link_s)])
        };
        assert_eq!(second_name(sibling_s), Some(link_s.to_owned()));
        assert_eq!(second_name(other_s), None);
        assert_eq!(second_name(missing_s), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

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
    use luci_rs_plugin_sdk::{PluginRegistry, PluginRoots};
    use luci_rs_policy::{AclSet, MenuIndex, PolicyMode};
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
                ("uci", "get") if args.get("config") == Some(&json!("luci-rs")) => {
                    json!({"values": {}}).as_object().cloned().unwrap()
                }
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
                plugin_ws: None,
            })
            .await;
        assert!(approve.ok, "{approve:?}");
        id
    }

    /// apk goes on without its caller, so whoever starts it again and again
    /// must neither pile it up nor take the places of other commands.
    #[test]
    fn the_package_manager_runs_once_and_beside_the_other_commands() {
        let menu = MenuIndex::default();
        let fw = CapabilityFirewall::new(AclSet::default(), &menu, PolicyMode::Enforcing);
        let log = CallLog::default();
        let eng = BrokerEngine::new(FakeUbus { log }, fw, "/nonexistent/staging", None);
        let ask = |program: &str, action: &str| {
            eng.command_place(program, &[action.to_owned()])
                .map_err(|refusal| (refusal.status, refusal.error.unwrap_or_default()))
        };
        let helper = "/usr/libexec/package-manager-call";
        let apk = ask(helper, "update").expect("free");
        for action in ["install", "remove", "update"] {
            let refusal = ask(helper, action).expect_err("one at a time");
            assert_eq!(refusal, (503, PACKAGE_MANAGER_BUSY.to_owned()));
        }
        // The lists of the Software page only read.
        let mut others = vec![ask(helper, "list-installed").expect("free")];
        for _ in 1..MAX_RUNNING_COMMANDS {
            others.push(ask("/bin/ping", "localhost").expect("free"));
        }
        let refusal = ask("/bin/ping", "localhost").expect_err("full");
        assert_eq!(refusal, (503, TOO_MANY_COMMANDS.to_owned()));
        drop(apk);
        assert!(ask(helper, "install").is_ok());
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
                csrf: csrf.clone(),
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
        // printf "config uploaded '1'\n" | sha256sum
        assert_eq!(
            fin.result.expect("sum")["sha256sum"],
            "d142ca9eb750b5c98bb01420774437de8006ce6dd689474e4f62a62abdbbc2bf"
        );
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
                menu: Some("classic".into()),
            })
            .await;
        assert!(theme_ok.ok, "{theme_ok:?}");
        let theme_res = theme_ok.result.expect("theme");
        assert_eq!(theme_res["accent_token"], json!("orange"));
        assert_eq!(theme_res["config"]["menu"], json!("classic"));

        // A menu layout other than the two known ones is refused.
        let menu_bad = eng
            .handle(BrokerRequest::SetTheme {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                mode: "dark".into(),
                surface: "neutral".into(),
                accent: "blue".into(),
                ha_role_accent: false,
                menu: Some("top;x".into()),
            })
            .await;
        assert_eq!(menu_bad.status, 400, "{menu_bad:?}");

        let theme_bad = eng
            .handle(BrokerRequest::SetTheme {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                mode: "dark".into(),
                surface: "neutral".into(),
                accent: "red; background:url(evil)".into(),
                ha_role_accent: false,
                menu: None,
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

    /// A plugin "console" with a socket and a key in a directory of its own.
    fn install_console(name: &str) -> (PathBuf, PluginRegistry, PluginRoots) {
        let dir = std::env::temp_dir().join(format!("lrs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let roots = PluginRoots {
            apps: dir.join("apps"),
            sockets: dir.join("sockets"),
            keys: dir.join("keys"),
        };
        for sub in [&roots.apps, &roots.sockets, &roots.keys] {
            fs::create_dir_all(sub).unwrap();
        }
        let key = roots.keys.join("console.key");
        fs::write(&key, [7; 32]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let socket = roots.sockets.join("console.sock");
        let manifest = json!({
            "id": "console", "title": "Console", "app_id": "console",
            "route": "admin/services/console", "kind": {
                "type": "socket", "socket_path": socket, "ws_socket": socket,
                "ticket_key_path": key, "ws_acl_groups": ["console-view"],
            },
        });
        fs::write(roots.apps.join("console.json"), manifest.to_string()).unwrap();
        let (registry, errors) = PluginRegistry::load_with_roots(&roots);
        assert!(errors.is_empty(), "{errors:?}");
        (dir, registry, roots)
    }

    /// Logs in and asks for a ticket of the plugin "console". Returns the
    /// cookie and the answer.
    async fn ask_for_a_ticket<T: UbusTransport>(eng: &BrokerEngine<T>) -> (String, BrokerResponse) {
        let login = eng
            .handle(BrokerRequest::Login {
                username: "root".into(),
                password: "routerpass".into(),
                client_ip: "192.0.2.10".into(),
                user_agent: "Test".into(),
            })
            .await
            .result
            .unwrap();
        let text = |key: &str| login[key].as_str().unwrap().to_owned();
        let request = BrokerRequest::IssuePluginWsTicket {
            cookie: text("cookie"),
            csrf: text("csrf"),
            plugin_id: "console".into(),
            requested_profile: None,
            confirm_id: None,
            client_ip: "192.0.2.10".into(),
        };
        (text("cookie"), eng.handle(request).await)
    }

    /// Round 4 (B3): between the sessions that have ended and the plugins there
    /// was room for a reload, which found those sessions nowhere. The plugin it
    /// took out was never told.
    #[tokio::test]
    async fn a_reload_does_not_overtake_the_notice_of_an_ended_session() {
        let (eng, _) = make_engine();
        let (dir, registry, roots) = install_console("overtake");
        let daemon = UnixListener::bind(roots.sockets.join("console.sock")).unwrap();
        eng.reload_plugins(registry, roots).await;
        let (cookie, answer) = ask_for_a_ticket(&eng).await;
        assert!(answer.ok, "{answer:?}");

        // Another request has the plugins, so that the reload has to wait, and
        // behind the reload whoever asks for them now.
        let reading = eng.plugins.read().await;
        eng.sessions.lock().await.destroy(&cookie);
        tokio::join!(
            eng.reload_plugins(PluginRegistry::default(), PluginRoots::default()),
            eng.announce_ended_sessions(),
            async { drop(reading) },
        );
        let came = tokio::time::timeout(Duration::from_secs(2), daemon.accept()).await;
        assert!(came.is_ok(), "no notice");
        let _ = fs::remove_dir_all(dir);
    }

    /// Round 4 (B6): rpcd is asked about each profile, and in that time the
    /// session may expire.
    #[tokio::test]
    async fn no_ticket_for_a_session_that_expires_while_rpcd_is_asked() {
        const IDLE: Duration = Duration::from_millis(300);

        struct SlowUbus(FakeUbus);
        impl UbusTransport for SlowUbus {
            fn call<'a>(
                &'a self,
                object: &'a str,
                method: &'a str,
                args: Map<String, Value>,
                timeout: Duration,
            ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
                Box::pin(async move {
                    if method == "access" {
                        tokio::time::sleep(IDLE + Duration::from_millis(50)).await;
                    }
                    self.0.call(object, method, args, timeout).await
                })
            }
        }

        let log = CallLog::default();
        let ubus = SlowUbus(FakeUbus {
            log: Arc::clone(&log),
        });
        let firewall = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let eng = BrokerEngine::new(ubus, firewall, "/nonexistent/staging", None);
        *eng.sessions.lock().await = SessionStore::new(IDLE, IDLE * 100);
        let (dir, registry, roots) = install_console("expires");
        eng.reload_plugins(registry, roots).await;
        let (_, answer) = ask_for_a_ticket(&eng).await;
        assert_eq!((answer.status, &answer.result), (401, &None), "{answer:?}");
        // What was behind it in rpcd goes with it.
        assert!(log.lock().unwrap().iter().any(|(_, m, _)| m == "destroy"));
        let _ = fs::remove_dir_all(dir);
    }
}
