//! Typed IPC wire protocol between unprivileged `luci-rs` gateway and
//! privileged `luci-rs-broker` over Unix domain socket (NDJSON, max 256 KiB).

use luci_rs_policy::Violation;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::net::IpAddr;

/// Maximum single IPC request size (256 KiB).
pub const MAX_IPC_REQUEST_BYTES: usize = 256 * 1024;

/// The two ends of the connection a request came over. An IPv4 address is
/// never in its IPv6 form here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub remote_addr: IpAddr,
    pub server_addr: IpAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum BrokerRequest {
    Ping,
    Login {
        username: String,
        password: String,
        client_ip: String,
        user_agent: String,
    },
    Logout {
        cookie: String,
        /// Has to be the token of the session, if there still is one.
        csrf: String,
    },
    SessionInfo {
        cookie: String,
        /// `false` for background polling/streams so idle timeout is not reset.
        touch: bool,
    },
    ListSessions {
        cookie: String,
    },
    RevokeSession {
        cookie: String,
        csrf: String,
        mgmt_id: String,
    },
    VerifyPassword {
        cookie: String,
        csrf: String,
        password: String,
        client_ip: String,
    },
    AppRpc {
        cookie: String,
        csrf: String,
        app_id: String,
        object: String,
        method: String,
        #[serde(default)]
        params: Map<String, Value>,
        /// Identifier of a broker-held confirmation that the Trusted Shell has
        /// approved for exactly this request (see `ApproveConfirm`).
        #[serde(default)]
        confirm_id: Option<String>,
    },
    /// Approves a pending confirmation of the caller's session. Issued only by
    /// the Trusted Shell after the operator confirmed outside any sandbox.
    ApproveConfirm {
        cookie: String,
        csrf: String,
        confirm_id: String,
        /// Set when the page of a plugin has asked for the approval: what the
        /// operator was shown. An id that stands for anything else is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin_ws: Option<PluginWsSession>,
    },
    /// Authorizes a socket-plugin action for the caller's session: every
    /// listed ACL group must be held (rpcd `access-group` scope). Answers with
    /// a failure status when denied, never with a successful "no".
    AuthorizePlugin {
        cookie: String,
        csrf: String,
        required_acl: Vec<String>,
    },
    /// Asks for a signed ticket for one WebSocket session of a socket plugin.
    /// The manifest of the plugin says what each profile asks of the operator:
    /// 428 with `step_up_required` in the result means that the password has
    /// to be entered again (`VerifyPassword`).
    IssuePluginWsTicket {
        cookie: String,
        csrf: String,
        plugin_id: String,
        #[serde(default)]
        requested_profile: Option<String>,
        #[serde(default)]
        confirm_id: Option<String>,
        client_ip: String,
    },
    UciPending {
        cookie: String,
    },
    /// Applies the staged UCI changes of the session. With `rollback`, rpcd
    /// restores the previous configuration unless `UciConfirm` arrives before
    /// the rollback time is over.
    UciApply {
        cookie: String,
        csrf: String,
        app_id: String,
        #[serde(default)]
        rollback: bool,
        /// Chosen by the shell, for the confirmation of this apply.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        apply_id: Option<String>,
    },
    /// Confirms an apply with rollback, or asks what became of it. Without an
    /// id: the one of this session that waits.
    UciConfirm {
        cookie: String,
        csrf: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        apply_id: Option<String>,
    },
    /// Discards the staged UCI changes of the session, config by config.
    UciRevert {
        cookie: String,
        csrf: String,
        app_id: String,
    },
    CgiExec {
        cookie: String,
        csrf: String,
        app_id: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection: Option<Connection>,
    },
    InspectBackup {
        cookie: String,
        csrf: String,
        app_id: String,
        staged_path: String,
    },
    AuthorizeWs {
        cookie: String,
        app_id: String,
    },
    /// Asks whether this session may open any WebSocket session of a plugin.
    /// The gateway asks before it takes a place or connects to the daemon; the
    /// ticket says later which session it is.
    AuthorizePluginWs {
        cookie: String,
        plugin_id: String,
    },
    AuthorizeDownload {
        cookie: String,
        csrf: String,
        app_id: String,
        path: String,
    },
    ReadDownloadChunk {
        cookie: String,
        app_id: String,
        path: String,
        expected_dev: u64,
        expected_ino: u64,
        offset: u64,
        max_len: usize,
    },
    UploadBegin {
        cookie: String,
        csrf: String,
        app_id: String,
        dest_path: String,
        #[serde(default)]
        mode: Option<u32>,
        #[serde(default)]
        confirm_id: Option<String>,
    },
    UploadChunk {
        cookie: String,
        upload_id: String,
        data_b64: String,
    },
    UploadFinish {
        cookie: String,
        upload_id: String,
    },
    UploadAbort {
        cookie: String,
        upload_id: String,
    },
    /// Session-independent, limited to luci.main.lang and the host name for the
    /// login screen, which shows both in stock LuCI too.
    GetUiLanguage,
    /// Session-independent: what the ACME client has put down for the
    /// certificate authority (HTTP-01), and nothing else.
    AcmeChallenge {
        token: String,
    },
    GetTheme {
        cookie: String,
    },
    SetTheme {
        cookie: String,
        csrf: String,
        mode: String,
        surface: String,
        accent: String,
        ha_role_accent: bool,
        /// `sidebar` or `classic`; absent keeps the stored layout.
        #[serde(default)]
        menu: Option<String>,
    },
    /// Executes a UCI-configured custom command (`luci.@command[section_id]`)
    /// directly on the broker after verifying the `luci-app-commands` ACL group
    /// and a broker-held confirmation (replaces legacy `commands.ut` + `commands.uc`).
    RunConfiguredCommand {
        cookie: String,
        csrf: String,
        section_id: String,
        #[serde(default)]
        extra_args: String,
        #[serde(default)]
        confirm_id: Option<String>,
    },
    /// Evaluates the `depends` of the broker's own `menu.d` index for a session:
    /// `fs` on the real root filesystem (outside the gateway's `ujail`), `uci`
    /// against the live configuration, `acl` against the session's rpcd ACL
    /// groups. Returns `excluded` (unsatisfied for everyone) and `denied`
    /// (not granted to this session) routes.
    FilterMenuRoutes {
        cookie: String,
    },
    /// Asks on which networks Kea hands out the addresses, and where dnsmasq
    /// and odhcpd still do. Every session may ask.
    GetDhcpBackend {
        cookie: String,
    },
    /// Reads `luci-rs.main` server port/coexistence configuration and `uhttpd` status.
    GetServerMode {
        cookie: String,
    },
    /// Switches `luci-rs` between coexistence mode (port 8443 alongside `uhttpd`) and
    /// primary takeover mode (stops/disables `uhttpd`, binds `:443` + `:80` redirect)
    /// with automatic rollback if the target port fails to bind.
    SetServerMode {
        cookie: String,
        csrf: String,
        replace_luci: bool,
        #[serde(default)]
        https_port: Option<u16>,
        #[serde(default)]
        http_port: Option<u16>,
        #[serde(default)]
        redirect_https: Option<bool>,
        #[serde(default)]
        confirm_id: Option<String>,
    },
    /// Reads active `luci-rs` TLS configuration and discovers OpenWrt `acme` certificates.
    GetTlsStatus {
        cookie: String,
    },
    /// Installs a discovered OpenWrt `acme` certificate into `/etc/luci-rs`,
    /// reverts to a freshly generated self-signed certificate, or reloads TLS.
    ApplyTlsCert {
        cookie: String,
        csrf: String,
        /// `"acme"` | `"self-signed"` | `"reload"`
        source: String,
        #[serde(default)]
        acme_domain: Option<String>,
        #[serde(default)]
        confirm_id: Option<String>,
    },
    /// Updates non-cutover `luci-rs.main` server settings (`listen_addr`,
    /// `policy_mode`, `allowed_hosts`, `ttyd_upstream`) with broker-held confirmation.
    SetServerConfig {
        cookie: String,
        csrf: String,
        listen_addr: String,
        policy_mode: String,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        ttyd_upstream: String,
        #[serde(default)]
        confirm_id: Option<String>,
    },
}

/// One kind of WebSocket session that a plugin offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginWsSession {
    pub plugin_id: String,
    pub profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerResponse {
    pub ok: bool,
    /// HTTP-equivalent status code (200, 400, 401, 403, 404, 428, 429, 500, 502, 503).
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_confirm: bool,
    /// Set together with `requires_confirm`: the pending confirmation that the
    /// Trusted Shell may approve and then present with the repeated request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_violation: Option<Violation>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl BrokerResponse {
    pub fn ok(result: Value) -> Self {
        Self {
            ok: true,
            status: 200,
            result: Some(result),
            error: None,
            requires_confirm: false,
            confirm_id: None,
            audit_violation: None,
        }
    }

    pub fn ok_with_audit(result: Value, violation: Violation) -> Self {
        Self {
            ok: true,
            status: 200,
            result: Some(result),
            error: None,
            requires_confirm: false,
            confirm_id: None,
            audit_violation: Some(violation),
        }
    }

    pub fn err(status: u16, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            status,
            result: None,
            error: Some(msg.into()),
            requires_confirm: false,
            confirm_id: None,
            audit_violation: None,
        }
    }

    pub fn confirm_required(msg: impl Into<String>, confirm_id: String) -> Self {
        Self {
            ok: false,
            status: 428, // Precondition Required
            result: None,
            error: Some(msg.into()),
            requires_confirm: true,
            confirm_id: Some(confirm_id),
            audit_violation: None,
        }
    }

    pub fn denied_policy(violation: Violation) -> Self {
        let msg = violation.reason.clone();
        Self {
            ok: false,
            status: 403,
            result: None,
            error: Some(msg),
            requires_confirm: false,
            confirm_id: None,
            audit_violation: Some(violation),
        }
    }
}
