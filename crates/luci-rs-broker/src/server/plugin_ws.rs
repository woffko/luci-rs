//! WebSocket sessions of plugins: who may open one, and that they end with the
//! web session they belong to.

use super::{with_confirm_detail, BrokerEngine};
use crate::plugin_ticket::{PluginKey, Revocation, Ticket};
use crate::protocol::BrokerResponse;
use crate::session::random_hex_256;
use crate::ubus_bridge::{rpcd_access, UbusTransport};
use luci_rs_plugin_sdk::{
    resolve_socket_path, PluginKind, PluginRegistry, PluginRoots, WsProfileSpec,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

/// How long an entered password counts as entered just now.
pub(super) const STEP_UP_FRESH: Duration = Duration::from_secs(120);
/// Time a plugin's daemon has for one notice.
const NOTICE_TIMEOUT: Duration = Duration::from_millis(500);
/// Time for all notices together when the broker stops. procd waits for 5 s.
const LAST_NOTICES_TIMEOUT: Duration = Duration::from_secs(2);
/// Notices that one daemon gets at the same time.
const NOTICES_AT_ONCE: usize = 16;
/// Tag of a control message in the stream to a plugin's daemon.
const TAG_CONTROL: u8 = 0x04;
/// Longest answer to a notice that is looked at.
const MAX_NOTICE_ANSWER: u32 = 4096;

/// What the broker knows about the plugins that are installed.
#[derive(Debug, Default)]
pub(super) struct Plugins {
    registry: PluginRegistry,
    roots: PluginRoots,
}

/// Where the daemon of a plugin takes notices, and the key that signs them.
fn notice_address(kind: &PluginKind) -> Option<(&str, &str)> {
    match kind {
        PluginKind::Socket {
            ws_socket: Some(socket),
            ticket_key_path: Some(key_path),
            ..
        } => Some((socket, key_path)),
        _ => None,
    }
}

/// 128 random bits, never used twice.
fn new_token_id() -> std::io::Result<String> {
    random_hex_256().map(|mut id| {
        id.truncate(32);
        id
    })
}

/// What a confirmation for a session of a plugin is bound to.
pub(super) fn description(plugin_id: &str, profile: &str) -> Value {
    json!(["plugin-ws", plugin_id, profile])
}

/// The sessions that a plugin offers, by name. One without profiles offers one
/// for each of its groups.
fn offered(
    ws_profiles: BTreeMap<String, WsProfileSpec>,
    ws_acl_groups: Vec<String>,
    require_step_up: bool,
) -> BTreeMap<String, WsProfileSpec> {
    if !ws_profiles.is_empty() {
        return ws_profiles;
    }
    let of_group = |acl: String| {
        let spec = WsProfileSpec {
            acl: acl.clone(),
            step_up: require_step_up,
            confirm: false,
        };
        (acl, spec)
    };
    ws_acl_groups.into_iter().map(of_group).collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<T: UbusTransport> BrokerEngine<T> {
    /// Takes over the plugins found at the start or at a reload. `roots` are
    /// the directories the registry was loaded with. The daemon of a plugin
    /// that is no longer there hears nothing after this, so its sessions end.
    pub async fn reload_plugins(&self, registry: PluginRegistry, roots: PluginRoots) {
        let mut plugins = self.plugins.write().await;
        let old = std::mem::replace(&mut *plugins, Plugins { registry, roots });
        let live = self.sessions.lock().await.ids();
        for plugin in old.registry.iter() {
            let now = plugins.registry.get(&plugin.id);
            if now.and_then(|p| notice_address(&p.kind)) != notice_address(&plugin.kind) {
                self.notify(&plugin.id, &plugin.kind, &old.roots, &live);
            }
        }
    }

    /// Signs a ticket for one WebSocket session of a plugin, if the operator
    /// may have it: the ACL group of the profile, the password entered again
    /// and a confirmation in the shell, as the manifest of the plugin asks.
    pub(super) async fn handle_plugin_ws_ticket(
        &self,
        cookie: &str,
        csrf: &str,
        plugin_id: &str,
        requested: Option<&str>,
        confirm_id: Option<&str>,
        client_ip: &str,
    ) -> BrokerResponse {
        let sess = match self.lookup_authed_csrf(cookie, csrf).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let Ok(client_ip) = client_ip.parse::<IpAddr>() else {
            return BrokerResponse::err(400, "invalid client address");
        };
        let found = self.plugins.read().await.registry.get(plugin_id).cloned();
        let Some(plugin) = found else {
            return BrokerResponse::err(404, "plugin not found");
        };
        let kind = plugin.kind.clone();
        let PluginKind::Socket {
            ws_socket: Some(_),
            ticket_key_path: Some(key_path),
            require_step_up,
            ws_acl_groups,
            ws_profiles,
            ..
        } = plugin.kind
        else {
            return BrokerResponse::err(400, "the plugin has no WebSocket");
        };
        let profiles = offered(ws_profiles, ws_acl_groups, require_step_up);
        let mut allowed: Vec<&str> = Vec::with_capacity(profiles.len());
        for (name, spec) in &profiles {
            match rpcd_access(
                &self.ubus,
                &sess.rpcd_sid,
                "access-group",
                &spec.acl,
                "read",
            )
            .await
            {
                Ok(true) => allowed.push(name),
                Ok(false) => {}
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        let profile = match requested {
            Some(name) => name,
            // Not named: clear only if there is no choice.
            None if allowed.len() == 1 => allowed[0],
            None if allowed.is_empty() => "",
            None => return BrokerResponse::err(400, "the request names no profile"),
        };
        let Some(spec) = profiles.get(profile).filter(|_| allowed.contains(&profile)) else {
            return BrokerResponse::err(403, "your account does not have access to this profile");
        };

        // Before any question: without the key the answers would be in vain.
        let key = match PluginKey::read(
            Path::new(&key_path),
            self.staging_expected_uid,
            self.gateway_gid,
        ) {
            Ok(key) => key,
            Err(e) => {
                error!(plugin = %plugin_id, "the ticket key {key_path} is not usable: {e}");
                return BrokerResponse::err(503, "the plugin is not ready; see the system log");
            }
        };
        let step_up = sess.verified_within(self.step_up_fresh, Instant::now());
        if spec.step_up && !step_up {
            let mut resp = BrokerResponse::err(428, "enter your password again to continue");
            resp.result = Some(json!({"step_up_required": true}));
            return resp;
        }
        if spec.confirm {
            if let Some(resp) = self
                .confirmation_gate(
                    cookie,
                    confirm_id,
                    &description(plugin_id, profile),
                    "opening this session of a plugin requires confirmation in the main shell",
                )
                .await
            {
                let detail = json!({"plugin": plugin.title, "profile": profile});
                return with_confirm_detail(resp, detail);
            }
        }

        // The session may have ended while rpcd was asked, or a reload may have
        // taken the plugin out. The daemon has had its notice then and gets no
        // other one. The next reload waits until the ticket is signed.
        let plugins = self.plugins.read().await;
        let now = plugins.registry.get(plugin_id);
        if now.and_then(|p| notice_address(&p.kind)) != notice_address(&kind) {
            return BrokerResponse::err(404, "plugin not found");
        }
        if !self.sessions.lock().await.contains(cookie) {
            return BrokerResponse::err(401, "session expired or invalid");
        }
        let signed = new_token_id().map_err(|e| e.to_string()).and_then(|jti| {
            let ticket = Ticket {
                plugin_id,
                session_id: &sess.mgmt_id,
                username: &sess.username,
                client_ip: &client_ip.to_string(),
                allowed_profiles: &allowed,
                requested_profile: profile,
                step_up,
            };
            key.sign_ticket(&ticket, &jti, unix_now())
        });
        match signed {
            Ok(ticket) => {
                info!(
                    plugin = %plugin_id, profile, user = %sess.username, client = %client_ip,
                    "issued a ticket for a plugin session"
                );
                BrokerResponse::ok(json!({"ticket": ticket}))
            }
            Err(e) => {
                error!(plugin = %plugin_id, "failed to sign a ticket: {e}");
                BrokerResponse::err(500, "the ticket could not be created")
            }
        }
    }

    /// Whether the operator may have any session of this plugin. The ticket is
    /// what opens one; this only keeps those out who cannot get a ticket.
    pub(super) async fn handle_authorize_plugin_ws(
        &self,
        cookie: &str,
        plugin_id: &str,
    ) -> BrokerResponse {
        let sess = match self.lookup_session(cookie, false).await {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let found = self.plugins.read().await.registry.get(plugin_id).cloned();
        let Some(plugin) = found else {
            return BrokerResponse::err(404, "plugin not found");
        };
        let PluginKind::Socket {
            ws_socket: Some(_),
            require_step_up,
            ws_acl_groups,
            ws_profiles,
            ..
        } = plugin.kind
        else {
            return BrokerResponse::err(400, "the plugin has no WebSocket");
        };
        let groups: BTreeSet<String> = offered(ws_profiles, ws_acl_groups, require_step_up)
            .into_values()
            .map(|spec| spec.acl)
            .collect();
        for acl in &groups {
            match rpcd_access(&self.ubus, &sess.rpcd_sid, "access-group", acl, "read").await {
                Ok(true) => return BrokerResponse::ok(json!({"authorized": true})),
                Ok(false) => {}
                Err(_) => return BrokerResponse::err(503, "rpcd authorization check failed"),
            }
        }
        BrokerResponse::err(403, "your account does not have access to this plugin")
    }

    /// Notes that the operator of this session has just entered the password.
    pub(super) async fn note_password_entered(&self, cookie: &str) {
        self.sessions
            .lock()
            .await
            .mark_verified(cookie, Instant::now());
    }

    /// Tells the daemons of the plugins which web sessions have ended since
    /// the last call, so that nothing they opened goes on. Runs beside the
    /// request: a daemon that does not answer holds nobody up.
    pub(super) async fn announce_ended_sessions(&self) {
        let ended = self.sessions.lock().await.take_ended();
        if ended.is_empty() {
            return;
        }
        let plugins = self.plugins.read().await;
        for plugin in plugins.registry.iter() {
            self.notify(&plugin.id, &plugin.kind, &plugins.roots, &ended);
        }
    }

    /// The broker stops, and with it every web session: the next one does not
    /// know them and could not tell anybody.
    pub(super) async fn end_all_sessions(&self) {
        self.sessions.lock().await.end_all();
        self.announce_ended_sessions().await;
        let mut notices = std::mem::take(&mut *self.lock_notices());
        let all = async { while notices.join_next().await.is_some() {} };
        if tokio::time::timeout(LAST_NOTICES_TIMEOUT, all)
            .await
            .is_err()
        {
            warn!("not every plugin was told that the web sessions ended");
        }
    }

    fn lock_notices(&self) -> std::sync::MutexGuard<'_, JoinSet<()>> {
        self.notices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Tells the daemon of one plugin, beside the caller, that these sessions
    /// have ended.
    fn notify(&self, id: &str, kind: &PluginKind, roots: &PluginRoots, ended: &[String]) {
        let Some((socket, key_path)) = notice_address(kind) else {
            return;
        };
        let (owner, gateway_gid) = (self.staging_expected_uid, self.gateway_gid);
        let sockets = roots.sockets.clone();
        let (id, socket, key_path) = (id.to_owned(), socket.to_owned(), key_path.to_owned());
        let ended = ended.to_vec();
        let mut notices = self.lock_notices();
        while notices.try_join_next().is_some() {}
        notices.spawn(async move {
            let key = match PluginKey::read(Path::new(&key_path), owner, gateway_gid) {
                Ok(key) => key,
                // The daemon makes the key when it starts: without a key
                // there is no session to end.
                Err(e) => {
                    warn!(plugin = %id, "no notice of ended sessions: {key_path}: {e}");
                    return;
                }
            };
            // Side by side: a daemon that is slow to answer must not keep the
            // later ones from being sent before the broker stops.
            let shared = Arc::new((key, id, sockets, socket));
            let mut running = JoinSet::new();
            for session_id in ended {
                if running.len() >= NOTICES_AT_ONCE {
                    running.join_next().await;
                }
                let shared = Arc::clone(&shared);
                running.spawn(async move {
                    let (key, id, sockets, socket) = &*shared;
                    let told = send_revocation(key, id, &session_id, sockets, socket);
                    if let Err(e) = told.await {
                        warn!(plugin = %id, "the plugin was not told that a session ended: {e}");
                    }
                });
            }
            while running.join_next().await.is_some() {}
        });
    }
}

async fn send_revocation(
    key: &PluginKey,
    plugin_id: &str,
    session_id: &str,
    sockets: &Path,
    socket: &str,
) -> Result<(), String> {
    let jti = new_token_id().map_err(|e| e.to_string())?;
    let notice = Revocation {
        plugin_id,
        session_id,
    };
    let signed = key.sign_revocation(&notice, &jti, unix_now())?;
    let message = json!({"op": "revoke_session", "signed_revoke": signed}).to_string();
    let length = u32::try_from(1 + message.len()).map_err(|e| e.to_string())?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.push(TAG_CONTROL);
    frame.extend_from_slice(message.as_bytes());

    let path = resolve_socket_path(sockets, socket).map_err(|e| e.to_string())?;
    let answer = tokio::time::timeout(NOTICE_TIMEOUT, async {
        let mut stream = UnixStream::connect(path).await?;
        stream.write_all(&frame).await?;
        let length = stream.read_u32().await?.min(MAX_NOTICE_ANSWER);
        let mut answer = Vec::new();
        stream
            .take(length.into())
            .read_to_end(&mut answer)
            .await
            .map(|_| answer)
    })
    .await
    .map_err(|_| "no answer in time".to_owned())?
    .map_err(|e| e.to_string())?;
    // An error is the only answer that matters: the sessions go on then.
    let refused = answer
        .strip_prefix(&[TAG_CONTROL])
        .and_then(|json| serde_json::from_slice::<Value>(json).ok())
        .filter(|v| v["op"] == "error");
    match refused {
        Some(v) => Err(format!("{}: {}", v["code"], v["message"])),
        None => Ok(()),
    }
}
