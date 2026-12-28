//! Native Plugin SDK for `luci-rs` (`#![forbid(unsafe_code)]`).
//!
//! Supports two zero-bloat extension models:
//! 1. **Declarative JSON manifests** (`/usr/share/luci-rs/apps/<id>.json`): zero
//!    background daemons; describes KPI cards, status tables (backed by `ubus`),
//!    UCI forms, and confirmed actions rendered natively by Trusted App Shell.
//! 2. **External Unix-socket plugins** (`/var/run/luci-rs-plugins/<id>/plugin.sock`):
//!    structured JSON request/response in the body (never stuffed into HTTP headers).
//!    Such a plugin may also have a WebSocket (`ws_socket`), opened with a ticket
//!    that the broker signs, and pages of its own (`static_dir`).
//!
//! Both models participate in `MenuIndex` `replaces` so native screens can replace
//! legacy LuCI routes one-by-one without modifying installed `luci-app-*` packages.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use luci_rs_policy::menu::{MenuAction, MenuDepends, MenuEntry};
use luci_rs_policy::MenuIndex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_PLUGINS_DIR: &str = "/usr/share/luci-rs/apps";
pub const PLUGIN_SOCKET_ROOT: &str = "/var/run/luci-rs-plugins";
/// Keys that the broker shares with plugin daemons. The gateway must never see
/// this directory: it is not mounted into the gateway's jail.
pub const PLUGIN_KEY_ROOT: &str = "/var/run/luci-rs-broker-keys";
const MAX_MANIFEST_BYTES: u64 = 128 * 1024; // 128 KiB
const MAX_SECTIONS_PER_PLUGIN: usize = 32;
/// Each of them is a question to rpcd when a ticket is asked for.
pub const MAX_WS_PROFILES: usize = 16;

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("plugin manifest too large: {0}")]
    TooLarge(String),
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("JSON parse error in {path}: {source}")]
    Json {
        path: String,
        source: serde_json::Error,
    },
    #[error("invalid plugin manifest '{id}': {reason}")]
    Invalid { id: String, reason: String },
    #[error("plugin socket rejected: {0}")]
    SocketPath(String),
    #[error("static_dir rejected: {0}")]
    StaticDir(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PluginKind {
    Declarative,
    Socket {
        socket_path: String,
        /// Socket of the plugin's WebSocket sessions, below
        /// [`PLUGIN_SOCKET_ROOT`]. A session is opened with a ticket, so this
        /// needs `ticket_key_path` and `ws_profiles` or `ws_acl_groups`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_socket: Option<String>,
        /// Pages of the plugin, served as `/app/<id>/`: the directory
        /// `<id>/www` below [`DEFAULT_PLUGINS_DIR`], or one inside it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        static_dir: Option<String>,
        /// Without `ws_profiles`: every ticket needs the password again.
        #[serde(default)]
        require_step_up: bool,
        /// Without `ws_profiles`: a session needs one of these ACL groups, and
        /// the ticket names those that the operator has.
        #[serde(default)]
        ws_acl_groups: Vec<String>,
        /// The kinds of session the plugin offers, by name.
        #[serde(default)]
        ws_profiles: BTreeMap<String, WsProfileSpec>,
        /// Key that signs the tickets: a file in [`PLUGIN_KEY_ROOT`], read by
        /// the broker and the plugin's daemon only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket_key_path: Option<String>,
    },
}

/// What one kind of WebSocket session asks of the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsProfileSpec {
    /// ACL group that the operator must have.
    pub acl: String,
    /// The operator has to have entered the password again just now.
    #[serde(default)]
    pub step_up: bool,
    /// The operator has to confirm each session in a dialog of the shell.
    #[serde(default)]
    pub confirm: bool,
}

impl PluginKind {
    pub fn is_socket(&self) -> bool {
        matches!(self, Self::Socket { .. })
    }

    pub fn ws_socket(&self) -> Option<&str> {
        match self {
            Self::Socket { ws_socket, .. } => ws_socket.as_deref(),
            Self::Declarative => None,
        }
    }

    pub fn static_dir(&self) -> Option<&str> {
        match self {
            Self::Socket { static_dir, .. } => static_dir.as_deref(),
            Self::Declarative => None,
        }
    }

    /// What this plugin has directly below the socket root: the directories of
    /// its sockets, as a rule one.
    fn socket_dirs(&self, root: &Path) -> BTreeSet<OsString> {
        let Self::Socket {
            socket_path,
            ws_socket,
            ..
        } = self
        else {
            return BTreeSet::new();
        };
        [Some(socket_path), ws_socket.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|path| {
                let rel = Path::new(path).strip_prefix(root).ok()?;
                Some(rel.components().next()?.as_os_str().to_owned())
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldType {
    Text,
    Number,
    Toggle,
    Select,
    Secret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormField {
    pub option: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub field_type: FieldType,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub placeholder: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableColumn {
    pub key: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionButton {
    pub label: String,
    pub ubus_object: String,
    pub ubus_method: String,
    #[serde(default)]
    pub params: Map<String, Value>,
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub danger: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DeclarativeSection {
    /// Live KPI/status summary fetched from a read-only `ubus` call.
    UbusSummary {
        title: String,
        ubus_object: String,
        ubus_method: String,
        #[serde(default)]
        params: Map<String, Value>,
        fields: Vec<TableColumn>,
    },
    /// Tabular view over a JSON array returned by `ubus`.
    UbusTable {
        title: String,
        ubus_object: String,
        ubus_method: String,
        #[serde(default)]
        params: Map<String, Value>,
        #[serde(default)]
        rows_key: Option<String>,
        columns: Vec<TableColumn>,
    },
    /// UCI configuration form (staged through `luci-rs-broker` Pending Changes).
    UciForm {
        title: String,
        config: String,
        section: String,
        fields: Vec<FormField>,
    },
    /// Explicit action buttons (start/stop/reload/wake).
    Actions {
        title: String,
        buttons: Vec<ActionButton>,
    },
}

/// Complete validated manifest for one native `luci-rs` module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub title: String,
    /// Primary navigation route (e.g. `"admin/services/avahi"`).
    pub route: String,
    #[serde(default = "default_order")]
    pub order: i32,
    /// Existing LuCI `menu.d` routes shadowed by this native module.
    #[serde(default)]
    pub replaces: Vec<String>,
    /// ACL group (`acl.d`) bound to this plugin for Capability Firewall intersection.
    pub app_id: String,
    #[serde(default)]
    pub required_acl: Vec<String>,
    pub kind: PluginKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub sections: Vec<DeclarativeSection>,
}

fn default_order() -> i32 {
    50
}

/// Wire request sent in the body to external Unix-socket plugins (never via HTTP headers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketPluginRequest {
    pub plugin_id: String,
    pub action: String,
    pub username: String,
    /// `true` when the operator's session holds the plugin's ACL groups for
    /// reading only. A plugin must refuse state-changing actions then.
    #[serde(default)]
    pub readonly: bool,
    /// Passed on from the page as it is. The gateway takes at most 512 KiB
    /// for the whole action request.
    #[serde(default)]
    pub payload: Value,
}

/// Wire response returned by an external Unix-socket plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketPluginResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Non-secret summary returned by `GET /api/plugins`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginSummary {
    pub id: String,
    pub title: String,
    pub route: String,
    pub app_id: String,
    pub replaces: Vec<String>,
    pub is_socket: bool,
    /// The plugin has a WebSocket (`/ws/app/<id>`).
    pub has_ws: bool,
    /// The plugin has pages of its own (`/app/<id>/`).
    pub has_static_ui: bool,
}

/// The directories that the paths in a manifest must stay in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRoots {
    /// The manifests themselves and the pages of the plugins.
    pub apps: PathBuf,
    pub sockets: PathBuf,
    pub keys: PathBuf,
}

impl Default for PluginRoots {
    fn default() -> Self {
        Self {
            apps: PathBuf::from(DEFAULT_PLUGINS_DIR),
            sockets: PathBuf::from(PLUGIN_SOCKET_ROOT),
            keys: PathBuf::from(PLUGIN_KEY_ROOT),
        }
    }
}

/// Registry of all validated native plugins discovered on disk.
#[derive(Debug, Clone, Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, PluginManifest>,
}

impl PluginRegistry {
    /// Loads and validates every `*.json` manifest inside `dir`.
    pub fn load_dir(dir: &Path) -> (Self, Vec<PluginError>) {
        Self::load_with_roots(&PluginRoots {
            apps: dir.to_owned(),
            ..PluginRoots::default()
        })
    }

    /// Like [`Self::load_dir`] for `roots.apps`, with the other directories
    /// given as well.
    pub fn load_with_roots(roots: &PluginRoots) -> (Self, Vec<PluginError>) {
        let mut reg = Self::default();
        let mut errors = Vec::new();
        let Ok(rd) = fs::read_dir(&roots.apps) else {
            return (reg, errors);
        };
        let mut paths: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        paths.sort();

        for path in paths {
            let read = Self::parse_file_with_roots(&path, roots);
            match read.and_then(|m| reg.refuse_shared_socket_dir(m, roots)) {
                Ok(manifest) => reg.insert(manifest),
                Err(e) => errors.push(e),
            }
        }
        (reg, errors)
    }

    /// A directory below the socket root belongs to one plugin: what is meant
    /// for one daemon must not reach another. The manifest that is read first
    /// keeps the directory.
    fn refuse_shared_socket_dir(
        &self,
        manifest: PluginManifest,
        roots: &PluginRoots,
    ) -> Result<PluginManifest, PluginError> {
        let own = manifest.kind.socket_dirs(&roots.sockets);
        let other = self
            .plugins
            .values()
            .filter(|p| p.id != manifest.id)
            .find(|p| !p.kind.socket_dirs(&roots.sockets).is_disjoint(&own));
        match other {
            Some(p) => Err(PluginError::Invalid {
                reason: format!("its socket directory belongs to the plugin '{}'", p.id),
                id: manifest.id,
            }),
            None => Ok(manifest),
        }
    }

    pub fn parse_file(path: &Path) -> Result<PluginManifest, PluginError> {
        Self::parse_file_with_roots(path, &PluginRoots::default())
    }

    pub fn parse_file_with_roots(
        path: &Path,
        roots: &PluginRoots,
    ) -> Result<PluginManifest, PluginError> {
        let path_str = path.display().to_string();
        let meta = fs::metadata(path).map_err(|source| PluginError::Io {
            path: path_str.clone(),
            source,
        })?;
        if meta.len() > MAX_MANIFEST_BYTES {
            return Err(PluginError::TooLarge(path_str));
        }
        let raw = fs::read_to_string(path).map_err(|source| PluginError::Io {
            path: path_str.clone(),
            source,
        })?;
        Self::parse_str_with_roots(&path_str, &raw, roots)
    }

    pub fn parse_str(source_name: &str, raw: &str) -> Result<PluginManifest, PluginError> {
        Self::parse_str_with_roots(source_name, raw, &PluginRoots::default())
    }

    pub fn parse_str_with_roots(
        source_name: &str,
        raw: &str,
        roots: &PluginRoots,
    ) -> Result<PluginManifest, PluginError> {
        let manifest: PluginManifest =
            serde_json::from_str(raw).map_err(|source| PluginError::Json {
                path: source_name.to_owned(),
                source,
            })?;
        validate_manifest(&manifest, roots)?;
        Ok(manifest)
    }

    pub fn insert(&mut self, manifest: PluginManifest) {
        self.plugins.insert(manifest.id.clone(), manifest);
    }

    pub fn get(&self, id: &str) -> Option<&PluginManifest> {
        self.plugins.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PluginManifest> {
        self.plugins.values()
    }

    pub fn summaries(&self) -> Vec<PluginSummary> {
        self.plugins
            .values()
            .map(|p| PluginSummary {
                id: p.id.clone(),
                title: p.title.clone(),
                route: p.route.clone(),
                app_id: p.app_id.clone(),
                replaces: p.replaces.clone(),
                is_socket: p.kind.is_socket(),
                has_ws: p.kind.ws_socket().is_some(),
                has_static_ui: p.kind.static_dir().is_some(),
            })
            .collect()
    }

    /// Registers every plugin's primary route and `replaces` entries into
    /// `MenuIndex`. An entry a plugin replaces opens the plugin and leaves the
    /// menu, unless pages of other packages are below it. Of two plugins that
    /// replace each other, the one whose id sorts first stays.
    pub fn apply_to_menu(&self, menu: &mut MenuIndex) {
        for p in self.plugins.values() {
            let native_path = format!("plugin:{}", p.id);
            let route = p.route.trim_matches('/').to_owned();
            if !menu.entries.contains_key(&route) {
                menu.insert(MenuEntry {
                    route: route.clone(),
                    app_id: p.app_id.clone(),
                    title: p.title.clone(),
                    order: p.order,
                    action: Some(MenuAction::Native {
                        plugin_id: p.id.clone(),
                        path: native_path.clone(),
                    }),
                    depends: MenuDepends {
                        acl: p.required_acl.clone(),
                        ..Default::default()
                    },
                    firstchild_ineligible: false,
                });
            } else {
                menu.register_replacement(&route, &p.id, &native_path);
            }
        }
        // After all of them are known: one plugin may replace the page of
        // another. Sections come before the pages below them, so that a page
        // goes to the plugin that names the page.
        let mut replaced: Vec<(&str, &PluginManifest)> = self
            .plugins
            .values()
            .flat_map(|p| p.replaces.iter().map(move |r| (r.trim_matches('/'), p)))
            .collect();
        replaced.sort_by_key(|(route, _)| route.split('/').count());
        for (route, p) in replaced {
            if menu.leads_into(p.route.trim_matches('/'), route) {
                continue;
            }
            menu.register_replacement(route, &p.id, &format!("plugin:{}", p.id));
            menu.supersede(route, &p.route);
        }
    }
}

fn validate_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn validate_route(s: &str) -> bool {
    let trimmed = s.trim_matches('/');
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.contains("..")
        && trimmed.split('/').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn validate_manifest(m: &PluginManifest, roots: &PluginRoots) -> Result<(), PluginError> {
    if !validate_id(&m.id) {
        return Err(PluginError::Invalid {
            id: m.id.clone(),
            reason: "id must be 1..=64 ASCII alphanumeric/dash/underscore chars".into(),
        });
    }
    if !validate_id(&m.app_id) {
        return Err(PluginError::Invalid {
            id: m.id.clone(),
            reason: "invalid app_id".into(),
        });
    }
    if !validate_route(&m.route) {
        return Err(PluginError::Invalid {
            id: m.id.clone(),
            reason: "invalid route".into(),
        });
    }
    for rep in &m.replaces {
        if !validate_route(rep) {
            return Err(PluginError::Invalid {
                id: m.id.clone(),
                reason: format!("invalid replaces route '{rep}'"),
            });
        }
    }
    if m.sections.len() > MAX_SECTIONS_PER_PLUGIN {
        return Err(PluginError::Invalid {
            id: m.id.clone(),
            reason: format!("too many sections (max {MAX_SECTIONS_PER_PLUGIN})"),
        });
    }
    for group in &m.required_acl {
        if !validate_acl_group(group) {
            return Err(PluginError::Invalid {
                id: m.id.clone(),
                reason: format!("invalid required_acl group '{group}'"),
            });
        }
    }
    validate_kind(&m.id, &m.kind, roots).map_err(|reason| PluginError::Invalid {
        id: m.id.clone(),
        reason,
    })
}

fn validate_kind(id: &str, kind: &PluginKind, roots: &PluginRoots) -> Result<(), String> {
    let PluginKind::Socket {
        socket_path,
        ws_socket,
        static_dir,
        require_step_up: _,
        ws_acl_groups,
        ws_profiles,
        ticket_key_path,
    } = kind
    else {
        return Ok(());
    };
    let root = roots.sockets.as_path();
    if !socket_path_is_under(root, socket_path) {
        return Err(format!("socket_path must reside under {}", root.display()));
    }
    if ws_socket
        .as_ref()
        .is_some_and(|ws| !socket_path_is_under(root, ws))
    {
        return Err(format!("ws_socket must reside under {}", root.display()));
    }
    if ws_profiles.len() > MAX_WS_PROFILES || ws_acl_groups.len() > MAX_WS_PROFILES {
        return Err(format!(
            "too many WebSocket profiles (max {MAX_WS_PROFILES})"
        ));
    }
    for (name, spec) in ws_profiles {
        if !validate_id(name) || !validate_acl_group(&spec.acl) {
            return Err(format!("invalid ws_profiles entry '{name}'"));
        }
    }
    if let Some(group) = ws_acl_groups.iter().find(|g| !validate_acl_group(g)) {
        return Err(format!("invalid ws_acl_groups entry '{group}'"));
    }
    if ws_socket.is_some() {
        // Without these nobody could be let in, or anybody would be.
        if ticket_key_path.is_none() {
            return Err("ws_socket needs ticket_key_path".into());
        }
        if ws_profiles.is_empty() && ws_acl_groups.is_empty() {
            return Err("ws_socket needs ws_profiles or ws_acl_groups".into());
        }
    }
    if let Some(key) = ticket_key_path {
        // Directly in the directory: whoever may create a file in a directory
        // of its own below it must not be able to offer a key.
        if !path_is_under(&roots.keys, key) || Path::new(key).parent() != Some(&roots.keys) {
            return Err(format!(
                "ticket_key_path must be a file in {}",
                roots.keys.display()
            ));
        }
    }
    if let Some(dir) = static_dir {
        let own = roots.apps.join(id).join("www");
        if !(path_is_under(&roots.apps, dir) && Path::new(dir).starts_with(&own)) {
            return Err(format!("static_dir must be {} or below", own.display()));
        }
        // A directory that is not there yet is looked at when it is used.
        if fs::symlink_metadata(dir).is_ok() {
            resolve_static_dir(&roots.apps, dir).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn validate_acl_group(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Lexical check that `socket_path` names something strictly below `root`,
/// compared component by component: a sibling directory that merely shares
/// the name prefix (`<root>-other/x.sock`) is not below it, and `..` is never
/// accepted.
pub fn socket_path_is_under(root: &Path, socket_path: &str) -> bool {
    path_is_under(root, socket_path)
}

fn path_is_under(root: &Path, text: &str) -> bool {
    if text.is_empty() || text.contains('\0') {
        return false;
    }
    let path = Path::new(text);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return false;
    }
    path.strip_prefix(root)
        .is_ok_and(|rest| rest.components().next().is_some())
}

/// Resolves the `static_dir` of a validated manifest for serving files.
///
/// No part of the path below the directory of the plugins may be a link: a
/// package has no reason for one, and it would publish another directory.
pub fn resolve_static_dir(apps: &Path, static_dir: &str) -> Result<PathBuf, PluginError> {
    let refused = |why: String| PluginError::StaticDir(why);
    let rel = Path::new(static_dir)
        .strip_prefix(apps)
        .map_err(|_| refused(format!("path is not below {}", apps.display())))?;
    let real_root = fs::canonicalize(apps).map_err(|e| refused(e.to_string()))?;
    let real = fs::canonicalize(static_dir).map_err(|e| refused(e.to_string()))?;
    if real != real_root.join(rel) || real == real_root {
        return Err(refused("path leads through a link".into()));
    }
    if !real.is_dir() {
        return Err(refused("path is not a directory".into()));
    }
    Ok(real)
}

/// Resolves a manifest's `socket_path` for connecting.
///
/// It has to be a Unix socket, and no part of the path below the socket root
/// may be a link: a daemon that owns its directory could lead the connection
/// to the socket of another plugin. The returned path is the resolved one;
/// connect to it, not to the manifest text.
///
/// Reads the file system; an async caller has to do this off its thread.
pub fn resolve_socket_path(root: &Path, socket_path: &str) -> Result<PathBuf, PluginError> {
    let outside = || PluginError::SocketPath(format!("path is not below {}", root.display()));
    if !socket_path_is_under(root, socket_path) {
        return Err(outside());
    }
    let rel = Path::new(socket_path)
        .strip_prefix(root)
        .map_err(|_| outside())?;
    let io_err = |what: &str, e: std::io::Error| PluginError::SocketPath(format!("{what}: {e}"));
    let real_root = fs::canonicalize(root).map_err(|e| io_err("socket root unavailable", e))?;
    let real = fs::canonicalize(socket_path).map_err(|e| io_err("socket unavailable", e))?;
    if real != real_root.join(rel) || real == real_root {
        return Err(PluginError::SocketPath("path leads through a link".into()));
    }
    let meta = fs::symlink_metadata(&real).map_err(|e| io_err("socket unavailable", e))?;
    if !meta.file_type().is_socket() {
        return Err(PluginError::SocketPath("path is not a Unix socket".into()));
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_declarative_manifest_and_shadows_legacy_route() {
        let raw = r#"{
            "id": "native-avahi",
            "title": "Avahi mDNS",
            "route": "admin/services/avahi",
            "order": 50,
            "replaces": ["admin/services/avahi"],
            "app_id": "luci-app-avahi",
            "required_acl": ["luci-app-avahi"],
            "kind": { "type": "declarative" },
            "sections": [
                {
                    "kind": "uci-form",
                    "title": "Daemon Settings",
                    "config": "avahi",
                    "section": "server",
                    "fields": [
                        { "option": "enable_dbus", "label": "Enable D-Bus", "field_type": "toggle" }
                    ]
                }
            ]
        }"#;
        let m = PluginRegistry::parse_str("avahi.json", raw).expect("parse");
        let mut reg = PluginRegistry::default();
        reg.insert(m);

        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-avahi",
            r#"{
                "admin/services": { "title": "Services", "action": { "type": "firstchild" } },
                "admin/services/avahi": { "title": "Avahi", "action": { "type": "view", "path": "avahi/overview" } }
            }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        reg.apply_to_menu(&mut menu);

        let resolved = menu.resolve("admin/services/avahi").expect("route");
        assert_eq!(
            resolved.action,
            Some(MenuAction::Native {
                plugin_id: "native-avahi".into(),
                path: "plugin:native-avahi".into(),
            })
        );
    }

    /// The page a plugin replaces leaves the menu with its tabs, and links to
    /// it open the plugin, also when that page belongs to another plugin.
    #[test]
    fn a_replaced_page_leaves_the_menu() {
        let manifest = |id: &str, route: &str, replaces: &str| {
            format!(
                r#"{{ "id": "{id}", "title": "{id}", "route": "{route}", "app_id": "{id}",
                     "required_acl": ["{id}"], "replaces": [{replaces}],
                     "kind": {{ "type": "declarative" }} }}"#
            )
        };
        let menu_with = |manifests: &[String]| {
            let mut reg = PluginRegistry::default();
            for raw in manifests {
                reg.insert(PluginRegistry::parse_str("m", raw).expect("parse"));
            }
            let mut menu = MenuIndex::default();
            for e in MenuIndex::parse_str(
                "luci-app-old",
                r#"{
                    "admin/services": { "title": "Services", "action": { "type": "firstchild" } },
                    "admin/services/old": { "title": "Old", "action": { "type": "firstchild" } },
                    "admin/services/old/tab": { "title": "Tab", "action": { "type": "view", "path": "old/tab" } }
                }"#,
            )
            .expect("menu")
            {
                menu.insert(e);
            }
            reg.apply_to_menu(&mut menu);
            menu
        };
        let listed = |menu: &MenuIndex| -> Vec<String> {
            menu.build_tree("admin")[0]
                .children
                .iter()
                .filter(|n| !n.title.is_empty())
                .map(|n| n.route.clone())
                .collect()
        };
        let none = Default::default();
        let target = |menu: &MenuIndex, route: &str| menu.resolve_target(route, &none);

        let old = "\"admin/services/old\"";
        let menu = menu_with(&[manifest("new", "admin/services/new", old)]);
        assert_eq!(listed(&menu), ["admin/services/new"]);
        for route in ["admin/services/old", "admin/services/old/tab"] {
            assert_eq!(target(&menu, route).as_deref(), Some("admin/services/new"));
        }

        // The page of another plugin, whichever of the two is read first.
        for (first, second) in [("a", "b"), ("b", "a")] {
            let menu = menu_with(&[
                manifest(first, &format!("admin/services/{first}"), old),
                manifest(
                    second,
                    &format!("admin/services/{second}"),
                    &format!("\"admin/services/{first}\""),
                ),
            ]);
            let kept = format!("admin/services/{second}");
            assert_eq!(listed(&menu), [kept.as_str()]);
            assert_eq!(target(&menu, "admin/services/old"), Some(kept));
        }

        // Two plugins that replace each other: one of them stays, and opens
        // its own page.
        let menu = menu_with(&[
            manifest("a", "admin/services/a", "\"admin/services/b\""),
            manifest("b", "admin/services/b", "\"admin/services/a\""),
        ]);
        assert_eq!(listed(&menu), ["admin/services/a", "admin/services/old"]);
        for route in ["admin/services/a", "admin/services/b"] {
            assert_eq!(target(&menu, route).as_deref(), Some("admin/services/a"));
        }
        let own = menu.resolve("admin/services/a").and_then(|e| e.action);
        assert!(matches!(&own, Some(MenuAction::Native { path, .. }) if path == "plugin:a"));

        // The plugin that names a page gets it, whichever is read first.
        for (section, page) in [("a", "b"), ("b", "a")] {
            let menu = menu_with(&[
                manifest(section, &format!("admin/services/{section}"), old),
                manifest(
                    page,
                    &format!("admin/services/{page}"),
                    "\"admin/services/old/tab\"",
                ),
            ]);
            for (route, to) in [
                ("admin/services/old", section),
                ("admin/services/old/tab", page),
            ] {
                assert_eq!(target(&menu, route), Some(format!("admin/services/{to}")));
            }
        }

        // A plugin in a section that nobody has: the old entry is the only way
        // to it and stays.
        let menu = menu_with(&[manifest("new", "admin/tools/new", old)]);
        assert_eq!(listed(&menu), ["admin/services/old"]);
        let kept = menu.resolve("admin/services/old").and_then(|e| e.action);
        assert!(matches!(&kept, Some(MenuAction::Native { path, .. }) if path == "plugin:new"));

        // A section with a page of another package stays, and so does the page.
        let mut menu = menu_with(&[]);
        for e in MenuIndex::parse_str(
            "luci-app-else",
            r#"{ "admin/services/else": { "title": "Else", "action": { "type": "view", "path": "else" } } }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        let mut reg = PluginRegistry::default();
        let raw = manifest("new", "admin/services/new", "\"admin/services\"");
        reg.insert(PluginRegistry::parse_str("m", &raw).expect("parse"));
        reg.apply_to_menu(&mut menu);
        assert!(menu.superseded_routes.is_empty());
        assert_eq!(
            listed(&menu),
            [
                "admin/services/new",
                "admin/services/else",
                "admin/services/old"
            ]
        );
    }

    #[test]
    fn rejects_socket_plugin_escaping_socket_root() {
        let bad = r#"{
            "id": "evil",
            "title": "Evil",
            "route": "admin/services/evil",
            "app_id": "luci-app-evil",
            "kind": { "type": "socket", "socket_path": "/var/run/ubus/ubus.sock" }
        }"#;
        assert!(matches!(
            PluginRegistry::parse_str("evil.json", bad),
            Err(PluginError::Invalid { .. })
        ));
    }

    #[test]
    fn socket_path_check_is_component_wise() {
        let root = Path::new(PLUGIN_SOCKET_ROOT);
        for ok in [
            "/var/run/luci-rs-plugins/demo.sock",
            "/var/run/luci-rs-plugins/demo/plugin.sock",
            "/var/run//luci-rs-plugins///demo.sock",
        ] {
            assert!(socket_path_is_under(root, ok), "{ok}");
        }
        for bad in [
            "",
            "/var/run/luci-rs-plugins",
            "/var/run/luci-rs-plugins/",
            "/var/run/luci-rs-plugins-evil/demo.sock",
            "/var/run/luci-rs-pluginsdemo.sock",
            "/var/run/luci-rs-plugins/../ubus/ubus.sock",
            "/var/run/luci-rs-plugins/a/../../ubus/ubus.sock",
            "var/run/luci-rs-plugins/demo.sock",
            "/var/run/ubus/ubus.sock",
            "/var/run/luci-rs-plugins/demo\0.sock",
        ] {
            assert!(!socket_path_is_under(root, bad), "{bad:?}");
        }

        let manifest = |socket: &str| {
            format!(
                r#"{{ "id": "native-demo", "title": "Demo", "route": "admin/services/demo",
                     "app_id": "luci-app-demo", "required_acl": ["luci-app-demo"],
                     "kind": {{ "type": "socket", "socket_path": "{socket}" }} }}"#
            )
        };
        assert!(
            PluginRegistry::parse_str("ok", &manifest("/var/run/luci-rs-plugins/d.sock")).is_ok()
        );
        assert!(PluginRegistry::parse_str(
            "bad",
            &manifest("/var/run/luci-rs-plugins-evil/d.sock")
        )
        .is_err());
        let bad_group = r#"{ "id": "native-demo", "title": "Demo", "route": "admin/services/demo",
            "app_id": "luci-app-demo", "required_acl": ["../x"],
            "kind": { "type": "declarative" } }"#;
        assert!(PluginRegistry::parse_str("bad-group", bad_group).is_err());
    }

    #[test]
    fn socket_path_resolution_takes_no_links_and_requires_a_socket() {
        use std::os::unix::net::UnixListener;

        let base = std::env::temp_dir().join(format!("luci-rs-sdk-sock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("plugins");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("demo")).expect("mkdir");
        fs::create_dir_all(&outside).expect("mkdir");

        let good = root.join("demo/plugin.sock");
        let _good_listener = UnixListener::bind(&good).expect("bind");
        let foreign = outside.join("other.sock");
        let _foreign_listener = UnixListener::bind(&foreign).expect("bind");

        let resolved = resolve_socket_path(&root, good.to_str().expect("utf8")).expect("resolve");
        assert_eq!(resolved, fs::canonicalize(&good).expect("canon"));

        // A link inside the root that points outside it.
        let link = root.join("escape.sock");
        std::os::unix::fs::symlink(&foreign, &link).expect("symlink");
        assert!(resolve_socket_path(&root, link.to_str().expect("utf8")).is_err());

        // A linked directory that leads outside.
        let dir_link = root.join("dirlink");
        std::os::unix::fs::symlink(&outside, &dir_link).expect("symlink");
        let via_dir = dir_link.join("other.sock");
        assert!(resolve_socket_path(&root, via_dir.to_str().expect("utf8")).is_err());

        // Links that stay below the root lead to another plugin.
        fs::create_dir(root.join("mine")).expect("mkdir");
        let own = root.join("mine/plugin.sock");
        std::os::unix::fs::symlink(&good, &own).expect("symlink");
        assert!(resolve_socket_path(&root, own.to_str().expect("utf8")).is_err());
        let own_dir = root.join("mine2");
        std::os::unix::fs::symlink(root.join("demo"), &own_dir).expect("symlink");
        let via_dir = own_dir.join("plugin.sock");
        assert!(resolve_socket_path(&root, via_dir.to_str().expect("utf8")).is_err());
        // The root itself may be reached through one: /var is a link to /tmp.
        let linked_root = base.join("linked");
        std::os::unix::fs::symlink(&root, &linked_root).expect("symlink");
        let good_there = linked_root.join("demo/plugin.sock");
        let there = resolve_socket_path(&linked_root, good_there.to_str().expect("utf8"));
        assert_eq!(there.expect("resolve"), resolved);

        // Not a socket, missing, and outside the root.
        let plain = root.join("plain.sock");
        fs::write(&plain, b"x").expect("write");
        assert!(resolve_socket_path(&root, plain.to_str().expect("utf8")).is_err());
        let missing = root.join("missing.sock");
        assert!(resolve_socket_path(&root, missing.to_str().expect("utf8")).is_err());
        assert!(resolve_socket_path(&root, foreign.to_str().expect("utf8")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_socket_directory_belongs_to_one_plugin() {
        let base = std::env::temp_dir().join(format!("luci-rs-sdk-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        let install = |file: &str, id: &str, socket: &str, ws: Option<&str>| {
            let mut kind = serde_json::json!({
                "type": "socket",
                "socket_path": format!("{PLUGIN_SOCKET_ROOT}/{socket}"),
            });
            if let Some(ws) = ws {
                kind["ws_socket"] = format!("{PLUGIN_SOCKET_ROOT}/{ws}").into();
                kind["ticket_key_path"] = format!("{PLUGIN_KEY_ROOT}/{id}.key").into();
                kind["ws_acl_groups"] = serde_json::json!(["g"]);
            }
            let manifest = serde_json::json!({
                "id": id, "title": id, "app_id": id,
                "route": format!("admin/services/{id}"), "kind": kind,
            });
            fs::write(base.join(file), manifest.to_string()).expect("write");
        };
        // The name of the directory is free: it need not be the id.
        install(
            "a.json",
            "console",
            "terminal/plugin.sock",
            Some("terminal/ws.sock"),
        );
        install("b.json", "borrows-all", "terminal/plugin.sock", None);
        install(
            "c.json",
            "borrows-one",
            "own/plugin.sock",
            Some("terminal/x.sock"),
        );
        install("d.json", "own", "own/plugin.sock", None);
        install("e.json", "flat", "flat.sock", None);
        let (reg, errors) = PluginRegistry::load_dir(&base);
        let ids: Vec<_> = reg.summaries().into_iter().map(|p| p.id).collect();
        assert_eq!(ids, ["console", "flat", "own"]);
        let refused: Vec<_> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused[0].contains("borrows-all") && refused[0].contains("'console'"));
        let _ = fs::remove_dir_all(&base);
    }

    /// A plugin with everything a WebSocket plugin can have.
    const CONSOLE: &str = r#"{
        "id": "native-console", "title": "Console", "route": "admin/services/console",
        "app_id": "native-console", "required_acl": ["console-view"],
        "kind": {
            "type": "socket",
            "socket_path": "/var/run/luci-rs-plugins/console/plugin.sock",
            "ws_socket": "/var/run/luci-rs-plugins/console/plugin.sock",
            "static_dir": "/usr/share/luci-rs/apps/native-console/www",
            "require_step_up": true,
            "ws_acl_groups": ["console-view", "console-admin"],
            "ws_profiles": {
                "view": { "acl": "console-view" },
                "admin": { "acl": "console-admin", "step_up": true, "confirm": true }
            },
            "ticket_key_path": "/var/run/luci-rs-broker-keys/console.key"
        }
    }"#;

    fn console_with(field: &str, value: Value) -> Result<PluginManifest, PluginError> {
        let mut m: Value = serde_json::from_str(CONSOLE).expect("json");
        match value {
            Value::Null => {
                m["kind"].as_object_mut().expect("kind").remove(field);
            }
            value => m["kind"][field] = value,
        }
        PluginRegistry::parse_str("console.json", &m.to_string())
    }

    #[test]
    fn websocket_plugin_fields_are_read_and_optional() {
        let full = PluginRegistry::parse_str("console.json", CONSOLE).expect("parse");
        let PluginKind::Socket {
            ref ws_profiles,
            require_step_up,
            ..
        } = full.kind
        else {
            panic!("not a socket plugin");
        };
        assert!(require_step_up);
        assert_eq!(
            ws_profiles["view"],
            WsProfileSpec {
                acl: "console-view".into(),
                step_up: false,
                confirm: false
            }
        );
        assert!(ws_profiles["admin"].step_up && ws_profiles["admin"].confirm);
        // What the browser is told is the manifest again.
        let text = serde_json::to_string(&full).expect("encode");
        assert_eq!(PluginRegistry::parse_str("x", &text).expect("parse"), full);

        // A manifest from before these fields.
        let old = r#"{ "id": "native-demo", "title": "Demo", "route": "admin/services/demo",
            "app_id": "luci-app-demo",
            "kind": { "type": "socket", "socket_path": "/var/run/luci-rs-plugins/d.sock" } }"#;
        let old = PluginRegistry::parse_str("demo.json", old).expect("parse");
        assert_eq!(
            serde_json::to_value(&old.kind).expect("encode"),
            serde_json::json!({
                "type": "socket", "socket_path": "/var/run/luci-rs-plugins/d.sock",
                "require_step_up": false, "ws_acl_groups": [], "ws_profiles": {}
            })
        );
        let mut reg = PluginRegistry::default();
        reg.insert(full);
        reg.insert(old);
        let told: Vec<_> = reg
            .summaries()
            .into_iter()
            .map(|p| (p.id, p.is_socket, p.has_ws, p.has_static_ui))
            .collect();
        assert_eq!(
            told,
            [
                ("native-console".into(), true, true, true),
                ("native-demo".into(), true, false, false)
            ]
        );
    }

    #[test]
    fn websocket_plugin_paths_stay_in_their_directories() {
        use serde_json::json;
        for (field, bad) in [
            ("ws_socket", "/var/run/ubus/ubus.sock"),
            ("ws_socket", "/var/run/luci-rs-plugins/../ubus/ubus.sock"),
            ("ticket_key_path", "/var/run/luci-rs-broker/console.key"),
            ("ticket_key_path", "/var/run/luci-rs-broker-keys"),
            (
                "ticket_key_path",
                "/var/run/luci-rs-broker-keys/../luci-rs-broker/x.key",
            ),
            ("ticket_key_path", "/var/run/luci-rs-broker-keys/sub/x.key"),
            ("ticket_key_path", "/var/run/luci-rs-broker-keys-x/x.key"),
            ("ticket_key_path", "console.key"),
            ("static_dir", "/usr/share/luci-rs/apps/other/www"),
            ("static_dir", "/usr/share/luci-rs/apps/native-console"),
            ("static_dir", "/usr/share/luci-rs/apps/native-console/etc"),
            (
                "static_dir",
                "/usr/share/luci-rs/apps/native-console/www/../../other/www",
            ),
            ("static_dir", "/etc"),
            ("static_dir", ""),
        ] {
            assert!(
                console_with(field, json!(bad)).is_err(),
                "{field} = {bad:?}"
            );
        }
        assert!(console_with(
            "static_dir",
            json!("/usr/share/luci-rs/apps/native-console/www/en")
        )
        .is_ok());
    }

    #[test]
    fn a_websocket_is_refused_without_a_key_or_rules() {
        use serde_json::json;
        assert!(console_with("ticket_key_path", Value::Null).is_err());
        assert!(console_with("ws_profiles", Value::Null).is_ok());
        assert!(console_with("ws_acl_groups", Value::Null).is_ok());
        for bad in [
            json!({ "x/y": { "acl": "a" } }),
            json!({ "x": { "acl": "" } }),
            json!({ "x": { "acl": "../a" } }),
            json!({ "x": {} }),
            (0..=MAX_WS_PROFILES)
                .map(|i| (format!("p{i}"), json!({ "acl": "a" })))
                .collect(),
        ] {
            assert!(console_with("ws_profiles", bad.clone()).is_err(), "{bad}");
        }
        assert!(console_with("ws_acl_groups", json!(["a b"])).is_err());
        let mut m: Value = serde_json::from_str(CONSOLE).expect("json");
        m["kind"]["ws_profiles"] = json!({});
        m["kind"]["ws_acl_groups"] = json!([]);
        assert!(PluginRegistry::parse_str("console.json", &m.to_string()).is_err());
    }

    #[test]
    fn a_static_dir_behind_a_link_is_refused() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("luci-rs-sdk-www-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let apps = base.join("apps");
        let own = apps.join("native-console");
        let elsewhere = base.join("elsewhere/www");
        fs::create_dir_all(own.join("www")).expect("mkdir");
        fs::create_dir_all(&elsewhere).expect("mkdir");
        let roots = PluginRoots {
            apps: apps.clone(),
            ..PluginRoots::default()
        };
        let www = own.join("www").display().to_string();
        let text = CONSOLE.replace("/usr/share/luci-rs/apps/native-console/www", &www);
        let parse = || PluginRegistry::parse_str_with_roots("console.json", &text, &roots);
        assert!(parse().is_ok());
        assert_eq!(
            resolve_static_dir(&apps, &www).expect("resolve"),
            fs::canonicalize(own.join("www")).expect("canon")
        );

        // The directory itself, then one on the way to it.
        fs::remove_dir(own.join("www")).expect("rmdir");
        symlink(&elsewhere, own.join("www")).expect("symlink");
        assert!(parse().is_err() && resolve_static_dir(&apps, &www).is_err());
        fs::remove_dir_all(&own).expect("rm");
        symlink(base.join("elsewhere"), &own).expect("symlink");
        assert!(parse().is_err() && resolve_static_dir(&apps, &www).is_err());
        // Not there yet: the manifest is good, but nothing is served.
        fs::remove_file(&own).expect("rm");
        assert!(parse().is_ok() && resolve_static_dir(&apps, &www).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    /// Checks the manifest of another package against this version:
    /// `LUCI_RS_PLUGIN_MANIFEST=<file> cargo test -p luci-rs-plugin-sdk -- --ignored`
    #[test]
    #[ignore = "needs LUCI_RS_PLUGIN_MANIFEST"]
    fn manifest_of_another_package() {
        let path = std::env::var("LUCI_RS_PLUGIN_MANIFEST").expect("LUCI_RS_PLUGIN_MANIFEST");
        PluginRegistry::parse_file(Path::new(&path)).expect("a valid manifest");
    }
}
