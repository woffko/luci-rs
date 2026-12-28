//! Native Plugin SDK for `luci-rs` (`#![forbid(unsafe_code)]`).
//!
//! Supports two zero-bloat extension models:
//! 1. **Declarative JSON manifests** (`/usr/share/luci-rs/apps/<id>.json`): zero
//!    background daemons; describes KPI cards, status tables (backed by `ubus`),
//!    UCI forms, and confirmed actions rendered natively by Trusted App Shell.
//! 2. **External Unix-socket plugins** (`/var/run/luci-rs-plugins/<id>/plugin.sock`):
//!    structured JSON request/response in the body (never stuffed into HTTP headers).
//!
//! Both models participate in `MenuIndex` `replaces` so native screens can replace
//! legacy LuCI routes one-by-one without modifying installed `luci-app-*` packages.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use luci_rs_policy::menu::{MenuAction, MenuDepends, MenuEntry};
use luci_rs_policy::MenuIndex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_PLUGINS_DIR: &str = "/usr/share/luci-rs/apps";
pub const PLUGIN_SOCKET_ROOT: &str = "/var/run/luci-rs-plugins";
const MAX_MANIFEST_BYTES: u64 = 128 * 1024; // 128 KiB
const MAX_SECTIONS_PER_PLUGIN: usize = 32;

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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PluginKind {
    Declarative,
    Socket { socket_path: String },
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
}

/// Registry of all validated native plugins discovered on disk.
#[derive(Debug, Clone, Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, PluginManifest>,
}

impl PluginRegistry {
    /// Loads and validates every `*.json` manifest inside `dir`.
    pub fn load_dir(dir: &Path) -> (Self, Vec<PluginError>) {
        Self::load_dir_with_socket_root(dir, Path::new(PLUGIN_SOCKET_ROOT))
    }

    /// Like [`Self::load_dir`], with the directory that socket plugins must
    /// live in given explicitly.
    pub fn load_dir_with_socket_root(dir: &Path, socket_root: &Path) -> (Self, Vec<PluginError>) {
        let mut reg = Self::default();
        let mut errors = Vec::new();
        let Ok(rd) = fs::read_dir(dir) else {
            return (reg, errors);
        };
        let mut paths: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        paths.sort();

        for path in paths {
            match Self::parse_file_with_socket_root(&path, socket_root) {
                Ok(manifest) => {
                    reg.insert(manifest);
                }
                Err(e) => errors.push(e),
            }
        }
        (reg, errors)
    }

    pub fn parse_file(path: &Path) -> Result<PluginManifest, PluginError> {
        Self::parse_file_with_socket_root(path, Path::new(PLUGIN_SOCKET_ROOT))
    }

    pub fn parse_file_with_socket_root(
        path: &Path,
        socket_root: &Path,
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
        Self::parse_str_with_socket_root(&path_str, &raw, socket_root)
    }

    pub fn parse_str(source_name: &str, raw: &str) -> Result<PluginManifest, PluginError> {
        Self::parse_str_with_socket_root(source_name, raw, Path::new(PLUGIN_SOCKET_ROOT))
    }

    pub fn parse_str_with_socket_root(
        source_name: &str,
        raw: &str,
        socket_root: &Path,
    ) -> Result<PluginManifest, PluginError> {
        let manifest: PluginManifest =
            serde_json::from_str(raw).map_err(|source| PluginError::Json {
                path: source_name.to_owned(),
                source,
            })?;
        validate_manifest(&manifest, socket_root)?;
        Ok(manifest)
    }

    pub fn insert(&mut self, manifest: PluginManifest) {
        self.plugins.insert(manifest.id.clone(), manifest);
    }

    pub fn get(&self, id: &str) -> Option<&PluginManifest> {
        self.plugins.get(id)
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
                is_socket: matches!(p.kind, PluginKind::Socket { .. }),
            })
            .collect()
    }

    /// Registers every plugin's primary route and `replaces` entries into `MenuIndex`.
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
            for rep in &p.replaces {
                menu.register_replacement(rep, &p.id, &native_path);
            }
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

fn validate_manifest(m: &PluginManifest, socket_root: &Path) -> Result<(), PluginError> {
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
    if let PluginKind::Socket { ref socket_path } = m.kind {
        if !socket_path_is_under(socket_root, socket_path) {
            return Err(PluginError::Invalid {
                id: m.id.clone(),
                reason: format!("socket_path must reside under {}", socket_root.display()),
            });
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
    if socket_path.is_empty() || socket_path.contains('\0') {
        return false;
    }
    let path = Path::new(socket_path);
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

/// Resolves a manifest's `socket_path` for connecting.
///
/// Besides the lexical check, symbolic links are resolved and the result must
/// still be below the (resolved) socket root and must be a Unix socket. The
/// returned path is the resolved one; connect to it, not to the manifest text.
pub fn resolve_socket_path(root: &Path, socket_path: &str) -> Result<PathBuf, PluginError> {
    if !socket_path_is_under(root, socket_path) {
        return Err(PluginError::SocketPath(format!(
            "path is not below {}",
            root.display()
        )));
    }
    let io_err = |what: &str, e: std::io::Error| PluginError::SocketPath(format!("{what}: {e}"));
    let real_root = fs::canonicalize(root).map_err(|e| io_err("socket root unavailable", e))?;
    let real = fs::canonicalize(socket_path).map_err(|e| io_err("socket unavailable", e))?;
    if real == real_root || !real.starts_with(&real_root) {
        return Err(PluginError::SocketPath(
            "path resolves outside the plugin socket root".into(),
        ));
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
    fn socket_path_resolution_follows_links_and_requires_a_socket() {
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

        // Not a socket, missing, and outside the root.
        let plain = root.join("plain.sock");
        fs::write(&plain, b"x").expect("write");
        assert!(resolve_socket_path(&root, plain.to_str().expect("utf8")).is_err());
        let missing = root.join("missing.sock");
        assert!(resolve_socket_path(&root, missing.to_str().expect("utf8")).is_err());
        assert!(resolve_socket_path(&root, foreign.to_str().expect("utf8")).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
