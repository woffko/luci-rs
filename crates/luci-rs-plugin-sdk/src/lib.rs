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
use std::path::{Path, PathBuf};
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
            match Self::parse_file(&path) {
                Ok(manifest) => {
                    reg.insert(manifest);
                }
                Err(e) => errors.push(e),
            }
        }
        (reg, errors)
    }

    pub fn parse_file(path: &Path) -> Result<PluginManifest, PluginError> {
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
        Self::parse_str(&path_str, &raw)
    }

    pub fn parse_str(source_name: &str, raw: &str) -> Result<PluginManifest, PluginError> {
        let manifest: PluginManifest =
            serde_json::from_str(raw).map_err(|source| PluginError::Json {
                path: source_name.to_owned(),
                source,
            })?;
        validate_manifest(&manifest)?;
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

fn validate_manifest(m: &PluginManifest) -> Result<(), PluginError> {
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
    if let PluginKind::Socket { ref socket_path } = m.kind {
        if !socket_path.starts_with(PLUGIN_SOCKET_ROOT)
            || socket_path.contains("..")
            || socket_path.contains('\0')
        {
            return Err(PluginError::Invalid {
                id: m.id.clone(),
                reason: format!("socket_path must reside under {PLUGIN_SOCKET_ROOT}"),
            });
        }
    }
    Ok(())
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
}
