//! OpenWrt `/usr/share/luci/menu.d/*.json` parser, navigation tree builder,
//! and `replaces` override resolution for native `luci-rs` modules.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use thiserror::Error;

const MAX_MENU_FILE_BYTES: u64 = 512 * 1024;

#[derive(Debug, Error)]
pub enum MenuError {
    #[error("menu file too large: {0}")]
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum MenuAction {
    View { path: String },
    FirstChild,
    Alias { path: String },
    Template { path: String },
    Call { module: String, function: String },
    Function { module: String, function: String },
    Native { plugin_id: String, path: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuDepends {
    pub acl: Vec<String>,
    pub uci: BTreeMap<String, Value>,
    /// OR-of-ANDs filesystem predicates from OpenWrt `menu.d` `depends.fs`.
    /// An empty outer vec means no filesystem constraint.
    pub fs: Vec<BTreeMap<String, String>>,
}

impl MenuDepends {
    /// Evaluates whether OpenWrt `depends.fs` predicates are satisfied on the
    /// local host filesystem (`executable`, `file`, `directory`, `absent`, `present`).
    pub fn fs_satisfied(&self) -> bool {
        fs_clauses_satisfied(&self.fs)
    }
}

/// Evaluates an OpenWrt `menu.d` `depends.fs` OR-of-ANDs predicate list against
/// the local filesystem.
pub fn fs_clauses_satisfied(clauses: &[BTreeMap<String, String>]) -> bool {
    if clauses.is_empty() {
        return true;
    }
    clauses.iter().any(|and_group| {
        and_group.iter().all(|(path, cond)| {
            let p = Path::new(path);
            let meta = fs::metadata(p);
            match cond.as_str() {
                "absent" => meta.is_err(),
                "present" | "readable" => meta.is_ok(),
                "file" => meta.is_ok_and(|m| m.is_file()),
                "directory" | "dir" => meta.is_ok_and(|m| m.is_dir()),
                "executable" => {
                    meta.is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                }
                _ => meta.is_ok(),
            }
        })
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuEntry {
    pub route: String,
    pub app_id: String,
    pub title: String,
    pub order: i32,
    pub action: Option<MenuAction>,
    pub depends: MenuDepends,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavNode {
    pub route: String,
    pub segment: String,
    pub app_id: String,
    pub title: String,
    pub order: i32,
    pub action: Option<MenuAction>,
    pub depends_acl: Vec<String>,
    pub children: Vec<NavNode>,
}

/// Complete menu index discovered from `/usr/share/luci/menu.d/*.json` plus
/// native module overrides (`replaces`).
#[derive(Debug, Clone, Default)]
pub struct MenuIndex {
    pub entries: BTreeMap<String, MenuEntry>,
    pub app_acls: BTreeMap<String, BTreeSet<String>>,
    pub replaced_routes: BTreeMap<String, (String, String)>, // route -> (plugin_id, native_path)
}

impl MenuIndex {
    pub fn load_dir(dir: &Path) -> (Self, Vec<MenuError>) {
        let mut idx = Self::default();
        let mut errors = Vec::new();
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(source) => {
                errors.push(MenuError::Io {
                    path: dir.display().to_string(),
                    source,
                });
                return (idx, errors);
            }
        };
        let mut paths = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "json") {
                paths.push(p);
            }
        }
        paths.sort();
        for path in paths {
            match Self::parse_file(&path) {
                Ok(entries) => {
                    for e in entries {
                        idx.insert(e);
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        (idx, errors)
    }

    pub fn parse_file(path: &Path) -> Result<Vec<MenuEntry>, MenuError> {
        let path_str = path.display().to_string();
        let meta = fs::metadata(path).map_err(|source| MenuError::Io {
            path: path_str.clone(),
            source,
        })?;
        if meta.len() > MAX_MENU_FILE_BYTES {
            return Err(MenuError::TooLarge(path_str));
        }
        let text = fs::read_to_string(path).map_err(|source| MenuError::Io {
            path: path_str.clone(),
            source,
        })?;
        let app_id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_owned();
        Self::parse_str(&app_id, &text).map_err(|source| MenuError::Json {
            path: path_str,
            source,
        })
    }

    pub fn parse_str(app_id: &str, json_text: &str) -> Result<Vec<MenuEntry>, serde_json::Error> {
        let raw: Value = serde_json::from_str(json_text)?;
        let Some(root) = raw.as_object() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(root.len());
        for (route, spec) in root {
            let Some(obj) = spec.as_object() else {
                continue;
            };
            let clean_route = route.trim_matches('/').to_owned();
            if clean_route.is_empty() || clean_route.contains("..") {
                continue;
            }
            let title = obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let order = obj
                .get("order")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok())
                .unwrap_or(100);
            let action = obj.get("action").and_then(parse_action);
            let depends = obj.get("depends").map(parse_depends).unwrap_or_default();

            out.push(MenuEntry {
                route: clean_route,
                app_id: app_id.to_owned(),
                title,
                order,
                action,
                depends,
            });
        }
        Ok(out)
    }

    pub fn insert(&mut self, entry: MenuEntry) {
        if !entry.depends.acl.is_empty() {
            self.app_acls
                .entry(entry.app_id.clone())
                .or_default()
                .extend(entry.depends.acl.iter().cloned());
        }
        self.entries.insert(entry.route.clone(), entry);
    }

    /// Registers a native `luci-rs` module overriding one or more legacy LuCI routes.
    pub fn register_replacement(&mut self, route: &str, plugin_id: &str, native_path: &str) {
        let clean = route.trim_matches('/').to_owned();
        self.replaced_routes
            .insert(clean, (plugin_id.to_owned(), native_path.to_owned()));
    }

    /// Automatically activates built-in native replacements for the two non-JS
    /// OpenWrt 25.12 legacy apps (`luci-app-commands` `.ut` dashboard and
    /// `luci-app-openvpn` Lua CBI), eliminating any need for Lua or `.ut` CGI.
    pub fn register_builtin_native_modules(&mut self, acls: &crate::AclSet) {
        if self.entries.contains_key("admin/system/commands/dashboard") {
            self.register_replacement(
                "admin/system/commands/dashboard",
                "builtin-commands",
                "commands",
            );
        }

        if acls.group("luci-app-openvpn").is_some()
            || self.entries.contains_key("admin/vpn/openvpn")
        {
            if !self.entries.contains_key("admin/vpn") {
                self.insert(MenuEntry {
                    route: "admin/vpn".into(),
                    app_id: "luci-rs-native".into(),
                    title: "VPN".into(),
                    order: 45,
                    action: Some(MenuAction::FirstChild),
                    depends: MenuDepends::default(),
                });
            }
            if !self.entries.contains_key("admin/vpn/openvpn") {
                self.insert(MenuEntry {
                    route: "admin/vpn/openvpn".into(),
                    app_id: "luci-app-openvpn".into(),
                    title: "OpenVPN".into(),
                    order: 10,
                    action: Some(MenuAction::Native {
                        plugin_id: "builtin-openvpn".into(),
                        path: "openvpn".into(),
                    }),
                    depends: MenuDepends {
                        acl: vec!["luci-app-openvpn".into()],
                        ..Default::default()
                    },
                });
            } else {
                self.register_replacement("admin/vpn/openvpn", "builtin-openvpn", "openvpn");
            }
        }
    }

    /// Looks up a route, applying native `replaces` shadowing if registered.
    pub fn resolve(&self, route: &str) -> Option<MenuEntry> {
        let clean = route.trim_matches('/');
        let mut entry = self.entries.get(clean)?.clone();
        if let Some((plugin_id, native_path)) = self.replaced_routes.get(clean) {
            entry.action = Some(MenuAction::Native {
                plugin_id: plugin_id.clone(),
                path: native_path.clone(),
            });
        }
        Some(entry)
    }

    /// Builds a sorted navigation tree under `root_prefix` (typically `"admin"`).
    pub fn build_tree(&self, root_prefix: &str) -> Vec<NavNode> {
        self.build_tree_excluding(root_prefix, &HashSet::new())
    }

    /// Builds a sorted navigation tree while excluding routes in `excluded_routes`
    /// (for example, routes whose `depends.fs` predicates are unsatisfied).
    pub fn build_tree_excluding(
        &self,
        root_prefix: &str,
        excluded_routes: &HashSet<String>,
    ) -> Vec<NavNode> {
        let prefix = root_prefix.trim_matches('/');
        let mut direct: Vec<&MenuEntry> = Vec::new();
        for entry in self.entries.values() {
            if excluded_routes.contains(&entry.route) {
                continue;
            }
            if let Some(rest) = entry.route.strip_prefix(prefix) {
                if let Some(rel) = rest.strip_prefix('/') {
                    if !rel.is_empty() && !rel.contains('/') {
                        direct.push(entry);
                    }
                }
            }
        }
        direct.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.title.cmp(&b.title)));
        direct
            .into_iter()
            .map(|e| self.build_subtree(e, excluded_routes))
            .collect()
    }

    /// Returns all routes that declare non-empty `depends.fs` predicates.
    pub fn fs_constrained_routes(&self) -> Vec<(String, Vec<BTreeMap<String, String>>)> {
        self.entries
            .values()
            .filter(|e| !e.depends.fs.is_empty())
            .map(|e| (e.route.clone(), e.depends.fs.clone()))
            .collect()
    }

    fn build_subtree(&self, entry: &MenuEntry, excluded_routes: &HashSet<String>) -> NavNode {
        let mut children_entries: Vec<&MenuEntry> = self
            .entries
            .values()
            .filter(|other| {
                !excluded_routes.contains(&other.route)
                    && other
                        .route
                        .strip_prefix(&entry.route)
                        .and_then(|r| r.strip_prefix('/'))
                        .is_some_and(|rel| !rel.is_empty() && !rel.contains('/'))
            })
            .collect();
        children_entries.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.title.cmp(&b.title)));

        let action = if let Some((plugin_id, native_path)) = self.replaced_routes.get(&entry.route)
        {
            Some(MenuAction::Native {
                plugin_id: plugin_id.clone(),
                path: native_path.clone(),
            })
        } else {
            entry.action.clone()
        };

        let segment = entry
            .route
            .rsplit('/')
            .next()
            .unwrap_or(&entry.route)
            .to_owned();

        NavNode {
            route: entry.route.clone(),
            segment,
            app_id: entry.app_id.clone(),
            title: entry.title.clone(),
            order: entry.order,
            action,
            depends_acl: entry.depends.acl.clone(),
            children: children_entries
                .into_iter()
                .map(|c| self.build_subtree(c, excluded_routes))
                .collect(),
        }
    }
}

fn parse_action(v: &Value) -> Option<MenuAction> {
    let obj = v.as_object()?;
    let kind = obj.get("type")?.as_str()?;
    match kind {
        "view" => Some(MenuAction::View {
            path: obj.get("path")?.as_str()?.to_owned(),
        }),
        "firstchild" => Some(MenuAction::FirstChild),
        "alias" => Some(MenuAction::Alias {
            path: obj.get("path")?.as_str()?.to_owned(),
        }),
        "template" => Some(MenuAction::Template {
            path: obj.get("path")?.as_str()?.to_owned(),
        }),
        "call" => Some(MenuAction::Call {
            module: obj
                .get("module")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            function: obj
                .get("function")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        }),
        "function" => Some(MenuAction::Function {
            module: obj
                .get("module")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            function: obj
                .get("function")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        }),
        _ => None,
    }
}

fn parse_depends(v: &Value) -> MenuDepends {
    let mut deps = MenuDepends::default();
    let Some(obj) = v.as_object() else {
        return deps;
    };
    if let Some(arr) = obj.get("acl").and_then(Value::as_array) {
        deps.acl = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
    }
    if let Some(uci) = obj.get("uci").and_then(Value::as_object) {
        for (k, val) in uci {
            deps.uci.insert(k.clone(), val.clone());
        }
    }
    if let Some(fs_val) = obj.get("fs") {
        if let Some(fs_map) = fs_val.as_object() {
            let mut clause = BTreeMap::new();
            for (k, val) in fs_map {
                if let Some(s) = val.as_str() {
                    clause.insert(k.clone(), s.to_owned());
                }
            }
            if !clause.is_empty() {
                deps.fs.push(clause);
            }
        } else if let Some(fs_arr) = fs_val.as_array() {
            for item in fs_arr {
                if let Some(fs_map) = item.as_object() {
                    let mut clause = BTreeMap::new();
                    for (k, val) in fs_map {
                        if let Some(s) = val.as_str() {
                            clause.insert(k.clone(), s.to_owned());
                        }
                    }
                    if !clause.is_empty() {
                        deps.fs.push(clause);
                    }
                }
            }
        }
    }
    deps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_sorted_tree_and_applies_native_replaces() {
        let raw = r#"{
            "admin/services": { "title": "Services", "order": 40, "action": { "type": "firstchild" } },
            "admin/services/kea": {
                "title": "Kea DHCP",
                "order": 20,
                "action": { "type": "view", "path": "kea/overview" },
                "depends": { "acl": ["luci-app-kea"] }
            },
            "admin/services/avahi": {
                "title": "Avahi",
                "order": 10,
                "action": { "type": "view", "path": "avahi/overview" },
                "depends": { "acl": ["luci-app-avahi"] }
            }
        }"#;
        let mut idx = MenuIndex::default();
        for e in MenuIndex::parse_str("test", raw).expect("parse") {
            idx.insert(e);
        }
        idx.register_replacement("admin/services/kea", "native-kea", "/");

        let tree = idx.build_tree("admin");
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].children.len(), 2);
        // Sorted by order: avahi (10) before kea (20)
        assert_eq!(tree[0].children[0].segment, "avahi");
        assert_eq!(tree[0].children[1].segment, "kea");
        assert_eq!(
            tree[0].children[1].action,
            Some(MenuAction::Native {
                plugin_id: "native-kea".into(),
                path: "/".into()
            })
        );
    }

    #[test]
    fn parses_object_and_array_depends_fs_clauses() {
        let raw = r#"{
            "admin/status/nftables": {
                "title": "Firewall",
                "action": { "type": "view", "path": "status/nftables" },
                "depends": { "fs": { "/usr/sbin/nft": "executable" } }
            },
            "admin/status/iptables": {
                "title": "Firewall",
                "action": { "type": "view", "path": "status/iptables" },
                "depends": {
                    "fs": [
                        { "/usr/sbin/nft": "absent", "/usr/sbin/iptables": "executable" },
                        { "/usr/sbin/nft": "absent", "/usr/sbin/ip6tables": "executable" }
                    ]
                }
            }
        }"#;
        let entries = MenuIndex::parse_str("luci-mod-status", raw).expect("parse");
        let nft = entries
            .iter()
            .find(|e| e.route == "admin/status/nftables")
            .expect("nft");
        assert_eq!(nft.depends.fs.len(), 1);
        assert_eq!(
            nft.depends.fs[0].get("/usr/sbin/nft").map(String::as_str),
            Some("executable")
        );

        let ipt = entries
            .iter()
            .find(|e| e.route == "admin/status/iptables")
            .expect("ipt");
        assert_eq!(ipt.depends.fs.len(), 2);
        assert!(!fs_clauses_satisfied(&[BTreeMap::from([(
            "/nonexistent-luci-rs-binary".to_owned(),
            "executable".to_owned(),
        )])]));
        assert!(fs_clauses_satisfied(&[BTreeMap::from([(
            "/nonexistent-luci-rs-binary".to_owned(),
            "absent".to_owned(),
        )])]));
    }
}
