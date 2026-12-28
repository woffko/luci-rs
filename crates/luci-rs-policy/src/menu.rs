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
    /// OR-of-ANDs UCI predicates from OpenWrt `menu.d` `depends.uci` (an object
    /// is one alternative, an array lists several). Empty means no constraint.
    pub uci: Vec<BTreeMap<String, Value>>,
    /// OR-of-ANDs filesystem predicates from OpenWrt `menu.d` `depends.fs`.
    /// An empty outer vec means no filesystem constraint.
    pub fs: Vec<BTreeMap<String, String>>,
}

impl MenuDepends {
    /// Evaluates whether OpenWrt `depends.fs` predicates are satisfied on the
    /// local host filesystem (`executable`, `file`, `directory`, `absent`).
    pub fn fs_satisfied(&self) -> bool {
        fs_clauses_satisfied(&self.fs)
    }

    /// Names of all UCI configs referenced by `depends.uci`.
    pub fn uci_configs(&self) -> impl Iterator<Item = &str> {
        self.uci
            .iter()
            .flat_map(|alt| alt.keys().map(String::as_str))
    }
}

/// Evaluates an OpenWrt `menu.d` `depends.fs` OR-of-ANDs predicate list against
/// the local filesystem with the semantics of LuCI's `check_fs_depends()`:
/// `directory` needs a non-empty directory, `executable` a regular file with
/// the owner execute bit, `file` a regular file, `absent` a missing path;
/// other kinds are ignored.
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
                "file" => meta.is_ok_and(|m| m.is_file()),
                "directory" => fs::read_dir(p).is_ok_and(|mut rd| rd.next().is_some()),
                "executable" => {
                    meta.is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o100) != 0)
                }
                _ => true,
            }
        })
    })
}

/// Evaluates `depends.uci` with the semantics of LuCI's `check_uci_depends()`.
///
/// `sections_of(config)` returns the sections of a UCI config in the shape of
/// rpcd's `uci get` reply (`{ "<name>": { ".type": "...", "<option>": ... } }`),
/// or `None` when the config does not exist.
pub fn uci_alternatives_satisfied<'a, F>(
    alternatives: &[BTreeMap<String, Value>],
    sections_of: F,
) -> bool
where
    F: Fn(&str) -> Option<&'a serde_json::Map<String, Value>>,
{
    if alternatives.is_empty() {
        return true;
    }
    alternatives.iter().any(|alt| {
        alt.iter().all(|(config, spec)| {
            let sections = sections_of(config);
            match spec {
                Value::Bool(true) => sections.is_some_and(|s| !s.is_empty()),
                // As in stock LuCI (`check_uci_depends` of dispatcher.uc):
                // `false` for a config asks for nothing, and `false` for a
                // section asks only that the section exists.
                Value::Object(wanted) => wanted.iter().all(|(section, opts)| {
                    let Some(sections) = sections else {
                        return false;
                    };
                    if let Some(stype) = section.strip_prefix('@') {
                        sections.values().any(|s| {
                            s.get(".type").and_then(Value::as_str) == Some(stype)
                                && uci_section_matches(s, opts)
                        })
                    } else {
                        sections
                            .get(section)
                            .is_some_and(|s| uci_section_matches(s, opts))
                    }
                }),
                _ => true,
            }
        })
    })
}

fn uci_section_matches(section: &Value, opts: &Value) -> bool {
    let Some(sec) = section.as_object() else {
        return false;
    };
    match opts {
        Value::String(stype) => sec.get(".type").and_then(Value::as_str) == Some(stype),
        Value::Bool(true) => sec.keys().any(|k| !k.starts_with('.')),
        Value::Object(wanted) => wanted.iter().all(|(option, value)| match sec.get(option) {
            Some(Value::Array(list)) => {
                if matches!(value, Value::Bool(false)) {
                    list.is_empty()
                } else {
                    list.iter().any(|item| uci_value_eq(item, value))
                }
            }
            Some(found) => matches!(value, Value::Bool(true)) || uci_value_eq(found, value),
            None => matches!(value, Value::Bool(false)),
        }),
        _ => true,
    }
}

fn uci_value_eq(found: &Value, wanted: &Value) -> bool {
    match (found, wanted) {
        (Value::String(a), Value::String(b)) => a == b,
        (Value::String(a), Value::Number(b)) => *a == b.to_string(),
        (Value::String(a), Value::Bool(b)) => {
            let is_truthy = matches!(a.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            is_truthy == *b
        }
        (a, b) => a == b,
    }
}

/// Evaluates `depends.acl` with the semantics of LuCI's `check_acl_depends()`:
/// every listed group must be granted to the session (read or write).
/// `granted` is the `access-group` object of the rpcd session ACLs.
pub fn acl_groups_satisfied(required: &[String], granted: &serde_json::Map<String, Value>) -> bool {
    required.iter().all(|group| {
        granted
            .get(group)
            .and_then(Value::as_array)
            .is_some_and(|perms| {
                perms
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|p| p == "read" || p == "write")
            })
    })
}

/// Order LuCI's menu code assumes for entries without an explicit `order`.
pub const DEFAULT_MENU_ORDER: i32 = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuEntry {
    pub route: String,
    pub app_id: String,
    pub title: String,
    pub order: i32,
    pub action: Option<MenuAction>,
    pub depends: MenuDepends,
    /// `firstchild_ineligible` of the menu spec: never chosen as the target of
    /// a parent `firstchild` action.
    #[serde(default)]
    pub firstchild_ineligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavNode {
    pub route: String,
    pub segment: String,
    pub app_id: String,
    pub title: String,
    pub order: i32,
    pub action: Option<MenuAction>,
    /// Route the UI opens for this node: the node itself when it is a view or
    /// a native module, otherwise the page its `firstchild` or `alias` action
    /// leads to. `None` when nothing renderable is behind the node.
    #[serde(default)]
    pub target: Option<String>,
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
    /// Pages another page has taken the place of: route -> the route they now
    /// lead to. No menu lists them; a link to one still finds its way.
    pub superseded_routes: BTreeMap<String, String>,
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
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .and_then(|v| i32::try_from(v).ok())
                .unwrap_or(DEFAULT_MENU_ORDER);
            let action = obj.get("action").and_then(parse_action);
            let depends = obj.get("depends").map(parse_depends).unwrap_or_default();

            out.push(MenuEntry {
                route: clean_route,
                app_id: app_id.to_owned(),
                title,
                order,
                action,
                depends,
                firstchild_ineligible: obj
                    .get("firstchild_ineligible")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
        Ok(out)
    }

    /// Adds a menu spec. When several `menu.d` files describe the same route,
    /// a later spec overrides only the keys it defines, as LuCI's
    /// `build_pagetree()` does; the entry stays bound to the app that
    /// supplies its action.
    pub fn insert(&mut self, mut entry: MenuEntry) {
        if !entry.depends.acl.is_empty() {
            self.app_acls
                .entry(entry.app_id.clone())
                .or_default()
                .extend(entry.depends.acl.iter().cloned());
        }
        if let Some(prev) = self.entries.get(&entry.route) {
            if entry.title.is_empty() {
                entry.title.clone_from(&prev.title);
            }
            if entry.order == DEFAULT_MENU_ORDER {
                entry.order = prev.order;
            }
            if entry.action.is_none() {
                entry.action.clone_from(&prev.action);
                entry.app_id.clone_from(&prev.app_id);
            }
            if entry.depends.acl.is_empty() {
                entry.depends.acl = prev.depends.acl.clone();
            }
            if entry.depends.uci.is_empty() {
                entry.depends.uci = prev.depends.uci.clone();
            }
            if entry.depends.fs.is_empty() {
                entry.depends.fs = prev.depends.fs.clone();
            }
            entry.firstchild_ineligible |= prev.firstchild_ineligible;
        }
        self.entries.insert(entry.route.clone(), entry);
    }

    /// Registers a native `luci-rs` module overriding one or more legacy LuCI routes.
    pub fn register_replacement(&mut self, route: &str, plugin_id: &str, native_path: &str) {
        let clean = route.trim_matches('/').to_owned();
        self.replaced_routes
            .insert(clean, (plugin_id.to_owned(), native_path.to_owned()));
    }

    /// Takes the entry `route` and the pages below it out of the menu; links to
    /// them lead to `target`. Returns `false` and changes nothing when there is
    /// no such entry, when no menu shows `target` or it leads into `route`
    /// itself, and when another package has a page below `route`, which nobody
    /// would find any more.
    pub fn supersede(&mut self, route: &str, target: &str) -> bool {
        let route = route.trim_matches('/');
        let target = target.trim_matches('/');
        let Some(app_id) = self.entries.get(route).map(|e| e.app_id.as_str()) else {
            return false;
        };
        if is_within(target, route) || self.leads_into(target, route) || !self.is_shown(target) {
            return false;
        }
        let mut pages = Vec::new();
        for entry in self.entries.values() {
            if is_within(&entry.route, route) {
                if entry.app_id != app_id {
                    return false;
                }
                pages.push(entry.route.clone());
            }
        }
        for page in pages {
            self.superseded_routes.insert(page, target.to_owned());
        }
        true
    }

    /// `true` when another page has taken the place of `page` and links to it
    /// lead to `route` or a page below it, directly or through other pages.
    pub fn leads_into(&self, page: &str, route: &str) -> bool {
        // `supersede` lets no circle arise, so this ends.
        std::iter::successors(self.superseded_routes.get(page), |next| {
            self.superseded_routes.get(*next)
        })
        .any(|next| is_within(next, route))
    }

    /// `true` when the menu shows the page that a link to `route` opens: it and
    /// the sections above it are there and have titles.
    fn is_shown(&self, route: &str) -> bool {
        let mut page = route;
        while let Some(next) = self.superseded_routes.get(page) {
            page = next;
        }
        let sections = std::iter::successors(Some(page), |r| {
            r.rsplit_once('/')
                .map(|(parent, _)| parent)
                .filter(|parent| parent.contains('/'))
        });
        sections
            .into_iter()
            .all(|r| self.entries.get(r).is_some_and(|e| self.is_listed(e)))
    }

    /// Automatically activates built-in native replacements for non-JS legacy
    /// apps (`luci-app-commands` `.ut` dashboard, `luci-app-openvpn` Lua CBI),
    /// registers the native `Services -> Web Server (luci-rs)` settings page,
    /// and replaces `Services -> uHTTPd` with a clear notice pointing operators
    /// to `luci-rs` settings. `luci-app-ttyd` gets a notice as well.
    pub fn register_builtin_native_modules(&mut self, acls: &crate::AclSet) {
        if self.entries.contains_key("admin/system/commands/dashboard") {
            self.register_replacement(
                "admin/system/commands/dashboard",
                "builtin-commands",
                "commands",
            );
        }

        // Register native `Services -> Web Server (luci-rs)` when the luci-rs
        // ACL group is installed or a Services menu section already exists.
        let has_luci_rs_acl = acls.group("luci-rs-admin").is_some();
        if has_luci_rs_acl || self.entries.contains_key("admin/services") {
            if !self.entries.contains_key("admin/services") {
                self.insert(MenuEntry {
                    route: "admin/services".into(),
                    app_id: "luci-rs-native".into(),
                    title: "Services".into(),
                    order: 40,
                    action: Some(MenuAction::FirstChild),
                    depends: MenuDepends::default(),
                    firstchild_ineligible: false,
                });
            }
            if !self.entries.contains_key("admin/services/luci-rs") {
                self.insert(MenuEntry {
                    route: "admin/services/luci-rs".into(),
                    app_id: "luci-rs-admin".into(),
                    title: "Web Server (luci-rs)".into(), // i18n
                    order: 5,
                    action: Some(MenuAction::Native {
                        plugin_id: "builtin-luci-rs".into(),
                        path: "luci-rs".into(),
                    }),
                    depends: MenuDepends {
                        acl: if has_luci_rs_acl {
                            vec!["luci-rs-admin".into()]
                        } else {
                            Vec::new()
                        },
                        ..Default::default()
                    },
                    firstchild_ineligible: false,
                });
            }
        }

        // Replace `Services -> uHTTPd` with an explicit notice so operators do
        // not mistakenly edit legacy uHTTPd settings expecting them to apply to
        // luci-rs (while still offering a link to legacy uHTTPd in coexistence).
        if self.entries.contains_key("admin/services/uhttpd") {
            self.register_replacement(
                "admin/services/uhttpd",
                "builtin-uhttpd-notice",
                "uhttpd-notice",
            );
        }

        // `luci-app-ttyd` shows a terminal that listens on a port of its own,
        // without the sign-in, the rights and the encryption of luci-rs. A
        // notice stands in for its pages, until a plugin that `replaces` them
        // takes them out of the menu altogether.
        if let Some(ttyd) = self.entries.get(TTYD_ROUTE) {
            let tabs: Vec<String> = self
                .entries
                .values()
                .filter(|e| e.route != TTYD_ROUTE && is_within(&e.route, TTYD_ROUTE))
                .filter(|e| e.app_id == ttyd.app_id)
                .map(|e| e.route.clone())
                .collect();
            self.register_replacement(TTYD_ROUTE, "builtin-ttyd-notice", "ttyd-notice");
            for tab in tabs {
                self.supersede(&tab, TTYD_ROUTE);
            }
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
                    firstchild_ineligible: false,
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
                    firstchild_ineligible: false,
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

    /// `true` when the menu entry `route` belongs to `app_id` and opens the
    /// LuCI view `view`. Asks the entry itself, not the native module that may
    /// replace it: the uHTTPd notice opens the page it stands in for.
    pub fn is_app_view(&self, app_id: &str, route: &str, view: &str) -> bool {
        self.entries.get(route.trim_matches('/')).is_some_and(|e| {
            e.app_id == app_id
                && matches!(&e.action, Some(MenuAction::View { path }) if path == view)
        })
    }

    /// Builds a sorted navigation tree under `root_prefix` (typically `"admin"`).
    pub fn build_tree(&self, root_prefix: &str) -> Vec<NavNode> {
        self.build_tree_excluding(root_prefix, &HashSet::new())
    }

    /// Builds a sorted navigation tree while excluding routes in `excluded_routes`
    /// (routes whose `depends` are not satisfied, together with their subtrees).
    ///
    /// The tree follows LuCI's menu code: entries are ordered by `order`, then
    /// by path segment; only titled entries are listed; every node carries the
    /// route its action leads to (`target`).
    pub fn build_tree_excluding(
        &self,
        root_prefix: &str,
        excluded_routes: &HashSet<String>,
    ) -> Vec<NavNode> {
        let prefix = root_prefix.trim_matches('/');
        self.sorted_children(prefix, excluded_routes)
            .into_iter()
            .filter(|e| self.is_listed(e) || self.is_hidden_page(e))
            .map(|e| self.build_subtree(e, excluded_routes))
            .collect()
    }

    /// Returns the `depends` of every menu entry that declares any.
    pub fn depends_by_route(&self) -> BTreeMap<String, MenuDepends> {
        self.entries
            .values()
            .filter(|e| e.depends != MenuDepends::default())
            .map(|e| (e.route.clone(), e.depends.clone()))
            .collect()
    }

    /// Direct children of `parent`, not excluded, in LuCI menu order.
    fn sorted_children(&self, parent: &str, excluded_routes: &HashSet<String>) -> Vec<&MenuEntry> {
        let mut children: Vec<&MenuEntry> = self
            .entries
            .values()
            .filter(|other| {
                !excluded_routes.contains(&other.route)
                    && other
                        .route
                        .strip_prefix(parent)
                        .and_then(|r| r.strip_prefix('/'))
                        .is_some_and(|rel| !rel.is_empty() && !rel.contains('/'))
            })
            .collect();
        children.sort_by(|a, b| {
            a.order
                .cmp(&b.order)
                .then_with(|| last_segment(&a.route).cmp(last_segment(&b.route)))
        });
        children
    }

    /// An entry the menu shows: it has a title and no other page has taken its
    /// place.
    fn is_listed(&self, entry: &MenuEntry) -> bool {
        !entry.title.is_empty() && !self.superseded_routes.contains_key(&entry.route)
    }

    fn effective_action(&self, entry: &MenuEntry) -> Option<MenuAction> {
        if let Some(target) = self.superseded_routes.get(&entry.route) {
            Some(MenuAction::Alias {
                path: target.clone(),
            })
        } else if let Some((plugin_id, native_path)) = self.replaced_routes.get(&entry.route) {
            Some(MenuAction::Native {
                plugin_id: plugin_id.clone(),
                path: native_path.clone(),
            })
        } else {
            entry.action.clone()
        }
    }

    /// Resolves the page a menu entry leads to, following `firstchild` and
    /// `alias` actions like LuCI's dispatcher. `None` when the entry (or the
    /// chain behind it) ends in nothing luci-rs can render.
    pub fn resolve_target(&self, route: &str, excluded_routes: &HashSet<String>) -> Option<String> {
        self.resolve_target_depth(route.trim_matches('/'), excluded_routes, 0)
    }

    fn resolve_target_depth(
        &self,
        route: &str,
        excluded_routes: &HashSet<String>,
        depth: usize,
    ) -> Option<String> {
        if depth > 8 || excluded_routes.contains(route) {
            return None;
        }
        let entry = self.entries.get(route)?;
        match self.effective_action(entry)? {
            MenuAction::View { .. } | MenuAction::Native { .. } => Some(entry.route.clone()),
            MenuAction::Alias { path } => {
                self.resolve_target_depth(path.trim_matches('/'), excluded_routes, depth + 1)
            }
            MenuAction::FirstChild => self
                .sorted_children(route, excluded_routes)
                .into_iter()
                .filter(|c| self.is_listed(c) && !c.firstchild_ineligible)
                .find_map(|c| self.resolve_target_depth(&c.route, excluded_routes, depth + 1)),
            MenuAction::Template { .. } | MenuAction::Call { .. } | MenuAction::Function { .. } => {
                None
            }
        }
    }

    fn build_subtree(&self, entry: &MenuEntry, excluded_routes: &HashSet<String>) -> NavNode {
        NavNode {
            route: entry.route.clone(),
            segment: last_segment(&entry.route).to_owned(),
            app_id: entry.app_id.clone(),
            title: if self.is_listed(entry) {
                entry.title.clone()
            } else {
                String::new()
            },
            order: entry.order,
            action: self.effective_action(entry),
            target: self.resolve_target(&entry.route, excluded_routes),
            depends_acl: entry.depends.acl.clone(),
            children: self
                .sorted_children(&entry.route, excluded_routes)
                .into_iter()
                .filter(|c| self.is_listed(c) || self.is_hidden_page(c))
                .map(|c| self.build_subtree(c, excluded_routes))
                .collect(),
        }
    }

    /// An entry no menu lists (it has no title, or another page has taken its
    /// place) that still is a page: other pages link to it, usually with an
    /// argument after its route
    /// (`admin/services/unbound/zone-details/<section>`). The client needs to
    /// know it to follow such a link. It carries an empty title.
    fn is_hidden_page(&self, entry: &MenuEntry) -> bool {
        !self.is_listed(entry)
            && matches!(
                self.effective_action(entry),
                Some(MenuAction::View { .. } | MenuAction::Alias { .. })
            )
    }
}

/// The menu entry of `luci-app-ttyd`; its two tabs are below it.
const TTYD_ROUTE: &str = "admin/services/ttyd";

/// `true` for `base` itself and every route below it.
fn is_within(route: &str, base: &str) -> bool {
    route
        .strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn last_segment(route: &str) -> &str {
    route.rsplit('/').next().unwrap_or(route)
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
    match obj.get("uci") {
        Some(Value::Object(uci)) => {
            deps.uci
                .push(uci.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        }
        Some(Value::Array(alternatives)) => {
            for alt in alternatives.iter().filter_map(Value::as_object) {
                deps.uci
                    .push(alt.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
            }
        }
        _ => {}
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
    #[test]
    fn tree_follows_luci_menu_semantics() {
        let raw = r#"{
            "admin/status": { "title": "Status", "order": 10, "action": { "type": "firstchild" } },
            "admin/status/overview": { "title": "Overview", "order": 1,
                "action": { "type": "template", "path": "admin_status/index" } },
            "admin/status/routes": { "title": "Routing", "order": 2,
                "action": { "type": "view", "path": "status/routes" } },
            "admin/status/realtime": { "title": "Realtime Graphs", "order": 7,
                "action": { "type": "alias", "path": "admin/status/realtime/load" } },
            "admin/status/realtime/load": { "title": "Load", "order": 1,
                "action": { "type": "view", "path": "status/load" } },
            "admin/status/realtime/wireless": { "title": "Wireless", "order": 3,
                "action": { "type": "view", "path": "status/wireless" },
                "depends": { "uci": { "wireless": { "@wifi-device": true } } } },
            "admin/status/realtime/bandwidth": { "title": "Bandwidth", "order": 2,
                "action": { "type": "view", "path": "status/bandwidth" } },
            "admin/status/hidden": { "action": { "type": "view", "path": "status/hidden" } },
            "admin/status/hidden/*": { "action": { "type": "function", "module": "x" } },
            "admin/status/nopage": { "action": { "type": "firstchild" } },
            "admin/status/zz": { "title": "Unordered Z", "action": { "type": "view", "path": "z" } },
            "admin/status/aa": { "title": "Unordered A", "action": { "type": "view", "path": "a" } }
        }"#;
        let mut idx = MenuIndex::default();
        for e in MenuIndex::parse_str("luci-mod-status", raw).expect("parse") {
            idx.insert(e);
        }
        let excluded: HashSet<String> = ["admin/status/realtime/wireless".to_owned()].into();
        let tree = idx.build_tree_excluding("admin", &excluded);
        assert_eq!(tree.len(), 1);
        let status = &tree[0];
        // The section opens its first renderable child: the template page is skipped.
        assert_eq!(status.target.as_deref(), Some("admin/status/routes"));
        let titles: Vec<&str> = status.children.iter().map(|c| c.title.as_str()).collect();
        // Entries without `order` sort last, by segment. The untitled page is
        // carried without a title, so no menu lists it, and a link can open it.
        assert_eq!(
            titles,
            [
                "Overview",
                "Routing",
                "Realtime Graphs",
                "Unordered A",
                "",
                "Unordered Z"
            ]
        );
        let hidden = &status.children[4];
        assert_eq!(hidden.route, "admin/status/hidden");
        assert_eq!(hidden.target.as_deref(), Some("admin/status/hidden"));
        assert_eq!(status.children[0].target, None);
        let realtime = &status.children[2];
        assert_eq!(
            realtime.target.as_deref(),
            Some("admin/status/realtime/load")
        );
        let tabs: Vec<&str> = realtime.children.iter().map(|c| c.title.as_str()).collect();
        assert_eq!(tabs, ["Load", "Bandwidth"]);
    }

    #[test]
    fn order_zero_is_an_order_and_sorts_first() {
        // LuCI sorts by `order ?? 1000`: an explicit 0 is the first entry and
        // the page a `firstchild` parent opens.
        let raw = r#"{
            "admin/services/app": { "title": "App", "order": 30, "action": { "type": "firstchild" } },
            "admin/services/app/incidents": { "title": "Incidents", "order": 10,
                "action": { "type": "view", "path": "app/incidents" } },
            "admin/services/app/overview": { "title": "Overview", "order": 0,
                "action": { "type": "view", "path": "app/overview" } },
            "admin/services/app/zlast": { "title": "No Order",
                "action": { "type": "view", "path": "app/zlast" } }
        }"#;
        let mut idx = MenuIndex::default();
        for e in MenuIndex::parse_str("luci-app-example", raw).expect("parse") {
            idx.insert(e);
        }
        let tree = idx.build_tree_excluding("admin/services", &HashSet::new());
        assert_eq!(tree.len(), 1);
        let app = &tree[0];
        let titles: Vec<&str> = app.children.iter().map(|c| c.title.as_str()).collect();
        assert_eq!(titles, ["Overview", "Incidents", "No Order"]);
        assert_eq!(app.target.as_deref(), Some("admin/services/app/overview"));
    }

    /// `luci-app-ttyd` and a terminal of its own as their packages ship them.
    fn terminals(with_other: bool) -> MenuIndex {
        let mut idx = MenuIndex::default();
        let ttyd = r#"{
            "admin/services": { "title": "Services", "action": { "type": "firstchild" } },
            "admin/services/ttyd": {
                "title": "Terminal",
                "action": { "type": "firstchild" },
                "depends": { "acl": ["luci-app-ttyd"] }
            },
            "admin/services/ttyd/ttyd": {
                "title": "Terminal", "order": 1,
                "action": { "type": "view", "path": "ttyd/term" }
            },
            "admin/services/ttyd/config": {
                "title": "Config", "order": 2,
                "action": { "type": "view", "path": "ttyd/config" }
            }
        }"#;
        let other = r#"{
            "admin/services/other": {
                "title": "Other",
                "action": { "type": "view", "path": "other/console" },
                "depends": { "acl": ["other"] }
            }
        }"#;
        for e in MenuIndex::parse_str("luci-app-ttyd", ttyd).expect("ttyd") {
            idx.insert(e);
        }
        if with_other {
            for e in MenuIndex::parse_str("other", other).expect("other") {
                idx.insert(e);
            }
        }
        idx
    }

    const TTYD_PAGES: [&str; 3] = [
        "admin/services/ttyd",
        "admin/services/ttyd/ttyd",
        "admin/services/ttyd/config",
    ];

    #[test]
    fn a_notice_stands_in_for_ttyd_and_its_tabs() {
        let mut idx = terminals(false);
        idx.register_builtin_native_modules(&crate::AclSet::default());
        let tree = idx.build_tree("admin");
        let ttyd = tree[0]
            .children
            .iter()
            .find(|n| n.route == TTYD_ROUTE)
            .expect("ttyd");
        assert_eq!(ttyd.title, "Terminal");
        assert!(
            matches!(&ttyd.action, Some(MenuAction::Native { path, .. }) if path == "ttyd-notice")
        );
        assert_eq!(ttyd.depends_acl, ["luci-app-ttyd"]);
        assert!(!ttyd.children.is_empty());
        assert!(ttyd.children.iter().all(|c| c.title.is_empty()));
        for route in TTYD_PAGES {
            assert_eq!(
                idx.resolve_target(route, &HashSet::new()).as_deref(),
                Some(TTYD_ROUTE)
            );
        }
        // The notice opens the settings behind it.
        assert!(idx.is_app_view("luci-app-ttyd", TTYD_PAGES[2], "ttyd/config"));
    }

    #[test]
    fn a_superseded_entry_leaves_the_menu_and_its_links_work() {
        let mut idx = terminals(true);
        idx.register_builtin_native_modules(&crate::AclSet::default());
        assert!(idx.supersede("/admin/services/ttyd/", "admin/services/other"));
        let tree = idx.build_tree("admin");
        let listed: Vec<&str> = tree[0]
            .children
            .iter()
            .filter(|n| !n.title.is_empty())
            .map(|n| n.route.as_str())
            .collect();
        assert!(listed.contains(&"admin/services/other"), "{listed:?}");
        assert!(!listed.contains(&TTYD_ROUTE), "{listed:?}");
        for route in TTYD_PAGES {
            assert_eq!(
                idx.resolve_target(route, &HashSet::new()).as_deref(),
                Some("admin/services/other")
            );
        }
        // Whoever may not open the new page is not led to it.
        let denied = HashSet::from(["admin/services/other".to_owned()]);
        assert_eq!(idx.resolve_target(TTYD_ROUTE, &denied), None);
        // A section does not open the page that left the menu.
        let mut only = terminals(true);
        assert!(only.supersede("admin/services/ttyd", "admin/services/other"));
        assert_eq!(
            only.resolve_target("admin/services", &denied),
            None,
            "nothing listed is left"
        );
    }

    /// `luci-app-statistics` has a section of its own at the first level.
    #[test]
    fn links_to_a_superseded_section_work() {
        let mut idx = terminals(true);
        let section = r#"{
            "admin/statistics": { "title": "Statistics", "action": { "type": "firstchild" } },
            "admin/statistics/graphs": {
                "title": "Graphs", "action": { "type": "view", "path": "statistics/graphs" }
            }
        }"#;
        for e in MenuIndex::parse_str("luci-app-statistics", section).expect("menu") {
            idx.insert(e);
        }
        assert!(idx.supersede("admin/statistics", "admin/services/other"));
        let tree = idx.build_tree("admin");
        let node = tree
            .iter()
            .find(|n| n.route == "admin/statistics")
            .expect("a node to follow links with");
        for n in [node, &node.children[0]] {
            assert_eq!(n.title, "");
            assert_eq!(n.target.as_deref(), Some("admin/services/other"));
        }
    }

    /// A page of another package below ttyd is not ttyd.
    #[test]
    fn the_ttyd_notice_leaves_the_pages_of_others() {
        let mut idx = terminals(true);
        let extra = r#"{
            "admin/services/ttyd/profiles": {
                "title": "Profiles", "action": { "type": "view", "path": "profiles" }
            }
        }"#;
        for e in MenuIndex::parse_str("luci-app-profiles", extra).expect("menu") {
            idx.insert(e);
        }
        idx.register_builtin_native_modules(&crate::AclSet::default());
        let own = "admin/services/ttyd/profiles";
        let none = HashSet::new();
        assert_eq!(idx.resolve_target(own, &none).as_deref(), Some(own));
        assert_eq!(idx.superseded_routes.len(), 2);
        // Its section stays for it, whatever takes the place of ttyd.
        assert!(!idx.supersede(TTYD_ROUTE, "admin/services/other"));
        assert_eq!(idx.resolve_target(own, &none).as_deref(), Some(own));
    }

    #[test]
    fn supersede_leaves_alone_what_others_need() {
        let mut idx = terminals(true);
        let hidden = r#"{
            "admin/tools/term": { "title": "Term", "action": { "type": "view", "path": "t" } },
            "admin/services/untitled": { "action": { "type": "view", "path": "u" } }
        }"#;
        for e in MenuIndex::parse_str("hidden", hidden).expect("menu") {
            idx.insert(e);
        }
        for (route, target) in [
            // Pages of other packages are below it.
            ("admin/services", "admin/services/other"),
            ("admin/services/ttyd", "admin/services/ttyd"),
            ("admin/services/ttyd", "admin/services/ttyd/config"),
            ("admin/services/ttyd", "admin/services/missing"),
            ("admin/services/tty", "admin/services/other"),
            // Nobody can get to these: no such section, and no title.
            ("admin/services/ttyd", "admin/tools/term"),
            ("admin/services/ttyd", "admin/services/untitled"),
        ] {
            assert!(!idx.supersede(route, target), "{route} -> {target}");
        }
        assert!(idx.superseded_routes.is_empty());
        // Two that name each other: the second one stays in the menu.
        let mut both = terminals(true);
        assert!(both.supersede("admin/services/ttyd", "admin/services/other"));
        assert!(!both.supersede("admin/services/other", "admin/services/ttyd"));
        assert!(!both.supersede("admin/services/other", "admin/services/ttyd/config"));
        assert_eq!(both.superseded_routes.len(), TTYD_PAGES.len());
        // The new page may be the parent of the old one.
        assert!(idx.supersede("admin/services/ttyd/config", "admin/services/ttyd"));
        assert_eq!(idx.superseded_routes.len(), 1);
    }

    #[test]
    fn is_app_view_asks_the_entry_itself() {
        let mut idx = MenuIndex::default();
        for (app_id, raw) in [
            (
                "luci-app-uhttpd",
                r#"{ "admin/services/uhttpd": { "title": "uHTTPd",
                       "action": { "type": "view", "path": "uhttpd/uhttpd" } } }"#,
            ),
            (
                "luci-app-demo",
                r#"{ "admin/services/demo": { "title": "Demo", "action": { "type": "firstchild" } },
                     "admin/services/demo/overview": { "title": "Overview",
                       "action": { "type": "view", "path": "demo/overview" } },
                     "admin/services/demo/old": { "title": "Old",
                       "action": { "type": "alias", "path": "admin/services/demo/overview" } },
                     "admin/services/demo/index": { "title": "Index",
                       "action": { "type": "template", "path": "demo/overview" } } }"#,
            ),
        ] {
            for e in MenuIndex::parse_str(app_id, raw).expect("parse") {
                idx.insert(e);
            }
        }
        let demo = |route: &str, view: &str| idx.is_app_view("luci-app-demo", route, view);
        assert!(demo("admin/services/demo/overview", "demo/overview"));
        assert!(demo("/admin/services/demo/overview/", "demo/overview"));
        assert!(!demo("admin/services/demo/overview", "demo/other"));
        assert!(!demo("admin/services/demo/overview", ""));
        assert!(!demo("admin/services/demo/missing", "demo/overview"));
        assert!(!idx.is_app_view(
            "luci-app-other",
            "admin/services/demo/overview",
            "demo/overview"
        ));
        // Entries that lead to a view are not that view.
        for route in ["demo", "demo/old", "demo/index"] {
            assert!(!demo(&format!("admin/services/{route}"), "demo/overview"));
        }

        // A native page in place of a view does not hide the view.
        let uhttpd = |idx: &MenuIndex| {
            idx.is_app_view("luci-app-uhttpd", "admin/services/uhttpd", "uhttpd/uhttpd")
        };
        assert!(uhttpd(&idx));
        idx.register_builtin_native_modules(&crate::AclSet::default());
        assert!(matches!(
            idx.resolve("admin/services/uhttpd").and_then(|e| e.action),
            Some(MenuAction::Native { .. })
        ));
        assert!(uhttpd(&idx));
    }

    #[test]
    fn later_menu_spec_overrides_only_defined_keys() {
        let mut idx = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-base",
            r#"{ "admin/services": { "title": "Services", "order": 40,
                 "action": { "type": "firstchild", "recurse": true } } }"#,
        )
        .expect("parse")
        {
            idx.insert(e);
        }
        for e in MenuIndex::parse_str(
            "luci-app-extra",
            r#"{ "admin/services": { "depends": { "acl": ["luci-app-extra"] } } }"#,
        )
        .expect("parse")
        {
            idx.insert(e);
        }
        let e = idx.entries.get("admin/services").expect("entry");
        assert_eq!(e.title, "Services");
        assert_eq!(e.order, 40);
        assert_eq!(e.app_id, "luci-base");
        assert_eq!(e.action, Some(MenuAction::FirstChild));
        assert_eq!(e.depends.acl, ["luci-app-extra"]);
    }

    #[test]
    fn uci_depends_match_luci_semantics() {
        let wireless: Value = serde_json::from_str(
            r#"{ "radio0": { ".type": "wifi-device", "band": "5g" },
                 "cfg1": { ".type": "wifi-iface", "mode": "ap", "network": ["lan", "guest"] } }"#,
        )
        .expect("json");
        let empty = serde_json::Map::new();
        let lookup = |name: &str| match name {
            "wireless" => wireless.as_object(),
            "empty" => Some(&empty),
            _ => None,
        };
        let dep =
            |json: &str| parse_depends(&serde_json::from_str::<Value>(json).expect("json")).uci;
        assert!(uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "wireless": { "@wifi-device": true } } }"#),
            lookup
        ));
        assert!(!uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "wireless": { "@wifi-vlan": true } } }"#),
            lookup
        ));
        assert!(uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "wireless": true } }"#),
            lookup
        ));
        assert!(!uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "empty": true } }"#),
            lookup
        ));
        assert!(!uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "missing": true } }"#),
            lookup
        ));
        assert!(uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "wireless": { "cfg1": { "mode": "ap", "network": "guest" } } } }"#),
            lookup
        ));
        assert!(!uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "wireless": { "cfg1": { "mode": "sta" } } } }"#),
            lookup
        ));
        assert!(uci_alternatives_satisfied(
            &dep(r#"{ "uci": { "wireless": { "radio0": "wifi-device" } } }"#),
            lookup
        ));
        // An array lists alternatives: one satisfied alternative is enough.
        assert!(uci_alternatives_satisfied(
            &dep(r#"{ "uci": [ { "missing": true }, { "wireless": true } ] }"#),
            lookup
        ));
        // `false` as stock LuCI reads it: nothing is asked of a config, and
        // a section only has to exist.
        for (json, want) in [
            (r#"{ "uci": { "wireless": false } }"#, true),
            (r#"{ "uci": { "missing": false } }"#, true),
            (
                r#"{ "uci": { "wireless": { "@wifi-device": false } } }"#,
                true,
            ),
            (
                r#"{ "uci": { "wireless": { "@wifi-vlan": false } } }"#,
                false,
            ),
            (r#"{ "uci": { "wireless": { "radio0": false } } }"#, true),
            (r#"{ "uci": { "wireless": { "radio9": false } } }"#, false),
            (r#"{ "uci": { "missing": { "@any": false } } }"#, false),
        ] {
            assert_eq!(
                uci_alternatives_satisfied(&dep(json), lookup),
                want,
                "{json}"
            );
        }
    }

    #[test]
    fn acl_depends_need_every_group() {
        let granted: Value = serde_json::from_str(
            r#"{ "luci-app-a": ["read"], "luci-app-b": ["read", "write"], "luci-app-c": [] }"#,
        )
        .expect("json");
        let granted = granted.as_object().expect("object");
        assert!(acl_groups_satisfied(&[], granted));
        assert!(acl_groups_satisfied(&["luci-app-a".into()], granted));
        assert!(acl_groups_satisfied(
            &["luci-app-a".into(), "luci-app-b".into()],
            granted
        ));
        assert!(!acl_groups_satisfied(&["luci-app-c".into()], granted));
        assert!(!acl_groups_satisfied(
            &["luci-app-a".into(), "luci-app-x".into()],
            granted
        ));
    }
}
