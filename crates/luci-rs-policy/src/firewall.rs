//! Per-App Capability Firewall, per-app CSP profiles, and shell confirmation
//! guard for high-risk administrative operations.

use crate::acl::{canonical_clean_path, glob_match, AclGroup, AclSet, FilePerm, ScopeGrants};
use crate::menu::MenuIndex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Policy enforcement mode per app or globally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyMode {
    /// Strictly reject RPCs outside `AppPolicy(app_id)`.
    #[default]
    Enforcing,
    /// Allow within the operator's `rpcd` ACL, but emit a structured violation
    /// and suggested minimal `acl.d` diff for auditing third-party forks.
    Learning,
    /// Explicit opt-in for root-equivalent admin tools (`filemanager`, `acl`,
    /// `commands`); still blocks `session.{login,list,set,grant,destroy}` from
    /// sandboxed iframes!
    AdminUnrestricted,
}

/// One RPC capability check performed by `luci-rs-broker` before calling `ubusd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "kebab-case")]
pub enum RpcCheck {
    Ubus { object: String, method: String },
    Uci { config: String, write: bool },
    File { path: String, perm: FilePerm },
    CgiIo { op: String },
}

/// Recorded policy violation (for Security Audit Log and `learning` mode diffing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    pub app_id: String,
    pub check: RpcCheck,
    pub reason: String,
    pub suggested_acl_snippet: serde_json::Value,
}

/// Capability Firewall verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    AllowWithAudit(Violation),
    Deny(Violation),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow | Self::AllowWithAudit(_))
    }
}

/// Minimal per-app CSP profile for the sandboxed iframe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CspProfile {
    pub connect_src: Vec<String>,
    pub frame_src: Vec<String>,
    pub ws_proxy: bool,
}

impl CspProfile {
    /// Derives the tightest per-app CSP policy based on the empirically audited
    /// OpenWrt 25.12 compatibility matrix (`docs/COMPATIBILITY_MATRIX.md`).
    pub fn for_app(app_id: &str) -> Self {
        match app_id {
            "luci-app-attendedsysupgrade" => Self {
                connect_src: vec![
                    "https://sysupgrade.openwrt.org".into(),
                    "https://downloads.openwrt.org".into(),
                ],
                frame_src: Vec::new(),
                ws_proxy: false,
            },
            "luci-app-tailscale-community" => Self {
                connect_src: vec!["https://controlplane.tailscale.com".into()],
                frame_src: Vec::new(),
                ws_proxy: false,
            },
            "luci-app-adblock" | "luci-app-banip" => Self {
                connect_src: Vec::new(),
                frame_src: vec!["'self'".into()],
                ws_proxy: false,
            },
            "luci-app-ttyd" => Self {
                connect_src: Vec::new(),
                frame_src: vec!["'self'".into()],
                ws_proxy: true,
            },
            _ => Self {
                connect_src: Vec::new(),
                frame_src: Vec::new(),
                ws_proxy: false,
            },
        }
    }

    /// Formats the `Content-Security-Policy` header for the sandbox iframe.
    pub fn header_value(&self) -> String {
        let connect = if self.connect_src.is_empty() {
            "'none'".to_owned()
        } else {
            self.connect_src.join(" ")
        };
        let frame = if self.frame_src.is_empty() {
            "'none'".to_owned()
        } else {
            self.frame_src.join(" ")
        };
        format!(
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data: blob:; font-src 'self'; connect-src {connect}; \
             frame-src {frame}; object-src 'none'; base-uri 'self'; form-action 'self'"
        )
    }
}

/// Evaluates whether a sandboxed `luci-app-*` is allowed to issue a given RPC.
#[derive(Debug, Clone, Default)]
pub struct CapabilityFirewall {
    acls: AclSet,
    app_groups: BTreeMap<String, BTreeSet<String>>,
    default_mode: PolicyMode,
    mode_overrides: BTreeMap<String, PolicyMode>,
    /// `depends` of the menu entries, evaluated by the broker for the menu
    /// shown to a session.
    menu_depends: BTreeMap<String, crate::menu::MenuDepends>,
    /// Apps that install a status card (`view/status/include/NN_<name>.js`).
    /// The dashboard document runs those cards, so it may use the read grants
    /// of these apps.
    status_include_apps: BTreeSet<String>,
}

/// ACL groups of the stock `luci-base` package that every LuCI page assumes.
const BASE_GROUPS: [&str; 3] = ["unauthenticated", "luci-base", "luci-base-network-status"];

/// The directory of LuCI's file upload field (`form.FileUpload`).
const UPLOAD_DIR: &str = "/etc/luci-uploads/";

/// The command `cgi-backup` of stock LuCI runs to produce the configuration
/// backup. No ACL names it: the `cgi-io: backup` grant stands for it.
pub const BACKUP_COMMAND_LINE: &str = "/sbin/sysupgrade --create-backup -";

/// The script LuCI asks before "Save & Apply" on any page which interface the
/// browser comes in by, to warn of a change that cuts it off. It takes no
/// arguments and changes nothing. Only the network package grants it: stock
/// LuCI merges the ACL groups of all packages into one session.
pub const PEER_ADDRESS_COMMAND: &str = "/usr/libexec/luci-peeraddr";

/// Identity of the network pages (interfaces, devices, wireless), whose
/// interface dialog hosts the protocol handlers of `luci-proto-*` packages.
pub const NETWORK_APP_ID: &str = "luci-mod-network";

/// ACL groups of protocol handler packages start with this.
const PROTO_GROUP_PREFIX: &str = "luci-proto-";

/// Identity of the dashboard document (status overview cards).
pub const DASHBOARD_APP_ID: &str = "luci-mod-status-index";

/// Where packages install their status overview cards.
pub const STATUS_INCLUDE_DIR: &str = "/www/luci-static/resources/view/status/include";

/// Lists the card names (`NN_<name>.js` -> `<name>`) found in `dir`.
pub fn discover_status_include_names(dir: &std::path::Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return names;
    };
    for entry in rd.flatten().take(256) {
        let file = entry.file_name();
        let Some(stem) = file.to_str().and_then(|n| n.strip_suffix(".js")) else {
            continue;
        };
        let name = stem.trim_start_matches(|c: char| c.is_ascii_digit() || c == '_');
        if !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            names.insert(name.to_owned());
        }
    }
    names
}

impl CapabilityFirewall {
    pub fn new(acls: AclSet, menu: &MenuIndex, default_mode: PolicyMode) -> Self {
        let mut app_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        // 1. Bind every app_id to ACL groups declared in its menu.d `depends.acl`.
        for (app_id, groups) in &menu.app_acls {
            app_groups
                .entry(app_id.clone())
                .or_default()
                .extend(groups.iter().cloned());
        }

        // 2. Bind any acl.d file whose filename stem matches the app_id.
        for (stem, groups) in &acls.by_file {
            app_groups
                .entry(stem.clone())
                .or_default()
                .extend(groups.iter().cloned());
        }

        // 3. The interface dialog of the network pages runs the protocol
        // handlers (`protocol/<name>.js`) that `luci-proto-*` packages
        // install. A handler uses what the ACL group of its own package
        // grants (WireGuard derives the public key of an interface through
        // `luci.wireguard`), so these groups belong to the network app too.
        if let Some(network) = app_groups.get_mut(NETWORK_APP_ID) {
            network.extend(
                acls.groups
                    .keys()
                    .filter(|name| name.starts_with(PROTO_GROUP_PREFIX))
                    .cloned(),
            );
        }

        Self {
            acls,
            app_groups,
            default_mode,
            mode_overrides: BTreeMap::new(),
            menu_depends: menu.depends_by_route(),
            status_include_apps: BTreeSet::new(),
        }
        .with_status_includes(discover_status_include_names(std::path::Path::new(
            STATUS_INCLUDE_DIR,
        )))
    }

    /// Binds status card names to the apps that ship them (`luci-app-<name>`,
    /// `luci-mod-<name>`, `luci-proto-<name>`, `luci-<name>`), keeping only
    /// apps known from `menu.d` or `acl.d`.
    ///
    /// Core multi-group modules (`luci-mod-system`, `luci-mod-network`) are
    /// excluded because stock status cards (`10_system.js`, `30_network.js`)
    /// rely solely on base/status grants; pulling those modules wholesale
    /// would grant the dashboard unrelated SSH/cron/diagnostic read ACLs.
    pub fn with_status_includes(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.status_include_apps.clear();
        for name in names {
            for prefix in ["luci-app-", "luci-mod-", "luci-proto-", "luci-"] {
                let app = format!("{prefix}{name}");
                if app != DASHBOARD_APP_ID
                    && app != "luci-mod-system"
                    && app != "luci-mod-network"
                    && self.app_groups.contains_key(&app)
                {
                    self.status_include_apps.insert(app);
                }
            }
        }
        self
    }

    /// `depends` of every menu entry that declares any, keyed by route.
    pub fn menu_depends(&self) -> &BTreeMap<String, crate::menu::MenuDepends> {
        &self.menu_depends
    }

    pub fn set_app_mode(&mut self, app_id: impl Into<String>, mode: PolicyMode) {
        self.mode_overrides.insert(app_id.into(), mode);
    }

    pub fn mode_for(&self, app_id: &str) -> PolicyMode {
        self.mode_overrides
            .get(app_id)
            .copied()
            .unwrap_or(self.default_mode)
    }

    /// Evaluates whether sandboxed `app_id` may perform `check`.
    ///
    /// Note: The broker STILL checks the operator's `rpcd` `session.access`
    /// afterward, yielding `OperatorACL ∩ AppPolicy(app_id)`.
    pub fn evaluate(&self, app_id: &str, check: &RpcCheck) -> Decision {
        // 1. Hard-deny session management APIs from EVERY sandboxed iframe
        // (even under AdminUnrestricted!). Only read-only `session.access` is
        // permitted (and evaluated against the intersected policy).
        if is_hard_denied(check) {
            return Decision::Deny(make_violation(
                app_id,
                check,
                "session management methods are forbidden from sandboxed apps",
            ));
        }

        // 2. Base grants every LuCI page relies on: the device's own
        // `luci-base` ACL groups, or the built-in minimal list when the
        // device has none.
        if is_minimal_base_read(check) || self.base_groups_allow(check) {
            return Decision::Allow;
        }

        // 2b. Audited per-app compatibility overlay (48-package OpenWrt 25.12 matrix).
        if app_compat_overlay(app_id, check) {
            return Decision::Allow;
        }

        // 2c. Config-less `uci.{apply,confirm,commit,revert}` is permitted only
        // for apps that already hold at least one `write.uci` grant in their
        // own `acl.d`.
        if let RpcCheck::Ubus { object, method } = check {
            if object == "uci"
                && matches!(method.as_str(), "apply" | "confirm" | "commit" | "revert")
                && self.has_any_uci_write(app_id)
            {
                return Decision::Allow;
            }
        }

        // 2d. A `cgi-io` function is a transport. What it reads, runs or
        // writes is checked separately, as a `File` grant on the concrete path
        // or command line, by every handler that uses it. Many packages
        // declare only that file grant (`luci-app-chrony`: `chronyd -v`) or
        // name a function cgi-io does not know (`luci-app-statistics`:
        // `read`): stock LuCI merges the ACL groups of all packages into one
        // session, so another package's `cgi-io` grant covers them there. An
        // app that holds a file grant of the matching kind may therefore use
        // the transport. `backup` names no file and stays explicit.
        if let RpcCheck::CgiIo { op } = check {
            let perm = match op.as_str() {
                "exec" => Some(FilePerm::Exec),
                "download" => Some(FilePerm::Read),
                "upload" => Some(FilePerm::Write),
                _ => None,
            };
            if perm.is_some_and(|perm| self.has_any_file_grant(app_id, perm)) {
                return Decision::Allow;
            }
        }

        // 2e. The configuration backup. Stock LuCI posts a form to
        // `cgi-backup`, which runs this one command for a session that holds
        // the `cgi-io: backup` grant. Here the page asks for the same command
        // through the exec transport, so the same grant decides.
        if let RpcCheck::File {
            path,
            perm: FilePerm::Exec,
        } = check
        {
            let backup = RpcCheck::CgiIo {
                op: "backup".into(),
            };
            if path == BACKUP_COMMAND_LINE && self.matches_app_acls(app_id, &backup) {
                return Decision::Allow;
            }
        }

        // 3. Check app's declared ACL groups from `/usr/share/rpcd/acl.d/*.json`.
        if self.matches_app_acls(app_id, check) {
            return Decision::Allow;
        }

        // 3b. The dashboard document also runs the status cards other packages
        // install. Those cards may read what their own package may read.
        if app_id == DASHBOARD_APP_ID
            && self
                .status_include_apps
                .iter()
                .any(|app| self.matches_app_read_grants(app, check))
        {
            return Decision::Allow;
        }

        // 4. Apply enforcement mode.
        match self.mode_for(app_id) {
            PolicyMode::AdminUnrestricted => Decision::Allow,
            PolicyMode::Learning => Decision::AllowWithAudit(make_violation(
                app_id,
                check,
                "not declared in app's acl.d (allowed in learning mode)",
            )),
            PolicyMode::Enforcing => Decision::Deny(make_violation(
                app_id,
                check,
                "blocked by Per-App Capability Firewall (not declared in app's acl.d)",
            )),
        }
    }

    fn matches_app_acls(&self, app_id: &str, check: &RpcCheck) -> bool {
        let Some(group_names) = self.app_groups.get(app_id) else {
            return false;
        };
        for name in group_names {
            if let Some(group) = self.acls.group(name) {
                if group_allows(group, check) {
                    return true;
                }
            }
        }
        false
    }

    /// `true` when a read grant of one of `app_id`'s ACL groups covers `check`.
    /// Checks that change the system never match.
    fn matches_app_read_grants(&self, app_id: &str, check: &RpcCheck) -> bool {
        let read_only = match check {
            RpcCheck::Ubus { .. } => true,
            RpcCheck::Uci { write, .. } => !write,
            RpcCheck::File { perm, .. } => !matches!(perm, FilePerm::Write | FilePerm::Remove),
            RpcCheck::CgiIo { .. } => false,
        };
        if !read_only {
            return false;
        }
        let Some(group_names) = self.app_groups.get(app_id) else {
            return false;
        };
        group_names
            .iter()
            .filter_map(|name| self.acls.group(name))
            .any(|group| match check {
                RpcCheck::Ubus { object, method } => scope_allows_ubus(&group.read, object, method),
                RpcCheck::Uci { config, .. } => scope_allows_uci(&group.read, config, "read"),
                RpcCheck::File { path, perm } => scope_allows_file(&group.read, path, *perm),
                RpcCheck::CgiIo { .. } => false,
            })
    }

    /// Evaluates the stock base ACL groups of the device (`luci-base.json`).
    /// Only the `read` section of base groups is ever inherited across apps;
    /// staging/applying UCI changes or any `write` grants added to a base group
    /// are never propagated to unrelated sandboxed apps.
    ///
    /// One exception, as in LuCI: every view may upload into the directory of
    /// the file upload field (`form.FileUpload`, `/etc/luci-uploads`) and
    /// remove a file there, which the stock base group grants in its `write`
    /// section. Nothing else is taken from that section.
    fn base_groups_allow(&self, check: &RpcCheck) -> bool {
        let upload_dir = match check {
            RpcCheck::CgiIo { op } => op == "upload",
            RpcCheck::File {
                path,
                perm: FilePerm::Write | FilePerm::Remove,
            } => canonical_clean_path(path).is_some_and(|clean| clean.starts_with(UPLOAD_DIR)),
            _ => false,
        };
        if upload_dir {
            return BASE_GROUPS
                .iter()
                .filter_map(|name| self.acls.group(name))
                .any(|group| match check {
                    RpcCheck::CgiIo { op } => group.write.cgi_io.contains(op),
                    RpcCheck::File { path, perm } => scope_allows_file(&group.write, path, *perm),
                    _ => false,
                });
        }
        let allowed_read = match check {
            RpcCheck::Ubus { object, method } => {
                !(object == "uci" && !matches!(method.as_str(), "changes" | "get" | "configs"))
            }
            RpcCheck::Uci { write, .. } => !write,
            RpcCheck::File { perm, .. } => !matches!(perm, FilePerm::Write | FilePerm::Remove),
            RpcCheck::CgiIo { op } => op != "upload",
        };
        if !allowed_read {
            return false;
        }
        BASE_GROUPS
            .iter()
            .filter_map(|name| self.acls.group(name))
            .any(|group| match check {
                RpcCheck::Ubus { object, method } => scope_allows_ubus(&group.read, object, method),
                RpcCheck::Uci { config, .. } => scope_allows_uci(&group.read, config, "read"),
                RpcCheck::File { path, perm } => scope_allows_file(&group.read, path, *perm),
                RpcCheck::CgiIo { op } => group.read.cgi_io.contains(op),
            })
    }

    /// Executables that an `exec` file grant names literally: the text before
    /// the first space of the pattern, when it is an absolute path without
    /// glob characters. Only the grants [`Self::evaluate`] goes by for
    /// `app_id` count: its own ACL groups, the read section of the base groups
    /// and, for the dashboard, the read sections of the status card packages.
    /// The grants of other packages say nothing about what this page may run.
    /// The broker uses the list to recognise a granted program that a page
    /// names by the target of a symlink; the decision itself is always made by
    /// [`Self::evaluate`].
    pub fn exec_grant_executables(&self, app_id: &str) -> Vec<String> {
        let groups_of = |app: &str| {
            self.app_groups
                .get(app)
                .into_iter()
                .flatten()
                .filter_map(|name| self.acls.group(name))
        };
        let mut scopes: Vec<&ScopeGrants> = groups_of(app_id)
            .flat_map(|g| [&g.read, &g.write])
            .chain(
                BASE_GROUPS
                    .iter()
                    .filter_map(|name| self.acls.group(name))
                    .map(|g| &g.read),
            )
            .collect();
        if app_id == DASHBOARD_APP_ID {
            for app in &self.status_include_apps {
                scopes.extend(groups_of(app).map(|g| &g.read));
            }
        }
        let mut out = BTreeSet::new();
        for scope in scopes {
            for (pat, perms) in &scope.file {
                if !perms.contains(&FilePerm::Exec) {
                    continue;
                }
                let exe = pat.split(' ').next().unwrap_or("");
                if exe.starts_with('/') && !exe.contains(['*', '?', '[', '\\']) {
                    out.insert(exe.to_owned());
                }
            }
        }
        out.into_iter().collect()
    }

    /// `true` when one of `app_id`'s ACL groups grants `perm` on any file
    /// pattern (write grants count only from the `write` section).
    fn has_any_file_grant(&self, app_id: &str, perm: FilePerm) -> bool {
        let Some(group_names) = self.app_groups.get(app_id) else {
            return false;
        };
        let holds = |scope: &ScopeGrants| scope.file.values().any(|perms| perms.contains(&perm));
        group_names
            .iter()
            .filter_map(|name| self.acls.group(name))
            .any(|group| {
                holds(&group.write) || (!matches!(perm, FilePerm::Write) && holds(&group.read))
            })
    }

    fn has_any_uci_write(&self, app_id: &str) -> bool {
        let Some(group_names) = self.app_groups.get(app_id) else {
            return false;
        };
        for name in group_names {
            if let Some(group) = self.acls.group(name) {
                if !group.write.uci.is_empty() {
                    return true;
                }
            }
        }
        false
    }
}

/// Returns `true` for operations that require an explicit confirmation / re-auth
/// dialog rendered by the Trusted App Shell outside any sandboxed iframe.
///
/// The list covers calls that change who can log in, replace or restart the
/// system, or plant code that runs as root later. Command execution
/// (`file.exec`, `cgi-exec`) is deliberately not listed wholesale: status pages
/// poll through it constantly.
pub fn requires_shell_confirm(check: &RpcCheck) -> bool {
    match check {
        RpcCheck::Ubus { object, method } => {
            matches!(
                (object.as_str(), method.as_str()),
                (
                    "rpc-sys",
                    "password_set" | "factory" | "reboot" | "upgrade_start" | "upgrade_clean"
                ) | ("system", "signal" | "sysupgrade" | "reboot")
                    | ("luci", "setPassword")
                    | ("luci.advanced-reboot", "boot_partition")
            )
        }
        RpcCheck::Uci {
            config,
            write: true,
        } => CONFIRM_UCI_CONFIGS.contains(&config.as_str()),
        RpcCheck::File {
            path,
            perm: perm @ (FilePerm::Write | FilePerm::Remove),
        } => {
            // Unparseable or endlessly aliased paths are treated as sensitive.
            let Some(clean) = canonical_clean_path(path) else {
                return true;
            };
            let Some(real) = strip_root_aliases(&clean) else {
                return true;
            };
            CONFIRM_FILES.contains(&real)
                || CONFIRM_TREES.iter().any(|tree| is_within(real, tree))
                // rpcd removes a directory with everything in it.
                || (*perm == FilePerm::Remove && holds_confirmed_files(real))
        }
        _ => false,
    }
}

/// `true` when `path` is `dir` or lies below it.
fn is_within(path: &str, dir: &str) -> bool {
    dir == "/"
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `true` when a file whose removal needs a confirmation lies in `dir`.
/// `/overlay` holds the writable copy of the whole root file system.
fn holds_confirmed_files(dir: &str) -> bool {
    dir == "/overlay"
        || CONFIRM_FILES
            .iter()
            .chain(CONFIRM_TREES)
            .any(|entry| is_within(entry, dir))
}

/// UCI packages whose modification changes authentication or the management plane.
const CONFIRM_UCI_CONFIGS: &[&str] = &["rpcd", "dropbear", "luci-rs"];

/// Single files whose replacement or removal needs a confirmation.
const CONFIRM_FILES: &[&str] = &[
    "/etc/shadow",
    "/etc/passwd",
    "/etc/rc.local",
    "/etc/profile",
    "/etc/sysupgrade.conf",
    "/etc/apk/repositories",
    // Read or run by root at boot, at a button press or at a network event.
    "/etc/rc.common",
    "/etc/inittab",
    "/etc/preinit",
    "/etc/diag.sh",
    "/etc/shinit",
    "/etc/hotplug.json",
    "/etc/hotplug-preinit.json",
    "/etc/udhcpc.user",
    "/etc/odhcp6c.user",
    "/etc/sysctl.conf",
    "/etc/group",
    "/etc/firewall.user",
    // Kernel settings that name a program the kernel runs as root.
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/sys/kernel/uevent_helper",
    // Restarts the system at once.
    "/proc/sysrq-trigger",
    "/etc/config/rpcd",
    "/etc/config/dropbear",
    "/etc/config/luci-rs",
];

/// Directory trees (the directory itself and everything below it).
const CONFIRM_TREES: &[&str] = &[
    "/etc/init.d",
    "/etc/rc.d",
    "/etc/hotplug.d",
    "/etc/dropbear",
    "/etc/crontabs",
    "/etc/uci-defaults",
    "/etc/profile.d",
    "/etc/apk/keys",
    "/etc/apk/repositories.d",
    "/etc/luci-rs",
    "/etc/rc.button",
    "/etc/udhcpc.user.d",
    "/etc/odhcp6c.user.d",
    "/etc/ppp",
    "/etc/board.d",
    "/etc/modules.d",
    "/etc/modules-boot.d",
    "/etc/sysctl.d",
    "/etc/capabilities",
    // Scripts under /www/cgi-bin run as root in uhttpd; the rest is the code
    // every page of the interface loads.
    "/www",
    "/boot",
    "/root/.ssh",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    // Through a disk or flash device every file above can be changed.
    "/dev",
];

/// Maps other names of the root file system onto the plain path, so that
/// `/overlay/upper/etc/shadow`, `/rom/etc/shadow` or `/proc/1/root/etc/shadow`
/// are judged as `/etc/shadow`. Input must already be lexically canonical.
/// Returns `None` when the aliases do not resolve within a few rounds.
fn strip_root_aliases(clean: &str) -> Option<&str> {
    let mut path = clean;
    for _ in 0..8 {
        match strip_one_root_alias(path) {
            Some(rest) => path = if rest.is_empty() { "/" } else { rest },
            None => return Some(path),
        }
    }
    None
}

fn strip_one_root_alias(path: &str) -> Option<&str> {
    fn strip_dir<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
        path.strip_prefix(dir)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
    }
    if let Some(rest) = strip_dir(path, "/overlay/upper").or_else(|| strip_dir(path, "/rom")) {
        return Some(rest);
    }
    // /proc/<pid>/root, /proc/<pid>/cwd and the per-thread variants
    // /proc/<pid>/task/<tid>/{root,cwd}; <pid> may be `self` or `thread-self`.
    let rest = path.strip_prefix("/proc/")?;
    let (_pid, rest) = rest.split_once('/')?;
    let rest = match rest.strip_prefix("task/") {
        Some(task) => task.split_once('/')?.1,
        None => rest,
    };
    strip_dir(rest, "root").or_else(|| strip_dir(rest, "cwd"))
}

fn is_hard_denied(check: &RpcCheck) -> bool {
    matches!(
        check,
        RpcCheck::Ubus { object, method }
            if object == "session" && method != "access"
    )
}

fn is_minimal_base_read(check: &RpcCheck) -> bool {
    match check {
        RpcCheck::Ubus { object, method } => matches!(
            (object.as_str(), method.as_str()),
            ("system", "info" | "board")
                | ("uci", "changes" | "configs")
                | ("session", "access")
                | (
                    "luci",
                    "getFeatures" | "getInitList" | "getTimezones" | "getLocaltime" | "getVersion"
                )
                | (
                    "luci-rpc",
                    "getNetworkDevices" | "getWirelessDevices" | "getHostHints" | "getBoardJSON"
                )
                | ("network.device", "status")
                | ("network.interface", "dump")
                | ("network", "get_proto_handlers")
        ),
        // Matches OpenWrt `/usr/share/rpcd/acl.d/luci-base.json` read-only baseline
        // (`luci-base` + `luci-base-network-status`), still intersected with operator `rpcd` ACL.
        RpcCheck::Uci {
            config,
            write: false,
        } => matches!(config.as_str(), "luci" | "system" | "network" | "wireless"),
        RpcCheck::File {
            path,
            perm: FilePerm::List,
        } => canonical_clean_path(path).as_deref() == Some("/www/luci-static/resources/preload"),
        // The whole command line: with arguments it is another one.
        RpcCheck::File {
            path,
            perm: FilePerm::Exec,
        } => path == PEER_ADDRESS_COMMAND,
        _ => false,
    }
}

/// Narrow, empirically audited compatibility grants discovered across the 48
/// target OpenWrt 25.12 + custom packages (still intersected with operator `rpcd` ACL).
fn app_compat_overlay(app_id: &str, check: &RpcCheck) -> bool {
    match (app_id, check) {
        (
            "luci-app-adblock" | "luci-app-banip" | "luci-app-travelmate",
            RpcCheck::Ubus { object, method },
        ) => object == "log" && method == "read",
        ("luci-app-clamav", RpcCheck::Ubus { object, method }) => {
            object == "luci" && method == "setInitAction"
        }
        (
            "luci-app-strongswan-swanctl",
            RpcCheck::Uci {
                config,
                write: false,
            },
        ) => config == "network",
        (
            "luci-app-unbound" | "luci-app-smartdns",
            RpcCheck::Uci {
                config,
                write: false,
            },
        ) => config == "dhcp",
        ("luci-app-openvpn", RpcCheck::Ubus { object, method }) => {
            (object == "rc" && method == "init") || (object == "service" && method == "list")
        }
        // `protocol/dhcp.js` of luci-base offers the system host name as the
        // DHCP client's default. Stock LuCI reads it through the grant of
        // luci-mod-system, which every session holds there.
        (
            "luci-mod-network",
            RpcCheck::File {
                path,
                perm: FilePerm::Read,
            },
        ) => canonical_clean_path(path).as_deref() == Some("/proc/sys/kernel/hostname"),
        ("luci-rs-shell", RpcCheck::Ubus { object, method }) => {
            object == "uci" && matches!(method.as_str(), "apply" | "revert" | "commit" | "confirm")
        }
        (
            "luci-mod-status-index",
            RpcCheck::Uci {
                config,
                write: false,
            },
        ) => matches!(config.as_str(), "dhcp" | "attendedsysupgrade" | "firewall"),
        _ => false,
    }
}

/// `true` for the one write to another package's config that the Dashboard may
/// make besides its own grants.
///
/// The upgrade card of luci-app-attendedsysupgrade asks once whether to look
/// for new firmware and stages the answer (`uci.set` of
/// `attendedsysupgrade.client.login_check_for_upgrades`). Without this the
/// question could never be answered and came back with every visit. The config
/// also names the server that firmware images come from, so exactly this call
/// is let through: no other option or section, and no other method. The
/// operator still applies the change.
pub fn is_upgrade_question_answer(
    app_id: &str,
    object: &str,
    method: &str,
    params: &Map<String, Value>,
) -> bool {
    let text = |name: &str| params.get(name).and_then(Value::as_str);
    app_id == DASHBOARD_APP_ID
        && (object, method) == ("uci", "set")
        && text("config") == Some("attendedsysupgrade")
        && text("section") == Some("client")
        // `type` and `match` would reach other sections.
        && params.keys().all(|name| {
            matches!(
                name.as_str(),
                "config" | "section" | "values" | "ubus_rpc_session"
            )
        })
        && params
            .get("values")
            .and_then(Value::as_object)
            .is_some_and(|values| {
                values.len() == 1
                    && match values.get("login_check_for_upgrades") {
                        Some(Value::Bool(_)) => true,
                        Some(Value::String(v)) => v == "0" || v == "1",
                        _ => false,
                    }
            })
}

fn group_allows(group: &AclGroup, check: &RpcCheck) -> bool {
    // In rpcd, write grants also imply read grants.
    match check {
        RpcCheck::Ubus { object, method } => {
            scope_allows_ubus(&group.read, object, method)
                || scope_allows_ubus(&group.write, object, method)
        }
        RpcCheck::Uci { config, write } => {
            if *write {
                scope_allows_uci(&group.write, config, "write")
            } else {
                scope_allows_uci(&group.read, config, "read")
                    || scope_allows_uci(&group.write, config, "read")
                    || scope_allows_uci(&group.write, config, "write")
            }
        }
        RpcCheck::File { path, perm } => {
            let is_write = matches!(perm, FilePerm::Write | FilePerm::Remove);
            if is_write {
                scope_allows_file(&group.write, path, *perm)
            } else {
                scope_allows_file(&group.read, path, *perm)
                    || scope_allows_file(&group.write, path, *perm)
            }
        }
        RpcCheck::CgiIo { op } => group.read.cgi_io.contains(op) || group.write.cgi_io.contains(op),
    }
}

fn scope_allows_ubus(scope: &ScopeGrants, object: &str, method: &str) -> bool {
    for (obj_pat, methods) in &scope.ubus {
        if glob_match(obj_pat, object) && methods.iter().any(|m| glob_match(m, method)) {
            return true;
        }
    }
    false
}

fn scope_allows_uci(scope: &ScopeGrants, config: &str, func: &str) -> bool {
    for (cfg_pat, fns) in &scope.uci {
        if glob_match(cfg_pat, config) && fns.iter().any(|f| f == "*" || f == func) {
            return true;
        }
    }
    false
}

fn scope_allows_file(scope: &ScopeGrants, raw_path: &str, perm: FilePerm) -> bool {
    // rpcd authorizes `file.stat` with the `list` permission and `file.remove`
    // with `write`; ACL files spell those two, not `stat` / `remove`.
    let need = match perm {
        FilePerm::Stat => FilePerm::List,
        FilePerm::Remove => FilePerm::Write,
        other => other,
    };
    let granted = |candidate: &str| {
        scope.file.iter().any(|(pat, perms)| {
            (perms.contains(&need) || perms.contains(&perm)) && glob_match(pat, candidate)
        })
    };

    if perm == FilePerm::Exec {
        // rpcd and cgi-io join the command and its arguments with single
        // spaces, so the executable is everything up to the first space. It
        // must be a clean absolute path without control characters.
        // Arguments may hold any byte but NUL: they reach the program as an
        // argument vector, never through a shell (rrdtool legends use tabs).
        let exe = raw_path.split(' ').next().unwrap_or("");
        if !exe.starts_with('/')
            || exe.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || raw_path.contains('\0')
            || canonical_clean_path(exe).as_deref() != Some(exe)
        {
            return false;
        }
        // Like rpcd `file.exec` and cgi-io: an `exec` grant on the executable
        // alone covers any arguments; otherwise the grant must match the
        // whole command line.
        return granted(exe) || granted(raw_path);
    }

    match canonical_clean_path(raw_path) {
        Some(clean) => granted(&clean),
        None => false,
    }
}

fn make_violation(app_id: &str, check: &RpcCheck, reason: &str) -> Violation {
    let snippet = match check {
        RpcCheck::Ubus { object, method } => json!({ "ubus": { object: [method] } }),
        RpcCheck::Uci { config, write } => {
            let bucket = if *write { "write" } else { "read" };
            json!({ bucket: { "uci": [config] } })
        }
        RpcCheck::File { path, perm } => json!({ "file": { path: [perm.as_str()] } }),
        RpcCheck::CgiIo { op } => json!({ "cgi-io": [op] }),
    };
    Violation {
        app_id: app_id.to_owned(),
        check: check.clone(),
        reason: reason.to_owned(),
        suggested_acl_snippet: snippet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LuCI's file upload field works in every view: the stock base group
    /// grants the upload itself and the upload directory. Nothing else of
    /// that group's `write` section is shared.
    #[test]
    fn every_view_may_use_the_upload_directory_and_nothing_more() {
        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-base",
                r#"{ "luci-base": {
                    "read": { "file": { "/": ["list"], "/*": ["list"] },
                              "ubus": { "file": ["list"], "uci": ["changes", "get"] } },
                    "write": { "cgi-io": ["upload"],
                               "file": { "/etc/luci-uploads/*": ["write"], "/etc/extra/*": ["write"] },
                               "ubus": { "file": ["remove"], "uci": ["set", "apply"] },
                               "uci": ["system"] } } }"#,
            )
            .expect("acl"),
        );
        acls.merge_file(
            AclSet::parse_str(
                "luci-app-wol",
                r#"{ "luci-app-wol": { "read": { "uci": ["etherwake"] } } }"#,
            )
            .expect("acl"),
        );
        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-wol",
            r#"{ "admin/services/wol": { "title": "Wake on LAN",
                "action": { "type": "view", "path": "wol" },
                "depends": { "acl": ["luci-app-wol"] } } }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
        let file = |path: &str, perm| RpcCheck::File {
            path: path.into(),
            perm,
        };
        let allowed = |check: RpcCheck| fw.evaluate("luci-app-wol", &check).is_allowed();

        assert!(allowed(RpcCheck::CgiIo {
            op: "upload".into()
        }));
        assert!(allowed(file("/etc/luci-uploads/ca.pem", FilePerm::Write)));
        assert!(allowed(file("/etc/luci-uploads/ca.pem", FilePerm::Remove)));

        // Not the directory: other write grants of the base group, a path
        // that only starts there, staged UCI changes.
        assert!(!allowed(file("/etc/extra/x", FilePerm::Write)));
        assert!(!allowed(file(
            "/etc/luci-uploads/../shadow",
            FilePerm::Write
        )));
        assert!(!allowed(file("/etc/shadow", FilePerm::Write)));
        assert!(!allowed(RpcCheck::Uci {
            config: "system".into(),
            write: true
        }));
        assert!(!allowed(RpcCheck::Ubus {
            object: "uci".into(),
            method: "set".into()
        }));
    }

    #[test]
    fn writes_that_plant_root_code_need_a_confirmation() {
        let write = |path: &str| RpcCheck::File {
            path: path.into(),
            perm: FilePerm::Write,
        };
        for path in [
            "/etc/rc.common",
            "/etc/inittab",
            "/etc/rc.button/reset",
            "/etc/ppp/ip-up.d/x",
            "/etc/udhcpc.user",
            "/etc/udhcpc.user.d/x",
            "/etc/modules.d/99-x",
            "/etc/sysctl.conf",
            "/etc/group",
            "/www/cgi-bin/x",
            "/www/luci-static/resources/ui.js",
            "/boot/grub/grub.cfg",
            "/proc/sys/kernel/core_pattern",
            "/sys/kernel/uevent_helper",
            "/overlay/upper/etc/rc.common",
            "/dev/sda",
            "/dev/mtdblock3",
            "/proc/sysrq-trigger",
        ] {
            assert!(requires_shell_confirm(&write(path)), "{path}");
        }
        for path in [
            "/etc/config/network",
            "/etc/luci-uploads/ca.pem",
            "/tmp/x",
            "/etc/rc.commonx",
            "/wwwx/y",
            "/device/x",
        ] {
            assert!(!requires_shell_confirm(&write(path)), "{path}");
        }
    }

    /// The programs a page may name by another path are its own ones, never
    /// those of another installed package.
    #[test]
    fn exec_grant_executables_lists_the_grants_of_the_app_only() {
        let mut acls = AclSet::default();
        for (stem, json) in [
            (
                "luci-app-unbound",
                r#"{ "luci-app-unbound": {
                    "read": { "file": { "/sbin/logread -e unbound:": ["exec"],
                        "/usr/lib/unbound/*": ["exec"], "/etc/unbound/x": ["read"] } },
                    "write": { "file": { "/etc/init.d/unbound restart": ["exec"] } } } }"#,
            ),
            (
                "luci-app-advanced-reboot",
                r#"{ "luci-app-advanced-reboot": {
                    "read": { "file": { "/usr/sbin/fw_printenv": ["exec"] } },
                    "write": { "file": { "/sbin/poweroff": ["exec"] } } } }"#,
            ),
            (
                "luci-base",
                r#"{ "luci-base": {
                    "read": { "file": { "/usr/bin/base-read": ["exec"] } },
                    "write": { "file": { "/usr/bin/base-write": ["exec"] } } } }"#,
            ),
            (
                "luci-mod-status-index",
                r#"{ "luci-mod-status-index": { "read": { "uci": ["dhcp"] } } }"#,
            ),
        ] {
            acls.merge_file(AclSet::parse_str(stem, json).expect("acl"));
        }
        let fw = CapabilityFirewall::new(acls, &MenuIndex::default(), PolicyMode::Enforcing)
            .with_status_includes(["advanced-reboot".to_owned()]);
        assert_eq!(
            fw.exec_grant_executables("luci-app-unbound"),
            ["/etc/init.d/unbound", "/sbin/logread", "/usr/bin/base-read"]
        );
        // A status card brings the read grants of its package.
        assert_eq!(
            fw.exec_grant_executables(DASHBOARD_APP_ID),
            ["/usr/bin/base-read", "/usr/sbin/fw_printenv"]
        );
        assert_eq!(
            fw.exec_grant_executables("luci-app-other"),
            ["/usr/bin/base-read"]
        );
    }

    #[test]
    fn protocol_handler_groups_belong_to_the_network_app() {
        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-wireguard",
                r#"{ "luci-proto-wireguard": {
                    "read": { "ubus": { "luci.wireguard": ["getWgInstances"] } },
                    "write": { "ubus": { "luci.wireguard": ["generateKeyPair",
                        "getPublicAndPrivateKeyFromPrivate", "generatePsk"] } } } }"#,
            )
            .expect("acl"),
        );
        acls.merge_file(
            AclSet::parse_str(
                "luci-mod-network",
                r#"{ "luci-mod-network-config": { "write": { "uci": ["network"] } } }"#,
            )
            .expect("acl"),
        );
        let mut menu = MenuIndex::default();
        for (app, json) in [
            (
                "luci-mod-network",
                r#"{ "admin/network/network": { "title": "Interfaces",
                    "action": { "type": "view", "path": "network/interfaces" },
                    "depends": { "acl": ["luci-mod-network-config"] } } }"#,
            ),
            (
                "luci-app-wol",
                r#"{ "admin/services/wol": { "title": "Wake on LAN",
                    "action": { "type": "view", "path": "wol" },
                    "depends": { "acl": ["luci-app-wol"] } } }"#,
            ),
        ] {
            for e in MenuIndex::parse_str(app, json).expect("menu") {
                menu.insert(e);
            }
        }
        let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
        let derive = RpcCheck::Ubus {
            object: "luci.wireguard".into(),
            method: "getPublicAndPrivateKeyFromPrivate".into(),
        };
        assert!(matches!(
            fw.evaluate(NETWORK_APP_ID, &derive),
            Decision::Allow
        ));
        // Only the network pages host protocol handlers.
        assert!(matches!(
            fw.evaluate("luci-app-wol", &derive),
            Decision::Deny(_)
        ));
        // A method the protocol group does not name stays blocked.
        let other = RpcCheck::Ubus {
            object: "luci.wireguard".into(),
            method: "somethingElse".into(),
        };
        assert!(matches!(
            fw.evaluate(NETWORK_APP_ID, &other),
            Decision::Deny(_)
        ));
        // The DHCP client handler of luci-base reads the host name.
        let hostname = |path: &str, perm| RpcCheck::File {
            path: path.into(),
            perm,
        };
        assert!(matches!(
            fw.evaluate(
                NETWORK_APP_ID,
                &hostname("/proc/sys/kernel/hostname", FilePerm::Read)
            ),
            Decision::Allow
        ));
        for (app, check) in [
            (
                NETWORK_APP_ID,
                hostname("/proc/sys/kernel/hostname", FilePerm::Write),
            ),
            (
                NETWORK_APP_ID,
                hostname("/proc/sys/kernel/modprobe", FilePerm::Read),
            ),
            (
                "luci-app-wol",
                hostname("/proc/sys/kernel/hostname", FilePerm::Read),
            ),
        ] {
            assert!(
                matches!(fw.evaluate(app, &check), Decision::Deny(_)),
                "{app} {check:?}"
            );
        }
    }

    #[test]
    fn the_backup_grant_stands_for_the_backup_command() {
        let mut acls = AclSet::default();
        for (file, json) in [
            (
                "luci-mod-system",
                r#"{ "luci-mod-system-flash": { "read": {
                    "cgi-io": ["backup", "download", "exec"],
                    "file": { "/sbin/sysupgrade --list-backup": ["exec"] } } } }"#,
            ),
            (
                "luci-app-wol",
                r#"{ "luci-app-wol": { "read": {
                    "cgi-io": ["exec"],
                    "file": { "/usr/bin/etherwake *": ["exec"] } } } }"#,
            ),
        ] {
            acls.merge_file(AclSet::parse_str(file, json).expect("acl"));
        }
        let mut menu = MenuIndex::default();
        for (app, json) in [
            (
                "luci-mod-system",
                r#"{ "admin/system/flash": { "title": "Backup",
                    "action": { "type": "view", "path": "system/flash" },
                    "depends": { "acl": ["luci-mod-system-flash"] } } }"#,
            ),
            (
                "luci-app-wol",
                r#"{ "admin/services/wol": { "title": "Wake on LAN",
                    "action": { "type": "view", "path": "wol" },
                    "depends": { "acl": ["luci-app-wol"] } } }"#,
            ),
        ] {
            for e in MenuIndex::parse_str(app, json).expect("menu") {
                menu.insert(e);
            }
        }
        let fw = CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing);
        let exec = |line: &str| RpcCheck::File {
            path: line.into(),
            perm: FilePerm::Exec,
        };
        assert!(fw
            .evaluate("luci-mod-system", &exec(BACKUP_COMMAND_LINE))
            .is_allowed());
        // Only this command line, and only with the grant.
        for (app, line) in [
            ("luci-app-wol", BACKUP_COMMAND_LINE),
            ("luci-mod-system", "/sbin/sysupgrade --create-backup /etc/x"),
            ("luci-mod-system", "/sbin/sysupgrade -n /tmp/firmware.bin"),
            ("luci-mod-system", "/sbin/sysupgrade --create-backup - -v"),
        ] {
            assert!(!fw.evaluate(app, &exec(line)).is_allowed(), "{app}: {line}");
        }
    }

    fn sample_firewall(mode: PolicyMode) -> CapabilityFirewall {
        let mut acls = AclSet::default();
        acls.merge_file(
            AclSet::parse_str(
                "luci-app-wol",
                r#"{
                    "luci-app-wol": {
                        "read": {
                            "ubus": { "luci.wol": ["stat"] },
                            "uci": ["luci-wol"]
                        },
                        "write": {
                            "ubus": { "luci.wol": ["exec"] },
                            "uci": ["luci-wol"]
                        }
                    }
                }"#,
            )
            .expect("acl"),
        );
        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-wol",
            r#"{
                "admin/network/wol": {
                    "title": "Wake on LAN",
                    "action": { "type": "view", "path": "wol" },
                    "depends": { "acl": ["luci-app-wol"] }
                }
            }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }
        CapabilityFirewall::new(acls, &menu, mode)
    }

    #[test]
    fn enforcing_blocks_cross_app_escalation_and_session_theft() {
        let fw = sample_firewall(PolicyMode::Enforcing);
        // Allowed: own ubus + own uci + minimal base read (`session.access`)
        assert!(fw
            .evaluate(
                "luci-app-wol",
                &RpcCheck::Ubus {
                    object: "luci.wol".into(),
                    method: "exec".into()
                }
            )
            .is_allowed());
        assert!(fw
            .evaluate(
                "luci-app-wol",
                &RpcCheck::Ubus {
                    object: "session".into(),
                    method: "access".into()
                }
            )
            .is_allowed());

        // Denied: writing firewall or reading /etc/shadow from compromised wol
        assert!(!fw
            .evaluate(
                "luci-app-wol",
                &RpcCheck::Uci {
                    config: "firewall".into(),
                    write: true
                }
            )
            .is_allowed());
        assert!(!fw
            .evaluate(
                "luci-app-wol",
                &RpcCheck::File {
                    path: "/etc/shadow".into(),
                    perm: FilePerm::Read
                }
            )
            .is_allowed());
        // Hard-denied even in AdminUnrestricted: session.list / session.destroy
        let mut fw_unr = sample_firewall(PolicyMode::AdminUnrestricted);
        fw_unr.set_app_mode("luci-app-wol", PolicyMode::AdminUnrestricted);
        assert!(!fw_unr
            .evaluate(
                "luci-app-wol",
                &RpcCheck::Ubus {
                    object: "session".into(),
                    method: "list".into()
                }
            )
            .is_allowed());
    }

    /// Real packages: chrony declares only the command, statistics names a
    /// cgi-io function that does not exist, wol declares no file at all.
    fn transport_firewall() -> CapabilityFirewall {
        let mut acls = AclSet::default();
        let mut menu = MenuIndex::default();
        for (app, acl) in [
            (
                "luci-app-chrony",
                r#"{ "luci-app-chrony": { "read": {
                    "file": { "/usr/sbin/chronyd -v": ["exec"] }, "uci": ["chrony"] } } }"#,
            ),
            (
                "luci-app-statistics",
                r#"{ "luci-app-statistics": { "read": {
                    "cgi-io": ["read", "exec"],
                    "file": { "/usr/share/luci/statistics/plugins/*.json": ["read"] } } } }"#,
            ),
            (
                "luci-app-wol",
                r#"{ "luci-app-wol": { "read": { "uci": ["luci-wol"] } } }"#,
            ),
        ] {
            acls.merge_file(AclSet::parse_str(app, acl).expect("acl"));
            let entry = format!(
                r#"{{ "admin/services/{app}": {{ "title": "x",
                    "action": {{ "type": "view", "path": "x" }},
                    "depends": {{ "acl": ["{app}"] }} }} }}"#
            );
            for e in MenuIndex::parse_str(app, &entry).expect("menu") {
                menu.insert(e);
            }
        }
        CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing)
    }

    #[test]
    fn cgi_io_transport_follows_the_file_grants_of_the_app() {
        let fw = transport_firewall();
        let cgi = |op: &str| RpcCheck::CgiIo { op: op.into() };
        let file = |path: &str, perm| RpcCheck::File {
            path: path.into(),
            perm,
        };

        // chrony: `fs.exec_direct('/usr/sbin/chronyd', ['-v'])`.
        assert!(fw.evaluate("luci-app-chrony", &cgi("exec")).is_allowed());
        assert!(fw
            .evaluate(
                "luci-app-chrony",
                &file("/usr/sbin/chronyd -v", FilePerm::Exec)
            )
            .is_allowed());
        // The transport alone opens nothing: the command is still checked.
        assert!(!fw
            .evaluate(
                "luci-app-chrony",
                &file("/usr/sbin/chronyd -q", FilePerm::Exec)
            )
            .is_allowed());
        assert!(!fw
            .evaluate("luci-app-chrony", &file("/bin/sh", FilePerm::Exec))
            .is_allowed());
        // An exec grant does not open the other transports.
        assert!(!fw
            .evaluate("luci-app-chrony", &cgi("download"))
            .is_allowed());
        assert!(!fw.evaluate("luci-app-chrony", &cgi("backup")).is_allowed());

        // statistics: `fs.read_direct()` of its plugin definitions.
        assert!(fw
            .evaluate("luci-app-statistics", &cgi("download"))
            .is_allowed());
        assert!(fw
            .evaluate(
                "luci-app-statistics",
                &file(
                    "/usr/share/luci/statistics/plugins/cpu.json",
                    FilePerm::Read
                )
            )
            .is_allowed());
        assert!(!fw
            .evaluate("luci-app-statistics", &file("/etc/shadow", FilePerm::Read))
            .is_allowed());
        assert!(!fw
            .evaluate("luci-app-statistics", &cgi("backup"))
            .is_allowed());

        // Arguments may contain control characters (rrdtool legends use
        // tabs); the executable may not.
        let fw2 = {
            let mut acls = AclSet::default();
            acls.merge_file(
                AclSet::parse_str(
                    "luci-app-statistics",
                    r#"{ "luci-app-statistics": { "read": { "file": {
                        "/usr/bin/rrdtool graph - -a PNG -s *": ["exec"] } } } }"#,
                )
                .expect("acl"),
            );
            let mut menu = MenuIndex::default();
            for e in MenuIndex::parse_str(
                "luci-app-statistics",
                r#"{ "admin/statistics": { "title": "x",
                    "action": { "type": "view", "path": "x" },
                    "depends": { "acl": ["luci-app-statistics"] } } }"#,
            )
            .expect("menu")
            {
                menu.insert(e);
            }
            CapabilityFirewall::new(acls, &menu, PolicyMode::Enforcing)
        };
        let exec = |line: &str| {
            fw2.evaluate("luci-app-statistics", &file(line, FilePerm::Exec))
                .is_allowed()
        };
        assert!(exec(
            "/usr/bin/rrdtool graph - -a PNG -s NOW-2hour -t Load GPRINT:a:LAST:\tLast\\: %5.1lf%%\\l"
        ));
        assert!(!exec("/usr/bin/rrdtool fetch - -a PNG -s NOW"));
        assert!(!exec("/usr/bin/rrdtool\tgraph - -a PNG -s NOW"));
        assert!(!exec("/usr/bin/rrdtool\ngraph - -a PNG -s NOW"));
        assert!(!exec("/usr/bin/../bin/rrdtool graph - -a PNG -s NOW"));
        assert!(!exec("/usr/bin/rrdtool graph - -a PNG -s NOW\0x"));
        assert!(!exec("rrdtool graph - -a PNG -s NOW"));

        // An app without file grants gets no transport.
        for op in ["exec", "download", "backup"] {
            assert!(!fw.evaluate("luci-app-wol", &cgi(op)).is_allowed(), "{op}");
        }
    }

    #[test]
    fn dashboard_may_store_the_answer_of_the_upgrade_question_only() {
        let fw = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let check = |config: &str, write: bool| RpcCheck::Uci {
            config: config.into(),
            write,
        };
        assert!(fw
            .evaluate(DASHBOARD_APP_ID, &check("attendedsysupgrade", false))
            .is_allowed());
        // The config as a whole is not writable, like any other.
        for config in [
            "attendedsysupgrade",
            "firewall",
            "network",
            "system",
            "luci",
        ] {
            assert!(
                !fw.evaluate(DASHBOARD_APP_ID, &check(config, true))
                    .is_allowed(),
                "{config}"
            );
        }

        let answer = |app: &str, object: &str, method: &str, params: Value| {
            is_upgrade_question_answer(app, object, method, params.as_object().unwrap())
        };
        let set = |params: Value| answer(DASHBOARD_APP_ID, "uci", "set", params);
        let with_values = |values: Value| json!({ "config": "attendedsysupgrade", "section": "client", "values": values });
        // The card sends a boolean, which rpcd stores as "1" or "0".
        for value in [json!(true), json!(false), json!("0"), json!("1")] {
            let params = with_values(json!({ "login_check_for_upgrades": value }));
            assert!(set(params.clone()), "{params}");
            assert!(!answer("luci-app-demo", "uci", "set", params.clone()));
            for method in ["add", "delete", "rename", "order", "commit", "revert"] {
                assert!(
                    !answer(DASHBOARD_APP_ID, "uci", method, params.clone()),
                    "{method}"
                );
            }
        }
        for values in [
            json!({ "login_check_for_upgrades": "2" }),
            json!({ "login_check_for_upgrades": ["1"] }),
            json!({ "login_check_for_upgrades": null }),
            json!({ "login_check_for_upgrades": 1 }),
            json!({ "login_check_for_upgrades": true, "url": "https://sysupgrade.example.com" }),
            json!({ "url": "https://sysupgrade.example.com" }),
            json!({}),
            json!("login_check_for_upgrades"),
        ] {
            assert!(!set(with_values(values.clone())), "{values}");
        }
        let good = json!({ "login_check_for_upgrades": true });
        for params in [
            json!({ "config": "attendedsysupgrade", "section": "server", "values": good }),
            json!({ "config": "system", "section": "client", "values": good }),
            json!({ "config": "attendedsysupgrade", "values": good }),
            json!({ "config": "attendedsysupgrade", "section": "client", "values": good,
                    "type": "server" }),
            json!({ "config": "attendedsysupgrade", "section": "client", "values": good,
                    "match": { "url": "x" } }),
        ] {
            assert!(!set(params.clone()), "{params}");
        }
    }

    /// Stock LuCI merges the ACL groups of all packages into one session, and a
    /// few pages live on what another package has asked for.
    #[test]
    fn pages_that_use_the_grants_of_other_packages_may_read_what_they_need() {
        let fw = sample_firewall(PolicyMode::Enforcing);
        let ubus = |object: &str, method: &str| RpcCheck::Ubus {
            object: object.into(),
            method: method.into(),
        };
        let uci = |config: &str, write| RpcCheck::Uci {
            config: config.into(),
            write,
        };
        for (app, check, allowed) in [
            ("luci-app-travelmate", ubus("log", "read"), true),
            ("luci-app-smartdns", uci("dhcp", false), true),
            ("luci-app-smartdns", uci("dhcp", true), false),
            ("luci-app-smartdns", uci("firewall", false), false),
            ("luci-app-smartdns", ubus("log", "read"), false),
            ("luci-app-wol", ubus("log", "read"), false),
            ("luci-app-wol", uci("dhcp", false), false),
        ] {
            let decision = fw.evaluate(app, &check);
            assert_eq!(decision.is_allowed(), allowed, "{app} {check:?}");
        }
    }

    #[test]
    fn learning_mode_allows_with_suggested_acl_diff() {
        let fw = sample_firewall(PolicyMode::Learning);
        let verdict = fw.evaluate(
            "luci-app-wol",
            &RpcCheck::Uci {
                config: "firewall".into(),
                write: false,
            },
        );
        assert!(matches!(verdict, Decision::AllowWithAudit(_)));
    }

    /// "Save & Apply" of any page asks which interface the browser comes in
    /// by. That is one command line, and it opens nothing else.
    #[test]
    fn every_page_may_ask_for_the_address_of_its_browser_and_nothing_more() {
        let fw = sample_firewall(PolicyMode::Enforcing);
        for app in ["luci-app-wol", "luci-rs-shell", "luci-app-without-acl"] {
            let allowed = |check: RpcCheck| fw.evaluate(app, &check).is_allowed();
            assert!(allowed(file(PEER_ADDRESS_COMMAND, FilePerm::Exec)), "{app}");
            for line in [
                "/usr/libexec/luci-peeraddr x",
                "/usr/libexec/luci-peeraddr ",
                "/usr/libexec/luci-peeraddr2",
                "/usr/libexec/../libexec/luci-peeraddr",
                "/usr/libexec/luci-rs-bin",
                "luci-peeraddr",
            ] {
                assert!(!allowed(file(line, FilePerm::Exec)), "{app}: {line}");
            }
            for perm in [FilePerm::Read, FilePerm::Write, FilePerm::Remove] {
                assert!(!allowed(file(PEER_ADDRESS_COMMAND, perm)), "{app}");
            }
            let transport = RpcCheck::CgiIo { op: "exec".into() };
            assert!(!allowed(transport), "{app}");
        }
    }

    #[test]
    fn shell_confirm_flags_critical_mutations() {
        assert!(requires_shell_confirm(&RpcCheck::Ubus {
            object: "rpc-sys".into(),
            method: "upgrade_start".into()
        }));
        assert!(requires_shell_confirm(&RpcCheck::File {
            path: "/etc/shadow".into(),
            perm: FilePerm::Write
        }));
        assert!(!requires_shell_confirm(&RpcCheck::Uci {
            config: "kea".into(),
            write: true
        }));
    }

    fn ubus(object: &str, method: &str) -> RpcCheck {
        RpcCheck::Ubus {
            object: object.into(),
            method: method.into(),
        }
    }

    fn file(path: &str, perm: FilePerm) -> RpcCheck {
        RpcCheck::File {
            path: path.into(),
            perm,
        }
    }

    #[test]
    fn shell_confirm_covers_account_system_and_persistence_calls() {
        for (object, method) in [
            ("rpc-sys", "password_set"),
            ("rpc-sys", "factory"),
            ("rpc-sys", "reboot"),
            ("rpc-sys", "upgrade_start"),
            ("rpc-sys", "upgrade_clean"),
            ("system", "signal"),
            ("system", "sysupgrade"),
            ("system", "reboot"),
            ("luci", "setPassword"),
            ("luci.advanced-reboot", "boot_partition"),
        ] {
            assert!(
                requires_shell_confirm(&ubus(object, method)),
                "{object}.{method}"
            );
        }
        for (object, method) in [
            ("system", "board"),
            ("system", "info"),
            ("rpc-sys", "packagelist"),
            ("rpc-sys", "upgrade_test"),
            ("luci", "getInitList"),
            ("file", "exec"),
        ] {
            assert!(
                !requires_shell_confirm(&ubus(object, method)),
                "{object}.{method}"
            );
        }

        for config in ["rpcd", "dropbear", "luci-rs"] {
            assert!(requires_shell_confirm(&RpcCheck::Uci {
                config: config.into(),
                write: true
            }));
            assert!(!requires_shell_confirm(&RpcCheck::Uci {
                config: config.into(),
                write: false
            }));
        }
        for config in ["network", "firewall", "luci", "system"] {
            assert!(!requires_shell_confirm(&RpcCheck::Uci {
                config: config.into(),
                write: true
            }));
        }
    }

    #[test]
    fn shell_confirm_covers_sensitive_files_and_trees() {
        for path in [
            "/etc/config/rpcd",
            "/etc/config/dropbear",
            "/etc/init.d/custom",
            "/etc/init.d",
            "/etc/rc.d/S99backdoor",
            "/etc/hotplug.d/iface/99-x",
            "/etc/rc.local",
            "/etc/profile",
            "/etc/profile.d/x.sh",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/dropbear/authorized_keys",
            "/etc/dropbear/dropbear_ed25519_host_key",
            "/etc/crontabs/root",
            "/etc/crontabs/nobody",
            "/etc/uci-defaults/99-x",
            "/etc/apk/keys/k.pem",
            "/etc/apk/repositories",
            "/etc/apk/repositories.d/custom.list",
            "/etc/luci-rs/key.pem",
            "/etc/sysupgrade.conf",
            "/root/.ssh/authorized_keys",
            "/usr/bin/x",
            "/usr/libexec/rpcd/x",
            "/bin/busybox",
            "/sbin/init",
            "/lib/functions.sh",
            "//etc///shadow",
        ] {
            assert!(
                requires_shell_confirm(&file(path, FilePerm::Write)),
                "{path}"
            );
            assert!(
                requires_shell_confirm(&file(path, FilePerm::Remove)),
                "{path}"
            );
        }
        for path in [
            "/etc/config/network",
            "/etc/config/rpcd.bak",
            "/etc/init.dx/y",
            "/etc/hosts",
            "/etc/profile.dx/x.sh",
            "/tmp/upload.bin",
            "/tmp/usr/bin/x",
            "/libexec",
            "/usrlocal/x",
            "/root/notes",
            "/srv/index.html",
        ] {
            assert!(
                !requires_shell_confirm(&file(path, FilePerm::Write)),
                "{path}"
            );
        }
        // Reading, listing and executing are not confirm-gated here.
        for perm in [
            FilePerm::Read,
            FilePerm::List,
            FilePerm::Stat,
            FilePerm::Exec,
        ] {
            assert!(!requires_shell_confirm(&file("/etc/shadow", perm)));
        }
        // Paths that cannot be canonicalized are treated as sensitive.
        assert!(requires_shell_confirm(&file(
            "/tmp/../etc/shadow",
            FilePerm::Write
        )));
        assert!(requires_shell_confirm(&file("relative", FilePerm::Write)));
    }

    /// rpcd's `file.remove` takes a directory with everything in it, so a
    /// directory above a protected file is as sensitive as the file.
    #[test]
    fn removing_a_directory_of_protected_files_needs_a_confirmation() {
        for path in [
            "/",
            "/etc",
            "/etc/",
            "/etc/config",
            "/etc/apk",
            "/root",
            "/proc/1/root/etc",
            "/overlay",
            "/overlay/upper",
            "/overlay/upper/etc",
        ] {
            assert!(
                requires_shell_confirm(&file(path, FilePerm::Remove)),
                "{path}"
            );
        }
        for path in [
            "/etc/luci-uploads",
            "/etc/conf",
            "/etc/config/network",
            "/root/notes",
            "/overlayx",
            "/tmp/x",
        ] {
            assert!(
                !requires_shell_confirm(&file(path, FilePerm::Remove)),
                "{path}"
            );
        }
        // Writing to a directory fails; it does not take anything away.
        assert!(!requires_shell_confirm(&file("/etc", FilePerm::Write)));
    }

    #[test]
    fn shell_confirm_sees_through_root_file_system_aliases() {
        for path in [
            "/overlay/upper/etc/shadow",
            "/rom/etc/shadow",
            "/proc/1/root/etc/shadow",
            "/proc/self/root/etc/shadow",
            "/proc/thread-self/root/etc/passwd",
            "/proc/1/cwd/etc/shadow",
            "/proc/1/task/1/root/etc/rc.local",
            "/proc/self/root/proc/1/root/overlay/upper/etc/init.d/x",
            "/rom/overlay/upper/rom/usr/bin/x",
            "/overlay/upper/root/.ssh/authorized_keys",
        ] {
            assert!(
                requires_shell_confirm(&file(path, FilePerm::Write)),
                "{path}"
            );
        }
        for path in [
            "/overlay/upper/etc/hosts",
            "/rom/etc/config/network",
            "/proc/1/root/tmp/x",
            "/proc/sys/net/ipv4/ip_forward",
            "/overlay/upperx/etc/shadow",
            "/romx/etc/shadow",
            "/proc/1/rootx/etc/shadow",
        ] {
            assert!(
                !requires_shell_confirm(&file(path, FilePerm::Write)),
                "{path}"
            );
        }
        // An alias chain that does not resolve in a few rounds is sensitive.
        let deep = format!("{}/tmp/x", "/proc/self/root".repeat(20));
        assert!(requires_shell_confirm(&file(&deep, FilePerm::Write)));
        assert_eq!(strip_root_aliases("/rom"), Some("/"));
        assert_eq!(strip_root_aliases("/proc/1/root"), Some("/"));
    }
}
