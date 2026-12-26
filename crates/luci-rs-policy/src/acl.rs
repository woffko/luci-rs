//! OpenWrt `/usr/share/rpcd/acl.d/*.json` parser and safe wildcard matcher.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use thiserror::Error;

const MAX_ACL_FILE_BYTES: u64 = 512 * 1024;

#[derive(Debug, Error)]
pub enum AclError {
    #[error("ACL file too large: {0}")]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilePerm {
    Read,
    Write,
    List,
    Stat,
    Exec,
    Remove,
}

impl FilePerm {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "list" => Some(Self::List),
            "stat" => Some(Self::Stat),
            "exec" => Some(Self::Exec),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::List => "list",
            Self::Stat => "stat",
            Self::Exec => "exec",
            Self::Remove => "remove",
        }
    }
}

/// Permissions inside one `read` or `write` section of an `acl.d` group.
#[derive(Debug, Clone, Default)]
pub struct ScopeGrants {
    /// `ubus` object pattern -> method patterns
    pub ubus: BTreeMap<String, Vec<String>>,
    /// `uci` config pattern -> allowed functions (`read`, `write`, or `*`)
    pub uci: BTreeMap<String, BTreeSet<String>>,
    /// `file` path/command pattern -> allowed permissions
    pub file: BTreeMap<String, BTreeSet<FilePerm>>,
    /// `cgi-io` verbs (`upload`, `download`, `exec`, `backup`, `list`, `read`)
    pub cgi_io: BTreeSet<String>,
}

impl ScopeGrants {
    /// Adds every grant of `other` (set union per scope).
    pub fn merge(&mut self, other: ScopeGrants) {
        for (object, methods) in other.ubus {
            let have = self.ubus.entry(object).or_default();
            for method in methods {
                if !have.contains(&method) {
                    have.push(method);
                }
            }
        }
        for (config, funcs) in other.uci {
            self.uci.entry(config).or_default().extend(funcs);
        }
        for (path, perms) in other.file {
            self.file.entry(path).or_default().extend(perms);
        }
        self.cgi_io.extend(other.cgi_io);
    }
}

/// One named ACL group from `/usr/share/rpcd/acl.d/*.json`.
#[derive(Debug, Clone, Default)]
pub struct AclGroup {
    pub name: String,
    pub source_file: String,
    pub description: String,
    pub read: ScopeGrants,
    pub write: ScopeGrants,
}

impl AclGroup {
    /// Merges a second definition of the same group into this one.
    pub fn merge(&mut self, other: AclGroup) {
        self.read.merge(other.read);
        self.write.merge(other.write);
        if self.description.is_empty() {
            self.description = other.description;
        }
    }
}

/// Parsed single `acl.d/*.json` file.
#[derive(Debug, Clone, Default)]
pub struct AclFile {
    pub file_stem: String,
    pub groups: BTreeMap<String, AclGroup>,
}

/// Index of all loaded `/usr/share/rpcd/acl.d/*.json` groups.
#[derive(Debug, Clone, Default)]
pub struct AclSet {
    pub groups: BTreeMap<String, AclGroup>,
    pub by_file: BTreeMap<String, Vec<String>>,
}

impl AclSet {
    /// Loads every `*.json` in `dir`, returning loaded groups and any per-file errors.
    pub fn load_dir(dir: &Path) -> (Self, Vec<AclError>) {
        let mut set = Self::default();
        let mut errors = Vec::new();
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(source) => {
                errors.push(AclError::Io {
                    path: dir.display().to_string(),
                    source,
                });
                return (set, errors);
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
                Ok(parsed) => set.merge_file(parsed),
                Err(e) => errors.push(e),
            }
        }
        (set, errors)
    }

    pub fn parse_file(path: &Path) -> Result<AclFile, AclError> {
        let path_str = path.display().to_string();
        let meta = fs::metadata(path).map_err(|source| AclError::Io {
            path: path_str.clone(),
            source,
        })?;
        if meta.len() > MAX_ACL_FILE_BYTES {
            return Err(AclError::TooLarge(path_str));
        }
        let text = fs::read_to_string(path).map_err(|source| AclError::Io {
            path: path_str.clone(),
            source,
        })?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        Self::parse_str(&stem, &text).map_err(|source| AclError::Json {
            path: path_str,
            source,
        })
    }

    pub fn parse_str(file_stem: &str, json_text: &str) -> Result<AclFile, serde_json::Error> {
        let raw: Value = serde_json::from_str(json_text)?;
        let mut file = AclFile {
            file_stem: file_stem.to_owned(),
            groups: BTreeMap::new(),
        };
        let Some(root) = raw.as_object() else {
            return Ok(file);
        };
        for (group_name, spec) in root {
            let Some(obj) = spec.as_object() else {
                continue;
            };
            let description = obj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let read = obj
                .get("read")
                .map(|v| parse_scope_grants(v, false))
                .unwrap_or_default();
            let write = obj
                .get("write")
                .map(|v| parse_scope_grants(v, true))
                .unwrap_or_default();
            file.groups.insert(
                group_name.clone(),
                AclGroup {
                    name: group_name.clone(),
                    source_file: file_stem.to_owned(),
                    description,
                    read,
                    write,
                },
            );
        }
        Ok(file)
    }

    /// Adds the groups of one `acl.d` file. A group that another file already
    /// defined is merged with it (the union of both grants), as rpcd does when
    /// it builds a session; it does not replace the earlier definition.
    pub fn merge_file(&mut self, file: AclFile) {
        let mut names = Vec::with_capacity(file.groups.len());
        for (k, v) in file.groups {
            names.push(k.clone());
            match self.groups.entry(k) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(v);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().merge(v);
                }
            }
        }
        self.by_file
            .entry(file.file_stem)
            .or_default()
            .extend(names);
    }

    pub fn group(&self, name: &str) -> Option<&AclGroup> {
        self.groups.get(name)
    }
}

fn parse_scope_grants(val: &Value, is_write: bool) -> ScopeGrants {
    let mut grants = ScopeGrants::default();
    let Some(obj) = val.as_object() else {
        return grants;
    };

    if let Some(ubus) = obj.get("ubus").and_then(Value::as_object) {
        for (object_pat, methods_val) in ubus {
            let methods: Vec<String> = match methods_val {
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                Value::String(s) => vec![s.clone()],
                _ => Vec::new(),
            };
            if !methods.is_empty() {
                grants
                    .ubus
                    .entry(object_pat.clone())
                    .or_default()
                    .extend(methods);
            }
        }
    }

    // OpenWrt acl.d allows `"uci": ["network", "firewall"]` OR
    // `"uci": {"*": ["read", "write"]}`.
    if let Some(uci_val) = obj.get("uci") {
        let default_fn = if is_write { "write" } else { "read" };
        match uci_val {
            Value::Array(arr) => {
                for cfg in arr.iter().filter_map(Value::as_str) {
                    let entry = grants.uci.entry(cfg.to_owned()).or_default();
                    entry.insert(default_fn.to_owned());
                    if is_write {
                        entry.insert("read".to_owned());
                    }
                }
            }
            Value::Object(map) => {
                for (cfg, fns_val) in map {
                    let entry = grants.uci.entry(cfg.clone()).or_default();
                    if let Some(arr) = fns_val.as_array() {
                        for f in arr.iter().filter_map(Value::as_str) {
                            entry.insert(f.to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(file_obj) = obj.get("file").and_then(Value::as_object) {
        for (path_pat, perms_val) in file_obj {
            let entry = grants.file.entry(path_pat.clone()).or_default();
            if let Some(arr) = perms_val.as_array() {
                for p in arr
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(FilePerm::parse)
                {
                    entry.insert(p);
                }
            }
        }
    }

    if let Some(cio) = obj.get("cgi-io") {
        match cio {
            Value::Array(arr) => {
                for v in arr.iter().filter_map(Value::as_str) {
                    grants.cgi_io.insert(v.to_owned());
                }
            }
            Value::Object(map) => {
                for k in map.keys() {
                    grants.cgi_io.insert(k.clone());
                }
            }
            _ => {}
        }
    }

    grants
}

/// Validates and normalizes an absolute filesystem path for ACL evaluation.
/// Rejects relative paths, NUL bytes, control chars, `.` and `..` segments.
pub fn canonical_clean_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

/// Wildcard matcher with the pattern syntax rpcd applies to ACL entries
/// (`fnmatch(3)` with `FNM_NOESCAPE` and without `FNM_PATHNAME`): `*` matches
/// any run of characters including `/`, `?` one character, `[...]` a set with
/// ranges, `[!...]` / `[^...]` its complement. A backslash is a literal.
///
/// Uses single-star backtracking, so the cost is at most
/// `pattern.len() * text.len()` steps: no exponential blow-up.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    // (pattern index of the last `*`, text index it currently covers up to)
    let mut star: Option<(usize, usize)> = None;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
            continue;
        }
        if pi < p.len() {
            if let Some(next) = match_one(p, pi, t[ti]) {
                pi = next;
                ti += 1;
                continue;
            }
        }
        match star {
            Some((sp, st)) => {
                pi = sp + 1;
                ti = st + 1;
                star = Some((sp, st + 1));
            }
            None => return false,
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Matches one text byte against the pattern element at `pi` (a literal, `?`
/// or a bracket set). Returns the index after the element on a match.
fn match_one(p: &[u8], pi: usize, c: u8) -> Option<usize> {
    match p[pi] {
        b'?' => Some(pi + 1),
        b'[' => match bracket_set(p, pi) {
            Some((end, negated)) => {
                let mut hit = false;
                let mut i = pi + 1 + usize::from(negated);
                let first = i;
                while i < end {
                    if i + 2 < end && p[i + 1] == b'-' {
                        if p[i] <= c && c <= p[i + 2] {
                            hit = true;
                        }
                        i += 3;
                    } else {
                        if p[i] == c && (p[i] != b']' || i == first) {
                            hit = true;
                        }
                        i += 1;
                    }
                }
                (hit != negated).then_some(end + 1)
            }
            // No closing bracket: `[` is an ordinary character.
            None => (c == b'[').then_some(pi + 1),
        },
        lit => (lit == c).then_some(pi + 1),
    }
}

/// Locates the closing `]` of the bracket set opening at `start` and tells
/// whether the set is negated. A `]` directly after the opening (or after the
/// negation mark) is a member of the set.
fn bracket_set(p: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut i = start + 1;
    let negated = i < p.len() && (p[i] == b'!' || p[i] == b'^');
    if negated {
        i += 1;
    }
    if i < p.len() && p[i] == b']' {
        i += 1;
    }
    while i < p.len() {
        if p[i] == b']' {
            return Some((i, negated));
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_uci_array_and_object_shapes() {
        let json = r#"{
            "luci-app-demo": {
                "description": "Demo ACL",
                "read": {
                    "ubus": { "luci.demo": ["status"] },
                    "uci": ["demo"],
                    "file": { "/etc/demo/*": ["read", "list"] },
                    "cgi-io": ["download"]
                },
                "write": {
                    "uci": { "demo": ["write"] },
                    "file": { "/etc/demo/config": ["write"] }
                }
            }
        }"#;
        let parsed = AclSet::parse_str("luci-app-demo", json).expect("parse");
        let grp = parsed.groups.get("luci-app-demo").expect("group");
        assert!(grp.read.uci.get("demo").is_some_and(|s| s.contains("read")));
        assert!(grp
            .write
            .uci
            .get("demo")
            .is_some_and(|s| s.contains("write")));
        assert!(grp.read.cgi_io.contains("download"));
        assert!(grp
            .read
            .file
            .get("/etc/demo/*")
            .is_some_and(|p| p.contains(&FilePerm::Read)));
    }

    #[test]
    fn glob_match_follows_fnmatch_as_rpcd_uses_it() {
        // Bracket sets, as in the stock `luci-mod-status` ACL.
        assert!(glob_match(
            "/sbin/ip -[46] -j route show table all",
            "/sbin/ip -4 -j route show table all"
        ));
        assert!(glob_match(
            "/sbin/ip -[46] rule show",
            "/sbin/ip -6 rule show"
        ));
        assert!(!glob_match(
            "/sbin/ip -[46] rule show",
            "/sbin/ip -5 rule show"
        ));
        assert!(glob_match("/dev/tty[A-Z]*", "/dev/ttyUSB0"));
        assert!(!glob_match("/dev/tty[A-Z]*", "/dev/ttys0"));
        assert!(glob_match("x[!a-c]z", "xdz"));
        assert!(!glob_match("x[^a-c]z", "xbz"));
        assert!(glob_match("x[]]z", "x]z"));
        assert!(glob_match("x[a-]z", "x-z"));
        // An unterminated set is literal text.
        assert!(glob_match("/tmp/a[b", "/tmp/a[b"));
        // `*` crosses `/` (no FNM_PATHNAME) and backtracks.
        assert!(glob_match("/etc/*", "/etc/config/network"));
        assert!(glob_match(
            "/usr/sbin/iptables --line-numbers -w -nvxL -t *",
            "/usr/sbin/iptables --line-numbers -w -nvxL -t nat"
        ));
        assert!(glob_match("a*b*c", "aXbXbXc"));
        assert!(!glob_match("a*b*c", "aXbXbX"));
        assert!(glob_match("a*", "a*b"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("?", ""));
    }

    #[test]
    fn canonical_path_rejects_traversal_and_control_chars() {
        assert_eq!(
            canonical_clean_path("/etc/config/kea"),
            Some("/etc/config/kea".into())
        );
        assert_eq!(
            canonical_clean_path("/etc//config/kea/"),
            Some("/etc/config/kea".into())
        );
        assert_eq!(canonical_clean_path("/etc/../shadow"), None);
        assert_eq!(canonical_clean_path("etc/shadow"), None);
        assert_eq!(canonical_clean_path("/etc/a\0b"), None);
    }

    #[test]
    fn glob_match_is_exact_and_non_exponential() {
        assert!(glob_match(
            "/etc/adblock/*",
            "/etc/adblock/adblock.allowlist"
        ));
        assert!(!glob_match("/etc/adblock/*", "/etc/shadow"));
        assert!(glob_match("network.interface.*", "network.interface.wan"));
        assert!(!glob_match("a*a*a*a*a*a*a*a*b", &"a".repeat(200)));
    }

    #[test]
    fn a_group_defined_in_two_files_is_merged_not_replaced() {
        let first = r#"{
            "shared-group": {
                "description": "First",
                "read": {
                    "ubus": { "service": ["list"], "luci.demo": ["status"] },
                    "uci": ["alpha"],
                    "file": { "/etc/demo/*": ["read"] }
                },
                "write": { "uci": ["alpha"] }
            }
        }"#;
        let second = r#"{
            "shared-group": {
                "read": {
                    "ubus": { "service": ["list", "signal"], "luci.other": ["get"] },
                    "uci": ["beta"],
                    "file": { "/etc/demo/*": ["list"], "/tmp/x": ["read"] },
                    "cgi-io": ["download"]
                },
                "write": { "uci": ["beta"], "cgi-io": ["upload"] }
            },
            "only-second": { "read": { "uci": ["gamma"] } }
        }"#;
        let mut set = AclSet::default();
        set.merge_file(AclSet::parse_str("luci-app-first", first).expect("first"));
        set.merge_file(AclSet::parse_str("luci-app-second", second).expect("second"));

        let g = set.group("shared-group").expect("group");
        assert_eq!(g.description, "First");
        assert_eq!(g.read.ubus["service"], vec!["list", "signal"]);
        assert!(g.read.ubus.contains_key("luci.demo"));
        assert!(g.read.ubus.contains_key("luci.other"));
        assert!(g.read.uci.contains_key("alpha") && g.read.uci.contains_key("beta"));
        assert_eq!(
            g.read.file["/etc/demo/*"],
            BTreeSet::from([FilePerm::Read, FilePerm::List])
        );
        assert!(g.read.file.contains_key("/tmp/x"));
        assert!(g.read.cgi_io.contains("download"));
        assert!(g.write.uci.contains_key("alpha") && g.write.uci.contains_key("beta"));
        assert!(g.write.cgi_io.contains("upload"));
        assert!(set.group("only-second").is_some());
        // Both files still list the group as theirs.
        assert!(set.by_file["luci-app-first"].contains(&"shared-group".to_owned()));
        assert!(set.by_file["luci-app-second"].contains(&"shared-group".to_owned()));
    }
}
