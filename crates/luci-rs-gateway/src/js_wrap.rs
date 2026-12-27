//! Server-side LuCI JS module wrapper eliminating `'unsafe-eval'` / `new Function`
//! inside the `null`-origin app sandbox.
//!
//! Rewrites top-level `'require foo.bar as bar';` directives into a standard
//! `__luci_rs_define(moduleId, deps, function(bar, ...) { ... });` script while
//! preserving original line numbers for accurate stack traces.

use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use thiserror::Error;

const MAX_JS_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
const MAX_CACHED_MODULES: usize = 256;

#[derive(Debug, Error)]
pub enum WrapError {
    #[error("invalid module path")]
    InvalidPath,
    #[error("module not found")]
    NotFound,
    #[error("module file too large")]
    TooLarge,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
    ino: u64,
}

/// One cached script. Every response for it refers to the same buffer, so
/// requests in flight do not multiply the memory it takes.
#[derive(Debug, Clone)]
struct CachedModule {
    stamp: FileStamp,
    wrapped_js: Bytes,
}

/// Thread-safe cache of server-wrapped LuCI JS modules rooted at `<www_root>/luci-static/resources`.
#[derive(Debug)]
pub struct ModuleWrapper {
    resources_root: PathBuf,
    cache: RwLock<HashMap<PathBuf, CachedModule>>,
}

impl ModuleWrapper {
    pub fn new(www_root: &Path) -> Self {
        Self {
            resources_root: www_root.join("luci-static").join("resources"),
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Resolves, wraps, and caches a LuCI JS resource path like `view/kea/overview.js`
    /// or `tools/firewall.js`.
    pub fn load_wrapped(&self, rel_path: &str) -> Result<Bytes, WrapError> {
        let clean_rel = validate_module_rel_path(rel_path)?;
        let root_canon = fs::canonicalize(&self.resources_root).map_err(|_| WrapError::NotFound)?;
        let candidate = root_canon.join(&clean_rel);
        let file_canon = fs::canonicalize(&candidate).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                WrapError::NotFound
            } else {
                WrapError::Io(e)
            }
        })?;
        if !file_canon.starts_with(&root_canon) {
            return Err(WrapError::InvalidPath);
        }

        let meta = fs::metadata(&file_canon)?;
        if !meta.file_type().is_file() {
            return Err(WrapError::NotFound);
        }
        if meta.len() > MAX_JS_FILE_BYTES {
            return Err(WrapError::TooLarge);
        }
        let stamp = FileStamp {
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.len(),
            ino: meta.ino(),
        };

        if let Ok(guard) = self.cache.read() {
            if let Some(hit) = guard.get(&file_canon) {
                if hit.stamp == stamp {
                    return Ok(hit.wrapped_js.clone());
                }
            }
        }

        let source = fs::read_to_string(&file_canon)?;
        let module_id = clean_rel.strip_suffix(".js").unwrap_or(&clean_rel);
        let wrapped = Bytes::from(wrap_luci_module(module_id, &source));

        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= MAX_CACHED_MODULES {
                guard.clear();
            }
            guard.insert(
                file_canon,
                CachedModule {
                    stamp,
                    wrapped_js: wrapped.clone(),
                },
            );
        }
        Ok(wrapped)
    }

    /// Loads OpenWrt's `/www/luci-static/resources/luci.js` and exposes its closure
    /// `classes` registry (`baseclass`, `dom`, `poll`, `request`, `session`, `view`)
    /// on `LuCI.__luci_rs_classes` so the zero-eval sandbox shim can interoperate
    /// natively with `luci.js` (`View.addFooter`, `probeSystemFeatures`, `Session`, etc.)
    /// without ever invoking `eval()` or `new Function()`.
    pub fn load_luci_runtime(&self) -> Result<Bytes, WrapError> {
        let root_canon = fs::canonicalize(&self.resources_root).map_err(|_| WrapError::NotFound)?;
        let candidate = root_canon.join("luci.js");
        let file_canon = fs::canonicalize(&candidate).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                WrapError::NotFound
            } else {
                WrapError::Io(e)
            }
        })?;
        if !file_canon.starts_with(&root_canon) {
            return Err(WrapError::InvalidPath);
        }
        let meta = fs::metadata(&file_canon)?;
        if !meta.file_type().is_file() {
            return Err(WrapError::NotFound);
        }
        if meta.len() > MAX_JS_FILE_BYTES {
            return Err(WrapError::TooLarge);
        }
        let stamp = FileStamp {
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.len(),
            ino: meta.ino(),
        };
        let cache_key = root_canon.join("__luci_rs_runtime_luci.js");
        if let Ok(guard) = self.cache.read() {
            if let Some(hit) = guard.get(&cache_key) {
                if hit.stamp == stamp {
                    return Ok(hit.wrapped_js.clone());
                }
            }
        }

        let source = fs::read_to_string(&file_canon)?;
        let patched = Bytes::from(hook_luci_runtime_classes(&source));
        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= MAX_CACHED_MODULES {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedModule {
                    stamp,
                    wrapped_js: patched.clone(),
                },
            );
        }
        Ok(patched)
    }
}

/// Injects `LuCI.__luci_rs_classes = classes;` immediately before `window.LuCI = LuCI;`
/// in OpenWrt `luci.js` (supporting both minified and unminified variants).
pub fn hook_luci_runtime_classes(source: &str) -> String {
    for needle in ["window.LuCI=LuCI;", "window.LuCI = LuCI;"] {
        if let Some(idx) = source.rfind(needle) {
            let mut out = String::with_capacity(source.len() + 32);
            out.push_str(&source[..idx]);
            out.push_str("LuCI.__luci_rs_classes=classes;");
            out.push_str(&source[idx..]);
            return out;
        }
    }
    source.to_owned()
}

/// Validates a relative JS path under `/luci-static/resources/`.
pub fn validate_module_rel_path(raw: &str) -> Result<String, WrapError> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.ends_with(".js")
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(WrapError::InvalidPath);
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(WrapError::InvalidPath);
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(WrapError::InvalidPath);
        }
    }
    Ok(trimmed.to_owned())
}

/// Parses LuCI `'require <dep> [as <alias>]';` directives in the module prologue
/// (matching OpenWrt `luci.js`, including `jsmin`-minified single-line bundles) and
/// wraps `source` in `window.__luci_rs_define(id, deps, function(window, document, L, ...) { ... })`
/// without `eval` / `new Function`, while preserving exact line numbers.
pub fn wrap_luci_module(module_id: &str, source: &str) -> String {
    let body = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut deps: Vec<String> = Vec::new();
    let mut params: Vec<String> = Vec::new();
    let mut seen_params: HashSet<String> =
        HashSet::from(["window".to_owned(), "document".to_owned(), "L".to_owned()]);

    for (dep, alias) in scan_prologue_requires(body) {
        let ident = alias.unwrap_or_else(|| default_alias_for_dep(&dep));
        if is_valid_js_ident(&ident) && seen_params.insert(ident.clone()) {
            deps.push(dep);
            params.push(ident);
        }
    }

    let id_json = serde_json::to_string(module_id).unwrap_or_else(|_| "\"\"".to_owned());
    let deps_json = serde_json::to_string(&deps).unwrap_or_else(|_| "[]".to_owned());

    let mut out = String::with_capacity(body.len() + 144);
    out.push_str("window.__luci_rs_define(");
    out.push_str(&id_json);
    out.push_str(", ");
    out.push_str(&deps_json);
    out.push_str(", function(window, document, L");
    for p in &params {
        out.push_str(", ");
        out.push_str(p);
    }
    out.push_str(") {\n");
    out.push_str(body);
    out.push_str("\n});\n");
    out
}

/// Scans the JavaScript directive prologue byte-by-byte for `'use strict'` and
/// `'require <dep> [as <alias>]'` string directives, handling both multi-line
/// source files and OpenWrt `jsmin`-minified single-line files, as well as `//`
/// and `/* ... */` comments. Stops at the first non-directive token.
fn scan_prologue_requires(source: &str) -> Vec<(String, Option<String>)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        // Skip whitespace and statement-separating semicolons.
        if b.is_ascii_whitespace() || b == b';' {
            i += 1;
            continue;
        }
        // Skip single-line comment `// ... \n`.
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip block comment `/* ... */`.
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                break;
            }
            continue;
        }
        // String literal directive (`'...'` or `"..."`).
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            let start = i;
            let mut esc = false;
            let mut found_end = None;
            while i < len {
                let c = bytes[i];
                if esc {
                    esc = false;
                    i += 1;
                    continue;
                }
                if c == b'\\' {
                    esc = true;
                    i += 1;
                    continue;
                }
                if c == quote {
                    found_end = Some(i);
                    i += 1;
                    break;
                }
                if c == b'\n' || c == b'\r' {
                    break;
                }
                i += 1;
            }
            let Some(end) = found_end else {
                break;
            };
            let Some(inside) = source.get(start..end) else {
                break;
            };
            if is_use_strict_directive(inside) {
                continue;
            }
            if let Some(req) = parse_require_inner(inside) {
                out.push(req);
                continue;
            }
            // Any other string literal ends the directive prologue.
            break;
        }
        // Any non-comment, non-whitespace, non-semicolon, non-directive token ends the prologue.
        break;
    }

    out
}

fn is_use_strict_directive(inside: &str) -> bool {
    let Some(rest) = inside.strip_prefix("use") else {
        return false;
    };
    let trimmed = rest.trim_start_matches([' ', '\t']);
    trimmed.len() < rest.len() && trimmed == "strict"
}

fn parse_require_inner(inside: &str) -> Option<(String, Option<String>)> {
    let rest = inside.strip_prefix("require")?;
    let trimmed = rest.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.len() == rest.len() {
        return None;
    }

    let mut parts = trimmed.split([' ', '\t']).filter(|p| !p.is_empty());
    let dep = parts.next()?;
    if !is_valid_dep_spec(dep) {
        return None;
    }
    let alias = match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => None,
        (Some("as"), Some(a), None) if is_valid_js_ident(a) => Some(a.to_owned()),
        _ => return None,
    };
    Some((dep.to_owned(), alias))
}

fn is_valid_dep_spec(dep: &str) -> bool {
    !dep.is_empty()
        && dep.len() <= 128
        && !dep.contains("..")
        && dep
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn default_alias_for_dep(dep: &str) -> String {
    // Matches OpenWrt `luci.js`: `dep.replace(/[^a-zA-Z0-9_]/g, '_')`
    dep.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn is_valid_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_luci_requires_without_eval_and_preserves_body() {
        let src = r#"'use strict';
'require view';
'require rpc';
'require tools.widgets as widgets';
"require luci-app-kea.common as kea"; // inline comment

return view.extend({
    load: function() { return rpc.list(); }
});"#;
        let wrapped = wrap_luci_module("view/kea/overview", src);
        assert!(wrapped.starts_with(
            r#"window.__luci_rs_define("view/kea/overview", ["view","rpc","tools.widgets","luci-app-kea.common"], function(window, document, L, view, rpc, widgets, kea) {"#
        ));
        assert!(wrapped.contains("return view.extend({"));
        assert!(!wrapped.contains("new Function"));
        assert!(!wrapped.contains("eval("));
    }

    #[test]
    fn wraps_openwrt_jsmin_single_line_modules_and_comments() {
        let src = "/* header */'use strict';'require view';'require dom';'require tools.firewall as fwtool';'require tools.prng';return view.extend({});";
        let wrapped = wrap_luci_module("view/firewall/zones", src);
        assert!(wrapped.starts_with(
            r#"window.__luci_rs_define("view/firewall/zones", ["view","dom","tools.firewall","tools.prng"], function(window, document, L, view, dom, fwtool, tools_prng) {"#
        ));
        assert!(wrapped.contains("return view.extend({});"));
    }

    #[test]
    fn ignores_non_prologue_and_commented_requires_and_rejects_traversal() {
        let src = "/* 'require evil'; */\n'use strict';\n'require form';\nvar msg = 'require this in text';\n'require ignored_after_code';\nreturn form;";
        let wrapped = wrap_luci_module("view/test", src);
        assert!(wrapped.starts_with(
            r#"window.__luci_rs_define("view/test", ["form"], function(window, document, L, form) {"#
        ));
        assert!(wrapped.contains("var msg = 'require this in text';"));

        assert!(validate_module_rel_path("../etc/passwd.js").is_err());
        assert!(validate_module_rel_path("view/a.css").is_err());
        assert!(validate_module_rel_path("view/kea/overview.js").is_ok());
    }

    #[test]
    fn hooks_luci_runtime_classes_in_both_minified_and_pretty_sources() {
        let min = "(function(w,d){const classes={session:S};window.XHR=XHR;window.LuCI=LuCI;})(window,document);";
        let hooked_min = hook_luci_runtime_classes(min);
        assert!(hooked_min.contains("LuCI.__luci_rs_classes=classes;window.LuCI=LuCI;"));

        let pretty = "window.LuCI = LuCI;\n";
        let hooked_pretty = hook_luci_runtime_classes(pretty);
        assert!(hooked_pretty.contains("LuCI.__luci_rs_classes=classes;window.LuCI = LuCI;"));
    }
}
