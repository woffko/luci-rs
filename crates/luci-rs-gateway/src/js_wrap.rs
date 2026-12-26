//! Server-side LuCI JS module wrapper eliminating `'unsafe-eval'` / `new Function`
//! inside the `null`-origin app sandbox.
//!
//! Rewrites top-level `'require foo.bar as bar';` directives into a standard
//! `__luci_rs_define(moduleId, deps, function(bar, ...) { ... });` script while
//! preserving original line numbers for accurate stack traces.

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

#[derive(Debug, Clone)]
struct CachedModule {
    stamp: FileStamp,
    wrapped_js: String,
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
    pub fn load_wrapped(&self, rel_path: &str) -> Result<String, WrapError> {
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
        let wrapped = wrap_luci_module(module_id, &source);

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

/// Parses LuCI `'require <dep> [as <alias>]';` directives and wraps `source` in
/// `window.__luci_rs_define(id, deps, function(window, document, L, ...) { ... })`
/// — exact `luci.js` factory signature without `eval` / `new Function` — while
/// preserving line numbers.
pub fn wrap_luci_module(module_id: &str, source: &str) -> String {
    let mut deps: Vec<String> = Vec::new();
    let mut params: Vec<String> = Vec::new();
    let mut seen_params: HashSet<String> =
        HashSet::from(["window".to_owned(), "document".to_owned(), "L".to_owned()]);
    let mut rewritten_lines: Vec<String> = Vec::new();

    for line in source.lines() {
        if let Some((dep, alias)) = parse_require_directive(line) {
            let ident = alias.unwrap_or_else(|| default_alias_for_dep(&dep));
            if is_valid_js_ident(&ident) && seen_params.insert(ident.clone()) {
                deps.push(dep);
                params.push(ident);
            }
            // Replace with comment on the same line to preserve stack-trace line numbers.
            rewritten_lines.push("/* luci-rs require */".to_owned());
        } else {
            rewritten_lines.push(line.to_owned());
        }
    }

    let id_json = serde_json::to_string(module_id).unwrap_or_else(|_| "\"\"".to_owned());
    let deps_json = serde_json::to_string(&deps).unwrap_or_else(|_| "[]".to_owned());

    let mut out = String::with_capacity(source.len() + 144);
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
    out.push_str(&rewritten_lines.join("\n"));
    out.push_str("\n});\n");
    out
}

/// Parses a single line matching `'require foo.bar [as alias]';` (or double quotes).
fn parse_require_directive(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let after_open = &trimmed[1..];
    let close_idx = after_open.find(quote as char)?;
    let inside = &after_open[..close_idx];
    let tail = after_open[close_idx + 1..].trim();

    // After closing quote, allow optional `;` and optional `// comment` or `/* comment */`.
    let tail = tail.strip_prefix(';').unwrap_or(tail).trim();
    if !tail.is_empty() && !tail.starts_with("//") && !tail.starts_with("/*") {
        return None;
    }

    let rest = inside.strip_prefix("require")?.trim_start();
    if rest.is_empty() || rest.len() == inside.len() - "require".len() {
        // Must have at least one whitespace after `require`
        return None;
    }

    let mut parts = rest.split_whitespace();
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
    let tail = dep.rsplit(['.', '/']).next().unwrap_or(dep);
    tail.replace('-', "_")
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
        assert!(!wrapped.contains("'require view'"));
        assert!(wrapped.contains("return view.extend({"));
        assert!(!wrapped.contains("new Function"));
        assert!(!wrapped.contains("eval("));
    }

    #[test]
    fn ignores_non_directive_strings_and_rejects_traversal() {
        let src = "var msg = 'require this in text';\n'require form';\nreturn form;";
        let wrapped = wrap_luci_module("view/test", src);
        assert!(wrapped.contains("var msg = 'require this in text';"));
        assert!(wrapped.contains("[\"form\"], function(window, document, L, form)"));

        assert!(validate_module_rel_path("../etc/passwd.js").is_err());
        assert!(validate_module_rel_path("view/a.css").is_err());
        assert!(validate_module_rel_path("view/kea/overview.js").is_ok());
    }
}
