//! Embedded frontend assets (Shell, Sandbox Shim, Themes) and safe static file
//! serving for `/luci-static/*` and `/sandbox/app/{app_id}`.

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use std::fs;
use std::path::Path;

pub const SHELL_HTML: &str = include_str!("../../../frontend/shell/index.html");
pub const SHELL_CSS: &str = include_str!("../../../frontend/shell/shell.css");
pub const SHELL_JS: &str = include_str!("../../../frontend/shell/shell.js");
pub const SANDBOX_SHIM_JS: &str = include_str!("../../../frontend/sandbox/shim.js");
pub const TOKENS_CSS: &str = include_str!("../../../frontend/themes/tokens.css");
pub const COMPAT_CSS: &str = include_str!("../../../frontend/themes/luci-rs-compat.css");

const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB

/// Serves one of the embedded static shell/theme/sandbox assets.
pub fn serve_embedded_asset(path: &str) -> Response {
    let (content_type, body) = match path.trim_start_matches('/') {
        "shell/shell.css" => ("text/css; charset=utf-8", SHELL_CSS),
        "shell/shell.js" => ("application/javascript; charset=utf-8", SHELL_JS),
        "sandbox/shim.js" => ("application/javascript; charset=utf-8", SANDBOX_SHIM_JS),
        "themes/tokens.css" => ("text/css; charset=utf-8", TOKENS_CSS),
        "themes/luci-rs-compat.css" => ("text/css; charset=utf-8", COMPAT_CSS),
        _ => return (StatusCode::NOT_FOUND, "asset not found").into_response(),
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

/// Renders the zero-inline-script HTML container for a `null`-origin sandboxed app.
/// When OpenWrt's `/www/luci-static/resources/luci.js` is installed, it is loaded
/// strictly after `shim.js` (which installs XHR/storage interceptors and overrides
/// `LuCI.prototype.require` to eliminate `eval` under `script-src 'self'`).
pub fn render_sandbox_html(
    app_id: &str,
    route: &str,
    view: &str,
    nonce: &str,
    has_luci_base: bool,
) -> String {
    let luci_tag = if has_luci_base {
        "  <script src=\"/luci-static/resources/cbi.js\"></script>\n  <script src=\"/sandbox/luci.js\"></script>\n"
    } else {
        ""
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en" data-theme="auto" data-surface="neutral" data-accent="blue">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>{app}</title>
  <link rel="stylesheet" href="/assets/themes/tokens.css">
  <link rel="stylesheet" href="/assets/themes/luci-rs-compat.css">
</head>
<body data-app="{app}" data-route="{route}" data-view="{view}" data-nonce="{nonce}" data-luci-base="{has_base}">
  <div id="modal_overlay"></div>
  <div id="maincontent"><div id="tabmenu"><ul class="tabs" hidden></ul></div><div id="view"><div class="alert-message notice">Loading {app}…</div></div></div>
  <script src="/assets/sandbox/shim.js"></script>
{luci_tag}</body>
</html>
"#,
        app = html_escape_attr(app_id),
        route = html_escape_attr(route),
        view = html_escape_attr(view),
        nonce = html_escape_attr(nonce),
        has_base = if has_luci_base { "1" } else { "0" },
        luci_tag = luci_tag,
    )
}

fn html_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Safely serves a static file under `<www_root>/luci-static/<rel_path>` with
/// canonicalized path containment and strict MIME typing.
pub fn serve_luci_static(www_root: &Path, rel_path: &str) -> Response {
    let trimmed = rel_path.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return (StatusCode::BAD_REQUEST, "invalid static path").into_response();
    }

    let static_root = www_root.join("luci-static");
    let Ok(root_canon) = fs::canonicalize(&static_root) else {
        return (StatusCode::NOT_FOUND, "static root not found").into_response();
    };
    let Ok(file_canon) = fs::canonicalize(root_canon.join(trimmed)) else {
        return (StatusCode::NOT_FOUND, "file not found").into_response();
    };
    if !file_canon.starts_with(&root_canon) {
        return (StatusCode::FORBIDDEN, "path escapes static root").into_response();
    }

    let Ok(meta) = fs::metadata(&file_canon) else {
        return (StatusCode::NOT_FOUND, "file not found").into_response();
    };
    if !meta.file_type().is_file() {
        return (StatusCode::NOT_FOUND, "not a regular file").into_response();
    }
    if meta.len() > MAX_STATIC_FILE_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "static file too large").into_response();
    }

    let Ok(bytes) = fs::read(&file_canon) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to read static file",
        )
            .into_response();
    };
    let mime = guess_mime(&file_canon);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response()
}

/// Discovers installed LuCI Overview status include cards under
/// `<www_root>/luci-static/resources/view/status/include/*.js`.
pub fn discover_status_cards(www_root: &Path) -> Vec<String> {
    let dir = www_root
        .join("luci-static")
        .join("resources")
        .join("view")
        .join("status")
        .join("include");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut cards = Vec::new();
    for entry in rd.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.ends_with(".js") && !name.contains('/') && !name.contains("..") && name.len() <= 96
        {
            cards.push(name);
        }
    }
    cards.sort();
    cards
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
