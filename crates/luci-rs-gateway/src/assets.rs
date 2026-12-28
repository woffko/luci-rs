//! Embedded frontend assets (Shell, Sandbox Shim, Themes) and safe static file
//! serving for `/luci-static/*` and `/sandbox/app/{app_id}`.

use crate::security::sha256_hex;
use crate::shared_buf::{read_bounded, FileStamp, SharedBuffers};
use crate::slots::{ClientSlot, ClientSlots, SlotLimits};
use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

/// One of the files that `build.rs` has prepared.
macro_rules! prepared {
    ($file:literal) => {
        include_str!(concat!(env!("OUT_DIR"), "/", $file))
    };
}

pub const SHELL_HTML: &str = include_str!("../../../frontend/shell/index.html");
pub const SHELL_CSS: &str = prepared!("shell/shell.css");
pub const I18N_JS: &str = prepared!("common/i18n.js");
pub const SHELL_JS: &str = prepared!("shell/shell.js");
pub const SANDBOX_SHIM_JS: &str = prepared!("sandbox/shim.js");
pub const SANDBOX_NAV_JS: &str = prepared!("sandbox/nav.js");
pub const TOKENS_CSS: &str = prepared!("themes/tokens.css");
pub const COMPAT_CSS: &str = prepared!("themes/luci-rs-compat.css");

/// The shell and the bootstrap of the page documents speak one protocol. Their
/// addresses carry a tag of their content, so that after an upgrade a browser
/// does not pair a new one with a cached old one.
static I18N_TAG: LazyLock<String> = LazyLock::new(|| content_tag(I18N_JS));
static SHIM_TAG: LazyLock<String> = LazyLock::new(|| content_tag(SANDBOX_SHIM_JS));

/// The shell document with the tagged address of its script.
pub static SHELL_DOCUMENT: LazyLock<String> = LazyLock::new(|| {
    SHELL_HTML
        .replace(
            "/assets/common/i18n.js\"",
            &format!("/assets/common/i18n.js?v={}\"", *I18N_TAG),
        )
        .replace(
            "/assets/shell/shell.js\"",
            &format!("/assets/shell/shell.js?v={}\"", content_tag(SHELL_JS)),
        )
});

fn content_tag(text: &str) -> String {
    let mut hex = sha256_hex(text.as_bytes());
    hex.truncate(12);
    hex
}

const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
/// Static files up to this size are kept in memory and shared by all
/// requests; larger ones are read from disk piece by piece.
const MAX_CACHED_STATIC_FILE_BYTES: u64 = 1024 * 1024;
/// Upper bound for all files a [`StaticCache`] keeps by itself, in bytes and
/// in number. A device with many LuCI packages has some 340 files with 3.3 MB.
const MAX_STATIC_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_STATIC_CACHE_FILES: usize = 4096;
/// Large files on their way to clients at the same time. Each one holds an
/// open file and a piece of it in memory for as long as the peer takes. No
/// page of the LuCI feed has a file that large.
const FILE_STREAMS: SlotLimits = SlotLimits {
    total: 32,
    per_net: 16,
    per_addr: 8,
};
/// Piece size for files that are streamed from disk.
const STATIC_STREAM_PIECE_BYTES: usize = 64 * 1024;

/// Small static files in memory, and places for large ones on their way out.
///
/// Every response for a small file refers to the same buffer, also when the
/// cache itself has given the file up in the meantime, so the number of
/// requests in flight (many HTTP/2 streams that the peer does not read) does
/// not multiply the memory a file takes. A file is read again when its
/// modification time, size or inode changed.
#[derive(Debug)]
pub struct StaticCache {
    files: SharedBuffers<PathBuf>,
    streams: Arc<ClientSlots>,
}

impl Default for StaticCache {
    fn default() -> Self {
        Self {
            files: SharedBuffers::new(MAX_STATIC_CACHE_FILES, MAX_STATIC_CACHE_BYTES),
            streams: ClientSlots::new(FILE_STREAMS),
        }
    }
}

impl StaticCache {
    /// Bytes the cache keeps by itself.
    pub fn bytes(&self) -> usize {
        self.files.bytes()
    }
}

/// Serves one of the embedded static shell/theme/sandbox assets.
pub fn serve_embedded_asset(path: &str) -> Response {
    let (content_type, body) = match path.trim_start_matches('/') {
        "shell/shell.css" => ("text/css; charset=utf-8", SHELL_CSS),
        "common/i18n.js" => ("application/javascript; charset=utf-8", I18N_JS),
        "shell/shell.js" => ("application/javascript; charset=utf-8", SHELL_JS),
        "sandbox/shim.js" => ("application/javascript; charset=utf-8", SANDBOX_SHIM_JS),
        "sandbox/nav.js" => ("application/javascript; charset=utf-8", SANDBOX_NAV_JS),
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
  <div id="maincontent"><div id="tabmenu"><ul class="tabs" hidden></ul></div><div id="view"><div class="alert-message notice">Loading {app}…</div></div></div>
  <script src="/assets/common/i18n.js?v={i18n_tag}"></script>
  <script src="/assets/sandbox/shim.js?v={shim_tag}"></script>
{luci_tag}</body>
</html>
"#,
        app = html_escape_attr(app_id),
        route = html_escape_attr(route),
        view = html_escape_attr(view),
        nonce = html_escape_attr(nonce),
        has_base = if has_luci_base { "1" } else { "0" },
        luci_tag = luci_tag,
        i18n_tag = I18N_TAG.as_str(),
        shim_tag = SHIM_TAG.as_str(),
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

/// Serves a file of LuCI: `<www_root>/luci-static/<rel_path>`.
pub fn serve_luci_static(
    cache: &StaticCache,
    client: IpAddr,
    www_root: &Path,
    rel_path: &str,
) -> Response {
    let root = www_root.join("luci-static");
    serve_file_below(cache, client, &root, rel_path, "public, max-age=300", |m| {
        static_document_csp(m, rel_path.trim_start_matches('/'))
    })
}

/// Serves `<root>/<rel_path>` and nothing outside `root`, whatever the links
/// in it say. Small files come from `cache`; large ones are streamed from
/// disk, a few at a time for each `client`. `csp` gives the policy for a type
/// of document.
pub fn serve_file_below(
    cache: &StaticCache,
    client: IpAddr,
    root: &Path,
    rel_path: &str,
    cache_control: &'static str,
    csp: impl Fn(&str) -> Option<&'static str>,
) -> Response {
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

    let Ok(root_canon) = fs::canonicalize(root) else {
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

    let read_error = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to read static file",
        )
            .into_response()
    };
    let mime = guess_mime(&file_canon);
    let headers = [
        (header::CONTENT_TYPE, mime),
        (header::CACHE_CONTROL, cache_control),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    let finish = |mut resp: Response| {
        if let Some(csp) = csp(mime) {
            resp.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                header::HeaderValue::from_static(csp),
            );
        }
        resp
    };

    if meta.len() > MAX_CACHED_STATIC_FILE_BYTES {
        let Some(slot) = cache.streams.try_acquire(client) else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [
                    (header::RETRY_AFTER, "1"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                "too many large files in transfer; try again",
            )
                .into_response();
        };
        let Ok(file) = fs::File::open(&file_canon) else {
            return read_error();
        };
        let body = stream_file(file, meta.len(), slot);
        let mut resp = (StatusCode::OK, headers, body).into_response();
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, meta.len().into());
        return finish(resp);
    }

    let body = match cache.files.get(&file_canon, FileStamp::of(&meta)) {
        Some(hit) => hit,
        None => match read_bounded(&file_canon, MAX_CACHED_STATIC_FILE_BYTES) {
            Ok(Some((stamp, data))) => cache.files.insert(file_canon, stamp, data),
            _ => return read_error(),
        },
    };
    finish((StatusCode::OK, headers, body).into_response())
}

/// A body that reads `file` in pieces, at most `len` bytes (the size it had
/// when the request arrived), so that one request holds one piece at a time.
///
/// The body owns `slot`: the place comes back when the body ends, fails or is
/// dropped, as when the peer resets the stream.
fn stream_file(file: fs::File, len: u64, slot: ClientSlot) -> Body {
    let start = (file, len, slot);
    let pieces = futures_util::stream::unfold(start, |(mut file, left, slot)| async move {
        if left == 0 {
            return None;
        }
        let want = left.min(STATIC_STREAM_PIECE_BYTES as u64) as usize;
        let mut buf = vec![0u8; want];
        match file.read(&mut buf) {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(Bytes::from(buf)), (file, left - n as u64, slot)))
            }
            Err(e) => Some((Err(e), (file, 0, slot))),
        }
    });
    Body::from_stream(pieces)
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

/// An SVG file is a picture. Opened by its address it gets its own styles and
/// nothing else. Used as an image it is not affected.
const SVG_DOCUMENT_CSP: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; \
     img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

/// An HTML file of a package. Inline script stays allowed: such files are
/// written with it, and in an opaque origin it can do no more than script
/// from a file.
const HTML_DOCUMENT_CSP: &str = "sandbox allow-scripts; default-src 'none'; \
     script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; \
     base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'self'";

/// The map documents of adblock and banIP. They load Leaflet from unpkg.com,
/// pinned by a hash in the file. Newer ones take the picture of the map from
/// CARTO, older ones draw it from a file of the package. There is no
/// `frame-ancestors`: the app page that frames them has an opaque origin,
/// which no value of it admits.
const MAP_DOCUMENT_CSP: &str = "sandbox allow-scripts; default-src 'none'; \
     script-src 'unsafe-inline' https://unpkg.com; \
     style-src 'unsafe-inline' https://unpkg.com; \
     img-src data: https://unpkg.com https://*.basemaps.cartocdn.com; \
     connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'";

/// The policy for a static file that a browser renders as a document.
///
/// Such a document may run script. Opened by its address it would run in the
/// origin of the interface, with the operator's session, so it gets an opaque
/// origin instead. An app page can also send its own frame there, with data in
/// the address. So the document has no more ways to other hosts than the app
/// page itself: no fetch, no form, no pop-up. Leaving for another address is
/// not something a policy can forbid; in a frame of the interface the
/// `frame-src` of the page around it does.
fn static_document_csp(mime: &str, rel_path: &str) -> Option<&'static str> {
    if mime.starts_with("image/svg+xml") {
        return Some(SVG_DOCUMENT_CSP);
    }
    if !mime.starts_with("text/html") {
        return None;
    }
    Some(match rel_path {
        "resources/view/adblock/map.html" | "resources/view/banip/map.html" => MAP_DOCUMENT_CSP,
        _ => HTML_DOCUMENT_CSP,
    })
}

/// The stub behind an address of stock LuCI (`/cgi-bin/luci/...`) and behind
/// an unknown address below `/sandbox/app/`; see `frontend/sandbox/nav.js`.
pub fn render_nav_stub() -> Response {
    const HTML: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  \
<meta name=\"referrer\" content=\"no-referrer\">\n  <title>luci-rs</title>\n</head>\n<body>\n  \
<script src=\"/assets/sandbox/nav.js\"></script>\n  \
<noscript>This address belongs to the classic LuCI interface. Open the start page instead.</noscript>\n\
</body>\n</html>\n";
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'none'; \
                 frame-ancestors 'self'",
            ),
        ],
        HTML,
    )
        .into_response()
}

/// The answer to a page address that no menu entry has: an app, a route and a
/// view that do not belong together. A plain document without script, because
/// it is shown inside the page frame.
pub fn render_unknown_page() -> Response {
    const HTML: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  \
<title>luci-rs</title>\n</head>\n<body>\n  \
<p>This page is not installed on this device. If a package was changed, reload the browser tab.</p>\n\
</body>\n</html>\n";
    (
        StatusCode::NOT_FOUND,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; \
                 frame-ancestors 'self'",
            ),
        ],
        HTML,
    )
        .into_response()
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The z-index in the first rule that starts with `selector {`.
    fn layer(selector: &str) -> u32 {
        let start = SHELL_CSS
            .find(&format!("\n{selector} {{"))
            .unwrap_or_else(|| panic!("no rule for {selector}"));
        let rule = SHELL_CSS[start..].split('}').next().unwrap_or_default();
        rule.split("z-index:")
            .nth(1)
            .and_then(|v| v.split(';').next()?.trim().parse().ok())
            .unwrap_or_else(|| panic!("no z-index for {selector}"))
    }

    /// The theme panel used to lie under the menu bar, and nothing in the
    /// style sheet says so at the place where one of these numbers changes.
    #[test]
    fn shell_layers_are_ordered() {
        let order = [
            ".topbar",
            ".nav-catcher",
            "html[data-menu=\"classic\"] .sidebar",
            ".sidebar-search-results",
            ".popover",
            ".drawer",
            ".modal-backdrop",
        ];
        for pair in order.windows(2) {
            let (below, above) = (layer(pair[0]), layer(pair[1]));
            assert!(
                below < above,
                "{} ({below}) must lie under {} ({above})",
                pair[0],
                pair[1]
            );
        }
    }
}
