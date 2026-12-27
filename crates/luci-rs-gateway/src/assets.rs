//! Embedded frontend assets (Shell, Sandbox Shim, Themes) and safe static file
//! serving for `/luci-static/*` and `/sandbox/app/{app_id}`.

use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SHELL_HTML: &str = include_str!("../../../frontend/shell/index.html");
pub const SHELL_CSS: &str = include_str!("../../../frontend/shell/shell.css");
pub const SHELL_JS: &str = include_str!("../../../frontend/shell/shell.js");
pub const SANDBOX_SHIM_JS: &str = include_str!("../../../frontend/sandbox/shim.js");
pub const SANDBOX_NAV_JS: &str = include_str!("../../../frontend/sandbox/nav.js");
pub const TOKENS_CSS: &str = include_str!("../../../frontend/themes/tokens.css");
pub const COMPAT_CSS: &str = include_str!("../../../frontend/themes/luci-rs-compat.css");

const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
/// Static files up to this size are kept in memory and shared by all
/// requests; larger ones are read from disk piece by piece.
const MAX_CACHED_STATIC_FILE_BYTES: u64 = 1024 * 1024;
/// Upper bound for all files kept by one [`StaticCache`].
const MAX_STATIC_CACHE_BYTES: usize = 4 * 1024 * 1024;
/// Piece size for files that are streamed from disk.
const STATIC_STREAM_PIECE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StaticStamp {
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
    ino: u64,
}

#[derive(Debug)]
struct CachedStatic {
    stamp: StaticStamp,
    body: Bytes,
}

#[derive(Debug, Default)]
struct StaticCacheInner {
    files: HashMap<PathBuf, CachedStatic>,
    bytes: usize,
}

/// In-memory copies of small static files.
///
/// Every response for a cached file refers to the same buffer, so the number
/// of requests in flight (many HTTP/2 streams that the peer does not read)
/// does not multiply the memory a file takes. A file is read again when its
/// modification time, size or inode changed.
#[derive(Debug, Default)]
pub struct StaticCache {
    inner: Mutex<StaticCacheInner>,
}

impl StaticCache {
    /// Bytes currently held.
    pub fn bytes(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).bytes
    }

    fn get(&self, path: &Path, stamp: StaticStamp) -> Option<Bytes> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .files
            .get(path)
            .filter(|hit| hit.stamp == stamp)
            .map(|hit| hit.body.clone())
    }

    fn insert(&self, path: PathBuf, stamp: StaticStamp, body: Bytes) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = inner.files.remove(&path) {
            inner.bytes = inner.bytes.saturating_sub(old.body.len());
        }
        // Make room; which files go does not matter, they are read again on
        // their next request.
        while inner.bytes + body.len() > MAX_STATIC_CACHE_BYTES {
            let Some(victim) = inner.files.keys().next().cloned() else {
                break;
            };
            if let Some(old) = inner.files.remove(&victim) {
                inner.bytes = inner.bytes.saturating_sub(old.body.len());
            }
        }
        inner.bytes += body.len();
        inner.files.insert(path, CachedStatic { stamp, body });
    }
}

/// Serves one of the embedded static shell/theme/sandbox assets.
pub fn serve_embedded_asset(path: &str) -> Response {
    let (content_type, body) = match path.trim_start_matches('/') {
        "shell/shell.css" => ("text/css; charset=utf-8", SHELL_CSS),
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
/// canonicalized path containment and strict MIME typing. Small files come
/// from `cache`; large ones are streamed from disk.
pub fn serve_luci_static(cache: &StaticCache, www_root: &Path, rel_path: &str) -> Response {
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
        (header::CACHE_CONTROL, "public, max-age=300"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    // A document a package ships (HTML, SVG) may run script. Opened by its
    // address it would run in the origin of the interface, with the
    // operator's session. It gets an origin of its own instead. As an image,
    // or inside a page frame, nothing changes for it.
    let finish = |mut resp: Response| {
        if is_active_document(mime) {
            resp.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                header::HeaderValue::from_static(ACTIVE_DOCUMENT_CSP),
            );
        }
        resp
    };

    if meta.len() > MAX_CACHED_STATIC_FILE_BYTES {
        let Ok(file) = fs::File::open(&file_canon) else {
            return read_error();
        };
        let mut resp = (StatusCode::OK, headers, stream_file(file, meta.len())).into_response();
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, meta.len().into());
        return finish(resp);
    }

    let stamp = StaticStamp {
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        size: meta.len(),
        ino: meta.ino(),
    };
    let body = match cache.get(&file_canon, stamp) {
        Some(hit) => hit,
        None => {
            let Ok(data) = fs::read(&file_canon) else {
                return read_error();
            };
            let body = Bytes::from(data);
            cache.insert(file_canon, stamp, body.clone());
            body
        }
    };
    finish((StatusCode::OK, headers, body).into_response())
}

/// A body that reads `file` in pieces, at most `len` bytes (the size it had
/// when the request arrived), so that one request holds one piece at a time.
fn stream_file(file: fs::File, len: u64) -> Body {
    let pieces = futures_util::stream::unfold((file, len), |(mut file, left)| async move {
        if left == 0 {
            return None;
        }
        let want = left.min(STATIC_STREAM_PIECE_BYTES as u64) as usize;
        let mut buf = vec![0u8; want];
        match file.read(&mut buf) {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(Bytes::from(buf)), (file, left - n as u64)))
            }
            Err(e) => Some((Err(e), (file, 0))),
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

/// The policy for a static file that a browser renders as a document.
const ACTIVE_DOCUMENT_CSP: &str = "sandbox allow-scripts allow-popups; frame-ancestors 'self'";

fn is_active_document(mime: &str) -> bool {
    mime.starts_with("text/html") || mime.starts_with("image/svg+xml")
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
