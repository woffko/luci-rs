//! Gateway security primitives: Host validation, CSP profiles, cookies,
//! CSRF/Origin validation, and single-use download tickets.

use axum::http::{header, HeaderMap, Uri};
use luci_rs_policy::CspProfile;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const SESSION_COOKIE_NAME: &str = "luci_rs_sid";
const DOWNLOAD_TICKET_TTL: Duration = Duration::from_secs(30);
const MAX_ACTIVE_TICKETS: usize = 64;

/// Generates 256 bits of CSPRNG hex via `getrandom`.
pub fn random_hex_256() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Computes SHA-256 digest bytes (used to bind tickets to a session without storing raw cookie).
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Computes lowercase hex SHA-256 fingerprint (colon-separated optional).
pub fn sha256_hex(input: &[u8]) -> String {
    let digest = sha256_bytes(input);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Constant-time slice equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates an HTTP `Host` header value and returns the normalized host component
/// (without port; IPv6 wrapped in `[...]`). Returns `None` on malformed hosts or
/// hosts not present in `allowed_hosts` (when non-empty).
pub fn validate_host_header(raw_host: &str, allowed_hosts: &[String]) -> Option<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    // Reject whitespace, control chars, userinfo, paths, queries, fragments, backslashes.
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b';'))
    {
        return None;
    }

    let (host_bare, is_ipv6) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        let addr: IpAddr = ip_str.parse().ok()?;
        if !addr.is_ipv6() {
            return None;
        }
        (addr.to_string(), true)
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        if !is_valid_host_or_ipv4(h) {
            return None;
        }
        (h.to_ascii_lowercase(), false)
    } else {
        if !is_valid_host_or_ipv4(trimmed) {
            return None;
        }
        (trimmed.to_ascii_lowercase(), false)
    };

    if !allowed_hosts.is_empty()
        && !allowed_hosts
            .iter()
            .any(|a| a.trim_matches(['[', ']']).eq_ignore_ascii_case(&host_bare))
    {
        return None;
    }

    if is_ipv6 {
        Some(format!("[{host_bare}]"))
    } else {
        Some(host_bare)
    }
}

fn is_valid_host_or_ipv4(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    if let Ok(IpAddr::V4(_)) = h.parse::<IpAddr>() {
        return true;
    }
    for label in h.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Extracts the request host authority from HTTP/1.1 `Host` header OR HTTP/2 `:authority` (URI).
pub fn extract_request_host<'a>(headers: &'a HeaderMap, uri: &'a Uri) -> Option<&'a str> {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
}

/// Validates `Origin` (and `Sec-Fetch-Site`) against the request's `Host` / HTTP/2 `:authority`.
/// When `require_origin` is true (e.g. WebSocket upgrade), missing `Origin` is rejected.
pub fn validate_same_origin(
    headers: &HeaderMap,
    uri: &Uri,
    allowed_hosts: &[String],
    require_origin: bool,
) -> bool {
    let Some(host_raw) = extract_request_host(headers, uri) else {
        return false;
    };
    let Some(expected_host) = validate_host_header(host_raw, allowed_hosts) else {
        return false;
    };

    if let Some(origin_val) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let stripped = origin_val
            .strip_prefix("https://")
            .or_else(|| origin_val.strip_prefix("http://"));
        let Some(origin_authority) = stripped else {
            return false;
        };
        if origin_authority.contains('/') {
            return false;
        }
        let Some(origin_host) = validate_host_header(origin_authority, allowed_hosts) else {
            return false;
        };
        return origin_host.eq_ignore_ascii_case(&expected_host);
    }

    if require_origin {
        return false;
    }

    // No Origin header: honor Sec-Fetch-Site if present (block cross-site requests).
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return matches!(sfs, "same-origin" | "none");
    }
    true
}

/// Extracts `luci_rs_sid` cookie value from `Cookie` headers.
pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some((name, value)) = trimmed.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME {
                    let v = value.trim();
                    if !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Some(v.to_owned());
                    }
                }
            }
        }
    }
    None
}

/// Builds a hardened `Set-Cookie` header value for the opaque broker session handle.
pub fn build_session_cookie(token: &str, secure: bool) -> String {
    if secure {
        format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200"
        )
    } else {
        format!("{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200")
    }
}

/// Builds an expired `Set-Cookie` header to clear the browser session immediately.
pub fn build_clear_cookie(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}

/// Validates a safe LuCI `app_id` identifier (`[a-zA-Z0-9._-]`, max 64 chars).
pub fn is_valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 64
        && !app_id.contains("..")
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strict Content-Security-Policy for Trusted App Shell.
pub fn shell_csp() -> &'static str {
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
}

/// Strict per-app Content-Security-Policy for a `null`-origin sandboxed iframe
/// (NO `'unsafe-eval'`, NO inline scripts; narrow `connect-src`/`frame-src` per `CspProfile`).
pub fn sandbox_csp(app_id: &str) -> String {
    let profile = CspProfile::for_app(app_id);
    let connect = if profile.connect_src.is_empty() {
        "'none'".to_owned()
    } else {
        profile.connect_src.join(" ")
    };
    let frame = if profile.frame_src.is_empty() {
        "'none'".to_owned()
    } else {
        profile.frame_src.join(" ")
    };
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src {connect}; frame-src {frame}; frame-ancestors 'self'; base-uri 'none'; form-action 'none'; object-src 'none'"
    )
}

/// Sanitizes a download filename for safe `Content-Disposition: attachment; filename="..."`.
pub fn sanitize_download_filename(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or("download.bin");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(128)
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('.') {
        "download.bin".to_owned()
    } else {
        cleaned
    }
}

/// Single-use, short-lived download ticket issued after broker authorization.
#[derive(Debug, Clone)]
pub struct DownloadTicket {
    pub cookie_hash: [u8; 32],
    pub app_id: String,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub filename: String,
    pub expires_at: Instant,
}

/// Bounded in-memory registry of single-use download tickets.
#[derive(Debug, Default)]
pub struct DownloadTicketStore {
    tickets: HashMap<String, DownloadTicket>,
}

impl DownloadTicketStore {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &mut self,
        cookie: &str,
        app_id: String,
        path: String,
        dev: u64,
        ino: u64,
        size: u64,
        filename: String,
        now: Instant,
    ) -> Result<String, &'static str> {
        self.prune(now);
        if self.tickets.len() >= MAX_ACTIVE_TICKETS {
            return Err("too many pending download tickets");
        }
        let id = random_hex_256().map_err(|_| "entropy source unavailable")?;
        self.tickets.insert(
            id.clone(),
            DownloadTicket {
                cookie_hash: sha256_bytes(cookie.as_bytes()),
                app_id,
                path,
                dev,
                ino,
                size,
                filename: sanitize_download_filename(&filename),
                expires_at: now + DOWNLOAD_TICKET_TTL,
            },
        );
        Ok(id)
    }

    /// Consumes a ticket exactly once, verifying session ownership and expiry.
    pub fn take(&mut self, ticket_id: &str, cookie: &str, now: Instant) -> Option<DownloadTicket> {
        self.prune(now);
        let entry = self.tickets.get(ticket_id)?;
        let caller_hash = sha256_bytes(cookie.as_bytes());
        if !ct_eq(&entry.cookie_hash, &caller_hash) {
            return None;
        }
        self.tickets.remove(ticket_id)
    }

    fn prune(&mut self, now: Instant) {
        self.tickets.retain(|_, t| t.expires_at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validator_accepts_valid_and_blocks_open_redirect_payloads() {
        assert_eq!(
            validate_host_header("192.168.1.1:8443", &[]),
            Some("192.168.1.1".into())
        );
        assert_eq!(
            validate_host_header("router.lan:443", &[]),
            Some("router.lan".into())
        );
        assert_eq!(
            validate_host_header("[fd00::1]:8443", &[]),
            Some("[fd00::1]".into())
        );
        assert_eq!(
            validate_host_header("router.lan", &["router.lan".into()]),
            Some("router.lan".into())
        );
        assert_eq!(
            validate_host_header("evil.com", &["router.lan".into()]),
            None
        );

        // Injection / open-redirect payloads must be rejected
        for bad in [
            "",
            "evil.com/path",
            "router.lan@evil.com",
            "router.lan\r\nLocation: https://evil.com",
            "router.lan:0",
            "router.lan:99999",
            "-bad.lan",
            "router.lan\\evil",
        ] {
            assert_eq!(
                validate_host_header(bad, &[]),
                None,
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn per_app_sandbox_csp_never_allows_unsafe_eval_and_scopes_connect_src() {
        let kea = sandbox_csp("luci-app-kea");
        assert!(!kea.contains("unsafe-eval"));
        assert!(kea.contains("connect-src 'none'"));
        assert!(kea.contains("frame-src 'none'"));

        let asu = sandbox_csp("luci-app-attendedsysupgrade");
        assert!(!asu.contains("unsafe-eval"));
        assert!(asu.contains("https://sysupgrade.openwrt.org"));

        let adblock = sandbox_csp("luci-app-adblock");
        assert!(adblock.contains("frame-src 'self'"));
    }

    #[test]
    fn download_ticket_is_single_use_and_session_bound() {
        let mut store = DownloadTicketStore::default();
        let now = Instant::now();
        let id = store
            .issue(
                "cookie-a",
                "luci-app-tcpdump".into(),
                "/tmp/capture.pcap".into(),
                1,
                2,
                100,
                "../../etc/shadow;evil.pcap".into(),
                now,
            )
            .expect("issue");

        // Wrong session cannot redeem
        assert!(store.take(&id, "cookie-b", now).is_none());
        // Correct session redeems once with sanitized filename
        let t = store.take(&id, "cookie-a", now).expect("redeem");
        assert_eq!(t.filename, "shadowevil.pcap");
        // Replay fails
        assert!(store.take(&id, "cookie-a", now).is_none());
    }
}
