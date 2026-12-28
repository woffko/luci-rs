//! Gateway security primitives: Host validation, CSP profiles, cookies,
//! CSRF/Origin validation, and single-use download tickets.

use axum::http::{header, HeaderMap, Uri};
use luci_rs_policy::CspProfile;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

pub const SESSION_COOKIE_NAME: &str = "luci_rs_sid";
const DOWNLOAD_TICKET_TTL: Duration = Duration::from_secs(30);
const MAX_ACTIVE_TICKETS: usize = 512;
/// Unredeemed tickets one session may hold at a time. Well below
/// [`MAX_ACTIVE_TICKETS`], so one session cannot use up the whole table and
/// block downloads for everybody else, and above what one page asks for at
/// once: the statistics pages read some fifty plugin definitions in parallel
/// with `fs.read_direct()`.
pub const MAX_TICKETS_PER_SESSION: usize = 128;

/// The address that per-client limits are counted against: an IPv4 address
/// as it is, an IPv6 address reduced to its /64 (one host usually owns the
/// whole prefix). IPv4-mapped IPv6 addresses count as IPv4.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// One address of a client; an IPv4-mapped IPv6 address is the IPv4 address.
pub fn client_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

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
    parse_host_port(raw_host, allowed_hosts).map(|(host, _)| host)
}

/// Like [`validate_host_header`], and also returns the explicit port, if any.
pub fn parse_host_port(raw_host: &str, allowed_hosts: &[String]) -> Option<(String, Option<u16>)> {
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

    let mut explicit_port: Option<u16> = None;
    let (host_bare, is_ipv6) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            explicit_port = Some(port);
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
        explicit_port = Some(port);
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
        && !allowed_hosts.iter().any(|a| {
            let trimmed = a.trim().trim_matches(['[', ']']);
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                ip.to_string().eq_ignore_ascii_case(&host_bare)
            } else {
                without_final_dot(trimmed).eq_ignore_ascii_case(without_final_dot(&host_bare))
            }
        })
    {
        return None;
    }

    if is_ipv6 {
        Some((format!("[{host_bare}]"), explicit_port))
    } else {
        Some((host_bare, explicit_port))
    }
}

/// `_` is no letter of a host name on the internet, but the System page of LuCI
/// takes one, and a browser opens `https://my_router.lan/`.
fn is_valid_host_or_ipv4(h: &str) -> bool {
    let h = without_final_dot(h);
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
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return false;
        }
    }
    true
}

/// `router.lan.` is the full name of `router.lan`. To a browser the two are
/// different origins, so the dot stays everywhere but in comparisons with
/// configured names.
fn without_final_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

/// Extracts the request host authority from HTTP/1.1 `Host` header OR HTTP/2 `:authority` (URI).
pub fn extract_request_host<'a>(headers: &'a HeaderMap, uri: &'a Uri) -> Option<&'a str> {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
}

/// Transport a request arrived on. Each listener stores it as a request
/// extension; it is the scheme half of the request's own origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestScheme {
    Http,
    Https,
}

impl RequestScheme {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for RequestScheme {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        // A request that no listener marked is judged as HTTPS: the stricter
        // reading (a plain-HTTP origin is then rejected).
        Ok(parts
            .extensions
            .get::<RequestScheme>()
            .copied()
            .unwrap_or(RequestScheme::Https))
    }
}

/// Validates `Origin` (and `Sec-Fetch-Site`) against the request's own origin:
/// the scheme of the listener it arrived on plus its `Host` / HTTP/2 `:authority`.
///
/// Scheme, host and effective port must all match (a missing port means the
/// scheme's default). A page on another port of the same host, or a plain-HTTP
/// page of the same host, is a different origin and is rejected.
/// When `require_origin` is true (e.g. WebSocket upgrade), missing `Origin` is rejected.
pub fn validate_same_origin(
    headers: &HeaderMap,
    uri: &Uri,
    scheme: RequestScheme,
    allowed_hosts: &[String],
    require_origin: bool,
) -> bool {
    let Some(host_raw) = extract_request_host(headers, uri) else {
        return false;
    };
    let Some((expected_host, host_port)) = parse_host_port(host_raw, allowed_hosts) else {
        return false;
    };
    let expected_port = host_port.unwrap_or(scheme.default_port());

    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin_hdr) = origins.next() {
        if origins.next().is_some() {
            return false;
        }
        let Ok(origin_val) = origin_hdr.to_str() else {
            return false;
        };
        let (origin_scheme, origin_authority) =
            if let Some(rest) = origin_val.strip_prefix("https://") {
                (RequestScheme::Https, rest)
            } else if let Some(rest) = origin_val.strip_prefix("http://") {
                (RequestScheme::Http, rest)
            } else {
                // Includes the opaque origin `null` of sandboxed frames.
                return false;
            };
        let Some((origin_host, origin_port)) = parse_host_port(origin_authority, allowed_hosts)
        else {
            return false;
        };
        return origin_scheme == scheme
            && origin_host.eq_ignore_ascii_case(&expected_host)
            && origin_port.unwrap_or(origin_scheme.default_port()) == expected_port;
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

/// Policy of the pages that a plugin brings along (`/app/<id>/`). They run in
/// the origin of the shell, so this only keeps foreign code out of them: it is
/// no sandbox, and a plugin's own scripts have the rights of the shell.
pub const PLUGIN_PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'";

/// The HTTPS ports between which the Web Server page moves this server:
/// the standard port when it replaces uhttpd, 8443 next to it.
pub const SWITCH_HTTPS_PORTS: [u16; 2] = [443, 8443];

/// The origins of this host on [`SWITCH_HTTPS_PORTS`]. `host` is a value
/// [`validate_host_header`] returned.
pub fn sibling_origins(host: &str) -> [String; 2] {
    SWITCH_HTTPS_PORTS.map(|port| {
        if port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{port}")
        }
    })
}

/// [`shell_csp`] for one request. While the server moves to the other port,
/// the shell asks `/api/health` there whether it has arrived, so
/// `connect-src` also names this host on those two ports and nothing else.
pub fn shell_csp_for_host(host: Option<&str>) -> String {
    let Some(host) = host else {
        return shell_csp().to_owned();
    };
    let extra = SWITCH_HTTPS_PORTS.map(|port| format!("https://{host}:{port}"));
    shell_csp().replace(
        "connect-src 'self';",
        &format!("connect-src 'self' {};", extra.join(" ")),
    )
}

/// `'self'` and the origin of the request by name, for the policy of a document
/// that has an opaque origin. `host` is a value [`parse_host_port`] returned.
/// Browsers ignore the name if it is an IPv6 address or has an underscore; then
/// `'self'` alone counts, which is not enough for WebKit.
pub fn own_sources(host: &str, port: Option<u16>, scheme: RequestScheme) -> String {
    let scheme = scheme.name();
    match port {
        Some(port) => format!("'self' {scheme}://{host}:{port}"),
        None => format!("'self' {scheme}://{host}"),
    }
}

/// Sandbox flags of app documents: scripts, forms and downloads as before;
/// `allow-modals` for the `confirm()` / `alert()` dialogs some LuCI pages use
/// (firmware reset, file browser, key regeneration), which the browser labels
/// as coming from an embedded page.
pub const SANDBOX_FLAGS: &str = "allow-scripts allow-forms allow-downloads allow-modals";

/// Strict per-app Content-Security-Policy for a `null`-origin sandboxed iframe
/// (NO `'unsafe-eval'`, NO inline scripts; narrow `connect-src`/`frame-src` per `CspProfile`).
pub fn sandbox_csp(app_id: &str) -> String {
    sandbox_csp_for_request(app_id, None, None, RequestScheme::Https, None, false)
}

/// Request-aware variant of [`sandbox_csp`]:
/// - Names the origin of the request next to `'self'`. The document has an
///   opaque origin, and WebKit (Safari, every browser on iOS) compares `'self'`
///   with that one, so it would load neither scripts nor styles of the page.
/// - When `luci-app-attendedsysupgrade`'s `11_upgrades.js` status card is
///   installed, permits `luci-mod-status-index` to query
///   `https://downloads.openwrt.org`.
/// - For `luci-app-ttyd`, allows framing the validated same-host `ttyd` port
///   (never `*`, never external hosts, and never an `http://` downgrade when
///   served over HTTPS).
pub fn sandbox_csp_for_request(
    app_id: &str,
    request_host: Option<&str>,
    request_port: Option<u16>,
    scheme: RequestScheme,
    ttyd_port: Option<u16>,
    allow_overview_upgrades: bool,
) -> String {
    let mut profile = CspProfile::for_app(app_id);
    let host = request_host.filter(|host| validate_host_header(host, &[]).is_some());
    let proto = scheme.name();
    if app_id == "luci-mod-status-index" && allow_overview_upgrades {
        let dl = "https://downloads.openwrt.org".to_owned();
        if !profile.connect_src.contains(&dl) {
            profile.connect_src.push(dl);
        }
    }
    if app_id == "luci-app-ttyd" {
        if let (Some(host), Some(port)) = (host, ttyd_port) {
            if port > 0 {
                let origin = format!("{proto}://{host}:{port}");
                if !profile.frame_src.contains(&origin) {
                    profile.frame_src.push(origin);
                }
            }
        }
    }
    let own = host.map_or("'self'".to_owned(), |host| {
        own_sources(host, request_port, scheme)
    });
    for source in &mut profile.frame_src {
        if source == "'self'" {
            source.clone_from(&own);
        }
    }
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
    // The `sandbox` directive gives the document an opaque origin even when
    // it is opened outside the shell's sandboxed iframe (a direct link, a new
    // tab). Its flags must stay equal to the iframe's `sandbox` attribute and
    // must never contain `allow-same-origin`.
    format!(
        "sandbox {SANDBOX_FLAGS}; default-src 'none'; script-src {own}; style-src {own} 'unsafe-inline'; img-src {own} data: blob:; font-src {own} data:; connect-src {connect}; frame-src {frame}; frame-ancestors 'self'; base-uri 'none'; form-action 'none'; object-src 'none'"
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
        let cookie_hash = sha256_bytes(cookie.as_bytes());
        let held = self
            .tickets
            .values()
            .filter(|t| t.cookie_hash == cookie_hash)
            .count();
        if held >= MAX_TICKETS_PER_SESSION {
            return Err("too many pending download tickets for this session");
        }
        if self.tickets.len() >= MAX_ACTIVE_TICKETS {
            return Err("too many pending download tickets");
        }
        let id = random_hex_256().map_err(|_| "entropy source unavailable")?;
        self.tickets.insert(
            id.clone(),
            DownloadTicket {
                cookie_hash,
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
    fn shell_csp_names_only_this_host_on_the_two_switch_ports() {
        assert_eq!(shell_csp_for_host(None), shell_csp());
        let csp = shell_csp_for_host(Some("router.lan"));
        assert!(csp.contains("connect-src 'self' https://router.lan:443 https://router.lan:8443;"));
        assert_eq!(csp.matches("router.lan").count(), 2);
        assert!(shell_csp_for_host(Some("[fd00::1]"))
            .contains("connect-src 'self' https://[fd00::1]:443 https://[fd00::1]:8443;"));
        assert_eq!(
            sibling_origins("router.lan"),
            [
                "https://router.lan".to_owned(),
                "https://router.lan:8443".to_owned()
            ]
        );
    }

    #[test]
    fn client_key_keeps_ipv4_and_reduces_ipv6_to_its_64() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(client_key(v4), v4);
        let a: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_eq!(client_key(a), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        assert_ne!(client_key(a), client_key(other));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(client_key(mapped), v4);
    }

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

        // What LuCI lets a device be called, and the full form of a name. The
        // dot is a part of the origin that the browser sends.
        let mine = ["my_router.lan".to_owned()];
        for name in ["my_router.lan", "my_router.lan."] {
            assert_eq!(validate_host_header(name, &mine), Some(name.into()));
        }
        assert_eq!(
            validate_host_header("router.lan", &["router.lan.".into()]),
            Some("router.lan".into())
        );
        assert_eq!(validate_host_header("other_router.lan", &mine), None);

        // Injection / open-redirect payloads must be rejected
        for bad in [
            "",
            ".",
            "router..lan",
            "router.lan..",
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

    fn origin_ok(scheme: RequestScheme, host: &str, origin: Option<&str>, require: bool) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, host.parse().expect("host"));
        if let Some(o) = origin {
            headers.insert(header::ORIGIN, o.parse().expect("origin"));
        }
        let uri: Uri = "/api/x".parse().expect("uri");
        validate_same_origin(&headers, &uri, scheme, &["router.lan".into()], require)
    }

    #[test]
    fn same_origin_compares_scheme_host_and_effective_port() {
        use RequestScheme::{Http, Https};

        // Same origin, with explicit and implied default ports.
        assert!(origin_ok(
            Https,
            "router.lan:8443",
            Some("https://router.lan:8443"),
            true
        ));
        assert!(origin_ok(
            Https,
            "router.lan",
            Some("https://router.lan"),
            true
        ));
        assert!(origin_ok(
            Https,
            "router.lan:443",
            Some("https://router.lan"),
            true
        ));
        assert!(origin_ok(
            Https,
            "router.lan",
            Some("https://router.lan:443"),
            true
        ));
        assert!(origin_ok(
            Https,
            "ROUTER.lan:8443",
            Some("https://router.LAN:8443"),
            true
        ));
        assert!(origin_ok(
            Http,
            "router.lan:8080",
            Some("http://router.lan:8080"),
            true
        ));
        assert!(origin_ok(
            Http,
            "router.lan",
            Some("http://router.lan:80"),
            true
        ));

        // The four audit cases against a TLS listener reached as router.lan:8443.
        let host = "router.lan:8443";
        assert!(!origin_ok(Https, host, Some("https://router.lan"), true));
        assert!(!origin_ok(
            Https,
            host,
            Some("https://router.lan:4443"),
            true
        ));
        assert!(!origin_ok(
            Https,
            host,
            Some("http://router.lan:8080"),
            true
        ));
        assert!(!origin_ok(Https, host, Some("https://evil.example"), true));

        // Plain HTTP origin of the same host and port never matches a TLS listener,
        // and the other way round.
        assert!(!origin_ok(
            Https,
            host,
            Some("http://router.lan:8443"),
            true
        ));
        assert!(!origin_ok(
            Http,
            "router.lan:8080",
            Some("https://router.lan:8080"),
            true
        ));
        assert!(!origin_ok(
            Https,
            "router.lan",
            Some("http://router.lan"),
            true
        ));

        // Opaque, malformed and non-web origins.
        for bad in [
            "null",
            "router.lan:8443",
            "https://router.lan:8443/",
            "https://router.lan:8443/path",
            "https://user@router.lan:8443",
            "https://router.lan:0",
            "ftp://router.lan:8443",
            "https://",
        ] {
            assert!(!origin_ok(Https, host, Some(bad), false), "{bad}");
        }

        // No Origin: rejected when required, otherwise decided by Sec-Fetch-Site.
        assert!(!origin_ok(Https, host, None, true));
        assert!(origin_ok(Https, host, None, false));
        let uri: Uri = "/api/x".parse().expect("uri");
        for (site, ok) in [
            ("same-origin", true),
            ("none", true),
            ("same-site", false),
            ("cross-site", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, "router.lan:8443".parse().expect("host"));
            headers.insert("sec-fetch-site", site.parse().expect("sfs"));
            assert_eq!(
                validate_same_origin(&headers, &uri, Https, &[], false),
                ok,
                "{site}"
            );
        }

        // Two Origin headers are never accepted.
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "router.lan:8443".parse().expect("host"));
        headers.append(
            header::ORIGIN,
            "https://router.lan:8443".parse().expect("o"),
        );
        headers.append(header::ORIGIN, "https://evil.example".parse().expect("o"));
        assert!(!validate_same_origin(&headers, &uri, Https, &[], false));

        // IPv6 literal with port.
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "[fd00::1]:8443".parse().expect("host"));
        headers.insert(header::ORIGIN, "https://[fd00::1]:8443".parse().expect("o"));
        assert!(validate_same_origin(&headers, &uri, Https, &[], true));
        headers.insert(header::ORIGIN, "https://[fd00::1]:9443".parse().expect("o"));
        assert!(!validate_same_origin(&headers, &uri, Https, &[], true));
    }

    #[test]
    fn iframe_sandbox_attribute_equals_the_csp_sandbox_flags() {
        let attr = format!("sandbox=\"{SANDBOX_FLAGS}\"");
        assert!(crate::assets::SHELL_HTML.contains(&attr));
    }

    #[test]
    fn per_app_sandbox_csp_never_allows_unsafe_eval_and_scopes_connect_src() {
        let kea = sandbox_csp("luci-app-kea");
        // The document is sandboxed by its own policy, without an origin.
        assert!(kea.starts_with("sandbox allow-scripts "));
        assert!(!kea.contains("allow-same-origin"));
        assert!(!kea.contains("unsafe-eval"));
        assert!(kea.contains("connect-src 'none'"));
        assert!(kea.contains("frame-src 'none'"));

        let asu = sandbox_csp("luci-app-attendedsysupgrade");
        assert!(!asu.contains("unsafe-eval"));
        assert!(asu.contains("https://sysupgrade.openwrt.org"));

        let adblock = sandbox_csp("luci-app-adblock");
        assert!(adblock.contains("frame-src 'self'"));
    }

    /// WebKit compares `'self'` with the opaque origin of the document, so the
    /// router has to be there by name as well, and nothing else.
    #[test]
    fn sandbox_csp_names_the_origin_of_the_request() {
        let csp = |app: &str, host, port, scheme| {
            sandbox_csp_for_request(app, host, port, scheme, None, false)
        };
        let page = csp(
            "luci-app-adblock",
            Some("router.lan"),
            Some(8443),
            RequestScheme::Https,
        );
        let own = "'self' https://router.lan:8443";
        for directive in [
            format!("script-src {own};"),
            format!("style-src {own} 'unsafe-inline';"),
            format!("img-src {own} data: blob:;"),
            format!("font-src {own} data:;"),
            format!("frame-src {own};"),
            "connect-src 'none';".into(),
            "frame-ancestors 'self';".into(),
        ] {
            assert!(page.contains(&directive), "{directive} in {page}");
        }
        let plain = csp("luci-app-kea", Some("[fd00::1]"), None, RequestScheme::Http);
        assert!(plain.contains("script-src 'self' http://[fd00::1];"));
        assert!(plain.contains("frame-src 'none';"));
        // Never something that could add a source or a directive.
        let odd = csp("luci-app-kea", Some("a; b"), Some(1), RequestScheme::Https);
        assert_eq!(odd, sandbox_csp("luci-app-kea"));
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

    #[test]
    fn download_tickets_are_limited_per_session() {
        let mut store = DownloadTicketStore::default();
        let now = Instant::now();
        let issue = |store: &mut DownloadTicketStore, cookie: &str, at: Instant| {
            store.issue(
                cookie,
                "luci-app-demo".into(),
                "/tmp/file".into(),
                1,
                2,
                3,
                "file".into(),
                at,
            )
        };

        let mut mine = Vec::new();
        for _ in 0..MAX_TICKETS_PER_SESSION {
            mine.push(issue(&mut store, "cookie-a", now).expect("within the limit"));
        }
        assert!(issue(&mut store, "cookie-a", now).is_err());
        // Another session is not affected by the first one's tickets.
        assert!(issue(&mut store, "cookie-b", now).is_ok());

        // Redeeming a ticket frees a place; so does expiry.
        assert!(store.take(&mine[0], "cookie-a", now).is_some());
        assert!(issue(&mut store, "cookie-a", now).is_ok());
        assert!(issue(&mut store, "cookie-a", now).is_err());
        let later = now + DOWNLOAD_TICKET_TTL + Duration::from_secs(1);
        assert!(issue(&mut store, "cookie-a", later).is_ok());

        // The table as a whole stays bounded, and no single session can fill it.
        let mut store = DownloadTicketStore::default();
        let mut issued = 0;
        for n in 0..(MAX_ACTIVE_TICKETS / MAX_TICKETS_PER_SESSION + 2) {
            for _ in 0..MAX_TICKETS_PER_SESSION {
                if issue(&mut store, &format!("cookie-{n}"), now).is_ok() {
                    issued += 1;
                }
            }
        }
        assert_eq!(issued, MAX_ACTIVE_TICKETS);
    }
}
