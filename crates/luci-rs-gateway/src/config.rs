//! Configuration for unprivileged `luci-rs` gateway (CLI flags + env vars).

use luci_rs_plugin_sdk::PluginRoots;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_BROKER_SOCK: &str = "/var/run/luci-rs-broker/broker.sock";
pub const DEFAULT_WWW_ROOT: &str = "/www";
pub const DEFAULT_MENU_DIR: &str = "/usr/share/luci/menu.d";
pub const DEFAULT_ACL_DIR: &str = "/usr/share/rpcd/acl.d";
pub const DEFAULT_LMO_DIR: &str = "/usr/lib/lua/luci/i18n";
pub const DEFAULT_PLUGINS_DIR: &str = "/usr/share/luci-rs/apps";
pub const DEFAULT_TLS_CERT: &str = "/etc/luci-rs/cert.pem";
pub const DEFAULT_TLS_KEY: &str = "/etc/luci-rs/key.pem";
pub const DEFAULT_TTYD_UPSTREAM: &str = "ws://127.0.0.1:7681/ws";

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub listen_https: Option<SocketAddr>,
    pub listen_http: Option<SocketAddr>,
    /// Coexistence mode (bind `:8443` alongside existing `uhttpd` on `:80`/`:443`).
    pub coexist: bool,
    pub broker_sock: PathBuf,
    pub www_root: PathBuf,
    pub menu_dir: PathBuf,
    pub acl_dir: PathBuf,
    pub lmo_dir: PathBuf,
    pub shell_lmo_dir: PathBuf,
    pub plugins_dir: PathBuf,
    /// Directory that the sockets of external plugins must live in.
    pub plugin_socket_root: PathBuf,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub ttyd_upstream: String,
    /// Optional explicit allowlist of valid `Host` header values (without port).
    /// When empty, any syntactically valid RFC 1123 hostname / IPv4 / IPv6 literal is accepted.
    pub allowed_hosts: Vec<String>,
    /// Set `Secure` attribute on session cookie (automatically true whenever HTTPS is enabled).
    pub secure_cookies: bool,
    /// Redirect HTTP requests to HTTPS when both listeners are active.
    pub redirect_http_to_https: bool,
    /// The pair to serve as long as the other one cannot be used.
    pub fallback_cert: Option<PathBuf>,
    pub fallback_key: Option<PathBuf>,
    /// `--generate-cert`: write a self-signed certificate and key to
    /// `tls_cert` / `tls_key` and exit (run by the init script as root).
    #[cfg(feature = "ephemeral-cert")]
    pub generate_cert: bool,
    /// `--cert-name`: host names and addresses for the generated certificate.
    #[cfg(feature = "ephemeral-cert")]
    pub cert_names: Vec<String>,
    /// A proxied WebSocket session without payload in either direction for
    /// this long is closed. Not a command-line option.
    pub ws_idle_timeout: Duration,
    /// How often a proxied WebSocket session checks its idle time and whether
    /// its login session still exists. Not a command-line option.
    pub ws_session_check_interval: Duration,
    /// How often a browser with a plugin session is asked whether it is still
    /// there. Without a sign of life for three times as long, or a third of
    /// that without taking anything, the session ends.
    pub ws_ping_interval: Duration,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            listen_https: Some(SocketAddr::from(([0, 0, 0, 0], 443))),
            listen_http: Some(SocketAddr::from(([0, 0, 0, 0], 80))),
            coexist: false,
            broker_sock: PathBuf::from(DEFAULT_BROKER_SOCK),
            www_root: PathBuf::from(DEFAULT_WWW_ROOT),
            menu_dir: PathBuf::from(DEFAULT_MENU_DIR),
            acl_dir: PathBuf::from(DEFAULT_ACL_DIR),
            lmo_dir: PathBuf::from(DEFAULT_LMO_DIR),
            shell_lmo_dir: PathBuf::from("/usr/share/luci-rs/i18n"),
            plugins_dir: PathBuf::from(DEFAULT_PLUGINS_DIR),
            plugin_socket_root: PathBuf::from(luci_rs_plugin_sdk::PLUGIN_SOCKET_ROOT),
            tls_cert: PathBuf::from(DEFAULT_TLS_CERT),
            tls_key: PathBuf::from(DEFAULT_TLS_KEY),
            ttyd_upstream: DEFAULT_TTYD_UPSTREAM.to_owned(),
            allowed_hosts: Vec::new(),
            secure_cookies: true,
            redirect_http_to_https: true,
            fallback_cert: None,
            fallback_key: None,
            #[cfg(feature = "ephemeral-cert")]
            generate_cert: false,
            #[cfg(feature = "ephemeral-cert")]
            cert_names: Vec::new(),
            ws_idle_timeout: Duration::from_secs(30 * 60),
            ws_session_check_interval: Duration::from_secs(30),
            ws_ping_interval: Duration::from_secs(30),
        }
    }
}

impl GatewayConfig {
    /// Where the plugins and what they name have to be.
    pub fn plugin_roots(&self) -> PluginRoots {
        PluginRoots {
            apps: self.plugins_dir.clone(),
            sockets: self.plugin_socket_root.clone(),
            ..PluginRoots::default()
        }
    }

    /// The pair to serve while the configured one cannot be used.
    pub fn fallback_pair(&self) -> Option<(&Path, &Path)> {
        Some((
            self.fallback_cert.as_deref()?,
            self.fallback_key.as_deref()?,
        ))
    }

    /// Parses CLI flags and environment overrides.
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut cfg = Self::default();
        if let Ok(sock) = std::env::var("LUCI_RS_BROKER_SOCK") {
            cfg.broker_sock = PathBuf::from(sock);
        }
        if let Ok(www) = std::env::var("LUCI_RS_WWW_ROOT") {
            cfg.www_root = PathBuf::from(www);
        }
        if let Ok(ttyd) = std::env::var("LUCI_RS_TTYD_UPSTREAM") {
            cfg.ttyd_upstream = ttyd;
        }

        let mut it = args.into_iter().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--coexist" => {
                    cfg.coexist = true;
                    cfg.listen_https = Some(SocketAddr::from(([0, 0, 0, 0], 8443)));
                    cfg.listen_http = None;
                    cfg.redirect_http_to_https = false;
                }
                "--no-https" => {
                    cfg.listen_https = None;
                    cfg.redirect_http_to_https = false;
                    cfg.secure_cookies = false;
                }
                "--no-http" => {
                    cfg.listen_http = None;
                }
                "--no-redirect" => {
                    cfg.redirect_http_to_https = false;
                }
                "--listen-https" => {
                    let v = it.next().ok_or("--listen-https requires an address")?;
                    cfg.listen_https = Some(
                        v.parse()
                            .map_err(|e| format!("invalid --listen-https '{v}': {e}"))?,
                    );
                }
                "--listen-http" => {
                    let v = it.next().ok_or("--listen-http requires an address")?;
                    cfg.listen_http = Some(
                        v.parse()
                            .map_err(|e| format!("invalid --listen-http '{v}': {e}"))?,
                    );
                }
                "--broker-sock" => {
                    cfg.broker_sock =
                        PathBuf::from(it.next().ok_or("--broker-sock requires a path")?);
                }
                "--www-root" => {
                    cfg.www_root = PathBuf::from(it.next().ok_or("--www-root requires a path")?);
                }
                "--menu-dir" => {
                    cfg.menu_dir = PathBuf::from(it.next().ok_or("--menu-dir requires a path")?);
                }
                "--acl-dir" => {
                    cfg.acl_dir = PathBuf::from(it.next().ok_or("--acl-dir requires a path")?);
                }
                "--lmo-dir" => {
                    cfg.lmo_dir = PathBuf::from(it.next().ok_or("--lmo-dir requires a path")?);
                }
                "--plugins-dir" => {
                    cfg.plugins_dir =
                        PathBuf::from(it.next().ok_or("--plugins-dir requires a path")?);
                }
                "--tls-cert" => {
                    cfg.tls_cert = PathBuf::from(it.next().ok_or("--tls-cert requires a path")?);
                }
                "--tls-key" => {
                    cfg.tls_key = PathBuf::from(it.next().ok_or("--tls-key requires a path")?);
                }
                "--fallback-cert" => {
                    let path = it.next().ok_or("--fallback-cert requires a path")?;
                    cfg.fallback_cert = Some(PathBuf::from(path));
                }
                "--fallback-key" => {
                    let path = it.next().ok_or("--fallback-key requires a path")?;
                    cfg.fallback_key = Some(PathBuf::from(path));
                }
                "--ttyd-upstream" => {
                    cfg.ttyd_upstream = it.next().ok_or("--ttyd-upstream requires a ws:// URL")?;
                }
                "--allow-host" => {
                    let h = it.next().ok_or("--allow-host requires a hostname or IP")?;
                    cfg.allowed_hosts.push(h.to_ascii_lowercase());
                }
                #[cfg(feature = "ephemeral-cert")]
                "--generate-cert" => {
                    cfg.generate_cert = true;
                }
                #[cfg(feature = "ephemeral-cert")]
                "--cert-name" => {
                    let n = it
                        .next()
                        .ok_or("--cert-name requires a host name or address")?;
                    cfg.cert_names.push(n);
                }
                "--help" | "-h" => {
                    return Err(Self::usage());
                }
                other => return Err(format!("unknown flag: {other}\n\n{}", Self::usage())),
            }
        }
        if cfg.listen_https.is_some() {
            cfg.secure_cookies = true;
        }
        Ok(cfg)
    }

    pub fn usage() -> String {
        [
            "Usage: luci-rs [OPTIONS]",
            "  --coexist                  Bind HTTPS on 0.0.0.0:8443 alongside existing uhttpd",
            "  --listen-https ADDR        HTTPS listen address (default 0.0.0.0:443)",
            "  --listen-http ADDR         HTTP listen address (default 0.0.0.0:80)",
            "  --no-https                 Serve plain HTTP only (local dev/testing)",
            "  --no-http                  Disable HTTP listener",
            "  --no-redirect              Serve app on HTTP instead of redirecting to HTTPS",
            "  --broker-sock PATH         Broker Unix socket (default /var/run/luci-rs-broker/broker.sock)",
            "  --www-root PATH            LuCI static root (default /www)",
            "  --menu-dir PATH            menu.d directory (default /usr/share/luci/menu.d)",
            "  --acl-dir PATH             acl.d directory (default /usr/share/rpcd/acl.d)",
            "  --lmo-dir PATH             .lmo translations directory (default /usr/lib/lua/luci/i18n)",
            "  --plugins-dir PATH         Native plugin manifests directory (default /usr/share/luci-rs/apps)",
            "  --tls-cert PATH            TLS certificate, PEM or DER",
            "  --tls-key PATH             TLS private key, PEM or DER",
            "  --fallback-cert PATH       Certificate to serve while the other one is missing or unusable",
            "  --fallback-key PATH        Private key of the fallback certificate",
            #[cfg(feature = "ephemeral-cert")]
            "  --generate-cert            Write a self-signed certificate and key to the two paths, then exit",
            #[cfg(feature = "ephemeral-cert")]
            "  --cert-name NAME           Host name or address for --generate-cert (repeatable)",
            "  --ttyd-upstream URL        Local ttyd WebSocket URL (default ws://127.0.0.1:7681/ws)",
            "  --allow-host HOST          Restrict Host header allowlist (repeatable)",
        ]
        .join("\n")
    }
}
