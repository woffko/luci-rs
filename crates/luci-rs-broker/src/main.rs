//! `luci-rs-broker` privileged companion daemon entrypoint.

#![forbid(unsafe_code)]

use luci_rs_broker::cutover::{CutoverTimings, SystemHost};
use luci_rs_broker::fs_safe::run_bounded_command;
use luci_rs_broker::peercred::lookup_account;
use luci_rs_broker::server::{serve, BrokerEngine};
use luci_rs_broker::ubus_bridge::NativeUbus;
use luci_rs_plugin_sdk::{PluginRegistry, PluginRoots, DEFAULT_PLUGINS_DIR};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::DEFAULT_SOCKET as DEFAULT_UBUS_SOCKET;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

const DEFAULT_BROKER_SOCKET: &str = "/var/run/luci-rs-broker/broker.sock";
const DEFAULT_STAGING_DIR: &str = "/var/run/luci-rs-broker/staging";
const DEFAULT_MENU_DIR: &str = "/usr/share/luci/menu.d";
const DEFAULT_ACL_DIR: &str = "/usr/share/rpcd/acl.d";
const DEFAULT_GATEWAY_USER: &str = "luci-rs";

struct Config {
    socket: PathBuf,
    ubus_socket: PathBuf,
    menu_dir: PathBuf,
    acl_dir: PathBuf,
    plugins_dir: PathBuf,
    staging_dir: PathBuf,
    gateway_user: String,
    policy_mode: PolicyMode,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_BROKER_SOCKET),
            ubus_socket: PathBuf::from(DEFAULT_UBUS_SOCKET),
            menu_dir: PathBuf::from(DEFAULT_MENU_DIR),
            acl_dir: PathBuf::from(DEFAULT_ACL_DIR),
            plugins_dir: PathBuf::from(DEFAULT_PLUGINS_DIR),
            staging_dir: PathBuf::from(DEFAULT_STAGING_DIR),
            gateway_user: DEFAULT_GATEWAY_USER.to_owned(),
            policy_mode: PolicyMode::Enforcing,
        }
    }
}

fn parse_policy_mode(raw: &str) -> Option<PolicyMode> {
    match raw {
        "enforcing" => Some(PolicyMode::Enforcing),
        "learning" => Some(PolicyMode::Learning),
        "admin-unrestricted" => Some(PolicyMode::AdminUnrestricted),
        _ => None,
    }
}

/// What a look-up of `luci-rs.main.policy_mode` found.
#[derive(Debug, PartialEq, Eq)]
enum UciPolicyMode {
    Value(String),
    /// UCI answered: the option is not set.
    Unset,
    /// UCI could not be asked (no `uci` program, time-out).
    Unavailable,
}

/// Policy mode to use after a reload. The init script starts the daemon with
/// the UCI value (default `enforcing`); a reload follows the same source, so a
/// changed setting applies without a restart. When UCI cannot be asked or
/// holds an unknown value, the running mode is kept.
fn policy_mode_after_reload(current: PolicyMode, found: &UciPolicyMode) -> PolicyMode {
    match found {
        UciPolicyMode::Value(raw) => parse_policy_mode(raw.trim()).unwrap_or_else(|| {
            warn!(value = %raw.trim(), "unknown policy_mode in UCI; keeping the current mode");
            current
        }),
        UciPolicyMode::Unset => PolicyMode::Enforcing,
        UciPolicyMode::Unavailable => current,
    }
}

async fn read_uci_policy_mode() -> UciPolicyMode {
    let args = [
        "-q".to_owned(),
        "get".to_owned(),
        "luci-rs.main.policy_mode".to_owned(),
    ];
    match run_bounded_command("/sbin/uci", &args, Duration::from_secs(3), 256).await {
        Ok(out) if out.code == Some(0) => {
            UciPolicyMode::Value(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Ok(out) if out.code == Some(1) => UciPolicyMode::Unset,
        _ => UciPolicyMode::Unavailable,
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut next_val = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match flag.as_str() {
            "--socket" => cfg.socket = PathBuf::from(next_val("--socket")?),
            "--ubus" => cfg.ubus_socket = PathBuf::from(next_val("--ubus")?),
            "--menu-dir" => cfg.menu_dir = PathBuf::from(next_val("--menu-dir")?),
            "--acl-dir" => cfg.acl_dir = PathBuf::from(next_val("--acl-dir")?),
            "--plugins-dir" => cfg.plugins_dir = PathBuf::from(next_val("--plugins-dir")?),
            "--staging-dir" => cfg.staging_dir = PathBuf::from(next_val("--staging-dir")?),
            "--gateway-user" => cfg.gateway_user = next_val("--gateway-user")?,
            "--policy-mode" => {
                let raw = next_val("--policy-mode")?;
                cfg.policy_mode = parse_policy_mode(&raw).ok_or_else(|| {
                    format!(
                        "unknown --policy-mode {raw:?} (use enforcing|learning|admin-unrestricted)"
                    )
                })?;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: luci-rs-broker [--socket PATH] [--ubus PATH] [--menu-dir DIR] \
                     [--acl-dir DIR] [--plugins-dir DIR] [--staging-dir DIR] [--gateway-user USER] \
                     [--policy-mode enforcing|learning|admin-unrestricted]"
                        .into(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .without_time()
        .init();

    // Before anything else: without a handler the signal ends the process, and
    // a package that was just installed may send one while this one starts.
    let sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("luci-rs-broker: {msg}");
            std::process::exit(2);
        }
    };

    let (mut menu, menu_errs) = MenuIndex::load_dir(&cfg.menu_dir);
    for err in &menu_errs {
        warn!("menu load: {err}");
    }
    let (acls, acl_errs) = AclSet::load_dir(&cfg.acl_dir);
    for err in &acl_errs {
        warn!("acl load: {err}");
    }
    menu.register_builtin_native_modules(&acls);
    let plugin_roots = PluginRoots {
        apps: cfg.plugins_dir,
        ..PluginRoots::default()
    };
    let (plugins, plugin_errs) = PluginRegistry::load_with_roots(&plugin_roots);
    for err in &plugin_errs {
        warn!("plugin load: {err}");
    }
    plugins.apply_to_menu(&mut menu);
    info!(
        routes = menu.entries.len(),
        acl_groups = acls.groups.len(),
        plugins = plugins.summaries().len(),
        mode = ?cfg.policy_mode,
        "loaded OpenWrt menu.d, acl.d, and native plugins"
    );

    let mut allowed_uids = vec![0u32];
    let mut socket_gid = None;
    let mut gateway_uid = None;
    match lookup_account(Path::new("/etc/passwd"), &cfg.gateway_user) {
        Ok(Some((uid, gid))) => {
            allowed_uids.push(uid);
            socket_gid = Some(gid);
            gateway_uid = Some(uid);
            info!(user = %cfg.gateway_user, uid, gid, "resolved gateway peer account");
        }
        Ok(None) => {
            warn!(
                user = %cfg.gateway_user,
                "gateway account not found in /etc/passwd; allowing root peer only"
            );
        }
        Err(e) => {
            error!("failed to read /etc/passwd: {e}");
            std::process::exit(1);
        }
    }

    let firewall = CapabilityFirewall::new(acls, &menu, cfg.policy_mode);
    let engine = Arc::new(
        BrokerEngine::new(
            NativeUbus::new(cfg.ubus_socket),
            firewall,
            cfg.staging_dir,
            Some(0),
        )
        // The daemon acts on the real system for the server-mode cutover.
        .with_cutover_host(
            Arc::new(SystemHost::new(gateway_uid)),
            CutoverTimings::default(),
        )
        .with_gateway_gid(socket_gid),
    );
    engine.reload_plugins(plugins, plugin_roots.clone()).await;

    // Handle SIGHUP gracefully (e.g. `uci commit luci-rs` procd reload trigger) by
    // hot-reloading menu.d and acl.d in-place without dropping active user sessions!
    {
        let eng_reload = Arc::clone(&engine);
        let menu_dir = cfg.menu_dir.clone();
        let acl_dir = cfg.acl_dir.clone();
        let mut mode = cfg.policy_mode;
        tokio::spawn(async move {
            let Some(mut sighup) = sighup else {
                return;
            };
            while sighup.recv().await.is_some() {
                let next_mode = policy_mode_after_reload(mode, &read_uci_policy_mode().await);
                if next_mode != mode {
                    info!(from = ?mode, to = ?next_mode, "policy mode changed on reload");
                    mode = next_mode;
                }
                let md = menu_dir.clone();
                let ad = acl_dir.clone();
                let roots = plugin_roots.clone();
                let load_res = tokio::task::spawn_blocking(move || {
                    let (mut next_menu, menu_errs) = MenuIndex::load_dir(&md);
                    for err in &menu_errs {
                        warn!("menu.d load on reload: {err}");
                    }
                    let (next_acls, acl_errs) = AclSet::load_dir(&ad);
                    for err in &acl_errs {
                        warn!("acl.d load on reload: {err}");
                    }
                    next_menu.register_builtin_native_modules(&next_acls);
                    let (next_plugins, plugin_errs) = PluginRegistry::load_with_roots(&roots);
                    for err in &plugin_errs {
                        warn!("plugin load on reload: {err}");
                    }
                    next_plugins.apply_to_menu(&mut next_menu);
                    let routes = next_menu.entries.len();
                    let next_fw = CapabilityFirewall::new(next_acls, &next_menu, mode);
                    (routes, next_fw, next_plugins)
                })
                .await;
                match load_res {
                    Ok((routes, next_fw, next_plugins)) => {
                        eng_reload.reload_firewall(next_fw).await;
                        eng_reload
                            .reload_plugins(next_plugins, plugin_roots.clone())
                            .await;
                        info!(
                            routes,
                            mode = ?mode,
                            "reloaded OpenWrt menu.d, acl.d, and native plugins on SIGHUP (sessions preserved)"
                        );
                    }
                    Err(e) => warn!("reload failed, the previous policy stays in force: {e}"),
                }
            }
        });
    }

    if let Err(e) = serve(&cfg.socket, allowed_uids, socket_gid, engine).await {
        error!("broker server exited with error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_follows_the_uci_policy_mode() {
        use PolicyMode::{AdminUnrestricted, Enforcing, Learning};
        let value = |v: &str| UciPolicyMode::Value(v.to_owned());

        assert_eq!(
            policy_mode_after_reload(Learning, &value("enforcing\n")),
            Enforcing
        );
        assert_eq!(
            policy_mode_after_reload(Enforcing, &value("learning\n")),
            Learning
        );
        assert_eq!(
            policy_mode_after_reload(Enforcing, &value("admin-unrestricted")),
            AdminUnrestricted
        );
        // Not set: the init script's default.
        assert_eq!(
            policy_mode_after_reload(Learning, &UciPolicyMode::Unset),
            Enforcing
        );
        // Unknown value or no answer: nothing changes.
        assert_eq!(
            policy_mode_after_reload(Learning, &value("permissive")),
            Learning
        );
        assert_eq!(policy_mode_after_reload(Enforcing, &value("")), Enforcing);
        assert_eq!(
            policy_mode_after_reload(Learning, &UciPolicyMode::Unavailable),
            Learning
        );
    }
}
