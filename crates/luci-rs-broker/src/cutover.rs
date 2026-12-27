//! Server-mode cutover: moving the WebUI between "next to uhttpd" and
//! "instead of uhttpd", with checks before and after and a rollback.
//!
//! The decisions are separated from the host operations ([`CutoverHost`]) so
//! that the sequence can be tested without init scripts. The production host
//! ([`SystemHost`]) identifies the owner of a listening port from `/proc`: a
//! port counts as taken over only when its listening socket belongs to the
//! luci-rs gateway executable, not merely when something accepts connections.

use crate::fs_safe::run_bounded_command;
use crate::ubus_bridge::BoxFuture;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{error, info, warn};

/// Installed path of the gateway executable.
pub const GATEWAY_EXE: &str = "/usr/bin/luci-rs";

/// The `luci-rs.main` listener settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerMode {
    pub coexist: bool,
    pub https_port: u16,
    pub http_port: u16,
    pub redirect_https: bool,
}

impl ServerMode {
    /// TCP ports the gateway listens on in this mode (see the init script:
    /// the plain-HTTP listener exists only when uhttpd is replaced).
    pub fn listen_ports(&self) -> Vec<u16> {
        if self.coexist {
            vec![self.https_port]
        } else {
            vec![self.https_port, self.http_port]
        }
    }

    /// Ports are limited to the standard web ports and the unprivileged
    /// range, so the WebUI can never be moved onto another service's port.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.https_port != 443 && self.https_port < 1024 {
            return Err("https_port must be 443 or in the range 1024-65535");
        }
        if self.http_port != 80 && self.http_port < 1024 {
            return Err("http_port must be 80 or in the range 1024-65535");
        }
        if !self.coexist && self.https_port == self.http_port {
            return Err("https_port and http_port must differ");
        }
        Ok(())
    }
}

/// Who holds the listening socket(s) of a TCP port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortOwner {
    Free,
    /// The luci-rs gateway.
    Gateway,
    Uhttpd,
    /// Any other program (its name, for the error message).
    Other(String),
}

/// Host operations the cutover needs.
pub trait CutoverHost: Send + Sync + std::fmt::Debug + 'static {
    /// `true` when `/etc/init.d/<service>` exists.
    fn has_service(&self, service: &str) -> bool;
    /// Runs `/etc/init.d/<service> <action>` and returns its exit code.
    fn service_action<'a>(
        &'a self,
        service: &'a str,
        action: &'a str,
    ) -> BoxFuture<'a, Option<i32>>;
    fn port_owner(&self, port: u16) -> BoxFuture<'_, PortOwner>;
    /// `true` when a listener can be bound to `ip` on this device (the
    /// address is assigned to one of its interfaces).
    fn address_is_local(&self, _ip: std::net::IpAddr) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
    /// Current PIDs of the luci-rs gateway process(es), if observable.
    /// Used to verify that `procd` actually spawned a fresh gateway after
    /// `restart` when `prev` and `target` share a listening port.
    fn gateway_pids(&self) -> BoxFuture<'_, BTreeSet<u32>> {
        Box::pin(async { BTreeSet::new() })
    }
    /// Writes and commits the listener settings (rollback path).
    fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, ()>;
}

/// Pauses and polling limits of a cutover.
#[derive(Debug, Clone, Copy)]
pub struct CutoverTimings {
    /// Wait before the first step, so the HTTP response that announced the
    /// switch can leave through the old listener.
    pub settle: Duration,
    pub poll_interval: Duration,
    /// Polls for a port to be released after a service stop.
    pub release_polls: u32,
    /// Polls for the gateway to own its new port after a restart.
    pub bind_polls: u32,
}

impl Default for CutoverTimings {
    fn default() -> Self {
        Self {
            settle: Duration::from_millis(600),
            poll_interval: Duration::from_millis(250),
            release_polls: 12,
            bind_polls: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutoverOutcome {
    Switched,
    /// The previous settings were restored; the text says why.
    RolledBack(String),
}

/// Check before anything is changed: every port the gateway is to listen on
/// must be free, already the gateway's, or (when uhttpd is being replaced)
/// held by uhttpd, which the cutover stops.
pub async fn precheck(host: &dyn CutoverHost, target: &ServerMode) -> Result<(), String> {
    if target.coexist && target.https_port == 443 && host.has_service("uhttpd") {
        return Err("port 443 is reserved for uhttpd in coexistence mode".to_owned());
    }
    for port in target.listen_ports() {
        match host.port_owner(port).await {
            PortOwner::Free | PortOwner::Gateway => {}
            PortOwner::Uhttpd if !target.coexist && host.has_service("uhttpd") => {}
            PortOwner::Uhttpd => return Err(format!("port {port} is in use by uhttpd")),
            PortOwner::Other(name) => return Err(format!("port {port} is in use by {name}")),
        }
    }
    Ok(())
}

async fn wait_for_owner(
    host: &dyn CutoverHost,
    port: u16,
    polls: u32,
    interval: Duration,
    accept: impl Fn(&PortOwner) -> bool,
) -> Result<(), PortOwner> {
    let mut last = PortOwner::Free;
    for attempt in 0..polls.max(1) {
        last = host.port_owner(port).await;
        if accept(&last) {
            return Ok(());
        }
        if attempt + 1 < polls {
            tokio::time::sleep(interval).await;
        }
    }
    Err(last)
}

fn describe(owner: &PortOwner) -> String {
    match owner {
        PortOwner::Free => "nothing".to_owned(),
        PortOwner::Gateway => "luci-rs".to_owned(),
        PortOwner::Uhttpd => "uhttpd".to_owned(),
        PortOwner::Other(name) => name.clone(),
    }
}

/// Performs the switch from `prev` to `target`. The settings of `target` are
/// already committed when this runs; on failure `prev` is written back.
pub async fn run_cutover(
    host: &dyn CutoverHost,
    prev: ServerMode,
    target: ServerMode,
    timings: CutoverTimings,
) -> CutoverOutcome {
    tokio::time::sleep(timings.settle).await;

    let uhttpd_present = host.has_service("uhttpd");
    let uhttpd_was_running =
        uhttpd_present && host.service_action("uhttpd", "running").await == Some(0);
    let uhttpd_was_enabled =
        uhttpd_present && host.service_action("uhttpd", "enabled").await == Some(0);
    let old_gateway_pids = host.gateway_pids().await;

    if target.coexist {
        // Back next to uhttpd: move the gateway first (this releases the
        // standard ports), start uhttpd only once the gateway has moved.
        host.service_action("luci-rs", "restart").await;
        if let Err(owner) = wait_for_gateway(host, &target, &old_gateway_pids, timings).await {
            let reason = format!(
                "luci-rs does not own port {} after the restart (held by {})",
                owner.0,
                describe(&owner.1)
            );
            error!("{reason}; rolling back");
            host.restore_mode(prev).await;
            host.service_action("luci-rs", "restart").await;
            return CutoverOutcome::RolledBack(reason);
        }
        // Only a return from the standard ports brings uhttpd back. A change
        // of the port while already next to it leaves uhttpd as the
        // administrator has it, which may be stopped and disabled.
        if uhttpd_present && !prev.coexist {
            host.service_action("uhttpd", "enable").await;
            host.service_action("uhttpd", "start").await;
        }
        info!(
            https_port = target.https_port,
            "luci-rs moved next to uhttpd"
        );
        return CutoverOutcome::Switched;
    }

    // Replacing uhttpd.
    if uhttpd_present {
        host.service_action("uhttpd", "stop").await;
        host.service_action("uhttpd", "disable").await;
    }
    // The ports must now be free (or the gateway's already). If something
    // else still holds one, the gateway could not bind it: write the old
    // mode back, start the gateway in it, then put uhttpd back. The restart
    // is needed although this function has not restarted the gateway yet:
    // the commit of the new mode made procd define the service anew (the
    // reload trigger of the init script), so by now it is running, or
    // failing to start, in the new mode.
    for port in target.listen_ports() {
        let released = wait_for_owner(
            host,
            port,
            timings.release_polls,
            timings.poll_interval,
            |o| matches!(o, PortOwner::Free | PortOwner::Gateway),
        )
        .await;
        if let Err(owner) = released {
            let reason = format!(
                "port {port} is still held by {} after stopping uhttpd",
                describe(&owner)
            );
            error!("{reason}; rolling back");
            host.restore_mode(prev).await;
            host.service_action("luci-rs", "restart").await;
            restore_uhttpd(host, uhttpd_present, uhttpd_was_running, uhttpd_was_enabled).await;
            return CutoverOutcome::RolledBack(reason);
        }
    }

    host.service_action("luci-rs", "restart").await;
    if let Err(owner) = wait_for_gateway(host, &target, &old_gateway_pids, timings).await {
        let reason = format!(
            "luci-rs does not own port {} after the restart (held by {})",
            owner.0,
            describe(&owner.1)
        );
        error!("{reason}; rolling back");
        host.restore_mode(prev).await;
        host.service_action("luci-rs", "restart").await;
        restore_uhttpd(host, uhttpd_present, uhttpd_was_running, uhttpd_was_enabled).await;
        return CutoverOutcome::RolledBack(reason);
    }
    info!(https_port = target.https_port, "luci-rs replaced uhttpd");
    CutoverOutcome::Switched
}

/// Waits until a restarted gateway owns every port of `mode`.
///
/// When `old_pids` is non-empty, also waits for the running gateway PID set to
/// differ from `old_pids` so an asynchronous `procd restart` cannot falsely
/// succeed while the previous process is still exiting on a shared port.
async fn wait_for_gateway(
    host: &dyn CutoverHost,
    mode: &ServerMode,
    old_pids: &BTreeSet<u32>,
    timings: CutoverTimings,
) -> Result<(), (u16, PortOwner)> {
    if !old_pids.is_empty() {
        for attempt in 0..timings.bind_polls.max(1) {
            let cur = host.gateway_pids().await;
            if !cur.is_empty() && cur.is_disjoint(old_pids) {
                break;
            }
            if attempt + 1 < timings.bind_polls {
                tokio::time::sleep(timings.poll_interval).await;
            }
        }
    }
    for port in mode.listen_ports() {
        wait_for_owner(host, port, timings.bind_polls, timings.poll_interval, |o| {
            *o == PortOwner::Gateway
        })
        .await
        .map_err(|owner| (port, owner))?;
    }
    Ok(())
}

async fn restore_uhttpd(
    host: &dyn CutoverHost,
    present: bool,
    was_running: bool,
    was_enabled: bool,
) {
    if !present {
        return;
    }
    if was_enabled || was_running {
        host.service_action("uhttpd", "enable").await;
    }
    if was_running {
        host.service_action("uhttpd", "start").await;
    }
}

/// Host that has no services and sees every port as free. The default of the
/// broker engine, so that nothing outside the process is touched unless the
/// daemon installs [`SystemHost`].
#[derive(Debug, Default)]
pub struct InertHost;

impl CutoverHost for InertHost {
    fn has_service(&self, _service: &str) -> bool {
        false
    }
    fn service_action<'a>(
        &'a self,
        _service: &'a str,
        _action: &'a str,
    ) -> BoxFuture<'a, Option<i32>> {
        Box::pin(async { None })
    }
    fn port_owner(&self, _port: u16) -> BoxFuture<'_, PortOwner> {
        Box::pin(async { PortOwner::Free })
    }
    fn restore_mode(&self, _mode: ServerMode) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// How a process is recognized as the luci-rs gateway.
#[derive(Debug, Clone)]
pub struct GatewayIdentity {
    /// Path of the gateway executable.
    pub exe: PathBuf,
    /// The dedicated (non-root) account the gateway runs as, when known.
    pub uid: Option<u32>,
}

impl GatewayIdentity {
    /// A process is the gateway when its executable is the installed gateway
    /// binary. Inside a procd jail the executable link can read differently
    /// from outside, so a process of the dedicated gateway account whose
    /// program name is the gateway's is accepted as well; only root can start
    /// a process under that account.
    fn matches(&self, exe: Option<&Path>, name: &str, uid: Option<u32>) -> bool {
        if exe == Some(self.exe.as_path()) {
            return true;
        }
        let own_name = self.exe.file_name().and_then(|n| n.to_str());
        match (self.uid, uid) {
            (Some(want), Some(got)) => want != 0 && want == got && own_name == Some(name),
            _ => false,
        }
    }
}

/// The real system: procd init scripts, `/sbin/uci` and `/proc`.
#[derive(Debug)]
pub struct SystemHost {
    gateway: GatewayIdentity,
}

impl SystemHost {
    pub fn new(gateway_uid: Option<u32>) -> Self {
        Self {
            gateway: GatewayIdentity {
                exe: PathBuf::from(GATEWAY_EXE),
                uid: gateway_uid,
            },
        }
    }
}

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl CutoverHost for SystemHost {
    fn has_service(&self, service: &str) -> bool {
        valid_service_name(service) && Path::new("/etc/init.d").join(service).is_file()
    }

    fn service_action<'a>(
        &'a self,
        service: &'a str,
        action: &'a str,
    ) -> BoxFuture<'a, Option<i32>> {
        Box::pin(async move {
            if !valid_service_name(service) {
                return None;
            }
            let timeout = match action {
                "restart" => Duration::from_secs(15),
                "start" | "stop" => Duration::from_secs(10),
                // Creating a key pair takes seconds on a slow CPU.
                "regen_cert" => Duration::from_secs(40),
                _ => Duration::from_secs(5),
            };
            let script = format!("/etc/init.d/{service}");
            match run_bounded_command(&script, &[action.to_owned()], timeout, 4096).await {
                Ok(out) => out.code,
                Err(e) => {
                    warn!(service, action, "init script failed: {e}");
                    None
                }
            }
        })
    }

    fn address_is_local(&self, ip: std::net::IpAddr) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || std::net::UdpSocket::bind((ip, 0)).is_ok())
                .await
                .unwrap_or(false)
        })
    }

    fn port_owner(&self, port: u16) -> BoxFuture<'_, PortOwner> {
        let gateway = self.gateway.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                port_owner_from_proc(Path::new("/proc"), port, &gateway)
            })
            .await
            .unwrap_or_else(|_| PortOwner::Other("unknown".to_owned()))
        })
    }

    fn gateway_pids(&self) -> BoxFuture<'_, BTreeSet<u32>> {
        let gateway = self.gateway.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                gateway_pids_from_proc(Path::new("/proc"), &gateway)
            })
            .await
            .unwrap_or_default()
        })
    }

    fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let flag = |b: bool| if b { 1 } else { 0 };
            for arg in [
                format!("luci-rs.main.coexist={}", flag(mode.coexist)),
                format!("luci-rs.main.https_port={}", mode.https_port),
                format!("luci-rs.main.http_port={}", mode.http_port),
                format!("luci-rs.main.redirect_https={}", flag(mode.redirect_https)),
            ] {
                if let Err(e) = run_bounded_command(
                    "/sbin/uci",
                    &["set".to_owned(), arg.clone()],
                    Duration::from_secs(3),
                    4096,
                )
                .await
                {
                    error!(arg, "rollback uci set failed: {e}");
                }
            }
            if let Err(e) = run_bounded_command(
                "/sbin/uci",
                &["commit".to_owned(), "luci-rs".to_owned()],
                Duration::from_secs(3),
                4096,
            )
            .await
            {
                error!("rollback uci commit failed: {e}");
            }
        })
    }
}

/// Lists all PIDs under `proc_root` matching the luci-rs gateway identity.
pub fn gateway_pids_from_proc(proc_root: &Path, gateway: &GatewayIdentity) -> BTreeSet<u32> {
    let mut pids = BTreeSet::new();
    let Ok(procs) = fs::read_dir(proc_root) else {
        return pids;
    };
    for entry in procs.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname
            .to_str()
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = proc_root.join(pid_str);
        let exe: Option<PathBuf> = fs::read_link(proc_dir.join("exe")).ok().map(|p| {
            match p.to_str().and_then(|t| t.strip_suffix(" (deleted)")) {
                Some(stripped) => PathBuf::from(stripped),
                None => p,
            }
        });
        let name = exe
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .or_else(|| {
                fs::read_to_string(proc_dir.join("comm"))
                    .ok()
                    .map(|c| c.trim().to_owned())
                    .filter(|c| !c.is_empty())
            })
            .unwrap_or_default();
        let uid = fs::metadata(&proc_dir).ok().map(|m| m.uid());
        if gateway.matches(exe.as_deref(), &name, uid) {
            pids.insert(pid);
        }
    }
    pids
}

/// Socket inodes of the TCP sockets listening on `port` (IPv4 and IPv6),
/// read from `<proc>/net/tcp` and `<proc>/net/tcp6`.
fn listening_socket_inodes(proc_root: &Path, port: u16) -> BTreeSet<u64> {
    let mut inodes = BTreeSet::new();
    for table in ["net/tcp", "net/tcp6"] {
        let Ok(text) = fs::read_to_string(proc_root.join(table)) else {
            continue;
        };
        for line in text.lines().skip(1) {
            // sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode ...
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 || fields[3] != "0A" {
                continue;
            }
            let Some((_, port_hex)) = fields[1].rsplit_once(':') else {
                continue;
            };
            if u16::from_str_radix(port_hex, 16) != Ok(port) {
                continue;
            }
            if let Ok(inode) = fields[9].parse::<u64>() {
                inodes.insert(inode);
            }
        }
    }
    inodes
}

/// Determines who listens on `port` by matching the listening sockets'
/// inodes against the open descriptors of every process under `proc_root`.
pub fn port_owner_from_proc(proc_root: &Path, port: u16, gateway: &GatewayIdentity) -> PortOwner {
    let inodes = listening_socket_inodes(proc_root, port);
    if inodes.is_empty() {
        return PortOwner::Free;
    }
    let mut owners: Vec<PortOwner> = Vec::new();
    let Ok(procs) = fs::read_dir(proc_root) else {
        return PortOwner::Other("unknown".to_owned());
    };
    for entry in procs.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        let Ok(fds) = fs::read_dir(proc_root.join(pid).join("fd")) else {
            continue;
        };
        let holds = fds.flatten().any(|fd| {
            fs::read_link(fd.path())
                .ok()
                .and_then(|target| {
                    target
                        .to_str()
                        .and_then(|t| t.strip_prefix("socket:["))
                        .and_then(|t| t.strip_suffix(']'))
                        .and_then(|t| t.parse::<u64>().ok())
                })
                .is_some_and(|inode| inodes.contains(&inode))
        });
        if !holds {
            continue;
        }
        let proc_dir = proc_root.join(pid);
        let exe: Option<PathBuf> = fs::read_link(proc_dir.join("exe")).ok().map(|p| {
            match p.to_str().and_then(|t| t.strip_suffix(" (deleted)")) {
                Some(stripped) => PathBuf::from(stripped),
                None => p,
            }
        });
        let name = exe
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .or_else(|| {
                fs::read_to_string(proc_dir.join("comm"))
                    .ok()
                    .map(|c| c.trim().to_owned())
                    .filter(|c| !c.is_empty())
            })
            .unwrap_or_else(|| format!("pid {pid}"));
        let uid = fs::metadata(&proc_dir).ok().map(|m| m.uid());
        let owner = if gateway.matches(exe.as_deref(), &name, uid) {
            PortOwner::Gateway
        } else if name == "uhttpd" {
            PortOwner::Uhttpd
        } else {
            PortOwner::Other(name)
        };
        owners.push(owner);
    }
    // A foreign holder decides the answer; otherwise all holders agree.
    if let Some(foreign) = owners.iter().find(|o| matches!(o, PortOwner::Other(_))) {
        return foreign.clone();
    }
    if owners.is_empty() {
        // Listening, but no visible process holds the socket.
        return PortOwner::Other("unknown".to_owned());
    }
    if owners.iter().all(|o| *o == PortOwner::Gateway) {
        return PortOwner::Gateway;
    }
    if owners.iter().all(|o| *o == PortOwner::Uhttpd) {
        return PortOwner::Uhttpd;
    }
    PortOwner::Other("uhttpd and luci-rs".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    const COEXIST: ServerMode = ServerMode {
        coexist: true,
        https_port: 8443,
        http_port: 80,
        redirect_https: true,
    };
    const TAKEOVER: ServerMode = ServerMode {
        coexist: false,
        https_port: 443,
        http_port: 80,
        redirect_https: true,
    };

    fn fast() -> CutoverTimings {
        CutoverTimings {
            settle: Duration::ZERO,
            poll_interval: Duration::from_millis(1),
            release_polls: 3,
            bind_polls: 3,
        }
    }

    /// A small model of the router: who listens where, and what the init
    /// scripts do to that.
    #[derive(Debug)]
    struct Model {
        ports: HashMap<u16, PortOwner>,
        uhttpd_running: bool,
        uhttpd_enabled: bool,
        /// The committed settings the gateway reads when it starts.
        uci: ServerMode,
        /// A foreign program that grabs this port whenever it is free.
        squatter: Option<u16>,
        log: Vec<String>,
    }

    #[derive(Debug)]
    struct FakeHost(Mutex<Model>);

    impl FakeHost {
        fn new(gateway: ServerMode, uhttpd_running: bool, uci: ServerMode) -> Self {
            let mut ports = HashMap::new();
            for p in gateway.listen_ports() {
                ports.insert(p, PortOwner::Gateway);
            }
            if uhttpd_running {
                for p in [80, 443] {
                    ports.entry(p).or_insert(PortOwner::Uhttpd);
                }
            }
            Self(Mutex::new(Model {
                ports,
                uhttpd_running,
                uhttpd_enabled: uhttpd_running,
                uci,
                squatter: None,
                log: Vec::new(),
            }))
        }
        fn model(&self) -> std::sync::MutexGuard<'_, Model> {
            self.0.lock().unwrap()
        }
        fn log(&self) -> Vec<String> {
            self.model().log.clone()
        }
        fn owner(&self, port: u16) -> PortOwner {
            self.model()
                .ports
                .get(&port)
                .cloned()
                .unwrap_or(PortOwner::Free)
        }
    }

    impl Model {
        fn squat(&mut self) {
            if let Some(p) = self.squatter {
                self.ports
                    .entry(p)
                    .or_insert_with(|| PortOwner::Other("squatter".into()));
            }
        }
    }

    impl CutoverHost for FakeHost {
        fn has_service(&self, service: &str) -> bool {
            matches!(service, "uhttpd" | "luci-rs")
        }

        fn service_action<'a>(
            &'a self,
            service: &'a str,
            action: &'a str,
        ) -> BoxFuture<'a, Option<i32>> {
            Box::pin(async move {
                let mut m = self.model();
                m.log.push(format!("{service} {action}"));
                match (service, action) {
                    ("uhttpd", "running") => return Some(if m.uhttpd_running { 0 } else { 1 }),
                    ("uhttpd", "stop") => {
                        m.uhttpd_running = false;
                        m.ports.retain(|_, o| *o != PortOwner::Uhttpd);
                        m.squat();
                    }
                    ("uhttpd", "start") => {
                        m.uhttpd_running = true;
                        for p in [80, 443] {
                            m.ports.entry(p).or_insert(PortOwner::Uhttpd);
                        }
                    }
                    ("uhttpd", "enable") => m.uhttpd_enabled = true,
                    ("uhttpd", "disable") => m.uhttpd_enabled = false,
                    ("luci-rs", "restart") => {
                        // The old process goes away; the new one binds every
                        // port of the committed mode or exits.
                        m.ports.retain(|_, o| *o != PortOwner::Gateway);
                        m.squat();
                        let wanted = m.uci.listen_ports();
                        if wanted.iter().all(|p| !m.ports.contains_key(p)) {
                            for p in wanted {
                                m.ports.insert(p, PortOwner::Gateway);
                            }
                        }
                    }
                    _ => {}
                }
                Some(0)
            })
        }

        fn port_owner(&self, port: u16) -> BoxFuture<'_, PortOwner> {
            Box::pin(async move { self.owner(port) })
        }

        fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                let mut m = self.model();
                m.log.push("uci restore".into());
                m.uci = mode;
            })
        }
    }

    #[test]
    fn port_rules() {
        assert!(TAKEOVER.validate().is_ok());
        assert!(COEXIST.validate().is_ok());
        let mode = |https_port, http_port, coexist| ServerMode {
            coexist,
            https_port,
            http_port,
            redirect_https: true,
        };
        assert!(mode(1024, 8080, false).validate().is_ok());
        assert!(mode(65535, 80, false).validate().is_ok());
        for (https, http) in [
            (22, 80),
            (80, 8080),
            (1023, 80),
            (0, 80),
            (443, 53),
            (443, 0),
        ] {
            assert!(
                mode(https, http, false).validate().is_err(),
                "{https}/{http}"
            );
            assert!(
                mode(https, http, true).validate().is_err(),
                "{https}/{http}"
            );
        }
        assert!(mode(8080, 8080, false).validate().is_err());
        // Next to uhttpd the HTTP port is not opened, so equality is harmless.
        assert!(mode(8080, 8080, true).validate().is_ok());
    }

    #[tokio::test]
    async fn takeover_stops_uhttpd_first_and_ends_with_the_gateway_on_the_ports() {
        let host = FakeHost::new(COEXIST, true, TAKEOVER);
        assert_eq!(precheck(&host, &TAKEOVER).await, Ok(()));
        let out = run_cutover(&host, COEXIST, TAKEOVER, fast()).await;
        assert_eq!(out, CutoverOutcome::Switched);
        assert_eq!(host.owner(443), PortOwner::Gateway);
        assert_eq!(host.owner(80), PortOwner::Gateway);
        assert_eq!(host.owner(8443), PortOwner::Free);
        assert!(!host.model().uhttpd_enabled);
        let log = host.log();
        let pos = |what: &str| log.iter().position(|l| l == what).unwrap();
        assert!(pos("uhttpd stop") < pos("luci-rs restart"), "{log:?}");
        assert!(!log.contains(&"uci restore".to_owned()));
    }

    #[tokio::test]
    async fn precheck_refuses_a_port_held_by_another_program() {
        let host = FakeHost::new(COEXIST, false, COEXIST);
        host.model()
            .ports
            .insert(443, PortOwner::Other("nginx".into()));
        assert_eq!(
            precheck(&host, &TAKEOVER).await,
            Err("port 443 is in use by nginx".to_owned())
        );
        // uhttpd on the standard ports blocks a move next to uhttpd onto 443.
        let host = FakeHost::new(TAKEOVER, false, TAKEOVER);
        host.model().ports.insert(8443, PortOwner::Uhttpd);
        assert!(precheck(&host, &COEXIST).await.is_err());
        // The gateway's own ports never block.
        let host = FakeHost::new(TAKEOVER, false, TAKEOVER);
        assert_eq!(precheck(&host, &TAKEOVER).await, Ok(()));
    }

    #[tokio::test]
    async fn takeover_rolls_back_into_the_old_mode_when_the_port_is_not_released() {
        // Another program takes 443 the moment uhttpd lets go of it.
        let host = FakeHost::new(COEXIST, true, TAKEOVER);
        host.model().squatter = Some(443);
        let out = run_cutover(&host, COEXIST, TAKEOVER, fast()).await;
        assert!(matches!(out, CutoverOutcome::RolledBack(_)), "{out:?}");
        assert_eq!(host.owner(8443), PortOwner::Gateway);
        assert_eq!(host.model().uci, COEXIST);
        assert!(host.model().uhttpd_running && host.model().uhttpd_enabled);
        // The gateway is started in the old mode after the settings are
        // back and before uhttpd returns: on a device the commit of the new
        // mode has already made procd restart it for the new ports.
        let log = host.log();
        let pos = |what: &str| log.iter().rposition(|l| l == what).unwrap();
        assert!(pos("luci-rs restart") < pos("uhttpd start"), "{log:?}");
    }

    #[tokio::test]
    async fn a_foreign_listener_on_the_target_port_is_not_taken_for_the_gateway() {
        // The port is free when checked, but is taken by another program
        // while the gateway restarts: something accepts connections there,
        // yet it is not luci-rs.
        #[derive(Debug)]
        struct Racy(FakeHost);
        impl CutoverHost for Racy {
            fn has_service(&self, s: &str) -> bool {
                self.0.has_service(s)
            }
            fn service_action<'a>(
                &'a self,
                service: &'a str,
                action: &'a str,
            ) -> BoxFuture<'a, Option<i32>> {
                Box::pin(async move {
                    if (service, action) == ("luci-rs", "restart") {
                        let mut m = self.0.model();
                        if m.uci == TAKEOVER {
                            m.squatter = Some(443);
                        } else {
                            m.squatter = None;
                        }
                    }
                    self.0.service_action(service, action).await
                })
            }
            fn port_owner(&self, port: u16) -> BoxFuture<'_, PortOwner> {
                self.0.port_owner(port)
            }
            fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, ()> {
                self.0.restore_mode(mode)
            }
        }

        let host = Racy(FakeHost::new(COEXIST, true, TAKEOVER));
        let out = run_cutover(&host, COEXIST, TAKEOVER, fast()).await;
        assert!(matches!(out, CutoverOutcome::RolledBack(_)), "{out:?}");
        assert_eq!(host.0.owner(443), PortOwner::Other("squatter".into()));
        // Rolled back: old settings, gateway back on its old port, uhttpd on again.
        assert_eq!(host.0.model().uci, COEXIST);
        assert_eq!(host.0.owner(8443), PortOwner::Gateway);
        assert!(host.0.model().uhttpd_running);
    }

    #[tokio::test]
    async fn return_to_coexistence_starts_uhttpd_only_after_the_gateway_moved() {
        let host = FakeHost::new(TAKEOVER, false, COEXIST);
        assert_eq!(precheck(&host, &COEXIST).await, Ok(()));
        let out = run_cutover(&host, TAKEOVER, COEXIST, fast()).await;
        assert_eq!(out, CutoverOutcome::Switched);
        assert_eq!(host.owner(8443), PortOwner::Gateway);
        assert_eq!(host.owner(443), PortOwner::Uhttpd);
        assert_eq!(host.owner(80), PortOwner::Uhttpd);
        let log = host.log();
        let pos = |what: &str| log.iter().position(|l| l == what).unwrap();
        assert!(pos("luci-rs restart") < pos("uhttpd start"), "{log:?}");

        // The coexistence port is taken by someone else: back to the old mode,
        // uhttpd stays off.
        let host = FakeHost::new(TAKEOVER, false, COEXIST);
        host.model().squatter = Some(8443);
        let out = run_cutover(&host, TAKEOVER, COEXIST, fast()).await;
        assert!(matches!(out, CutoverOutcome::RolledBack(_)), "{out:?}");
        assert_eq!(host.model().uci, TAKEOVER);
        assert_eq!(host.owner(443), PortOwner::Gateway);
        assert!(!host.log().contains(&"uhttpd start".to_owned()));
    }

    #[tokio::test]
    async fn a_port_change_next_to_uhttpd_leaves_a_stopped_uhttpd_alone() {
        let moved = ServerMode {
            https_port: 9443,
            ..COEXIST
        };
        let host = FakeHost::new(COEXIST, false, moved);
        let out = run_cutover(&host, COEXIST, moved, fast()).await;
        assert_eq!(out, CutoverOutcome::Switched);
        assert_eq!(host.owner(9443), PortOwner::Gateway);
        let log = host.log();
        assert!(!log.contains(&"uhttpd start".to_owned()), "{log:?}");
        assert!(!log.contains(&"uhttpd enable".to_owned()), "{log:?}");
        assert!(!host.model().uhttpd_running);
    }

    #[test]
    fn port_owner_is_read_from_proc() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = std::env::current_exe().unwrap();
        let my_name = me.file_name().unwrap().to_str().unwrap().to_owned();
        let my_uid = fs::metadata("/proc/self").unwrap().uid();
        let proc_root = Path::new("/proc");
        let identity = |exe: &Path, uid: Option<u32>| GatewayIdentity {
            exe: exe.to_path_buf(),
            uid,
        };

        // The test process is the "gateway" when its own path is the expected one.
        assert_eq!(
            port_owner_from_proc(proc_root, port, &identity(&me, None)),
            PortOwner::Gateway
        );
        // With another expected path it is some other program...
        assert_eq!(
            port_owner_from_proc(proc_root, port, &identity(Path::new(GATEWAY_EXE), None)),
            PortOwner::Other(my_name.clone())
        );
        // ...also when it merely runs under the gateway account...
        assert_eq!(
            port_owner_from_proc(
                proc_root,
                port,
                &identity(Path::new(GATEWAY_EXE), Some(my_uid))
            ),
            PortOwner::Other(my_name.clone())
        );
        // ...or merely carries the gateway's program name under another account.
        let same_name_elsewhere = Path::new("/jail/usr/bin").join(&my_name);
        assert_eq!(
            port_owner_from_proc(
                proc_root,
                port,
                &identity(&same_name_elsewhere, Some(my_uid.wrapping_add(1)))
            ),
            PortOwner::Other(my_name.clone())
        );
        // Program name and dedicated (non-root) account together identify it.
        if my_uid != 0 {
            assert_eq!(
                port_owner_from_proc(
                    proc_root,
                    port,
                    &identity(&same_name_elsewhere, Some(my_uid))
                ),
                PortOwner::Gateway
            );
        }

        drop(listener);
        assert_eq!(
            port_owner_from_proc(proc_root, port, &identity(&me, None)),
            PortOwner::Free
        );
    }
}
