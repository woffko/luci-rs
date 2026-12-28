//! Server-mode cutover: moving the WebUI between "next to uhttpd" and
//! "instead of uhttpd", with checks before and after and a rollback.
//!
//! The decisions are separated from the host operations ([`CutoverHost`]) so
//! that the sequence can be tested without init scripts. The production host
//! ([`SystemHost`]) identifies the owner of a listening port from `/proc`: a
//! port counts as taken over only when its listening socket belongs to the
//! luci-rs gateway, not merely when something accepts connections. The gateway
//! and the broker are one executable: the name of the process tells them apart.

use crate::fs_safe::run_bounded_command;
use crate::ubus_bridge::BoxFuture;
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{error, info, warn};

/// Name of the gateway process: that of the link under which it is started.
pub const GATEWAY_NAME: &str = "luci-rs";
/// The link. Inside the jail the executable itself is mounted there.
pub const GATEWAY_EXE: &str = "/usr/bin/luci-rs";
/// The executable of the gateway and of the broker.
pub const MULTICALL_EXE: &str = "/usr/libexec/luci-rs-bin";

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
    /// `true` when a listener on `ip` can be reached on this device: the
    /// address is assigned to one of its interfaces, or stands for all of
    /// them.
    fn address_is_local(&self, _ip: IpAddr) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
    /// Current PIDs of the luci-rs gateway process(es), if observable.
    /// Used to see that the old process is gone after a `restart`, which
    /// `procd` carries out later than the command returns.
    fn gateway_pids(&self) -> BoxFuture<'_, BTreeSet<u32>> {
        Box::pin(async { BTreeSet::new() })
    }
    /// Writes and commits the listener settings (rollback path). The error
    /// says which step failed; the steps after it are tried all the same.
    fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, Result<(), String>>;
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

/// What uhttpd was doing before the switch.
#[derive(Debug, Clone, Copy)]
struct UhttpdState {
    running: bool,
    enabled: bool,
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

    let uhttpd = if host.has_service("uhttpd") {
        Some(UhttpdState {
            running: host.service_action("uhttpd", "running").await == Some(0),
            enabled: host.service_action("uhttpd", "enabled").await == Some(0),
        })
    } else {
        None
    };

    if target.coexist {
        // Back next to uhttpd: move the gateway first (this releases the
        // standard ports), start uhttpd only once the gateway has moved.
        if let Err(reason) = move_gateway(host, &target, timings).await {
            // uhttpd was not touched yet.
            return roll_back(host, prev, target, None, timings, reason).await;
        }
        // Only a return from the standard ports brings uhttpd back. A change
        // of the port while already next to it leaves uhttpd as the
        // administrator has it, which may be stopped and disabled.
        if uhttpd.is_some() && !prev.coexist {
            if !wait_until_left(host, &prev, &target, timings).await {
                warn!("luci-rs still holds a port of its old mode; starting uhttpd anyway");
            }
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
    if uhttpd.is_some() {
        host.service_action("uhttpd", "stop").await;
        host.service_action("uhttpd", "disable").await;
    }
    // The ports must now be free (or the gateway's already). If something
    // else still holds one, the gateway could not bind it.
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
            return roll_back(host, prev, target, uhttpd, timings, reason).await;
        }
    }

    if let Err(reason) = move_gateway(host, &target, timings).await {
        return roll_back(host, prev, target, uhttpd, timings, reason).await;
    }
    info!(https_port = target.https_port, "luci-rs replaced uhttpd");
    CutoverOutcome::Switched
}

/// Restarts the gateway and waits for the old process to exit. `false` when
/// it is still there after the last poll.
///
/// The init script returns at once; procd starts the new process when the old
/// one has exited. Until then the old one is the gateway that a look at a
/// port finds, also on a port that both modes use. The processes are listed
/// right before the restart: the commit of the settings makes procd restart
/// the gateway as well (the reload trigger of the init script), so an earlier
/// list may name processes that are long gone.
async fn restart_gateway(host: &dyn CutoverHost, timings: CutoverTimings) -> bool {
    let old = host.gateway_pids().await;
    host.service_action("luci-rs", "restart").await;
    if old.is_empty() {
        return true;
    }
    for attempt in 0..timings.bind_polls.max(1) {
        if host.gateway_pids().await.is_disjoint(&old) {
            return true;
        }
        if attempt + 1 < timings.bind_polls {
            tokio::time::sleep(timings.poll_interval).await;
        }
    }
    false
}

/// Restarts the gateway and waits until the new process owns every port of
/// `mode`.
async fn move_gateway(
    host: &dyn CutoverHost,
    mode: &ServerMode,
    timings: CutoverTimings,
) -> Result<(), String> {
    if !restart_gateway(host, timings).await {
        return Err("the old luci-rs process is still running after the restart".to_owned());
    }
    for port in mode.listen_ports() {
        wait_for_owner(host, port, timings.bind_polls, timings.poll_interval, |o| {
            *o == PortOwner::Gateway
        })
        .await
        .map_err(|owner| {
            format!(
                "luci-rs does not own port {port} after the restart (held by {})",
                describe(&owner)
            )
        })?;
    }
    Ok(())
}

/// Waits until the gateway has let go of the ports of `from` that `to` does
/// not use. A port both modes use stays with the gateway, and one that another
/// program took is no longer the gateway's: neither is waited for.
async fn wait_until_left(
    host: &dyn CutoverHost,
    from: &ServerMode,
    to: &ServerMode,
    timings: CutoverTimings,
) -> bool {
    let keep = to.listen_ports();
    for port in from.listen_ports() {
        if keep.contains(&port) {
            continue;
        }
        let left = wait_for_owner(host, port, timings.bind_polls, timings.poll_interval, |o| {
            *o != PortOwner::Gateway
        });
        if left.await.is_err() {
            return false;
        }
    }
    true
}

/// Writes the old mode back, starts the gateway in it, then puts uhttpd back
/// (`None`: it was left alone). The restart is needed also when the switch
/// has not restarted the gateway yet: the commit of the new mode made procd
/// define the service anew (the reload trigger of the init script), so by now
/// it is running, or failing to start, in the new mode.
async fn roll_back(
    host: &dyn CutoverHost,
    prev: ServerMode,
    target: ServerMode,
    uhttpd: Option<UhttpdState>,
    timings: CutoverTimings,
    mut reason: String,
) -> CutoverOutcome {
    error!("{reason}; rolling back");
    if let Err(e) = host.restore_mode(prev).await {
        error!("the old settings could not be written back: {e}");
        reason = format!("{reason}; the old settings could not be written back: {e}");
    }
    let exited = restart_gateway(host, timings).await;
    if let Some(state) = uhttpd {
        // uhttpd keeps the sockets it could bind and never tries the others
        // again, so it must not start while the gateway holds one of them.
        if state.running && !(exited && wait_until_left(host, &target, &prev, timings).await) {
            error!("luci-rs still holds a web port; starting uhttpd anyway");
        }
        restore_uhttpd(host, state).await;
    }
    CutoverOutcome::RolledBack(reason)
}

async fn restore_uhttpd(host: &dyn CutoverHost, was: UhttpdState) {
    if was.enabled || was.running {
        host.service_action("uhttpd", "enable").await;
    }
    if was.running {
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
    fn restore_mode(&self, _mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// How a process is recognized as the luci-rs gateway.
#[derive(Debug, Clone)]
pub struct GatewayIdentity {
    /// Name of the process.
    pub name: String,
    /// Where its executable can be.
    pub exes: Vec<PathBuf>,
    /// The dedicated (non-root) account the gateway runs as, when known.
    pub uid: Option<u32>,
}

impl GatewayIdentity {
    /// A process is the gateway when it has the name of the gateway and its
    /// executable is the installed one. The name is needed: the broker has the
    /// same executable. Inside a procd jail the executable link can read
    /// differently from outside, so the dedicated account of the gateway is
    /// accepted in its place; only root can start a process under that account.
    fn matches(&self, exe: Option<&Path>, name: &str, uid: Option<u32>) -> bool {
        if name != self.name {
            return false;
        }
        let installed = exe.is_some_and(|exe| self.exes.iter().any(|own| own == exe));
        let own_account = uid.is_some_and(|uid| uid != 0 && self.uid == Some(uid));
        installed || own_account
    }
}

/// The real system: procd init scripts, `/sbin/uci` and `/proc`.
#[derive(Debug)]
pub struct SystemHost {
    gateway: GatewayIdentity,
    uci: PathBuf,
}

impl SystemHost {
    pub fn new(gateway_uid: Option<u32>) -> Self {
        Self {
            gateway: GatewayIdentity {
                name: GATEWAY_NAME.to_owned(),
                exes: vec![MULTICALL_EXE.into(), GATEWAY_EXE.into()],
                uid: gateway_uid,
            },
            uci: PathBuf::from("/sbin/uci"),
        }
    }

    /// Runs the `uci` program. Anything but a clean exit is an error: a full
    /// or read-only overlay is told by the exit code alone.
    async fn run_uci(&self, args: &[&str]) -> Result<(), String> {
        let argv: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let what = format!("uci {}", args.join(" "));
        let program = self.uci.to_string_lossy();
        match run_bounded_command(&program, &argv, Duration::from_secs(3), 4096).await {
            Ok(out) if out.code == Some(0) => Ok(()),
            Ok(out) => Err(format!(
                "{what} failed ({}): {}",
                out.code
                    .map_or_else(|| "killed".to_owned(), |code| format!("exit code {code}")),
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => Err(format!("{what} failed: {e}")),
        }
    }
}

/// `true` when a TCP listener on `ip` can be bound here and be reached.
///
/// Linux binds a listener to a multicast or broadcast address without
/// complaint, although no connection can ever arrive there.
fn is_usable_listen_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_multicast() || TcpListener::bind((ip, 0)).is_err() {
        return false;
    }
    let IpAddr::V4(v4) = ip else {
        return true;
    };
    if v4.is_unspecified() {
        return true;
    }
    if v4.is_broadcast() {
        return false;
    }
    // Only the kernel knows the broadcast addresses of the networks the device
    // is in. It refuses to connect a datagram socket to one (nothing is sent).
    // Any other error says nothing about the address: one that an HA
    // set-up will bring up later may have no route yet.
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|s| s.connect((v4, 9)));
    !probe.is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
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

    fn address_is_local(&self, ip: IpAddr) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || is_usable_listen_address(ip))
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

    fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let flag = |b: bool| if b { 1 } else { 0 };
            let settings = [
                format!("luci-rs.main.coexist={}", flag(mode.coexist)),
                format!("luci-rs.main.https_port={}", mode.https_port),
                format!("luci-rs.main.http_port={}", mode.http_port),
                format!("luci-rs.main.redirect_https={}", flag(mode.redirect_https)),
            ];
            let mut result = Ok(());
            for setting in &settings {
                result = result.and(self.run_uci(&["set", setting]).await);
            }
            // Also after a failed step: most of the old mode is better than
            // nothing of it.
            result.and(self.run_uci(&["commit", "luci-rs"]).await)
        })
    }
}

/// The executable of a process, also when an upgrade has replaced the file.
fn executable(proc_dir: &Path) -> Option<PathBuf> {
    let exe = fs::read_link(proc_dir.join("exe")).ok()?;
    let replaced = exe.to_str().and_then(|t| t.strip_suffix(" (deleted)"));
    Some(replaced.map_or_else(|| exe.clone(), PathBuf::from))
}

/// The file name of the executable: the kernel cuts the name of a process to 15
/// characters, and a program may change it. That of the multicall executable
/// says nothing, there it is the name of the link that was started.
fn process_name(proc_dir: &Path, exe: Option<&Path>) -> Option<String> {
    let multicall = Path::new(MULTICALL_EXE).file_name();
    exe.and_then(Path::file_name)
        .filter(|name| Some(*name) != multicall)
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .or_else(|| {
            let comm = fs::read_to_string(proc_dir.join("comm")).ok()?;
            Some(comm.trim().to_owned()).filter(|name| !name.is_empty())
        })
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
        let exe = executable(&proc_dir);
        let name = process_name(&proc_dir, exe.as_deref()).unwrap_or_default();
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
        let exe = executable(&proc_dir);
        let name = process_name(&proc_dir, exe.as_deref()).unwrap_or_else(|| format!("pid {pid}"));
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
        /// The settings cannot be written.
        read_only: bool,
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
                read_only: false,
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

        fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async move {
                let mut m = self.model();
                m.log.push("uci restore".into());
                if m.read_only {
                    return Err("uci commit luci-rs failed (exit code 1)".into());
                }
                m.uci = mode;
                Ok(())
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
            fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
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

    #[tokio::test]
    async fn a_rollback_that_cannot_store_the_old_settings_says_so() {
        let host = FakeHost::new(COEXIST, true, TAKEOVER);
        host.model().squatter = Some(443);
        host.model().read_only = true;
        let out = run_cutover(&host, COEXIST, TAKEOVER, fast()).await;
        let CutoverOutcome::RolledBack(reason) = out else {
            panic!("{out:?}");
        };
        assert!(reason.contains("443 is still held by squatter"), "{reason}");
        assert!(reason.contains("could not be written back"), "{reason}");
        // The device is not left without any web interface.
        assert!(host.model().uhttpd_running);
    }

    /// A host whose restart is asynchronous, as with procd: the command
    /// returns at once, the old process leaves a few looks at the host later,
    /// and only then does the new one start. uhttpd keeps the sockets it could
    /// bind when it started and never tries the others again.
    #[derive(Debug)]
    struct Procd {
        /// The committed settings the gateway reads when it starts.
        uci: ServerMode,
        pid: u32,
        /// Ports of the running gateway process.
        held: Vec<u16>,
        /// Looks at the host until the process that was told to stop is gone.
        leaving: Option<u32>,
        linger: u32,
        /// The process ignores the request to stop.
        stuck: bool,
        /// The process the switch starts opens its ports only after the last
        /// look for them, when the rollback has begun.
        late: bool,
        /// The gateway's processes cannot be told apart.
        no_pids: bool,
        squatter: Option<u16>,
        uhttpd_ports: Vec<u16>,
        uhttpd: Option<Vec<u16>>,
        log: Vec<String>,
    }

    impl Procd {
        fn owner(&self, port: u16) -> PortOwner {
            if self.held.contains(&port) {
                PortOwner::Gateway
            } else if self.uhttpd.as_ref().is_some_and(|p| p.contains(&port)) {
                PortOwner::Uhttpd
            } else if self.squatter == Some(port) {
                PortOwner::Other("squatter".into())
            } else {
                PortOwner::Free
            }
        }

        /// The gateway opens all ports of the stored mode or exits.
        fn open_ports(&mut self) {
            let wanted = self.uci.listen_ports();
            if wanted.iter().all(|p| self.owner(*p) == PortOwner::Free) {
                self.held = wanted;
            }
        }

        /// Time passes with every look at the host.
        fn look(&mut self) {
            match self.leaving {
                _ if self.stuck => {}
                None => {}
                Some(0) => {
                    self.leaving = None;
                    self.held.clear();
                    self.pid += 1;
                    if !self.late {
                        self.open_ports();
                    }
                }
                Some(n) => self.leaving = Some(n - 1),
            }
        }
    }

    #[derive(Debug)]
    struct ProcdHost(Mutex<Procd>);

    impl ProcdHost {
        /// The gateway runs as `prev`, `target` is committed. `uhttpd` are
        /// the ports uhttpd serves when it runs, if it runs.
        fn new(prev: ServerMode, target: ServerMode, uhttpd: Option<&[u16]>, linger: u32) -> Self {
            Self(Mutex::new(Procd {
                uci: target,
                pid: 100,
                held: prev.listen_ports(),
                leaving: None,
                linger,
                stuck: false,
                late: false,
                no_pids: false,
                squatter: None,
                uhttpd_ports: uhttpd.unwrap_or(&[80, 443]).to_vec(),
                uhttpd: uhttpd.map(<[u16]>::to_vec),
                log: Vec::new(),
            }))
        }
        fn model(&self) -> std::sync::MutexGuard<'_, Procd> {
            self.0.lock().unwrap()
        }
    }

    impl CutoverHost for ProcdHost {
        fn has_service(&self, _service: &str) -> bool {
            true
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
                    ("uhttpd", "running" | "enabled") => {
                        return Some(i32::from(m.uhttpd.is_none()));
                    }
                    ("uhttpd", "stop") => m.uhttpd = None,
                    ("uhttpd", "start") => {
                        let ports = m.uhttpd_ports.clone();
                        let free = |p: &u16| m.owner(*p) == PortOwner::Free;
                        let got = ports.into_iter().filter(free).collect();
                        m.uhttpd = Some(got);
                    }
                    ("luci-rs", "restart") => m.leaving = Some(m.linger),
                    _ => {}
                }
                Some(0)
            })
        }
        fn port_owner(&self, port: u16) -> BoxFuture<'_, PortOwner> {
            Box::pin(async move {
                let mut m = self.model();
                m.log.push(format!("look at {port}"));
                m.look();
                m.owner(port)
            })
        }
        fn gateway_pids(&self) -> BoxFuture<'_, BTreeSet<u32>> {
            Box::pin(async move {
                let mut m = self.model();
                m.look();
                if m.no_pids {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([m.pid])
                }
            })
        }
        fn restore_mode(&self, mode: ServerMode) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async move {
                let mut m = self.model();
                m.log.push("uci restore".into());
                if std::mem::take(&mut m.late) {
                    m.open_ports();
                }
                m.uci = mode;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn rollback_waits_for_the_gateway_to_leave_the_web_ports_before_uhttpd_returns() {
        for (linger, no_pids) in [(0, false), (2, false), (2, true)] {
            let host = ProcdHost::new(COEXIST, TAKEOVER, Some(&[80, 443]), linger);
            host.model().late = true;
            host.model().no_pids = no_pids;
            let out = run_cutover(&host, COEXIST, TAKEOVER, fast()).await;
            assert!(matches!(out, CutoverOutcome::RolledBack(_)), "{out:?}");
            let m = host.model();
            assert_eq!(m.uhttpd, Some(vec![80, 443]), "{:?}", m.log);
        }
    }

    #[tokio::test]
    async fn an_old_gateway_that_never_exits_is_not_taken_for_a_finished_switch() {
        // Both modes use port 8443, and the old process holds it.
        let prev = ServerMode {
            https_port: 8443,
            ..TAKEOVER
        };
        let host = ProcdHost::new(prev, COEXIST, None, 0);
        host.model().stuck = true;
        let out = run_cutover(&host, prev, COEXIST, fast()).await;
        let CutoverOutcome::RolledBack(reason) = out else {
            panic!("{out:?}");
        };
        assert!(reason.contains("old luci-rs process"), "{reason}");
        assert_eq!(host.model().uhttpd, None, "uhttpd was off and stays off");
    }

    #[tokio::test]
    async fn uhttpd_starts_after_the_old_gateway_even_if_its_processes_are_not_seen() {
        let prev = ServerMode {
            https_port: 8443,
            ..TAKEOVER
        };
        let host = ProcdHost::new(prev, COEXIST, None, 2);
        host.model().no_pids = true;
        let out = run_cutover(&host, prev, COEXIST, fast()).await;
        assert_eq!(out, CutoverOutcome::Switched);
        let m = host.model();
        assert_eq!(m.uhttpd, Some(vec![80, 443]), "{:?}", m.log);
    }

    #[tokio::test]
    async fn rollback_does_not_wait_for_a_port_both_modes_use() {
        // uhttpd serves another port beside a gateway on the web ports, and
        // moving the gateway's HTTPS port fails.
        let target = ServerMode {
            https_port: 8444,
            ..TAKEOVER
        };
        let host = ProcdHost::new(TAKEOVER, target, Some(&[8080]), 0);
        host.model().late = true;
        let out = run_cutover(&host, TAKEOVER, target, fast()).await;
        assert!(matches!(out, CutoverOutcome::RolledBack(_)), "{out:?}");
        let m = host.model();
        assert_eq!(m.held, vec![443, 80]);
        assert_eq!(m.uhttpd, Some(vec![8080]));
        let restored = m.log.iter().position(|l| l == "uci restore").unwrap();
        let after = &m.log[restored..];
        assert!(after.contains(&"look at 8444".to_owned()), "{after:?}");
        assert!(!after.contains(&"look at 80".to_owned()), "{after:?}");
    }

    #[tokio::test]
    async fn a_listen_address_must_be_able_to_accept_connections() {
        let host = SystemHost::new(None);
        let usable = |ip: &str| host.address_is_local(ip.parse().unwrap());
        for ip in [
            "224.0.0.1",
            "239.1.2.3",
            "255.255.255.255",
            "127.255.255.255",
            "::ffff:224.0.0.1",
            "ff0e::5",
            // Not an address of this host, and one that needs an interface.
            "203.0.113.7",
            "fe80::1",
        ] {
            assert!(!usable(ip).await, "{ip}");
        }
        for ip in ["0.0.0.0", "127.0.0.1", "::ffff:127.0.0.1"] {
            assert!(usable(ip).await, "{ip}");
        }
        // Where the kernel has no IPv6, "::" is an address like any other
        // that cannot be bound.
        let has_ipv6 = TcpListener::bind("[::1]:0").is_ok();
        assert_eq!(usable("::1").await, has_ipv6);
        if has_ipv6 {
            assert!(usable("::").await);
        }
    }

    #[tokio::test]
    async fn a_uci_command_that_fails_is_reported() {
        let dir = std::env::temp_dir().join(format!("luci-rs-cutover-uci-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("log");
        // Written by a shell of its own: a file that this process has open for
        // writing while another test starts a program cannot be executed.
        let script = |on_commit: &str| {
            let path = dir.join("uci");
            let made = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '%s\\n' \"$2\" > \"$1\" && chmod 755 \"$1\"",
                    "sh",
                ])
                .arg(&path)
                .arg(format!(
                    "#!/bin/sh\necho \"$@\" >> '{}'\n[ \"$1\" != commit ] || {{ {on_commit}; }}",
                    log.display()
                ))
                .status()
                .unwrap();
            assert!(made.success());
            path
        };
        let mut host = SystemHost::new(None);

        host.uci = script("true");
        assert_eq!(host.restore_mode(COEXIST).await, Ok(()));
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "set luci-rs.main.coexist=1\nset luci-rs.main.https_port=8443\n\
             set luci-rs.main.http_port=80\nset luci-rs.main.redirect_https=1\n\
             commit luci-rs\n"
        );

        host.uci = script("echo 'uci: I/O error' >&2; exit 1");
        let failed = host.restore_mode(COEXIST).await.unwrap_err();
        assert!(failed.contains("commit luci-rs"), "{failed}");
        assert!(failed.contains("exit code 1): uci: I/O error"), "{failed}");

        host.uci = dir.join("missing");
        assert!(host.restore_mode(COEXIST).await.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The gateway and the broker are one executable under two names.
    #[test]
    fn the_broker_is_not_taken_for_the_gateway() {
        let gateway = SystemHost::new(Some(6123)).gateway;
        let matches = |exe: Option<&str>, name: &str, uid: u32| {
            gateway.matches(exe.map(Path::new), name, Some(uid))
        };
        let jail = Some("/tmp/ujail-aBcDeF/usr/bin/luci-rs");
        assert!(matches(Some(MULTICALL_EXE), "luci-rs", 6123));
        assert!(matches(Some(GATEWAY_EXE), "luci-rs", 6123));
        assert!(matches(None, "luci-rs", 6123));
        assert!(matches(jail, "luci-rs", 6123));
        // Before it has changed to its account.
        assert!(matches(Some(MULTICALL_EXE), "luci-rs", 0));

        assert!(!matches(Some(MULTICALL_EXE), "luci-rs-broker", 0));
        assert!(!matches(Some(GATEWAY_EXE), "luci-rs-broker", 0));
        assert!(!matches(None, "luci-rs-broker", 6123));
        assert!(!matches(jail, "luci-rs-broker", 6123));
        assert!(!matches(Some(MULTICALL_EXE), "luci-rs-bin", 0));
        // The name alone is not enough, and root is not an account of its own.
        assert!(!matches(Some("/tmp/luci-rs"), "luci-rs", 0));
        assert!(!matches(None, "luci-rs", 1000));
        let root = SystemHost::new(Some(0)).gateway;
        assert!(!root.matches(None, "luci-rs", Some(0)));
    }

    /// The same, read from `/proc`: there the broker looks for the gateway that
    /// a restart has to end, and must not wait for its own end.
    #[test]
    fn processes_of_one_executable_are_told_apart_by_their_names() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("luci-rs-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let table = "sl local rem st q tr retr uid timeout inode\n\
                     0: 00000000:01BB 00000000:0000 0A 0:0 0:0 0 0 0 4711 1\n\
                     1: 00000000:0050 00000000:0000 0A 0:0 0:0 0 0 0 4712 1\n";
        fs::create_dir_all(root.join("net")).unwrap();
        fs::write(root.join("net/tcp"), table).unwrap();
        for (pid, exe, comm, inode) in [
            (10, MULTICALL_EXE, "luci-rs-broker", 1),
            (20, MULTICALL_EXE, "luci-rs", 4711),
            // Still running after an upgrade has replaced the file.
            (30, "/usr/libexec/luci-rs-bin (deleted)", "luci-rs", 2),
            (
                40,
                "/usr/libexec/luci-rs-bin (deleted)",
                "luci-rs-broker",
                3,
            ),
            // From a package that had two executables.
            (50, "/usr/bin/luci-rs (deleted)", "luci-rs", 4),
            (60, "/usr/sbin/uhttpd", "uhttpd", 4712),
        ] {
            let dir = root.join(pid.to_string());
            fs::create_dir_all(dir.join("fd")).unwrap();
            symlink(exe, dir.join("exe")).unwrap();
            fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
            symlink(format!("socket:[{inode}]"), dir.join("fd/3")).unwrap();
        }
        let gateway = SystemHost::new(None).gateway;
        assert_eq!(
            gateway_pids_from_proc(&root, &gateway),
            BTreeSet::from([20, 30, 50])
        );
        let owner = |port| port_owner_from_proc(&root, port, &gateway);
        assert_eq!(owner(443), PortOwner::Gateway);
        assert_eq!(owner(80), PortOwner::Uhttpd);
        // A broker that holds a web port is not the gateway.
        fs::write(root.join("20/comm"), "luci-rs-broker\n").unwrap();
        assert_eq!(owner(443), PortOwner::Other("luci-rs-broker".into()));
        fs::remove_dir_all(&root).unwrap();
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
            name: exe.file_name().unwrap().to_str().unwrap().to_owned(),
            exes: vec![exe.to_path_buf()],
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
        // Other tests start programs, and such a child has the descriptors of
        // this process until it runs its own.
        let free = (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            port_owner_from_proc(proc_root, port, &identity(&me, None)) == PortOwner::Free
        });
        assert!(free, "the port is free once the listener is gone");
    }
}
