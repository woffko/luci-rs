//! Collects the facts for the rules in [`crate::dhcp_backend`].

use super::{BrokerEngine, UBUS_STATUS_NOT_FOUND};
use crate::dhcp_backend::{
    bound_addresses, dnsmasq_has_dhcpv6, link_local_addresses, networks, process_age, Daemon,
    Facts, KeaConfig, Process,
};
use crate::fs_safe::{open_regular_nofollow, run_bounded_command};
use crate::protocol::BrokerResponse;
use crate::ubus_bridge::UbusTransport;
use luci_rs_ubus::client::StatusError;
use luci_rs_ubus::{Phase, UbusError};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs::{self, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::task::{spawn_blocking, JoinError};
use tracing::info;

/// So long an answer serves everybody who asks.
const FRESH: Duration = Duration::from_secs(1);
/// For each question to ubus.
const PATIENCE: Duration = Duration::from_secs(2);
const MAX_KEA_CONFIG: u64 = 4 * 1024 * 1024;
const UBUS_STATUS_METHOD_NOT_FOUND: i32 = 3;

#[derive(Debug)]
pub(super) struct DhcpBackend {
    root: PathBuf,
    /// Held while the facts are collected: who asks meanwhile gets the answer.
    seen: Mutex<Seen>,
}

impl DhcpBackend {
    pub(super) fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            seen: Mutex::default(),
        }
    }
}

#[derive(Debug, Default)]
struct Seen {
    answer: Option<(Instant, Value)>,
    configs: Configs,
    /// Whether the installed dnsmasq has DHCPv6.
    dnsmasq_dhcpv6: Option<(Stamp, bool)>,
}

/// Kea's configuration files; `None` for one that is not understood.
#[derive(Debug, Default)]
struct Configs {
    dhcp4: Option<(Stamp, Option<Arc<KeaConfig>>)>,
    dhcp6: Option<(Stamp, Option<Arc<KeaConfig>>)>,
}

/// Tells one state of a file from another: device, inode, size and time.
type Stamp = (u64, u64, u64, i64, i64);

fn stamp(meta: &Metadata) -> Stamp {
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
    )
}

/// What a status of ubus says when the object or the method is not there.
fn status_of(answer: &Result<Map<String, Value>, UbusError>) -> Option<(Phase, i32)> {
    match answer {
        Err(UbusError::Status(StatusError { phase, code, .. })) => Some((*phase, *code)),
        _ => None,
    }
}

impl<T: UbusTransport> BrokerEngine<T> {
    /// Every session may ask. The answer has names of networks and what serves
    /// them, and nothing of what the files, procd and rpcd have told.
    pub(super) async fn handle_get_dhcp_backend(&self, cookie: &str) -> BrokerResponse {
        if let Err(resp) = self.lookup_session(cookie, false).await {
            return *resp;
        }
        let mut seen = self.dhcp.seen.lock().await;
        if let Some((_, answer)) = seen.answer.as_ref().filter(|(at, _)| at.elapsed() < FRESH) {
            return BrokerResponse::ok(answer.clone());
        }
        let facts = match self.dhcp_facts(&mut seen).await {
            Ok(facts) => facts,
            Err(e) => return BrokerResponse::err(500, format!("DHCP check failed: {e}")),
        };
        match serde_json::to_value(facts.backend()) {
            Ok(answer) => {
                seen.answer = Some((Instant::now(), answer.clone()));
                BrokerResponse::ok(answer)
            }
            Err(e) => BrokerResponse::err(500, e.to_string()),
        }
    }

    async fn dhcp_facts(&self, seen: &mut Seen) -> Result<Facts, JoinError> {
        // On a device without Kea that is all it costs.
        if !self.dhcp.root.join("etc/init.d/kea").is_file() {
            return Ok(Facts::default());
        }
        let instances = self.service_instances("kea").await.ok();
        if instances
            .as_ref()
            .is_some_and(|i| !i.contains_key("dhcp4") && !i.contains_key("dhcp6"))
        {
            return Ok(Facts::default());
        }

        let root = self.dhcp.root.clone();
        let mut configs = std::mem::take(&mut seen.configs);
        let files = spawn_blocking(move || {
            let facts = look_at_files(&root, instances.as_ref(), &mut configs);
            (facts, configs)
        });
        let ask = |object, method, args| self.ubus.call(object, method, args, PATIENCE);
        let dhcp = Map::from_iter([("config".to_owned(), json!("dhcp"))]);
        let (files, interfaces, uci, v6_leases) = tokio::join!(
            files,
            ask("network.interface", "dump", Map::new()),
            // No rpcd session: what one has staged is not in force.
            ask("uci", "get", dhcp),
            ask("dhcp", "ipv6leases", Map::new()),
        );
        let mut facts;
        (facts, seen.configs) = files?;
        facts.networks = interfaces.ok().and_then(|dump| networks(&dump));
        facts.uci = match status_of(&uci) {
            // There is no /etc/config/dhcp.
            Some((Phase::Invoke, UBUS_STATUS_NOT_FOUND)) => Some(Map::new()),
            _ => uci
                .ok()
                .and_then(|mut answer| match answer.remove("values") {
                    Some(Value::Object(sections)) => Some(sections),
                    _ => None,
                }),
        };
        facts.odhcpd_v6_devices = match status_of(&v6_leases) {
            // odhcpd does not run.
            Some((Phase::Lookup, UBUS_STATUS_NOT_FOUND)) => Some(BTreeSet::new()),
            _ => v6_leases.ok().and_then(|answer| {
                let devices = answer.get("device")?.as_object()?;
                Some(devices.keys().cloned().collect())
            }),
        };
        // The rest is asked for only where it makes a difference, and counts
        // as "yes" where there is no answer.
        facts.dnsmasq = facts.dnsmasq || self.service_is_running("dnsmasq").await.unwrap_or(true);
        facts.dnsmasq_dhcpv6 = facts.dnsmasq
            && !facts.odhcpd
            && self
                .installed_dnsmasq_has_dhcpv6(&mut seen.dnsmasq_dhcpv6)
                .await;
        if facts.odhcpd && facts.odhcpd_is_main() {
            let leases = ask("dhcp", "ipv4leases", Map::new()).await;
            facts.odhcpd_dhcpv4 =
                status_of(&leases) != Some((Phase::Invoke, UBUS_STATUS_METHOD_NOT_FOUND));
        }
        Ok(facts)
    }

    /// Asks the program itself, as its init script does, but once only.
    async fn installed_dnsmasq_has_dhcpv6(&self, known: &mut Option<(Stamp, bool)>) -> bool {
        let program = self.dhcp.root.join("usr/sbin/dnsmasq");
        let Ok(now) = fs::metadata(&program).map(|meta| stamp(&meta)) else {
            return true;
        };
        if let Some((_, has)) = known.filter(|(of, _)| *of == now) {
            return has;
        }
        let args = ["--version".to_owned()];
        match run_bounded_command(&program.to_string_lossy(), &args, PATIENCE, 16 * 1024).await {
            Ok(out) if out.code == Some(0) => {
                let has = dnsmasq_has_dhcpv6(&String::from_utf8_lossy(&out.stdout));
                *known = Some((now, has));
                has
            }
            _ => true,
        }
    }
}

/// The part of the facts that is in files. `instances` are those of Kea as
/// procd has them, `None` when it did not answer.
fn look_at_files(
    root: &Path,
    instances: Option<&Map<String, Value>>,
    configs: &mut Configs,
) -> Facts {
    let daemon = |name: &str, table: &str, port, known| {
        let process = match instances.map(|i| i.get(name)) {
            None => Process::NotKnown,
            Some(None) => Process::Absent,
            Some(Some(one)) if one["running"] == json!(true) => running_for(root, &one["pid"]),
            Some(Some(_)) => Process::Stopped,
        };
        if !matches!(process, Process::Running { .. }) {
            return Daemon {
                process,
                ..Daemon::default()
            };
        }
        let table = fs::read_to_string(root.join("proc/net").join(table)).ok();
        let little_endian = cfg!(target_endian = "little");
        Daemon {
            process,
            listens_on: table.map(|t| bound_addresses(&t, port, little_endian)),
            config: read_kea_config(&root.join(format!("etc/kea/kea-{name}.conf")), known),
        }
    };
    let dhcp4 = daemon("dhcp4", "udp", 67, &mut configs.dhcp4);
    let dhcp6 = daemon("dhcp6", "udp6", 547, &mut configs.dhcp6);
    let if_inet6 = fs::read_to_string(root.join("proc/net/if_inet6")).unwrap_or_default();
    let odhcpd_installed = root.join("usr/sbin/odhcpd").is_file();
    Facts {
        dhcp4,
        dhcp6,
        link_local: link_local_addresses(&if_inet6),
        dnsmasq: starts_with_the_device(root, "dnsmasq"),
        odhcpd_installed,
        odhcpd: odhcpd_installed && starts_with_the_device(root, "odhcpd"),
        ..Facts::default()
    }
}

fn running_for(root: &Path, pid: &Value) -> Process {
    let read = |file: &str| fs::read_to_string(root.join("proc").join(file)).ok();
    let secs = pid.as_u64().and_then(|pid| {
        let stat = read(&format!("{pid}/stat"))?;
        process_age(&stat, &read("uptime")?)
    });
    secs.map_or(Process::NotKnown, |secs| Process::Running { secs })
}

/// `/etc/init.d/NAME enabled`: there is a link like `S19dnsmasq` to the script.
fn starts_with_the_device(root: &Path, service: &str) -> bool {
    let Ok(links) = fs::read_dir(root.join("etc/rc.d")) else {
        return false;
    };
    links.flatten().any(|link| {
        let name = link.file_name();
        let name = name.to_str().and_then(|n| n.strip_prefix('S'));
        name.and_then(|n| n.get(2..)) == Some(service) && link.path().exists()
    })
}

/// `known` keeps what was read, for as long as the file stays the same.
fn read_kea_config(
    path: &Path,
    known: &mut Option<(Stamp, Option<Arc<KeaConfig>>)>,
) -> Option<Arc<KeaConfig>> {
    let file = open_regular_nofollow(path, None).ok()?;
    let now = stamp(&file.metadata().ok()?);
    if let Some((_, config)) = known.as_ref().filter(|(of, _)| *of == now) {
        return config.clone();
    }
    let mut text = Vec::new();
    file.take(MAX_KEA_CONFIG + 1).read_to_end(&mut text).ok()?;
    let config = (text.len() as u64 <= MAX_KEA_CONFIG)
        .then(|| KeaConfig::parse(&mut text))
        .flatten()
        .map(Arc::new);
    if config.is_none() {
        // Without the reason, which may quote the file.
        info!(
            "cannot tell from {} which networks Kea serves",
            path.display()
        );
    }
    *known = Some((now, config.clone()));
    config
}
