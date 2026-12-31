//! Who hands out addresses on this device: Kea, or dnsmasq and odhcpd.
//!
//! The pages of LuCI set up dnsmasq and odhcpd. Where Kea has taken over, some
//! of their fields have no effect, and luci-rs shows them inactive. The rules
//! for that are here, as functions of facts that the broker has collected
//! (`server/dhcp.rs`), together with the readers of the files behind them.
//!
//! A field is locked on proof only. Whatever is not known counts as "dnsmasq or
//! odhcpd serves this", so that nobody is kept from the way out.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// procd starts a Kea that ends at once again and again. One that has run for
/// so many seconds is not one of those.
const SETTLED_SECS: u64 = 10;

/// What the page gets. Without an instance of Kea only the two words `off`.
#[derive(Debug, Default, Serialize)]
pub struct Backend {
    v4: Family,
    v6: Family,
    #[serde(flatten)]
    stock: Option<Stock>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum KeaState {
    /// procd has no instance of it.
    #[default]
    Off,
    /// Too early to tell, or not possible.
    Starting,
    /// Switched on, but it does not run, or it listens nowhere.
    Failing,
    Active,
}

/// Kea and one version of DHCP. Both lists hold names of logical networks.
#[derive(Debug, Default, Serialize)]
struct Family {
    kea: KeaState,
    /// Kea serves them, and dnsmasq and odhcpd are set not to.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    taken: BTreeSet<String>,
    /// Kea serves them, and dnsmasq or odhcpd is set to serve them, too.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    conflict: BTreeSet<String>,
}

/// What dnsmasq and odhcpd are set to do.
#[derive(Debug, Default, Serialize)]
struct Stock {
    /// For the network of every `dhcp` section.
    served: BTreeMap<String, Served>,
    /// dnsmasq is the one that does DHCPv6 and router advertisements.
    dnsmasq_ipv6: bool,
    /// odhcpd is installed and enabled.
    odhcpd: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
struct Served {
    v4: bool,
    v6: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Process {
    /// Not an instance of the service.
    #[default]
    Absent,
    NotKnown,
    /// procd has the instance and no process for it.
    Stopped,
    Running {
        secs: u64,
    },
}

/// One of the two DHCP servers of Kea.
#[derive(Debug, Clone, Default)]
pub struct Daemon {
    pub process: Process,
    /// The addresses with a socket on the port of the server. `None`: not known.
    pub listens_on: Option<BTreeSet<IpAddr>>,
    /// The devices where the requests of clients get to it. An address in
    /// `listens_on` does not say so: it stays there when netifd makes the
    /// device anew, as with every restart of a network, and from then on Kea
    /// hears nobody. With the number of sockets, for DHCPv6 those of other
    /// programs as well. `None`: not known, or a Kea that only answers relays.
    pub hears_on: Option<BTreeMap<String, u32>>,
    /// `None`: not known, for instance because the file includes another one.
    pub config: Option<Arc<KeaConfig>>,
    /// When the file with it was changed, and when Kea was started, in seconds
    /// of the wall clock.
    pub config_changed_at: u64,
    pub started_at: Option<u64>,
}

/// A logical network as netifd has it.
#[derive(Debug, Clone, Default)]
pub struct Network {
    name: String,
    proto: String,
    /// The layer 3 device, while the network is up.
    device: Option<String>,
    addresses: Vec<Ipv4Addr>,
}

/// What the rules look at. `None` stands for a question without an answer.
#[derive(Debug, Default)]
pub struct Facts {
    pub dhcp4: Daemon,
    pub dhcp6: Daemon,
    pub networks: Option<Vec<Network>>,
    /// The IPv6 link-local addresses of the devices.
    pub link_local: BTreeSet<(String, IpAddr)>,
    /// The sections of `/etc/config/dhcp`.
    pub uci: Option<Map<String, Value>>,
    /// dnsmasq starts with the device, or runs.
    pub dnsmasq: bool,
    /// dnsmasq was built with DHCPv6.
    pub dnsmasq_dhcpv6: bool,
    pub odhcpd_installed: bool,
    /// odhcpd is installed and starts with the device.
    pub odhcpd: bool,
    /// odhcpd was built with DHCPv4, which `odhcpd-ipv6only` is not.
    pub odhcpd_dhcpv4: bool,
    /// The devices where odhcpd is a DHCPv6 server at this moment.
    pub odhcpd_v6_devices: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V4,
    V6,
}

impl Served {
    fn by(self, version: Version) -> bool {
        match version {
            Version::V4 => self.v4,
            Version::V6 => self.v6,
        }
    }
}

impl Facts {
    pub fn backend(&self) -> Backend {
        if [&self.dhcp4, &self.dhcp6]
            .iter()
            .all(|kea| kea.process == Process::Absent)
        {
            return Backend::default();
        }
        let stock = self.stock();
        Backend {
            v4: self.family(&self.dhcp4, Version::V4, &stock.served),
            v6: self.family(&self.dhcp6, Version::V6, &stock.served),
            stock: Some(stock),
        }
    }

    fn family(&self, kea: &Daemon, version: Version, served: &BTreeMap<String, Served>) -> Family {
        let state = |kea| Family {
            kea,
            ..Family::default()
        };
        let secs = match kea.process {
            Process::Absent => return state(KeaState::Off),
            Process::Stopped => return state(KeaState::Failing),
            Process::NotKnown => return state(KeaState::Starting),
            Process::Running { secs } => secs,
        };
        let Some(listens_on) = kea.listens_on.as_ref().filter(|_| secs >= SETTLED_SECS) else {
            return state(KeaState::Starting);
        };
        // The listeners for DHCPv6 are those of all programs: where Kea is told to
        // listen there has to be one.
        let hears_nobody = |on: &BTreeMap<String, u32>| match &kea.config {
            Some(config) if version == Version::V6 => !on.keys().any(|d| config.listens_to(d)),
            _ => on.is_empty(),
        };
        if listens_on.is_empty() || kea.hears_on.as_ref().is_some_and(hears_nobody) {
            return state(KeaState::Failing);
        }
        let leases_known = version == Version::V4 || self.odhcpd_v6_devices.is_some();
        let (Some(networks), true) = (&self.networks, self.uci.is_some() && leases_known) else {
            return state(KeaState::Starting);
        };

        let mut family = state(KeaState::Active);
        let is_served = |name: &str| served.get(name).is_some_and(|s| s.by(version));
        for net in networks {
            let Some(device) = net.device.as_deref() else {
                continue;
            };
            if !self.kea_serves(kea, version, net, device, listens_on) {
                continue;
            }
            // Another network on the same device: Kea has not taken over
            // there, and this is not the one whose switch has to be changed.
            let device_served = || {
                version == Version::V6 && self.odhcpd_is_on(device)
                    || networks
                        .iter()
                        .any(|n| n.device.as_deref() == Some(device) && is_served(&n.name))
            };
            if is_served(&net.name) {
                family.conflict.insert(net.name.clone());
            } else if !device_served()
                && (version == Version::V4 || self.kea_is_among_the_listeners(kea, device))
            {
                family.taken.insert(net.name.clone());
            }
        }
        family
    }

    /// Kea listens on an address of this network and has a subnet for it. The
    /// status of its sockets in Kea's own answer would not do: one interface
    /// that is down makes it "failed" for all.
    fn kea_serves(
        &self,
        kea: &Daemon,
        version: Version,
        net: &Network,
        device: &str,
        listens_on: &BTreeSet<IpAddr>,
    ) -> bool {
        let Some(config) = &kea.config else {
            return false;
        };
        if !kea
            .hears_on
            .as_ref()
            .is_some_and(|on| on.contains_key(device))
        {
            return false;
        }
        let has_subnet = config.has_subnet_on(device);
        match version {
            // dnsmasq and odhcpd bind to any address, Kea to that of the
            // interface. By the kernel's rules only one of them has the port.
            Version::V4 => {
                net.addresses
                    .iter()
                    .any(|a| listens_on.contains(&(*a).into()))
                    && (has_subnet
                        || self
                            .first_addresses(device)
                            .all(|a| config.has_subnet_around(a)))
            }
            // Here the ports can be shared, and two devices can have the same
            // link-local address, so the configuration has to name the device.
            Version::V6 => {
                has_subnet
                    && config.listens_to(device)
                    && self
                        .link_local
                        .iter()
                        .any(|(dev, a)| dev == device && listens_on.contains(a))
            }
        }
    }

    /// Not all the listeners for DHCPv6 on this device can be others. Each
    /// instance of dnsmasq listens on every device once it serves or relays on
    /// one, except where it is told to ignore the network, and odhcpd also as a
    /// relay without a master.
    fn kea_is_among_the_listeners(&self, kea: &Daemon, device: &str) -> bool {
        let is_here = |pool: &Value| {
            let network = self.network(text(pool, "interface"));
            network.is_some_and(|n| n.device.as_deref() == Some(device))
        };
        let odhcpd = self.odhcpd
            && self
                .pools()
                .any(|(_, p)| !matches!(text(p, "dhcpv6"), "" | "disabled") && is_here(p));
        let relays =
            |s: &Value| text(s, ".type") == "relay" && text(s, "server_addr").contains(':');
        let dnsmasq = self.sections().any(|(_, s)| relays(s))
            || self.dnsmasq_does_v6() && self.pools().any(|(name, p)| self.pool_serves_v6(name, p));
        let is_ignored_by = |instance: &str| {
            self.pools()
                .any(|(_, p)| is_on(p, "ignore") && is_for(p, instance) && is_here(p))
        };
        let instances = self.instances().filter(|name| !is_ignored_by(name));
        let others = usize::from(odhcpd) + if dnsmasq { instances.count() } else { 0 };
        let all = kea.hears_on.as_ref().and_then(|on| on.get(device));
        all.is_some_and(|all| *all as usize > others)
    }

    /// One of them is the first address of the device, which Kea goes by. Which
    /// one is not known where several networks share a device.
    fn first_addresses<'a>(&'a self, device: &'a str) -> impl Iterator<Item = Ipv4Addr> + 'a {
        self.networks
            .iter()
            .flatten()
            .filter(move |n| n.device.as_deref() == Some(device))
            .filter_map(|n| n.addresses.first().copied())
    }

    fn odhcpd_is_on(&self, device: &str) -> bool {
        self.odhcpd_v6_devices
            .as_ref()
            .is_some_and(|devices| devices.contains(device))
    }

    fn sections(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.uci.iter().flatten()
    }

    fn pools(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.sections()
            .filter(|(_, s)| text(s, ".type") == "dhcp" && !text(s, "interface").is_empty())
    }

    /// Not in the answer of netifd: left over from a network that is gone. Both
    /// the init script of dnsmasq and odhcpd pass over the section.
    fn is_left_over(&self, pool: &Value) -> bool {
        self.networks.is_some() && self.network(text(pool, "interface")).is_none()
    }

    /// odhcpd is to do DHCPv4 as well, whether it can or not. The init script
    /// of dnsmasq looks at the number only.
    pub fn odhcpd_is_main(&self) -> bool {
        let main = self.uci.as_ref().and_then(|uci| uci.get("odhcpd"));
        self.odhcpd_installed
            && main.is_some_and(|s| text(s, "maindhcp").parse::<u32>().is_ok_and(|n| n > 0))
    }

    /// `DNSMASQ_DHCP_VER` of the init script of dnsmasq is 6.
    fn dnsmasq_does_v6(&self) -> bool {
        self.dnsmasq && self.dnsmasq_dhcpv6 && !self.odhcpd
    }

    fn stock(&self) -> Stock {
        let mut served = BTreeMap::<String, Served>::new();
        for (section, pool) in self.pools() {
            let entry = served
                .entry(text(pool, "interface").to_owned())
                .or_default();
            entry.v4 |= self.pool_serves_v4(pool);
            entry.v6 |= self.pool_serves_v6(section, pool);
        }
        Stock {
            served,
            dnsmasq_ipv6: self.dnsmasq_does_v6(),
            odhcpd: self.odhcpd,
        }
    }

    fn pool_serves_v4(&self, pool: &Value) -> bool {
        if self.is_left_over(pool) {
            return false;
        }
        let mode = text(pool, "dhcpv4");
        let main = self.odhcpd_is_main();
        let dnsmasq = self.dnsmasq_does_v6() || !main;
        let odhcpd = main && self.odhcpd && self.odhcpd_dhcpv4;
        dnsmasq && mode != "disabled" && self.dnsmasq_reads(pool)
            || odhcpd && !matches!(mode, "" | "disabled")
    }

    fn pool_serves_v6(&self, section: &str, pool: &Value) -> bool {
        if self.is_left_over(pool) {
            return false;
        }
        let mode = text(pool, "dhcpv6");
        // odhcpd has no `ignore` and does not look at the protocol.
        let odhcpd = self.odhcpd
            && match mode {
                "" | "disabled" => false,
                "relay" => self.has_relay_master(section),
                _ => true,
            };
        // It may also have its settings from elsewhere, or not be enabled and
        // run all the same.
        let device = self
            .network(text(pool, "interface"))
            .and_then(|n| n.device.as_deref());
        // dnsmasq does DHCPv6 only together with router advertisements.
        let dnsmasq = self.dnsmasq_does_v6()
            && mode != "disabled"
            && text(pool, "ra") == "server"
            && text(pool, "ra_management") != "3"
            && self.dnsmasq_reads(pool);
        odhcpd || device.is_some_and(|d| self.odhcpd_is_on(d)) || dnsmasq
    }

    /// The instances of dnsmasq that the init script starts.
    fn instances(&self) -> impl Iterator<Item = &str> {
        self.sections()
            .filter(|(_, s)| text(s, ".type") == "dnsmasq" && !is_on(s, "disabled"))
            .map(|(name, _)| name.as_str())
    }

    /// Whether the init script of dnsmasq makes anything of this section.
    fn dnsmasq_reads(&self, pool: &Value) -> bool {
        self.dnsmasq
            && self.instances().any(|name| is_for(pool, name))
            && !is_on(pool, "ignore")
            && self
                .network(text(pool, "interface"))
                .is_none_or(|net| net.proto == "static")
    }

    /// odhcpd relays requests to interfaces that are master and relay
    /// themselves. Without one it answers nobody.
    fn has_relay_master(&self, section: &str) -> bool {
        self.pools().any(|(name, s)| {
            name != section && is_on(s, "master") && matches!(text(s, "dhcpv6"), "relay" | "hybrid")
        })
    }

    fn network(&self, name: &str) -> Option<&Network> {
        self.networks.iter().flatten().find(|n| n.name == name)
    }
}

/// An option of a UCI section; empty when it is not set, or a list.
fn text<'a>(section: &'a Value, option: &str) -> &'a str {
    section
        .get(option)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Whether an instance of dnsmasq gets this section: `filter_dnsmasq`.
fn is_for(section: &Value, instance: &str) -> bool {
    let wanted = text(section, "instance");
    wanted.is_empty() || wanted == instance
}

/// `config_get_bool` of OpenWrt's shell library.
fn is_on(section: &Value, option: &str) -> bool {
    matches!(
        text(section, option),
        "1" | "on" | "true" | "yes" | "enabled"
    )
}

/// The answer of netifd's `network.interface dump`.
pub fn networks(dump: &Map<String, Value>) -> Option<Vec<Network>> {
    let network = |one: &Value| Network {
        name: text(one, "interface").to_owned(),
        proto: text(one, "proto").to_owned(),
        device: one
            .get("l3_device")
            .and_then(Value::as_str)
            .map(str::to_owned),
        addresses: one
            .get("ipv4-address")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|a| text(a, "address").parse().ok())
            .collect(),
    };
    let all = dump.get("interface")?.as_array()?;
    Some(all.iter().map(network).collect())
}

/// Whether `dnsmasq --version` tells of DHCPv6. Yes, when it does not say.
pub fn dnsmasq_has_dhcpv6(version: &str) -> bool {
    version
        .lines()
        .find(|line| line.starts_with("Compile time options:"))
        .is_none_or(|line| line.split_whitespace().any(|word| word == "DHCPv6"))
}

/// Seconds since the start of a process, from `/proc/PID/stat` and
/// `/proc/uptime`.
pub fn process_age(stat: &str, uptime: &str) -> Option<u64> {
    // The name of the program, in brackets, may contain anything. The start is
    // the 22nd field, in ticks of 1/100 s on every platform of OpenWrt.
    let (_, fields) = stat.rsplit_once(')')?;
    let started = fields.split_whitespace().nth(19)?.parse::<u64>().ok()? / 100;
    let up = uptime.split('.').next()?.parse::<u64>().ok()?;
    up.checked_sub(started)
}

/// The addresses with a socket on `port` in `/proc/net/udp` or `udp6`. A socket
/// for any address is not among them: Kea opens none.
pub fn bound_addresses(table: &str, port: u16, little_endian: bool) -> BTreeSet<IpAddr> {
    let address = |line: &str| {
        let (address, on) = line.split_whitespace().nth(1)?.split_once(':')?;
        (u16::from_str_radix(on, 16) == Ok(port))
            .then(|| kernel_address(address, little_endian))
            .flatten()
    };
    table
        .lines()
        .filter_map(address)
        .filter(|a| !a.is_unspecified())
        .collect()
}

/// The devices where one of the packet `sockets` (inodes) receives, from
/// `/proc/net/packet`. `None`: none of them is a packet socket. That is so with
/// `dhcp-socket-type` `udp`, where Kea answers relays only. `devices` has the
/// names by number.
pub fn receiving_devices(
    table: &str,
    sockets: &BTreeSet<String>,
    devices: &BTreeMap<String, String>,
) -> Option<BTreeMap<String, u32>> {
    let entry = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, _, _, _, device, running, _, _, inode, ..] = fields[..] else {
            return None;
        };
        sockets
            .contains(inode)
            .then(|| devices.get(device).filter(|_| running == "1").cloned())
    };
    let own: Vec<_> = table.lines().filter_map(entry).collect();
    (!own.is_empty()).then(|| {
        own.into_iter()
            .flatten()
            .map(|device| (device, 1))
            .collect()
    })
}

/// How many sockets listen for the requests of DHCPv6 clients, which go to
/// ff02::1:2, on each device, from `/proc/net/igmp6`.
pub fn dhcpv6_listeners(table: &str) -> BTreeMap<String, u32> {
    let entry = |line: &str| {
        let mut fields = line.split_whitespace();
        let device = fields.nth(1)?.to_owned();
        let group = fields.next()?;
        let users = fields.next()?.parse().ok()?;
        (group == "ff020000000000000000000000010002").then_some((device, users))
    };
    table.lines().filter_map(entry).collect()
}

/// These tables show an address in words of 32 bits, each as the number that
/// this CPU reads from its four bytes.
fn kernel_address(hex: &str, little_endian: bool) -> Option<IpAddr> {
    let word = |at: usize| {
        let number = u32::from_str_radix(hex.get(at..at + 8)?, 16).ok()?;
        Some(if little_endian {
            number.to_le_bytes()
        } else {
            number.to_be_bytes()
        })
    };
    match hex.len() {
        8 => Some(word(0)?.into()),
        32 => {
            let mut bytes = [0; 16];
            for (i, part) in bytes.as_chunks_mut().0.iter_mut().enumerate() {
                *part = word(i * 8)?;
            }
            Some(bytes.into())
        }
        _ => None,
    }
}

/// The devices and their link-local addresses in `/proc/net/if_inet6`, which
/// has the addresses as they are, on every CPU.
pub fn link_local_addresses(table: &str) -> BTreeSet<(String, IpAddr)> {
    let entry = |line: &str| {
        let mut fields = line.split_whitespace();
        let address = u128::from_str_radix(fields.next()?, 16).ok()?;
        let address = Ipv6Addr::from(address);
        let device = fields.nth(4)?.to_owned();
        address
            .is_unicast_link_local()
            .then_some((device, address.into()))
    };
    table.lines().filter_map(entry).collect()
}

/// The part of Kea's configuration that says whom it serves.
#[derive(Debug, Default)]
pub struct KeaConfig {
    interfaces: Vec<String>,
    /// Those of shared networks as well, with the interface they inherit.
    subnets: Vec<Subnet>,
    /// Where Kea takes commands.
    pub control_socket: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Subnet {
    #[serde(rename = "subnet")]
    prefix: String,
    #[serde(default)]
    interface: String,
}

impl KeaConfig {
    /// Reads `/etc/kea/kea-dhcp4.conf` or `kea-dhcp6.conf`. `text` is changed
    /// on the way. `None`: this is not JSON, even as Kea understands it. That
    /// is so with `<?include`, too: what the other file says is not looked at.
    pub fn parse(text: &mut [u8]) -> Option<Self> {
        // Only these are kept, however long the file is.
        #[derive(Deserialize)]
        struct File {
            #[serde(rename = "Dhcp4", alias = "Dhcp6")]
            server: Server,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct Server {
            #[serde(default)]
            interfaces_config: Interfaces,
            #[serde(default)]
            shared_networks: Vec<SharedNetwork>,
            #[serde(default, alias = "subnet6")]
            subnet4: Vec<Subnet>,
            control_socket: Option<ControlSocket>,
            #[serde(default)]
            control_sockets: Vec<ControlSocket>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct ControlSocket {
            socket_name: Option<String>,
        }
        #[derive(Default, Deserialize)]
        struct Interfaces {
            #[serde(default)]
            interfaces: Vec<String>,
        }
        #[derive(Deserialize)]
        struct SharedNetwork {
            #[serde(default)]
            interface: String,
            #[serde(default, alias = "subnet6")]
            subnet4: Vec<Subnet>,
        }

        to_plain_json(text);
        let server = serde_json::from_slice::<File>(text).ok()?.server;
        let mut subnets = server.subnet4;
        for network in server.shared_networks {
            subnets.extend(network.subnet4.into_iter().map(|mut subnet| {
                if subnet.interface.is_empty() {
                    subnet.interface.clone_from(&network.interface);
                }
                subnet
            }));
        }
        Some(Self {
            interfaces: server.interfaces_config.interfaces,
            subnets,
            control_socket: server
                .control_socket
                .into_iter()
                .chain(server.control_sockets)
                .find_map(|s| s.socket_name),
        })
    }

    /// `DEVICE`, `DEVICE/ADDRESS` or `*`.
    fn listens_to(&self, device: &str) -> bool {
        self.interfaces.iter().any(|entry| {
            let name = entry.split('/').next().unwrap_or_default().trim();
            name == "*" || name == device
        })
    }

    fn has_subnet_on(&self, device: &str) -> bool {
        self.subnets.iter().any(|s| s.interface == device)
    }

    /// Where no subnet names the interface, Kea goes by its first address.
    fn has_subnet_around(&self, address: Ipv4Addr) -> bool {
        self.subnets.iter().any(|s| contains(&s.prefix, address))
    }
}

fn contains(prefix: &str, address: Ipv4Addr) -> bool {
    let Some((net, len)) = prefix.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(len)) = (net.trim().parse::<Ipv4Addr>(), len.trim().parse::<u32>()) else {
        return false;
    };
    let differing = net.to_bits() ^ address.to_bits();
    len <= 32 && differing.checked_shr(32 - len).unwrap_or(0) == 0
}

/// Kea takes comments, and a comma after the last value: both become spaces.
/// It also takes numbers like `.5`. None is needed, so each becomes 0.
fn to_plain_json(text: &mut [u8]) {
    let mut last_comma = None;
    let mut at = 0;
    while at < text.len() {
        if let Some(len) = comment_len(&text[at..]) {
            text[at..at + len].fill(b' ');
            at += len;
            continue;
        }
        let mut len = 1;
        match text[at] {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b',' => last_comma = Some(at),
            b']' | b'}' => {
                if let Some(comma) = last_comma.take() {
                    text[comma] = b' ';
                }
            }
            b'"' => {
                last_comma = None;
                len = string_len(&text[at..]);
            }
            b'0'..=b'9' | b'.' | b'-' => {
                last_comma = None;
                len = number_len(&text[at..]);
                text[at..at + len].fill(b' ');
                text[at] = b'0';
            }
            _ => last_comma = None,
        }
        at += len;
    }
}

/// The length of the comment that `text` begins with.
fn comment_len(text: &[u8]) -> Option<usize> {
    match text {
        [b'#', ..] | [b'/', b'/', ..] => {
            let end = text.iter().position(|b| *b == b'\n');
            Some(end.unwrap_or(text.len()))
        }
        [b'/', b'*', rest @ ..] => {
            let end = rest.windows(2).position(|pair| pair == b"*/");
            Some(end.map_or(text.len(), |at| at + 4))
        }
        _ => None,
    }
}

/// The length of the number that `text` begins with.
fn number_len(text: &[u8]) -> usize {
    text.iter()
        .position(|b| !matches!(b, b'0'..=b'9' | b'.' | b'-' | b'+' | b'e' | b'E'))
        .unwrap_or(text.len())
}

/// The length of the string that `text` begins with, both quotes included.
fn string_len(text: &[u8]) -> usize {
    let mut escaped = false;
    for (i, byte) in text.iter().enumerate().skip(1) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return i + 1,
            _ => {}
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn kea(config: &str) -> Daemon {
        Daemon {
            process: Process::Running { secs: 60 },
            listens_on: None,
            hears_on: devices(&["br-lan"]),
            config: KeaConfig::parse(&mut config.as_bytes().to_vec()).map(Arc::new),
            ..Daemon::default()
        }
    }

    fn addresses(list: &[&str]) -> Option<BTreeSet<IpAddr>> {
        Some(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn devices(list: &[&str]) -> Option<BTreeMap<String, u32>> {
        Some(list.iter().map(|d| ((*d).to_owned(), 1)).collect())
    }

    /// A router where Kea has taken over on `lan` in both versions, `guest`
    /// is up as well, and nothing hands out addresses there.
    fn handed_over() -> Facts {
        let dump = json!({ "interface": [
            { "interface": "lan", "proto": "static", "l3_device": "br-lan",
              "ipv4-address": [{ "address": "192.168.1.1", "mask": 24 },
                               { "address": "172.16.0.1", "mask": 24 }] },
            { "interface": "guest", "proto": "static", "l3_device": "br-guest",
              "ipv4-address": [{ "address": "192.168.2.1", "mask": 24 }] },
            { "interface": "wan", "proto": "dhcp", "l3_device": "eth1",
              "ipv4-address": [{ "address": "198.51.100.7", "mask": 24 }] },
            { "interface": "lab", "proto": "static", "up": false },
        ]});
        let link_local = |device: &str, a: &str| (device.to_owned(), a.parse().unwrap());
        Facts {
            dhcp4: Daemon {
                listens_on: addresses(&["192.168.1.1"]),
                ..kea(r#"{ "Dhcp4": {
                    "interfaces-config": { "interfaces": ["br-lan"] },
                    "subnet4": [{ "subnet": "192.168.1.0/24", "interface": "br-lan" }] } }"#)
            },
            dhcp6: Daemon {
                listens_on: addresses(&["fe80::1", "ff02::1:2"]),
                ..kea(r#"{ "Dhcp6": {
                    "interfaces-config": { "interfaces": ["br-lan"] },
                    "subnet6": [{ "subnet": "2001:db8:1::/64", "interface": "br-lan" }] } }"#)
            },
            networks: networks(&map(dump)),
            link_local: BTreeSet::from([
                link_local("br-lan", "fe80::1"),
                link_local("br-guest", "fe80::2"),
                link_local("eth1", "fe80::3"),
            ]),
            uci: Some(map(json!({
                "cfg01411c": { ".type": "dnsmasq", ".anonymous": true },
                "odhcpd": { ".type": "odhcpd", "maindhcp": "0" },
                "lan": { ".type": "dhcp", "interface": "lan", "ra": "server",
                         "dhcpv4": "disabled", "dhcpv6": "disabled" },
                "guest": { ".type": "dhcp", "interface": "guest", "ignore": "1" },
                "wan": { ".type": "dhcp", "interface": "wan", "ignore": "1" },
            }))),
            dnsmasq: true,
            dnsmasq_dhcpv6: true,
            odhcpd_installed: true,
            odhcpd: true,
            odhcpd_dhcpv4: true,
            odhcpd_v6_devices: Some(BTreeSet::new()),
        }
    }

    /// Sets options of sections of `/etc/config/dhcp`: `section.option=value`.
    fn uci(facts: &mut Facts, settings: &[&str]) {
        let sections = facts.uci.as_mut().unwrap();
        for setting in settings {
            let (path, value) = setting.split_once('=').unwrap();
            let (section, option) = path.split_once('.').unwrap();
            sections[section][option] = json!(value);
        }
    }

    fn network<'a>(facts: &'a mut Facts, name: &str) -> &'a mut Network {
        let all = facts.networks.as_mut().unwrap();
        all.iter_mut().find(|n| n.name == name).unwrap()
    }

    /// `active taken=lan conflict=guest`
    fn words(family: &Family) -> String {
        let mut words = json!(family.kea).as_str().unwrap().to_owned();
        for (what, list) in [("taken", &family.taken), ("conflict", &family.conflict)] {
            if !list.is_empty() {
                let names: Vec<_> = list.iter().map(String::as_str).collect();
                words = format!("{words} {what}={}", names.join(","));
            }
        }
        words
    }

    /// Two instances of dnsmasq serve `guest`, and so many listen on `lan`.
    /// `ignored_by`: the instance that is told to ignore `lan`, "" for both.
    fn two_of_dnsmasq(facts: &mut Facts, listeners: u32, ignored_by: Option<&str>) {
        let sections = facts.uci.as_mut().unwrap();
        sections.insert("second".into(), json!({ ".type": "dnsmasq" }));
        uci(
            facts,
            &["guest.ignore=0", "guest.dhcpv6=server", "guest.ra=server"],
        );
        if let Some(instance) = ignored_by {
            uci(
                facts,
                &["lan.ignore=1", &format!("lan.instance={instance}")],
            );
        }
        facts.odhcpd = false;
        facts.dhcp6.hears_on = Some(BTreeMap::from([("br-lan".into(), listeners)]));
    }

    type Change = fn(&mut Facts);

    fn check(cases: &[(&str, Change, &str, &str)]) {
        for (what, change, v4, v6) in cases {
            let mut facts = handed_over();
            change(&mut facts);
            let backend = facts.backend();
            assert_eq!(words(&backend.v4), *v4, "IPv4: {what}");
            assert_eq!(words(&backend.v6), *v6, "IPv6: {what}");
        }
    }

    #[test]
    fn the_answer_has_the_agreed_form() {
        let mut facts = handed_over();
        assert_eq!(
            serde_json::to_value(facts.backend()).unwrap(),
            json!({
                "v4": { "kea": "active", "taken": ["lan"] },
                "v6": { "kea": "active", "taken": ["lan"] },
                "served": {
                    "lan": { "v4": false, "v6": false },
                    "guest": { "v4": false, "v6": false },
                    "wan": { "v4": false, "v6": false },
                },
                "dnsmasq_ipv6": false,
                "odhcpd": true,
            })
        );
        facts.dhcp6 = Daemon::default();
        uci(&mut facts, &["lan.dhcpv4=server", "lan.dhcpv6=server"]);
        facts.odhcpd = false;
        assert_eq!(
            serde_json::to_value(facts.backend()).unwrap(),
            json!({
                "v4": { "kea": "active", "conflict": ["lan"] },
                "v6": { "kea": "off" },
                "served": {
                    "lan": { "v4": true, "v6": true },
                    "guest": { "v4": false, "v6": false },
                    "wan": { "v4": false, "v6": false },
                },
                "dnsmasq_ipv6": true,
                "odhcpd": false,
            })
        );
        facts.dhcp4 = Daemon::default();
        assert_eq!(
            serde_json::to_value(facts.backend()).unwrap(),
            json!({ "v4": { "kea": "off" }, "v6": { "kea": "off" } })
        );
    }

    #[test]
    fn a_kea_that_does_not_serve_takes_nothing() {
        const TAKEN: &str = "active taken=lan";
        check(&[
            ("all is well", |_| {}, TAKEN, TAKEN),
            (
                "the instance is there, the process is not",
                |f| f.dhcp4.process = Process::Stopped,
                "failing",
                TAKEN,
            ),
            (
                "just started",
                |f| f.dhcp4.process = Process::Running { secs: 9 },
                "starting",
                TAKEN,
            ),
            (
                "long enough",
                |f| f.dhcp6.process = Process::Running { secs: 10 },
                TAKEN,
                TAKEN,
            ),
            (
                "procd did not answer",
                |f| {
                    f.dhcp4.process = Process::NotKnown;
                    f.dhcp6.process = Process::NotKnown;
                },
                "starting",
                "starting",
            ),
            (
                "no socket: dnsmasq has the port, or no interface is set",
                |f| {
                    f.dhcp4.listens_on = addresses(&[]);
                    f.dhcp6.listens_on = addresses(&[]);
                },
                "failing",
                "failing",
            ),
            (
                "just started and no socket yet",
                |f| {
                    f.dhcp4.process = Process::Running { secs: 2 };
                    f.dhcp4.listens_on = addresses(&[]);
                },
                "starting",
                TAKEN,
            ),
            (
                "the sockets cannot be read",
                |f| {
                    f.dhcp4.listens_on = None;
                    f.dhcp6.listens_on = None;
                },
                "starting",
                "starting",
            ),
            (
                "netifd did not answer",
                |f| f.networks = None,
                "starting",
                "starting",
            ),
            (
                "rpcd did not answer",
                |f| f.uci = None,
                "starting",
                "starting",
            ),
            (
                "odhcpd did not answer",
                |f| f.odhcpd_v6_devices = None,
                TAKEN,
                "starting",
            ),
            (
                "a configuration that is not understood",
                |f| {
                    f.dhcp4.config = None;
                    f.dhcp6.config = None;
                },
                "active",
                "active",
            ),
        ]);
    }

    #[test]
    fn kea_serves_where_it_listens_and_has_a_subnet() {
        const TAKEN: &str = "active taken=lan";
        check(&[
            (
                // Kea calls all its sockets "failed" then.
                "one of two interfaces is down",
                |f| {
                    let config = r#"{ "Dhcp4": {
                        "interfaces-config": { "interfaces": ["br-lan", "br-guest"] },
                        "subnet4": [{ "subnet": "192.168.1.0/24", "interface": "br-lan" },
                                    { "subnet": "192.168.2.0/24", "interface": "br-guest" }] } }"#;
                    f.dhcp4.config = kea(config).config;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "it listens elsewhere",
                |f| {
                    f.dhcp4.listens_on = addresses(&["192.168.2.1"]);
                    f.dhcp6.listens_on = addresses(&["fe80::2"]);
                },
                "active",
                "active",
            ),
            (
                "netifd has made the only device anew",
                |f| {
                    f.dhcp4.hears_on = devices(&[]);
                    f.dhcp6.hears_on = devices(&[]);
                },
                "failing",
                "failing",
            ),
            (
                "it hears clients on another device only",
                |f| {
                    f.dhcp4.hears_on = devices(&["br-guest"]);
                    f.dhcp6.hears_on = devices(&["br-guest"]);
                },
                "active",
                "failing",
            ),
            (
                "it answers relays only",
                |f| f.dhcp4.hears_on = None,
                "active",
                TAKEN,
            ),
            (
                "an alias has the only subnet, Kea goes by the address of `lan`",
                |f| {
                    f.dhcp4.listens_on = addresses(&["192.168.1.1", "192.168.2.1"]);
                    network(f, "guest").device = Some("br-lan".into());
                    f.dhcp4.config =
                        kea(r#"{ "Dhcp4": { "subnet4": [{ "subnet": "192.168.2.0/24" }] } }"#)
                            .config;
                },
                "active",
                "active taken=guest,lan",
            ),
            (
                "the subnet has the first address of the network",
                |f| {
                    f.dhcp4.config =
                        kea(r#"{ "Dhcp4": { "subnet4": [{ "subnet": "192.168.0.0/16" }] } }"#)
                            .config;
                },
                "active taken=lan",
                TAKEN,
            ),
            (
                "the subnet has the second address only, which Kea does not look at",
                |f| {
                    f.dhcp4.config =
                        kea(r#"{ "Dhcp4": { "subnet4": [{ "subnet": "172.16.0.0/24" }] } }"#)
                            .config;
                },
                "active",
                TAKEN,
            ),
            (
                "the subnet has the interface from its shared network",
                |f| {
                    let config = r#"{ "Dhcp6": {
                        "interfaces-config": { "interfaces": ["br-lan/2001:db8:1::1"] },
                        "shared-networks": [{ "interface": "br-lan",
                            "subnet6": [{ "subnet": "2001:db8:1::/64" }] }] } }"#;
                    f.dhcp6.config = kea(config).config;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "no subnet names the interface",
                |f| {
                    let config = r#"{ "Dhcp6": { "interfaces-config": { "interfaces": ["*"] },
                        "subnet6": [{ "subnet": "2001:db8:1::/64" }] } }"#;
                    f.dhcp6.config = kea(config).config;
                },
                TAKEN,
                "active",
            ),
            (
                "another device with the same link-local address",
                |f| {
                    let same = ("eth1".to_owned(), "fe80::1".parse().unwrap());
                    f.link_local.insert(same);
                    let config = r#"{ "Dhcp6": {
                        "interfaces-config": { "interfaces": ["br-lan"] },
                        "subnet6": [{ "subnet": "2001:db8:1::/64", "interface": "br-lan" },
                                    { "subnet": "2001:db8:2::/64", "interface": "eth1" }] } }"#;
                    f.dhcp6.config = kea(config).config;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "a network without a section in /etc/config/dhcp",
                |f| {
                    f.uci.as_mut().unwrap().remove("lan");
                },
                TAKEN,
                TAKEN,
            ),
        ]);
    }

    /// Two servers for one network: nothing may be locked.
    #[test]
    fn what_dnsmasq_or_odhcpd_serves_is_not_taken() {
        const TAKEN: &str = "active taken=lan";
        const CONFLICT: &str = "active conflict=lan";
        check(&[
            (
                "dnsmasq serves IPv4 unless told otherwise",
                |f| uci(f, &["lan.dhcpv4="]),
                CONFLICT,
                TAKEN,
            ),
            (
                "ignored by dnsmasq",
                |f| uci(f, &["lan.dhcpv4=server", "lan.ignore=1"]),
                TAKEN,
                TAKEN,
            ),
            (
                "odhcpd does not know `ignore`",
                |f| uci(f, &["lan.dhcpv6=server", "lan.ignore=1"]),
                TAKEN,
                CONFLICT,
            ),
            (
                "dnsmasq only serves static networks",
                |f| {
                    uci(f, &["lan.dhcpv4=server"]);
                    network(f, "lan").proto = "dhcp".into();
                },
                TAKEN,
                TAKEN,
            ),
            (
                "dnsmasq is switched off",
                |f| {
                    uci(f, &["lan.dhcpv4=server"]);
                    f.dnsmasq = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "its only instance is disabled",
                |f| uci(f, &["lan.dhcpv4=server", "cfg01411c.disabled=1"]),
                TAKEN,
                TAKEN,
            ),
            (
                "the section is for an instance that is not there",
                |f| uci(f, &["lan.dhcpv4=server", "lan.instance=other"]),
                TAKEN,
                TAKEN,
            ),
            (
                "the section is for the instance that is there",
                |f| uci(f, &["lan.dhcpv4=server", "lan.instance=cfg01411c"]),
                CONFLICT,
                TAKEN,
            ),
            (
                "odhcpd does it all",
                |f| uci(f, &["odhcpd.maindhcp=1", "lan.dhcpv4=server"]),
                CONFLICT,
                TAKEN,
            ),
            (
                "odhcpd does it all, and serves only where it is told to",
                |f| uci(f, &["odhcpd.maindhcp=1", "lan.dhcpv4="]),
                TAKEN,
                TAKEN,
            ),
            (
                // The defaults store `dhcpv4=server` with it as well.
                "odhcpd-ipv6only cannot do it all",
                |f| {
                    uci(f, &["odhcpd.maindhcp=1", "lan.dhcpv4=server"]);
                    f.odhcpd_dhcpv4 = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "maindhcp counts for nothing while dnsmasq does all",
                |f| {
                    uci(f, &["odhcpd.maindhcp=1", "lan.dhcpv4=server"]);
                    f.odhcpd = false;
                },
                CONFLICT,
                TAKEN,
            ),
            (
                "nobody serves: a plain dnsmasq leaves it to an odhcpd that is off",
                |f| {
                    uci(f, &["odhcpd.maindhcp=1", "lan.dhcpv4=server"]);
                    f.odhcpd = false;
                    f.dnsmasq_dhcpv6 = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "maindhcp without odhcpd",
                |f| {
                    uci(f, &["odhcpd.maindhcp=1", "lan.dhcpv4=server"]);
                    f.odhcpd = false;
                    f.odhcpd_installed = false;
                    f.dnsmasq_dhcpv6 = false;
                },
                CONFLICT,
                TAKEN,
            ),
            (
                "odhcpd in hybrid mode",
                |f| uci(f, &["lan.dhcpv6=hybrid"]),
                TAKEN,
                CONFLICT,
            ),
            (
                "odhcpd relays, but to nobody",
                |f| {
                    uci(f, &["lan.dhcpv6=relay"]);
                    f.dhcp6.hears_on = Some(BTreeMap::from([("br-lan".into(), 2)]));
                },
                TAKEN,
                TAKEN,
            ),
            (
                "odhcpd relays to nobody, and is the only one that listens",
                |f| uci(f, &["lan.dhcpv6=relay"]),
                TAKEN,
                "active",
            ),
            (
                "dnsmasq serves another network and listens here as well, Kea does not",
                |f| {
                    uci(
                        f,
                        &["guest.ignore=0", "guest.dhcpv6=server", "guest.ra=server"],
                    );
                    f.odhcpd = false;
                },
                TAKEN,
                "active",
            ),
            (
                "two of them listen here, Kea does not",
                |f| two_of_dnsmasq(f, 2, None),
                TAKEN,
                "active",
            ),
            (
                "two of them listen here, and Kea",
                |f| two_of_dnsmasq(f, 3, None),
                TAKEN,
                TAKEN,
            ),
            (
                "both are told to ignore this network",
                |f| two_of_dnsmasq(f, 1, Some("")),
                TAKEN,
                TAKEN,
            ),
            (
                "one of them is told to ignore this network, the other listens",
                |f| two_of_dnsmasq(f, 1, Some("second")),
                TAKEN,
                "active",
            ),
            (
                "one of them is told to ignore this network, the other listens, and Kea",
                |f| two_of_dnsmasq(f, 2, Some("second")),
                TAKEN,
                TAKEN,
            ),
            (
                "netifd has made the device anew, odhcpd listens on another",
                |f| {
                    uci(f, &["guest.dhcpv6=server"]);
                    f.odhcpd_v6_devices = Some(BTreeSet::from(["br-guest".into()]));
                    f.dhcp6.hears_on = devices(&["br-guest"]);
                },
                TAKEN,
                "failing",
            ),
            (
                "two networks that relay, and no master",
                |f| uci(f, &["lan.dhcpv6=relay", "guest.dhcpv6=relay"]),
                TAKEN,
                "active",
            ),
            (
                "odhcpd relays to a master",
                |f| {
                    uci(f, &["lan.dhcpv6=relay", "wan.dhcpv6=relay", "wan.master=1"]);
                },
                TAKEN,
                CONFLICT,
            ),
            (
                "the master does not relay DHCPv6",
                |f| uci(f, &["lan.dhcpv6=relay", "wan.ra=relay", "wan.master=1"]),
                TAKEN,
                "active",
            ),
            (
                "odhcpd is a server, whatever the configuration says",
                |f| f.odhcpd_v6_devices = Some(BTreeSet::from(["br-lan".into()])),
                TAKEN,
                CONFLICT,
            ),
            (
                "dnsmasq as the DHCPv6 server",
                |f| {
                    uci(f, &["lan.dhcpv6="]);
                    f.odhcpd = false;
                },
                TAKEN,
                CONFLICT,
            ),
            (
                "dnsmasq without DHCPv6",
                |f| {
                    uci(f, &["lan.dhcpv6="]);
                    f.odhcpd = false;
                    f.dnsmasq_dhcpv6 = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "dnsmasq has no DHCPv6 without router advertisements",
                |f| {
                    uci(f, &["lan.dhcpv6=server", "lan.ra="]);
                    f.odhcpd = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "dnsmasq with router advertisements only",
                |f| {
                    uci(f, &["lan.dhcpv6=server", "lan.ra_management=3"]);
                    f.odhcpd = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "dnsmasq ignores the network, for IPv6 as well",
                |f| {
                    uci(f, &["lan.dhcpv6=server", "lan.ignore=1"]);
                    f.odhcpd = false;
                },
                TAKEN,
                TAKEN,
            ),
            (
                "another network on the same device is served",
                |f| {
                    uci(f, &["guest.ignore=0", "guest.dhcpv6=server"]);
                    network(f, "guest").device = Some("br-lan".into());
                },
                "active",
                "active conflict=guest",
            ),
            (
                "a network that Kea does not serve",
                |f| uci(f, &["guest.ignore=0", "guest.dhcpv6=server"]),
                TAKEN,
                TAKEN,
            ),
        ]);
    }

    /// The page keeps fields open that still count for the other version, and
    /// warns of a second server, so "yes" is the answer in doubt. A network
    /// that netifd does not have is no doubt.
    #[test]
    fn a_section_that_was_left_behind_serves_nobody() {
        let mut facts = handed_over();
        let gone = json!({ ".type": "dhcp", "interface": "usb", "dhcpv4": "server",
                           "dhcpv6": "server", "ra": "server" });
        facts.uci.as_mut().unwrap().insert("usb".into(), gone);
        for maindhcp in ["odhcpd.maindhcp=0", "odhcpd.maindhcp=1"] {
            uci(&mut facts, &[maindhcp]);
            let usb = facts.stock().served["usb"];
            assert!(!usb.v4 && !usb.v6, "{maindhcp}");
        }
        facts.networks = None;
        let usb = facts.stock().served["usb"];
        assert!(usb.v4 && usb.v6);
        // Two sections for one network: one that serves is enough.
        for name in ["before", "then"] {
            let mut facts = handed_over();
            let second = json!({ ".type": "dhcp", "interface": "lan", "dhcpv6": "server" });
            facts.uci.as_mut().unwrap().insert(name.into(), second);
            let lan = facts.stock().served["lan"];
            assert!(lan.v4 && lan.v6, "{name}");
        }
    }

    /// The line is from a router (x86-64) with Kea 3.0.4 on 192.168.1.1.
    #[test]
    fn sockets_are_read_on_every_byte_order() {
        let udp = |lan: &str| {
            format!(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when\n\
                 \x20 379: {lan}:0043 00000000:0000 07 00000000:00000000 00:00000000\n\
                 \x20 380: 00000000:0043 00000000:0000 07 00000000:00000000 00:00000000\n\
                 \x20 365: {lan}:0035 00000000:0000 07 00000000:00000000 00:00000000\n"
            )
        };
        let lan = addresses(&["192.168.1.1"]).unwrap();
        assert_eq!(bound_addresses(&udp("0101A8C0"), 67, true), lan);
        assert_eq!(bound_addresses(&udp("C0A80101"), 67, false), lan);
        assert_ne!(bound_addresses(&udp("0101A8C0"), 67, false), lan);
        // dnsmasq binds to any address. That is no socket of Kea.
        assert!(bound_addresses(&udp("00000000"), 67, true).is_empty());

        let udp6 = |a: &str| {
            format!(
                "  sl  local_address remote_address st\n\
                 \x20  12: {a}:0223 00000000000000000000000000000000:0000 07\n\
                 \x20  13: 00000000000000000000000000000000:0223 0:0 07\n"
            )
        };
        let link_local = addresses(&["fe80::211:22ff:fe33:4455"]).unwrap();
        let little = udp6("000080FE00000000FF221102554433FE");
        assert_eq!(bound_addresses(&little, 547, true), link_local);
        let big = udp6("FE80000000000000021122FFFE334455");
        assert_eq!(bound_addresses(&big, 547, false), link_local);
        for broken in [
            "",
            "1: x",
            "1: 0101A8:0043",
            "1: 0101A8C0:",
            "1: é101A8C:0043",
        ] {
            assert!(bound_addresses(broken, 67, true).is_empty(), "{broken}");
        }
    }

    /// Both tables are from Kea 3.0.4 on Linux, before and after netifd has
    /// made br-lan anew.
    #[test]
    fn a_socket_does_not_hear_a_device_that_was_made_anew() {
        let packet = |device: &str| {
            format!(
                "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n\
                 0000000000000000 3      3    0003   {device} 0      0      153195737\n\
                 0000000000000000 3      3    0003   5     1 0      0      7\n"
            )
        };
        let own = BTreeSet::from(["153195736".to_owned(), "153195737".to_owned()]);
        let named = |index: &str| BTreeMap::from([(index.to_owned(), "br-lan".to_owned())]);
        let on = |table: &str, index| receiving_devices(table, &own, &named(index));
        assert_eq!(on(&packet("4     1"), "4"), devices(&["br-lan"]));
        assert_eq!(on(&packet("-1    0"), "5"), devices(&[]));
        // The device is down.
        assert_eq!(on(&packet("4     0"), "4"), devices(&[]));
        // Sockets of others only.
        let none = BTreeSet::from(["1".to_owned()]);
        assert_eq!(
            receiving_devices(&packet("4     1"), &none, &named("4")),
            None
        );

        let igmp6 = "4    br-lan          ff020000000000000000000000010002     1 00000004 0\n\
                     5    br-guest        ff020000000000000000000000000001     1 0000000C 0\n";
        assert_eq!(Some(dhcpv6_listeners(igmp6)), devices(&["br-lan"]));
    }

    #[test]
    fn link_local_addresses_are_found_by_device() {
        let table = "fe80000000000000021122fffe334455 05 40 20 80   br-lan\n\
                     20010db8000100000000000000000001 05 40 00 80   br-lan\n\
                     00000000000000000000000000000001 01 80 10 80       lo\n";
        let found = link_local_addresses(table);
        let lan = "fe80::211:22ff:fe33:4455".parse().unwrap();
        assert_eq!(found, BTreeSet::from([("br-lan".to_owned(), lan)]));
    }

    #[test]
    fn the_age_of_a_process_is_read_behind_its_name() {
        let stat = |name: &str| {
            format!(
                "7334 ({name}) S 1 7334 7334 0 -1 4194560 2205 0 0 0 11 5 0 0 20 0 5 0 \
                 123456 43216896 3141"
            )
        };
        for name in ["kea-dhcp4", "kea) S 1 (x y"] {
            assert_eq!(process_age(&stat(name), "1245.99 4000.00\n"), Some(11));
        }
        assert_eq!(process_age(&stat("kea-dhcp4"), "1000.00 1.00\n"), None);
        assert_eq!(process_age("7334 (kea-dhcp4) S", "1245.99 1.00\n"), None);
        assert_eq!(process_age(&stat("kea-dhcp4"), ""), None);
    }

    #[test]
    fn dnsmasq_says_what_it_was_built_with() {
        let version = |options: &str| {
            format!("Dnsmasq version 2.93\n\nCompile time options: IPv6 UBus {options} TFTP\n")
        };
        assert!(dnsmasq_has_dhcpv6(&version("DHCP DHCPv6")));
        assert!(!dnsmasq_has_dhcpv6(&version("DHCP no-DHCPv6")));
        assert!(dnsmasq_has_dhcpv6("something else"));
    }

    fn parse(text: &str) -> Option<KeaConfig> {
        KeaConfig::parse(&mut text.as_bytes().to_vec())
    }

    #[test]
    fn keas_configuration_is_read_with_its_comments() {
        let config = parse(
            r#"
            // The way Kea's own example is written, "with a quote.
            {
            "Dhcp4": { # more, ]
                "interfaces-config": {
                    "interfaces": [ "br-lan/192.168.1.1", /* "eth9", */ ],
                },
                "option-data": [{ "name": "x", "data": "http://a/#b, ] /* \" // \\" }, ],
                "secret": "hunter2", "authoritative": true,
                "t1-percent": .5, "t2-percent": -1.25e+3, "valid-lifetime": 0600,
                "lists": [[1, 2], [1, true], [1, {}], [1, "x"]],
                "shared-networks": [{
                    "name": "guests", "interface": "br-guest",
                    "subnet4": [
                        { "id": 2, "subnet": "192.168.2.0/24" },
                        { "id": 3, "subnet": "192.168.3.0/24", "interface": "br-iot" }
                    ]
                }],
                "subnet4": [ { "id": 1, "subnet": "192.168.1.0/24", /**/ } , // last
                ]
            }
            } # end"#,
        )
        .expect("a configuration");
        assert!(config.listens_to("br-lan") && !config.listens_to("eth9"));
        assert!(config.has_subnet_on("br-guest") && config.has_subnet_on("br-iot"));
        assert!(!config.has_subnet_on("br-lan"));
        assert_eq!(config.subnets.len(), 3);
        assert!(config.has_subnet_around(Ipv4Addr::new(192, 168, 1, 77)));
        assert!(!config.has_subnet_around(Ipv4Addr::new(192, 168, 4, 1)));

        let all = parse(r#"{"Dhcp6":{"interfaces-config":{"interfaces":["*"]}}}"#).unwrap();
        assert!(all.listens_to("br-lan"));
    }

    #[test]
    fn what_is_not_understood_is_not_known() {
        for text in [
            "",
            "{",
            "{}",
            r#"{ "Dhcp4": { "subnet4": <?include "/etc/kea/subnets.json"?> } }"#,
            r#"{ "Dhcp4": { "subnet4": [ { "id": 1 } ] } }"#,
            r#"{ "Dhcp4": { "interfaces-config": { "interfaces": "br-lan" } } }"#,
            r#"{ "Dhcp4": {}, "Dhcp6": {} }"#,
            r#"{ "Dhcp4": { "subnet4": [] }"#,
            r#"{ "Dhcp4": { "x": "open } }"#,
            r#"{ "Dhcp4": {} /* open }"#,
        ] {
            assert!(parse(text).is_none(), "{text}");
        }
        let deep = format!("{{\"Dhcp4\":{{\"x\":{}", "[".repeat(100_000));
        assert!(parse(&deep).is_none());
    }

    #[test]
    fn prefixes_are_compared_bit_by_bit() {
        let a = Ipv4Addr::new(192, 168, 1, 1);
        for (prefix, inside) in [
            ("192.168.1.0/24", true),
            ("192.168.0.0/23", true),
            ("192.168.1.1/32", true),
            ("192.168.1.0/32", false),
            ("192.168.2.0/24", false),
            ("0.0.0.0/0", true),
            ("192.168.1.0/33", false),
            ("192.168.1.0", false),
            ("2001:db8::/32", false),
        ] {
            assert_eq!(contains(prefix, a), inside, "{prefix}");
        }
    }
}
