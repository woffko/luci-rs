//! `GetDhcpBackend` against a small model of a router: files below a directory
//! in place of `/`, and what procd, netifd, rpcd and odhcpd answer. The rules
//! themselves are tested in `src/dhcp_backend.rs`.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::{BoxFuture, UbusTransport};
use luci_rs_policy::{AclSet, CapabilityFirewall, MenuIndex, PolicyMode};
use luci_rs_ubus::client::{Phase, StatusError};
use luci_rs_ubus::UbusError;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

const METHOD_NOT_FOUND: i32 = 3;
const NOT_FOUND: i32 = 4;

/// Held by the tests that start a program, see [`Router::install_dnsmasq`].
static PROGRAMS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone)]
enum Answer {
    Is(Value),
    Fails(Phase, i32),
    /// None before the caller gives up.
    Never,
}

/// The answers by `object.method`, for `service.list` and `uci.get` with the
/// name that is asked for. Everything else is not on the bus.
#[derive(Debug, Clone, Default)]
struct Bus {
    answers: Arc<Mutex<BTreeMap<String, Answer>>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Bus {
    fn set(&self, call: &str, answer: Answer) {
        let mut answers = self.answers.lock().unwrap();
        answers.insert(call.to_owned(), answer);
    }
    fn get(&self, call: &str) -> Option<Answer> {
        self.answers.lock().unwrap().get(call).cloned()
    }
    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

impl UbusTransport for Bus {
    fn call<'a>(
        &'a self,
        object: &'a str,
        method: &'a str,
        args: Map<String, Value>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UbusError>> {
        let of = args.get("name").or(args.get("config"));
        let of = of.and_then(Value::as_str);
        let call = match of {
            Some(of) => format!("{object}.{method} {of}"),
            None => format!("{object}.{method}"),
        };
        self.calls.lock().unwrap().push(call.clone());
        let answer = self.get(&call);
        Box::pin(async move {
            match answer.unwrap_or(Answer::Fails(Phase::Lookup, NOT_FOUND)) {
                Answer::Is(value) => Ok(value.as_object().cloned().unwrap()),
                Answer::Fails(phase, code) => {
                    Err(UbusError::Status(StatusError { code, phase, call }))
                }
                Answer::Never => {
                    assert!(timeout <= Duration::from_secs(2), "{call}: {timeout:?}");
                    Err(UbusError::Timeout)
                }
            }
        })
    }
}

struct Router {
    root: PathBuf,
    bus: Bus,
    eng: BrokerEngine<Bus>,
    cookie: String,
}

impl Drop for Router {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Router {
    /// OpenWrt 25.12 with Kea 3.0.4 for IPv4 on `lan`, and odhcpd for IPv6.
    async fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("luci-rs-dhcp-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bus = Bus::default();
        bus.set(
            "session.login",
            Answer::Is(json!({ "ubus_rpc_session": "rpcd-sid" })),
        );
        let firewall = CapabilityFirewall::new(
            AclSet::default(),
            &MenuIndex::default(),
            PolicyMode::Enforcing,
        );
        let eng =
            BrokerEngine::new(bus.clone(), firewall, "/nonexistent", None).with_dhcp_root(&root);
        let login = BrokerRequest::Login {
            username: "guest".into(),
            password: String::new(),
            client_ip: "192.0.2.10".into(),
            user_agent: "test".into(),
        };
        let login = eng.handle(login).await.result.expect("login");
        let router = Self {
            root,
            bus,
            eng,
            cookie: login["cookie"].as_str().unwrap().to_owned(),
        };

        router.write("etc/init.d/kea", "");
        router.write("proc/uptime", "1000.50 3000.00\n");
        router.write(
            "proc/7334/stat",
            "7334 (kea-dhcp4) S 1 7334 7334 0 -1 0 0 0 0 0 11 5 0 0 20 0 5 0 5000 1 1",
        );
        // As the kernel prints it: the number that this CPU sees in the bytes.
        let lan = u32::from_ne_bytes(Ipv4Addr::new(192, 168, 1, 1).octets());
        router.write(
            "proc/net/udp",
            &format!("  sl  local_address\n  379: {lan:08X}:0043 00000000:0000 07 \n"),
        );
        router.write(
            "etc/kea/kea-dhcp4.conf",
            r#"{ "Dhcp4": { // comment
                "interfaces-config": { "interfaces": ["br-lan"] },
                "lease-database": { "password": "hunter2" },
                "subnet4": [{ "subnet": "192.168.1.0/24", "interface": "br-lan" }], } }"#,
        );
        router.write("etc/rc.d/K85odhcpd", "");
        for (link, service) in [("S19dnsmasq", "dnsmasq"), ("S35odhcpd", "odhcpd")] {
            router.write(&format!("etc/init.d/{service}"), "");
            router.write(&format!("usr/sbin/{service}"), "");
            let link = router.root.join("etc/rc.d").join(link);
            symlink(format!("../init.d/{service}"), link).unwrap();
        }

        router.kea(json!({ "dhcp4": {
            "running": true, "pid": 7334,
            "command": ["/usr/sbin/kea-dhcp4", "-c", "/etc/kea/kea-dhcp4.conf"],
            "env": { "KEA_LOCKFILE_DIR": "/var/run/kea" },
        }}));
        router.bus.set(
            "network.interface.dump",
            Answer::Is(json!({ "interface": [
                { "interface": "lan", "up": true, "proto": "static", "l3_device": "br-lan",
                  "ipv4-address": [{ "address": "192.168.1.1", "mask": 24 }] },
                { "interface": "wan", "up": true, "proto": "dhcp", "l3_device": "eth1",
                  "ipv4-address": [{ "address": "198.51.100.7", "mask": 24 }] },
            ]})),
        );
        router.uci("disabled");
        router.bus.set(
            "dhcp.ipv6leases",
            Answer::Is(json!({ "device": { "br-lan": { "leases": [] } } })),
        );
        router.bus.calls();
        router
    }

    /// Another test must not start a program meanwhile: its child would have
    /// this file open for a moment, and "text file busy" would come of it.
    fn install_dnsmasq(&self, script: &str) {
        let program = "usr/sbin/dnsmasq";
        fs::remove_file(self.root.join(program)).unwrap();
        self.write(program, script);
        let mode = fs::Permissions::from_mode(0o755);
        fs::set_permissions(self.root.join(program), mode).unwrap();
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn kea(&self, instances: Value) {
        self.bus.set(
            "service.list kea",
            Answer::Is(json!({ "kea": { "instances": instances } })),
        );
    }

    fn uci(&self, dhcpv4: &str) {
        self.bus.set(
            "uci.get dhcp",
            Answer::Is(json!({ "values": {
                "cfg01411c": { ".type": "dnsmasq", ".anonymous": true, "domain": "lan" },
                "odhcpd": { ".type": "odhcpd", "maindhcp": "0" },
                "lan": { ".type": "dhcp", ".name": "lan", "interface": "lan", "start": "100",
                         "dhcpv4": dhcpv4, "dhcpv6": "server", "ra": "server" },
                "wan": { ".type": "dhcp", ".name": "wan", "interface": "wan", "ignore": "1" },
            }})),
        );
    }

    async fn ask(&self) -> BrokerResponse {
        let cookie = self.cookie.clone();
        self.eng
            .handle(BrokerRequest::GetDhcpBackend { cookie })
            .await
    }

    async fn backend(&self) -> Value {
        let r = self.ask().await;
        assert_eq!(r.status, 200, "{r:?}");
        r.result.unwrap()
    }

    /// Without the answer that was given just before.
    async fn fresh_backend(&self) -> Value {
        tokio::time::sleep(Duration::from_millis(1010)).await;
        self.backend().await
    }
}

/// The whole answer, so that nothing else can be in it.
#[tokio::test]
async fn kea_has_taken_over_ipv4() {
    let t = Router::new("taken").await;
    let expected = json!({
        "v4": { "kea": "active", "taken": ["lan"] },
        "v6": { "kea": "off" },
        "served": { "lan": { "v4": false, "v6": true }, "wan": { "v4": false, "v6": false } },
        "dnsmasq_ipv6": false,
        "odhcpd": true,
    });
    assert_eq!(t.backend().await, expected);
    let mut calls = t.bus.calls();
    calls.sort_unstable();
    let once = [
        "dhcp.ipv6leases",
        "network.interface.dump",
        "service.list kea",
        "uci.get dhcp",
    ];
    assert_eq!(calls, once);

    // Another page that asks at once adds no question, and a change is seen
    // after a second.
    t.uci("server");
    assert_eq!(t.backend().await, expected);
    assert!(t.bus.calls().is_empty());
    let now = t.fresh_backend().await;
    assert_eq!(now["v4"], json!({ "kea": "active", "conflict": ["lan"] }));
    assert_eq!(now["served"]["lan"]["v4"], json!(true));
}

#[tokio::test]
async fn many_who_ask_at_once_get_one_answer() {
    let t = Arc::new(Router::new("many").await);
    let mut all = JoinSet::new();
    for _ in 0..20 {
        let t = Arc::clone(&t);
        all.spawn(async move { t.backend().await });
    }
    for answer in all.join_all().await {
        assert_eq!(answer["v4"]["kea"], json!("active"));
    }
    assert_eq!(t.bus.calls().len(), 4);
}

#[tokio::test]
async fn without_a_session_there_is_no_answer() {
    let t = Router::new("session").await;
    // Not even the one that is still fresh.
    t.backend().await;
    t.bus.calls();
    let r = t
        .eng
        .handle(BrokerRequest::GetDhcpBackend {
            cookie: "00".repeat(32),
        })
        .await;
    assert_eq!((r.status, r.result), (401, None));
    assert!(t.bus.calls().is_empty());
}

#[tokio::test]
async fn without_kea_nobody_is_asked() {
    let off = json!({ "v4": { "kea": "off" }, "v6": { "kea": "off" } });
    let t = Router::new("without").await;
    fs::remove_file(t.root.join("etc/init.d/kea")).unwrap();
    assert_eq!(t.backend().await, off);
    assert!(t.bus.calls().is_empty());

    // Installed and not switched on: procd is asked, and nobody else.
    t.write("etc/init.d/kea", "");
    t.kea(json!({ "ctrl-agent": { "running": true, "pid": 1 } }));
    assert_eq!(t.fresh_backend().await, off);
    assert_eq!(t.bus.calls(), ["service.list kea"]);
    t.bus.set("service.list kea", Answer::Is(json!({})));
    assert_eq!(t.fresh_backend().await, off);
}

/// What cannot be judged locks nothing.
#[tokio::test]
async fn a_bus_that_does_not_answer_is_no_proof() {
    let t = Router::new("silent").await;
    for call in ["uci.get dhcp", "network.interface.dump"] {
        let answer = t.bus.get(call).unwrap();
        t.bus.set(call, Answer::Never);
        let now = t.fresh_backend().await;
        assert_eq!(now["v4"], json!({ "kea": "starting" }), "{call}");
        assert_eq!(now["v6"], json!({ "kea": "off" }), "{call}");
        t.bus.set(call, answer);
    }
    t.bus.set("service.list kea", Answer::Never);
    let now = t.fresh_backend().await;
    assert_eq!(now["v4"], json!({ "kea": "starting" }));
    assert_eq!(now["v6"], json!({ "kea": "starting" }));

    // rpcd does answer that there is no such file: then nobody else serves.
    t.kea(json!({ "dhcp4": { "running": true, "pid": 7334 } }));
    t.bus
        .set("uci.get dhcp", Answer::Fails(Phase::Invoke, NOT_FOUND));
    let now = t.fresh_backend().await;
    assert_eq!(now["v4"], json!({ "kea": "active", "taken": ["lan"] }));
    assert_eq!(now["served"], json!({}));
    // rpcd is not there for a moment.
    t.bus
        .set("uci.get dhcp", Answer::Fails(Phase::Lookup, NOT_FOUND));
    let now = t.fresh_backend().await;
    assert_eq!(now["v4"], json!({ "kea": "starting" }));
}

#[tokio::test]
async fn the_process_and_its_configuration_are_looked_at() {
    let t = Router::new("process").await;
    let v4 = |state: &str| json!({ "kea": state });
    // Another process with that number, or none any more.
    t.kea(json!({ "dhcp4": { "running": true, "pid": 7335 } }));
    assert_eq!(t.fresh_backend().await["v4"], v4("starting"));
    t.kea(json!({ "dhcp4": { "running": false, "exit_code": 1 } }));
    assert_eq!(t.fresh_backend().await["v4"], v4("failing"));

    t.kea(json!({ "dhcp4": { "running": true, "pid": 7334 } }));
    t.write("proc/uptime", "59.99 100.00\n");
    assert_eq!(t.fresh_backend().await["v4"], v4("starting"));
    t.write("proc/uptime", "60.00 100.00\n");
    assert_eq!(t.fresh_backend().await["v4"]["taken"], json!(["lan"]));

    // The file is read again when it has changed, and never through a link.
    let config = "etc/kea/kea-dhcp4.conf";
    t.write(
        config,
        r#"{ "Dhcp4": { "subnet4": [{ "subnet": "192.168.9.0/24" }] } }"#,
    );
    assert_eq!(t.fresh_backend().await["v4"], v4("active"));
    let good = r#"{ "Dhcp4": { "subnet4": [{ "subnet": "192.168.1.0/24" }] } }"#;
    t.write(config, good);
    assert_eq!(t.fresh_backend().await["v4"]["taken"], json!(["lan"]));
    t.write("elsewhere", good);
    fs::remove_file(t.root.join(config)).unwrap();
    symlink(t.root.join("elsewhere"), t.root.join(config)).unwrap();
    assert_eq!(t.fresh_backend().await["v4"], v4("active"));

    // More than 4 MiB.
    fs::remove_file(t.root.join(config)).unwrap();
    t.write(config, &format!("{good}{}", " ".repeat(4 << 20)));
    assert_eq!(t.fresh_backend().await["v4"], v4("active"));
}

#[tokio::test]
async fn kea_has_taken_over_ipv6() {
    let t = Router::new("ipv6").await;
    t.kea(json!({ "dhcp6": { "running": true, "pid": 7334 } }));
    let address: Ipv6Addr = "fe80::211:22ff:fe33:4455".parse().unwrap();
    let shown: String = address
        .octets()
        .chunks(4)
        .map(|word| format!("{:08X}", u32::from_ne_bytes(word.try_into().unwrap())))
        .collect();
    t.write(
        "proc/net/udp6",
        &format!("  sl  local_address\n  12: {shown}:0223 0:0 07\n"),
    );
    t.write(
        "proc/net/if_inet6",
        "fe80000000000000021122fffe334455 05 40 20 80   br-lan\n",
    );
    t.write(
        "etc/kea/kea-dhcp6.conf",
        r#"{ "Dhcp6": { "interfaces-config": { "interfaces": ["br-lan"] },
            "subnet6": [{ "subnet": "2001:db8:1::/64", "interface": "br-lan" }] } }"#,
    );
    let now = t.backend().await;
    assert_eq!(now["v6"], json!({ "kea": "active", "conflict": ["lan"] }));
    assert_eq!(now["v4"], json!({ "kea": "off" }));

    // odhcpd still lists the device after the setting has gone.
    let Some(Answer::Is(mut uci)) = t.bus.get("uci.get dhcp") else {
        panic!("the configuration");
    };
    uci["values"]["lan"]["dhcpv6"] = json!("disabled");
    t.bus.set("uci.get dhcp", Answer::Is(uci));
    let now = t.fresh_backend().await;
    assert_eq!(now["v6"]["conflict"], json!(["lan"]));
    // Not known where odhcpd serves.
    t.bus.set("dhcp.ipv6leases", Answer::Never);
    let now = t.fresh_backend().await;
    assert_eq!(now["v6"], json!({ "kea": "starting" }));
    for nowhere in [
        Answer::Is(json!({ "device": {} })),
        Answer::Fails(Phase::Lookup, NOT_FOUND),
    ] {
        t.bus.set("dhcp.ipv6leases", nowhere);
        let now = t.fresh_backend().await;
        assert_eq!(now["v6"], json!({ "kea": "active", "taken": ["lan"] }));
    }
}

/// The variants of the two packages, and what is switched off.
#[tokio::test]
async fn the_installed_programs_are_told_apart() {
    let _alone = PROGRAMS.lock().await;
    let t = Router::new("programs").await;
    let served = |now: &Value| now["served"]["lan"].clone();

    let asked = t.root.join("asked");
    let dnsmasq = |options: &str| {
        t.install_dnsmasq(&format!(
            "#!/bin/sh\necho \"$1\" >> {}\necho 'Compile time options: IPv6 {options} TFTP'\n",
            asked.display()
        ));
    };

    // odhcpd is the main server, with DHCPv4 and as `odhcpd-ipv6only`.
    dnsmasq("DHCP DHCPv6");
    t.uci("server");
    let Some(Answer::Is(mut uci)) = t.bus.get("uci.get dhcp") else {
        panic!("the configuration");
    };
    uci["values"]["odhcpd"]["maindhcp"] = json!("1");
    t.bus.set("uci.get dhcp", Answer::Is(uci));
    for (answer, v4) in [
        (Answer::Is(json!({ "device": {} })), true),
        (Answer::Never, true),
        (Answer::Fails(Phase::Invoke, METHOD_NOT_FOUND), false),
    ] {
        t.bus.set("dhcp.ipv4leases", answer);
        let now = t.fresh_backend().await;
        assert_eq!(served(&now), json!({ "v4": v4, "v6": true }));
    }

    assert!(!asked.exists());

    // Without odhcpd it is dnsmasq that has to know DHCPv6. It is asked once.
    t.uci("server");
    t.bus
        .set("dhcp.ipv6leases", Answer::Fails(Phase::Lookup, NOT_FOUND));
    fs::remove_file(t.root.join("etc/rc.d/S35odhcpd")).unwrap();
    for (options, v6) in [("DHCP DHCPv6", true), ("DHCP no-DHCPv6", false)] {
        dnsmasq(options);
        for _ in 0..2 {
            let now = t.fresh_backend().await;
            assert_eq!(now["odhcpd"], json!(false));
            assert_eq!(now["dnsmasq_ipv6"], json!(v6), "{options}");
            assert_eq!(served(&now), json!({ "v4": true, "v6": v6 }));
        }
        assert_eq!(fs::read_to_string(&asked).unwrap(), "--version\n");
        fs::remove_file(&asked).unwrap();
    }

    // dnsmasq does not start with the device: it counts while it runs.
    fs::remove_file(t.root.join("etc/rc.d/S19dnsmasq")).unwrap();
    for (running, v4) in [(true, true), (false, false)] {
        let instances = json!({ "cfg01411c": { "running": running } });
        t.bus.set(
            "service.list dnsmasq",
            Answer::Is(json!({ "dnsmasq": { "instances": instances } })),
        );
        let now = t.fresh_backend().await;
        assert_eq!(served(&now), json!({ "v4": v4, "v6": false }));
    }
}

/// A program that hangs costs its time limit, and counts as "yes".
#[tokio::test]
async fn a_dnsmasq_that_does_not_answer_holds_nobody_up() {
    let _alone = PROGRAMS.lock().await;
    let t = Router::new("hangs").await;
    fs::remove_file(t.root.join("etc/rc.d/S35odhcpd")).unwrap();
    t.install_dnsmasq("#!/bin/sh\nexec sleep 30\n");
    let begun = Instant::now();
    assert_eq!(t.backend().await["dnsmasq_ipv6"], json!(true));
    assert!(begun.elapsed() < Duration::from_secs(10));
}
