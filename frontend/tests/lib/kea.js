"use strict";
/* A router with Kea DHCP for tests with LuCI's real pages: the menu, the
 * configuration behind `uci`, and what `/api/dhcp-backend` says.
 *
 *   const { KEA, keaMenu, router } = require("./lib/kea");
 *   browserTest("...", { luci: true, gateway: { menu: keaMenu() } }, async (h) => {
 *     const device = router(h.gw, { dhcp: KEA.lan });
 *     await h.start("admin/network/dhcp");
 *     device.uci.dhcp.lan // what is stored now
 */
const { buildMenu, entry, first, view } = require("./fixtures");

const KEA_APP = "luci-app-kea";
/** The pages this is about. `kea`: the account may open Kea's pages. */
const keaMenu = ({ kea = true } = {}) =>
  buildMenu([
    entry("dashboard", "Dashboard", view("dashboard/index", "luci-mod-dashboard")),
    entry("system", "System", first, [entry("flash", "Backup / Flash Firmware", view("system/flash", "luci-mod-system-flash"))]),
    entry("network", "Network", first, [
      entry("network", "Interfaces", view("network/interfaces", "luci-mod-network-config")),
      entry("dhcp", "DHCP", view("network/dhcp", "luci-mod-network-dhcp")),
    ]),
    ...(kea
      ? [
          entry("services", "Services", first, [
            entry("kea", "Kea DHCP", first, ["overview", "services", "dhcp4", "dhcp6", "leases"].map((page) => entry(page, page, view(`kea/${page}`, KEA_APP)))),
          ]),
        ]
      : []),
  ]);

const served = (lan, guest = { v4: false, v6: false }) => ({ lan: { v4: false, v6: false, ...lan }, guest: { v4: false, v6: false, ...guest } });
const off = { kea: "off" };
const common = { dnsmasq_ipv6: false, odhcpd: true };
/** Answers of `/api/dhcp-backend`. */
const KEA = {
  off: { v4: off, v6: off },
  /** Kea has DHCPv4 on lan, odhcpd serves DHCPv6 there: the usual case. */
  lan: { ...common, v4: { kea: "active", taken: ["lan"] }, v6: off, served: served({ v6: true }) },
  lan4: { ...common, v4: { kea: "active", taken: ["lan"] }, v6: off, served: served() },
  lan6: { ...common, v4: off, v6: { kea: "active", taken: ["lan"] }, served: served({ v4: true }) },
  both: { ...common, v4: { kea: "active", taken: ["lan"] }, v6: { kea: "active", taken: ["lan"] }, served: served() },
  conflict: { ...common, v4: { kea: "active", conflict: ["lan"] }, v6: off, served: served({ v4: true, v6: true }) },
  failing: { ...common, v4: { kea: "failing" }, v6: off, served: served({ v4: true, v6: true }) },
  starting: { ...common, v4: { kea: "starting" }, v6: { kea: "starting" }, served: served() },
};

const section = (type, name, index, options) => ({ ".type": type, ".name": name, ".index": index, ".anonymous": false, ...options });
/** What is stored: Kea has DHCPv4 on lan. */
const config = () => ({
  network: {
    lan: section("interface", "lan", 0, { device: "br-lan", proto: "static", ipaddr: ["192.0.2.1/24"], ip6assign: "60" }),
    guest: section("interface", "guest", 1, { device: "br-guest", proto: "static", ipaddr: ["198.51.100.1/24"] }),
  },
  dhcp: {
    main: section("dnsmasq", "main", 0, {
      domain: "lan", local: "/lan/", authoritative: "1", sequential_ip: "1", leasefile: "/tmp/dhcp.leases", readethers: "1", quietdhcp: "1",
      dhcpleasemax: "500", enable_tftp: "1", tftp_root: "/srv/tftp", dhcp_boot: "pxelinux.0",
    }),
    lan: section("dhcp", "lan", 1, {
      interface: "lan", start: "100", limit: "150", leasetime: "12h", netmask: "255.255.255.0", dhcp_option: ["6,192.0.2.1"], dhcpv4: "disabled", dhcpv6: "server",
      ra: "server", ra_preference: "medium", ra_flags: ["managed-config", "other-config"], ntp: ["2001:db8::1"],
    }),
    odhcpd: section("odhcpd", "odhcpd", 2, { maindhcp: "0", leasefile: "/tmp/odhcpd.leases", leasetrigger: "/usr/sbin/odhcpd-update", loglevel: "4" }),
    printer: section("host", "printer", 3, { name: "printer", mac: ["00:11:22:33:44:55"], ip: "192.0.2.50", dns: "1" }),
  },
  luci: { main: section("core", "main", 0, {}) },
  firewall: {},
  wireless: {},
  system: {},
});

const LEASES = {
  dhcp_leases: [{ expires: 3600, hostname: "pc-one", ipaddr: "192.0.2.10", macaddr: "00:11:22:33:44:66", interface: "br-lan" }],
  dhcp6_leases: [{ expires: 3600, hostname: "pc-two", ip6addrs: ["2001:db8::10/128"], ip6addr: "2001:db8::10", duid: "0001000120f0a1b2001122334477", iaid: "1", interface: "br-lan" }],
};
// The parts of the status overview and of the Dashboard with the leases.
const CARDS = { "view/status/include": ["40_dhcp.js"], "view/dashboard/include": ["20_lan.js"] };
const address = (ip, mask) => [{ address: ip, mask }];

/** Answers the calls of LuCI's pages from `uci`, which "Save" changes. */
function router(gw, { dhcp = KEA.off, change = () => {}, leases = LEASES, dnsmasq6 = true } = {}) {
  const uci = config();
  change(uci);
  const device = { uci, leases };
  gw.state.dhcp = dhcp;
  let made = 0;
  const own = (values) => structuredClone(values);
  // What was scripted last comes first: what a test adds itself wins.
  gw.rpc("*", "*", {});
  gw.rpc("uci", "get", ({ params }) => ({ values: own(uci[params.config] ?? {}) }));
  gw.rpc("uci", "changes", { changes: {} });
  gw.rpc("uci", "set", ({ params }) => (Object.assign(uci[params.config][params.section], params.values), {}));
  gw.rpc("uci", "delete", ({ params }) => {
    const sections = uci[params.config];
    if (params.options) for (const name of params.options) delete sections[params.section][name];
    else delete sections[params.section];
    return {};
  });
  gw.rpc("uci", "add", ({ params }) => {
    const name = params.name || `new${++made}`;
    uci[params.config][name] = section(params.type, name, 100 + made, params.values);
    return { section: name };
  });
  const more = {
    "session access": { access: true },
    "luci getFeatures": { dnsmasq: { dhcpv6: dnsmasq6, tftp: true, ipset: true }, odhcpd: { dhcpv4: true, dhcpv6: true }, firewall4: true, ipv6: true },
    "file list": ({ params }) => ({ entries: (CARDS[params.path.split("/").slice(-3).join("/")] ?? []).map((name) => ({ name, type: "file" })) }),
    "luci-rpc getDHCPLeases": () => device.leases,
    "luci-rpc getNetworkDevices": {
      "br-lan": { name: "br-lan", up: true, bridge: true, ports: ["eth0"], ipaddrs: [{ address: "192.0.2.1", netmask: "255.255.255.0" }], ip6addrs: [], stats: {}, flags: { up: true } },
      eth0: { name: "eth0", up: true, stats: {}, ipaddrs: [], ip6addrs: [], flags: { up: true } },
    },
    "luci-rpc getBoardJSON": { network: {}, system: {} },
    "network get_proto_handlers": { static: {}, dhcp: {}, dhcpv6: {}, none: {} },
    "network.interface dump": {
      interface: ["lan", "guest"].map((name) => ({
        interface: name, up: true, proto: "static", device: `br-${name}`, l3_device: `br-${name}`, uptime: 100,
        "ipv4-address": address(name === "lan" ? "192.0.2.1" : "198.51.100.1", 24),
        "ipv6-address": [], "ipv6-prefix": [], "ipv6-prefix-assignment": [], route: [], "dns-server": [], "dns-search": [], data: {},
      })),
    },
  };
  for (const [name, answer] of Object.entries(more)) gw.rpc(...name.split(" "), answer);
  return device;
}

module.exports = { KEA, LEASES, keaMenu, router, served };
