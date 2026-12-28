"use strict";
/* Data the mock gateway answers with unless a test sets something else. The
 * shapes are those of the broker and of the gateway: `NavNode` of the policy
 * crate, `handle_get_theme()`, `handle_get_server_mode()`, `handle_get_tls_status()`. */

/** One menu entry; `children` get their routes from it. */
function entry(segment, title, spec = {}, children = []) {
  return { segment, title, ...spec, children };
}
const view = (path, app) => ({ action: { type: "view", path }, app });
const native = (path, app) => ({ action: { type: "native", plugin_id: `builtin-${path}`, path }, app });
const first = { action: { type: "firstchild" } };
/** A page another one has taken the place of; its entry has no title. */
const alias = (path, app) => ({ action: { type: "alias", path }, app });

/** Turns `entry()` records into the tree `/api/bootstrap` sends. */
function buildMenu(entries, parent = "admin", app = "luci-base") {
  return entries.map((e, i) => {
    const route = `${parent}/${e.segment}`;
    const appId = e.app || app;
    const children = buildMenu(e.children || [], route, appId);
    const type = e.action && e.action.type;
    const renderable = type === "view" || type === "native";
    const next = children.find((c) => c.title && c.target);
    return {
      route,
      segment: e.segment,
      app_id: appId,
      title: e.title || "",
      order: e.order === undefined ? (i + 1) * 10 : e.order,
      action: e.action || null,
      target: renderable ? route : type === "alias" ? e.action.path : type === "firstchild" && next ? next.target : null,
      depends_acl: [],
      children,
    };
  });
}

/** A menu with every kind of entry the shell tells apart. */
function defaultMenu() {
  return buildMenu([
    entry("status", "Status", first, [
      // The shell has a page of its own for this one, the Dashboard.
      entry("overview", "Overview", { action: { type: "template", path: "admin_status/index" }, app: "luci-mod-status" }),
      entry("routes", "Routing", view("status/routes", "luci-mod-status")),
      entry("nftables", "Firewall", view("status/nftables", "luci-mod-status"), [
        // A page without a title: no menu lists it, other pages link to it.
        entry("iptables", "", view("status/iptables", "luci-mod-status")),
      ]),
      entry("logs", "System Log", first, [
        entry("syslog", "System Log", view("status/syslog", "luci-mod-status")),
        entry("dmesg", "Kernel Log", view("status/dmesg", "luci-mod-status")),
      ]),
    ]),
    entry("system", "System", first, [
      entry("system", "System", view("system/system", "luci-mod-system-config")),
      entry("package-manager", "Software", view("package-manager", "luci-app-package-manager")),
      entry("commands", "Custom Commands", first, [
        entry("dashboard", "Dashboard", native("commands", "luci-app-commands")),
      ]),
      entry("flash", "Backup / Flash Firmware", view("system/flash", "luci-mod-system-flash")),
    ]),
    entry("services", "Services", first, [
      entry("luci-rs", "Web Server (luci-rs)", native("luci-rs", "luci-rs-admin")),
      entry("adblock", "Adblock", view("adblock/overview", "luci-app-adblock")),
      entry("attendedsysupgrade", "Attended Sysupgrade", view("attendedsysupgrade/overview", "luci-app-attendedsysupgrade")),
      entry("unbound", "Recursive DNS", first, [
        entry("zones", "Zones", view("unbound/zones", "luci-app-unbound")),
        entry("zone-details", "", view("unbound/zone-details", "luci-app-unbound")),
      ]),
      entry("ttyd", "Terminal", native("ttyd-notice", "luci-app-ttyd"), [
        // The tabs behind the notice: in no menu, a link leads to the notice.
        entry("config", "", alias("admin/services/ttyd", "luci-app-ttyd")),
      ]),
      entry("uhttpd", "uHTTPd", native("uhttpd-notice", "luci-app-uhttpd")),
    ]),
    entry("network", "Network", first, [
      entry("network", "Interfaces", view("network/interfaces", "luci-mod-network-config")),
      entry("dhcp", "DHCP and DNS", view("network/dhcp", "luci-mod-network-dhcp")),
      entry("firewall", "Firewall", first, [
        entry("zones", "General Settings", view("firewall/zones", "luci-app-firewall")),
        entry("forwards", "Port Forwards", view("firewall/forwards", "luci-app-firewall")),
        entry("rules", "Traffic Rules", view("firewall/rules", "luci-app-firewall")),
      ]),
    ]),
    entry("vpn", "VPN", first, [entry("openvpn", "OpenVPN", native("openvpn", "luci-app-openvpn"))]),
    entry("statistics", "Statistics", first, [
      entry("graphs", "Graphs", view("statistics/graphs", "luci-app-statistics")),
      entry("collectd", "Setup", view("statistics/collectd", "luci-app-statistics")),
    ]),
  ]);
}

/** Pages the shell mounts although the menu it gets does not have them, as
 * [app, route, view]: the Dashboard, which stock LuCI reaches through a
 * template, and the pages behind the uHTTPd and the ttyd notice. */
const UNLISTED_VIEWS = [
  ["luci-mod-status-index", "admin/status/overview", "status/index"],
  ["luci-app-uhttpd", "admin/services/uhttpd", "uhttpd/uhttpd"],
  ["luci-app-ttyd", "admin/services/ttyd/config", "ttyd/config"],
];

const PALETTE = { high: "#0069d6", medium: "#3387de", low: "#99c3ef", on_primary: "#ffffff" };

/** Answer of `GET /api/theme`; `config` as `ThemeConfig` serialises it. */
function theme(config = {}) {
  const cfg = { mode: "light", surface: "neutral", accent: "blue", ha_role_accent: false, menu: "sidebar", ...config };
  return { config: cfg, accent_token: cfg.accent, effective_accent: cfg.accent, palette: { ...PALETTE }, ha_role: null };
}

const serverMode = () => ({
  coexist: true,
  https_port: 8443,
  http_port: 80,
  redirect_https: true,
  listen_addr: "0.0.0.0",
  policy_mode: "enforcing",
  allowed_hosts: [],
  ttyd_upstream: "ws://127.0.0.1:7681/ws",
  uhttpd_installed: true,
  uhttpd_running: true,
  cutover_in_progress: false,
  live_coexist: true,
  live_https_port: 8443,
  live_http_port: 80,
});

const tlsStatus = () => ({
  tls_cert: "/etc/luci-rs/cert.pem",
  tls_key: "/etc/luci-rs/key.pem",
  tls_source: "self-signed",
  acme_domain: null,
  acme_installed: true,
  acme_state_dir: "/etc/ssl/acme",
  acme_certs: [{ domain: "router.example.org", ready: true, active: false }],
  fingerprint: "ab".repeat(32),
  cert_count: 1,
  loaded_at_unix: 1766800000,
  ephemeral_self_signed: false,
});

/** The view module the mock serves for a page no test has written one for. */
const defaultView = (path) => `'use strict';
'require view';
return view.extend({
  render: function () {
    return E('div', { 'class': 'cbi-map', 'data-test-view': ${JSON.stringify(path)} }, [
      E('h2', {}, ${JSON.stringify(path)})
    ]);
  }
});
`;

module.exports = { UNLISTED_VIEWS, alias, buildMenu, defaultMenu, defaultView, entry, first, native, serverMode, theme, tlsStatus, view };
