"use strict";
/* No browser: the pages of the shell itself. They share one part of the
 * window, and they tell the operator what became of a click. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { alias, buildMenu, entry, first, native, view } = require("./lib/fixtures");
const { deferred, flush, need, startShell } = require("./lib/shell-vm");

const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const refused = { status: 403, json: { ok: false, status: 403, error: "no grant" } };
const lost = () => {
  throw new TypeError("Failed to fetch");
};
const NOT_FOUND = { status: 200, json: { ok: false, status: 200, error: "ubus status 4", result: { ubus_status: 4 } } };

const VPN = "admin/services/openvpn";
const COMMANDS = "admin/services/commands";
const PLUGIN = "admin/services/wol";
const SETTINGS = "admin/services/luci-rs";
const OTHER = "admin/services/demo";

const INSTANCES = ok({ values: { home: { ".type": "openvpn", enabled: "1", dev: "tun0" } } });
const RECIPES = ok({ values: { roadwarrior: { ".type": "openvpn_recipe", _description: "Road warrior" } } });
const MANIFEST = ok({
  app_id: "luci-app-wol",
  title: "WoL",
  sections: [
    { kind: "ubus-summary", title: "State", ubus_object: "wol", ubus_method: "status", fields: [{ label: "Sent", key: "sent" }] },
    { kind: "uci-form", title: "Settings", config: "wol", section: "main", fields: [{ option: "name", label: "Name", field_type: "text" }] },
    { kind: "actions", title: "Actions", buttons: [{ label: "Wake", ubus_object: "wol", ubus_method: "wake", params: { host: "a" } }] },
  ],
});

/** What the pages read; `write(call)` answers the rest. */
const device = (write = () => undefined) => (p, b, init) => {
  if (p === "/api/plugins/wol/manifest") return MANIFEST;
  if (p === "/api/auth/sessions") return ok({ sessions: [{ mgmt_id: "m2", username: "root", client_ip: "192.168.1.9", remaining_secs: 600 }] });
  if (p.endsWith("/rpc") && b.method === "get") {
    if (b.params.config === "openvpn") return INSTANCES;
    if (b.params.config === "openvpn_recipes") return RECIPES;
    return ok({ values: { name: "kept" } });
  }
  if (p.endsWith("/rpc") && b.method === "status") return ok({ sent: 3 });
  return write(p, b, init);
};

async function open(route, api) {
  const sh = startShell({ href: `https://router.lan/#/${route}`, api });
  await flush();
  return sh;
}
const host = (sh) => sh.$("overview-host").textContent;
const banner = (sh) => (sh.hidden("policy-banner") ? null : sh.$("policy-banner").textContent);
const find = (sh, tag, text) => sh.$("overview-host").all((e) => e.tagName === tag && (!text || e.textContent.startsWith(text)))[0];
const click = (sh, text) => find(sh, "BUTTON", text).click();

test("a page of the shell that is left during its start does not write into the next one", async () => {
  for (const [route, path, text] of [
    [COMMANDS, "/api/app/luci-app-commands/rpc", /custom commands/i],
    [VPN, "/api/app/luci-app-openvpn/rpc", /OpenVPN Instances/],
    [PLUGIN, "/api/plugins/wol/manifest", /WoL|State/],
    [PLUGIN, "/api/app/luci-app-wol/rpc", /Actions/],
    [SETTINGS, "/api/auth/sessions", /Active WebUI Sessions/],
  ]) {
    const slow = deferred();
    const answers = device();
    let held = 0;
    const sh = await open(route, (p, b, init) => {
      if (p === path && !held++) return slow.promise.then(() => answers(p, b, init));
      return answers(p, b, init);
    });
    assert.ok(held, route);
    await sh.go("admin/services/uhttpd");
    const before = host(sh);
    assert.match(before, /uHTTPd/);
    slow.resolve();
    await flush();
    assert.equal(host(sh), before, `${route}, ${path}`);
    assert.doesNotMatch(host(sh), text);
  }
});

test("a click whose answer comes late does not bring its page back", async () => {
  for (const [route, button] of [
    [VPN, "Disable"],
    [SETTINGS, "Revoke"],
  ]) {
    const slow = deferred();
    const sh = await open(route, device((p, b, init) => (p.endsWith("/revoke") || (p.endsWith("/rpc") && b.method === "set") ? slow.promise : undefined)));
    click(sh, button);
    await flush();
    await sh.go(OTHER);
    slow.resolve(ok());
    await flush();
    assert.equal(sh.frameApp(), "luci-app-demo", button);
    assert.equal(banner(sh), null);
  }
});

test("the allowed hosts are compared with the address bar as the gateway does it", async () => {
  const REFUSAL = /must include the name this page is open under/;
  for (const [name, refusal] of [
    ["router.lan", false],
    ["router.lan.", false],
    ["ROUTER.lan:8443", false],
    ["other.lan", true],
  ]) {
    let sent = 0;
    const api = device((p) => (p === "/api/server/config" ? (sent++, ok()) : undefined));
    const sh = startShell({ href: `https://${name}/#/${SETTINGS}`, api });
    await flush();
    find(sh, "TEXTAREA").value = "router.lan";
    click(sh, "Save");
    await flush();
    assert.equal(REFUSAL.test(host(sh)), refusal, name);
    assert.equal(sent, refusal ? 0 : 1, name);
  }
});

const isWrite = (p, b) => p.endsWith("/revoke") || p.endsWith("/upload") || (p.endsWith("/rpc") && !["get", "status"].includes(b.method));
const WRITES = [
  [VPN, "Disable", "Disable home"],
  [VPN, "Restart Service", "Restart OpenVPN"],
  [VPN, "Create Instance", "Create office"],
  [PLUGIN, "Stage Changes", "Settings"],
  [PLUGIN, "Wake", "Wake"],
  [SETTINGS, "Revoke", "Revoke session"],
];
/** Presses `button`; the form of the recipe needs a name first. */
function press(sh, button) {
  if (button === "Create Instance") {
    const inputs = sh.$("overview-host").all((e) => e.tagName === "INPUT");
    inputs.find((e) => e.getAttribute("placeholder") === "new_instance").value = "office";
  }
  click(sh, button);
}

test("a write of a page of the shell that is refused or gets no answer is reported", async () => {
  for (const [route, button, what] of WRITES) {
    for (const [answer, why] of [
      [() => refused, "no grant"],
      [lost, "The device did not answer. Check the connection and try again."],
      [() => ({ status: 200, json: { ok: false, status: 200, error: "ubus status 9", result: { ubus_status: 9 } } }), "ubus status 9"],
    ]) {
      let fails = true;
      const sh = await open(route, device((p, b) => (isWrite(p, b) ? (fails ? answer() : ok()) : undefined)));
      press(sh, button);
      await flush();
      assert.equal(banner(sh), `${what}: ${why}`);
      fails = false;
      press(sh, button);
      await flush();
      assert.equal(banner(sh), null, `${button}: the message goes when it worked`);
    }
  }
});

test("a write of a page of the shell that needs a confirmation gets its dialog", async () => {
  for (const [route, button, what] of WRITES.filter(([, b]) => b !== "Revoke")) {
    const api = device((p, b) => (isWrite(p, b) ? (b.confirm_id ? ok() : need("id1", "this is risky")) : undefined));
    const sh = await open(route, api);
    press(sh, button);
    assert.equal((await sh.waitDialog()).message, "this is risky", button);
    sh.accept();
    await flush();
    assert.equal(sh.posts("/rpc").filter((r) => r.body.confirm_id === "id1").length, 1);
    assert.equal(banner(sh), null);

    // Left while the dialog is up.
    const left = await open(route, api);
    press(left, button);
    await left.waitDialog();
    await left.go(OTHER);
    await flush();
    assert.equal(left.posts("/rpc").some((r) => r.body.confirm_id), false);
    assert.equal(banner(left), `${what}: not carried out, because the page was left first.`);
  }
});

test("an uploaded OpenVPN file whose instance was refused is not reported as staged", async () => {
  const upload = async (api) => {
    const sh = await open(VPN, device(api));
    const inputs = sh.$("overview-host").all((e) => e.tagName === "INPUT");
    inputs.find((e) => /^instance_name/.test(e.getAttribute("placeholder"))).value = "office";
    inputs.find((e) => e.getAttribute("type") === "file").files = [new Blob(["client"])];
    click(sh, "Upload & Create");
    await flush();
    return sh;
  };
  const half = await upload((p) => (p.endsWith("/upload") ? ok() : p.endsWith("/rpc") ? refused : undefined));
  assert.equal(banner(half), "/etc/openvpn/office.ovpn is uploaded, but its instance was not created: no grant");
  const none = await upload((p) => (p.endsWith("/upload") ? refused : undefined));
  assert.equal(banner(none), "Upload of /etc/openvpn/office.ovpn: no grant");
  assert.equal(none.posts("/rpc").some((r) => r.body.method === "add"), false);

  // The broker may want a confirmation for the file.
  const asked = await upload((p, b) => (p.endsWith("/upload") ? (b.get("confirm_id") ? ok() : need("id1", "writing this file")) : undefined));
  assert.match((await asked.waitDialog()).detail, /office\.ovpn/);
  asked.accept();
  await flush();
  assert.equal(asked.posts("/rpc").filter((r) => r.body.method === "add").length, 1);
});

test("what could not be read is not shown as empty", async () => {
  for (const [route, what, empty] of [
    [COMMANDS, "The custom commands could not be read", /No custom commands configured/],
    [VPN, "The OpenVPN instances could not be read", /No OpenVPN instances configured/],
  ]) {
    const fails = await open(route, (p) => (p.endsWith("/rpc") ? refused : undefined));
    assert.ok(host(fails).includes(`${what}: no grant`), host(fails));
    assert.doesNotMatch(host(fails), empty);
    const none = await open(route, (p) => (p.endsWith("/rpc") ? NOT_FOUND : undefined));
    assert.match(host(none), empty);
  }
});

test("a plugin form whose settings could not be read cannot be saved", async () => {
  const answers = device();
  const sh = await open(PLUGIN, (p, b, init) => (p.endsWith("/rpc") ? refused : answers(p, b, init)));
  assert.match(host(sh), /The settings could not be read: no grant/);
  assert.equal(find(sh, "BUTTON", "Stage Changes"), undefined);
  assert.ok(find(sh, "BUTTON", "Wake"), "the rest of the page is there");
});

test("the Web Server page does not pass defaults off as the state of the device", async () => {
  const answers = device();
  const noMode = await open(SETTINGS, (p, b, init) => (p === "/api/server/mode" ? refused : answers(p, b, init)));
  assert.match(host(noMode), /The settings could not be read: no grant/);
  assert.equal(find(noMode, "BUTTON", "Save Server Settings"), undefined, "saving would store the defaults");
  assert.ok(find(noMode, "BUTTON", "Try again"));

  const noTls = await open(SETTINGS, (p, b, init) => (p === "/api/server/tls" ? refused : answers(p, b, init)));
  assert.match(host(noTls), /The state of the certificate is not available: no grant/);
  assert.doesNotMatch(host(noTls), /Self-signed|OpenWrt ACME package/);
  assert.ok(find(noTls, "BUTTON", "Save Server Settings"), "the rest of the page is there");
});

test("a certificate change that is only half done says so and stays on the page", async () => {
  const tls = ok({ tls_source: "acme", acme_domain: "router.example.org", acme_installed: true, acme_certs: [] });
  for (const [result, text] of [
    [{ source: "self-signed", reloaded: true, warning: "The ACME setting could not be removed." }, /The ACME setting could not be removed\./],
    [{ source: "self-signed", reloaded: false }, /could not be told to load the certificate/],
  ]) {
    const sh = await open(SETTINGS, device((p, b, init) => (p === "/api/server/tls" ? (init && init.method === "POST" ? ok(result) : tls) : undefined)));
    click(sh, "Revert to Self-Signed");
    await flush();
    assert.match(host(sh), text);
    assert.doesNotMatch(host(sh), /regenerated and reloaded/);
  }
});

test("Round 4 (S5) a certificate change that ends after its page was left is not silent", async () => {
  const tls = ok({ tls_source: "acme", acme_domain: "router.example.org", acme_installed: true, acme_certs: [] });
  for (const [answer, text] of [
    [ok({ source: "self-signed", reloaded: true, warning: "The ACME setting could not be removed." }), "The ACME setting could not be removed."],
    [refused, "TLS certificate: no grant"],
    [ok({ source: "self-signed", reloaded: true }), null],
  ]) {
    const slow = deferred();
    const sh = await open(SETTINGS, device((p, b, init) => (p === "/api/server/tls" ? (init && init.method === "POST" ? slow.promise : tls) : undefined)));
    const change = click(sh, "Revert to Self-Signed");
    await flush();
    await sh.go(OTHER);
    slow.resolve(answer);
    await change;
    assert.equal(banner(sh), text);
  }
});

test("Round 4 (S5) saved settings whose page was left are reported once, and nothing is read again", async () => {
  for (const [answer, text] of [
    [ok({ restarting_gateway: false }), null],
    [refused, "Web Server settings: no grant"],
  ]) {
    const slow = deferred();
    const sh = await open(SETTINGS, device((p) => (p === "/api/server/config" ? slow.promise : undefined)));
    const save = click(sh, "Save Server Settings");
    await flush();
    await sh.go(OTHER);
    const asked = sh.requests.length;
    slow.resolve(answer);
    await save;
    await flush();
    assert.equal(banner(sh), text);
    assert.equal(sh.requests.length, asked);
  }
});

test("a command whose output was cut says so", async () => {
  const commands = ok({ values: { list: { ".type": "command", name: "List", command: "ls" } } });
  for (const truncated of [true, undefined]) {
    const sh = await open(COMMANDS, (p, b) => {
      if (p.endsWith("/commands/run")) return ok({ exitcode: 0, command: "ls", stdout: "a", stderr: "", truncated });
      return p.endsWith("/rpc") ? commands : undefined;
    });
    click(sh, "Run");
    await flush();
    assert.equal(/too long and is cut/.test(host(sh)), Boolean(truncated), host(sh));
  }
});

test("Round 4 what a page of the shell has shown does not outlive the session", async () => {
  const commands = ok({ values: { list: { ".type": "command", name: "List", command: "cat key" } } });
  const sh = await open(COMMANDS, (p) => {
    if (p.endsWith("/commands/run")) return ok({ exitcode: 0, command: "cat key", stdout: "a secret", stderr: "" });
    if (p === "/api/auth/logout") return ok();
    return p.endsWith("/rpc") ? commands : undefined;
  });
  click(sh, "Run");
  await flush();
  assert.match(host(sh), /a secret/);
  await sh.$("logout-btn").click();
  assert.equal(sh.hidden("login-view"), false);
  assert.equal(host(sh), "");
});

test("the settings that a second dialog shows are the ones that are sent", async () => {
  // The first confirmation expires while its dialog is open.
  let asked = 0;
  const sent = [];
  const sh = await open(SETTINGS, device((p, b) => {
    if (p === "/api/confirm") return asked++ ? ok() : { status: 404, json: { ok: false, status: 404, error: "unknown or expired" } };
    if (p !== "/api/server/config") return undefined;
    sent.push(b);
    if (b.confirm_id) return ok({ restarting_gateway: false });
    return need(`c${sent.length}`, "changing the server settings requires confirmation");
  }));
  const terminal = sh.$("overview-host").all((e) => e.tagName === "INPUT" && /7681/.test(e.getAttribute("placeholder") || ""))[0];
  terminal.value = "ws://127.0.0.1:7681/ws";
  const saving = click(sh, "Save Server Settings");
  await flush();
  terminal.value = "ws://127.0.0.1:9999/other";
  for (let i = 0; i < 2; i++) {
    assert.match((await sh.waitDialog()).detail, /7681/);
    sh.accept();
    await flush();
  }
  await saving;
  assert.deepEqual(sent.map((b) => b.ttyd_upstream), Array(sent.length).fill("ws://127.0.0.1:7681/ws"));
  assert.ok(sent.at(-1).confirm_id);
});

const TTYD = "admin/services/ttyd";
/** A device with `luci-app-ttyd`, with or without a plugin in its place. */
const terminals = (plugin) => {
  const target = plugin ? "admin/services/console" : TTYD;
  const tabs = ["ttyd", "config"].map((name) => entry(name, "", alias(target, "luci-app-ttyd")));
  const menu = buildMenu([
    entry("system", "System", first, [entry("package-manager", "Software", view("package-manager", "luci-app-package-manager"))]),
    entry("services", "Services", first, [
      plugin
        ? entry("ttyd", "", alias(target, "luci-app-ttyd"), tabs)
        : entry("ttyd", "Terminal", native("ttyd-notice", "luci-app-ttyd"), tabs),
      ...(plugin ? [entry("console", "Console", view("console/main", "console"))] : []),
    ]),
  ]);
  return (p) => (p === "/api/bootstrap" ? ok({ menu, lang: "en", i18n: {}, status_cards: [] }) : undefined);
};
const entries = (sh) => sh.$("nav-tree").all((e) => e.tagName === "BUTTON" && /nav-item/.test(e.className)).map((e) => e.textContent);

test("ttyd gets a warning in place of its page, and its settings stay reachable", async () => {
  for (const route of [TTYD, `${TTYD}/ttyd`, `${TTYD}/config`]) {
    const sh = await open(route, terminals(false));
    assert.match(host(sh), /not secure/, route);
    assert.match(host(sh), /luci-rs-terminal/);
    assert.equal(sh.location.hash, `#/${TTYD}`);
    assert.equal(sh.frameApp(), null);
    assert.ok(sh.hidden("route-tabs"));
    assert.ok(entries(sh).includes("Terminal"));
    click(sh, "Open ttyd settings");
    await flush();
    assert.equal(sh.frameApp(), "luci-app-ttyd");
    assert.equal(sh.frameParams().get("route"), `${TTYD}/config`);
    assert.equal(sh.frameParams().get("view"), "ttyd/config");
    assert.ok(sh.hidden("overview-host"));
  }
  // Neither an apply nor a revert leads back to the warning.
  for (const button of ["pending-apply", "pending-revert"]) {
    const sh = await open(TTYD, terminals(false));
    click(sh, "Open ttyd settings");
    await flush();
    const before = sh.frame();
    await sh.$(button).click();
    await flush();
    assert.notEqual(sh.frame(), before, `${button} loads the settings again`);
    assert.equal(sh.frameApp(), "luci-app-ttyd", button);
    assert.equal(sh.frameParams().get("route"), `${TTYD}/config`);
    assert.ok(sh.hidden("overview-host"));
  }
  const sh = await open(TTYD, terminals(false));
  click(sh, "Open System");
  await flush();
  assert.equal(sh.frameApp(), "luci-app-package-manager");
  // A device without the package manager's page has no button for it.
  const plain = await open(TTYD, (p) =>
    p === "/api/bootstrap"
      ? ok({ menu: buildMenu([entry("services", "Services", first, [entry("ttyd", "Terminal", native("ttyd-notice", "luci-app-ttyd"))])]), lang: "en", i18n: {}, status_cards: [] })
      : undefined
  );
  assert.match(host(plain), /not secure/);
  assert.equal(find(plain, "BUTTON", "Open System"), undefined);
});

test("with a plugin in its place ttyd is in no menu, and its links open the plugin", async () => {
  for (const route of [TTYD, `${TTYD}/ttyd`, `${TTYD}/config`]) {
    const sh = await open(route, terminals(true));
    assert.equal(sh.frameApp(), "console", route);
    assert.equal(sh.location.hash, "#/admin/services/console");
    assert.equal(banner(sh), null);
    assert.ok(entries(sh).includes("Console"));
    assert.ok(!entries(sh).includes("Terminal"), entries(sh).join());
  }
});

test("an old address gives way to the page it leads to, and Back leaves that page", async () => {
  const software = "admin/system/package-manager";
  for (const [plugin, address, shown] of [
    [false, `${TTYD}/config`, TTYD],
    [false, "admin/services", TTYD],
    [true, TTYD, "admin/services/console"],
    [true, `${TTYD}/config`, "admin/services/console"],
  ]) {
    const sh = await open(software, terminals(plugin));
    await sh.go(address);
    assert.equal(sh.location.hash, `#/${shown}`, address);
    await sh.back();
    assert.equal(sh.location.hash, `#/${software}`, address);
    assert.equal(sh.frameApp(), "luci-app-package-manager");
  }
});
