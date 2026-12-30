"use strict";
/* Two warnings of stock LuCI that the shell gives itself: root has no
 * password, and an apply from the panel of the changes would cut off the
 * connection it is sent over. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { MENU, defaultApi, deferred, flush, need, startShell } = require("./lib/shell-vm");
const { DESKTOP, PHONE, browserTest } = require("./lib/harness");
const { buildMenu, defaultMenu, entry, first, view } = require("./lib/fixtures");

const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });

// ---- root has no password ----------------------------------------------------

const PASSWORD_PAGE = {
  route: "admin/system",
  segment: "system",
  title: "System",
  target: "admin/system/admin",
  app_id: "luci-base",
  children: [{ route: "admin/system/admin", title: "Administration", target: "admin/system/admin", app_id: "luci-mod-system", action: { type: "view", path: "system/password" } }],
};
/** `missing()`: what the device says at that moment. */
async function startWith(missing, { menu = [...MENU, PASSWORD_PAGE], api = () => undefined, route = "admin/services/demo" } = {}) {
  const sh = startShell({
    href: `https://router.lan/#/${route}`,
    api: (p, b) => {
      const own = api(p, b);
      if (own !== undefined) return own;
      if (p === "/api/auth/session") {
        const said = missing();
        return typeof said === "object" ? said : ok({ ...defaultApi(p).json.result, root_password_empty: said });
      }
      if (p === "/api/bootstrap") return ok({ ...defaultApi(p).json.result, menu });
      return undefined;
    },
  });
  await flush();
  return sh;
}
const asked = (sh) => sh.requests.filter((r) => r.path === "/api/auth/session").length;

test("the notice is there while root has no password, on every page, and gone after the change", async () => {
  let missing = true;
  const sh = await startWith(() => missing);
  assert.equal(sh.hidden("password-notice"), false);
  assert.equal(sh.hidden("password-notice-open"), false);
  await sh.go("admin/services/other");
  assert.equal(sh.hidden("password-notice"), false);
  sh.$("password-notice-open").click();
  await flush();
  assert.equal(sh.frameApp(), "luci-mod-system");

  // The page of LuCI sets a password; the operator confirms it.
  const call = { type: "rpc.call", object: "luci", method: "setPassword", params: { username: "root", password: "x" } };
  missing = false;
  const sent = sh.send(call);
  await flush();
  assert.equal(sent.reply().ok, true);
  assert.equal(sh.hidden("password-notice"), true);
  // Nothing is asked any more with every page.
  const before = asked(sh);
  await sh.go("admin/services/demo");
  assert.equal(asked(sh), before);
});

test("a password that was set elsewhere ends the notice with the next page", async () => {
  let missing = true;
  const sh = await startWith(() => missing);
  missing = { status: 502, json: { ok: false, error: "broker timeout" } };
  await sh.go("admin/services/other");
  assert.equal(sh.hidden("password-notice"), false, "no answer says nothing");
  missing = false;
  await sh.go("admin/services/demo");
  assert.equal(sh.hidden("password-notice"), true);
});

test("no notice with a password, from an older broker, or on the log-in form", async () => {
  for (const said of [false, undefined, "yes"]) {
    const sh = await startWith(() => said);
    assert.equal(sh.hidden("password-notice"), true, String(said));
  }
  let session = true;
  const sh = await startWith(() => session);
  assert.equal(sh.hidden("password-notice"), false);
  session = { status: 401, json: { ok: false, status: 401, error: "session expired or invalid" } };
  await sh.go("admin/services/other");
  assert.equal(sh.hidden("login-view"), false);
  assert.equal(sh.hidden("password-notice"), true);
});

test("an answer from before the change does not bring the notice back", async () => {
  let missing = true;
  const sh = await startWith(() => missing);
  const late = deferred();
  missing = late.promise;
  await sh.go("admin/services/other");
  missing = false;
  sh.send({ type: "rpc.call", object: "luci", method: "setPassword", params: {} });
  await flush();
  assert.equal(sh.hidden("password-notice"), true);
  late.resolve(ok({ ...defaultApi("/api/auth/session").json.result, root_password_empty: true }));
  await flush();
  assert.equal(sh.hidden("password-notice"), true);
});

test("an account without the page for the password gets no link to it", async () => {
  const sh = await startWith(() => true, { menu: MENU });
  assert.equal(sh.hidden("password-notice"), false);
  assert.equal(sh.hidden("password-notice-open"), true);
});

test("a password change that was refused or not confirmed asks nothing", async () => {
  const refused = { status: 200, json: { ok: false, status: 200, error: "ubus status 6" } };
  for (const first of [refused, need("id1")]) {
    const sh = await startWith(() => false, { api: (p) => (p.endsWith("/rpc") ? first : undefined) });
    const before = asked(sh);
    sh.send({ type: "rpc.call", object: "luci", method: "setPassword", params: {} });
    if (first !== refused) {
      await sh.waitDialog();
      sh.decline();
    }
    await flush();
    // One more request does no harm, but nothing must appear.
    assert.ok(asked(sh) <= before + 1);
    assert.equal(sh.hidden("password-notice"), true);
  }
});

// ---- the connection of the browser -------------------------------------------

const PEER = "/usr/libexec/luci-peeraddr";
const inbound = (...names) => ok({ code: 0, stdout: JSON.stringify({ remote_addr: "192.0.2.7", inbound_interfaces: names }) });
async function panel(network, exec = () => inbound("lan")) {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api: (p, b) => {
      if (p === "/api/uci/pending") return ok({ changes: { changes: { network: typeof network === "function" ? network() : network } }, staged_by_app: {} });
      if (p === "/api/uci/apply") return ok({ applied: true, rollback: true, rollback_secs: 90 });
      if (p === "/api/uci/confirm") return ok({ confirmed: true });
      if (p.endsWith("/exec")) return exec(b);
      return undefined;
    },
  });
  await flush();
  return sh;
}
const applies = (sh) => sh.posts("/api/uci/apply").length;
const questions = (sh) => sh.posts("/exec");

test("a change of the interface the browser comes in by is asked about first", async () => {
  const sh = await panel([["set", "lan", "ipaddr", "192.0.2.1"], ["set", "guest", "ipaddr", "198.51.100.1"], ["set", "lan", "mtu", "1400"]]);
  sh.$("pending-apply").click();
  const said = await sh.waitDialog();
  assert.equal(said.title, "Connectivity change");
  assert.match(said.message, /^This changes "lan", the interface this browser is connected through\./);
  assert.match(said.message, /sign in there within 90 seconds\. Otherwise the previous configuration comes back\.$/);
  assert.equal(said.detail, 'set  network.lan.ipaddr = "192.0.2.1"');
  assert.deepEqual(questions(sh).map((r) => [r.path, r.body.command, r.body.args]), [["/api/app/luci-rs-shell/exec", PEER, []]]);
  // A second click while the question is open asks nothing more.
  sh.$("pending-apply").click();
  await flush();
  assert.equal(questions(sh).length, 1);
  assert.equal(applies(sh), 0);
  sh.decline();
  await flush();
  assert.equal(applies(sh), 0);

  await new Promise((r) => setTimeout(r, 40));
  sh.$("pending-apply").click();
  await sh.waitDialog();
  sh.accept();
  await flush();
  assert.equal(applies(sh), 1);
});

test("which changes may end a connection", async () => {
  const risky = [["remove", "lan"], ["set", "lan", "disabled", "1"], ["set", "lan", "proto", "dhcp"], ["remove", "lan", "ipaddr"], ["list-del", "lan", "ipaddr", "192.0.2.1/24"], ["set", "lan", "netmask", "255.255.0.0"]];
  for (const change of risky) {
    const sh = await panel([change]);
    sh.$("pending-apply").click();
    assert.ok(await sh.waitDialog(), change.join(" "));
    assert.equal(applies(sh), 0);
  }
  const harmless = [["set", "lan", "disabled", "0"], ["list-add", "lan", "ipaddr", "192.0.2.9/24"], ["set", "lan", "mtu", "1400"], ["add", "new", "interface"], ["set", "new", "interface"], ["remove", "lan", "mtu"]];
  const sh = await panel(harmless);
  sh.$("pending-apply").click();
  await flush();
  assert.equal(questions(sh).length, 0, "the device is not even asked");
  assert.equal(applies(sh), 1);
});

test("another interface, or a device that cannot say it, does not stop the apply", async () => {
  const change = [["set", "lan", "ipaddr", "192.0.2.1"]];
  const answers = [
    () => inbound("guest"),
    () => inbound(),
    () => ok({ code: 0, stdout: "" }),
    () => ok({ code: 0, stdout: "null" }),
    () => ok({ code: 0, stdout: '{"inbound_interfaces":"lan"}' }),
    () => ({ status: 404, json: { ok: false, status: 404, error: "command not found" } }),
    () => ({ status: 403, json: { ok: false, status: 403, error: "denied" } }),
    () => {
      throw new TypeError("Failed to fetch");
    },
  ];
  for (const [i, exec] of answers.entries()) {
    const sh = await panel(change, exec);
    sh.$("pending-apply").click();
    await flush();
    assert.equal(sh.dialog(), null, `answer ${i}`);
    assert.equal(applies(sh), 1, `answer ${i}`);
  }
});

test("what another tab stages is in the question, also while it is open", async () => {
  // The panel was filled before the first of these was staged.
  const staged = [["set", "lan", "mtu", "1400"]];
  const sh = await panel(() => staged);
  staged.push(["set", "lan", "ipaddr", "192.0.2.1"]);
  sh.$("pending-apply").click();
  assert.equal((await sh.waitDialog()).detail, 'set  network.lan.ipaddr = "192.0.2.1"');
  staged.push(["remove", "lan"]);
  sh.accept();
  await flush();
  assert.equal(applies(sh), 0, "that was not what the operator has seen");
  await new Promise((r) => setTimeout(r, 40));
  assert.match((await sh.waitDialog()).detail, /ipaddr[^]*\n.*network\.lan/);
  sh.accept();
  await flush();
  assert.equal(applies(sh), 1);
  assert.equal(questions(sh).length, 1);
});

test("nothing else is applied or reverted while the device is asked", async () => {
  const held = deferred();
  const sh = await panel([["set", "lan", "ipaddr", "192.0.2.1"]], () => held.promise);
  sh.$("pending-apply").click();
  await flush();
  assert.equal(sh.$("pending-status").textContent, "Starting configuration apply…");
  assert.deepEqual([sh.$("pending-apply").disabled, sh.$("pending-revert").disabled], [true, true]);
  const page = sh.send({ type: "uci.apply", rollback: true });
  await flush();
  assert.equal(page.reply().ok, false);
  assert.equal(applies(sh), 0);
  held.resolve(inbound("lan"));
  await sh.waitDialog();
  sh.decline();
  await flush();
  assert.equal(sh.$("pending-status").textContent, "");
  assert.deepEqual([sh.$("pending-apply").disabled, sh.$("pending-revert").disabled], [false, false]);
});

test("nothing is applied when the session ends during the question", async () => {
  const held = deferred();
  const sh = await panel([["remove", "lan"]], () => held.promise);
  sh.$("pending-apply").click();
  await flush();
  held.resolve({ status: 401, json: { ok: false, status: 401, error: "session expired or invalid" } });
  await flush();
  assert.equal(sh.hidden("login-view"), false);
  assert.equal(applies(sh), 0);
});

// ---- how the notice looks ----------------------------------------------------

for (const [name, viewport, menu] of [["wide screen", DESKTOP, "sidebar"], ["classic menu", DESKTOP, "classic"], ["phone", PHONE, "sidebar"]]) {
  const system = buildMenu([entry("system", "System", first, [entry("admin", "Administration", view("system/password", "luci-mod-system")), entry("flash", "Backup / Flash Firmware", view("system/flash", "luci-mod-system-flash"))])]);
  const gateway = { menu: [...defaultMenu().filter((e) => e.segment !== "system"), ...system], theme: { menu }, state: { rootPasswordEmpty: true } };
  browserTest(`the notice about the password fits: ${name}`, { viewport, gateway }, async (h) => {
    await h.start("admin/system/flash");
    const at = await h.page.evaluate(() => {
      const box = (id) => document.getElementById(id).getBoundingClientRect().toJSON();
      const bar = document.getElementById("password-notice");
      return { notice: box("password-notice"), button: box("password-notice-open"), stage: box("stage"), wide: document.documentElement.scrollWidth, scrolls: bar.scrollWidth > bar.clientWidth + 1 };
    });
    assert.ok(at.notice.height > 20 && at.notice.height < (viewport === PHONE ? 130 : 60), `${at.notice.height} px high`);
    assert.ok(at.stage.top >= at.notice.bottom - 1, "the page begins below it");
    assert.ok(at.notice.right <= viewport.width + 1 && at.wide <= viewport.width, "it is not wider than the window");
    assert.ok(at.button.width > 100 && at.button.left >= at.notice.left && at.button.right <= at.notice.right && at.button.bottom <= at.notice.bottom, JSON.stringify(at.button));
    assert.equal(at.scrolls, false);
  });
}
