"use strict";
/* What the shell tells LuCI's pages about Kea DHCP: when it asks the device,
 * what a page gets, and which answers count. What the pages make of it is in
 * kea-dhcp.test.js. */
const assert = require("node:assert/strict");
const { mock, test } = require("node:test");
const { MENU, defaultApi, deferred, flush, startShell } = require("./lib/shell-vm");
const { KEA, keaMenu } = require("./lib/kea");

const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const says = (backend) => ({ status: 200, json: { ok: true, backend } });
const DHCP = "admin/network/dhcp";
const ELSEWHERE = "admin/services/demo";

/** `backend()`: what the device says at that moment, a state or an answer. */
async function start(backend, { route = DHCP, menu = [...MENU, ...keaMenu()], api = () => undefined } = {}) {
  const sh = startShell({
    href: `https://router.lan/#/${route}`,
    api: (p, b) => {
      const own = api(p, b);
      if (own !== undefined) return own;
      if (p === "/api/dhcp-backend") {
        const said = backend();
        return said.status || said.then ? said : says(said);
      }
      return p === "/api/bootstrap" ? ok({ ...defaultApi(p).json.result, menu }) : undefined;
    },
  });
  await flush();
  return sh;
}
const asked = (sh) => sh.requests.filter((r) => r.path === "/api/dhcp-backend").length;
const synced = (sh) => sh.frame().contentWindow.received.filter((m) => m.type === "dhcp.sync").map((m) => m.dhcp);
/** The page in the frame has loaded; what it gets with the first reply. */
async function ready(sh) {
  const sent = sh.send({ type: "sandbox.ready" });
  await flush();
  return sent.reply().dhcp;
}

test("each page with settings or leases of DHCP gets the state, and no other page", async () => {
  for (const route of [DHCP, "admin/network/network", "admin/status/overview", "admin/dashboard"]) {
    const sh = await start(() => KEA.lan, { route });
    assert.equal(asked(sh), 1, route);
    const { v4, served, ...rest } = await ready(sh);
    assert.deepEqual([v4, served, rest.dnsmasq_ipv6], [KEA.lan.v4, KEA.lan.served, false], route);
  }
  const sh = await start(() => KEA.lan, { route: ELSEWHERE });
  assert.equal(asked(sh), 0);
  assert.equal(await ready(sh), null);
});

test("a page does not wait for the answer: it gets what is known, and the rest later", async () => {
  let now = deferred();
  const sh = await start(() => now.promise);
  assert.equal(await ready(sh), null);
  assert.deepEqual(synced(sh), []);
  now.resolve(says(KEA.lan));
  await flush();
  assert.deepEqual(synced(sh).map((s) => s.v4), [KEA.lan.v4]);
  now = deferred();
  await sh.go("admin/network/network");
  assert.deepEqual((await ready(sh)).v4, KEA.lan.v4, "known from the page before");
});

test("the links lead only to pages that the account has", async () => {
  const links = async (menu) => {
    const { link4, link6, leases, services, interfaces } = await ready(await start(() => KEA.lan, { menu }));
    return [link4, link6, leases, services, interfaces];
  };
  const kea = "admin/services/kea";
  const net = "admin/network/network";
  assert.deepEqual(await links(keaMenu()), [`${kea}/dhcp4`, `${kea}/dhcp6`, `${kea}/leases`, `${kea}/services`, net]);
  assert.deepEqual(await links(keaMenu({ kea: false })), [null, null, null, null, net]);
  // Another version of the application: its first page.
  const other = keaMenu();
  other.at(-1).children[0].children = other.at(-1).children[0].children.filter((page) => page.segment === "overview");
  assert.deepEqual(await links(other), [kea, kea, kea, kea, net]);
});

test("the device is asked again after an apply, a revert and a change in Kea", async () => {
  const applied = ok({ applied: true, rollback: false });
  const sh = await start(() => KEA.lan, {
    api: (p, b) => {
      if (p === "/api/uci/apply") return applied;
      if (p === "/api/uci/revert") return ok({ reverted: true });
      if (p.endsWith("/rpc-batch")) return ok({ results: b.calls.map(() => ({ ok: true, status: 200, result: {} })) });
      return p.endsWith("/rpc") ? ok({}) : undefined;
    },
  });
  await ready(sh);
  const after = async (message) => {
    const before = asked(sh);
    sh.send(message);
    await flush();
    return asked(sh) - before;
  };
  const call = (object, method) => ({ object, method, params: {} });
  const batch = (...calls) => ({ type: "rpc.batch", calls });
  assert.equal(await after({ type: "uci.apply", rollback: false }), 1, "apply");
  assert.equal(await after({ type: "uci.revert" }), 1, "revert");
  assert.equal(await after({ type: "rpc.call", ...call("luci.kea", "setService") }), 1, "Kea");
  assert.equal(await after({ type: "rpc.call", ...call("luci.kea", "getStatus") }), 0, "Kea's pages poll");
  assert.equal(await after({ type: "rpc.call", ...call("luci", "setService") }), 0, "something else");
  assert.equal(await after(batch(call("luci.kea", "getStatus"), call("luci.kea", "saveConfig"))), 1, "several at once");
  assert.equal(await after(batch(call("luci.kea", "getStatus"), call("uci", "get"))), 0, "several that only read");
});

test("the end of an apply with a way back counts too: what is on the device may have changed", async () => {
  const confirmed = deferred();
  const sh = await start(() => KEA.lan, {
    api: (p) => {
      if (p === "/api/uci/apply") return ok({ applied: true, rollback: true, rollback_secs: 90 });
      return p === "/api/uci/confirm" ? confirmed.promise : undefined;
    },
  });
  await ready(sh);
  sh.send({ type: "uci.apply", rollback: true });
  await flush();
  const before = asked(sh);
  confirmed.resolve(ok({ confirmed: true }));
  for (let i = 0; i < 100 && asked(sh) === before; i++) await new Promise((r) => setTimeout(r, 20));
  assert.equal(asked(sh), before + 1);
});

test("a change in Kea on its own page is known when the DHCP page opens", async () => {
  let now = KEA.lan;
  const sh = await start(() => now, { route: ELSEWHERE, api: (p) => (p.endsWith("/rpc") ? ok({}) : undefined) });
  sh.send({ type: "rpc.call", object: "luci.kea", method: "setService", params: {} });
  await flush();
  assert.equal(asked(sh), 1);
  assert.deepEqual(synced(sh), [], "that page did not ask for it");
  now = KEA.off;
  await sh.go(DHCP);
  assert.deepEqual((await ready(sh)).v4, KEA.off.v4);
});

test("coming back to the tab asks again, not more often than every 5 s and only for these pages", async (t) => {
  let time = 100000;
  mock.method(performance, "now", () => time);
  t.after(() => mock.restoreAll());
  const sh = await start(() => KEA.lan);
  await ready(sh);
  const soon = () => new Promise((r) => setTimeout(r, 60));
  time += 4000;
  await sh.look("visible");
  assert.equal(asked(sh), 1);
  await soon(); // One second, twenty times faster.
  assert.equal(asked(sh), 2, "late, not left out");
  time += 5200;
  await sh.look("hidden");
  await soon();
  assert.equal(asked(sh), 2);
  await sh.look("visible");
  await soon();
  assert.equal(asked(sh), 3);
  await sh.go(ELSEWHERE);
  time += 60000;
  await sh.look("visible");
  await soon();
  assert.equal(asked(sh), 3);
});

test("an answer from before the change does not bring the old state back", async () => {
  let now = KEA.off;
  const sh = await start(() => now);
  await ready(sh);
  const late = deferred();
  now = late.promise;
  sh.send({ type: "uci.revert" });
  await flush();
  now = KEA.off;
  sh.send({ type: "uci.revert" });
  await flush();
  const before = synced(sh).length;
  late.resolve(says(KEA.lan));
  await flush();
  assert.equal(synced(sh).length, before);
  now = deferred().promise;
  await sh.go("admin/network/network");
  assert.deepEqual((await ready(sh)).v4, KEA.off.v4);
});

test("without an answer nothing is known, and nothing is left for the next session", async () => {
  let now = KEA.lan;
  const sh = await start(() => now);
  for (const failed of [{ status: 502, json: { ok: false, error: "broker timeout" } }, { status: 404, json: { ok: false } }]) {
    now = failed;
    await sh.go("admin/network/network");
    assert.equal(await ready(sh), null);
    now = KEA.lan;
    await sh.go(DHCP);
    await ready(sh);
    now = failed;
    sh.send({ type: "uci.revert" });
    await flush();
    assert.equal(synced(sh).at(-1), null);
    now = KEA.lan;
    await new Promise((r) => setTimeout(r, 700));
    await flush();
    assert.deepEqual(synced(sh).at(-1).v4, KEA.lan.v4, "asked again after a while");
  }
  // The session ends while an answer is on its way.
  const late = deferred();
  now = late.promise;
  sh.send({ type: "uci.revert" });
  await flush();
  now = { status: 401, json: { ok: false, status: 401, error: "session expired or invalid" } };
  await sh.go("admin/network/network");
  assert.equal(sh.hidden("login-view"), false);
  late.resolve(says(KEA.lan));
  await flush();
  now = deferred().promise;
  sh.$("login-user").value = "root";
  sh.$("login-pass").value = "x";
  await sh.$("login-form").dispatch("submit");
  await flush();
  assert.equal(sh.hidden("login-view"), true);
  assert.equal(await ready(sh), null);
});

test("a Kea that has just started is looked at once more", async () => {
  let now = KEA.starting;
  const sh = await start(() => now);
  await ready(sh);
  assert.equal(asked(sh), 1);
  now = KEA.lan;
  // Eleven seconds, twenty times faster.
  await new Promise((r) => setTimeout(r, 700));
  await flush();
  assert.equal(asked(sh), 2);
  assert.deepEqual(synced(sh).at(-1).v4, KEA.lan.v4);

  const slow = await start(() => KEA.starting);
  await ready(slow);
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(asked(slow), 2, "not for ever");
});

test("an open page asks again as long as Kea is not off", async () => {
  let now = KEA.lan;
  const sh = await start(() => now);
  await ready(sh);
  now = KEA.off;
  const wait = () => new Promise((r) => setTimeout(r, 1700)); // Half a minute, twenty times faster.
  await wait();
  assert.deepEqual([asked(sh), synced(sh).at(-1).v4], [2, KEA.off.v4]);
  await wait();
  assert.equal(asked(sh), 2, "without Kea there is nothing to wait for");
});
