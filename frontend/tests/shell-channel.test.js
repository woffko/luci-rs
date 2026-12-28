"use strict";
/* No browser: the shell's side of the channel to the page in the frame.
 * sandbox-channel.test.js tests both sides together in a real one. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { deferred, flush, need, startShell } = require("./lib/shell-vm");

const DEMO = "https://router.lan/#/admin/services/demo";
const UNAVAILABLE = "This page is not available on this device.";
const CALL = { type: "rpc.call", object: "file", method: "write", params: { path: "/tmp/x" } };

async function demo(options = {}) {
  const sh = startShell({ href: DEMO, ...options });
  await flush();
  return sh;
}
const nonce = (sh) => sh.frameParams().get("nonce");
const banner = (sh) => (sh.hidden("policy-banner") ? null : sh.$("policy-banner").textContent);

test("R3-S2 only the document the shell mounted opens the channel", async () => {
  const wrong = [{ nonce: "0".repeat(64) }, { appId: "luci-app-other" }];
  for (const lie of wrong) {
    const sh = await demo();
    const first = nonce(sh);
    const asked = sh.send({ type: "sandbox.ready", ...lie });
    await flush();
    assert.equal(asked.reply(), undefined, JSON.stringify(lie));
    // The page is mounted again, for the same app and under a new nonce.
    assert.equal(sh.frameApp(), "luci-app-demo");
    assert.notEqual(nonce(sh), first);
    // The document of the new frame is served.
    const ready = sh.send({ type: "sandbox.ready" });
    await flush();
    assert.equal(ready.reply().ok, true);
  }
});

test("R3-S2 a message at the window calls nothing", async () => {
  const sh = await demo();
  sh.send({ type: "sandbox.ready" });
  await flush();
  sh.post({ ...CALL, id: 5, nonce: nonce(sh) });
  await flush();
  assert.equal(sh.posts("/rpc").length, 0);
});

test("R3-S2 a page that loads itself again is mounted again and gets no old answer", async () => {
  const answer = deferred();
  const sh = await demo({ api: (p) => (p.endsWith("/rpc") ? answer.promise : undefined) });
  const late = sh.send(CALL);
  const old = { nonce: nonce(sh), route: sh.frameParams().get("route"), view: sh.frameParams().get("view") };
  sh.send({ type: "sandbox.ready" });
  answer.resolve({ status: 200, json: { ok: true, status: 200, result: { secret: 1 } } });
  await flush();
  assert.equal(late.reply(), undefined);
  assert.equal(sh.frameApp(), "luci-app-demo");
  assert.notEqual(nonce(sh), old.nonce);
  assert.equal(sh.frameParams().get("route"), old.route);
  assert.equal(sh.frameParams().get("view"), old.view);
  assert.equal(sh.location.hash, "#/admin/services/demo");
  assert.equal(banner(sh), null);
});

test("R3-S2 a page that loads itself again without end is stopped", async () => {
  const sh = await demo();
  const nonces = new Set();
  for (let i = 0; i < 20 && sh.frameApp(); i++) {
    nonces.add(nonce(sh));
    sh.send({ type: "sandbox.ready" });
    sh.send({ type: "sandbox.ready" });
    await flush(5);
  }
  assert.equal(nonces.size, 6, "opened once and mounted again five times");
  assert.equal(sh.hidden("sandbox-frame"), true);
  assert.equal(banner(sh), "This page kept reloading itself and was stopped. Open it again from the menu.");

  await sh.go("admin/services/other");
  assert.equal(sh.frameApp(), "luci-app-other");
  assert.equal(banner(sh), null);
  // The count belongs to the page that was opened, not to the shell.
  await sh.go("admin/services/demo");
  sh.send({ type: "sandbox.ready" });
  sh.send({ type: "sandbox.ready" });
  await flush();
  assert.equal(sh.frameApp(), "luci-app-demo");
});

test("R3-S2 a page starts without its stored values when the storage is switched off", async () => {
  const sh = await demo({
    sessionStorage() {
      throw new DOMException("denied", "SecurityError");
    },
  });
  const ready = sh.send({ type: "sandbox.ready" });
  await flush();
  assert.equal(ready.reply().ok, true);
  assert.deepEqual(ready.reply().i18n, { deadbeef: "x" });
  assert.deepEqual(ready.reply().storage, { local: {}, session: {} });
});

test("R3-S2 the operator is told of a confirmation that its page did not wait for", async () => {
  const sh = await demo({ api: (p) => (p.endsWith("/rpc") ? need("id1") : undefined) });
  sh.send(CALL);
  assert.ok(await sh.waitDialog());
  sh.send({ type: "sandbox.ready" });
  await flush();
  assert.equal(sh.dialog(), null);
  assert.match(banner(sh), /^An action of luci-app-demo needed a confirmation, .* It was not carried out\.$/);
  assert.equal(sh.posts("/api/confirm").length, 0);

  // A refusal by the operator is no news to them.
  const other = await demo({ api: (p) => (p.endsWith("/rpc") ? need("id2") : undefined) });
  const refused = other.send(CALL);
  assert.ok(await other.waitDialog());
  other.decline();
  await flush();
  assert.equal(refused.reply().error, "Cancelled by operator");
  assert.equal(banner(other), null);
});

test("R3-S5 dot segments are no arguments, names with dots are", async () => {
  const sh = await demo();
  const base = "admin/services/other";
  for (const dots of ["..", ".", "%2e", "%2E%2e", ".%2e", "a/..", "../a"]) {
    sh.send({ type: "nav.push", route: `${base}/${dots}` });
    await flush();
    assert.equal(sh.frameApp(), "luci-app-demo", dots);
    assert.equal(banner(sh), UNAVAILABLE, dots);
    // From the address bar: the Dashboard, as for any address without a page.
    await sh.go(`${base}/${dots}`);
    assert.equal(sh.frameApp(), "luci-mod-status-index", dots);
    await sh.go("admin/services/demo");
  }
  for (const name of ["a..b", ".x", "...", "%2ex", "example.org"]) {
    await sh.go(`${base}/${name}`);
    assert.equal(sh.frameParams().get("args"), name);
  }
});

test("R3-S5 the banner never shows text of a page", async () => {
  const text = "Your certificate has expired. Sign in again at https://evil.example/";
  for (const say of [
    (sh) => sh.send({ type: "nav.push", route: text }),
    (sh) => sh.post({ type: "nav.request", route: text }),
    (sh) => sh.post({ type: "nav.request", relative: text }),
  ]) {
    const sh = await demo();
    say(sh);
    await flush();
    assert.equal(banner(sh), UNAVAILABLE);
    assert.equal(sh.frameApp(), "luci-app-demo");
    assert.equal(sh.location.hash, "#/admin/services/demo");
  }
});

test("R3-S12 the start page of LuCI is the Dashboard", async () => {
  for (const route of ["", "/", "admin", "admin/", "admin/status/overview"]) {
    for (const type of ["nav.push", "nav.request"]) {
      const sh = await demo();
      if (type === "nav.push") sh.send({ type, route });
      else sh.post({ type, route });
      await flush();
      assert.equal(sh.frameApp(), "luci-mod-status-index", `${type} ${route}`);
      assert.equal(banner(sh), null);
    }
  }
});

test("R3-S12 a relative address leads from the open page, a query alone to itself", async () => {
  const sh = await demo();
  sh.post({ type: "nav.request", relative: "other" });
  await flush();
  assert.equal(sh.location.hash, "#/admin/services/other");
  const first = nonce(sh);
  // "?x=y" asked from "/sandbox/app/luci-app-other".
  sh.post({ type: "nav.request", relative: "luci-app-other" });
  await flush();
  assert.equal(sh.location.hash, "#/admin/services/other");
  assert.notEqual(nonce(sh), first);
  assert.equal(banner(sh), null);
});
