"use strict";
/* No browser: start, end and loss of the connection to the device, as the
 * shell sees them. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { flush, startShell } = require("./lib/shell-vm");

const DEMO = "https://router.lan/#/admin/services/demo";
const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const unauth = { status: 401, json: { ok: false, status: 401, error: "session expired or invalid" } };
const lost = () => {
  throw new TypeError("Failed to fetch");
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function start(options = {}) {
  const sh = startShell({ href: DEMO, ...options });
  await flush();
  return sh;
}

// ---- a request without an answer --------------------------------------------

test("R3-S11 a lost connection costs a batch only the chunks that were not answered", async () => {
  let chunks = 0;
  const sh = await start({
    api: (p, b) => {
      if (!p.endsWith("/rpc-batch")) return undefined;
      if (++chunks > 1) lost();
      return { status: 200, json: { ok: true, results: b.calls.map((c) => ({ id: c.id, ok: true, status: 200, result: { n: c.id } })) } };
    },
  });
  const calls = Array.from({ length: 80 }, (_, i) => ({ id: i, object: "file", method: "read", params: { path: `/x${i}` } }));
  const batch = sh.send({ type: "rpc.batch", calls });
  await flush();
  const { ok: answered, results } = batch.reply();
  assert.equal(answered, true);
  assert.deepEqual(results.map((r) => r.id), calls.map((c) => c.id));
  assert.deepEqual(results.map((r) => r.status), [...Array(32).fill(200), ...Array(48).fill(502)]);
  assert.deepEqual(results[31].result, { n: 31 });
  for (const r of [results[32], results[79]]) assert.match(r.error, /did not answer/);
  assert.equal(chunks, 2, "the third chunk is not sent");
});

test("R3-S11 a log-in without an answer leaves the form usable", async () => {
  const sh = await start({
    api: (p) => (p === "/api/auth/session" ? unauth : p === "/api/auth/login" ? lost() : undefined),
  });
  await sh.$("login-form").dispatch("submit");
  assert.equal(sh.$("login-submit").disabled, false);
  assert.equal(sh.hidden("login-error"), false);
  assert.match(sh.$("login-error").textContent, /did not answer/);
});

// ---- start ------------------------------------------------------------------

test("R3-S11 an address with arguments opens its page at start-up", async () => {
  const route = "admin/services/unbound/zone-details/cfg0123ab";
  const sh = await start({ href: `https://router.lan/#/${route}` });
  assert.equal(sh.frameApp(), "luci-app-unbound");
  assert.equal(sh.frameParams().get("args"), "cfg0123ab");
  assert.equal(sh.location.hash, `#/${route}`);
});

test("R3-S11 an address without a page opens the Dashboard at start-up", async () => {
  const sh = await start({ href: "https://router.lan/#/admin/services/missing/x" });
  assert.equal(sh.frameApp(), "luci-mod-status-index");
});

test("a start without an answer says so and goes on when the device is back", async () => {
  for (const [away, reason] of [
    ["/api/auth/session", lost],
    ["/api/auth/session", () => ({ status: 502, json: { ok: false, error: "broker away" } })],
    ["/api/bootstrap", lost],
    ["/api/bootstrap", () => ({ status: 503, json: { ok: false, error: "broker away" } })],
  ]) {
    let down = true;
    const sh = await start({ api: (p) => (down && p === away ? reason() : undefined) });
    assert.equal(sh.hidden("login-view"), false, away);
    assert.equal(sh.hidden("app-shell"), true, away);
    assert.match(sh.$("login-error").textContent, /^(The device did not answer|The interface could not start: broker away)\. Trying again…$/);
    // Nothing opens behind the form.
    await sh.go("admin/services/other");
    assert.equal(sh.frameApp(), null);
    down = false;
    await wait(400);
    assert.equal(sh.hidden("login-view"), true, away);
    assert.equal(sh.hidden("app-shell"), false, away);
    assert.equal(sh.frameApp(), "luci-app-other");
    const asked = sh.requests.length;
    await wait(400);
    assert.equal(sh.requests.length, asked, "nothing is asked again after the start");
  }
});

test("a start that is refused is not tried again", async () => {
  const sh = await start({ api: (p) => (p === "/api/auth/session" ? { status: 403, json: { ok: false, error: "host not allowed" } } : undefined) });
  assert.equal(sh.$("login-error").textContent, "The interface could not start: host not allowed.");
  await wait(400);
  assert.equal(sh.requests.length, 1);
});

test("a late answer to a start does not throw out who signed in meanwhile", async () => {
  let held = null;
  let signedIn = false;
  const sh = await start({
    api: (p) => {
      if (p === "/api/auth/login") {
        signedIn = true;
        return ok({});
      }
      if (p !== "/api/auth/session" || signedIn) return undefined;
      if (!held) {
        held = {};
        return lost();
      }
      return new Promise((resolve) => {
        held.answer = resolve;
      });
    },
  });
  await wait(300);
  assert.ok(held.answer, "the second try is on its way");
  await sh.$("login-form").dispatch("submit");
  assert.equal(sh.hidden("app-shell"), false);
  held.answer(unauth);
  await flush();
  assert.equal(sh.hidden("app-shell"), false);
  assert.equal(sh.hidden("login-view"), true);
});
