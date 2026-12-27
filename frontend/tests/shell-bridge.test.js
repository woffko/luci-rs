"use strict";
/* No browser: what the shell does for a page without asking the device. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { flush, startShell } = require("./lib/shell-vm");

const DEMO = "https://router.lan/#/admin/services/demo";
const unauth = { status: 401, json: { ok: false, status: 401, error: "not authenticated" } };

async function demo(options = {}) {
  const sh = startShell({ href: DEMO, ...options });
  await flush();
  return sh;
}

// ---- the store of a page ----------------------------------------------------

const put = (sh, store, key, value) => sh.send({ type: "storage.op", op: "set", store, key, value });
const used = (sh, prefix) =>
  Object.keys(sh.session).reduce((sum, k) => (k.startsWith(prefix) ? sum + k.length + sh.session[k].length : sum), 0);

test("R3-S4 one app cannot fill the store of the browser tab", async () => {
  const sh = await demo({ quota: 5 * 1024 * 1024 });
  const answers = [];
  for (const store of ["local", "session"]) {
    for (let i = 0; i < 64; i++) answers.push(put(sh, store, `k${i}`, "v".repeat(65536)));
  }
  await flush();
  const stored = answers.filter((a) => a.reply().ok).length;
  assert.equal(stored, 3);
  assert.equal(answers.at(-1).reply().error, "storage limit");
  assert.ok(used(sh, "luci-rs:luci-app-demo:") <= 256 * 1024 + 1024);
  // What is there can still be replaced and removed.
  assert.equal(put(sh, "local", "k0", "w".repeat(65536)).reply().ok, true);
  sh.send({ type: "storage.op", op: "remove", store: "local", key: "k1" });
  assert.equal(put(sh, "session", "k9", "w".repeat(60000)).reply().ok, true);

  await sh.go("admin/services/other");
  const other = put(sh, "session", "luci-session-store", "t".repeat(65536));
  await flush();
  assert.equal(other.reply().ok, true);
});

test("R3-S4 a full browser store is a refusal, not an error", async () => {
  const sh = await demo({ quota: 1000 });
  put(sh, "local", "a", "x".repeat(500));
  const second = put(sh, "local", "b", "x".repeat(500));
  await flush();
  assert.deepEqual({ ok: second.reply().ok, error: second.reply().error }, { ok: false, error: "storage limit" });
});

test("R3-S4 a page gets back every key it stored", async () => {
  const sh = await demo();
  for (const key of ["__proto__", "constructor", "tab"]) put(sh, "local", key, `value of ${key}`);
  await sh.go("admin/services/other");
  await sh.go("admin/services/demo");
  const ready = sh.send({ type: "sandbox.ready" });
  await flush();
  const { local, session } = ready.reply().storage;
  assert.deepEqual(Object.entries(local).sort(), [
    ["__proto__", "value of __proto__"],
    ["constructor", "value of constructor"],
    ["tab", "value of tab"],
  ]);
  assert.deepEqual(Object.keys(session), []);
});

for (const [name, sessionStorage] of [
  [
    "throws",
    () => {
      throw new DOMException("denied", "SecurityError");
    },
  ],
  ["is null", null],
]) {
  test(`R3-S4 without session storage (it ${name}) the log-in form and the pages work`, async () => {
    const out = await demo({ sessionStorage, api: (p) => (p === "/api/auth/session" ? unauth : undefined) });
    assert.equal(out.hidden("login-view"), false);

    const sh = await demo({ sessionStorage });
    const ready = sh.send({ type: "sandbox.ready" });
    const get = sh.send({ type: "storage.op", op: "get", store: "local", key: "k" });
    const set = put(sh, "local", "k", "v");
    await flush();
    assert.deepEqual(ready.reply().i18n, { deadbeef: "x" });
    assert.deepEqual({ ok: get.reply().ok, value: get.reply().value }, { ok: true, value: null });
    assert.equal(set.reply().ok, false);
  });
}
