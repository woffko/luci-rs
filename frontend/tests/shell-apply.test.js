"use strict";
/* No browser: "Save & Apply". The device goes back to the previous
 * configuration unless the shell confirms, so a lost answer matters. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { deferred, flush, startShell } = require("./lib/shell-vm");

const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const lost = () => {
  throw new TypeError("Failed to fetch");
};
const UNKNOWN = /^It is not known whether the changes were applied: /;

async function start({ apply, confirm = () => ok({ confirmed: true }) }) {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api: (p, b) => (p === "/api/uci/apply" ? apply(b) : p === "/api/uci/confirm" ? confirm() : undefined),
  });
  await flush();
  return sh;
}
const status = (sh) => sh.$("pending-status").textContent;
const confirms = (sh) => sh.posts("/api/uci/confirm").length;
/** Waits for the reply to a message of the page; the holdoff is 200 ms here. */
async function answer(sent, ms = 3000) {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 20))) {
    if (sent.reply()) return sent.reply();
  }
  throw new Error(`no reply within ${ms} ms`);
}

test("an apply whose answer was lost is confirmed, and its page is told", async () => {
  for (const apply of [lost, () => ({ status: 504, json: { ok: false, error: "uci apply timed out" } })]) {
    const sh = await start({ apply });
    const sent = sh.send({ type: "uci.apply", rollback: true });
    await flush();
    assert.equal(sent.reply(), undefined, "the page waits for the outcome");
    const said = await answer(sent);
    assert.deepEqual([said.ok, said.applied, said.rollback], [true, true, true]);
    assert.equal(confirms(sh), 1);
    assert.equal(status(sh), "Configuration changes applied.");
    const poll = sh.send({ type: "uci.confirm" });
    await flush();
    assert.equal(poll.reply().status, 200);
  }
});

test("an apply that nobody can vouch for is not shown as applied, nor as rolled back", async () => {
  const sh = await start({ apply: lost, confirm: () => ok({ confirmed: false }) });
  sh.$("pending-drawer").classList.add("hidden");
  const said = await answer(sh.send({ type: "uci.apply", rollback: true }));
  assert.deepEqual([said.ok, said.applied], [false, false]);
  assert.match(said.error, UNKNOWN);
  assert.match(status(sh), UNKNOWN);
  assert.match(status(sh), /the device did not answer/);
  assert.equal(sh.hidden("pending-drawer"), false);

  // The way is free for the next try.
  const again = sh.send({ type: "uci.revert" });
  await flush();
  assert.equal(again.reply().ok, true);
});

test("an apply that ends after its session opens nothing over the log-in form", async () => {
  const slow = deferred();
  const sh = await start({ apply: lost, confirm: () => slow.promise });
  sh.$("pending-drawer").classList.add("hidden");
  sh.send({ type: "uci.apply", rollback: true });
  for (let i = 0; i < 100 && !confirms(sh); i++) await new Promise((r) => setTimeout(r, 20));
  assert.equal(confirms(sh), 1);
  await sh.$("logout-btn").click();
  assert.equal(sh.hidden("login-view"), false);
  slow.resolve(ok({ confirmed: false }));
  await flush();
  assert.match(status(sh), UNKNOWN);
  assert.equal(sh.hidden("pending-drawer"), true);
});

test("an apply without rollback whose answer was lost waits for no confirmation", async () => {
  const sh = await start({ apply: lost });
  const said = await answer(sh.send({ type: "uci.apply", rollback: false }));
  assert.equal(said.ok, false);
  assert.match(status(sh), UNKNOWN);
  assert.equal(confirms(sh), 0);
});

test("an apply that the device refused is a failure at once", async () => {
  const sh = await start({ apply: () => ({ status: 403, json: { ok: false, error: "no grant" } }) });
  await sh.$("pending-apply").click();
  assert.equal(status(sh), "Apply failed: no grant");
  assert.equal(confirms(sh), 0);
});

test("a second apply during the check of a lost one is refused", async () => {
  const slow = deferred();
  const sh = await start({ apply: lost, confirm: () => slow.promise });
  const first = sh.send({ type: "uci.apply", rollback: true });
  await flush();
  const second = await answer(sh.send({ type: "uci.apply", rollback: true }));
  assert.equal(second.status, 409);
  slow.resolve(ok({ confirmed: true }));
  assert.equal((await answer(first)).ok, true);
});
