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
const applied = () => ok({ applied: true, rollback: true, rollback_secs: 90 });
const unknown = () => ok({ confirmed: false, outcome: "unknown" });
const restored = (own = true) => ok({ confirmed: false, outcome: "restored", own });
const STAGED = { network: [["set", "lan", "ipaddr", "192.0.2.1"]] };
const UNKNOWN = /^It is not known whether the changes were applied: /;

/** `staged`: what rpcd lists as staged after the apply. */
async function start({ apply, confirm = () => ok({ confirmed: true }), staged = () => ({}) }) {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api: (p, b) => {
      if (p === "/api/uci/apply") return apply(b);
      if (p === "/api/uci/confirm") return confirm();
      if (p === "/api/uci/pending") return ok({ changes: { changes: staged() }, staged_by_app: {} });
      return undefined;
    },
  });
  await flush();
  return sh;
}
const status = (sh) => sh.$("pending-status").textContent;
const confirms = (sh) => sh.posts("/api/uci/confirm").length;
/** Waits for the reply to a message of the page; the holdoff is 200 ms here. */
async function answer(sent, ms = 3000) {
  for (const end = performance.now() + ms; performance.now() < end; await new Promise((r) => setTimeout(r, 20))) {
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
  const sh = await start({ apply: lost, confirm: unknown, staged: () => STAGED });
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

test("a confirmation whose answer was lost counts, and is no rollback", async () => {
  for (const first of [lost, () => ({ status: 504, json: { ok: false, error: "timed out" } })]) {
    let asked = 0;
    const sh = await start({ apply: applied, confirm: () => (asked++ ? ok({ confirmed: true }) : first()) });
    sh.$("pending-drawer").classList.add("hidden");
    sh.send({ type: "uci.apply", rollback: true });
    for (const end = performance.now() + 5000; performance.now() < end && !/applied\./.test(status(sh)); ) await new Promise((r) => setTimeout(r, 20));
    assert.equal(status(sh), "Configuration changes applied.");
    assert.equal(asked, 2);
    assert.equal(sh.hidden("pending-drawer"), true);
  }
});

test("the shell names its apply, and says what the broker says of it", async () => {
  for (const [said, shows] of [
    [() => ok({ confirmed: true }), /^Configuration changes applied\.$/],
    [restored, /previous configuration was restored\. The changes are still pending/],
    // Of another session: there is nothing to edit here.
    [() => restored(false), /^$/],
    [unknown, /^$/],
  ]) {
    const sh = await start({ apply: applied, confirm: said, staged: () => STAGED });
    sh.send({ type: "uci.apply", rollback: true });
    await new Promise((r) => setTimeout(r, 400));
    assert.match(status(sh), shows);
    const [apply] = sh.posts("/api/uci/apply");
    assert.match(apply.body.apply_id, /^[0-9a-f]{64}$/);
    assert.deepEqual(sh.posts("/api/uci/confirm").map((r) => r.body), [{ apply_id: apply.body.apply_id }]);
    // Free for the next one, which gets an id of its own.
    sh.send({ type: "uci.apply", rollback: true });
    await flush();
    const ids = sh.posts("/api/uci/apply").map((r) => r.body.apply_id);
    assert.equal(new Set(ids).size, 2);
  }
});

test("a second Save & Apply waits for the first one", async () => {
  const slow = deferred();
  const sh = await start({ apply: () => slow.promise, staged: () => STAGED });
  sh.$("pending-apply").click();
  await flush();
  const second = sh.send({ type: "uci.apply", rollback: true });
  const revert = sh.send({ type: "uci.revert" });
  await flush();
  assert.equal(sh.posts("/api/uci/apply").length, 1);
  assert.equal(sh.posts("/api/uci/revert").length, 0);
  assert.match(second.reply().error, /already in progress/);
  assert.equal(revert.reply().ok, false);
  assert.match(status(sh), /^Starting/);
  slow.resolve(applied());
  await flush();
  assert.doesNotMatch(status(sh), /failed/);
});

for (const [name, leave] of [
  ["another page", (sh) => sh.go("admin/services/other")],
  ["the log-in form", (sh) => sh.$("logout-btn").click()],
]) {
  test(`an apply from the drawer does not load ${name} again when it ends`, async () => {
    const sh = await start({ apply: applied });
    const click = sh.$("pending-apply").click();
    await flush();
    await leave(sh);
    await flush();
    const before = sh.frame().src;
    await click;
    await new Promise((r) => setTimeout(r, 400));
    await flush();
    assert.equal(sh.frame().src, before);
  });
}

test("a new host name shows after both kinds of apply, although the device takes it up later", async () => {
  for (const [rollback, configs] of [[true, ["system"]], [false, ["luci", "system"]], [false, undefined]]) {
    let appliedAt = Infinity;
    const sh = startShell({
      href: "https://router.lan/#/admin/services/demo",
      api: (p) => {
        if (p === "/api/uci/apply") {
          appliedAt = performance.now();
          return ok({ applied: true, rollback, rollback_secs: rollback ? 90 : 0, configs });
        }
        if (p === "/api/uci/confirm") return ok({ confirmed: true });
        // The device has it a moment after the answer (the pauses are 1/20).
        const hostname = performance.now() - appliedAt > 75 ? "new-name" : "gw-test";
        if (p === "/api/ui/language") return { status: 200, json: { ok: true, lang: "en", setting: "auto", hostname } };
      },
    });
    await flush();
    assert.equal(sh.$("brand-name").textContent, "gw-test");
    await answer(sh.send({ type: "uci.apply", rollback }));
    for (const end = performance.now() + 3000; sh.$("brand-name").textContent !== "new-name" && performance.now() < end; ) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(sh.$("brand-name").textContent, "new-name", `rollback ${rollback}`);
    assert.equal(sh.title(), "new-name — luci-rs");
  }
});

test("an apply of other settings does not ask for the host name", async () => {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api: (p) => (p === "/api/uci/apply" ? ok({ applied: true, rollback: false, configs: ["network"] }) : undefined),
  });
  await flush();
  await answer(sh.send({ type: "uci.apply", rollback: false }));
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(sh.requests.filter((r) => r.path === "/api/ui/language").length, 0);
});

// ---- a log-in while an apply waits -------------------------------------------

/** The shell starts and the broker says that an apply has `secs` left. */
async function startWaiting(secs, confirm, staged = () => ({})) {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api: (p) => {
      if (p === "/api/auth/session") return ok({ csrf: "c".repeat(64), username: "root", apply_waiting: secs === null ? null : { id: "theirs", secs } });
      if (p === "/api/uci/confirm") return confirm();
      if (p === "/api/uci/pending") return ok({ changes: { changes: staged() }, staged_by_app: {} });
      if (p === "/api/uci/apply") return applied();
      return undefined;
    },
  });
  await flush();
  return sh;
}
const settle = (ms = 400) => new Promise((r) => setTimeout(r, ms));

test("a log-in at the new address of the device confirms the apply that waits", async () => {
  const answers = [lost, () => ok({ confirmed: true })];
  const sh = await startWaiting(60, () => answers.shift()());
  assert.equal(confirms(sh), 0, "the services get their time first");
  sh.$("pending-apply").click();
  await flush();
  assert.equal(sh.posts("/api/uci/apply").length, 0, "nothing else is applied before that");
  await settle();
  assert.deepEqual(sh.posts("/api/uci/confirm").map((r) => r.body.apply_id), ["theirs", "theirs"], "asked again after the lost answer");
  assert.equal(status(sh), "Configuration changes applied.");
});

test("a start without a waiting apply confirms nothing", async () => {
  for (const secs of [0, null]) {
    const sh = await startWaiting(secs, () => ok({ confirmed: true }));
    await settle();
    assert.equal(confirms(sh), 0);
  }
});

test("a log-in in the last moment is still in time", async () => {
  const sh = await startWaiting(0.1, () => ok({ confirmed: true }));
  await settle(60);
  assert.equal(confirms(sh), 1);
  assert.equal(status(sh), "Configuration changes applied.");
});

test("a start too late for the confirmation claims only what concerns this session", async () => {
  for (const [said, shows] of [[restored, /previous configuration was restored/], [() => restored(false), /^$/], [unknown, /^$/]]) {
    const sh = await startWaiting(60, said, () => STAGED);
    sh.$("pending-drawer").classList.add("hidden");
    await settle();
    assert.match(status(sh), shows);
    assert.equal(sh.hidden("pending-drawer"), said !== restored);
    assert.equal(sh.$("pending-apply").disabled, false, "free for the next apply");
  }
});

// ---- the tab at the address that is gone -------------------------------------

const GONE = /^The device does not answer at this address\. If somebody signed in at its new address in time, the changes are kept\./;
/** A page has applied, and the device is silent beyond the time. */
async function startGone() {
  const now = { confirm: lost };
  const sh = await start({
    apply: () => ok({ applied: true, rollback: true, rollback_secs: 1 }),
    confirm: () => now.confirm(),
    staged: () => (now.confirm === lost ? {} : STAGED),
  });
  sh.$("pending-drawer").classList.add("hidden");
  const sent = sh.send({ type: "uci.apply", rollback: true });
  await flush();
  assert.equal(sent.reply().ok, true);
  await settle(1500);
  assert.match(status(sh), GONE);
  // The page asks as well; 204 would mean "rolled back" to LuCI.
  assert.equal((await answer(sh.send({ type: "uci.confirm" }))).status, 503);
  return { sh, now, mounted: sh.frameParams().get("nonce") };
}

test("without an answer from the device nothing is said to be restored", async () => {
  const { sh, now, mounted } = await startGone();
  now.confirm = restored; // the old address is there again
  await settle();
  assert.match(status(sh), /previous configuration was restored/);
  assert.equal(sh.hidden("pending-drawer"), false);
  assert.equal((await answer(sh.send({ type: "uci.confirm" }))).status, 204);
  assert.equal(sh.frameParams().get("nonce"), mounted, "the page says it itself");
});

test("the page is loaded again when it turns out late that the changes were kept", async () => {
  const { sh, now, mounted } = await startGone();
  now.confirm = () => ok({ confirmed: true });
  await settle();
  assert.equal(status(sh), "Configuration changes applied.");
  assert.equal(sh.frameApp(), "luci-app-demo");
  assert.notEqual(sh.frameParams().get("nonce"), mounted, "LuCI would wait for a rollback for ever");
});

test("the tab at the old address asks no more after its session", async () => {
  const { sh } = await startGone();
  sh.$("logout-btn").click();
  await settle(300);
  assert.equal(sh.hidden("login-view"), false);
  const before = confirms(sh);
  await settle(500);
  assert.ok(confirms(sh) <= before + 1);
  assert.equal(status(sh), "");
});
