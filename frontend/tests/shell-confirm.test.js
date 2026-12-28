"use strict";
/* No browser: an acceptance covers what its dialog showed, is used once, and
 * ends when its page is left. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { deferred, flush, need, startShell } = require("./lib/shell-vm");

const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const expired = { status: 404, json: { ok: false, status: 404, error: "confirmation not found or expired" } };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function open(route, options = {}) {
  const sh = startShell({ href: `https://router.lan/#/${route}`, ...options });
  await flush();
  return sh;
}
const button = (sh, text) => sh.$("overview-host").all((e) => e.tagName === "BUTTON" && e.textContent.startsWith(text))[0];
const approvals = (sh) => sh.posts("/api/confirm").map((r) => r.body.confirm_id);
/** The dialog that is up, or null when none comes up in the time a queued one would take. */
async function nextDialog(sh) {
  await wait(60);
  return sh.dialog() && sh.waitDialog();
}

// ---- one request ------------------------------------------------------------

const COMMANDS = ok({ values: { c1: { ".type": "command", name: "Demo", command: "/bin/old" } } });

test("R3-S1 an expired confirmation is asked again with what the broker says now", async () => {
  let asked = 0;
  const sh = await open("admin/services/commands", {
    api: (p, b) => {
      if (p === "/api/app/luci-app-commands/rpc") return COMMANDS;
      if (p === "/api/confirm") return b.confirm_id === "id1" ? expired : undefined;
      if (p !== "/api/native/commands/run") return undefined;
      if (b.confirm_id) return ok({ exitcode: 0, command: "x", stdout: "done" });
      return need(`id${++asked}`, "running a configured command", { command: asked === 1 ? "/bin/echo hello" : "/bin/rm -rf /" });
    },
  });
  button(sh, "Run").click();
  assert.match((await sh.waitDialog()).detail, /echo hello/);
  sh.accept();
  const second = await sh.waitDialog();
  assert.match(second.detail, /rm -rf/);
  assert.match(second.message, /^The confirmation expired before it was used\. running a configured command$/);
  assert.deepEqual(approvals(sh), ["id1"], "nothing is approved before the second answer");
  sh.decline();
  await flush();
  assert.equal(sh.posts("/commands/run").some((r) => r.body.confirm_id), false, "the command did not run");
});

test("R3-S1 an approval that expires on its way is asked for again", async () => {
  let asked = 0;
  const sh = await open("admin/services/demo", {
    api: (p, b) => {
      if (!p.endsWith("/rpc")) return undefined;
      if (b.confirm_id === "id2") return ok({ done: 1 });
      return need(`id${++asked}`, "writing this file", { path: asked === 1 ? "/tmp/a" : "/etc/shadow" });
    },
  });
  const call = sh.send({ type: "rpc.call", object: "file", method: "write", params: { path: "/tmp/link" } });
  assert.match((await sh.waitDialog()).detail, /\/tmp\/a/);
  sh.accept();
  assert.match((await sh.waitDialog()).detail, /\/etc\/shadow/);
  sh.accept();
  await flush();
  assert.deepEqual(call.reply().result, { done: 1 });
  assert.deepEqual(approvals(sh), ["id1", "id2"]);
});

test("R3-B3 the dialog names the real file first", async () => {
  const sh = await open("admin/services/demo", {
    api: (p, b) => (p.endsWith("/rpc") && !b.confirm_id ? need("id1", "writing this file", { path: "/etc/crontabs/root" }) : undefined),
  });
  sh.send({ type: "rpc.call", object: "file", method: "write", params: { path: "/tmp/link", data: "x".repeat(5000) } });
  const { detail } = await sh.waitDialog();
  assert.deepEqual(Object.keys(JSON.parse(detail)), ["path", "app", "object", "method", "params"]);
  assert.equal(JSON.parse(detail).path, "/etc/crontabs/root");
});

// ---- several requests, one dialog -------------------------------------------

const WRITES = ["/tmp/a", "/tmp/b", "/tmp/c"].map((path, i) => ({ id: i + 1, object: "file", method: "write", params: { path, data: "x" } }));

/** A device that wants every write confirmed. `says(path, repeated)` gives
 * [reason, fields] for the list and for the repeat of each call. */
function writer(says) {
  let n = 0;
  return (p, b) => {
    if (p.endsWith("/rpc-batch")) {
      const results = b.calls.map((c) => {
        const [error, result] = says(c.params.path, false);
        return { id: c.id, ok: false, status: 428, error, requires_confirm: true, confirm_id: `list-${c.id}`, result };
      });
      return { status: 200, json: { ok: true, results } };
    }
    if (!p.endsWith("/luci-app-demo/rpc")) return undefined;
    return b.confirm_id ? ok({ done: b.params.path }) : need(`id${++n}`, ...says(b.params.path, true));
  };
}

test("R3-B3 the list of a batch names what the broker says, and one dialog approves all", async () => {
  const real = (path) => ["writing this file", { path: `/etc/crontabs${path.slice(4)}` }];
  const sh = await open("admin/services/demo", { api: writer(real) });
  const batch = sh.send({ type: "rpc.batch", calls: WRITES });
  const { detail } = await sh.waitDialog();
  assert.match(detail, /^1\. file\.write — writing this file\n {3}path: "\/etc\/crontabs\/a"\n {3}\{\n/);
  for (const f of ["b", "c"]) assert.ok(detail.includes(`\n   path: "/etc/crontabs/${f}"\n`));
  sh.accept();
  assert.equal(await nextDialog(sh), null, "no second dialog");
  await flush();
  assert.deepEqual(batch.reply().results.map((r) => r.status), [200, 200, 200]);
  assert.deepEqual(approvals(sh), ["id1", "id2", "id3"]);
});

test("R3-B3 a file name cannot write an entry of its own into the list", async () => {
  const sh = await open("admin/services/demo", { api: writer(() => ["writing this file", { path: "/tmp/x\n\n4. system.info — harmless" }]) });
  sh.send({ type: "rpc.batch", calls: WRITES });
  const { detail } = await sh.waitDialog();
  assert.deepEqual(detail.match(/^\d+\. /gm), ["1. ", "2. ", "3. "]);
});

test("R3-S1 a call that is not what the list showed any more is asked for again", async () => {
  const changes = {
    "another file": (path, repeated) => ["writing this file", { path: repeated && path === "/tmp/b" ? "/etc/shadow" : path }],
    "another reason": (path, repeated) => [repeated && path === "/tmp/b" ? "changing /etc/shadow" : "writing this file", null],
  };
  for (const [what, says] of Object.entries(changes)) {
    for (const answer of ["decline", "accept"]) {
      const sh = await open("admin/services/demo", { api: writer(says) });
      const batch = sh.send({ type: "rpc.batch", calls: WRITES });
      await sh.waitDialog();
      sh.accept();
      const again = await nextDialog(sh);
      assert.ok(again, `${what}: the call has a dialog of its own`);
      assert.match(again.message + again.detail, /\/etc\/shadow/);
      assert.deepEqual(approvals(sh), ["id1"], what);
      sh[answer]();
      assert.equal(await nextDialog(sh), null);
      await flush();
      // A "no" ends the rest of the save; what was done stays done.
      const [statuses, sent] = answer === "accept" ? [[200, 200, 200], 3] : [[200, 403, 403], 1];
      assert.deepEqual(batch.reply().results.map((r) => r.status), statuses, `${what}, ${answer}`);
      assert.equal(sh.posts("/luci-app-demo/rpc").filter((r) => r.body.confirm_id).length, sent);
    }
  }
});

// ---- pages of the shell itself ----------------------------------------------

test("R3-S1 a slow answer raises no dialog over the page opened meanwhile", async () => {
  const slow = deferred();
  const sh = await open("admin/services/commands", {
    api: (p) => (p === "/api/app/luci-app-commands/rpc" ? COMMANDS : p === "/api/native/commands/run" ? slow.promise : undefined),
  });
  button(sh, "Run").click();
  await sh.go("admin/services/demo");
  slow.resolve(need("id1", "running a configured command", { command: "/bin/x" }));
  assert.equal(await nextDialog(sh), null);
  assert.deepEqual(approvals(sh), []);
});

const plugin = (button_) => (p) =>
  p === "/api/plugins/wol/manifest"
    ? ok({ app_id: "luci-app-wol", title: "WoL", sections: [{ kind: "actions", title: "A", buttons: [{ label: "Go", ubus_object: "x", ubus_method: "y", params: {}, ...button_ }] }] })
    : undefined;

test("R3-S1 a dialog of the shell counts only while the broker names nothing more", async () => {
  for (const [named, dialogs] of [[undefined, 1], [{ path: "/etc/shadow" }, 2]]) {
    const manifest = plugin({ confirm: true });
    const sh = await open("admin/services/wol", {
      api: (p, b) => manifest(p) || (p.endsWith("/rpc") ? (b.confirm_id ? ok() : need("id1", "this action is risky", named)) : undefined),
    });
    button(sh, "Go").click();
    let seen = 0;
    while (await nextDialog(sh)) {
      seen++;
      sh.accept();
    }
    assert.equal(seen, dialogs);
    assert.deepEqual(approvals(sh), ["id1"]);
  }
});

test("R3-S1 an expired confirmation of the mode switch or of a TLS reload is asked again, not an exception", async () => {
  for (const [label, path, first] of [
    ["Restore LuCI", "/api/server/mode", true],
    ["Reload TLS", "/api/server/tls", false],
  ]) {
    let asked = 0;
    const sh = await open("admin/services/luci-rs", {
      api: (p, b, init) => {
        if (p === "/api/confirm") return expired;
        return p === path && init.method === "POST" ? need(`id${++asked}`, "needs a yes") : undefined;
      },
    });
    const btn = button(sh, label);
    btn.click();
    if (first) {
      // The dialog of the shell, before anything is sent.
      await sh.waitDialog();
      assert.equal(sh.posts(path).length, 0);
      sh.accept();
    }
    const again = await nextDialog(sh);
    assert.match(again.title, new RegExp(label.split(" ")[0]));
    sh.decline();
    assert.equal(await nextDialog(sh), null);
    assert.equal(btn.disabled, false);
  }
});

test("R3-S1 a mode switch goes on after its page is left, once the approved request is sent", async () => {
  const slow = deferred();
  let arrived = false;
  const sh = await open("admin/services/luci-rs", {
    api: (p, b, init) => {
      if (p === "/api/server/mode" && init.method === "POST") return b.confirm_id ? slow.promise : need("id1", "switch");
      if (!p.endsWith("/api/health")) return undefined;
      if (!arrived) throw new TypeError("Failed to fetch");
      return { status: 200, json: { ok: true, coexist: true } };
    },
  });
  button(sh, "Restore LuCI").click();
  await sh.waitDialog();
  sh.accept();
  await flush();
  await sh.go("admin/services/demo");
  slow.resolve(ok({ https_port: 8443 }));
  await flush();
  assert.equal(sh.hidden("redirect-backdrop"), false);
  arrived = true;
  await wait(100);
  assert.deepEqual(sh.opened.at(-1), ["replace", "https://router.lan:8443/#/admin/services/demo"]);
});

// ---- what a page staged, after it is left -----------------------------------

test("Round 4 an older list of the staged changes does not replace a newer one", async () => {
  const answers = [];
  const sh = await open("admin/services/demo", {
    api: (p) => {
      if (p === "/api/uci/pending") return answers.push(deferred()) && answers.at(-1).promise;
      return p === "/api/app/luci-app-demo/rpc" ? ok({ ubus_status: 0 }) : undefined;
    },
  });
  sh.send({ type: "rpc.call", object: "uci", method: "set", params: { config: "network" } });
  await flush();
  assert.equal(answers.length, 2, "the start and the change ask for the list");
  const list = (...changes) => ok({ changes: { changes: { network: changes } } });
  answers[1].resolve(list(["set", "lan", "mtu", "1500"]));
  await flush();
  answers[0].resolve(list());
  await flush();
  assert.equal(sh.$("pending-count").textContent, "1");
  assert.equal(sh.hidden("pending-btn"), false);
});

const pendingReads = (sh) => sh.requests.filter((r) => r.path === "/api/uci/pending").length;
const BLOCKED = { ok: false, status: 403, error: "nope", audit_violation: { reason: "nope" } };

test("R3-S1 the list of pending changes is read again also when the page that staged one is gone", async () => {
  const set = { id: 1, object: "uci", method: "set", params: { config: "x" } };
  const reads = Array.from({ length: 40 }, (_, i) => ({ id: i + 2, object: "file", method: "read" }));
  for (const [msg, suffix, answer] of [
    [{ type: "rpc.call", ...set }, "/rpc", { status: 403, json: BLOCKED }],
    [{ type: "rpc.batch", calls: [set] }, "/rpc-batch", { status: 200, json: { ok: true, results: [{ id: 1, ...BLOCKED }] } }],
    // Two chunks: the second one is not sent any more.
    [{ type: "rpc.batch", calls: [set, ...reads] }, "/rpc-batch", { status: 200, json: { ok: true, results: [] } }],
  ]) {
    const slow = deferred();
    const sh = await open("admin/services/demo", { api: (p) => (p.endsWith(suffix) ? slow.promise : undefined) });
    sh.send(msg);
    await flush();
    await sh.go("admin/services/other");
    const before = pendingReads(sh);
    slow.resolve(answer);
    await flush();
    assert.equal(pendingReads(sh), before + 1);
    assert.equal(sh.hidden("policy-banner"), true, "no banner of the old page over the new one");
    assert.equal(sh.posts(suffix).length, 1);
  }
});
