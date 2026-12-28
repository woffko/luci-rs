"use strict";
/* No browser: that the shell runs in the stand-in window of lib/shell-vm.js. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { flush, need, startShell } = require("./lib/shell-vm");

const DEMO = "https://router.lan/#/admin/services/demo";

test("the shell opens the page of its address and answers it", async () => {
  const sh = startShell({ href: DEMO });
  await flush();
  assert.equal(sh.hidden("app-shell"), false);
  assert.equal(sh.frameApp(), "luci-app-demo");
  assert.equal(sh.frameParams().get("view"), "demo");
  const ready = sh.send({ type: "sandbox.ready" });
  const menu = sh.send({ type: "menu.get" });
  await flush();
  assert.deepEqual(ready.reply().i18n, { deadbeef: "x" });
  assert.ok(menu.reply().menu.children.admin.children.services.children.demo);
});

test("without a session there is the log-in form and no page", async () => {
  const sh = startShell({ href: DEMO, api: (p) => (p === "/api/auth/session" ? { status: 401, json: { ok: false } } : undefined) });
  await flush();
  assert.equal(sh.hidden("login-view"), false);
  assert.equal(sh.frameApp(), null);
});

test("a call that needs a confirmation is sent again with it", async () => {
  const sh = startShell({
    href: DEMO,
    api: (p, b) => (p.endsWith("/rpc") && !b.confirm_id ? need("id1", "writing this file", { path: "/etc/x" }) : undefined),
  });
  await flush();
  const call = sh.send({ type: "rpc.call", object: "file", method: "write", params: { path: "/tmp/x" } });
  const dialog = await sh.waitDialog();
  assert.equal(dialog.message, "writing this file");
  assert.match(dialog.detail, /"\/etc\/x"/);
  sh.accept();
  await flush();
  assert.equal(call.reply().ok, true);
  assert.deepEqual(sh.posts("/rpc").map((r) => r.body.confirm_id), [null, "id1"]);
});
