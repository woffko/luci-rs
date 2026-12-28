"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const { test } = require("node:test");
const { defaultApi, flush, need, startShell } = require("./lib/shell-vm");
const { ROOT } = require("./lib/source");
const { hash, testCatalog } = require("../../tools/i18n/test-catalog");

const i18n = testCatalog(path.join(ROOT, "openwrt/luci-rs/po/ru/luci-rs.po"));
const lang = "ru";
const ok = result => ({ status: 200, json: { ok: true, result } });
const bootstrap = () => ok({ ...defaultApi("/api/bootstrap").json.result, lang, i18n, language_setting: lang });

test("broker text is translated only for display and the confirmation details stay literal", async () => {
  const reason = "this privileged action requires confirmation in the main shell";
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api(p) {
      if (p === "/api/bootstrap") return bootstrap();
      if (p.endsWith("/rpc")) return need("test", reason, { command: "Username", path: "/tmp/Username" });
    },
  });
  await flush();
  sh.send({ type: "rpc.call", object: "file", method: "write", params: { path: "/tmp/Username" } });
  const dialog = await sh.waitDialog();
  assert.equal(dialog.message, i18n[hash(reason)]);
  assert.notEqual(dialog.message, reason);
  assert.match(dialog.detail, /\/tmp\/Username/);
  sh.decline();
  await flush();
  assert.equal(sh.posts("/api/confirm").length, 0);
});

for (const setting of ["de", "ru"]) {
  test("apply without rollback compares the committed language with the previous one: " + setting, async () => {
    const sh = startShell({
      href: "https://router.lan/#/admin/services/demo",
      api(p) {
        if (p === "/api/bootstrap") return bootstrap();
        if (p === "/api/uci/apply") return ok({ applied: true, rollback: false, configs: ["luci"], language_staged: true });
        if (p === "/api/ui/language") return { status: 200, json: { ok: true, lang: setting, setting } };
      },
    });
    await flush();
    sh.send({ type: "uci.apply", rollback: false });
    await flush();
    assert.equal(sh.requests.filter(r => r.path === "/api/ui/language").length, 1);
    assert.deepEqual(sh.opened, setting === lang ? [] : [["reload"]]);
  });
}

test("successful bridge replies never acquire a translated fallback error", async () => {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api(p) {
      if (p === "/api/bootstrap") return bootstrap();
      if (p === "/api/uci/apply") return ok({ applied: false });
    },
  });
  await flush();
  for (const msg of [
    { type: "rpc.call", object: "uci", method: "get", params: {} },
    { type: "cgi.exec", command: "true" },
    { type: "uci.apply", rollback: true },
    { type: "uci.revert" },
  ]) {
    const sent = sh.send(msg);
    await flush();
    assert.equal(sent.reply().ok, true, msg.type);
    assert.equal(sent.reply().error, undefined, msg.type);
  }
});
