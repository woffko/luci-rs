"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");
const { defaultApi, flush, need, startShell } = require("./lib/shell-vm");
const { ROOT } = require("./lib/source");
const { hash, testCatalog } = require("../../tools/i18n/test-catalog");

const i18n = testCatalog(path.join(ROOT, "openwrt/luci-rs/po/ru/luci-rs.po"));
const lang = "ru";
const ok = result => ({ status: 200, json: { ok: true, result } });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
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

test("Round 4 (S5) what is no text is not looked up as one", () => {
  const context = vm.createContext({ TextEncoder });
  vm.runInContext(fs.readFileSync(path.join(ROOT, "frontend/common/i18n.js"), "utf8"), context);
  const { _, setCatalog } = context.LuciI18n;
  const names = ["undefined", "null", "7", "[object Object]"];
  setCatalog("de", Object.fromEntries([...names, "Mode"].map((id) => [hash(id), "wrong"])));
  const node = {};
  for (const value of [undefined, null, 7, node, ""]) assert.equal(_(value), value);
  assert.equal(_("Mode"), "wrong");
});

// Each answer of the gateway in turn; the last one is repeated.
function applyLanguage(answers, options = {}) {
  let asked = 0;
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api(p) {
      if (p === "/api/bootstrap") return bootstrap();
      if (p === "/api/uci/apply") return ok({ applied: true, rollback: false, configs: ["luci"], language_staged: true, ...options });
      if (p === "/api/ui/language") {
        const [lang, setting] = answers[Math.min(asked++, answers.length - 1)];
        return { status: 200, json: { ok: true, lang, setting } };
      }
    },
  });
  return { sh, asked: () => asked };
}

for (const [name, answers, asked, reloads] of [
  ["another language", [["de", "de"]], 1, true],
  ["another setting for the same language", [["ru", "auto"]], 1, false],
  ["the answer from before the change", [["ru", "ru"], ["de", "de"]], 2, true],
  ["a setting that cannot be read", [["en", null]], 3, false],
  ["a setting that is read late", [["ru", null], ["ru", null], ["de", "de"]], 3, true],
]) {
  test("after an apply the shell reloads for " + name + ": " + reloads, async () => {
    const t = applyLanguage(answers);
    await flush();
    t.sh.send({ type: "uci.apply", rollback: false });
    await flush();
    for (let i = 1; i < asked; i++) await wait(90);
    assert.equal(t.asked(), asked);
    assert.deepEqual(t.sh.opened, reloads ? [["reload"]] : []);
    assert.equal(t.sh.hidden("policy-banner"), true);
  });
}

test("a changed language does not reload another page that was opened meanwhile", async () => {
  const t = applyLanguage([["ru", "ru"], ["de", "de"]]);
  await flush();
  t.sh.send({ type: "uci.apply", rollback: false });
  await flush();
  await t.sh.go("admin/services/other");
  await wait(90);
  assert.deepEqual(t.sh.opened, []);
  assert.equal(t.sh.hidden("policy-banner"), false);
  assert.equal(t.sh.$("policy-banner").textContent, i18n[hash("The language was changed. Reload this browser tab to see it.")]);
});

test("a replaced session is recognised in a batch in every language", async () => {
  let refused = false;
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api(p) {
      if (p === "/api/bootstrap") return bootstrap();
      if (refused && p === "/api/auth/session") return { status: 401, json: { ok: false, error: "session expired or invalid" } };
      if (p.endsWith("/rpc-batch")) return { status: 403, json: { ok: false, error: "invalid CSRF token" } };
    },
  });
  await flush();
  // The page has just been loaded again for this reason: now the form comes.
  sh.session.setItem("luci-rs:loaded-again", String(Date.now()));
  refused = true;
  const asked = () => sh.requests.filter((r) => r.path === "/api/uci/pending").length;
  const before = asked();
  sh.send({ type: "rpc.batch", calls: [{ id: 1, object: "uci", method: "set", params: {} }] });
  await flush();
  assert.equal(sh.hidden("login-view"), false);
  assert.equal(asked(), before);
});

test("the search without an answer treats the Turkish letters as one", async () => {
  const sh = startShell({
    href: "https://router.lan/#/admin/services/demo",
    api(p) {
      if (p === "/api/bootstrap") {
        const boot = defaultApi(p).json.result;
        boot.i18n = { [hash("Demo")]: "Yay\u0131l\u0131m \u0130statistikleri" };
        return ok({ ...boot, lang: "tr", language_setting: "tr" });
      }
      if (p.startsWith("/api/search")) return { status: 502, json: { ok: false } };
    },
  });
  await flush();
  for (const query of ["yay\u0131l\u0131m istatistik", "YAYILIM \u0130STAT\u0130ST\u0130K", "Yayilim ISTATISTIK"]) {
    sh.$("cmdk-input").value = query;
    await sh.$("cmdk-input").dispatch("input");
    await wait(30);
    assert.match(sh.$("cmdk-results").textContent, /\u0130statistikleri/, query);
    sh.$("cmdk-input").value = "";
    await sh.$("cmdk-input").dispatch("input");
    await wait(30);
  }
});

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
