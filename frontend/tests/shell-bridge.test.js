"use strict";
/* No browser: what the shell does for a page without asking the device. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { MENU, defaultApi, deferred, flush, need, startShell } = require("./lib/shell-vm");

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

// ---- links to other hosts ---------------------------------------------------

const PRIMARY = { coexist: false, live_coexist: false, live_https_port: 443, http_port: 80 };
const COEXIST = { coexist: true, live_coexist: true, live_https_port: 8443, http_port: 80 };

async function link(url, { mode = PRIMARY, href = DEMO } = {}) {
  const sh = startShell({ href, api: (p) => (p === "/api/server/mode" ? { status: 200, json: { ok: true, result: mode } } : undefined) });
  await flush();
  sh.send({ type: "nav.external", url });
  await flush();
  return sh.opened.filter((o) => o[0] === "open").map((o) => o[1]);
}

test("R3-S3 a port that only leads back to the shell is no outside address", async () => {
  assert.deepEqual(await link("http://router.lan/luci-static/x.html"), []);
  assert.deepEqual(await link("http://ROUTER.lan:80/"), []);
  assert.deepEqual(await link("http://router.lan:8080/", { mode: { ...PRIMARY, http_port: 8080 } }), []);
  assert.deepEqual(await link("https://router.lan/", { href: DEMO.replace("https:", "http:") }), []);
});

test("R3-S3 services on other ports, and stock LuCI next to luci-rs, still open", async () => {
  const shell = { mode: COEXIST, href: DEMO.replace("router.lan", "router.lan:8443") };
  for (const [url, options] of [
    ["http://router.lan:9091/"],
    // The preview of luci-app-ustreamer.
    ["http://user:pw@router.lan:8080/"],
    ["http://192.168.1.2/cgi-bin/luci"],
    ["http://router.lan/cgi-bin/luci", shell],
    ["https://router.lan/cgi-bin/luci", shell],
  ]) {
    assert.deepEqual(await link(url, options), [url]);
  }
});

// ---- text that is not what it looks like ------------------------------------

test("characters that hide or turn text are written out in the dialog and in the banner", async () => {
  const chars = [0x200b, 0x200f, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0xfeff];
  const nasty = String.fromCharCode(...chars);
  const shown = chars.map((c) => `\\u${c.toString(16).toUpperCase().padStart(4, "0")}`).join("");
  const sh = await demo({
    api: (p, b) => {
      if (!p.endsWith("/rpc")) return undefined;
      if (b.method === "write") return need("id1", `writing ${nasty}`, { path: `/etc/${nasty}txt` });
      return { status: 403, json: { ok: false, status: 403, error: "no", audit_violation: { reason: `no ${nasty}` } } };
    },
  });
  sh.send({ type: "rpc.call", object: "file", method: "write", params: { path: `/tmp/${nasty}` } });
  const { message, detail } = await sh.waitDialog();
  assert.equal(message, `writing ${shown}`);
  assert.ok(detail.includes(`"/etc/${shown}txt"`) && detail.includes(`"/tmp/${shown}"`), detail);
  sh.send({ type: "rpc.call", object: "a", method: "b", params: {} });
  await flush();
  assert.equal(sh.$("policy-banner").textContent, `Capability Firewall blocked luci-app-demo: no ${shown}`);
});

// ---- search -----------------------------------------------------------------

test("the empty search field offers the Web Server page only to who has it", async () => {
  const [services] = MENU;
  const without = [{ ...services, children: services.children.filter((c) => c.route !== "admin/services/luci-rs") }];
  for (const [menu, offered] of [
    [MENU, true],
    [without, false],
  ]) {
    const boot = defaultApi("/api/bootstrap").json.result;
    const sh = await demo({ api: (p) => (p === "/api/bootstrap" ? { status: 200, json: { ok: true, result: { ...boot, menu } } } : undefined) });
    await sh.$("cmdk-open").click();
    await flush();
    const text = sh.$("cmdk-results").textContent;
    assert.match(text, /Appearance & Color Accent/);
    assert.equal(/Web Server & Port 443/.test(text), offered);
  }
});

// ---- commands and downloads ---------------------------------------------------

test("a page that runs many commands at once gets an answer to each", async () => {
  const running = [];
  const sh = await demo({
    api: (p) => {
      if (!p.endsWith("/exec")) return undefined;
      const answer = deferred();
      running.push(answer);
      return answer.promise;
    },
  });
  const done = { status: 200, json: { ok: true, status: 200, result: { code: 0, stdout: "", stderr: "" } } };
  const graphs = Array.from({ length: 14 }, (_, i) => sh.send({ type: "cgi.exec", command: "/usr/bin/rrdtool", args: [String(i)] }));
  await flush();
  // The broker runs eight at a time, and other pages want some of them.
  assert.equal(running.length, 6);
  running[0].resolve(done);
  // One that is refused gives its place back as well.
  running[1].resolve({ status: 503, json: { ok: false, status: 503, error: "too many commands are running" } });
  await flush();
  assert.equal(running.length, 8);

  // The commands of a page that was left do not hold up the next one, and
  // those that still waited do not run any more.
  await sh.go("admin/services/other");
  sh.send({ type: "cgi.exec", command: "/bin/next" });
  await flush();
  assert.equal(running.length, 9);
  for (const answer of running) answer.resolve(done);
  await flush();
  assert.equal(running.length, 9);
  assert.deepEqual([graphs[0].reply().ok, graphs[1].reply().status], [true, 503]);
});

test("a download that the device refuses is not silent", async () => {
  const refused = { status: 403, json: { ok: false, status: 403, error: "not a regular file" } };
  const sh = await demo({ api: (p) => (p.endsWith("/download-ticket") ? refused : undefined) });
  sh.send({ type: "cgi.download", path: "/dev/mtdblock3" });
  await flush();
  assert.match(sh.$("policy-banner").textContent, /\/dev\/mtdblock3 could not be downloaded: not a regular file/);
});
