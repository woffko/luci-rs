"use strict";
/* No browser: the texts taken from the Rust sources, the syntax of every
 * script, and the parts of the mock the other tests rely on. */
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const source = require("./lib/source");
const { reply, startGateway } = require("./lib/gateway");

const FRONTEND = path.join(source.ROOT, "frontend");

test("every script of the frontend parses", () => {
  for (const dir of ["shell", "sandbox"]) {
    for (const f of fs.readdirSync(path.join(FRONTEND, dir)).filter((n) => n.endsWith(".js"))) {
      // One file per call: node ignores all but the first.
      execFileSync(process.execPath, ["--check", path.join(FRONTEND, dir, f)]);
    }
  }
});

test("the served documents and policies are found in the gateway's sources", () => {
  const shell = source.shellCsp("192.0.2.1");
  assert.match(shell, /connect-src 'self' https:\/\/192\.0\.2\.1:443 https:\/\/192\.0\.2\.1:8443;/);
  assert.match(shell, /frame-ancestors 'none'/);
  const frame = source.sandboxCsp("luci-app-firewall", { host: "192.0.2.1" });
  assert.match(frame, /^sandbox allow-scripts/);
  assert.doesNotMatch(frame, /allow-same-origin|\{/);
  assert.match(frame, /connect-src 'none'/);
  // WebKit does not take 'self' for the router there.
  const own = source.sandboxCsp("luci-app-adblock", { host: "192.0.2.1", port: 8443, scheme: "https" });
  for (const kind of ["script", "style", "img", "font", "frame"]) assert.ok(own.includes(`${kind}-src 'self' https://192.0.2.1:8443`), kind);
  const html = source.sandboxHtml({ app: 'a"<b>', route: "r", view: "v", nonce: "n", hasLuciBase: false });
  assert.match(html, /data-app="a&quot;&lt;b&gt;"/);
  assert.doesNotMatch(html, /\/sandbox\/luci\.js/);
  assert.match(source.navStub().html, /sandbox\/nav\.js/);
  assert.match(source.staticDocumentCsp("image/svg+xml", "resources/a.svg"), /^sandbox;/);
  assert.match(source.staticDocumentCsp("text/html; charset=utf-8", "resources/a.html"), /connect-src 'none'/);
  assert.match(source.staticDocumentCsp("text/html; charset=utf-8", "resources/view/adblock/map.html"), /unpkg\.com/);
  assert.equal(source.staticDocumentCsp("text/css", "resources/a.css"), null);
  // Every file that index.html loads is in the asset table.
  const index = fs.readFileSync(path.join(FRONTEND, "shell/index.html"), "utf8");
  const assets = source.embeddedAssets();
  for (const [, name] of index.matchAll(/(?:src|href)="\/assets\/([^"?]+)/g)) assert.ok(assets.has(name), name);
});

test("the mock guards state-changing routes like the gateway", async () => {
  const gw = await startGateway();
  try {
    const s = gw.openSession();
    const post = (headers) =>
      fetch(`${gw.url}/api/app/x/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify({ object: "a", method: "b", params: {} }),
      }).then((r) => r.status);
    const cookie = `luci_rs_sid=${s.cookie}`;
    assert.equal(await post({}), 401);
    assert.equal(await post({ cookie }), 401);
    assert.equal(await post({ cookie, "x-csrf-token": "0" }), 403);
    assert.equal(await post({ cookie, "x-csrf-token": s.csrf, origin: "null" }), 403);
    gw.rpc("a", "b", { fine: true });
    assert.equal(await post({ cookie, "x-csrf-token": s.csrf, origin: gw.url }), 200);
  } finally {
    await gw.close();
  }
});

test("a confirmation of the mock belongs to one request and works once", async () => {
  const gw = await startGateway();
  try {
    const s = gw.openSession();
    const post = async (url, body) => {
      const r = await fetch(gw.url + url, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: `luci_rs_sid=${s.cookie}`, "x-csrf-token": s.csrf, origin: gw.url },
        body: JSON.stringify(body),
      });
      return { status: r.status, ...(await r.json()) };
    };
    gw.confirm("file.write", { detail: { path: "/etc/real" } }).rpc("file", "write", () => reply.ok({}));
    const call = (path_, confirm_id) => post("/api/app/x/rpc", { object: "file", method: "write", params: { path: path_ }, confirm_id });
    const asked = await call("/a");
    assert.equal(asked.status, 428);
    assert.deepEqual(asked.result, { path: "/etc/real" });
    assert.equal((await call("/a", asked.confirm_id)).status, 428, "not approved yet");
    const again = await call("/a");
    assert.equal((await post("/api/confirm", { confirm_id: again.confirm_id })).ok, true);
    assert.equal((await call("/b", again.confirm_id)).status, 403, "another request");
    const third = await call("/a");
    await post("/api/confirm", { confirm_id: third.confirm_id });
    assert.equal((await call("/a", third.confirm_id)).status, 200);
    assert.equal((await call("/a", third.confirm_id)).status, 428, "used up");
    assert.equal((await post("/api/confirm", { confirm_id: third.confirm_id })).status, 404);
  } finally {
    await gw.close();
  }
});
