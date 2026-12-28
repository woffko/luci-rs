"use strict";
/* What the operator sees when the device, the session or the open page goes
 * away in the middle of something. The rules behind it are tested without a
 * browser in shell-session, shell-confirm and shell-native. */
const { assert, browserTest, reply } = require("./lib/harness");

browserTest("a start without an answer shows the reason and goes on by itself", async (h) => {
  const s = h.gw.openSession();
  await h.context.addCookies([{ name: "luci_rs_sid", value: s.cookie, url: h.gw.url }]);
  const back = h.gw.on("GET /api/auth/session", () => reply.drop());
  await h.page.goto(`${h.gw.url}/#/admin/network/network`);
  await h.until(() => h.visible("#login-error"), "the reason is shown");
  assert.equal(await h.page.textContent("#login-error"), "The device did not answer. Trying again…");
  // Trying again does not take the focus away from somebody who types.
  await h.page.focus("#login-user");
  await h.gw.waitForCalls("GET /api/auth/session", 2);
  await h.page.waitForTimeout(100);
  assert.equal(await h.page.evaluate(() => document.activeElement.id), "login-user");
  back();
  await h.until(() => h.visible("#app-shell"), "the shell opens");
  assert.equal(await h.visible("#login-view"), false);
  assert.match((await h.current()).url(), /luci-mod-network-config/);
});

browserTest("R3-S6 a file that stalls does not hold its connection after the page is left", async (h) => {
  const frame = await h.start("admin/system/flash");
  h.gw.state.files["/tmp/slow"] = "x";
  let closed = false;
  h.gw.on("GET /api/download/:ticket", (r) => {
    r.res.on("close", () => {
      closed = true;
    });
    r.res.writeHead(200, { "content-type": "application/octet-stream" });
    r.res.write(Buffer.alloc(65536));
    return reply.taken();
  });
  h.bridge(frame, { type: "cgi.read", path: "/tmp/slow" }, { reply: false });
  await h.gw.waitForCalls("GET /api/download/*");
  await h.page.waitForTimeout(200);
  assert.equal(closed, false);
  await h.open("admin/network/network");
  await h.until(() => closed, "the transfer is ended");
});

browserTest("Round 4 a download that fails does not take the place of the shell", async (h) => {
  const frame = await h.start("admin/system/flash");
  h.gw.state.files["/tmp/backup.bin"] = "x";
  const gone = h.gw.on("GET /api/download/:ticket", () => reply.fail(404, "download ticket not found or expired"));
  await h.page.evaluate(() => (window.same = true));
  // The browser lists the failed one too, a moment after the answer.
  await Promise.all([
    h.page.waitForEvent("download"),
    h.bridge(frame, { type: "cgi.download", path: "/tmp/backup.bin" }, { reply: false }),
  ]);
  assert.equal(await h.page.evaluate(() => window.same), true, "the tab still shows the shell");
  gone();
  // The name is still the one that comes with the file.
  const [file] = await Promise.all([
    h.page.waitForEvent("download"),
    h.bridge(frame, { type: "cgi.download", path: "/tmp/backup.bin" }, { reply: false }),
  ]);
  assert.equal(file.suggestedFilename(), "backup.bin");
});

browserTest("R3-S6 a session that ends elsewhere brings up the log-in form, and nothing opens behind it", async (h) => {
  const frame = await h.start("admin/system/flash");
  h.gw.expireSessions();
  h.bridge(frame, { type: "cgi.exec", command: "/bin/ping" }, { reply: false });
  await h.until(() => h.visible("#login-view"), "the log-in form");
  assert.equal(await h.page.textContent("#login-error"), "Session expired. Please sign in again.");
  h.gw.clearLog();
  await h.page.evaluate(() => {
    window.location.hash = "#/admin/network/dhcp";
  });
  await h.page.waitForTimeout(300);
  assert.deepEqual(h.gw.calls("/sandbox/app/*"), []);
  await h.login();
  assert.match((await h.current()).url(), /luci-mod-network-dhcp/);
});

browserTest("a tab whose session was renewed in another tab goes on with the new one", async (h) => {
  const frame = await h.start("admin/system/flash");
  h.gw.rpc("a", "b", { fine: 1 });
  h.gw.expireSessions();
  const s = h.gw.openSession();
  await h.context.addCookies([{ name: "luci_rs_sid", value: s.cookie, url: h.gw.url }]);
  const loads = h.gw.calls("GET /").length;
  // As stock LuCI calls: several in one request.
  h.bridge(frame, { type: "rpc.batch", calls: [{ id: 1, object: "a", method: "b", params: {} }] }, { reply: false });
  await h.gw.waitForCalls("GET /", loads + 1);
  await h.until(() => h.visible("#app-shell"), "the shell is back");
  const again = await h.until(() => h.current(), "the page is back");
  assert.match(again.url(), /luci-mod-system-flash/);
  const answer = await h.bridge(again, { type: "rpc.call", object: "a", method: "b", params: {} });
  assert.deepEqual(answer.result, { fine: 1 });
  assert.equal(h.gw.calls("GET /").length, loads + 1);
});

browserTest("a failed log-out is not shown as done", async (h) => {
  await h.start("admin/network/network");
  const heal = h.gw.on("POST /api/auth/logout", () => reply.fail(503, "server busy"));
  await h.page.click("#logout-btn");
  await h.until(async () => /may still be open/.test((await h.banner()) || ""), "the operator is told");
  assert.equal(await h.visible("#login-view"), false);
  heal();
  await h.page.click("#logout-btn");
  await h.until(() => h.visible("#login-view"), "the log-in form");
  assert.equal(await h.visible("#login-error"), false);
  await h.page.reload();
  await h.until(() => h.visible("#login-view"), "the session is closed");
});

browserTest("R3-B3 one save has one dialog, and it names the real files", async (h) => {
  const written = [];
  h.gw.confirm("file.write", { detail: (c) => ({ path: c.params.path.replace("/tmp/link", "/etc/crontabs") }) });
  h.gw.rpc("file", "write", (c) => {
    written.push(c.params.path);
    return {};
  });
  const frame = await h.start("admin/system/flash");
  const calls = ["a", "b"].map((n, i) => ({ id: i + 1, object: "file", method: "write", params: { path: `/tmp/link/${n}`, data: "x" } }));
  const saved = h.bridge(frame, { type: "rpc.batch", calls }, { timeout: 15000 });
  const dialog = await h.dialog();
  for (const n of ["a", "b"]) assert.ok(dialog.detail.includes(`path: "/etc/crontabs/${n}"`), dialog.detail);
  await dialog.accept();
  assert.deepEqual((await saved).results.map((r) => r.ok), [true, true]);
  assert.deepEqual(written, ["/tmp/link/a", "/tmp/link/b"]);
  assert.equal(await h.noDialog(300), true);
});

browserTest("an apply whose answer was lost is confirmed all the same", async (h) => {
  h.allow(/Failed to fetch/);
  h.gw.state.pending = { network: [["set", "lan", "mtu", "1500"]] };
  await h.start("admin/network/network");
  // The device applied the changes and waits for the confirmation.
  h.gw.on("POST /api/uci/apply", () => {
    h.gw.state.pending = {};
    return reply.drop();
  });
  await h.page.click("#pending-btn");
  await h.page.click("#pending-apply:enabled");
  await h.until(async () => (await h.page.textContent("#pending-status")) === "Configuration changes applied.", "the apply is confirmed", 10000);
  assert.equal(h.gw.calls("POST /api/uci/confirm").length, 1);
});
