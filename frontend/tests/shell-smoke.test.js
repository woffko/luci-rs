"use strict";
const { PHONE, assert, browserTest, reply } = require("./lib/harness");

browserTest("log-in opens the Dashboard", async (h) => {
  await h.openLogin();
  await h.login();
  const frame = await h.current();
  assert.equal(await h.page.textContent("#breadcrumb"), "Dashboard›Overview");
  assert.equal(await h.page.textContent("#user-label"), "root");
  assert.equal(await frame.getAttribute("[data-test-view]", "data-test-view"), "status/index");

  const url = new URL(frame.url());
  assert.equal(url.pathname, "/sandbox/app/luci-mod-status-index");
  assert.match(url.searchParams.get("nonce"), /^[0-9a-f]{64}$/);
  // The password goes to the log-in only, and nothing asks twice.
  assert.equal(h.gw.calls("POST /api/auth/login").length, 1);
  assert.equal(h.gw.calls("GET /api/bootstrap").length, 1);
  assert.equal(h.gw.requests.filter((r) => r.body.includes(h.gw.state.password)).length, 1);
});

browserTest("a wrong password keeps the log-in form", async (h) => {
  await h.openLogin();
  await h.page.fill("#login-pass", "wrong");
  await h.page.click("#login-submit");
  await h.until(() => h.visible("#login-error"), "the error is shown");
  assert.equal(await h.page.textContent("#login-error"), "invalid username or password");
  assert.equal(await h.visible("#app-shell"), false);
  assert.equal(await h.page.isEnabled("#login-submit"), true);
});

const WRITER = `'use strict';
'require view';
'require rpc';
var write = rpc.declare({ object: 'file', method: 'write', params: [ 'path', 'data' ] });
return view.extend({
  render: function () {
    var out = E('p', { 'id': 'out' }, '');
    return E('div', {}, [
      E('button', { 'id': 'go', 'click': function () {
        write('/etc/crontabs/root', 'x').then(
          function (r) { out.textContent = 'done ' + JSON.stringify(r); },
          function (e) { out.textContent = 'failed ' + e.message; });
      } }, 'write'),
      out
    ]);
  }
});
`;

browserTest("a call that needs a confirmation runs once, after the operator accepted it", async (h) => {
  h.gw.view("system/flash", WRITER);
  h.gw.confirm("file.write").rpc("file", "write", () => ({ written: 1 }));
  const frame = await h.start("admin/system/flash");
  await frame.click("#go");

  const dialog = await h.dialog();
  assert.equal(dialog.title, "Confirm luci-mod-system-flash action");
  assert.equal(dialog.message, "this privileged action requires confirmation in the main shell");
  assert.match(dialog.detail, /"path": "\/etc\/crontabs\/root"/);
  assert.equal(h.gw.calls("/api/confirm").length, 0, "nothing is approved before the click");
  await dialog.accept();

  await h.until(async () => (await frame.textContent("#out")) !== "", "the page got its answer");
  assert.equal(await frame.textContent("#out"), 'done {"written":1}');
  const [first, second, ...more] = h.gw.rpcCalls("file", "write");
  const [approval] = h.gw.calls("POST /api/confirm");
  assert.equal(more.length, 0);
  assert.equal(first.confirmId, null);
  assert.equal(second.confirmId, approval.json.confirm_id);
  assert.deepEqual(first.params, second.params);
});

browserTest("a cancelled confirmation reaches the page as a refusal", async (h) => {
  h.gw.confirm("file.write").rpc("file", "write", () => reply.fail(500, "must not run"));
  const frame = await h.start("admin/system/flash");
  const answer = h.bridge(frame, { type: "rpc.call", object: "file", method: "write", params: { path: "/etc/rc.local", data: "" } });
  await (await h.dialog()).cancel();
  const { ok, status, error } = await answer;
  assert.deepEqual({ ok, status, error }, { ok: false, status: 403, error: "Cancelled by operator" });
  assert.equal(h.gw.rpcCalls("file", "write").length, 1);
  assert.equal(h.gw.calls("/api/confirm").length, 0);
});

browserTest("the classic menu opens a list on a phone", { viewport: PHONE, gateway: { theme: { menu: "classic" } } }, async (h) => {
  await h.start();
  const section = '.nav-section[data-section="admin/network"]';
  assert.equal(await h.visible(`${section} .nav-children`), false);
  await h.page.tap(`${section} .nav-group-btn`);
  assert.equal(await h.visible(`${section} .nav-children`), true);
  assert.equal(await h.page.getAttribute(`${section} .nav-group-btn`, "aria-expanded"), "true");

  // The list lies inside the window, below the whole bar and above the page.
  const list = await h.box(`${section} .nav-children`);
  const bar = await h.box("#nav-tree");
  assert.ok(list.left >= 0 && list.right <= PHONE.width && list.bottom <= PHONE.height, JSON.stringify(list));
  assert.ok(list.top >= bar.bottom, "the list does not cover the bar");
  assert.equal(await h.onTop(`${section} .nav-item`), true);

  await h.page.tap(`${section} .nav-item[data-route="admin/network/dhcp"]`);
  const frame = await h.until(async () => {
    const f = await h.current();
    return f && f.url().includes("luci-mod-network-dhcp") ? f : null;
  }, "the page of the entry opens");
  assert.equal(await frame.getAttribute("[data-test-view]", "data-test-view"), "network/dhcp");
  assert.equal(await h.visible(`${section} .nav-children`), false);
});
