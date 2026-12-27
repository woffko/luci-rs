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
