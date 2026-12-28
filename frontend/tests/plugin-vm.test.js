"use strict";
/* No browser: a plugin with pages of its own. The shell tells its page the
 * theme and the token, and asks the operator two questions for it. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { deferred, flush, startShell } = require("./lib/shell-vm");

const ORIGIN = "https://router.lan";
const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const fail = (status, error) => ({ status, json: { ok: false, status, error } });
const MANIFEST = ok({ id: "native-console", title: "Console", app_id: "native-console", has_ws: true, has_static_ui: true });
const PASSWORD = { type: "luci-rs:plugin:step-up-required", profile: "admin" };
const CONFIRM = { type: "luci-rs:plugin:confirm-required", profile: "admin", confirm_id: "c1" };
const CANCELLED = { type: "luci-rs:plugin:cancelled", profile: "admin" };

async function open(api = () => undefined) {
  const sh = startShell({
    href: `${ORIGIN}/#/admin/services/console`,
    api: (p, b) => api(p, b) || (p === "/api/plugins/native-console/manifest" ? MANIFEST : undefined),
  });
  await flush();
  const [frame] = sh.$("stage").all((e) => e.tagName === "IFRAME" && e.id !== "sandbox-frame");
  assert.ok(frame, "the page of the plugin is mounted");
  const win = frame.contentWindow;
  return {
    sh,
    frame,
    win,
    say: (msg, origin = ORIGIN) => sh.post(msg, [], win, origin),
    /** What the shell has said since the last call. */
    heard: () => win.received.splice(0),
  };
}
/** Types into the field of the dialog and presses Enter. */
async function enter(sh, password) {
  assert.ok(await sh.waitDialog(), "the password is asked for");
  assert.equal(sh.hidden("confirm-password-row"), false);
  assert.equal(sh.$("confirm-password").value, "", "the field starts empty");
  sh.$("confirm-password").value = password;
  sh.$("confirm-password").onkeydown({ key: "Enter" });
  assert.equal(sh.$("confirm-password").value, "", "the password does not stay in the document");
  await flush();
}

test("a plugin with pages fills the view and learns the theme and the token", async () => {
  const { sh, frame, win, heard } = await open();
  assert.equal(frame.src, "/app/native-console/index.html?mode=luci-rs");
  assert.equal(frame.getAttribute("sandbox"), "allow-scripts allow-same-origin");
  assert.ok(sh.hidden("overview-host") && sh.hidden("sandbox-frame"));
  assert.deepEqual(heard(), [], "nothing is said to a page that is not there yet");
  await frame.dispatch("load");
  assert.deepEqual(heard(), [
    { type: "luci-rs:theme", mode: "auto", surface: "neutral" },
    { type: "luci-rs:csrf", csrf: "c".repeat(64) },
  ]);
  assert.deepEqual([...new Set(win.origins)], [ORIGIN]);
  await sh.go("admin/services/demo");
  assert.equal(frame.parentNode, null, "the page ends with its view");
  await frame.dispatch("load");
  assert.deepEqual(heard(), []);
});

test("the password is asked for in the shell until it is right", async () => {
  const { sh, say, heard } = await open((p, b) =>
    p === "/api/auth/verify" ? (b.password === "right" ? ok({ verified: true }) : fail(401, "invalid password")) : undefined
  );
  say(PASSWORD);
  await enter(sh, "wrong");
  assert.equal(sh.hidden("app-shell"), false, "a wrong password does not end the session");
  assert.deepEqual(heard(), []);
  assert.match((await sh.waitDialog()).message, /wrong/);
  await enter(sh, "right");
  assert.deepEqual(heard(), [{ type: "luci-rs:plugin:step-up-verified", profile: "admin" }]);
  assert.deepEqual(sh.posts("/api/auth/verify").map((r) => r.body), [{ password: "wrong" }, { password: "right" }]);

  // An empty field is no answer, "Cancel" is one.
  say(PASSWORD);
  await sh.waitDialog();
  sh.accept();
  assert.ok(sh.dialog());
  sh.$("confirm-password").value = "right";
  sh.decline();
  await flush();
  assert.deepEqual(heard(), [CANCELLED]);
  assert.equal(sh.$("confirm-password").value, "");
  assert.equal(sh.posts("/api/auth/verify").length, 2);
});

test("a verification that is not possible ends the question", async () => {
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? fail(429, "too many verification attempts") : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.deepEqual(heard(), [CANCELLED]);
  assert.match(sh.$("policy-banner").textContent, /too many verification attempts/);
});

test("a session that ended is noticed at the password", async () => {
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? fail(401, "session expired") : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.equal(sh.hidden("login-view"), false);
  assert.deepEqual(heard(), [], "its page is gone");
});

test("a confirmation is approved by the operator only", async () => {
  const { sh, say, heard } = await open();
  say(CONFIRM);
  const dialog = await sh.waitDialog();
  assert.deepEqual(JSON.parse(dialog.detail), { plugin: "Console", profile: "admin" });
  assert.ok(sh.hidden("confirm-password-row") && !sh.hidden("confirm-detail"));
  assert.equal(sh.posts("/api/confirm").length, 0);
  sh.accept();
  await flush();
  assert.deepEqual(sh.posts("/api/confirm").map((r) => r.body), [{ confirm_id: "c1" }]);
  assert.deepEqual(heard(), [{ type: "luci-rs:plugin:confirmed", profile: "admin", confirm_id: "c1" }]);

  say(CONFIRM);
  await sh.waitDialog();
  sh.decline();
  await flush();
  assert.equal(sh.posts("/api/confirm").length, 1);
  assert.deepEqual(heard(), [CANCELLED]);
});

test("a confirmation that has expired is no confirmation", async () => {
  const { sh, say, heard } = await open((p) => (p === "/api/confirm" ? fail(404, "confirmation not found or expired") : undefined));
  say(CONFIRM);
  await sh.waitDialog();
  sh.accept();
  await flush();
  assert.deepEqual(heard(), [CANCELLED]);
  assert.match(sh.$("policy-banner").textContent, /expired/);
});

test("there is one question at a time, and none for others", async () => {
  const { sh, say, heard } = await open();
  // Not the page, not its origin, not a question.
  sh.post(PASSWORD, [], {}, ORIGIN);
  say(PASSWORD, "null");
  say(PASSWORD, "https://192.0.2.1");
  say({ type: "luci-rs:plugin:other" });
  say({ type: "constructor" });
  say(null);
  say({ ...CONFIRM, confirm_id: 7 });
  await flush();
  assert.equal(sh.dialog(), null);
  assert.deepEqual(heard(), [CANCELLED], "only the question without an id has an answer");

  say(CONFIRM);
  say({ ...PASSWORD, profile: "view" });
  await flush();
  assert.deepEqual(heard(), [{ ...CANCELLED, profile: "view" }]);
  await sh.waitDialog();
  sh.accept();
  await flush();
  assert.equal(heard()[0].type, "luci-rs:plugin:confirmed");
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(sh.dialog(), null, "the second question was not kept");
});

test("leaving the page takes its question along", async () => {
  const held = deferred();
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? held.promise : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  await sh.go("admin/services/demo");
  held.resolve(ok({ verified: true }));
  await flush();
  assert.deepEqual(heard(), []);

  const next = await open();
  next.say(CONFIRM);
  await next.sh.waitDialog();
  await next.sh.go("admin/services/demo");
  assert.equal(next.sh.dialog(), null);
  assert.equal(next.sh.posts("/api/confirm").length, 0);
});
