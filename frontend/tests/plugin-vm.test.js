"use strict";
/* No browser: a plugin with pages of its own. The shell tells its page the
 * theme and the token, and asks the operator two questions for it. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { deferred, flush, stalled, startShell } = require("./lib/shell-vm");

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
    api: (p, b, init) => api(p, b, init) || (p === "/api/plugins/native-console/manifest" ? MANIFEST : undefined),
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
    /** The page loads itself again. */
    async reload() {
      frame.contentDocument = { contentType: "text/html" };
      await frame.dispatch("load");
      await flush();
    },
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
  await flush();
}
const gone = (sh) => assert.equal(sh.$("confirm-password").value, "", "the password does not stay in the document");

test("a plugin with pages fills the view and learns the theme and the token", async () => {
  const { sh, frame, win, heard } = await open();
  assert.equal(frame.src, "/app/native-console/index.html?mode=luci-rs");
  assert.equal(frame.getAttribute("sandbox"), "allow-scripts allow-same-origin");
  assert.ok(sh.hidden("overview-host") && sh.hidden("sandbox-frame"));
  assert.deepEqual(heard(), [], "nothing is said to a page that is not there yet");
  await frame.dispatch("load");
  const [{ colors, ...theme }, ...rest] = heard();
  assert.deepEqual({ ...theme }, { type: "luci-rs:theme", mode: "auto", surface: "neutral", dark: false });
  const names = ["canvas", "surface", "elevated", "subtle", "input", "border", "border_strong", "text", "text_secondary", "text_muted", "accent", "on_accent"];
  assert.deepEqual(Object.keys(colors), names, "as docs/PLUGINS.md lists them");
  assert.deepEqual(rest, [{ type: "luci-rs:csrf", csrf: "c".repeat(64) }]);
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
  gone(sh);
  await enter(sh, "right");
  gone(sh);
  assert.equal(sh.dialog(), null);
  assert.deepEqual(heard(), [{ type: "luci-rs:plugin:step-up-verified", profile: "admin" }]);
  assert.deepEqual(sh.posts("/api/auth/verify").map((r) => r.body), [{ password: "wrong" }, { password: "right" }]);

  say(PASSWORD);
  await sh.waitDialog();
  sh.$("confirm-password").value = "right";
  sh.decline();
  await flush();
  assert.deepEqual(heard(), [CANCELLED]);
  gone(sh);
  assert.equal(sh.posts("/api/auth/verify").length, 2);
});

test("an account without a password answers with an empty field", async () => {
  const { sh, say, heard } = await open((p, b) =>
    p === "/api/auth/verify" ? (b.password === "" ? ok({ verified: true }) : fail(401, "invalid password")) : undefined
  );
  say(PASSWORD);
  await enter(sh, "");
  assert.deepEqual(heard(), [{ type: "luci-rs:plugin:step-up-verified", profile: "admin" }]);
});

test("the dialog stays while the password is looked at", async () => {
  const held = [deferred(), deferred()];
  let n = 0;
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? held[n++].promise : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.ok(sh.dialog(), "still there");
  assert.ok(sh.$("confirm-password").disabled && sh.$("confirm-ok").disabled);
  sh.$("confirm-ok").onclick();
  held[0].resolve(ok({ verified: true }));
  await flush();
  assert.equal(sh.dialog(), null);
  assert.equal(sh.$("confirm-password").disabled, false);
  assert.equal(heard().length, 1);
  assert.equal(sh.posts("/api/auth/verify").length, 1);

  // Given up before the answer: that is what counts.
  say(PASSWORD);
  await enter(sh, "right");
  sh.decline();
  await flush();
  assert.deepEqual(heard(), [CANCELLED]);
  held[1].resolve(ok({ verified: true }));
  await flush();
  assert.deepEqual(heard(), []);
});

test("a verification that is not possible ends the question", async () => {
  let answer = fail(429, "too many verification attempts");
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? answer : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.deepEqual(heard(), [CANCELLED]);
  assert.match(sh.$("policy-banner").textContent, /too many verification attempts/);
  // The reason is gone with the next attempt.
  answer = ok({ verified: true });
  say(PASSWORD);
  await enter(sh, "right");
  assert.equal(heard()[0].type, "luci-rs:plugin:step-up-verified");
  assert.ok(sh.hidden("policy-banner"));
});

test("a session that ended is noticed at the password", async () => {
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? fail(401, "session expired") : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.equal(sh.hidden("login-view"), false);
  assert.deepEqual(heard(), [], "its page is gone");
});

test("the page says when the session has ended", async () => {
  let answer;
  const { sh, say } = await open((p) => (p === "/api/auth/session" ? answer : undefined));
  const ENDED = { type: "luci-rs:plugin:session-ended" };
  // It is the same one: nothing happens.
  say(ENDED);
  await flush();
  assert.equal(sh.hidden("app-shell"), false);
  answer = fail(401, "session expired or invalid");
  say(ENDED);
  await flush();
  assert.equal(sh.hidden("login-view"), false);

  answer = undefined;
  const other = await open((p) => (p === "/api/auth/session" ? answer : undefined));
  answer = ok({ username: "root", csrf: "d".repeat(64) });
  let loads = 0;
  other.sh.location.reload = () => (loads += 1);
  other.say(ENDED);
  await flush();
  assert.equal(loads, 1, "another session in this browser: the shell takes it over");
});

test("a second Enter after a wrong password sends nothing", async () => {
  const { sh, say } = await open((p) => (p === "/api/auth/verify" ? fail(401, "invalid password") : undefined));
  say(PASSWORD);
  await enter(sh, "wrong");
  sh.$("confirm-password").onkeydown({ key: "Enter" });
  await flush();
  assert.deepEqual(sh.posts("/api/auth/verify").map((r) => r.body), [{ password: "wrong" }]);
});

test("a new question takes away the reason of the last one only", async () => {
  const { sh, say } = await open((p) => (p === "/api/confirm" ? fail(404, "confirmation not found or expired") : undefined));
  const banner = () => (sh.hidden("policy-banner") ? "" : sh.$("policy-banner").textContent);
  say(CONFIRM);
  await sh.waitDialog();
  sh.accept();
  await flush();
  assert.match(banner(), /expired/);
  say(CONFIRM);
  await sh.waitDialog();
  assert.equal(banner(), "");
  sh.accept();
  await flush();
  sh.$("policy-banner").textContent = "The language was changed.";
  say(CONFIRM);
  await sh.waitDialog();
  assert.equal(banner(), "The language was changed.");
});

test("a question ends with the document that asked it", async () => {
  const { sh, frame, say, heard, reload } = await open();
  await reload();
  heard();
  say(CONFIRM);
  await sh.waitDialog();
  await reload();
  assert.equal(sh.dialog(), null);
  assert.ok(!heard().some((m) => m.type.startsWith("luci-rs:plugin:")), "the new one has asked nothing");
  assert.equal(sh.posts("/api/confirm").length, 0);
  say({ ...CONFIRM, confirm_id: "c2" });
  await sh.waitDialog();
  sh.accept();
  await flush();
  assert.equal(heard()[0].confirm_id, "c2");

  // The new document is there but still loads: its question takes the place.
  heard();
  say(CONFIRM);
  await sh.waitDialog();
  frame.contentDocument = { contentType: "text/html" };
  say({ ...CONFIRM, confirm_id: "c3" });
  await flush();
  assert.deepEqual(heard(), [], "not cancelled");
  await sh.waitDialog();
  sh.accept();
  await flush();
  assert.deepEqual(sh.posts("/api/confirm").map((r) => r.body.confirm_id), ["c2", "c3"]);
  assert.equal(heard()[0].confirm_id, "c3");

  // Agreed to when the document is gone: nothing is approved.
  say(CONFIRM);
  await sh.waitDialog();
  frame.contentDocument = { contentType: "text/html" };
  sh.accept();
  await flush();
  assert.equal(sh.posts("/api/confirm").length, 2);

  // Asked while it was loading: its load event does not end the question.
  const early = await open();
  early.say(CONFIRM);
  await early.sh.waitDialog();
  await early.frame.dispatch("load");
  assert.ok(early.sh.dialog());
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
  // The broker compares what the operator has read with what "c1" stands for.
  const shown = { plugin_id: "native-console", profile: "admin" };
  assert.deepEqual(sh.posts("/api/confirm").map((r) => r.body), [{ confirm_id: "c1", plugin_ws: shown }]);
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

const STRAY = "Console went to another address or could not be loaded, and was closed. Open it again from the menu.";
/** Where a frame can go: another plugin, whose name may begin alike, the shell
 * itself, another origin, an error page of the browser (null). */
const ELSEWHERE = [
  "/app/other-console/index.html",
  "/app/native-console-2/index.html",
  "/app/native-console/../other-console/index.html",
  "/app/native-console",
  "/",
  "https://192.0.2.1/app/native-console/index.html",
  "about:blank",
  null,
];

test("Round 4 (S1) a frame that has left the pages of its plugin learns nothing", async () => {
  for (const at of ELSEWHERE) {
    const { sh, frame, win, heard } = await open();
    await frame.dispatch("load");
    assert.equal(heard().length, 2);
    frame.contentDocument = { contentType: "text/html" };
    win.at = at;
    await frame.dispatch("load");
    assert.deepEqual(heard(), [], `${at}`);
    assert.equal(frame.parentNode, null, "it is closed");
    assert.equal(sh.$("policy-banner").textContent, STRAY);
    assert.equal(sh.hidden("policy-banner"), false);
  }
  // The answer of the gateway when the page is not there.
  const failed = await open();
  failed.frame.contentDocument = { contentType: "application/json" };
  await failed.frame.dispatch("load");
  assert.deepEqual(failed.heard(), []);
  assert.equal(failed.sh.$("policy-banner").textContent, STRAY);
  // It was not there because the session has ended: that is what is shown.
  let answer;
  const ended = await open((p) => (p === "/api/auth/session" ? answer : undefined));
  answer = fail(401, "session expired or invalid");
  ended.frame.contentDocument = { contentType: "application/json" };
  await ended.frame.dispatch("load");
  await flush();
  assert.equal(ended.sh.hidden("login-view"), false);
  // Any page of its own is as good as the first one.
  const { frame, win, heard } = await open();
  win.at = "/app/native-console/help/index.html?x#y";
  await frame.dispatch("load");
  assert.deepEqual(heard().map((m) => m.type), ["luci-rs:theme", "luci-rs:csrf"]);
  assert.ok(frame.parentNode);
});

test("Round 4 (S1) a frame that has left the pages of its plugin asks nothing", async () => {
  for (const at of ELSEWHERE) {
    for (const question of [PASSWORD, CONFIRM]) {
      const { sh, frame, win, say, heard } = await open();
      win.at = at;
      say(question);
      await flush();
      assert.equal(sh.dialog(), null, `${at}`);
      assert.deepEqual(heard(), []);
      assert.equal(frame.parentNode, null);
      assert.equal(sh.$("policy-banner").textContent, STRAY);
    }
  }
  // It leaves while its question is open: nothing is approved.
  const { sh, frame, win, say, heard } = await open();
  say(CONFIRM);
  await sh.waitDialog();
  frame.contentDocument = { contentType: "text/html" };
  win.at = "/app/other-console/index.html";
  await frame.dispatch("load");
  await flush();
  assert.equal(sh.dialog(), null);
  assert.deepEqual(heard(), []);
  assert.equal(sh.posts("/api/confirm").length, 0);
});

test("a theme that changes before the first page is there is kept for it", async () => {
  const { sh, frame, win, heard } = await open();
  win.at = "about:blank";
  await sh.$("surface-select").dispatch("change", { target: { value: "nord" } });
  await flush();
  assert.equal(sh.posts("/api/theme").length, 1);
  assert.deepEqual(heard(), []);
  assert.ok(frame.parentNode, "it goes on loading");
  win.at = undefined;
  await frame.dispatch("load");
  assert.equal(heard()[0].surface, "nord");
});

test("Round 4 (S3) a password question that is given up ends its request", async () => {
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const ways = {
    "Cancel": ({ sh }) => sh.decline(),
    "Escape": ({ sh }) => sh.key("Escape"),
    "the page loads itself again": ({ reload }) => reload(),
    "another page is opened": ({ sh }) => sh.go("admin/services/demo"),
    "Log out": ({ sh }) => sh.$("logout-btn").click(),
  };
  for (const [way, giveUp] of Object.entries(ways)) {
    let asked = 0;
    const page = await open((p, _b, init) => {
      if (p !== "/api/auth/verify") return undefined;
      return asked++ ? stalled(init) : fail(401, "invalid password");
    });
    const { sh, say } = page;
    say(PASSWORD);
    await enter(sh, "wrong");
    await enter(sh, "right");
    const signals = () => sh.posts("/api/auth/verify").map((r) => r.init.signal.aborted);
    assert.deepEqual(signals(), [false, false], way);
    await giveUp(page);
    await flush();
    assert.deepEqual(signals(), [false, true], way);
    assert.equal(sh.dialog(), null, way);
    assert.ok(sh.hidden("policy-banner"), "it is no failure");
  }

  // The limit of one request does not outlive it.
  const { sh, say, heard } = await open((p) => (p === "/api/auth/verify" ? ok({ verified: true }) : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.equal(heard()[0].type, "luci-rs:plugin:step-up-verified");
  await wait(1600);
  assert.equal(sh.posts("/api/auth/verify")[0].init.signal.aborted, false);
});

test("a password that is looked at for too long is given up with a reason", async () => {
  const { sh, say, heard } = await open((p, _b, init) => (p === "/api/auth/verify" ? stalled(init) : undefined));
  say(PASSWORD);
  await enter(sh, "right");
  assert.ok(sh.dialog());
  await new Promise((r) => setTimeout(r, 1600));
  assert.equal(sh.dialog(), null);
  assert.deepEqual(heard(), [CANCELLED]);
  assert.match(sh.$("policy-banner").textContent, /did not answer/);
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
