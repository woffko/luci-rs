"use strict";
/* No browser: start, end and loss of the connection to the device, as the
 * shell sees them. */
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { deferred, flush, startShell } = require("./lib/shell-vm");

const DEMO = "https://router.lan/#/admin/services/demo";
const ok = (result = {}) => ({ status: 200, json: { ok: true, status: 200, result } });
const unauth = { status: 401, json: { ok: false, status: 401, error: "session expired or invalid" } };
const lost = () => {
  throw new TypeError("Failed to fetch");
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function start(options = {}) {
  const sh = startShell({ href: DEMO, ...options });
  await flush();
  return sh;
}

// ---- the name of the device --------------------------------------------------

const heading = (sh) => [...["login-name", "brand-name", "brand-sub"].map((id) => sh.$(id).textContent), sh.title()];
const NAMED = ["gw-test", "gw-test", "luci-rs", "gw-test — luci-rs"];

test("the host name is on the log-in form, over the menu and in the title of the tab", async () => {
  // Nobody is signed in: the form has it from the public answer.
  const form = await start({ api: (p) => (p === "/api/auth/session" ? unauth : undefined) });
  assert.equal(form.hidden("login-view"), false);
  assert.deepEqual(heading(form), NAMED);
  assert.equal(form.$("brand-version").textContent, "", "nobody learns the version without a session");

  const sh = await start({ api: (p) => (p === "/api/ui/language" ? lost() : undefined) });
  assert.equal(sh.hidden("app-shell"), false);
  assert.deepEqual(heading(sh), NAMED);
  assert.equal(sh.$("brand-name").title, "gw-test", "a long one is cut off");
  assert.equal(sh.$("brand-version").textContent, "0.1.0-r14");
  await sh.$("logout-btn").click();
  await flush();
  assert.equal(sh.hidden("login-view"), false);
  assert.deepEqual(heading(sh), NAMED);
});

// ---- a request without an answer --------------------------------------------

test("R3-S11 a lost connection costs a batch only the chunks that were not answered", async () => {
  let chunks = 0;
  const sh = await start({
    api: (p, b) => {
      if (!p.endsWith("/rpc-batch")) return undefined;
      if (++chunks > 1) lost();
      return { status: 200, json: { ok: true, results: b.calls.map((c) => ({ id: c.id, ok: true, status: 200, result: { n: c.id } })) } };
    },
  });
  const calls = Array.from({ length: 80 }, (_, i) => ({ id: i, object: "file", method: "read", params: { path: `/x${i}` } }));
  const batch = sh.send({ type: "rpc.batch", calls });
  await flush();
  const { ok: answered, results } = batch.reply();
  assert.equal(answered, true);
  assert.deepEqual(results.map((r) => r.id), calls.map((c) => c.id));
  assert.deepEqual(results.map((r) => r.status), [...Array(32).fill(200), ...Array(48).fill(502)]);
  assert.deepEqual(results[31].result, { n: 31 });
  for (const r of [results[32], results[79]]) assert.match(r.error, /did not answer/);
  assert.equal(chunks, 2, "the third chunk is not sent");
});

test("R3-S11 a log-in without an answer leaves the form usable", async () => {
  const sh = await start({
    api: (p) => (p === "/api/auth/session" ? unauth : p === "/api/auth/login" ? lost() : undefined),
  });
  await sh.$("login-form").dispatch("submit");
  assert.equal(sh.$("login-submit").disabled, false);
  assert.equal(sh.hidden("login-error"), false);
  assert.match(sh.$("login-error").textContent, /did not answer/);
});

// ---- start ------------------------------------------------------------------

test("R3-S11 an address with arguments opens its page at start-up", async () => {
  const route = "admin/services/unbound/zone-details/cfg0123ab";
  const sh = await start({ href: `https://router.lan/#/${route}` });
  assert.equal(sh.frameApp(), "luci-app-unbound");
  assert.equal(sh.frameParams().get("args"), "cfg0123ab");
  assert.equal(sh.location.hash, `#/${route}`);
});

test("R3-S11 an address without a page opens the Dashboard at start-up", async () => {
  const sh = await start({ href: "https://router.lan/#/admin/services/missing/x" });
  assert.equal(sh.frameApp(), "luci-mod-status-index");
});

test("a start without an answer says so and goes on when the device is back", async () => {
  for (const [away, reason] of [
    ["/api/auth/session", lost],
    ["/api/auth/session", () => ({ status: 502, json: { ok: false, error: "broker away" } })],
  ]) {
    let down = true;
    const sh = await start({ api: (p) => (down && p === away ? reason() : undefined) });
    assert.equal(sh.hidden("login-view"), false, away);
    assert.equal(sh.hidden("app-shell"), true, away);
    assert.match(sh.$("login-error").textContent, /^(The device did not answer|The interface could not start: broker away)\. Trying again…$/);
    // Nothing opens behind the form.
    await sh.go("admin/services/other");
    assert.equal(sh.frameApp(), null);
    down = false;
    await wait(400);
    assert.equal(sh.hidden("login-view"), true, away);
    assert.equal(sh.hidden("app-shell"), false, away);
    assert.equal(sh.frameApp(), "luci-app-other");
    const asked = sh.requests.length;
    await wait(400);
    assert.equal(sh.requests.length, asked, "nothing is asked again after the start");
  }
});

// The reason in place of a page, and the button below it.
const problem = (sh) => {
  const [card] = sh.$("overview-host").all((e) => e.getAttribute("role") === "alert");
  return card && !sh.hidden("overview-host") ? card.textContent : null;
};
const tryAgain = (sh) => sh.$("overview-host").all((e) => e.tagName === "BUTTON" && e.textContent === "Try again")[0];

test("Round 4 (G7) without its menu a live session is neither shown the log-in form nor an empty page", async () => {
  for (const [reason, text] of [
    [lost, "The device did not answer. Trying again…"],
    [() => ({ status: 500, json: { ok: false, status: 500, error: "broker away" } }), "The interface could not start: broker away. Trying again…"],
    [() => ({ status: 502, json: { ok: false, error: "broker away" } }), "The interface could not start: broker away. Trying again…"],
  ]) {
    let down = true;
    const sh = await start({ api: (p) => (down && p === "/api/bootstrap" ? reason() : undefined) });
    try {
      assert.equal(sh.hidden("login-view"), true);
      assert.equal(sh.hidden("app-shell"), false);
      assert.equal(problem(sh), text);
      assert.ok(tryAgain(sh));
      // There are no pages yet: the new address waits.
      await sh.go("admin/services/other");
      assert.equal(sh.frameApp(), null);
      assert.equal(problem(sh), text);
      assert.equal(sh.location.hash, "#/admin/services/other");
      sh.key({ key: "k", ctrlKey: true });
      assert.ok(sh.hidden("cmdk-backdrop"), "and nothing to search");
      // The same card stays, so that the keyboard does.
      const button = tryAgain(sh);
      await wait(200);
      assert.equal(tryAgain(sh), button);
    } finally {
      down = false;
    }
    await wait(400);
    assert.equal(sh.frameApp(), "luci-app-other", "it goes on by itself");
    assert.ok(sh.hidden("overview-host"));
    const asked = sh.requests.length;
    await wait(400);
    assert.equal(sh.requests.length, asked, "nothing is asked again after the start");
  }
});

test("Round 4 (G7) the operator can try a start again and can log out instead", async () => {
  let answer = { status: 400, json: { ok: false, status: 400, error: "bad menu" } };
  const sh = await start({ api: (p) => (p === "/api/bootstrap" ? answer : undefined) });
  assert.equal(problem(sh), "The interface could not start: bad menu.");
  const asked = sh.requests.length;
  await wait(300);
  assert.equal(sh.requests.length, asked, "not by itself, as it would not help");
  answer = undefined;
  await tryAgain(sh).click();
  await flush();
  assert.equal(sh.frameApp(), "luci-app-demo");

  // The device goes away altogether meanwhile: that is no end of the session.
  let away = false;
  const other = await start({
    api: (p) => {
      if (p === "/api/auth/logout") return ok();
      return p === "/api/bootstrap" || (away && p === "/api/auth/session") ? { status: 502, json: { ok: false, error: "broker away" } } : undefined;
    },
  });
  try {
    away = true;
    await wait(250);
    assert.equal(other.hidden("login-view"), true);
    assert.match(problem(other), /broker away/);
  } finally {
    await other.$("logout-btn").click();
  }
  assert.equal(other.hidden("login-view"), false);
  assert.equal(other.hidden("login-error"), true);
  const before = other.requests.length;
  await wait(300);
  assert.equal(other.requests.length, before, "the form is left alone");
});

test("a start that is refused is not tried again", async () => {
  const sh = await start({ api: (p) => (p === "/api/auth/session" ? { status: 403, json: { ok: false, error: "host not allowed" } } : undefined) });
  assert.equal(sh.$("login-error").textContent, "The interface could not start: host not allowed.");
  await wait(400);
  assert.equal(sh.requests.length, 1);
});

test("a late answer to a start does not throw out who signed in meanwhile", async () => {
  let held = null;
  let signedIn = false;
  const sh = await start({
    api: (p) => {
      if (p === "/api/auth/login") {
        signedIn = true;
        return ok({});
      }
      if (p !== "/api/auth/session" || signedIn) return undefined;
      if (!held) {
        held = {};
        return lost();
      }
      return new Promise((resolve) => {
        held.answer = resolve;
      });
    },
  });
  await wait(300);
  assert.ok(held.answer, "the second try is on its way");
  await sh.$("login-form").dispatch("submit");
  assert.equal(sh.hidden("app-shell"), false);
  held.answer(unauth);
  await flush();
  assert.equal(sh.hidden("app-shell"), false);
  assert.equal(sh.hidden("login-view"), true);
});

// ---- end of the session -----------------------------------------------------

const EXPIRED = "Session expired. Please sign in again.";
function assertLoggedOut(sh, what) {
  assert.equal(sh.hidden("login-view"), false, what);
  assert.equal(sh.hidden("app-shell"), true, what);
  assert.equal(sh.$("login-error").textContent, EXPIRED, what);
  assert.equal(sh.frameApp(), null, what);
}

for (const [type, msg] of [
  ["rpc.call", { object: "file", method: "read", params: {} }],
  ["rpc.batch", { calls: [{ id: 1, object: "file", method: "read" }] }],
  ["cgi.exec", { command: "/bin/true" }],
  ["cgi.backup", {}],
  ["cgi.upload", { filename: "/tmp/x", buffer: new ArrayBuffer(1) }],
  ["cgi.download", { path: "/tmp/x" }],
  ["cgi.read", { path: "/tmp/x" }],
]) {
  test(`R3-S6 ${type} with an expired session leads to the log-in form`, async () => {
    const sh = await start({ api: (p) => (p.startsWith("/api/app/") ? unauth : undefined) });
    const sent = sh.send({ type, ...msg });
    await flush();
    assertLoggedOut(sh);
    assert.equal(sent.reply(), undefined);
  });
}

test("R3-S6 a session that ends between the ticket and the file, or inside a batch, is noticed", async () => {
  const cases = [
    [{ type: "cgi.read", path: "/tmp/x" }, (p) => (p.endsWith("/download-ticket") ? ok({ ticket: "t1" }) : p === "/api/download/t1" ? unauth : undefined)],
    [
      { type: "rpc.batch", calls: [{ id: 1, object: "a", method: "b" }] },
      (p) => (p.endsWith("/rpc-batch") ? { status: 200, json: { ok: true, results: [{ id: 1, ok: false, status: 401, error: "session expired or invalid" }] } } : undefined),
    ],
  ];
  for (const [msg, api] of cases) {
    const sh = await start({ api });
    sh.send(msg);
    await flush();
    assertLoggedOut(sh, msg.type);
  }
});

test("R3-S6 a page of the shell with an expired session leads to the log-in form", async () => {
  const sh = await start({
    href: "https://router.lan/#/admin/services/commands",
    api: (p) => (p.startsWith("/api/app/") ? unauth : undefined),
  });
  assertLoggedOut(sh);
});

test("R3-S6 the pending changes with an expired session lead to the log-in form", async () => {
  for (const [button, path] of [
    ["pending-apply", "/api/uci/apply"],
    ["pending-revert", "/api/uci/revert"],
  ]) {
    const sh = await start({ api: (p) => (p === path ? unauth : undefined) });
    await sh.$(button).click();
    assertLoggedOut(sh, button);
    assert.equal(sh.$("pending-status").textContent, "");
  }
});

test("R3-S6 after an expired session no address opens a page behind the log-in form", async () => {
  let over = false;
  const sh = await start({ api: () => (over ? unauth : undefined) });
  over = true;
  sh.send({ type: "rpc.call", object: "a", method: "b", params: {} });
  await flush();
  await sh.go("admin/services/other");
  assertLoggedOut(sh);
});

test("R3-S6 a late answer to an earlier session does not end the next one", async () => {
  const late = deferred();
  let session = "a".repeat(64);
  const sh = await start({
    api: (p) => {
      if (p === "/api/auth/session") return ok({ csrf: session, username: "root" });
      if (p.endsWith("/exec")) return late.promise;
      if (p.endsWith("/rpc")) return unauth;
      return undefined;
    },
  });
  sh.send({ type: "cgi.exec", command: "/bin/slow" });
  sh.send({ type: "rpc.call", object: "a", method: "b", params: {} });
  await flush();
  assertLoggedOut(sh);
  session = "b".repeat(64);
  await sh.$("login-form").dispatch("submit");
  assert.equal(sh.hidden("app-shell"), false);
  late.resolve(unauth);
  await flush();
  assert.equal(sh.hidden("app-shell"), false);
  assert.equal(sh.frameApp(), "luci-app-demo");
});

test("R3-S6 a file read ends with its page, also while the file stalls", async () => {
  const ended = [];
  let stream;
  const body = new ReadableStream({
    start(c) {
      stream = c;
      c.enqueue(new Uint8Array(1024));
    },
  });
  const sh = await start({
    api: (p) => {
      if (p.endsWith("/download-ticket")) return ok({ ticket: "t1" });
      if (p !== "/api/download/t1") return undefined;
      return { status: 200, body, stream: { abort: (why) => (ended.push(why), stream.error(why)) } };
    },
  });
  sh.send({ type: "cgi.read", path: "/tmp/x" });
  await flush();
  assert.equal(ended.length, 0);
  await sh.go("admin/services/other");
  assert.equal(ended.length, 1);
});

// ---- another session in this browser ----------------------------------------

const REFUSED = "invalid CSRF token";
const refused = { status: 403, json: { ok: false, status: 403, error: REFUSED } };
const reloads = (sh) => sh.opened.filter((o) => o[0] === "reload").length;

test("a session renewed in another tab loads the shell again, once", async () => {
  const cases = [
    [{ type: "rpc.call", object: "a", method: "b", params: {} }, (p) => (p.endsWith("/rpc") ? refused : undefined)],
    [
      { type: "rpc.batch", calls: [{ id: 1, object: "a", method: "b" }] },
      (p) => (p.endsWith("/rpc-batch") ? { status: 200, json: { ok: true, results: [{ id: 1, ok: false, status: 403, error: REFUSED }] } } : undefined),
    ],
  ];
  for (const [msg, api] of cases) {
    const sh = await start({ api });
    const first = sh.send(msg);
    sh.send(msg);
    await flush();
    assert.equal(reloads(sh), 1, msg.type);
    assert.equal(first.reply(), undefined);

    // The same tab after the reload, and the token is refused again.
    const next = await start({ api, sessionStorage: sh.session });
    next.send(msg);
    await flush();
    assert.equal(reloads(next), 0);
    assert.equal(next.hidden("login-view"), false);
    assert.match(next.$("login-error").textContent, /replaced by another one/);
  }
});

test("any other refusal reaches the page", async () => {
  const sh = await start({ api: (p) => (p.endsWith("/rpc") ? { status: 403, json: { ok: false, status: 403, error: "rpcd denied a.b" } } : undefined) });
  const sent = sh.send({ type: "rpc.call", object: "a", method: "b", params: {} });
  await flush();
  assert.equal(sent.reply().error, "rpcd denied a.b");
  assert.equal(reloads(sh), 0);
});

// ---- log-out ----------------------------------------------------------------

async function logOut(answer) {
  const sh = await start({ api: (p) => (p === "/api/auth/logout" ? answer() : undefined) });
  await sh.$("logout-btn").click();
  assert.equal(sh.$("logout-btn").disabled, false);
  return sh;
}

test("a log-out that the device confirmed shows the plain log-in form", async () => {
  for (const answer of [() => ({ status: 200, json: { ok: true } }), () => unauth]) {
    const sh = await logOut(answer);
    assert.equal(sh.hidden("login-view"), false);
    assert.equal(sh.hidden("login-error"), true);
    assert.equal(sh.frameApp(), null);
  }
});

test("a log-out that was not confirmed says that the session may still be open", async () => {
  for (const [answer, why] of [
    [lost, "the device did not answer"],
    [() => ({ status: 502, json: { ok: false, error: "broker away" } }), "broker away"],
  ]) {
    const sh = await logOut(answer);
    assert.equal(sh.hidden("login-view"), true);
    assert.equal(sh.hidden("app-shell"), false);
    assert.equal(sh.$("policy-banner").textContent, `The log-out was not confirmed (${why}). The session may still be open: log out again.`);
  }
});
