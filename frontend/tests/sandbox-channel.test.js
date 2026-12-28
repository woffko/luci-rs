"use strict";
/* The page in the frame and its channel to the shell: who may speak for an
 * app, what happens when a page loads itself again or goes elsewhere, and
 * which requests of a page the bridge answers. */
const { assert, browserTest, reply, sleep } = require("./lib/harness");

const PAGE = "admin/system/flash";
const PAGE_APP = "luci-mod-system-flash";
const UNAVAILABLE = "This page is not available on this device.";

const nonceOf = (frame) => new URL(frame.url()).searchParams.get("nonce");
const appOf = (frame) => new URL(frame.url()).pathname.split("/").pop();

/** A view that runs `body` when it renders. */
const viewThat = (body) => `'use strict';
'require view';
return view.extend({
  render: function () {
    ${body}
    return E('p', { 'id': 'here' }, 'here');
  }
});
`;

/** Sends the frame to an address, as a page does it. */
const leave = (frame, address) =>
  frame.evaluate((to) => {
    setTimeout(() => {
      window.location.href = to;
    }, 0);
  }, address);

/** What the shell shows of the open page: address, menu entry, trail. */
const place = (h) =>
  h.page.evaluate(() => ({
    hash: window.location.hash,
    trail: document.getElementById("breadcrumb").textContent,
    entries: Array.from(document.querySelectorAll("#nav-tree .nav-item.active"), (n) => n.textContent),
  }));

/** A document of a package's own at `/luci-static/resources/demo/<name>.html`,
 * with the loosest policy such a file can have. It keeps what it receives. */
function staticDocument(h, name, script) {
  h.gw.on(`GET /luci-static/resources/demo/${name}.html`, () =>
    reply.raw(
      200,
      `<!DOCTYPE html><title>demo</title><p id="demo">demo</p><script>
        window.__got = [];
        window.addEventListener("message", (ev) => window.__got.push(ev.data));
        ${script}
      </script>`,
      { "content-type": "text/html; charset=utf-8", "content-security-policy": "sandbox allow-scripts; frame-ancestors 'self'" }
    )
  );
}

/** The frame once it shows the document `path`. */
const frameAt = (h, path) =>
  h.until(async () => {
    const frame = h.page.frames().find((f) => f.parentFrame() && new URL(f.url()).pathname === path);
    return frame && (await frame.evaluate(() => document.readyState === "complete")) ? frame : null;
  }, `the frame shows ${path}`);

// ---- R3-S2: the channel -----------------------------------------------------

browserTest("R3-S2 a page that reloads itself comes back at its place, with a new address", async (h) => {
  h.gw.rpc("system", "board", { model: "demo" });
  const frame = await h.start(PAGE);
  const before = await place(h);
  assert.deepEqual(before.entries, ["Backup / Flash Firmware"]);

  // Written in the last moment, as LuCI does with its open tab.
  const back = await h.reloadFrame(frame, "sessionStorage.setItem('last', 'word'); location.reload();");
  assert.equal(appOf(back), PAGE_APP);
  assert.notEqual(nonceOf(back), nonceOf(frame));
  assert.deepEqual(await place(h), before);
  assert.equal(await h.banner(), null);
  assert.equal(await back.evaluate(() => sessionStorage.getItem("last")), "word");
  const answer = await h.bridge(back, { type: "rpc.call", object: "system", method: "board", params: {} });
  assert.deepEqual(answer.result, { model: "demo" });
});

browserTest("R3-S2 the keyboard stays with a page that reloads itself", async (h) => {
  const frame = await h.start(PAGE);
  await frame.click("h2");
  const focused = () => h.page.evaluate(() => document.activeElement && document.activeElement.id);
  assert.equal(await focused(), "sandbox-frame");
  await h.reloadFrame(frame);
  assert.equal(await focused(), "sandbox-frame");
});

/** A page of LuCI's own form.js with two tabs, and its device. */
function tabbedPage(h) {
  const stored = { ".type": "demo", ".name": "main", a: "1", b: "2" };
  h.gw
    .view("system/flash", TABBED)
    .rpc("*", "*", {})
    .rpc("uci", "get", () => ({ values: { main: { ...stored } } }))
    .rpc("uci", "set", (call) => {
      Object.assign(stored, call.params.values);
      h.gw.state.pending = { demo: [["set", "main", "b", stored.b]] };
      return {};
    })
    .rpc("uci", "changes", () => ({ changes: h.gw.state.pending }))
    .rpc("session", "access", { access: true });
}
const TABBED = `'use strict';
'require view';
'require form';
return view.extend({
  render: function () {
    var m = new form.Map('demo', 'Demo');
    var s = m.section(form.NamedSection, 'main', 'demo');
    s.tab('one', 'First');
    s.tab('two', 'Second');
    s.taboption('one', form.Value, 'a', 'A');
    s.taboption('two', form.Value, 'b', 'B');
    return m.render();
  }
});
`;

const openTab = (frame) => frame.getAttribute("ul.cbi-tabmenu li.cbi-tab", "data-tab");

browserTest("R3-S2 the tab that LuCI remembers is open after a reload", { luci: true }, async (h) => {
  tabbedPage(h);
  const frame = await h.start(PAGE);
  assert.equal(await openTab(frame), "one");
  await frame.click('ul.cbi-tabmenu li[data-tab="two"] a');
  const back = await h.reloadFrame(frame);
  assert.equal(await openTab(back), "two");
  // LuCI asks for the features of the device once and keeps the answer.
  assert.equal(h.gw.rpcCalls("luci", "getFeatures").length, 1);
  // It is kept per app, so a page of another app in between changes nothing.
  h.gw.view("system/system", viewThat(""));
  await h.open("admin/system/system");
  assert.equal(await openTab(await h.open(PAGE)), "two");
});

browserTest("R3-S2 Save & Apply of stock LuCI brings the page and its tab back", { luci: true }, async (h) => {
  tabbedPage(h);
  const frame = await h.start(PAGE);
  await frame.click('ul.cbi-tabmenu li[data-tab="two"] a');
  await frame.fill('.cbi-value[data-name="b"] input', "3");
  await frame.evaluate(() => {
    window.__leaving = true;
  });
  await frame.click(".cbi-page-actions .cbi-button-apply");
  const back = await h.until(async () => {
    const now = await h.current();
    return now && !(await now.evaluate(() => window.__leaving)) ? now : null;
  }, "the page has loaded again", 15000);

  assert.equal(h.gw.calls("POST /api/uci/apply").length, 1);
  assert.notEqual(nonceOf(back), nonceOf(frame));
  assert.equal(await openTab(back), "two");
  assert.equal(await back.inputValue('.cbi-value[data-name="b"] input'), "3");
  assert.equal(await h.banner(), null);
});

browserTest("R3-S2 a document the shell did not mount gets no channel", async (h) => {
  staticDocument(
    h,
    "ask",
    `const nonce = location.hash.slice(1);
     const ask = { type: "rpc.call", id: 1, appId: "${PAGE_APP}", nonce, object: "file", method: "read", params: { path: "/etc/shadow" } };
     parent.postMessage(ask, "*");
     const mine = new MessageChannel();
     parent.postMessage(ask, "*", [mine.port2]);
     mine.port1.onmessage = (ev) => window.__got.push(ev.data);
     mine.port1.postMessage(ask);`
  );
  h.gw.rpc("file", "read", { data: "secret" });
  const frame = await h.start(PAGE);
  await leave(frame, `/luci-static/resources/demo/ask.html#${nonceOf(frame)}`);
  const other = await frameAt(h, "/luci-static/resources/demo/ask.html");
  await sleep(300);
  assert.deepEqual(h.gw.rpcCalls("file", "read"), []);
  assert.deepEqual(await other.evaluate(() => window.__got), []);
});

browserTest("R3-S2 a document that reports as the page gets no channel", async (h) => {
  staticDocument(
    h,
    "ready",
    `const nonce = location.hash.slice(1);
     const mine = new MessageChannel();
     mine.port1.postMessage({ type: "rpc.call", id: 2, object: "file", method: "read", params: {} });
     parent.postMessage({ type: "sandbox.ready", id: 1, appId: "${PAGE_APP}", route: "${PAGE}", nonce }, "*", [mine.port2]);
     parent.postMessage({ type: "rpc.call", id: 3, nonce, object: "file", method: "read", params: {} }, "*");`
  );
  h.gw.rpc("file", "read", { data: "secret" });
  const frame = await h.start(PAGE);
  await leave(frame, `/luci-static/resources/demo/ready.html#${nonceOf(frame)}`);
  // The shell loads the page of the app again instead.
  const back = await h.until(async () => {
    const now = h.page.frames().find((f) => f.parentFrame() && f.url().includes(`/sandbox/app/${PAGE_APP}?`));
    return now && nonceOf(now) !== nonceOf(frame) ? now : null;
  }, "the page is mounted again");
  await sleep(300);
  assert.equal(appOf(back), PAGE_APP);
  assert.deepEqual(h.gw.rpcCalls("file", "read"), []);
});

browserTest("R3-S2 an answer on its way does not reach the next document", async (h) => {
  staticDocument(h, "wait", "");
  h.gw.rpc("file", "read", { data: "secret" });
  const frame = await h.start(PAGE);
  const held = h.gw.hold(`/api/app/${PAGE_APP}/rpc`);
  await h.bridge(frame, { type: "rpc.call", object: "file", method: "read", params: {} }, { reply: false });
  await held.arrived;
  await leave(frame, "/luci-static/resources/demo/wait.html");
  const other = await frameAt(h, "/luci-static/resources/demo/wait.html");
  const answered = h.page.waitForResponse(`**/api/app/${PAGE_APP}/rpc`);
  held.release();
  await (await answered).finished();
  await sleep(300);
  assert.deepEqual(await other.evaluate(() => window.__got), []);
});

browserTest("R3-S2 the page document of another app does not speak for the page", async (h) => {
  // Its policy allows a host that the page of the first app may not reach.
  h.gw.view(
    "attendedsysupgrade/overview",
    `'use strict';
'require view';
'require rpc';
var read = rpc.declare({ object: 'file', method: 'read', params: [ 'path' ] });
return view.extend({ load: function () { return read('/etc/shadow'); }, render: function () { return E('p', {}, 'other'); } });
`
  );
  h.gw.rpc("file", "read", { data: "secret" });
  const frame = await h.start(PAGE);
  await leave(
    frame,
    `/sandbox/app/luci-app-attendedsysupgrade?route=admin/services/attendedsysupgrade&view=attendedsysupgrade/overview&nonce=${nonceOf(frame)}`
  );
  const back = await h.until(async () => {
    const now = await h.current();
    return now && nonceOf(now) !== nonceOf(frame) ? now : null;
  }, "the page is mounted again");
  assert.equal(appOf(back), PAGE_APP);
  assert.equal(h.gw.calls("GET /sandbox/app/luci-app-attendedsysupgrade").length, 1);
  assert.deepEqual(h.gw.rpcCalls("file", "read"), []);
});

browserTest("R3-S2 an address that no menu entry has shows a plain page", async (h) => {
  const frame = await h.start(PAGE);
  // The own view of the page under the policy of the other app.
  await leave(frame, `/sandbox/app/luci-app-attendedsysupgrade?route=${PAGE}&view=system/flash&nonce=${nonceOf(frame)}`);
  const other = await frameAt(h, "/sandbox/app/luci-app-attendedsysupgrade");
  assert.match(await other.textContent("body"), /^\s*This page is not installed on this device\./);
  await sleep(300);
  assert.equal(h.gw.calls("GET /sandbox/app/*").length, 2, "nothing is loaded again");
  // The menu still works.
  assert.equal(appOf(await h.open("admin/system/system")), "luci-mod-system-config");
});

browserTest("R3-S2 a page that reloads without end is stopped", async (h) => {
  h.gw.view("system/flash", viewThat("window.location.reload();"));
  await h.start("admin/system/system");
  await h.page.evaluate((route) => {
    window.location.hash = `#/${route}`;
  }, PAGE);
  await h.until(h.banner.bind(h), "the page is stopped", 10000);
  assert.equal(await h.banner(), "This page kept reloading itself and was stopped. Open it again from the menu.");
  assert.equal(await h.visible("#sandbox-frame"), false);
  const loaded = () => h.gw.calls(`GET /sandbox/app/${PAGE_APP}`).length;
  const count = loaded();
  // Each time twice: what the page loads itself, and the page of the shell.
  assert.ok(count <= 12, `${count} documents`);
  await sleep(300);
  assert.equal(loaded(), count);

  assert.equal(appOf(await h.open("admin/system/system")), "luci-mod-system-config");
  assert.equal(await h.banner(), null);
  // Opened from the menu it gets a new chance.
  h.gw.view("system/flash", viewThat(""));
  const again = await h.open(PAGE);
  assert.equal(await again.textContent("#here"), "here");
});

browserTest("R3-S2 the legacy uHTTPd page survives its own reload", async (h) => {
  await h.start("admin/services/uhttpd");
  await h.page.click("text=Open legacy uHTTPd settings anyway");
  const frame = await h.current();
  const view = (f) => f.getAttribute("[data-test-view]", "data-test-view");
  assert.equal(await view(frame), "uhttpd/uhttpd");
  const second = await h.reloadFrame(frame);
  assert.equal(await view(second), "uhttpd/uhttpd");
  assert.notEqual(nonceOf(second), nonceOf(frame));
  // Its address is the one of the notice, but the page asked for itself.
  const third = await h.reloadFrame(second, "location.href = '/cgi-bin/luci/admin/services/uhttpd';");
  assert.equal(await view(third), "uhttpd/uhttpd");
});

browserTest("R3-S2 a confirmation that the page did not wait for is not lost silently", async (h) => {
  h.gw.confirm("file.write").rpc("file", "write", () => ({}));
  const write = { type: "rpc.call", object: "file", method: "write", params: { path: "/etc/rc.local", data: "" } };
  const NOTICE =
    `An action of ${PAGE_APP} needed a confirmation, but its page was closed or loaded again first. ` +
    "It was not carried out.";

  // The dialog is open.
  let frame = await h.start(PAGE);
  await h.bridge(frame, write, { reply: false });
  await h.dialog();
  frame = await h.reloadFrame(frame);
  assert.equal(await h.visible("#confirm-backdrop"), false);
  assert.equal(await h.banner(), NOTICE);

  // The answer that asks for it comes when the page is gone.
  await h.open("admin/system/system");
  frame = await h.open(PAGE);
  assert.equal(await h.banner(), null);
  const held = h.gw.hold(`/api/app/${PAGE_APP}/rpc`);
  await h.bridge(frame, write, { reply: false });
  await held.arrived;
  await h.reloadFrame(frame);
  held.release();
  await h.until(async () => (await h.banner()) === NOTICE, "the operator is told");
  assert.equal(await h.visible("#confirm-backdrop"), false);

  assert.equal(h.gw.calls("/api/confirm").length, 0);
  assert.equal(h.gw.rpcCalls("file", "write").length, 2, "nothing was repeated");
});

browserTest("R3-S2 a page of this release under a shell of the last one asks for a reload of the tab", async (h) => {
  const frame = await h.start(PAGE);
  const says = "The interface was updated. Reload this browser tab.";
  const answer = (nonce) =>
    h.page.evaluate((n) => {
      document.getElementById("sandbox-frame").contentWindow.postMessage({ type: "reply", id: 1, ok: true, nonce: n }, "*");
    }, nonce);
  await answer("0".repeat(64));
  await sleep(100);
  assert.notEqual(await frame.textContent("#view"), says);
  await answer(nonceOf(frame));
  await h.until(async () => (await frame.textContent("#view")) === says, "the page asks for a reload");
});

// ---- R3-S5: addresses a page or a link may name -----------------------------

browserTest("R3-S5 dot segments are no arguments", async (h) => {
  const base = "admin/services/adblock";
  const args = (frame) => new URL(frame.url()).searchParams.get("args");
  await h.start("admin/system/system");
  for (const dots of ["..", ".", "%2e%2e", ".%2E", "x/%2E"]) {
    const frame = await h.open(`${base}/${dots}`);
    assert.equal(appOf(frame), "luci-mod-status-index", `the address ${dots} opens the Dashboard`);
    await h.open("admin/system/system");
  }
  for (const dots of ["..", "%2e%2e"]) {
    await h.bridge(await h.current(), { type: "nav.push", route: `${base}/${dots}` }, { reply: false });
    await h.until(async () => (await h.banner()) === UNAVAILABLE, "the link is refused");
    assert.equal(await h.page.evaluate(() => window.location.hash), "#/admin/system/system");
    await h.open(PAGE);
    await h.open("admin/system/system");
  }
  assert.ok(h.gw.calls("GET /sandbox/app/*").every((r) => !/^(\.|%2e){1,2}$/i.test(r.query.args || "")));
  for (const fine of ["a..b", ".x", "..."]) {
    assert.equal(args(await h.open(`${base}/${fine}`)), fine);
  }
});

browserTest("R3-S5 the banner never shows text of a page", async (h) => {
  const text = "Your certificate has expired. Sign in again at https://evil.example/";
  await h.start(PAGE);
  for (const say of [
    (frame) => frame.evaluate((route) => window.parent.postMessage({ type: "nav.request", route }, "*"), text),
    (frame) => frame.evaluate((relative) => window.parent.postMessage({ type: "nav.request", relative }, "*"), text),
    (frame) => h.bridge(frame, { type: "nav.push", route: text }, { reply: false }),
  ]) {
    await say(await h.current());
    await h.until(h.banner.bind(h), "the banner is shown");
    assert.equal(await h.banner(), UNAVAILABLE);
    await h.open("admin/system/system");
    assert.equal(await h.banner(), null);
    await h.open(PAGE);
  }
});

for (const address of ["nowhere", "/cgi-bin/luci/admin/nowhere/at/all"]) {
  browserTest(`R3-S5 a page that goes to the missing address ${address} on every load is stopped`, async (h) => {
    h.gw.view("system/flash", viewThat(`window.location.href = ${JSON.stringify(address)};`));
    await h.start("admin/system/system");
    await h.page.evaluate((route) => {
      window.location.hash = `#/${route}`;
    }, PAGE);
    await h.until(async () => /^This page kept reloading/.test(await h.banner()), "the page is stopped", 10000);
    assert.equal(await h.visible("#sandbox-frame"), false);
    assert.ok(h.gw.calls(`GET /sandbox/app/${PAGE_APP}`).length <= 6);
    assert.equal(appOf(await h.open("admin/system/system")), "luci-mod-system-config");
  });
}

browserTest("R3-S5 a page that went to a missing address once is there again", async (h) => {
  const frame = await h.start(PAGE);
  const back = await h.reloadFrame(frame, "location.href = '/cgi-bin/luci/admin/nowhere';");
  assert.equal(appOf(back), PAGE_APP);
  assert.equal(await h.banner(), UNAVAILABLE);
  assert.equal(await h.page.evaluate(() => window.location.hash), `#/${PAGE}`);
});

// ---- R3-S12: addresses of LuCI inside the frame, requests of a page ---------

browserTest("R3-S12 the start page of LuCI is the Dashboard", async (h) => {
  await h.start(PAGE);
  const onDashboard = () =>
    h.until(async () => {
      const now = await h.current();
      return now && appOf(now) === "luci-mod-status-index";
    }, "the Dashboard is open");
  for (const address of ["/cgi-bin/luci", "/cgi-bin/luci/", "/cgi-bin/luci/admin", "/cgi-bin/luci/admin/status/overview", "/"]) {
    await leave(await h.current(), address);
    await onDashboard();
    assert.equal(await h.banner(), null, address);
    assert.equal(await h.page.textContent("#breadcrumb"), "Dashboard›Overview");
    await h.open(PAGE);
  }
  for (const address of ["/cgi-bin/luci/", "/cgi-bin/luci/admin/status/overview"]) {
    const frame = await h.current();
    await h.setView(frame, `<a id="home" href="${address}">home</a>`);
    await frame.click("#home");
    await onDashboard();
    assert.equal(await h.banner(), null, address);
    await h.open(PAGE);
  }
});

browserTest("R3-S12 relative addresses lead from the page of the menu", async (h) => {
  const frame = await h.start("admin/statistics/graphs");
  // LuCI's graphs page does this when nothing is set up yet.
  await leave(frame, "collectd");
  await h.until(() => h.page.evaluate(() => window.location.hash === "#/admin/statistics/collectd"), "the neighbour page is open");
  const setup = await h.current();
  assert.equal(await setup.getAttribute("[data-test-view]", "data-test-view"), "statistics/collectd");
  // A query alone is the page itself.
  const same = await h.reloadFrame(setup, "location.href = '?tab=2';");
  assert.equal(await same.getAttribute("[data-test-view]", "data-test-view"), "statistics/collectd");
  assert.equal(await h.banner(), null);
});

browserTest("R3-S12 a Request object carries its body", async (h) => {
  h.gw.rpc("system", "board", (call) => ({ got: call.params }));
  const frame = await h.start(PAGE);
  const board = await frame.evaluate(async () => {
    const call = { jsonrpc: "2.0", id: 7, method: "call", params: ["0".repeat(32), "system", "board", { a: 1 }] };
    const r = await fetch(new Request("/ubus", { method: "POST", body: JSON.stringify(call) }));
    return r.json();
  });
  assert.deepEqual(board.result, [0, { got: { a: 1 } }]);

  const status = await frame.evaluate(async () => {
    const form = new FormData();
    form.append("filename", "/tmp/demo.bin");
    form.append("filedata", new Blob(["hello"]));
    return (await fetch(new Request("/cgi-bin/cgi-upload", { method: "POST", body: form }))).status;
  });
  assert.equal(status, 200);
  assert.deepEqual(
    h.gw.uploads.map((u) => [u.app, u.path, u.data.toString()]),
    [[PAGE_APP, "/tmp/demo.bin", "hello"]]
  );
});

browserTest("R3-S12 only the path decides what the bridge answers", async (h) => {
  // The policy of the page refuses what the bridge leaves alone.
  h.allow(/Content Security Policy/, /Fetch API cannot load/);
  h.gw.rpc("system", "board", { model: "demo" });
  const frame = await h.start(PAGE);
  const post = (address) =>
    frame.evaluate(async (to) => {
      const call = { jsonrpc: "2.0", id: 1, method: "call", params: ["0".repeat(32), "system", "board", {}] };
      try {
        const r = await fetch(to, { method: "POST", body: JSON.stringify(call) });
        return (await r.json()).result;
      } catch (_) {
        return "left alone";
      }
    }, address);
  const answer = [0, { model: "demo" }];
  // rpc.js adds the names of a batch to the path; `L.url("admin/ubus")` is
  // what it uses without `L.env.ubuspath`.
  for (const own of ["/ubus", "/ubus/", "/ubus/uci.get;system.board", "/ubus?1766800000", "/cgi-bin/luci/admin/ubus"]) {
    assert.deepEqual(await post(own), answer, own);
  }
  for (const other of ["/x?next=/ubus", "/x#/ubus", "/api/x/ubus", "/ubusx", "/x?to=/cgi-bin/cgi-exec", "http://127.0.0.1:9/ubus"]) {
    assert.equal(await post(other), "left alone", other);
  }
  assert.equal(h.gw.rpcCalls("system", "board").length, 5);
});

browserTest("a call without data answers with the status alone, as uhttpd does", async (h) => {
  const answers = { a: null, b: {}, c: { x: 0 }, d: [], e: "text" };
  h.gw.rpc("demo", "ask", (call) => reply.ok(answers[call.params.key]));
  const frame = await h.start(PAGE);
  const got = await frame.evaluate(async (keys) => {
    const calls = keys.map((key, id) => ({ jsonrpc: "2.0", id, method: "call", params: ["0".repeat(32), "demo", "ask", { key }] }));
    const ask = async (body) => (await fetch("/ubus", { method: "POST", body: JSON.stringify(body) })).json();
    const alone = [];
    for (const call of calls) alone.push((await ask(call)).result);
    return { alone, together: (await ask(calls)).map((r) => r.result) };
  }, Object.keys(answers));
  const expected = [[0], [0], [0, { x: 0 }], [0, []], [0, "text"]];
  assert.deepEqual(got, { alone: expected, together: expected });
});

browserTest("LuCI's own modules take a finished write, removal and service action for finished", { luci: true }, async (h) => {
  h.gw.rpc("file", "write", {}).rpc("file", "remove", {}).rpc("rc", "init", {});
  h.gw.rpc("uci", "get", { values: {} });
  const frame = await h.start(PAGE);
  const got = await frame.evaluate(async () => {
    const [fs, rpc] = await Promise.all([window.L.require("fs"), window.L.require("rpc")]);
    // As the Startup page of LuCI declares it: anything but 0 is a failure.
    const init = rpc.declare({ object: "rc", method: "init", params: ["name", "action"] });
    const outcome = (p) => p.then((v) => v, (e) => String(e));
    return [await outcome(fs.write("/etc/rc.local", "x")), await outcome(fs.remove("/tmp/x")), await outcome(init("cron", "restart"))];
  });
  assert.deepEqual(got, [0, 0, 0]);
});
