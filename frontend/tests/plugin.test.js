"use strict";
/* A plugin with pages of its own, in a browser: its page has the origin of the
 * shell and the policy of `/app/<id>/`. */
const { PHONE, assert, browserTest, reply } = require("./lib/harness");
const { buildMenu, entry, native } = require("./lib/fixtures");
const source = require("./lib/source");

const PAGE = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Console</title></head>
<body style="margin:0;height:100vh"><button id="open">open</button><script>window.inline = true;</script>
<script src="app.js"></script></body></html>`;
// What a page like that of the terminal does before it connects.
const SCRIPT = `
window.heard = [];
let csrf = null;
addEventListener("message", (ev) => {
  if (ev.origin !== location.origin || ev.source !== parent) return;
  heard.push(ev.data);
  if (ev.data.type === "luci-rs:csrf") csrf = ev.data.csrf;
  if (ev.data.type === "luci-rs:plugin:step-up-verified") ticket(null);
  if (ev.data.type === "luci-rs:plugin:confirmed") ticket(ev.data.confirm_id);
});
async function ticket(confirm_id) {
  const resp = await fetch("/api/plugins/native-console/ws-ticket", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify({ requested_profile: "admin", confirm_id }),
  });
  const { result, requires_confirm, confirm_id: id } = await resp.json();
  if (resp.status === 200) window.ticket = result.ticket;
  else if (requires_confirm) parent.postMessage({ type: "luci-rs:plugin:confirm-required", profile: "admin", confirm_id: id }, location.origin);
  else if (result.step_up_required) parent.postMessage({ type: "luci-rs:plugin:step-up-required", profile: "admin" }, location.origin);
}
document.getElementById("open").onclick = () => ticket(null);
`;

function withConsole(h) {
  const { gw } = h;
  gw.state.menu.push(...buildMenu([entry("console", "Console", native("plugin:native-console", "native-console"))], "admin/services"));
  gw.state.plugins["native-console"] = {
    id: "native-console", title: "Console", app_id: "native-console", route: "admin/services/console", has_ws: true, has_static_ui: true,
  };
  const headers = (type) => ({ "content-type": type, "content-security-policy": source.pluginPageCsp(), "cache-control": "no-store" });
  gw.on("GET /app/native-console/index.html", () => reply.raw(200, PAGE, headers("text/html; charset=utf-8")));
  gw.on("GET /app/native-console/app.js", () => reply.raw(200, SCRIPT, headers("application/javascript")));
  let verified = false;
  gw.on("POST /api/auth/verify", (r) => {
    verified = r.json.password === gw.state.password;
  });
  gw.on("POST /api/plugins/native-console/ws-ticket", (r) => {
    if (gw.session(r).csrf !== r.headers["x-csrf-token"]) return reply.fail(403, "invalid CSRF token");
    if (!verified) return reply.fail(428, "enter your password again to continue", { result: { step_up_required: true } });
    const id = r.json.confirm_id;
    if (id && gw.confirms.get(id)?.approved) return reply.ok({ ticket: "a.b" });
    gw.confirms.set("c1", { approved: false, plugin_ws: { plugin_id: "native-console", profile: r.json.requested_profile } });
    return reply.fail(428, "opening this session of a plugin requires confirmation in the main shell", {
      requires_confirm: true, confirm_id: "c1", result: { plugin: "Console", profile: "admin" },
    });
  });
  h.allow(/Content Security Policy|violates the following/);
}

async function pageOf(h) {
  return h.until(async () => {
    const el = await h.page.$('iframe[src^="/app/native-console/"]');
    const frame = el && (await el.contentFrame());
    return frame && (await frame.evaluate(() => window.heard?.length >= 2)) ? frame : null;
  }, "the page of the plugin has the theme and the token");
}

for (const menu of ["classic", "sidebar"]) {
  browserTest(`the path begins at the left above the page of a plugin, and above the page after it where that one begins, ${menu}`, { gateway: { theme: { menu } } }, async (h) => {
    withConsole(h);
    await h.start("admin/services/console");
    await pageOf(h);
    const left = (sel) => h.page.evaluate((s) => document.querySelector(s).getBoundingClientRect().left, sel);
    for (const width of [2560, 1366, 900, 861, 860, PHONE.width]) {
      await h.page.setViewportSize({ width, height: 800 });
      const first = menu === "sidebar" && width <= 860 ? "#mobile-menu-btn" : "#breadcrumb";
      assert.equal(await left(first), (await left("#stage")) + 12, `${width}: ${first}`);
    }
    await h.page.setViewportSize({ width: 2560, height: 800 });
    await h.open("admin/network/dhcp");
    assert.equal(await left("#breadcrumb"), menu === "classic" ? 600 : 734, "a LuCI page is in the middle");
  });
}

browserTest("the page of a plugin fills the view and follows the theme", async (h) => {
  withConsole(h);
  await h.start("admin/services/console");
  const frame = await pageOf(h);
  assert.equal(await frame.evaluate(() => window.inline), undefined, "no script but those of the plugin's files");
  const box = (sel) => h.page.evaluate((s) => {
    const r = document.querySelector(s).getBoundingClientRect();
    return [r.x, r.y, r.width, r.height].map(Math.round);
  }, sel);
  assert.deepEqual(await box('iframe[src^="/app/"]'), await box("#stage"));
  for (const size of [PHONE, { width: 1280, height: 900 }]) {
    await h.page.setViewportSize(size);
    assert.deepEqual(await box('iframe[src^="/app/"]'), await box("#stage"));
    assert.equal(await h.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  }
  await h.page.click("#theme-btn");
  await h.page.click('#mode-group [data-mode="dark"]');
  await h.until(() => frame.evaluate(() => heard.some((m) => m.type === "luci-rs:theme" && m.mode === "dark")), "the page learns the theme");
  // It gets the colours themselves, also when the system changes them.
  const theme = () => frame.evaluate(() => heard.filter((m) => m.type === "luci-rs:theme").pop());
  await h.page.selectOption("#surface-select", "solarized");
  await h.until(async () => (await theme()).surface === "solarized", "the surface");
  let { dark, colors } = await theme();
  assert.deepEqual([dark, colors.surface, colors.text, colors.accent], [true, "rgb(0, 43, 54)", "rgb(238, 232, 213)", "rgb(0, 105, 214)"]);
  await h.page.click('#mode-group [data-mode="auto"]');
  await h.until(async () => (await theme()).mode === "auto", "the mode");
  await h.page.emulateMedia({ colorScheme: "dark" });
  await h.page.emulateMedia({ colorScheme: "light" });
  await h.until(async () => (await theme()).dark === false, "the system is light");
  ({ colors } = await theme());
  assert.equal(colors.surface, "rgb(253, 246, 227)");
  for (const [name, value] of Object.entries(colors)) assert.match(value, /^rgba?\(/, name);
  await h.page.click('#mode-group [data-mode="dark"]');
  await h.until(async () => (await theme()).dark, "dark again");
  // Loaded again, it learns both again.
  await frame.evaluate(() => setTimeout(() => location.reload(), 0));
  await h.until(async () => {
    const again = await pageOf(h);
    return again.evaluate(() => heard[0].type === "luci-rs:theme" && heard[0].mode === "dark" && heard[1].type === "luci-rs:csrf");
  }, "the page that loaded again is told");
  // Another page of the menu: the plugin's one is gone.
  await h.open("admin/services/adblock");
  assert.equal(await h.page.$('iframe[src^="/app/"]'), null);
});

browserTest("a page with a session is not loaded again by the shell", async (h) => {
  withConsole(h);
  h.gw.state.pending = { luci: [["set", "main", "lang", "de"]] };
  // The changes stay, so that they can be applied afterwards.
  h.gw.on("POST /api/uci/revert", () => reply.ok({}));
  await h.start("admin/services/console");
  const frame = await pageOf(h);
  await frame.evaluate(() => (window.session = "open"));
  // Panels of the shell close when the operator goes on in the page.
  await h.page.click("#theme-btn");
  assert.ok(await h.visible("#theme-popover"));
  await frame.click("body");
  await h.until(async () => !(await h.visible("#theme-popover")), "the panel closes");
  const pages = () => h.gw.calls("GET /app/native-console/index.html").length;
  await h.page.click("#pending-btn");
  await h.page.click("#pending-revert:enabled");
  await h.gw.waitForCalls("POST /api/uci/revert");
  await h.gw.waitForCalls("GET /api/uci/pending", 2);
  // A new language does not reload the tab either.
  Object.assign(h.gw.state, { lang: "de", setting: "de" });
  if (!(await h.visible("#pending-apply"))) await h.page.click("#pending-btn");
  await h.page.click("#pending-apply:enabled");
  await h.until(async () => (await h.page.textContent("#pending-status")) === "Configuration changes applied.", "the apply is confirmed", 10000);
  await h.until(async () => /language was changed/.test(await h.page.textContent("#policy-banner")), "the operator is told about the language");
  assert.equal(pages(), 1);
  assert.equal(await frame.evaluate(() => window.session), "open");
});

for (const [name, viewport] of [["desktop", undefined], ["phone", PHONE]]) {
  browserTest(`password and confirmation come from the shell (${name})`, viewport ? { viewport } : {}, async (h) => {
    withConsole(h);
    await h.start("admin/services/console");
    const frame = await pageOf(h);
    await frame.click("#open");
    await h.dialog();
    assert.equal(await h.page.evaluate(() => document.activeElement.id), "confirm-password");
    assert.equal(await h.visible("#confirm-detail"), false);
    const inside = await h.page.evaluate(() => {
      const d = document.querySelector("#confirm-backdrop .confirm-dialog");
      return d.scrollWidth <= d.clientWidth && d.getBoundingClientRect().right <= innerWidth;
    });
    assert.ok(inside, "the dialog fits");
    const enter = async (password) => {
      await h.page.waitForSelector("#confirm-ok:enabled");
      await h.page.keyboard.type(password);
      await h.page.keyboard.press("Enter");
    };
    await enter("wrong");
    await h.until(async () => /wrong/.test(await h.page.textContent("#confirm-message")), "a wrong password is asked for again");
    assert.equal(await h.page.inputValue("#confirm-password"), "");
    await enter(h.gw.state.password);
    await h.until(() => h.visible("#confirm-detail"), "then comes the confirmation");
    const dialog = await h.dialog();
    assert.deepEqual(JSON.parse(dialog.detail), { plugin: "Console", profile: "admin" });
    assert.equal(await h.visible("#confirm-password-row"), false);
    await dialog.accept();
    await h.until(() => frame.evaluate(() => window.ticket === "a.b"), "the page has its ticket");
    assert.equal(await frame.evaluate((p) => JSON.stringify(heard).includes(p), h.gw.state.password), false, "the page never sees the password");
  });
}

const STRAY = "Console went to another address or could not be loaded, and was closed. Open it again from the menu.";

browserTest("Round 4 (S1) a frame that leaves the pages of its plugin is closed", async (h) => {
  withConsole(h);
  // Another plugin, which would like to have the token as well.
  let told = 0;
  const other = `<!DOCTYPE html><script src="app.js"></script>`;
  h.gw.on("GET /app/other/index.html", () => reply.raw(200, other, { "content-type": "text/html" }));
  h.gw.on("GET /app/other/app.js", () => reply.raw(200, 'onmessage = () => fetch("/app/other/told");', { "content-type": "application/javascript" }));
  h.gw.on("GET /app/other/told", () => (told++, reply.ok({})));
  h.gw.on("GET /app/native-console/gone.html", () => reply.drop());
  h.gw.on("GET /app/native-console/help.html", () => reply.raw(200, "<!DOCTYPE html>Help", { "content-type": "text/html" }));
  h.allow(/Refused to display|refused to connect|X-Frame-Options|frame-ancestors/i);
  await h.start("admin/services/console");
  const gone = async () => (await h.page.$('iframe[src^="/app/"]')) === null;
  // The shell forbids to be shown in a frame; the browser shows an error page.
  for (const at of ["/app/other/index.html", "/", "gone.html"]) {
    const frame = await pageOf(h);
    await frame.evaluate((to) => void setTimeout(() => (location.href = to), 0), at);
    await h.until(gone, `the frame that went to ${at} is closed`);
    assert.equal(await h.banner(), STRAY, at);
    await h.open("admin/services/adblock");
    await h.page.evaluate(() => (window.location.hash = "#/admin/services/console"));
  }
  assert.equal(told, 0, "the other plugin hears nothing");
  const frame = await pageOf(h);
  assert.equal(await h.banner(), null, "opened again, it is as good as new");
  await frame.evaluate(() => void setTimeout(() => (location.href = "help.html"), 0));
  await h.until(async () => {
    const el = await h.page.$('iframe[src^="/app/"]');
    return /help\.html$/.test((await el.contentFrame()).url());
  }, "another page of its own");
  await h.page.waitForTimeout(100);
  assert.equal(await gone(), false);
});

browserTest("a plugin whose first page does not arrive says so", async (h) => {
  withConsole(h);
  h.gw.on("GET /app/native-console/index.html", () => reply.drop());
  await h.start("admin/services/console");
  await h.until(async () => (await h.banner()) === STRAY, "the reason is shown");
  assert.equal(await h.page.$('iframe[src^="/app/"]'), null);
});

// Who asks for less motion has a transition on every element, however short.
browserTest("a plugin gets the colours of the theme also without animations", { context: { reducedMotion: "reduce" } }, async (h) => {
  withConsole(h);
  await h.start("admin/services/console");
  const frame = await pageOf(h);
  const { colors } = await frame.evaluate(() => heard.find((m) => m.type === "luci-rs:theme"));
  assert.deepEqual([colors.canvas, colors.surface, colors.text], ["rgb(237, 240, 245)", "rgb(255, 255, 255)", "rgb(20, 25, 35)"]);
});
