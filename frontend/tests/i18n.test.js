"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { DESKTOP, PHONE, assert, browserTest, reply, sleep } = require("./lib/harness");
const { ROOT } = require("./lib/source");
const { hash, testCatalog } = require("../../tools/i18n/test-catalog");
const PO = path.join(ROOT, "openwrt/luci-rs/po");
const WEB = "admin/services/luci-rs";
const SYSTEM = "admin/system/system";
const SERVICES = '[data-section="admin/services"]';
const SERVER = '[data-route="' + WEB + '"]';
const SWITCH = ".lrs-card:first-child button.btn-primary";
const feed = process.env.LUCI_RS_LUCI_FEED;

function select(h, lang) {
  const state = h.gw.state;
  const titles = nodes => nodes.flatMap(n => [n.title, ...titles(n.children)]).filter(Boolean);
  const own = lang === "test"
    ? testCatalog(path.join(PO, "templates/luci-rs.pot"), { pseudo: true, titles: titles(state.menu) })
    : testCatalog(path.join(PO, lang, "luci-rs.po"));
  const stock = ["ru", "de"].includes(lang) && feed ? testCatalog(path.join(feed, "modules/luci-base/po", lang, "base.po")) : {};
  const apps = {};
  if (["ru", "de"].includes(lang) && feed) {
    for (const app of ["adblock", "attendedsysupgrade", "unbound", "statistics", "ttyd"]) {
      const file = path.join(feed, "applications/luci-app-" + app, "po", lang, app + ".po");
      if (fs.existsSync(file)) Object.assign(apps, testCatalog(file));
    }
  }
  const i18n = { ...own, ...apps, ...stock };
  const code = ({ pt_BR: "pt-br", zh_Hans: "zh-cn" })[lang] || lang;
  Object.assign(state, { lang: code, setting: code.replace("-", "_"), i18n });
  return id => i18n[hash(id)] || id;
}

async function shot(h, name) {
  const dir = process.env.LUCI_RS_SCREENSHOTS;
  if (!dir) return;
  const file = [h.gw.state.lang, h.page.viewportSize().width, name].join("-") + ".png";
  await h.page.screenshot({ path: path.join(dir, file), animations: "disabled" });
}

async function openServices(h) {
  const heading = SERVICES + " .nav-group-btn";
  if (h.page.viewportSize().width === PHONE.width) await h.page.tap(heading);
  else await h.page.hover(heading);
  await h.page.waitForSelector(SERVER, { state: "visible" });
}

for (const viewport of [DESKTOP, PHONE]) {
  for (const lang of ["ru", "de"]) {
    browserTest(lang + " login, menu, server settings and port confirmation at " + viewport.width,
      { viewport, gateway: { theme: { menu: "classic" } } }, async h => {
        const tr = select(h, lang);
        await h.openLogin("/#/" + WEB);
        await h.page.waitForSelector('html[lang="' + lang + '"]');
        assert.equal(await h.page.textContent("#login-submit"), tr("Sign in"));
        assert.ok((await h.page.textContent("#login-form")).includes(tr("Password")));
        await shot(h, "login");
        await h.page.fill("#login-pass", "wrong");
        await h.page.click("#login-submit");
        await h.page.waitForSelector("#login-error:not(.hidden)");
        assert.equal(await h.page.textContent("#login-error"), tr("invalid username or password"));
        await h.login();
        await h.page.waitForSelector(SWITCH);
        assert.equal(await h.page.getAttribute("#sidebar-search", "placeholder"), tr("Search settings…"));
        assert.equal(await h.page.getAttribute("#sidebar", "aria-label"), tr("Main navigation"));
        assert.equal(await h.page.textContent(SERVER), tr("Web Server (luci-rs)"));
        assert.equal(await h.page.textContent(SERVICES + " .nav-group-btn"), tr("Services"));
        if (feed) assert.notEqual(tr("Services"), "Services");
        assert.ok((await h.page.textContent("#breadcrumb")).includes(tr("Web Server (luci-rs)")));
        assert.equal(await h.page.textContent(".lrs-card h3"), tr("Web Server & Port Mode"));
        await fits(h, "#stage, .lrs-page, .lrs-card, .lrs-card-head, .lrs-page button");
        await openServices(h);
        await shot(h, "menu");
        await h.page.click(SERVER);
        await h.page.locator(SWITCH).first().click();
        const dialog = await h.dialog();
        assert.equal(dialog.title, tr("Replace LuCI on port 443?"));
        assert.equal(dialog.message, tr("uhttpd will be stopped and disabled, luci-rs will take over HTTPS :443 (and HTTP :80 -> :443 redirect), and your browser will redirect automatically. If port 443 fails to bind, luci-rs rolls back to :8443."));
        assert.equal(JSON.parse(dialog.detail).action, "replace_luci_on_443");
        await h.page.waitForSelector("#confirm-ok:enabled");
        await shot(h, "dialog");
        await dialog.cancel();
      });
  }
}

browserTest("translated search result, frame and menu.get keep distinct display and route keys", async h => {
  const tr = select(h, "ru");
  const frame = await h.start(SYSTEM);
  assert.deepEqual(await frame.evaluate(() => [document.documentElement.lang, _(""), _("Username")]), ["ru", "", tr("Username")]);
  if (feed) {
    const actual = await frame.evaluate(() => N_(2, "1 flag", "%d flags", "nft amount of flags"));
    assert.equal(actual, h.gw.state.i18n[hash("1 flag", "nft amount of flags", 1)]);
  }
  const { menu } = await h.bridge(frame, { type: "menu.get" });
  assert.equal(menu.children.admin.children.services.children["luci-rs"].title, "Web Server (luci-rs)");
  const title = tr("Web Server (luci-rs)");
  h.gw.state.search = [{ kind: "route", target: WEB, app_id: "luci-rs-admin", title, trail: tr("Services") + " / " + title, snippets: [tr("TLS certificate")] }];
  await h.page.keyboard.press("Control+k");
  await h.page.fill("#cmdk-input", tr("TLS certificate"));
  await h.gw.waitForCalls("GET /api/search");
  await h.page.locator("#cmdk-results .search-hit").filter({ hasText: tr("TLS certificate") }).first().waitFor();
  assert.equal(h.gw.calls("GET /api/search").at(-1).query.lang, "ru");
  const result = h.page.locator("#cmdk-results .search-hit").filter({ hasText: title }).first();
  assert.ok((await result.textContent()).includes(tr("TLS certificate")));
  await result.click();
  await h.page.waitForSelector(SWITCH);
  assert.ok(h.page.url().endsWith("#/" + WEB));
});

browserTest("the stock LuCI runtime uses the frame catalog for plurals, tabs and empty strings", { luci: true }, async h => {
  const tr = select(h, "ru");
  h.gw.rpc("uci", "get", () => ({ values: { main: { ".type": "core", lang: "ru" } } }))
    .rpc("uci", "changes", () => ({ changes: {} }))
    .rpc("luci", "getFeatures", () => ({}))
    .rpc("file", "list", () => ({ entries: [] }));
  h.gw.view("status/syslog", "'use strict'; 'require view'; return view.extend({ render() { return E('p', {id:'sample'}, _('Username')); } });");
  const frame = await h.start("admin/status/logs/syslog");
  await frame.waitForSelector("#sample");
  assert.equal(await frame.textContent("#sample"), tr("Username"));
  assert.equal(await h.page.textContent("#route-tabs .route-tab.active"), tr("System Log"));
  assert.equal(await frame.evaluate(() => _("")), "");
  const forms = await frame.evaluate(() => [1, 2, 5].map(n => N_(n, "1 flag", "%d flags", "nft amount of flags")));
  assert.deepEqual(forms, [0, 1, 2].map(i => h.gw.state.i18n[hash("1 flag", "nft amount of flags", i)]));
});

for (const source of ["drawer", "page"]) {
  browserTest("a confirmed language change from the " + source + " retains route, icons and folded sections", async h => {
    select(h, "ru");
    h.gw.state.pending = { luci: [["set", "main", "lang", "de"]] };
    const frame = await h.start(SYSTEM);
    const icon = () => h.page.$eval(SERVICES + " .nav-ico", node => node.outerHTML);
    const before = await icon();
    await h.page.click(SERVICES + " .nav-group-btn");
    const collapsed = SERVICES + ".collapsed";
    await h.page.waitForSelector(collapsed);
    const hold = h.gw.hold("POST /api/uci/confirm");
    if (source === "drawer") {
      await h.page.click("#pending-btn");
      await h.page.click("#pending-apply");
    } else await h.bridge(frame, { type: "uci.apply", rollback: true }, { reply: false });
    await hold.arrived;
    const tr = select(h, "de");
    assert.equal(h.gw.calls("GET /api/ui/language").length, 0);
    hold.release();
    await h.page.waitForSelector('html[lang="de"] #app-shell:not(.hidden)');
    assert.ok(h.page.url().endsWith("#/" + SYSTEM));
    assert.equal(await h.page.textContent(SERVER), tr("Web Server (luci-rs)"));
    assert.equal(await icon(), before);
    assert.ok(await h.visible(collapsed));
    assert.deepEqual(await h.page.evaluate(() => JSON.parse(localStorage.getItem("luci-rs.nav.collapsed"))), ["admin/services"]);
  });
}

browserTest("another luci.main setting never reloads the document", async h => {
  select(h, "de");
  const frame = await h.start(SYSTEM);
  h.gw.state.pending = { luci: [["set", "main", "accent", "blue"]] };
  await h.bridge(frame, { type: "uci.apply", rollback: true });
  assert.equal(h.gw.calls("GET /api/ui/language").length, 0);
  assert.equal(h.gw.calls("GET /api/bootstrap").length, 1);
});

browserTest("login stays usable while the catalog is stalled and ignores a late answer", async h => {
  select(h, "ru");
  const hold = h.gw.hold("GET /api/i18n/ru");
  await h.openLogin();
  await hold.arrived;
  await h.page.fill("#login-user", "operator");
  await sleep(400);
  hold.release();
  await sleep(80);
  assert.equal(await h.page.textContent("#login-submit"), "Sign in");
  await h.login();
  assert.equal(await h.page.getAttribute("html", "lang"), "ru");
});

browserTest("a failed language lookup cannot prevent login", async h => {
  h.gw.on("GET /api/ui/language", () => reply.fail(502, "offline"));
  await h.openLogin();
  await h.login();
  assert.equal(h.gw.calls("GET /api/auth/session").length, 2);
});

for (const code of ["uk", "fr", "it", "es", "pl", "pt_BR", "zh_Hans"]) {
  browserTest(code + " settings and confirmation fit a phone", { viewport: PHONE }, async h => {
    const tr = select(h, code);
    await h.start(WEB);
    await h.page.waitForSelector(SWITCH);
    await fits(h, "#stage, .lrs-page, .lrs-card, .lrs-card-head, .lrs-page button");
    await h.page.locator(SWITCH).first().click();
    assert.equal((await h.dialog()).title, tr("Replace LuCI on port 443?"));
    await fits(h, "#confirm-backdrop .confirm-dialog, #confirm-message, #confirm-title, #confirm-ok, #confirm-cancel");
  });
}

for (const code of ["ru", "uk", "de", "fr", "it", "es", "pl", "pt_BR", "zh_Hans"]) {
  browserTest(code + " sessions, changes and page title stay readable on a phone", { viewport: PHONE }, async h => {
    select(h, code);
    h.gw.state.pending = { system: [["set", "cfg01e48a", "hostname", "router"]] };
    h.gw.state.otherSessions = [{ mgmt_id: "b".repeat(32), username: "root", client_ip: "192.168.100.123", remaining_secs: 3000, current: false }];
    await h.start(WEB);
    await h.page.waitForSelector(".lrs-table button");
    // No word, address or label is broken in two.
    const broken = await h.page.$$eval(".lrs-table :is(td, td *)", nodes => nodes.filter(node => {
      const range = document.createRange();
      range.selectNodeContents(node);
      return new Set([...range.getClientRects()].map(r => Math.round(r.bottom))).size > 1 && !node.children.length;
    }).map(node => node.textContent));
    assert.deepEqual(broken, []);
    await fits(h, ".lrs-table, .lrs-table tr, .lrs-table td, .lrs-table button");
    // The bar has room for the title of the page only.
    await h.page.waitForSelector("#pending-btn:not(.hidden)");
    assert.equal(await h.page.$$eval(".breadcrumb :is(.crumb-muted, .crumb-sep)", nodes => nodes.filter(n => n.getClientRects().length).length), 0);
    await h.page.click("#pending-btn");
    const [revert, apply] = [await h.box("#pending-revert"), await h.box("#pending-apply")];
    assert.ok(apply.left - revert.right >= 11.5, code + ": " + (apply.left - revert.right));
  });
}

async function fits(h, selector) {
  const failures = await h.page.$$eval(selector, nodes => nodes.flatMap(node => {
    const rect = node.getBoundingClientRect();
    if (!rect.width || !rect.height) return [];
    return rect.left < -1 || rect.right > innerWidth + 1 || node.scrollWidth > node.clientWidth + 1
      ? [[node.id || node.className, node.clientWidth, node.scrollWidth, rect.left, rect.right]] : [];
  }));
  assert.deepEqual(failures, [], selector);
}

for (const viewport of [PHONE, DESKTOP]) {
  for (const menu of ["classic", "sidebar"]) {
    browserTest("40% longer labels fit the " + menu + " and dialog at " + viewport.width, { viewport, gateway: { theme: { menu } } }, async h => {
      select(h, "test");
      await h.start(WEB);
      await h.page.waitForSelector(SWITCH);
      if (menu === "classic") await openServices(h);
      else if (viewport === PHONE) {
        await h.page.tap("#mobile-menu-btn");
        await h.until(async () => (await h.box("#sidebar")).left >= -1, "the drawer has finished sliding in");
      }
      await h.page.waitForSelector(SERVER);
      await fits(h, "#sidebar, #nav-tree, .nav-item, .nav-group-btn, .nav-children");
      await h.page.click(SERVER);
      await h.page.locator(SWITCH).first().click();
      await h.dialog();
      await fits(h, "#confirm-backdrop .confirm-dialog, #confirm-message, #confirm-title, #confirm-detail, #confirm-backdrop .confirm-actions, #confirm-ok, #confirm-cancel");
      await h.page.click("#confirm-cancel");
      await fits(h, "html, #stage, .topbar, .lrs-page, .lrs-card, .lrs-card-head, .lrs-page button");
    });
  }
}
