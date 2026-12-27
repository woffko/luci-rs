"use strict";
/* Menus, panels and dialogs of the shell: what is open at the same time, what
 * lies on top, and what a click, a tap or a key does to it. */
const { DESKTOP, PHONE, TABLET, assert, browserTest, reply } = require("./lib/harness");
const { buildMenu, entry, first, view } = require("./lib/fixtures");

const classic = { theme: { menu: "classic" } };
const section = (route) => `.nav-section[data-section="admin/${route}"]`;
const header = (route) => `${section(route)} .nav-group-btn`;
const listOf = (route) => `${section(route)} .nav-children`;

const focused = (h) => h.page.evaluate(() => document.activeElement.id || document.activeElement.tagName);

/** Search hits that need no backend index. */
const HIT = { kind: "route", target: "admin/network/dhcp", app_id: "luci-mod-network-dhcp", title: "DHCP and DNS", trail: "Network / DHCP and DNS", snippets: [] };
const THEME_HIT = { kind: "action", target: "open:theme", app_id: "luci-rs", title: "Appearance & Color Accent", trail: "luci-rs", snippets: [] };

// ---- the classic bar and the side menu -------------------------------------

browserTest(
  "R3-S8 a list opened in the classic bar keeps no size in the side menu",
  {
    // More entries than fit below the bar, so that the list gets a height.
    viewport: { width: 1400, height: 640 },
    gateway: {
      ...classic,
      menu: buildMenu([
        entry("services", "Services", first, Array.from({ length: 25 }, (_, i) => entry(`s${i}`, `Service ${i}`, view(`s/${i}`, "luci-app-s")))),
        entry("network", "Network", first, [entry("dhcp", "DHCP and DNS", view("network/dhcp", "luci-mod-network-dhcp"))]),
      ]),
    },
  },
  async (h) => {
    await h.start();
    await h.page.hover(header("services"));
    await h.until(() => h.visible(listOf("services")), "the list is open");
    const inBar = await h.box(listOf("services"));
    assert.ok(inBar.bottom <= 640, "in the bar the list ends inside the window");
    await h.mouseAway();
    await h.page.click("#theme-btn");
    await h.page.click('#menu-group [data-menu="sidebar"]');
    await h.until(() => h.page.evaluate(() => !document.documentElement.hasAttribute("data-menu")), "the side menu");
    const last = await h.box(`${listOf("services")} .nav-item:last-child`);
    const next = await h.box(header("network"));
    assert.ok(last.bottom <= next.top, `the entries end at ${last.bottom}, the next section starts at ${next.top}`);
    assert.equal(await h.page.$eval(listOf("services"), (list) => list.style.maxHeight), "");
  }
);

browserTest("R3-S9 widening the window closes the drawer of the narrow one", { viewport: TABLET, touch: false }, async (h) => {
  await h.start();
  await h.page.click("#mobile-menu-btn");
  assert.equal(await h.visible("#nav-catcher"), true);
  await h.page.setViewportSize({ width: 1200, height: 800 });
  await h.until(async () => !(await h.visible("#nav-catcher")), "nothing dims the page");
  assert.equal(await h.onTop("#theme-btn"), true);
});

browserTest("R3-S9 the keyboard of a phone does not close the drawer under its search field", { viewport: TABLET }, async (h) => {
  await h.start();
  await h.page.tap("#mobile-menu-btn");
  await h.page.tap("#sidebar-search");
  await h.page.setViewportSize({ width: TABLET.width, height: 520 });
  await h.page.waitForTimeout(100);
  assert.equal(await h.page.$eval("#sidebar", (s) => s.classList.contains("open")), true);
  assert.equal(await focused(h), "sidebar-search");
});

// ---- the theme panel -------------------------------------------------------

browserTest("R3-S10 a mouse that passes over the classic bar opens no list next to the theme panel", { gateway: classic }, async (h) => {
  await h.start();
  await h.page.click("#theme-btn");
  await h.page.hover(header("system"));
  await h.page.waitForTimeout(100);
  assert.equal(await h.visible("#theme-popover"), true);
  assert.equal(await h.visible(listOf("system")), false);
  // One click is enough to go from the panel to the list.
  await h.page.click(header("system"));
  assert.equal(await h.visible("#theme-popover"), false);
  assert.equal(await h.visible(listOf("system")), true);
});

browserTest("R3-S10 the keyboard opens a list in place of the theme panel", { gateway: classic }, async (h) => {
  await h.start();
  await h.page.click("#theme-btn");
  await h.page.focus(header("system"));
  await h.page.keyboard.press("ArrowDown");
  assert.equal(await h.visible("#theme-popover"), false);
  assert.equal(await h.visible(listOf("system")), true);
});

browserTest("R3-S10 on a phone the theme panel gives way to a list of the classic bar", { viewport: PHONE, gateway: classic }, async (h) => {
  await h.start();
  await h.page.tap("#theme-btn");
  const panel = await h.box("#theme-popover");
  assert.ok(panel.top >= (await h.box("#sidebar")).bottom, "the panel stands below the bar");
  assert.equal(await h.onTop("#theme-popover"), true);
  await h.page.tap(header("network"));
  assert.equal(await h.visible("#theme-popover"), false);
  assert.equal(await h.onTop(`${listOf("network")} .nav-item`), true);
});

browserTest("R3-S10 a click next to the theme panel closes it", async (h) => {
  await h.start();
  await h.page.click("#theme-btn");
  await h.page.click("#breadcrumb");
  assert.equal(await h.visible("#theme-popover"), false);
  await h.page.click("#theme-btn");
  await h.page.click("#theme-btn");
  assert.equal(await h.visible("#theme-popover"), false, "its own button closes it as well");
});

browserTest("R3-S10 a click into the page closes the theme panel and the search hits", async (h) => {
  h.gw.state.search = [HIT];
  const frame = await h.start();
  await h.page.click("#theme-btn");
  await frame.click("h2");
  await h.until(async () => !(await h.visible("#theme-popover")), "the panel is closed");
  await h.page.fill("#sidebar-search", "dhcp");
  await h.until(() => h.visible("#sidebar-search-results"), "the hits are shown");
  await frame.click("h2", { position: { x: 500, y: 5 } });
  await h.until(async () => !(await h.visible("#sidebar-search-results")), "the hits are closed");
});

for (const menu of ["sidebar", "classic"]) {
  browserTest(`R3-S10 a tap on the page closes the theme panel, phone, ${menu}`, { viewport: PHONE, gateway: { theme: { menu } } }, async (h) => {
    await h.start();
    await h.page.tap("#theme-btn");
    assert.equal(await h.visible("#theme-popover"), true);
    await h.page.touchscreen.tap(195, PHONE.height - 14);
    await h.until(async () => !(await h.visible("#theme-popover")), "the panel is closed");
  });
}

browserTest("work inside the theme panel keeps it open", async (h) => {
  await h.start();
  await h.page.click("#theme-btn");
  const stored = async (act, field, value) => {
    await act();
    await h.until(() => h.gw.state.theme.config[field] === value, `${field} is ${value}`);
    assert.equal(await h.visible("#theme-popover"), true, `after ${field}`);
  };
  await stored(() => h.page.selectOption("#surface-select", "sand"), "surface", "sand");
  await stored(() => h.page.click("#ha-accent-toggle"), "ha_role_accent", true);
  await stored(() => h.page.click('#accent-swatches [title="red"]'), "accent", "red");
  await h.page.fill("#custom-hex-input", "#112233");
  await stored(() => h.page.click("#custom-hex-apply"), "accent", "#112233");
  await stored(() => h.page.click('#menu-group [data-menu="classic"]'), "menu", "classic");
  await h.page.mouse.move(400, 700);
  await h.page.mouse.wheel(0, 200);
  await h.page.waitForTimeout(100);
  assert.equal(await h.visible("#theme-popover"), true, "after a turn of the wheel over the page");
});

browserTest("the button of the settings page and the search open the theme panel", async (h) => {
  h.gw.state.search = [THEME_HIT];
  await h.start("admin/services/luci-rs");
  await h.page.click("text=Appearance & Color Accent…");
  assert.equal(await h.visible("#theme-popover"), true);
  await h.page.keyboard.press("Escape");
  assert.equal(await h.visible("#theme-popover"), false);
  await h.page.fill("#sidebar-search", "appearance");
  await h.page.click("#sidebar-search-results .search-hit");
  assert.equal(await h.visible("#theme-popover"), true);
  assert.equal(await h.visible("#sidebar-search-results"), false);
});

browserTest("the theme panel opens in the place of the pending changes", async (h) => {
  h.gw.state.search = [THEME_HIT];
  h.gw.state.pending = { network: [["set", "lan", "mtu", "1500"]] };
  await h.start();
  await h.page.click("#pending-btn");
  await h.page.keyboard.press("Control+k");
  await h.page.fill("#cmdk-input", "appearance");
  await h.page.click("#cmdk-results .search-hit");
  assert.equal(await h.onTop("#theme-popover"), true);
  assert.equal(await h.visible("#pending-drawer"), false);
});

// ---- the search below the menu ---------------------------------------------

browserTest("R3-S10 an answer to a search that was left opens nothing", async (h) => {
  h.gw.state.search = [HIT];
  await h.start();
  const hold = h.gw.hold("GET /api/search");
  await h.page.fill("#sidebar-search", "dhcp");
  await hold.arrived;
  await h.page.click("#breadcrumb");
  const answered = h.page.waitForResponse((r) => r.url().includes("/api/search"));
  hold.release();
  await answered;
  await h.page.waitForTimeout(100);
  assert.equal(await h.visible("#sidebar-search-results"), false);
});

browserTest("an answer to a search that was emptied opens nothing", async (h) => {
  h.gw.state.search = [HIT];
  await h.start();
  const hold = h.gw.hold("GET /api/search");
  await h.page.fill("#sidebar-search", "dhcp");
  await hold.arrived;
  await h.page.fill("#sidebar-search", "");
  await h.page.waitForTimeout(150);
  const answered = h.page.waitForResponse((r) => r.url().includes("/api/search"));
  hold.release();
  await answered;
  await h.page.waitForTimeout(100);
  assert.equal(await h.visible("#sidebar-search-results"), false);
});

for (const width of [390, 320]) {
  browserTest(`the search hits fit into the drawer of a phone, ${width} px`, { viewport: { ...PHONE, width } }, async (h) => {
    h.gw.state.search = [THEME_HIT, HIT];
    await h.start();
    await h.page.tap("#mobile-menu-btn");
    await h.page.fill("#sidebar-search", "dhcp");
    await h.until(() => h.visible("#sidebar-search-results .search-hit"), "the hits are shown");
    await h.until(async () => (await h.box("#sidebar")).left === 0, "the drawer stands still");
    const drawer = await h.box("#sidebar");
    const hits = await h.box("#sidebar-search-results");
    assert.ok(hits.left >= drawer.left && hits.right <= drawer.right, JSON.stringify({ drawer, hits }));
    // The tap on this hit closes the drawer and opens the panel.
    await h.page.tap("#sidebar-search-results .search-hit");
    assert.equal(await h.visible("#theme-popover"), true);
    assert.equal(await h.visible("#nav-catcher"), false);
  });
}
