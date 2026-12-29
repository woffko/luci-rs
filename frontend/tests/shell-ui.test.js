"use strict";
/* Menus, panels and dialogs of the shell: what is open at the same time, what
 * lies on top, and what a click, a tap or a key does to it. */
const { DESKTOP, PHONE, TABLET, assert, browserTest, reply } = require("./lib/harness");
const fixtures = require("./lib/fixtures");
const { buildMenu, entry, first, view } = fixtures;

const classic = { theme: { menu: "classic" } };
const section = (route) => `.nav-section[data-section="admin/${route}"]`;
const header = (route) => `${section(route)} .nav-group-btn`;
const listOf = (route) => `${section(route)} .nav-children`;

const focused = (h) => h.page.evaluate(() => document.activeElement.id || document.activeElement.tagName);

/** Search hits that need no backend index. */
const HIT = { kind: "route", target: "admin/network/dhcp", app_id: "luci-mod-network-dhcp", title: "DHCP and DNS", trail: "Network / DHCP and DNS", snippets: [] };
const THEME_HIT = { kind: "action", target: "open:theme", app_id: "luci-rs", title: "Appearance & Color Accent", trail: "luci-rs", snippets: [] };

// ---- the name of the device --------------------------------------------------

browserTest("a host name of common length has one line over the menu, and a very long one pushes nothing aside", {}, async (h) => {
  const names = ["OpenWrt", "siteXXXNETWORKsecondary", "gateway-in-the-server-room-on-the-second-floor-of-the-main-house"];
  for (const menu of ["sidebar", "classic"]) {
    for (const viewport of [DESKTOP, PHONE]) {
      for (const [i, name] of names.entries()) {
        Object.assign(h.gw.state, { hostname: name, theme: { ...fixtures.theme({ menu }), ha_role: "maintenance" } });
        await h.page.setViewportSize({ width: viewport.width, height: viewport.height });
        await h.start();
        if (menu === "sidebar" && viewport === PHONE) await h.page.click("#mobile-menu-btn");
        const where = `${menu}, ${viewport.width}, ${name.length} characters`;
        assert.equal(await h.page.textContent("#brand-name"), name);
        // In one go: the drawer of the phone may still be moving.
        const { lines, size, bar, text, badge, version, cut, wide } = await h.page.evaluate(() => {
          const [bar, text, badge, version] = ["sidebar", "brand-name", "ha-badge", "brand-version"].map((id) => document.getElementById(id));
          const box = (el) => el.getBoundingClientRect().toJSON();
          const rows = (el) => {
            const range = document.createRange();
            range.selectNodeContents(el);
            return range.getClientRects();
          };
          return { lines: new Set([...rows(text)].map((r) => Math.round(r.top))).size, size: parseFloat(getComputedStyle(text).fontSize), bar: box(bar), text: box(text), badge: box(badge), version: box(version), cut: text.scrollHeight > text.clientHeight + 1 || text.scrollWidth > text.clientWidth + 1, wide: document.documentElement.scrollWidth > innerWidth };
        });
        if (i < 2) assert.deepEqual([lines, cut], [1, false], `${where}: the whole name is on one line`);
        assert.ok(i === 0 ? size === 15.5 : size >= 11, `${where}: ${size} px`);
        assert.ok(text.bottom - text.top < 42, `${where}: two lines at most`);
        assert.ok(text.right <= badge.left || text.bottom <= badge.top, `${where}: the role lies beside or below the name`);
        assert.ok(text.right <= bar.right && badge.right <= bar.right, `${where}: both are inside the menu`);
        assert.ok(version.width > 40 && version.top >= text.bottom && (version.right <= badge.left || version.bottom <= badge.top), `${where}: the version is below the name, and nothing lies on it`);
        assert.equal(wide, false, where);
      }
    }
  }
});

browserTest("the version leads to the project on GitHub, in a tab of its own", {}, async (h) => {
  for (const menu of ["sidebar", "classic"]) {
    h.gw.state.theme = fixtures.theme({ menu });
    await h.start();
    const link = await h.page.evaluate(() => {
      const a = document.getElementById("brand-link");
      const box = a.getBoundingClientRect();
      const hit = document.elementFromPoint((box.left + box.right) / 2, box.bottom - 2);
      return { href: a.href, target: a.target, rel: a.rel, text: a.textContent.replace(/\s+/g, " ").trim(), height: box.height, hit: a.contains(hit) };
    });
    assert.deepEqual([link.href, link.target, link.rel, link.hit], ["https://github.com/woffko/luci-rs", "_blank", "noopener noreferrer", true], menu);
    assert.match(link.text, /^luci-rs \d+\.\d+\.\d+/);
    assert.ok(link.height >= 20, `${menu}: ${link.height} px high`);
  }
});

browserTest("a host name of common length has one line on the log-in form, and a long one stays inside", {}, async (h) => {
  for (const [name, lines] of [["siteXXXNETWORKsecondary", 1], ["gateway-in-the-server-room-on-the-second-floor-of-the-main-house", 3]]) {
    h.gw.state.hostname = name;
    for (const viewport of [DESKTOP, PHONE]) {
      await h.page.setViewportSize({ width: viewport.width, height: viewport.height });
      await h.page.goto(h.gw.url);
      await h.until(async () => (await h.page.textContent("#login-name")) === name, "the name is on the form");
      const [form, text] = [await h.box("#login-form"), await h.box("#login-name")];
      assert.ok(text.right <= form.right && text.left >= form.left, `${viewport.width}: ${text.left} to ${text.right}`);
      assert.ok(text.bottom - text.top < lines * 30, `${viewport.width}: ${text.bottom - text.top} px high`);
      assert.equal(await h.page.evaluate(() => document.querySelector("#login-name").scrollWidth <= document.querySelector("#login-form").clientWidth), true);
      assert.equal(await h.page.title(), `${name} — luci-rs`);
    }
  }
});

browserTest("the host name takes the space that a wider window gives it", {}, async (h) => {
  const size = () => h.page.evaluate(() => parseFloat(getComputedStyle(document.getElementById("brand-name")).fontSize));
  Object.assign(h.gw.state, { hostname: "siteXXXNETWORKsecondary", theme: { ...fixtures.theme({ menu: "classic" }), ha_role: "backup" } });
  await h.page.setViewportSize({ width: PHONE.width, height: PHONE.height });
  await h.start();
  const small = await size();
  await h.page.setViewportSize({ width: DESKTOP.width, height: DESKTOP.height });
  await h.until(async () => (await size()) > small, "the type grows with the window");
});

browserTest("without a host name the program is named, on the form and over the menu", {}, async (h) => {
  const heading = () => h.page.evaluate(() => [...["login-name", "brand-name", "brand-sub"].map((id) => document.getElementById(id).textContent), document.title]);
  for (const hostname of [null, ""]) {
    h.gw.state.hostname = hostname;
    await h.context.clearCookies();
    await h.page.goto(h.gw.url);
    await h.until(() => h.gw.calls("GET /api/i18n/:lang").length || h.gw.calls("GET /api/i18n/en").length, "the form has its language");
    assert.equal(await h.visible("#login-form"), true);
    assert.deepEqual(await heading(), ["luci-rs", "luci-rs", "OpenWrt", "luci-rs — OpenWrt"]);
    await h.start();
    assert.deepEqual(await heading(), ["luci-rs", "luci-rs", "OpenWrt", "luci-rs — OpenWrt"]);
  }
});

// ---- the classic bar and the side menu -------------------------------------

browserTest("the entries of the classic bar are in the middle of the window", { gateway: classic }, async (h) => {
  for (const [width, lines] of [[2560, 1], [1920, 1], [1366, 1], [1024, 2], [PHONE.width, 3]]) {
    await h.page.setViewportSize({ width, height: 800 });
    await h.start();
    const { entries, ends, bar } = await h.page.evaluate(() => {
      const boxes = (sel) => [...document.querySelectorAll(sel)].filter((el) => el.offsetWidth).map((el) => el.getBoundingClientRect().toJSON());
      return { entries: boxes("#nav-tree > *"), ends: boxes(".sidebar-header, .sidebar-search-wrap, .user-chip, .sidebar-logout"), bar: boxes("#sidebar")[0] };
    });
    for (const top of new Set(entries.map((e) => e.top))) {
      const line = entries.filter((e) => e.top === top);
      const middle = (line[0].left + line.at(-1).right) / 2;
      assert.ok(Math.abs(middle - width / 2) < 2, `${width}: the middle of a line is at ${middle}`);
    }
    for (const e of entries) for (const o of ends) {
      assert.ok(e.right <= o.left || o.right <= e.left || e.bottom <= o.top || o.bottom <= e.top, `${width}: nothing lies on an entry`);
    }
    assert.ok(width - ends.at(-1).right < 20, `${width}: the log-out is at the right edge`);
    assert.ok(bar.height < lines * 48, `${width}: ${bar.height} px high`);
  }
});

browserTest("the search field stands after the entries of the classic bar and above those of the side menu", { gateway: classic }, async (h) => {
  h.gw.state.search = [HIT];
  const order = () => h.page.evaluate(() => {
    const [field, entries, end] = ["sidebar-search", "nav-tree", "logout-btn"].map((id) => document.getElementById(id));
    const before = (a, b) => Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    return { afterEntries: before(entries, field), beforeEnd: before(field, end) };
  });
  for (const width of [2560, 1600, 1401]) {
    await h.page.setViewportSize({ width, height: 800 });
    await h.start();
    const [last, field, end] = [await h.box("#nav-tree > :last-child"), await h.box(".sidebar-search-wrap"), await h.box(".user-chip")];
    assert.ok(field.left >= last.right && field.left - last.right < 30, `${width}: the entries end at ${last.right}, the field begins at ${field.left}`);
    assert.ok(field.right <= end.left && field.right - field.left >= 150, `${width}: the field ends at ${field.right}, the user begins at ${end.left}`);
    assert.ok(Math.abs((field.top + field.bottom) / 2 - (last.top + last.bottom) / 2) < 3, `${width}: on one line with the entries`);
    await h.page.fill("#sidebar-search", "dhcp");
    await h.until(() => h.visible("#sidebar-search-results .search-hit"), "the hits are shown");
    const hits = await h.box("#sidebar-search-results");
    assert.ok(Math.abs(hits.left - field.left) < 1.5 && hits.right <= width && hits.top >= field.bottom, `${width}: the hits lie at ${JSON.stringify(hits)}`);
    assert.ok(hits.right - hits.left > 280, `${width}: the hits are ${hits.right - hits.left} px wide`);
    assert.deepEqual(await order(), { afterEntries: true, beforeEnd: true }, "Tab goes the same way");
    await h.page.press("#sidebar-search", "Escape");
    assert.equal(await h.visible("#sidebar-search-results"), false, "Escape closes the hits");
  }
  await h.page.click("#theme-btn");
  await h.page.click('#menu-group button[data-menu="sidebar"]');
  await h.until(async () => (await h.box("#sidebar")).right < 300, "the menu is at the side");
  assert.deepEqual(await order(), { afterEntries: false, beforeEnd: true });
  assert.ok((await h.box(".sidebar-search-wrap")).bottom <= (await h.box("#nav-tree")).top, "the field is above the entries");
  await h.page.click('#menu-group button[data-menu="classic"]');
  await h.until(async () => (await h.box("#sidebar")).right > 1300, "the menu is a bar");
  assert.deepEqual(await order(), { afterEntries: true, beforeEnd: true });
});

for (const menu of ["classic", "sidebar"]) {
  browserTest(`the path and the tabs begin where the body of the page begins, ${menu}`, { gateway: { theme: { menu } } }, async (h) => {
    const bodyOf = async (frame) => {
      if (!frame) return h.page.evaluate(() => document.querySelector("#overview-host > *").getBoundingClientRect().left);
      const { left, width } = await h.box("#sandbox-frame");
      // The frame is a process of its own and hears of its new width later.
      await frame.waitForFunction((w) => window.innerWidth === w, width);
      return left + (await frame.evaluate(() => document.getElementById("maincontent").getBoundingClientRect().left));
    };
    const pages = [["admin/status/logs/syslog", true], ["admin/network/dhcp", false], ["admin/services/luci-rs", false], ["admin/services/uhttpd", false], ["admin/status/overview", false]];
    // On both sides of 720, 860 and 988: there the edge of a LuCI page or the menu changes.
    const widths = [2560, 1700, 1500, 1366, 1024, 989, 988, 861, 860, 721, 720, PHONE.width];
    for (const [route, hasTabs] of pages) {
      await h.page.setViewportSize({ width: widths[0], height: 800 });
      await h.start(route);
      const frame = await h.current();
      const bodies = new Map();
      for (const width of widths) {
        await h.page.setViewportSize({ width, height: 800 });
        const where = `${width}, ${route}`;
        const near = (left, what, of) => assert.ok(Math.abs(left - of) < 1.5, `${where}: ${what} at ${left}, the body at ${of}`);
        const body = await bodyOf(frame);
        bodies.set(width, body);
        const [path, buttons] = [await h.box("#breadcrumb"), await h.box(".topbar-right")];
        if (menu === "sidebar" && width <= 860) {
          const button = await h.box("#mobile-menu-btn");
          near(button.left, "the button of the menu", 12);
          assert.ok(path.left > button.right && path.left < button.right + 16, `${where}: the path follows the button, at ${path.left}`);
        } else near(path.left, "the path begins", body);
        assert.ok(path.right <= buttons.left, `${where}: the path ends at ${path.right}, the buttons begin at ${buttons.left}`);
        assert.ok(width - buttons.right < 26, `${where}: the buttons are at the right edge`);
        const tabs = await h.page.evaluate(() => [...document.querySelectorAll(".route-tab-row")].filter((el) => el.offsetWidth).map((el) => el.firstElementChild.getBoundingClientRect().left));
        assert.equal(tabs.length > 0, hasTabs, `${where}: tabs`);
        for (const left of tabs) near(left, "the tabs begin", body);
      }
      if (frame) await frame.evaluate(() => { document.getElementById("view").style.height = "4000px"; });
      else await h.page.evaluate(() => { document.querySelector("#overview-host > *").textContent = "short"; });
      for (const width of widths) {
        await h.page.setViewportSize({ width, height: 800 });
        const left = await bodyOf(frame);
        assert.ok(Math.abs(left - bodies.get(width)) < 1.5, `${width}, ${route}: ${frame ? "with a scroll bar" : "with little in it"} the body begins at ${left}, before at ${bodies.get(width)}`);
      }
    }
  });
}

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

for (const segment of ["constructor", "__proto__"]) {
  browserTest(`R3-S13 a menu section named ${segment} does not stop the shell`, {
    gateway: { menu: buildMenu([entry(segment, "Odd", first, [entry("page", "Page", view("odd/page", "luci-app-odd"))])]) },
  }, async (h) => {
    await h.start();
    assert.equal(await h.page.textContent(".nav-section .nav-group-btn"), "Odd");
    assert.equal(await h.page.$$eval(".nav-group-btn .nav-ico:not(.nav-chevron) path", (paths) => paths.length), 3);
  });
}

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
  // Until the answer is there, the list has the entries of an empty field.
  const hits = h.page.locator("#cmdk-results .search-hit");
  await h.until(async () => (await hits.count()) === 1, "the answer to the search is shown");
  await hits.click();
  assert.equal(await h.onTop("#theme-popover"), true);
  assert.equal(await h.visible("#pending-drawer"), false);
});

// What the panel shows as chosen, and what the document really has.
const chosen = (h) =>
  h.page.evaluate(() => ({
    mode: document.querySelector("#mode-group .active").dataset.mode,
    surface: document.getElementById("surface-select").value,
    haRole: document.getElementById("ha-accent-toggle").checked,
    inForce: document.documentElement.dataset.surface,
  }));

browserTest("R3-S13 a theme that was not stored is not shown as chosen", async (h) => {
  h.allow(/Failed to fetch/);
  await h.start();
  await h.page.click("#theme-btn");
  const before = await chosen(h);
  for (const [answer, reason] of [
    [() => reply.fail(500, "the configuration is read-only"), "The change was not saved: the configuration is read-only."],
    [() => reply.drop(), "The change was not saved: the device did not answer."],
  ]) {
    const heal = h.gw.on("POST /api/theme", answer);
    await h.page.selectOption("#surface-select", "sand");
    await h.gw.waitForCalls("POST /api/theme");
    await h.until(async () => (await chosen(h)).surface === before.surface, "the list shows what is in force");
    assert.deepEqual(await chosen(h), before);
    assert.equal(await h.visible("#theme-error"), true);
    assert.equal(await h.page.textContent("#theme-error"), reason);
    await h.page.click("#ha-accent-toggle");
    await h.until(async () => (await chosen(h)).haRole === false, "the box is empty again");
    heal();
    h.gw.clearLog();
  }
  await h.page.selectOption("#surface-select", "sand");
  await h.until(async () => (await chosen(h)).inForce === "sand", "the next try is stored");
  assert.equal(await h.visible("#theme-error"), false);
});

browserTest("theme changes made in quick succession are all stored", async (h) => {
  await h.start();
  await h.page.click("#theme-btn");
  const hold = h.gw.hold("POST /api/theme");
  await h.page.click('#mode-group [data-mode="dark"]');
  await hold.arrived;
  await h.page.click('#menu-group [data-menu="classic"]');
  await h.page.selectOption("#surface-select", "sand");
  await h.page.waitForTimeout(100);
  hold.release();
  await h.until(() => h.page.evaluate(() => document.documentElement.dataset.menu === "classic"), "the last change is in force");
  const { mode, menu, surface } = h.gw.state.theme.config;
  assert.deepEqual({ mode, menu, surface }, { mode: "dark", menu: "classic", surface: "sand" });
  // What waited went out as one: each request is a write to the flash.
  assert.equal(h.gw.calls("POST /api/theme").length, 2);
});

browserTest("a theme change that ends the session brings up the log-in form", async (h) => {
  await h.start();
  await h.page.click("#theme-btn");
  const hold = h.gw.hold("POST /api/theme");
  await h.page.click('#mode-group [data-mode="dark"]');
  await hold.arrived;
  await h.page.click('#menu-group [data-menu="classic"]');
  h.gw.expireSessions();
  hold.release();
  await h.until(() => h.visible("#login-view"), "the log-in form");
  await h.page.waitForTimeout(100);
  assert.equal(h.gw.calls("POST /api/theme").length, 1, "nothing is sent without a session");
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
    // The name of the app goes below a long title instead of squeezing it.
    const lines = await h.page.$$eval("#sidebar-search-results .search-hit-title", (titles) =>
      titles.map((t) => {
        const text = document.createRange();
        text.selectNodeContents(t);
        return new Set([...text.getClientRects()].map((r) => Math.round(r.top))).size;
      })
    );
    assert.deepEqual(lines, [1, 1]);
    // The tap on this hit closes the drawer and opens the panel.
    await h.page.tap("#sidebar-search-results .search-hit");
    assert.equal(await h.visible("#theme-popover"), true);
    assert.equal(await h.visible("#nav-catcher"), false);
  });
}

browserTest("Round 4 Enter opens a hit for what was typed, not for the words before", async (h) => {
  h.gw.state.search = (q) => (q === "adblock" ? [{ ...HIT, target: "admin/services/adblock", title: "Adblock" }] : [HIT]);
  await h.start();
  await h.page.keyboard.press("Control+k");
  await h.page.keyboard.type("dhcp");
  const hits = h.page.locator("#cmdk-results .search-hit-title");
  await h.until(async () => (await hits.allTextContents()).join() === "DHCP and DNS", "the hits for the first words");
  await h.page.fill("#cmdk-input", "adblock");
  await h.page.keyboard.press("Enter");
  await h.until(async () => /adblock$/.test(await h.page.evaluate(() => location.hash)), "the page of the hit");
  assert.equal(await h.visible("#cmdk-backdrop"), false);
});

browserTest("Round 4 the hit that the arrow keys choose is in sight", async (h) => {
  h.gw.state.search = Array.from({ length: 30 }, (_, i) => ({ ...HIT, title: `Hit ${i}` }));
  await h.start();
  await h.page.keyboard.press("Control+k");
  await h.page.keyboard.type("dhcp");
  const hits = h.page.locator("#cmdk-results .search-hit");
  await h.until(async () => (await hits.count()) === 30, "the hits are shown");
  for (let i = 0; i < 15; i++) await h.page.keyboard.press("ArrowDown");
  assert.equal(await h.page.textContent("#cmdk-results .selected .search-hit-title"), "Hit 15");
  assert.equal(await h.onTop("#cmdk-results .selected"), true);
});

// ---- the end of the session ------------------------------------------------

const SECRET = "wpa-key-of-the-test";
const WIFI_CHANGE = { wireless: [["set", "default_radio0", "key", SECRET]] };

browserTest("the pending changes do not outlive the session", async (h) => {
  h.gw.state.pending = WIFI_CHANGE;
  await h.start();
  await h.page.click("#pending-btn");
  await h.until(async () => (await h.page.textContent("#pending-body")).includes(SECRET), "the change is listed");
  // One more answer with the list, which arrives when the session is over.
  const hold = h.gw.hold("GET /api/uci/pending");
  await h.page.evaluate(() => document.getElementById("pending-btn").click());
  await hold.arrived;
  await h.page.click("#logout-btn");
  await h.until(() => h.visible("#login-view"), "the log-in form");
  assert.equal(await h.visible("#pending-drawer"), false);
  assert.equal(await h.page.textContent("#pending-body"), "");
  hold.release();
  await h.page.waitForTimeout(150);
  assert.equal(await h.page.textContent("#pending-body"), "");
  await h.login();
  await h.until(async () => (await h.page.textContent("#pending-body")).includes(SECRET), "the next session reads the list again");
  assert.equal(await h.visible("#pending-drawer"), false);
});

for (const [what, open, layer] of [
  ["theme panel", (h) => h.page.click("#theme-btn"), "#theme-popover"],
  ["search", (h) => h.page.keyboard.press("Control+k"), "#cmdk-backdrop"],
]) {
  browserTest(`the ${what} does not stay open over the log-in form`, async (h) => {
    const frame = await h.start("admin/system/flash");
    await open(h);
    assert.equal(await h.visible(layer), true);
    h.gw.expireSessions();
    h.bridge(frame, { type: "rpc.call", object: "a", method: "b", params: {} }, { reply: false });
    await h.until(() => h.visible("#login-view"), "the log-in form");
    assert.equal(await h.visible(layer), false);
    assert.equal(await focused(h), "login-pass");
  });
}

// ---- the confirmation dialog -----------------------------------------------

// A call of the page that brings up a dialog; the promise is its answer.
function ask(h, frame, path) {
  const answer = h.bridge(frame, { type: "rpc.call", object: "file", method: "write", params: { path, data: "" } }, { timeout: 10000 });
  // A test that fails before it reads the answer reports its own reason.
  answer.catch(() => {});
  return answer;
}

browserTest("R3-S7 Escape says no to a dialog", async (h) => {
  h.gw.confirm("file.write");
  const frame = await h.start("admin/system/flash");
  await frame.click("h2");
  const answer = ask(h, frame, "/etc/rc.local");
  await h.dialog();
  await h.page.keyboard.press("Escape");
  assert.equal(await h.visible("#confirm-backdrop"), false);
  const { ok, status, error } = await answer;
  assert.deepEqual({ ok, status, error }, { ok: false, status: 403, error: "Cancelled by operator" });
  assert.equal(h.gw.calls("/api/confirm").length, 0);
  await h.until(async () => (await focused(h)) === "sandbox-frame", "the keyboard is back in the page");
});

browserTest("Round 4 the keyboard does not leave a dialog", async (h) => {
  h.gw.confirm("file.write");
  h.gw.state.pending = { network: [["set", "lan", "mtu", "1500"]] };
  const frame = await h.start("admin/system/flash");
  await h.page.click("#pending-btn");
  await frame.evaluate(() => {
    document.getElementById("view").innerHTML = '<input id="own">';
  });
  const answer = ask(h, frame, "/etc/rc.local");
  await h.dialog();
  await h.page.waitForSelector("#confirm-ok:enabled");
  const seen = new Set();
  for (const key of ["Tab", "Shift+Tab"]) {
    for (let i = 0; i < 12; i++) {
      await h.page.keyboard.press(key);
      seen.add(await focused(h));
    }
  }
  seen.delete("BODY"); // the bar of the browser would be next
  assert.deepEqual([...seen].sort(), ["confirm-cancel", "confirm-ok"]);
  await h.page.focus("#confirm-cancel");
  await frame.evaluate(() => document.getElementById("own").focus());
  await h.page.waitForTimeout(100);
  assert.equal(await focused(h), "confirm-cancel");
  await h.page.keyboard.press("Escape");
  assert.equal((await answer).status, 403);
  // Everything can be used again.
  await h.page.click("#pending-close");
  await h.page.focus("#theme-btn");
  assert.equal(await focused(h), "theme-btn");
});

browserTest("Round 4 what a dialog has shown does not stay in the document", async (h) => {
  h.gw.confirm("file.write");
  const frame = await h.start("admin/system/flash");
  ask(h, frame, `/etc/${SECRET}`);
  const dialog = await h.dialog();
  assert.ok(dialog.detail.includes(SECRET));
  await dialog.cancel();
  await h.until(async () => !(await h.visible("#confirm-backdrop")), "the dialog is closed");
  assert.equal(await h.page.evaluate((s) => document.documentElement.outerHTML.includes(s), SECRET), false);
});

browserTest("R3-S7 Ctrl+K opens no search under a dialog", async (h) => {
  h.gw.confirm("file.write");
  const frame = await h.start("admin/system/flash");
  const answer = ask(h, frame, "/etc/rc.local");
  await h.dialog();
  await h.page.keyboard.press("Control+k");
  assert.equal(await h.visible("#cmdk-backdrop"), false);
  assert.equal(await focused(h), "confirm-cancel");
  await h.page.keyboard.press("Enter");
  assert.equal((await answer).status, 403);
});

browserTest("R3-S7 Escape answers one dialog at a time and closes nothing below it", async (h) => {
  h.gw.confirm("file.write");
  const frame = await h.start("admin/system/flash");
  await h.page.keyboard.press("Control+k");
  assert.equal(await focused(h), "cmdk-input");
  const answers = ["/etc/a", "/etc/b"].map((path) => ask(h, frame, path));
  assert.match((await h.dialog()).detail, /"\/etc\/a"/);
  await h.page.waitForTimeout(100);

  // The key held down: only the press itself is an answer.
  await h.page.keyboard.down("Escape");
  assert.equal(await h.visible("#confirm-backdrop"), false);
  assert.match((await h.dialog()).detail, /"\/etc\/b"/);
  await h.page.keyboard.down("Escape");
  await h.page.waitForTimeout(100);
  assert.equal(await h.visible("#confirm-backdrop"), true);
  await h.page.keyboard.up("Escape");
  assert.equal(await h.visible("#cmdk-backdrop"), true);

  await h.page.keyboard.press("Escape");
  assert.deepEqual((await Promise.all(answers)).map((a) => a.status), [403, 403]);
  assert.equal(await h.visible("#cmdk-backdrop"), true);
  await h.until(async () => (await focused(h)) === "cmdk-input", "the keyboard is back in the search");
  await h.page.keyboard.press("Escape");
  assert.equal(await h.visible("#cmdk-backdrop"), false);
});

browserTest("Ctrl+K opens no search under the notice of a port switch", async (h) => {
  await h.start("admin/services/luci-rs");
  // The switch is stopped where it waits for the new address.
  h.gw.on("GET /api/health", () => reply.fail(503, "restarting"));
  await h.page.click("text=Replace LuCI on port 443");
  await (await h.dialog()).accept();
  await h.until(() => h.visible("#redirect-backdrop"), "the notice is shown");
  await h.page.keyboard.press("Control+k");
  assert.equal(await h.visible("#cmdk-backdrop"), false);
});

for (const [width, height] of [
  [667, 375],
  [568, 320],
]) {
  browserTest(`a long dialog can be answered at ${width}x${height}`, { viewport: { width, height } }, async (h) => {
    const frame = await h.start("admin/system/startup");
    h.gw.confirm("file.write");
    const data = Array.from({ length: 60 }, (_, i) => `echo line ${i}`).join("\n");
    h.bridge(frame, { type: "rpc.call", object: "file", method: "write", params: { path: "/etc/rc.local", data } }, { reply: false });
    const dialog = await h.dialog();
    for (const button of ["#confirm-ok", "#confirm-cancel"]) {
      const box = await h.box(button);
      assert.ok(box.top >= 0 && box.bottom <= height, `${button} ends at ${box.bottom}`);
    }
    await dialog.cancel();
  });
}

for (const width of [320, 390]) {
  browserTest(`the page of the web server fits a phone, ${width} px`, { viewport: { ...PHONE, width } }, async (h) => {
    await h.start("admin/services/luci-rs");
    await h.until(() => h.page.$("#stage .lrs-table, #stage .lrs-form"), "the page is drawn");
    const wide = await h.page.$$eval("#stage *", (all) =>
      all.filter((e) => e.offsetWidth && !e.closest("table") && e.getBoundingClientRect().right > innerWidth + 1).map((e) => `${e.tagName}.${e.className}`)
    );
    assert.deepEqual(wide, []);
  });
}
