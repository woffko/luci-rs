"use strict";
/* The colour of the interface and the "Language and Style" tab of LuCI's
 * System page, which sets the same colour. */
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { PHONE, assert, browserTest } = require("./lib/harness");
const fixtures = require("./lib/fixtures");
const { shown, styleSheet } = require("./lib/css-colors");
const { ROOT } = require("./lib/source");
const { testCatalog } = require("../../tools/i18n/test-catalog");

const PAGE = "admin/system/system";
const EMERALD = { high: "#10b981", medium: "#059669", low: "#047857", on_primary: "#ffffff" };
const styled = (config, palette) => ({ ...fixtures.theme(config), palette });
const primary = (where) => where.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--primary-color-high").trim());
const panelOpen = (h) => h.visible("#theme-popover");

/** The two fields of the tab, as the form of the patched page draws them. */
const SYSTEM_PAGE = `'use strict';
'require view';
const swatch = (name, high, medium, on) => E('button', {
  type: 'button', 'class': 'luci-color-swatch' + (on ? ' selected' : ''), title: name,
  style: '--swatch-high:' + high + ';--swatch-medium:' + medium + ';--swatch-low:#000000;--swatch-text:#ffffff' });
const field = (name, title, widget) => E('div', { 'class': 'cbi-value', 'data-name': name }, [
  E('label', { 'class': 'cbi-value-title' }, title), E('div', { 'class': 'cbi-value-field' }, widget) ]);
return view.extend({
  form() {
    return E('div', { id: 'form' }, [
      field('_mediaurlbase', 'Design', E('select', {}, E('option', {}, 'BootstrapDark'))),
      field('_accent', 'Interface Color', E('div', { 'class': 'luci-color-palette-wrap' }, E('div', { 'class': 'luci-color-palette' }, [
        swatch('blue', '#1976d2', '#1564c0', true), swatch('emerald', '#10b981', '#059669', false) ])))
    ]);
  },
  render() {
    const root = E('div', {}, this.form());
    window.drawAgain = () => { root.textContent = ''; root.appendChild(this.form()); };
    return root;
  }
});
`;
async function openTab(h) {
  h.gw.view("system/system", SYSTEM_PAGE);
  const frame = await h.start(PAGE);
  await h.until(() => frame.$(".luci-color-swatch"), "the form is there");
  return frame;
}

for (const viewport of [undefined, PHONE]) {
  browserTest(`the swatches of Interface Color can be seen${viewport ? " on a phone" : ""}`, { viewport }, async (h) => {
    const frame = await openTab(h);
    const seen = await frame.$$eval(".luci-color-swatch", (all) =>
      all.map((b) => {
        const s = getComputedStyle(b);
        return { w: b.offsetWidth, h: b.offsetHeight, image: s.backgroundImage, ring: s.outlineStyle, tick: getComputedStyle(b, "::after").content };
      })
    );
    assert.deepEqual(seen.map((s) => [s.w, s.h]), [[30, 30], [30, 30]]);
    assert.match(seen[0].image, /rgb\(25, 118, 210\)/);
    assert.match(seen[1].image, /rgb\(16, 185, 129\)/);
    assert.deepEqual(seen.map((s) => s.ring), ["solid", "none"], "the chosen one is marked");
    assert.deepEqual(seen.map((s) => s.tick), ['""', "none"]);
  });
}

browserTest("the Design field says what it is for and leads to the theme panel", {}, async (h) => {
  const frame = await openTab(h);
  const note = '[data-name="_mediaurlbase"] .luci-rs-design-note';
  assert.match(await frame.textContent(note), /^Only for the classic LuCI interface\./);
  // The form draws itself anew after "Save".
  await frame.evaluate(() => window.drawAgain());
  await h.until(async () => (await frame.$$(note)).length === 1, "the note is back, once");

  await frame.click(`${note} button`);
  await h.until(() => panelOpen(h), "the panel opens");
  assert.equal(await h.onTop("#theme-popover"), true);
  // The focus was in the frame all the time: a click there must close it too.
  // (Within half a second it could still be the first click.)
  await h.page.waitForTimeout(600);
  await frame.click(".cbi-value-title");
  await h.until(async () => !(await panelOpen(h)), "a click into the page closes it");
});

browserTest("the panel stays when the click that opened it is told late", {}, async (h) => {
  const frame = await openTab(h);
  await h.bridge(frame, { type: "theme.open" }, { reply: false });
  await h.until(() => panelOpen(h), "the panel opens");
  await h.page.evaluate(() => document.getElementById("sandbox-frame").focus());
  await h.page.waitForTimeout(100);
  assert.equal(await panelOpen(h), true);
  await h.page.waitForTimeout(600);
  await frame.click(".cbi-value-title");
  await h.until(async () => !(await panelOpen(h)), "a later click into the page closes it");
});

browserTest("no other page can open the theme panel", {}, async (h) => {
  const frame = await h.start("admin/network/dhcp");
  await h.bridge(frame, { type: "theme.open" }, { reply: false });
  await h.page.waitForTimeout(150);
  assert.equal(await panelOpen(h), false);
});

browserTest("a colour applied on the System page shows at once", {}, async (h) => {
  const frame = await openTab(h);
  const before = await primary(h.page);
  h.gw.state.pending = { luci: [["set", "main", "accent", "emerald"]] };
  h.gw.state.theme = styled({ accent: "emerald" }, EMERALD);
  await h.bridge(frame, { type: "uci.apply", rollback: true }, { timeout: 15000 });
  await h.until(async () => (await primary(h.page)) === EMERALD.high, `${before} gives way`, 5000);
  await h.until(async () => (await primary(await h.current())) === EMERALD.high, "also in the page");
  await h.page.click("#theme-btn");
  assert.deepEqual(await h.page.$$eval("#accent-swatches .swatch.active", (all) => all.map((b) => b.title)), ["emerald"]);
});

const source = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");

test("the panel offers every colour and every surface of the policy crate", () => {
  const rust = source("crates/luci-rs-policy/src/accent.rs");
  const shell = source("frontend/shell/shell.js");
  const list = shell.slice(shell.indexOf("const PRESET_SWATCHES"));
  const pairs = (text, re) => [...text.matchAll(re)].map((m) => m.slice(1).join(" ")).sort();
  const colours = pairs(rust, /^ {4}\w+\("(\w+)", "(#\w{6})"/gm);
  assert.equal(colours.length, 48);
  assert.deepEqual(pairs(list.slice(0, list.indexOf("];")), /\["(\w+)", "(#\w{6})"\]/g), colours);

  const surfaces = pairs(rust.slice(rust.indexOf("impl Surface"), rust.indexOf("pub enum MenuLayout")), /^ {12}Self::\w+ => "([\w-]+)"/gm);
  assert.equal(surfaces.length, 15);
  const html = source("frontend/shell/index.html");
  const select = html.slice(html.indexOf('id="surface-select"'));
  assert.deepEqual(pairs(select.slice(0, select.indexOf("</select>")), /<option value="([\w-]+)"/g), surfaces);
  const blocks = pairs(source("frontend/themes/tokens.css"), /^:root\[data-surface="([\w-]+)"\] \{/gm);
  assert.deepEqual([...blocks, "neutral"].sort(), surfaces);
});

browserTest("every surface can be read in every mode", {}, async (h) => {
  const frame = await h.start("admin/network/dhcp");
  const look = (where) => where.evaluate(() => {
    const ctx = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
    const probe = document.body.appendChild(document.createElement("i"));
    const luminance = (token) => {
      probe.style.color = `var(${token})`;
      ctx.fillStyle = getComputedStyle(probe).color;
      ctx.fillRect(0, 0, 1, 1);
      const [r, g, b] = [...ctx.getImageData(0, 0, 1, 1).data].slice(0, 3).map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const ratio = (a, b) => {
      const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
      return (x + 0.05) / (y + 0.05);
    };
    const pairs = [["--sidebar-text", "--sidebar-bg", 7], ["--sidebar-secondary", "--sidebar-surface", 4.5]];
    for (const on of ["--bg-canvas", "--bg-surface", "--bg-elevated", "--bg-subtle"]) pairs.push(["--text-primary", on, 7], ["--text-secondary", on, 4.5], ["--text-muted", on, 4.5]);
    const weak = pairs.map(([a, b, least]) => [a, b, ratio(a, b), least]).filter((p) => p[2] < p[3]).map((p) => `${p[0]} on ${p[1]}: ${p[2].toFixed(2)}`);
    const out = { weak, dark: luminance("--bg-surface") < 0.2, tones: ["--bg-canvas", "--bg-surface", "--text-muted"].map((t) => luminance(t).toFixed(5)).join(), scheme: getComputedStyle(document.documentElement).colorScheme };
    probe.remove();
    return out;
  });
  await h.page.click("#theme-btn");
  const fixed = await h.page.$$eval("#surface-select option", (all) => Object.fromEntries(all.map((o) => [o.value, o.parentNode.label])));
  const seen = {};
  for (const mode of ["light", "dark", "auto"]) {
    await h.page.click(`#mode-group [data-mode="${mode}"]`);
    for (const [name, group] of Object.entries(fixed)) {
      await h.page.selectOption("#surface-select", name);
      for (const system of mode === "auto" ? ["light", "dark"] : ["light"]) {
        await h.page.emulateMedia({ colorScheme: system });
        const wanted = [name, mode].join();
        await h.until(() => frame.evaluate(() => [document.documentElement.dataset.surface, document.documentElement.dataset.theme].join()).then((got) => got === wanted), wanted);
        const dark = group === "Always dark" || (group !== "Always light" && (mode === "dark" || (mode === "auto" && system === "dark")));
        const [shell, page] = [await look(h.page), await look(frame)];
        assert.deepEqual(shell, page, `${wanted}: the page looks like the shell`);
        assert.deepEqual(shell.weak, [], `${wanted} ${system}`);
        assert.equal(shell.dark, dark, `${wanted} ${system}`);
        assert.equal(shell.scheme, dark ? "dark" : "light", `${wanted} ${system}`);
        (seen[`${dark}`] ||= new Map()).set(name, shell.tones);
      }
    }
  }
  // No two of them are the same palette.
  for (const all of Object.values(seen)) assert.equal(new Set(all.values()).size, all.size);
});

for (const viewport of [undefined, PHONE]) {
  browserTest(`the picker of the theme panel is not squeezed${viewport ? " on a phone" : ""}`, { viewport }, async (h) => {
    await h.start();
    await h.page.click("#theme-btn");
    const [picker, button, panel] = [await h.box("#custom-hex-picker"), await h.box("#custom-hex-apply"), await h.box("#theme-popover")];
    assert.equal(Math.round(picker.right - picker.left), 34);
    assert.ok(button.right <= panel.right, "the row stays in the panel");
  });
}

browserTest("a change does not store defaults over a theme that could not be read", {
  gateway: { theme: { mode: "dark", surface: "sand", menu: "classic" }, state: { themeless: true } },
}, async (h) => {
  await h.start();
  const mode = () => h.page.evaluate(() => document.documentElement.dataset.theme);
  assert.equal(await mode(), "auto");
  await h.page.click("#theme-btn");
  // Still no answer: nothing is stored.
  await h.page.click('#accent-swatches .swatch[title="teal"]');
  await h.until(() => h.visible("#theme-error"), "the operator is told");
  assert.equal(h.gw.state.theme.config.accent, "blue");
  h.gw.state.themeless = false;
  await h.page.click('#accent-swatches .swatch[title="teal"]');
  await h.until(async () => (await mode()) === "dark", "the stored theme is back");
  const { config } = h.gw.state.theme;
  assert.deepEqual([config.accent, config.mode, config.surface, config.menu], ["teal", "dark", "sand", "classic"]);
});

const contrast = (where, selector) =>
  where.$eval(selector, (node) => {
    // Any colour the browser computes, as the bytes a canvas shows for it.
    const ctx = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
    const luminance = (colour) => {
      ctx.fillStyle = colour;
      ctx.fillRect(0, 0, 1, 1);
      const [r, g, b] = [...ctx.getImageData(0, 0, 1, 1).data].slice(0, 3).map((v) => {
        const c = v / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const root = getComputedStyle(document.documentElement);
    const [a, b] = [getComputedStyle(node).color, root.getPropertyValue("--bg-surface").trim()].map(luminance);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  });

for (const [mode, high] of [
  ["light", "#f8fafc"],
  ["light", "#facc15"],
  ["dark", "#18181b"],
  ["dark", "#7f1d1d"],
]) {
  browserTest(`links stay readable with the accent ${high} in the ${mode} mode`, {
    gateway: { theme: { mode } },
  }, async (h) => {
    h.gw.state.theme = styled({ mode, accent: high }, { high, medium: high, low: high, on_primary: "#808080" });
    const frame = await h.start("admin/network/dhcp");
    await h.setView(frame, '<a id="link" href="#">A link</a>');
    const got = await contrast(frame, "#link");
    assert.ok(got >= 4.5, `contrast ${got.toFixed(2)}`);
  });
}

browserTest("the browser sees the colours that the test of the contrast computes", {}, async (h) => {
  await h.start();
  const sheet = styleSheet(source("frontend/themes/tokens.css"));
  const names = [...sheet.names].filter((n) => /^--(bg|text|ok|warn|danger|accent|on|sidebar)-/.test(n) && !/-(l|y)$/.test(n));
  assert.ok(names.length > 35, `${names.length} colours`);
  const surfaces = ["neutral", "nord", "gruvbox", "catppuccin-latte", "midnight", "contrast"];
  const accents = ["#0069d6", "#18181b", "#f8fafc", "#0d9488", "#e879f9", "#7f1d1d", "#000000", "#ffffff", "#ff00ff"];
  const looks = surfaces.flatMap((surface) => ["light", "dark"].flatMap((mode) => accents.map((accent) => ({ surface, mode, accent }))));
  const seen = await h.page.evaluate(({ all, tokens }) => {
    const root = document.documentElement;
    const ctx = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
    const probe = document.body.appendChild(document.createElement("i"));
    const style = getComputedStyle(probe);
    return all.map(({ surface, mode, accent }) => {
      root.dataset.surface = surface;
      root.dataset.theme = mode;
      root.style.setProperty("--primary-color-high", accent);
      root.style.setProperty("--on-primary-color", "#111827");
      return tokens.map((token) => {
        // The background: a browser may keep a colour of text away from it.
        probe.style.backgroundColor = `var(${token})`;
        ctx.clearRect(0, 0, 1, 1);
        ctx.fillStyle = style.backgroundColor;
        ctx.fillRect(0, 0, 1, 1);
        return [...ctx.getImageData(0, 0, 1, 1).data];
      });
    });
  }, { all: looks, tokens: names });
  looks.forEach(({ surface, mode, accent }, i) => {
    const look = sheet.look({ "data-theme": mode, "data-surface": surface }, { inline: { "--primary-color-high": accent, "--on-primary-color": "#111827" } });
    names.forEach((name, k) => {
      const mine = shown(look.color(`var(${name})`)).map((v) => v * 255);
      const [r, g, b, alpha] = seen[i][k];
      const what = `${name}, ${surface}, ${mode}, ${accent}: ${mine.map(Math.round)} and ${seen[i][k]}`;
      assert.ok(Math.abs(mine[3] - alpha) <= 1, what);
      // The canvas keeps a colour times its alpha: a faint one is rounded.
      const near = 1.5 + 255 / Math.max(alpha, 1) / 2;
      if (alpha > 8) [r, g, b].forEach((v, c) => assert.ok(Math.abs(v - mine[c]) <= near, what));
    });
  });
});

browserTest("the focus shows on what has no border of its own", {}, async (h) => {
  h.gw.state.theme = styled({ mode: "dark", accent: "black" }, { high: "#18181b", medium: "#09090b", low: "#000000", on_primary: "#ffffff" });
  const frame = await h.start("admin/network/dhcp");
  await h.setView(frame, `<button class="btn cbi-button">Save</button><input type="radio">
    <div class="cbi-value"><div class="cbi-value-field"><div class="cbi-checkbox"><input type="checkbox"></div></div></div>
    <input type="text">`);
  await frame.focus("#view button");
  for (const [part, property] of [["button", "outlineColor"], ["[type=radio]", "outlineColor"], ["[type=checkbox]", "outlineColor"], ["[type=text]", "borderTopColor"]]) {
    // As with the keyboard: a click does not show the focus of a button.
    if (part !== "button") await h.page.keyboard.press("Tab");
    const seen = await frame.$eval(`#view ${part}`, (node, name) => {
      const style = getComputedStyle(node);
      return { focused: node === document.activeElement, outline: style.outlineStyle, width: parseFloat(style.outlineWidth), colour: style[name] };
    }, property);
    assert.equal(seen.focused, true, part);
    assert.equal(seen.outline, "solid", part);
    assert.ok(seen.width >= 2, part);
    await frame.$eval("#view", (view, colour) => view.style.setProperty("color", colour), seen.colour);
    await frame.waitForTimeout(200);
    const got = await contrast(frame, "#view");
    assert.ok(got >= 3, `${part}: ${got.toFixed(2)}`);
  }
});

// Round 4 (S5): some rules for narrow screens left out the English pages.
for (const width of [390, 360]) {
  browserTest(`the sessions and the title fit a phone of ${width} pixels in English`, { viewport: { width, height: 780 } }, async (h) => {
    h.gw.state.pending = { system: [["set", "cfg01e48a", "hostname", "router"]] };
    h.gw.state.otherSessions = [{ mgmt_id: "b".repeat(32), username: "root", client_ip: "2001:db8:1234:5678:9abc:def0:1234:5678", remaining_secs: 3000, current: false }];
    await h.start("admin/services/luci-rs");
    await h.page.waitForSelector(".lrs-table button");
    assert.equal(await h.page.getAttribute("html", "lang"), "en");
    const seen = await h.page.evaluate(() => {
      const edge = document.querySelector(".lrs-table").closest(".lrs-card").getBoundingClientRect().right;
      return {
        head: getComputedStyle(document.querySelector(".lrs-table thead")).display,
        out: [...document.querySelectorAll(".lrs-table, .lrs-table :is(tr, td, button)")].filter((n) => n.getBoundingClientRect().right > edge).map((n) => n.textContent),
        scrolls: document.querySelector(".lrs-table").parentElement.scrollWidth > document.querySelector(".lrs-table").parentElement.clientWidth,
      };
    });
    assert.deepEqual(seen, { head: "none", out: [], scrolls: false });
    await h.page.waitForSelector("#pending-btn:not(.hidden)");
    assert.equal(await h.page.$$eval(".breadcrumb :is(.crumb-muted, .crumb-sep)", (nodes) => nodes.filter((n) => n.getClientRects().length).length), 0);
  });
}

for (const lang of ["de", "ru"]) {
  browserTest(`no word of a label is broken on a phone of 360 pixels: ${lang}`, { viewport: { width: 360, height: 780 } }, async (h) => {
    Object.assign(h.gw.state, { lang, setting: lang, i18n: testCatalog(path.join(ROOT, `openwrt/luci-rs/po/${lang}/luci-rs.po`)) });
    await h.start("admin/services/luci-rs");
    await h.page.waitForSelector(".lrs-table");
    const seen = await h.page.$$eval(".lrs-kv-row", (rows) => rows.map((row) => {
      const text = row.firstElementChild.firstChild;
      const broken = [...text.data.matchAll(/[\p{L}\d]+/gu)].filter(({ 0: word, index }) => {
        const range = document.createRange();
        range.setStart(text, index);
        range.setEnd(text, index + word.length);
        return range.getClientRects().length > 1;
      });
      return { broken: broken.map(String), out: row.lastElementChild.getBoundingClientRect().right > row.getBoundingClientRect().right + 1 };
    }));
    assert.ok(seen.length > 4);
    for (const row of seen) assert.deepEqual(row, { broken: [], out: false });
  });
}

browserTest("a mode of high contrast of the system still shows what is on and what is chosen", { context: { forcedColors: "active" } }, async (h) => {
  const frame = await h.start("admin/network/dhcp");
  await h.setView(frame, `<div class="cbi-value"><div class="cbi-value-field"><div class="cbi-checkbox"><input type="checkbox" checked></div></div></div>
    <ul class="cbi-tabmenu"><li class="cbi-tab"><a href="#">One</a></li><li class="cbi-tab-disabled"><a href="#">Two</a></li></ul>
    <div class="cbi-progressbar" title="50%"><div style="width:50%"></div></div>`);
  const back = (where, selector) => where.$eval(selector, (node) => getComputedStyle(node).backgroundColor);
  // The browser draws the box again: the switch was a background only.
  assert.equal(await frame.$eval("#view input", (node) => getComputedStyle(node).appearance), "auto");
  assert.notEqual(await back(frame, "#view .cbi-tab > a"), await back(frame, "#view .cbi-tab-disabled > a"));
  assert.notEqual(await back(frame, "#view .cbi-progressbar > div"), await back(frame, "#view .cbi-progressbar"));
  assert.notEqual(await back(h.page, ".nav-item.active"), await back(h.page, ".nav-item:not(.active)"));
  await h.page.click("#theme-btn");
  assert.notEqual(await back(h.page, ".seg-group button.active"), await back(h.page, ".seg-group button:not(.active)"));
  const swatches = await h.page.$$eval(".swatch", (nodes) => nodes.map((node) => getComputedStyle(node).backgroundColor));
  assert.equal(new Set(swatches).size, swatches.length);
});

browserTest("who asks for less motion gets none, and LuCI still hears of its end", { context: { reducedMotion: "reduce" } }, async (h) => {
  const frame = await h.start("admin/network/dhcp");
  await h.setView(frame, '<div class="alert-message">Gone</div><p class="spinning">Loading</p>');
  assert.equal(await frame.$eval("#view .spinning", (node) => getComputedStyle(node, "::before").animationName), "luciRsFadeIn");
  const ended = await frame.$eval("#view .alert-message", (node) => new Promise((resolve) => {
    node.addEventListener("transitionend", () => resolve(true));
    setTimeout(() => resolve(false), 2000);
    node.classList.add("fade-out");
  }));
  assert.equal(ended, true);
  const slow = await h.page.$$eval("body *", (nodes) => nodes.filter((node) => parseFloat(getComputedStyle(node).transitionDuration) > 0.001).length);
  assert.equal(slow, 0);
});
