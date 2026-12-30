"use strict";
/* The corners of the web interface: three sizes in tokens.css, used by the
 * shell and by the pages of LuCI alike. The first tests read the style sheets;
 * the last ones look at pages in a browser. */
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { DESKTOP, PHONE, assert, browserTest } = require("./lib/harness");
const { styleSheet } = require("./lib/css-colors");
const { ROOT } = require("./lib/source");

const read = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");
const rulesOf = (file) => styleSheet(read(file)).rules;
const SHEETS = ["frontend/shell/shell.css", "frontend/themes/luci-rs-compat.css"];
const SIZES = { "--radius-xs": 4, "--radius-sm": 6, "--radius-md": 8 };
/** Dots and the ring that turns. */
const CIRCLES = [".swatch-dot", ".spinning::before"];

test("tokens.css has three corners and no other", () => {
  const found = rulesOf("frontend/themes/tokens.css").flatMap(({ set }) => set.filter(([name]) => name.startsWith("--radius")));
  assert.deepEqual(Object.fromEntries(found), Object.fromEntries(Object.entries(SIZES).map(([name, px]) => [name, `${px}px`])));
  assert.equal(found.length, 3);
});

for (const file of SHEETS) {
  test(`every corner of ${path.basename(file)} is one of the three`, () => {
    let seen = 0;
    for (const { selectors, set } of rulesOf(file)) {
      for (const [name, value] of set) {
        if (!/^(border(-\w+)*-radius|rx)$/.test(name)) continue;
        seen++;
        if (value === "50%" && selectors.every((s) => CIRCLES.includes(s))) continue;
        // A part inside of a border is one pixel less round than the border.
        const rest = value.replace(/calc\((var\([\w-]+\)) - 1px\)/g, "$1").replace(/var\((--radius-\w+)\)/g, (_, token) => (token in SIZES ? "" : token)).replace("!important", "");
        assert.match(rest, /^[0 ]*$/, `${selectors.join(", ")}: ${value}`);
      }
    }
    assert.ok(seen > 30, `only ${seen} corners`);
  });
}

// ---- pages -----------------------------------------------------------------

const TEXT = "Balanced: the highest rate that still earns an A. Below half of the earlier results the review asks you. ";
/** Buttons as cards, as the wizard of CAKE Autorate has them. */
const card = (title, times, chosen = "") => `<button class="btn cbi-button cake-autotune-profile-card ${chosen}"><strong>${title}</strong><span>${TEXT.repeat(times)}</span></button>`;
const CARDS = `<style>
  .cake-autotune-profile-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;align-items:stretch;width:100%;min-width:0}
  .cake-autotune-profile-card{display:flex!important;flex-direction:column;align-items:flex-start;gap:4px;width:100%;height:100%;min-width:0;min-height:100%;box-sizing:border-box;padding:10px;text-align:left;white-space:normal}
  </style><div class="cake-autotune-profile-grid">${card("Gaming", 3)}${card("Best overall", 1, "cbi-button-positive")}${card("Fair", 2)}</div>`;

browserTest("a button with a paragraph is a box, and a row of them is even", { viewport: DESKTOP }, async (h) => {
  const frame = await h.start("admin/system/flash");
  await h.setView(frame, CARDS);
  const cards = await frame.$$eval(".cake-autotune-profile-card", (all) =>
    all.map((e) => {
      const { left, right, height } = e.getBoundingClientRect();
      return { left, right, height, corner: getComputedStyle(e).borderTopLeftRadius, heading: e.querySelector("strong").getBoundingClientRect().top };
    }),
  );
  const row = await frame.$eval(".cake-autotune-profile-grid", (e) => e.getBoundingClientRect().right);
  assert.equal(cards.length, 3);
  assert.ok(cards[0].height > 100, "the cards are too low for this test");
  assert.deepEqual(cards.map((c) => c.corner), ["6px", "6px", "6px"]);
  for (const c of cards) assert.ok(Math.abs(c.heading - cards[0].heading) < 1, "the headings are not on one line");
  for (const i of [1, 2]) assert.ok(Math.abs(cards[i].left - cards[i - 1].right - 8) < 1, `a gap of ${cards[i].left - cards[i - 1].right} px`);
  assert.ok(cards[2].right <= row + 1, "the last card runs out of its row");
});

browserTest("an application's own pill and the browser's progress bar follow the style", { viewport: PHONE }, async (h) => {
  const frame = await h.start("admin/system/flash");
  await h.setView(frame, `<span id="pill" style="display:inline-block;padding:1px 6px;border-radius:999px">Online</span><progress max="100" value="40"></progress><button class="btn">One</button><button class="btn">Two</button>`);
  const corner = (selector) => frame.$eval(selector, (e) => getComputedStyle(e).borderTopLeftRadius);
  assert.equal(await corner("#pill"), "4px");
  assert.equal(await corner("progress"), "4px");
  // Without a gap of its own a row of buttons still gets one.
  const [one, two] = await frame.$$eval(".btn", (all) => all.map((e) => e.getBoundingClientRect()).map(({ left, right }) => ({ left, right })));
  assert.equal(Math.round(two.left - one.right), 6);
});
