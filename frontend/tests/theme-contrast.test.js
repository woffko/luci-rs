"use strict";
/* What the palettes and accents of the theme leave to read: the numbers of
 * WCAG 2, computed from the style sheets as they are. Every surface of
 * tokens.css, in the light and the dark mode, with every named accent of the
 * policy crate: a new one with colours that cannot be read fails here. */

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { luminance, over, ratio, styleSheet } = require("./lib/css-colors");
const { ROOT } = require("./lib/source");

const read = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");
const TOKENS = read("frontend/themes/tokens.css");
const SHEETS = { shell: read("frontend/shell/shell.css"), page: read("frontend/themes/luci-rs-compat.css") };
const RUST = read("crates/luci-rs-policy/src/accent.rs");

const tokens = styleSheet(TOKENS);
const SURFACES = ["neutral", ...[...TOKENS.matchAll(/^:root\[data-surface="([\w-]+)"\] \{/gm)].map((m) => m[1])];
const PRESETS = [...RUST.matchAll(/^ {4}\w+\("(\w+)", "(#\w{6})", "(#\w{6})", "(#\w{6})", "(#\w{6})"\)/gm)].map((m) => {
  const [name, high, medium, low, on] = m.slice(1);
  return { name, high, medium, low, on };
});
/** What applyThemeToDoc() of the shell sets on the root element. */
const inline = ({ high, medium, low, on }) => ({ "--primary-color-high": high, "--primary-color-medium": medium, "--primary-color-low": low, "--on-primary-color": on });

const TEXT = (surface) => (surface === "contrast" ? 7 : 4.5);
const LINE = () => 3;
const PAGE = ["--bg-canvas", "--bg-surface", "--bg-elevated", "--bg-subtle"];
const CARD = ["--bg-surface"];
const MENU = ["--sidebar-bg", "--sidebar-surface"];

/** The surfaces in the modes they have, each with `accents`. */
function* looks(accents = PRESETS) {
  for (const surface of SURFACES) {
    for (const mode of ["light", "dark"]) {
      for (const accent of accents) {
        const look = tokens.look({ "data-theme": mode, "data-surface": surface }, { inline: inline(accent) });
        if (look.dark !== (mode === "dark")) break; // always light or always dark
        yield { surface, mode, accent: accent.name, look };
      }
    }
  }
}

const token = (name) => (name.startsWith("--") ? `var(${name})` : name);

/** The pairs `[text, tints, grounds]` with a contrast below `least(surface)`.
 * The tints lie on the ground, the first one on top. */
function weak(pairs, least, accents) {
  const found = new Map();
  for (const { surface, mode, accent, look } of looks(accents)) {
    for (const [text, tints, grounds] of pairs) {
      for (const ground of grounds) {
        const below = tints.reduceRight((under, tint) => over(look.color(token(tint)), under), look.color(token(ground)));
        const got = ratio(over(look.color(token(text)), below), below);
        const name = `${text} on ${[...tints, ground].join(" on ")}: ${surface}, ${mode}`;
        if (got < least(surface) && !(found.get(name) && found.get(name).got <= got)) found.set(name, { got, accent });
      }
    }
  }
  return [...found].map(([name, { got, accent }]) => `${name}, ${accent}: ${got.toFixed(2)}`);
}
const readable = (pairs, { least = TEXT, accents } = {}) => assert.deepEqual(weak(pairs, least, accents), []);

const BLUE = PRESETS.filter((p) => p.name === "blue");
/** Their tracks are not light enough for a bar that is both dark and readable. */
const PALE = ["everforest", "rose-pine", "catppuccin-latte"];

test("the test sees all surfaces and accents", () => {
  assert.equal(SURFACES.length, 15);
  assert.equal(PRESETS.length, 48);
  assert.equal(new Set([...looks(BLUE)].map((l) => `${l.surface} ${l.mode}`)).size, 25);
});

test("Round 4 (S4): the status colours can be read on every surface", () => {
  const pairs = ["ok", "warn", "danger"].flatMap((kind) => [
    [`--${kind}-color`, [], PAGE],
    [`--${kind}-color`, [`--${kind}-soft`], PAGE],
  ]);
  // Two buttons under the mouse.
  for (const kind of ["ok", "danger"]) pairs.push([`--${kind}-color`, [`--${kind}-soft-strong`], CARD]);
  readable(pairs, { accents: BLUE });
});

test("Round 4 (S4): white text can be read on the filled status colours", () => {
  // The button for a dangerous step, also under the mouse, and the number of
  // pending changes.
  readable([
    ["white", ["--danger-fill"], CARD],
    ["white", ["color-mix(in srgb, var(--danger-fill) 85%, #000000)"], CARD],
    ["white", ["--warn-fill"], CARD],
  ], { accents: BLUE });
});

test("Round 4 (S4): every accent can be read as text", () => {
  readable([
    ["--accent-text", [], PAGE],
    // A label, a button in a table, a link in the row under the mouse.
    ["--accent-text", ["--accent-soft"], CARD],
  ]);
});

test("Round 4 (S4): the text on every accent can be read", () => {
  readable([
    ["--on-accent", ["--accent-fill"], CARD],
    ["--on-accent", ["--accent-fill-strong"], CARD],
  ]);
});

test("the muted text can be read on every surface", () => {
  readable([
    ["--text-secondary", [], PAGE],
    // Also the hint in an empty field, and a field that cannot be changed.
    ["--text-muted", [], [...PAGE, "--bg-input"]],
    ["color-mix(in srgb, var(--text-primary) 80%, transparent)", [], ["--bg-input"]],
    ["--sidebar-secondary", [], MENU],
  ], { accents: BLUE });
  for (const [name, text] of Object.entries(SHEETS)) assert.match(text, /\n::placeholder \{\n {2}color: var\(--text-muted\);\n {2}opacity: 1;/, name);
  assert.match(SHEETS.page, /\ninput\[readonly\][^{]*\{\n {2}opacity: 0\.8;/);
});

test("the text of the page can be read on the tints of the accent", () => {
  readable([
    ["--text-primary", ["--accent-soft"], PAGE],
    ["--text-secondary", ["--accent-soft"], ["--bg-surface", "--bg-elevated"]],
    ["--text-primary", ["--accent-soft-strong"], ["--bg-surface", "--bg-elevated"]],
  ]);
});

test("the text over a progress bar can be read, wherever the bar ends", () => {
  assert.match(SHEETS.page, /\.cbi-progressbar > div \{[^}]*background: color-mix\(in srgb, var\(--accent-bar\) 70%, transparent\);/);
  readable([
    ["--text-primary", ["color-mix(in srgb, var(--accent-bar) 70%, transparent)"], ["--bg-subtle"]],
    ["--text-primary", [], ["--bg-subtle"]],
  ]);
});

test("a progress bar can be told from its track", () => {
  const bar = "color-mix(in srgb, var(--accent-bar) 70%, transparent)";
  readable([[bar, [], ["--bg-subtle"]]], { least: (surface) => (PALE.includes(surface) ? 1.45 : 1.55), accents: BLUE });
});

test("the knob of a switch can be seen", () => {
  const knob = /:root\[data-surface="contrast"\][^{]*:not\(:checked\)::after \{\n {2}background: (var\([\w-]+\));/.exec(SHEETS.page);
  assert.ok(knob, "the high contrast palette has its own");
  for (const { surface, mode, look } of looks(BLUE)) {
    if (surface !== "contrast") continue;
    const track = over(look.color("var(--border-strong)"), look.color("var(--bg-surface)"));
    assert.ok(ratio(look.color(knob[1]), track) >= 3, mode);
  }
});

test("a browser that does not know light-dark() shows links, bars and the status", () => {
  for (const system of ["light", "dark"]) {
    const always = ["tokyo-night", "catppuccin-mocha", "dracula", "midnight"].map((name) => ({ "data-theme": "light", "data-surface": name }));
    always.push(...["dark", "auto"].map((theme) => ({ "data-theme": theme, "data-surface": "catppuccin-latte" })));
    for (const attributes of [{}, { "data-theme": "auto" }, { "data-theme": "light" }, { "data-theme": "dark" }, ...always]) {
      const surface = attributes["data-surface"];
      const mode = surface ? (surface === "catppuccin-latte" ? "light" : "dark") : attributes["data-theme"] ?? "auto";
      const dark = (mode === "auto" ? system : mode) === "dark";
      const { value, color } = tokens.look(attributes, { system, old: true });
      const where = JSON.stringify([system, attributes]);
      for (const name of ["--ok-color", "--warn-color", "--danger-color", "--accent-text", "--accent-tint", "--accent-bar", "--accent-fill"]) {
        assert.doesNotMatch(value(name), /light-dark|from var/, `${name} ${where}`);
      }
      for (const name of ["--ok-color", "--warn-color", "--danger-color"]) {
        const page = color("var(--bg-surface)");
        assert.equal(luminance(page) < 0.2, dark, where);
        assert.ok(ratio(color(`var(${name})`), page) >= 4.5, `${name} ${where}`);
      }
    }
  }
});

test("the menu shows which page is open, with every accent", () => {
  readable([["--sidebar-accent", [], ["--sidebar-bg"]]], { least: LINE });
  readable([["--sidebar-text", ["--accent-soft-strong"], ["--sidebar-bg"]]]);
});

test("any other accent can be read as well", () => {
  const above = Number(/DARK_TEXT_ABOVE: f64 = ([\d.]+);/.exec(RUST)[1]);
  assert.ok(TOKENS.includes(`(y - ${above}) * 1000000`), "the style sheet knows the same limit");
  const steps = ["00", "44", "88", "cc", "ff"];
  const accents = steps.flatMap((r) => steps.flatMap((g) => steps.map((b) => `#${r}${g}${b}`)));
  // Next to the limits, where one rule gives way to the other.
  accents.push("#757575", "#777777", "#929292", "#939393", "#949494", "#959595");
  readable([
    ["--accent-text", [], PAGE],
    ["--on-accent", ["--accent-fill"], CARD],
    ["--on-accent", ["--accent-fill-strong"], CARD],
    ["--text-primary", ["color-mix(in srgb, var(--accent-bar) 70%, transparent)"], ["--bg-subtle"]],
  ], {
    accents: accents.map((high) => {
      const on = luminance([1, 3, 5].map((i) => parseInt(high.slice(i, i + 2), 16) / 255)) > above ? "#111827" : "#ffffff";
      return { name: high, high, medium: high, low: high, on };
    }),
  });
});

test("an accent that can be read keeps its exact shade", () => {
  const hex = (colour) => `#${colour.slice(0, 3).map((v) => Math.round(v * 255).toString(16).padStart(2, "0")).join("")}`;
  const shade = (name, mode, of) => {
    const accent = PRESETS.find((p) => p.name === name);
    return [hex(tokens.look({ "data-theme": mode, "data-surface": "neutral" }, { inline: inline(accent) }).color(`var(${of})`)), accent.high];
  };
  for (const [name, mode] of [["plum", "light"], ["slate", "light"], ["black", "light"], ["mint", "dark"], ["gold", "dark"], ["white", "dark"]]) assert.equal(...shade(name, mode, "--accent-text"), `${name}, ${mode}`);
  for (const name of ["blue", "purple", "rose", "brown", "cyan", "amber", "white", "black"]) assert.equal(...shade(name, "light", "--accent-fill"), name);
});

// ---- the rules -------------------------------------------------------------

/** Splits a list of values at the commas outside of brackets. */
const parts = (value) => value.match(/(?:[^,()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))+/g).map((part) => part.trim());

/** The plain backgrounds a rule may show, each as its layers with the first one
 * on top: one, or one for every stop of a gradient. None for a pattern. */
function backgrounds(value) {
  let all = [[]];
  for (const layer of parts(value)) {
    const gradient = /^linear-gradient\((.*)\)$/.exec(layer);
    const stops = gradient ? parts(gradient[1]).filter((stop) => !/^[\d.]+deg$/.test(stop)) : [layer];
    if (stops.some((stop) => /gradient|url|^(none|inherit)$| (local|scroll)$|(?<!\)) \d/.test(stop))) return [];
    all = [...new Set(stops)].flatMap((stop) => all.map((layers) => [...layers, stop]));
  }
  return all;
}

// Where the parts of the menu lie, and the badge of a cluster in its head.
const GROUNDS = [[/\.pill$/, ["--sidebar-bg"]], [/results/, PAGE], [/sidebar|\.nav-|\.user-|\.search-kbd/, MENU]];
const ground = (selector) => (GROUNDS.find(([place]) => place.test(selector)) ?? [null, PAGE])[1];
// Zones and networks bring a background of their own, with text that suits it.
const OWN_COLOURS = /\[style\*="background"\]/;

for (const [name, text] of Object.entries(SHEETS)) {
  test(`Round 4 (S4): every rule of the ${name} style sheet that sets both colours can be read`, () => {
    const pairs = [];
    const icons = [];
    for (const { conditions, selectors, set } of styleSheet(text).rules) {
      // There the colours are those of the system.
      if (conditions.includes("@media (forced-colors: active)")) continue;
      const own = Object.fromEntries(set);
      const background = own["background-color"] ?? own.background;
      if (!own.color || !background || own.color === "inherit" || selectors.some((s) => OWN_COLOURS.test(s))) continue;
      const list = selectors.includes(".brand-emblem") ? icons : pairs;
      for (const layers of backgrounds(background)) list.push([own.color, layers, ground(selectors[0])]);
    }
    assert.ok(pairs.length > 20, `only ${pairs.length} pairs`);
    readable(pairs);
    readable(icons, { least: LINE });
  });
}

test("Round 4 (S5): no style refers to a variable that nobody defines", () => {
  const files = ["frontend/shell/shell.css", "frontend/shell/shell.js", "frontend/shell/index.html", "frontend/sandbox/shim.js", "frontend/themes/tokens.css", "frontend/themes/luci-rs-compat.css"];
  const known = new Set([...tokens.names, ...Object.values(SHEETS).flatMap((text) => [...styleSheet(text).names])]);
  // The colour swatches of the System page bring theirs in a style attribute.
  for (const own of ["high", "medium", "text"]) known.add(`--swatch-${own}`);
  for (const file of files) {
    const used = [...read(file).matchAll(/var\((--[\w-]+)/g)].map((m) => m[1]);
    assert.deepEqual([...new Set(used)].filter((v) => !known.has(v)), [], file);
  }
});

test("Round 4 (S4): a page of stock LuCI finds the status colours under the names of Bootstrap", () => {
  const look = tokens.look({ "data-theme": "dark", "data-surface": "nord" });
  for (const [stock, own] of [["success", "ok"], ["warn", "warn"], ["error", "danger"]]) {
    assert.deepEqual(look.color(`var(--${stock}-color-high)`), look.color(`var(--${own}-color)`), stock);
  }
});

test("Round 4 (S5): the accents of the style sheet are those of the policy crate", () => {
  const blocks = [...TOKENS.matchAll(/^:root\[data-accent="(\w+)"\]/gm)].map((m) => m[1]);
  assert.ok(blocks.length >= 10);
  for (const name of blocks) {
    const look = tokens.look({ "data-accent": name });
    const wanted = inline(PRESETS.find((p) => p.name === name));
    for (const [property, value] of Object.entries(wanted)) assert.equal(look.value(property), value, `${name} ${property}`);
  }
});
