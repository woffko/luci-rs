"use strict";
/* The colours of a style sheet without a browser, for tests of the contrast.
 *
 *   const sheet = styleSheet(text);
 *   const look = sheet.look({ "data-theme": "dark", "data-surface": "nord" });
 *   ratio(look.color("var(--ok-color)"), look.color("var(--bg-surface)"));
 *
 * It knows what frontend/themes/tokens.css uses: rules for `:root` with
 * attributes, var(), light-dark(), color-mix() and the relative forms of
 * oklab() and color(xyz-d65). Anything else is an error, so that a notation it
 * does not know never passes for a colour. A test in shell-theme.test.js holds
 * its results against those of Chromium. */

const BLOCK = /^@(media|supports)\b/;

/** Splits at `sep` (one character), except inside of brackets. */
function split(text, sep) {
  const parts = [""];
  let depth = 0;
  for (const c of text) {
    depth += c === "(" ? 1 : c === ")" ? -1 : 0;
    if (c === sep && !depth) parts.push("");
    else parts[parts.length - 1] += c;
  }
  return parts.map((part) => part.trim()).filter(Boolean);
}

/** The rules of a style sheet in their order: `{ conditions, selectors, set }`. */
function parseRules(text, conditions = [], out = []) {
  let at = 0;
  for (let open; (open = text.indexOf("{", at)) >= 0; ) {
    const head = text.slice(at, open).trim();
    let end = open + 1;
    for (let depth = 1; depth; end++) depth += text[end] === "{" ? 1 : text[end] === "}" ? -1 : 0;
    const body = text.slice(open + 1, end - 1);
    if (BLOCK.test(head)) parseRules(body, [...conditions, head], out);
    else if (!head.startsWith("@")) {
      const set = split(body, ";").map((line) => [line.slice(0, line.indexOf(":")).trim(), line.slice(line.indexOf(":") + 1).trim()]);
      out.push({ conditions, selectors: split(head, ","), set });
    }
    at = end;
  }
  return out;
}

/** How specific a selector is that matches the root element, or 0. */
function matchRoot(selector, attributes) {
  if (!selector.startsWith(":root")) return 0;
  let specificity = 1;
  for (let rest = selector.slice(5); rest; specificity += 1) {
    const part = /^(?:\[([\w-]+)="([^"]*)"\]|:not\(\[([\w-]+)\]\)|:is\(([^)]*)\))/.exec(rest);
    if (!part) return 0;
    const [all, name, value, absent, any] = part;
    if (name && attributes[name] !== value) return 0;
    if (absent && attributes[absent] !== undefined) return 0;
    if (any && !split(any, ",").some((one) => matchRoot(`:root${one}`, attributes))) return 0;
    rest = rest.slice(all.length);
  }
  return specificity;
}

/** A number: calc(), min() and max() with the channels of a colour in it. */
function number(text, channels) {
  const tokens = text.match(/\d*\.?\d+(?:e\d+)?|[a-z]+\(?|[-+*/(),]/g) || [];
  const next = (...wanted) => (wanted.includes(tokens[0]) ? tokens.shift() : null);
  const list = () => {
    const values = [sum()];
    while (next(",")) values.push(sum());
    if (!next(")")) throw new Error(`no end: ${text}`);
    return values;
  };
  const value = () => {
    const token = tokens.shift();
    if (token === "-") return -value();
    if (token === "calc(" || token === "(") return list()[0];
    if (token === "min(") return Math.min(...list());
    if (token === "max(") return Math.max(...list());
    const result = token in channels ? channels[token] : Number(token);
    if (Number.isNaN(result)) throw new Error(`not a number: ${token} in ${text}`);
    return result;
  };
  const product = () => {
    let result = value();
    for (let op; (op = next("*", "/")); ) result = op === "*" ? result * value() : result / value();
    return result;
  };
  const sum = () => {
    let result = product();
    for (let op; (op = next("+", "-")); ) result += op === "+" ? product() : -product();
    return result;
  };
  const result = sum();
  if (tokens.length) throw new Error(`not a number: ${text}`);
  return result;
}

const toLinear = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
const toGamma = (v) => (v < 0 ? -toGamma(-v) : v <= 0.0031308 ? v * 12.92 : 1.055 * v ** (1 / 2.4) - 0.055);
const times = (matrix, v) => matrix.map((row) => row[0] * v[0] + row[1] * v[1] + row[2] * v[2]);

// Linear sRGB to and from each space, as in CSS Color 4.
const RGB_XYZ = [[0.4123908, 0.35758434, 0.18048079], [0.21263901, 0.71516868, 0.07219232], [0.01933082, 0.11919478, 0.95053215]];
const XYZ_RGB = [[3.24096994, -1.53738318, -0.49861076], [-0.96924364, 1.8759675, 0.04155506], [0.05563008, -0.20397696, 1.05697151]];
const RGB_LMS = [[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]];
const LMS_RGB = [[4.0767416621, -3.3077115913, 0.2309699292], [-1.2684380046, 2.6097574011, -0.3413193965], [-0.0041960863, -0.7034186147, 1.707614701]];
const LMS_LAB = [[0.2104542553, 0.793617785, -0.0040720468], [1.9779984951, -2.428592205, 0.4505937099], [0.0259040371, 0.7827717662, -0.808675766]];
const LAB_LMS = [[1, 0.3963377774, 0.2158037573], [1, -0.1055613458, -0.0638541728], [1, -0.0894841775, -1.291485548]];
const SPACES = {
  "xyz-d65": { names: ["x", "y", "z"], from: (rgb) => times(RGB_XYZ, rgb), to: (xyz) => times(XYZ_RGB, xyz) },
  oklab: {
    names: ["l", "a", "b"],
    from: (rgb) => times(LMS_LAB, times(RGB_LMS, rgb).map(Math.cbrt)),
    to: (lab) => times(LMS_RGB, times(LAB_LMS, lab).map((v) => v ** 3)),
  },
};

/** A colour as `[red, green, blue, alpha]`, each from 0 to 1. One that sRGB
 * cannot show has a part outside of that. */
function parseColor(text, dark) {
  const colour = (part) => parseColor(part, dark);
  if (text === "transparent") return [0, 0, 0, 0];
  if (text === "white") return [1, 1, 1, 1];
  if (text === "black") return [0, 0, 0, 1];
  const hex = /^#(?:([\da-f]{3})|([\da-f]{6}))$/i.exec(text);
  if (hex) return [...(hex[2] ? hex[2].match(/../g) : [...hex[1]].map((c) => c + c)).map((part) => parseInt(part, 16) / 255), 1];
  const call = /^([a-z-]+)\((.*)\)$/.exec(text);
  const args = call ? split(call[2], ",") : [];
  switch (call && call[1]) {
    case "rgb":
    case "rgba":
      return [...args.slice(0, 3).map((v) => Number(v) / 255), Number(args[3] ?? 1)];
    case "light-dark":
      return colour(args[dark ? 1 : 0]);
    case "color-mix": {
      if (args[0] !== "in srgb") throw new Error(`the colour space of ${text}`);
      const [a, b] = args.slice(1).map((arg) => {
        const share = /^(.*) ([\d.]+)%$/.exec(arg);
        return share ? { of: colour(share[1]), share: share[2] / 100 } : { of: colour(arg) };
      });
      a.share ??= b.share === undefined ? 0.5 : 1 - b.share;
      b.share ??= 1 - a.share;
      const alpha = a.of[3] * a.share + b.of[3] * b.share;
      const part = (i) => (alpha ? (a.of[i] * a.of[3] * a.share + b.of[i] * b.of[3] * b.share) / alpha : 0);
      return [part(0), part(1), part(2), alpha];
    }
    case "oklab":
    case "color": {
      const words = split(call[2], " ");
      if (words[0] !== "from") break;
      const origin = colour(words[1]);
      const space = SPACES[call[1] === "oklab" ? "oklab" : words[2]];
      const wanted = words.slice(call[1] === "oklab" ? 2 : 3);
      if (!space || wanted.length !== 3) break;
      const values = space.from(origin.slice(0, 3).map(toLinear));
      const channels = Object.fromEntries(space.names.map((name, i) => [name, values[i]]));
      return [...space.to(wanted.map((part) => number(part, channels))).map(toGamma), origin[3]];
    }
  }
  throw new Error(`not a colour this file knows: ${text}`);
}

function styleSheet(text) {
  const rules = parseRules(text.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/\s+/g, " "));
  const names = new Set(rules.flatMap((rule) => rule.set.map(([name]) => name)).filter((name) => name.startsWith("--")));

  /** The root element with these attributes. `system`: the scheme that the
   * browser prefers; `inline`: what a script has set on the element; `old`: a
   * browser that knows none of the features the sheet asks for. */
  const look = (attributes, { system = "light", inline = {}, old = false } = {}) => {
    const found = {};
    for (const { conditions, selectors, set } of rules) {
      const holds = conditions.every((c) => (c.startsWith("@supports") ? c.startsWith("@supports not") === old : c === "@media (prefers-color-scheme: dark)" && system === "dark"));
      const specificity = holds && Math.max(...selectors.map((one) => matchRoot(one, attributes)));
      if (!specificity) continue;
      for (const [name, value] of set) if (!(found[name] && found[name].specificity > specificity)) found[name] = { value, specificity };
    }
    const value = (name) => inline[name] ?? (found[name] && found[name].value);
    const dark = value("color-scheme") === "dark";
    const known = new Map();
    const resolve = (source) => {
      const open = source.lastIndexOf("var(");
      if (open < 0) return source;
      let close = open + 4;
      for (let depth = 1; depth; close++) depth += source[close] === "(" ? 1 : source[close] === ")" ? -1 : 0;
      const inside = source.slice(open + 4, close - 1);
      const [name] = split(inside, ",");
      const replaced = value(name) ?? (inside.includes(",") ? inside.slice(inside.indexOf(",") + 1).trim() : undefined);
      if (replaced === undefined) throw new Error(`${name} is not defined`);
      return resolve(source.slice(0, open) + replaced + source.slice(close));
    };
    const color = (source) => {
      if (!known.has(source)) known.set(source, parseColor(resolve(source), dark));
      return known.get(source);
    };
    return { dark, value, color };
  };
  return { rules, names, look };
}

/** A colour as the screen shows it. */
const shown = (colour) => colour.map((v) => Math.min(1, Math.max(0, v)));

/** What is seen where `top` lies on the opaque colour `below`. */
const over = (top, below) => [0, 1, 2].map((i) => shown(top)[i] * top[3] + below[i] * (1 - top[3])).concat(1);

/** The relative luminance and the contrast ratio of WCAG 2. */
const luminance = (colour) => 0.2126 * toLinear(colour[0]) + 0.7152 * toLinear(colour[1]) + 0.0722 * toLinear(colour[2]);
function ratio(a, b) {
  const [x, y] = [luminance(shown(a)), luminance(shown(b))];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

module.exports = { styleSheet, over, ratio, luminance, shown };
