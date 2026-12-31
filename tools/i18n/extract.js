"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { key } = require("./po");

// Keep the extraction grammar deliberately small. The UI uses quoted literals
// for translations, with interpolation handled by format() after lookup.
function tokens(source) {
  const expression = /\/(?![*\/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^\/\\[\n])+\/[a-z]*/y;
  const pattern = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60|[\w$]+|\S/g;
  const result = [];
  let line = 1, start = 0;
  for (let match; (match = pattern.exec(source)); ) {
    line += source.slice(start, match.index).split("\n").length - 1;
    start = match.index;
    // A slash begins a regular expression unless it divides a value.
    if (match[0] === "/" && /^(?:|[^\w$)\]"'\x60]|return|typeof|case)$/.test(result.at(-1)?.raw ?? "")) {
      expression.lastIndex = start;
      match = expression.exec(source) || match;
      pattern.lastIndex = start + match[0].length;
    }
    const raw = match[0];
    if (raw.startsWith("//") || raw.startsWith("/*")) continue;
    result.push({ raw, line });
  }
  return result;
}

// Counted without the tokens: a call lost to a mistake in them is noticed.
function countCalls(source) {
  const code = source.split("\n").filter(line => !/^\s*(?:\/\/|\/\*|\*)/.test(line)).join("\n");
  return code.match(/(?<![\w$.]|function )(?:_\(\s*["'\x60]|N_\()/g)?.length ?? 0;
}

// JSON has the double quote only: it must be escaped, and no other may be.
function literal(raw) {
  if (!/^["']/.test(raw)) return null;
  const text = raw.slice(1, -1).replace(/\\[^]|"/g, s => s === "\\'" ? "'" : s === '"' ? '\\"' : s);
  return JSON.parse('"' + text + '"');
}

function argumentsAt(list, i) {
  const args = [[]];
  let depth = 0;
  for (; i < list.length; i++) {
    const token = list[i];
    if (token.raw === ")" && !depth) return args;
    if (token.raw === "," && !depth) {
      args.push([]);
      continue;
    }
    if (/^[([{]$/.test(token.raw)) depth++;
    if (/^[)\]}]$/.test(token.raw)) depth--;
    args.at(-1).push(token);
  }
  throw new Error("Unterminated call");
}

// The literals that an expression can give: "a", on ? "a" : "b", x || "a", and
// those of a list. What is passed to a call or compared is not among them.
function results(tokens) {
  const found = [];
  const groups = [];
  for (const [i, { raw }] of tokens.entries()) {
    const prev = tokens[i - 1]?.raw ?? "";
    if (/^[([{]$/.test(raw)) groups.push(raw !== "{" && !/[\w$)\]]$/.test(prev));
    else if (/^[)\]}]$/.test(raw)) groups.pop();
    else if (/^["'\x60]/.test(raw) && groups.every(Boolean) && /^[?:|&,([]?$/.test(prev) &&
        !/^[=!.]$/.test(tokens[i + 1]?.raw ?? "")) found.push(tokens[i]);
  }
  return found;
}

// The expression that starts at `i`: up to the end of the statement, of the
// property or of the call that it belongs to.
function expressionAt(list, i) {
  let depth = 0, end = i;
  for (; end < list.length; end++) {
    const { raw } = list[end];
    if (/^[([{]$/.test(raw)) depth++;
    else if (!depth && /^[,;)\]}]$/.test(raw)) break;
    else if (/^[)\]}]$/.test(raw)) depth--;
  }
  return list.slice(i, end);
}

// The literals that the page shows: labels, titles and the content of elements.
function displayed(list) {
  const shown = new Set();
  const add = tokens => results(tokens).forEach(token => shown.add(token));
  for (const [i, { raw }] of list.entries()) {
    const next = list[i + 1]?.raw;
    if (/^(?:textContent|innerText|title|placeholder|message)$/.test(raw) && /^[:=]$/.test(next) && list[i + 2]?.raw !== "=") {
      add(expressionAt(list, i + 2));
    }
    if (next !== "(" || list[i - 1]?.raw === "function") continue;
    if (/^(?:showPolicyBanner|showLogin|alert|confirm|createTextNode)$/.test(raw)) add(argumentsAt(list, i + 2)[0]);
    if (/^(?:el|E)$/.test(raw)) argumentsAt(list, i + 2).slice(1).forEach(add);
    if (raw === "setAttribute") {
      const [name, value = []] = argumentsAt(list, i + 2);
      if (/^["'](?:title|aria-label|placeholder)["']$/.test(name[0]?.raw)) add(value);
    }
  }
  return shown;
}

function javascript(source, add, warn) {
  // These are column identifiers looked up in both languages by watchCells().
  const list = tokens(source.replace(/const LEASE_COLUMNS = \[[\s\S]*?\n  \];/, s => s.replace(/[^\n]/g, " ")));
  const marked = new Set();
  let calls = 0;
  for (const [i, token] of list.entries()) {
    const plural = token.raw === "N_";
    if ((!plural && token.raw !== "_") || list[i + 1]?.raw !== "(" || list[i - 1]?.raw === "function") continue;
    const args = argumentsAt(list, i + 2);
    if (plural) args.shift();
    if (!args.at(-1)?.length) args.pop();
    // Dynamic titles (menu.d, plugin manifests, broker responses) have their
    // own sources. A concatenated or interpolated msgid is always a mistake.
    if (!plural && args[0]?.length && !/^["'\x60]/.test(args[0][0].raw)) continue;
    calls++;
    if (args.length < (plural ? 2 : 1) || args.length > (plural ? 3 : 2) ||
        args.some(arg => arg.length !== 1 || literal(arg[0].raw) == null)) {
      throw new Error("Expected literal translation arguments on line " + token.line);
    }
    const values = args.map(([part]) => {
      marked.add(part);
      return literal(part.raw);
    });
    add(token.line, values[0], plural ? values[1] : undefined, values[plural ? 2 : 1]);
  }
  const expected = countCalls(source);
  if (calls !== expected) throw new Error("Found " + calls + " of " + expected + " translation calls");
  if (!warn) return;
  const shown = displayed(list);
  for (const [i, token] of list.entries()) {
    if (!/^["'\x60]/.test(token.raw) || marked.has(token)) continue;
    const value = token.raw.slice(1, -1);
    const prev = list[i - 2]?.raw;
    if (/^(?:class|className|style|querySelector|querySelectorAll|key)$/.test(prev)) continue;
    if (/^(?:use strict|open:\w+|allow-scripts [\w -]+|content-type: .*)$/.test(value)) continue;
    if (/^(?:btn-|lrs-badge |sandbox-frame |HTTP \$|backup-\$|\\n--- stderr ---|(?:add|remove)  \$|\$\{(?:rk|s\.listenAddr)\})/.test(value)) continue;
    if (["Enter", "Escape", "invalid CSRF token", "invalid password", "luci-rs: no page at"].includes(value)) continue;
    if (value === "aria-label" && list[i - 1]?.raw === ",") continue;
    const text = shown.has(token) ? value.replace(/\$\{[^}]*\}/g, "") : value;
    if (visible(text, shown.has(token))) warn(token.line, value);
  }
}

const exceptions = new Set(["github.com/woffko/luci-rs", "luci-rs", "LuCI", "OpenWrt", "uHTTPd", "luci-rs — OpenWrt", "Ctrl+K", "High Availability", "root", "R", "new_instance", "luci.main.accent", "%s / %s (%d%%)", "(prefers-color-scheme: dark)", "(prefers-reduced-motion: reduce)", "color-mix(in srgb, var(${token}) 100%, black)"]);

function visible(value, display) {
  if (exceptions.has(value) || !/[a-z]/i.test(value)) return false;
  if (/^(?:\/|wss?:\/\/|#[\da-f]{6}$)/i.test(value)) return false;
  if (display) return true;
  return /^[A-Z][a-z]+[!?.…]?$/.test(value) || /[A-Za-z]{2,}:? +[A-Za-z$(]/.test(value);
}

function decode(value) {
  const entities = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
  return value.replace(/&(#x[\da-f]+|#\d+|\w+);/gi, (_, name) => {
    if (name.startsWith("#")) return String.fromCodePoint(Number(name.slice(1).replace(/^x/i, "0x")));
    if (!Object.hasOwn(entities, name)) throw new Error("Unknown HTML entity " + name);
    return entities[name];
  });
}

function html(source, add, warn) {
  // data-i18n belongs on text-only nodes. Attributes have separate markers
  // so translating a title or a placeholder never replaces a control.
  const pattern = /<!--[\s\S]*?-->|<![^>]*>|<\/[^>]*>|<[\w-]+(?:[^"'>]|"[^"]*"|'[^']*')*>|[^<]+/g;
  let start = 0, line = 1, textMarked = false, context;
  for (const match of source.matchAll(pattern)) {
    const raw = match[0];
    line += source.slice(start, match.index).split("\n").length - 1;
    start = match.index;
    if (raw[0] !== "<") {
      const value = decode(raw).trim();
      if (textMarked) add(line, value, undefined, context);
      else if (warn && visible(value, true)) warn(line, value);
      textMarked = false;
      continue;
    }
    if (textMarked) throw new Error("Expected text after data-i18n on line " + line);
    if (/^<[!/]/.test(raw)) continue;
    const attrs = new Map();
    for (const [, name, value] of raw.matchAll(/\s+([\w-]+)(?:\s*=\s*("[^"]*"|'[^']*'))?/g)) {
      attrs.set(name, value ? decode(value.slice(1, -1)) : "");
    }
    context = attrs.get("data-i18n-context");
    textMarked = attrs.has("data-i18n");
    for (const name of ["placeholder", "aria-label", "title", "label"]) {
      const value = attrs.get(name);
      if (attrs.has("data-i18n-" + name)) add(line, value, undefined, context);
      else if (warn && value && visible(value, true)) warn(line, value);
    }
  }
}

function extract(root, check = false) {
  const messages = new Map();
  const warnings = [];
  for (const file of [
    "frontend/shell/shell.js", "frontend/sandbox/shim.js", "frontend/shell/index.html",
    "tools/i18n/messages.json", "crates/luci-rs-policy/src/menu.rs", "crates/luci-rs-gateway/src/search.rs",
  ]) {
    const source = fs.readFileSync(path.join(root, file), "utf8");
    function add(line, id, plural, context) {
      const ref = file + ":" + line;
      if (!id) throw new Error(ref + ": empty message");
      const entry = { id, plural, context, refs: new Set() };
      for (const part of [id, plural, context]) {
        if (part != null && (!part || part.trim().replace(/\s+/g, " ") !== part)) {
          throw new Error(ref + ": non-canonical whitespace in " + JSON.stringify(part));
        }
      }
      const k = key(entry);
      const old = messages.get(k);
      if (old && old.plural !== plural) throw new Error(ref + ": ambiguous plural for " + id);
      if (!old) messages.set(k, entry);
      messages.get(k).refs.add(ref);
    }
    const warn = check ? (line, value) => warnings.push(file + ":" + line + ": " + value) : null;
    if (file.endsWith(".js")) javascript(source, add, warn);
    if (file.endsWith(".html")) html(source, add, warn);
    if (file.endsWith(".json")) {
      for (const id of JSON.parse(source)) {
        const pos = source.indexOf(JSON.stringify(id));
        add(source.slice(0, pos).split("\n").length, id);
      }
    }
    if (file.endsWith(".rs")) {
      source.split("\n").forEach((line, i) => {
        if (!/\/\/ i18n\s*$/.test(line)) return;
        const quoted = line.match(/"(?:\\.|[^"\\])*"/);
        if (!quoted) throw new Error(file + ":" + (i + 1) + ": missing built-in title");
        add(i + 1, JSON.parse(quoted[0]));
      });
    }
  }
  if (warnings.length) throw new Error("Unmarked UI literals:\n" + warnings.join("\n"));
  return new Map([...messages].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
}

module.exports = { extract, html, javascript };
