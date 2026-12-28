// The subset of gettext PO consumed by LuCI's po2lmo.
"use strict";

const { baseFormula, formsOfOne } = require("./plurals");
const formulas = require("./plurals.json");

function language(code, feed = process.env.LUCI_FEED) {
  if (!/^[a-z]{2,3}(_[A-Za-z]+)?$/.test(code)) throw new Error("Invalid PO directory " + code);
  const formula = feed ? baseFormula(feed, code) : formulas[code];
  const count = /^nplurals=(10|[1-9]);/.exec(formula);
  if (!count) throw new Error(code + ": no LuCI base.po plural rule. Set LUCI_FEED to the feed root.");
  return { code, formula, count: Number(count[1]), one: formsOfOne(formula, Number(count[1])) };
}

function key(entry) {
  return JSON.stringify([entry.context, entry.id]);
}

const FIELDS = ["msgctxt", "msgid", "msgid_plural", "msgstr"];

// po2lmo knows only the escapes \" and \\ and writes the others as they are.
// In the header it looks for \n at the end of each field, but only after it has
// resolved the others: there \\n ends a field, too.
function unquote(quoted, header) {
  const rest = quoted.replace(header ? /\\["n]/g : /\\["\\]/g, "");
  if (rest.includes("\\")) throw new Error("Unsupported escape in " + quoted);
  return JSON.parse(quoted);
}

function parse(text) {
  if (/[\ufeff\ufffd]/.test(text)) throw new Error("Not UTF-8 without a byte order mark");
  const entries = new Map();
  let header;
  for (const block of text.replace(/\r\n/g, "\n").trim().split(/\n[ \t]*\n+/)) {
    const fields = {};
    let last;
    const comments = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith("#:") || line.startsWith("#~")) continue;
      if (line.startsWith("#")) {
        comments.push(line);
        continue;
      }
      if (Buffer.byteLength(line) >= 4095) throw new Error("Line too long for po2lmo");
      const match = /^(?:(msgctxt|msgid(?:_plural)?|msgstr(?:\[\d\])?) )?(".*")$/.exec(line);
      if (!match || (!last && !match[1])) throw new Error("Bad PO line " + line);
      if (match[1]) {
        last = match[1];
        if (Object.hasOwn(fields, last)) throw new Error("Duplicate " + last);
        const rank = name => FIELDS.indexOf(name.replace(/\[.*/, ""));
        if (Object.keys(fields).some(name => rank(name) > rank(last))) throw new Error(last + " is out of order");
        fields[last] = "";
      }
      fields[last] += unquote(match[2], last === "msgstr" && fields.msgid === "");
    }
    const { msgid: id, msgctxt: context, msgid_plural: plural } = fields;
    if (!Object.keys(fields).length) continue;
    if (id == null) throw new Error("Missing msgid");
    if (id === "") {
      // po2lmo takes one with a context for the header as well.
      if (header || context != null || plural != null || !fields.msgstr?.endsWith("\n")) {
        throw new Error("Invalid PO header");
      }
      header = { text: fields.msgstr, comments };
      continue;
    }
    const forms = Object.keys(fields).filter(f => f.startsWith("msgstr"));
    if (!forms.length || forms.some((name, i) => name !== (plural ? "msgstr[" + i + "]" : "msgstr"))) {
      throw new Error(id + ": invalid plural form numbering");
    }
    const values = forms.map(f => fields[f]);
    if (values.some(value => /[\u0000-\u001f]/.test(value))) {
      throw new Error(id + ": control characters are not supported by po2lmo");
    }
    const entry = { id, context, plural, values, comments };
    if (entries.has(key(entry))) throw new Error(id + ": duplicate message");
    entries.set(key(entry), entry);
  }
  if (!header && text.trim()) throw new Error("Missing PO header");
  return { header, entries };
}

function newHeader(lang) {
  const fields = ["Project-Id-Version: luci-rs", "Content-Type: text/plain; charset=UTF-8"];
  if (lang) fields.push("Language: " + lang.code, "Plural-Forms: " + lang.formula);
  return {
    comments: lang ? ["# Machine-assisted translation. Needs review by a native speaker."] : [],
    text: fields.join("\n") + "\n",
  };
}

function render(messages, lang, previous = {}) {
  const header = previous.header || newHeader(lang);
  const lines = [...header.comments, 'msgid ""', 'msgstr ""'];
  const quote = JSON.stringify;
  for (const line of header.text.match(/[^\n]*\n|[^\n]+$/g) || []) lines.push(quote(line));

  for (const entry of messages.values()) {
    const { id, context, plural, refs } = entry;
    const old = previous.entries?.get(key(entry));
    // A changed plural or context needs a fresh translation too.
    const reuse = old?.plural === plural ? old : undefined;
    lines.push("", ...(reuse?.comments || []));
    for (const ref of refs) lines.push("#: " + ref);
    if (context != null) lines.push("msgctxt " + quote(context));
    lines.push("msgid " + quote(id));
    if (plural) {
      lines.push("msgid_plural " + quote(plural));
      for (let i = 0; i < (lang?.count ?? 2); i++) {
        lines.push("msgstr[" + i + "] " + quote(reuse?.values[i] || ""));
      }
    } else {
      lines.push("msgstr " + quote(reuse?.values[0] || ""));
    }
  }
  return lines.join("\n") + "\n";
}

// Compare the argument number and type. Word order can change with %2$s etc.
function placeholders(value) {
  let index = 0;
  const args = [];
  for (const [, pos, type] of value.matchAll(/%%|%(?:([1-9]\d*)\$)?([a-zA-Z])/g)) {
    if (!type) continue;
    if (type !== "s" && type !== "d") throw new Error("Unsupported placeholder %" + type);
    args.push((pos || ++index) + type);
  }
  return args.sort().join(",");
}

function validate(messages, lang, po) {
  const { header, entries } = po;
  const fields = header?.text.split("\n") || [];
  if (!fields.includes("Language: " + lang.code)) throw new Error("Wrong Language header");
  const rules = fields.filter(line => /^Plural-Forms:/i.test(line));
  if (rules.length !== 1 || rules[0] !== "Plural-Forms: " + lang.formula) {
    throw new Error("Plural-Forms differs from LuCI base.po");
  }
  for (const entry of messages.values()) {
    const { id, plural } = entry;
    const found = entries.get(key(entry));
    if (!found || found.plural !== plural) throw new Error(id + ": missing or stale, run merge");
    if (found.comments.some(line => /^#,.*\bfuzzy\b/.test(line))) throw new Error(id + ": fuzzy translation");
    if (found.values.length !== (plural ? lang.count : 1)) throw new Error(id + ": wrong plural count");
    for (const [i, value] of found.values.entries()) {
      if (!/[^\p{C}\p{Z}]/u.test(value)) throw new Error(id + ": empty translation");
      // "One rule" needs no number, a form for 1 and 21 does.
      const sources = !plural ? [id] : lang.one.includes(i) ? [id, plural] : [plural];
      if (!sources.map(placeholders).includes(placeholders(value))) {
        throw new Error(id + ": changed placeholders in form " + i);
      }
    }
  }
  if (entries.size !== messages.size) throw new Error("Obsolete entries, run merge");
}

module.exports = { key, language, parse, render, validate };
