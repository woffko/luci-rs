// Feed the mock gateway directly from the PO files, without an OpenWrt SDK.
// The production gateway always reads compiled .lmo archives.
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { parse } = require("./po");

const context = vm.createContext({ TextEncoder }, { codeGeneration: { strings: false, wasm: false } });
const script = path.join(__dirname, "../../frontend/common/i18n.js");
vm.runInContext(fs.readFileSync(script, "utf8"), context, { filename: script });
const { hash } = context.LuciI18n;

// Stretch words rather than appending one long suffix, keeping line breaks
// between words possible and format placeholders intact.
function expand(text) {
  const size = Math.ceil(text.length * 0.4);
  const words = text.match(/%%|%(?:\d+\$)?[ds]|[a-z]+/gi)?.filter(s => !s.startsWith("%")).length || 0;
  if (!words) return text + "x".repeat(size);
  let remaining = size;
  let left = words;
  return text.replace(/%%|%(?:\d+\$)?[ds]|[a-z]+/gi, word => {
    if (word.startsWith("%")) return word;
    const length = Math.ceil(remaining / left--);
    remaining -= length;
    return word + word.at(-1).repeat(length);
  });
}

function testCatalog(file, { pseudo = false, titles = [] } = {}) {
  const { header, entries } = parse(fs.readFileSync(file, "utf8"));
  const formula = pseudo ? "nplurals=2; plural=n != 1;" : header.text.match(/^Plural-Forms: (.+)$/m)?.[1];
  const result = formula ? { "00000000": formula } : {};
  for (const { id, context, plural, values } of entries.values()) {
    values.forEach((value, i) => {
      const translation = pseudo ? expand(i ? plural : id) : value;
      if (translation) result[hash(id, context, plural ? i : null)] = translation;
    });
  }
  if (pseudo) {
    for (const title of titles) result[hash(title)] = expand(title);
  }
  return result;
}

module.exports = { hash, testCatalog };
