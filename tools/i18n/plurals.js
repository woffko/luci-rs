// Take a reproducible snapshot of the Plural-Forms headers from LuCI base.
// Refresh with: node tools/i18n/plurals.js /path/to/feeds/luci
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

// The code that looks up the messages in the browser.
const context = vm.createContext({ TextEncoder }, { codeGeneration: { strings: false, wasm: false } });
const script = path.join(__dirname, "../../frontend/common/i18n.js");
vm.runInContext(fs.readFileSync(script, "utf8"), context, { filename: script });
const { hash, setCatalog, N_ } = context.LuciI18n;

function baseFormula(feed, code) {
  const file = path.join(feed, "modules/luci-base/po", code, "base.po");
  const [header] = fs.readFileSync(file, "utf8").split(/\r?\n\r?\n/, 1);
  const fields = header.split(/\r?\n/).filter(line => line.startsWith('"')).map(line => JSON.parse(line)).join("");
  return fields.match(/^Plural-Forms: (.+)$/m)?.[1];
}

// The forms that stand for the number one and nothing else. In Russian the first
// one is for 21 as well, in French for 0, and Chinese has one form for all.
function formsOfOne(formula, count) {
  const indices = [...Array(count).keys()];
  setCatalog("", Object.fromEntries([["00000000", formula], ...indices.map(i => [hash("n", null, i), String(i)])]));
  const selected = [...Array(1000).keys()].map(n => N_(n, "n", "n"));
  return indices.filter(i => selected.indexOf(String(i)) === 1 && selected.lastIndexOf(String(i)) === 1);
}

if (require.main === module) {
  const feed = process.argv[2];
  if (!feed) throw new Error("Specify the LuCI feed root");
  const formulas = {};
  for (const code of fs.readdirSync(path.join(feed, "modules/luci-base/po")).sort()) {
    if (!/^[a-z]{2,3}(_[A-Za-z]+)?$/.test(code)) continue;
    const formula = baseFormula(feed, code);
    if (formula) formulas[code] = formula;
  }
  fs.writeFileSync(path.join(__dirname, "plurals.json"), JSON.stringify(formulas, null, 2) + "\n");
}

module.exports = { baseFormula, formsOfOne, hash };
