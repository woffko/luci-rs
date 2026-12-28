// Take a reproducible snapshot of the Plural-Forms headers from LuCI base.
// Refresh with: node tools/i18n/plurals.js /path/to/feeds/luci
"use strict";

const fs = require("node:fs");
const path = require("node:path");

function baseFormula(feed, code) {
  const file = path.join(feed, "modules/luci-base/po", code, "base.po");
  const [header] = fs.readFileSync(file, "utf8").split(/\r?\n\r?\n/, 1);
  const fields = header.split(/\r?\n/).filter(line => line.startsWith('"')).map(line => JSON.parse(line)).join("");
  return fields.match(/^Plural-Forms: (.+)$/m)?.[1];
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

module.exports = { baseFormula };
