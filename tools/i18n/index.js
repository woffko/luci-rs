#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { extract } = require("./extract");
const { language, parse, render, validate } = require("./po");

// Neither replaces invalid bytes nor drops a byte order mark, as po2lmo.
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function run(command, root) {
  if (!["extract", "merge", "check"].includes(command)) {
    throw new Error("Usage: node tools/i18n extract|merge|check");
  }
  const dir = path.join(root, "openwrt/luci-rs/po");
  const template = path.join(dir, "templates/luci-rs.pot");
  const messages = extract(root, command === "check");
  const pot = render(messages);
  if (command === "extract") {
    fs.mkdirSync(path.dirname(template), { recursive: true });
    fs.writeFileSync(template, pot);
    return;
  }
  if (!fs.existsSync(template) || fs.readFileSync(template, "utf8") !== pot) {
    throw new Error("Stale luci-rs.pot, run node tools/i18n extract");
  }
  const codes = fs.readdirSync(dir).filter(code => code !== "templates" && fs.statSync(path.join(dir, code)).isDirectory());
  if (!codes.length) throw new Error("No languages in " + dir);
  for (const code of codes.sort()) {
    const file = path.join(dir, code, "luci-rs.po");
    try {
      const lang = language(code);
      const po = parse(fs.existsSync(file) ? utf8.decode(fs.readFileSync(file)) : "");
      if (command === "merge") fs.writeFileSync(file, render(messages, lang, po));
      else validate(messages, lang, po);
    } catch (error) {
      throw new Error(file + ": " + error.message);
    }
  }
  return { messages: messages.size, languages: codes.length };
}

if (require.main === module) {
  try {
    const result = run(process.argv[2], path.resolve(__dirname, "../.."));
    if (result) console.log(result.messages + " messages in " + result.languages + " languages");
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
module.exports = { run };
