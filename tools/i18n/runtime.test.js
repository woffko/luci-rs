"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { execFileSync } = require("node:child_process");
const { test } = require("node:test");
const vm = require("node:vm");
const formulas = require("./plurals.json");
const { testCatalog } = require("./test-catalog");

// Decoded po2lmo output for fixtures/keys.po. CI can run without an SDK.
const keys = {
  "00000000": "nplurals=3; plural=n%3;",
  "610beed4": "A", "679ef6cd": "B", dda1d4e2: "C", "37a9b79b": "D", "65524f40": "E",
  "3cdec469": "F0", "5622a0fd": "F1", "21a210b8": "F2",
  "3a6473bb": "G0", d74c58c7: "G1", "00d11ee8": "G2",
};
const samples = [0, 1, 2, 5, 11, 21, 22, 101];
const indices = {
  ru:      [2, 0, 1, 2, 2, 0, 1, 0],
  pl:      [2, 0, 1, 2, 2, 2, 1, 2],
  fr:      [0, 0, 1, 1, 1, 1, 1, 1],
  de:      [1, 0, 1, 1, 1, 1, 1, 1],
  zh_Hans: [0, 0, 0, 0, 0, 0, 0, 0],
};

const context = vm.createContext({ TextEncoder, document: { documentElement: {} } }, {
  codeGeneration: { strings: false, wasm: false },
});
const script = path.join(__dirname, "../../frontend/common/i18n.js");
vm.runInContext(fs.readFileSync(script, "utf8"), context, { filename: script });
const { _, N_, format, setCatalog, hash } = context.LuciI18n;

test("the browser fixture matches po2lmo and stretches text without changing placeholders", () => {
  const file = path.join(__dirname, "fixtures/keys.po");
  assert.deepEqual(testCatalog(file), keys);
  setCatalog("test", testCatalog(file, { pseudo: true, titles: ["Services"] }));
  for (const id of ["Services", "Save & Apply", "Café"]) {
    assert.equal(_(id).length, id.length + Math.ceil(id.length * 0.4));
  }
  assert.match(N_(2, "1 flag", "%d flags"), /^%d flags+s$/);
  assert.equal(_("Open"), "Open");
  assert.equal(_("Open", "action verb").length, 6);
});

test("po2lmo keys, UTF-8, whitespace, context and the reserved formula key", () => {
  setCatalog("pt-br", keys);
  assert.equal(context.document.documentElement.lang, "pt-br");
  assert.equal(_(""), "");
  assert.equal(_("  "), "  ");
  assert.equal(_("  Save\t & \nApply "), "A");
  assert.equal(_("Open"), "Open");
  assert.equal(_(" Open ", "  action   verb  "), "B");
  assert.equal(_("Café"), "C");
  assert.equal(_("…"), "D");
  assert.equal(_("💡"), "E");
  assert.equal(hash("1 flag", null, 2), "21a210b8");
  assert.equal(N_(2, "%d change", "%d changes", "port"), "G2");
  assert.equal(N_(2, "%d change", "%d changes"), "%d changes");
  setCatalog("en", {});
  assert.equal(_("Save & Apply"), "Save & Apply");
  assert.equal(N_(1, "1 flag", "%d flags"), "1 flag");
});

for (const [code, forms] of Object.entries(indices)) {
  test("LuCI plural selection for " + code, () => {
    setCatalog(code, { ...keys, "00000000": formulas[code] });
    assert.deepEqual(samples.map(n => N_(n, "1 flag", "%d flags")), forms.map(i => "F" + i));
  });
}

test("all LuCI formulas parse, including six forms and nested conditionals", () => {
  for (const [code, formula] of Object.entries(formulas)) {
    const count = Number(formula.match(/nplurals=(\d+)/)[1]);
    const map = { "00000000": formula };
    for (let i = 0; i < count; i++) map[hash("item", null, i)] = "form" + i;
    setCatalog(code, map);
    for (let n = 0; n <= 200; n++) assert.match(N_(n, "item", "items"), /^form\d$/, code + " " + n);
  }
});

test("integer arithmetic, precedence, short circuit and right-associative ternaries", () => {
  setCatalog("test", { ...keys, "00000000": "nplurals=3; plural=!n ? 2 : n==1 || 2/(n-1)>1 ? 1 : 0;" });
  assert.deepEqual([0, 1, 2, 3].map(n => N_(n, "1 flag", "%d flags")), ["F2", "F1", "F1", "F0"]);
  setCatalog("test", { ...keys, "00000000": "nplurals=3; plural=(-3+2*n)/2;" });
  assert.equal(N_(3, "1 flag", "%d flags"), "F1");
});

test("a text with fewer forms than the rule has its highest one", () => {
  const map = { "00000000": "nplurals=2; plural=n != 1;", [hash("%d hour", null, 0)]: "%d saat" };
  setCatalog("tr", map);
  assert.deepEqual([0, 1, 5].map(n => N_(n, "%d hour", "%d hours")), ["%d saat", "%d saat", "%d saat"]);
  assert.equal(N_(5, "%d day", "%d days"), "%d days");
});

test("bad formulas and invalid forms never leak the header, run code or throw", () => {
  for (const header of [
    undefined, null, {}, "", "plural=n;", "nplurals=3; plural=n/0;",
    "nplurals=2; plural=1%0;", "nplurals=2; plural=0/0==0;",
    "nplurals=2; plural=n ? 1;", "nplurals=2; plural=2;",
    "nplurals=3; plural=(n;", "nplurals=3; plural=1; globalThis.changed=1;",
    "nplurals=3; plural=(globalThis.changed=1);", "nplurals=3; plural=n n;",
    "nplurals=3; plural=" + "!".repeat(200) + "0;",
    "nplurals=3; plural=" + "0+".repeat(200) + "0;",
    "nplurals=3; plural=9999999999999999999999999>n;",
  ]) {
    setCatalog("test", { ...keys, "00000000": header });
    assert.equal(N_(1, "1 flag", "%d flags"), "1 flag", String(header));
    assert.equal(N_(2, "1 flag", "%d flags"), "%d flags", String(header));
    assert.equal(_("Save & Apply"), "A");
    assert.equal(context.changed, undefined);
  }
});

test("an argument without a translation comes back as it is", () => {
  setCatalog("test", keys);
  for (const value of [undefined, null, 7, "No such text"]) assert.equal(_(value), value);
});

test("format substitutes once, supports literal percent and numbered arguments", () => {
  assert.equal(format("%s: %d%%", "%d", "50"), "%d: 50%");
  assert.equal(format("%2$s / %1$d", 3, "item"), "item / 3");
  assert.equal(format("%s %d", "$&"), "$& %d");
});

function compile(file) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "luci-rs-lmo-"));
  try {
    const output = path.join(dir, "catalog.lmo");
    execFileSync(process.env.PO2LMO || "po2lmo", [file, output]);
    const bytes = fs.readFileSync(output);
    const result = {};
    for (let i = bytes.readUInt32BE(bytes.length - 4); i < bytes.length - 4; i += 16) {
      const start = bytes.readUInt32BE(i + 8);
      result[bytes.toString("hex", i, i + 4)] = bytes.toString("utf8", start, start + bytes.readUInt32BE(i + 12));
    }
    return result;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

if (process.env.PO2LMO || process.env.LUCI_FEED) {
  test("fixture matches the host po2lmo", () => {
    assert.deepEqual(compile(path.join(__dirname, "fixtures/keys.po")), keys);
  });
}
if (process.env.LUCI_FEED) {
  test("real base catalogs return the expected indexed forms", () => {
    const context = "nft amount of flags";
    for (const [code, forms] of Object.entries(indices)) {
      const map = compile(path.join(process.env.LUCI_FEED, "modules/luci-base/po", code, "base.po"));
      assert.equal(map["00000000"], formulas[code]);
      setCatalog(code, map);
      samples.forEach((n, i) => {
        const value = map[hash("1 flag", context, forms[i])];
        assert.ok(value, code + " " + n);
        assert.equal(N_(n, "1 flag", "%d flags", context), value);
      });
    }
  });
}
