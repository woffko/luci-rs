"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { testCatalog } = require("./test-catalog");

test("the main OpenWrt package discovers all PO directories and uses LuCI file names", (t) => {
  const pkg = path.resolve(__dirname, "../../openwrt/luci-rs");
  const recipe = fs.readFileSync(path.join(pkg, "Makefile"), "utf8");
  assert.match(recipe, /^PKG_BUILD_DEPENDS.*\bluci-base\/host\b/m);
  assert.match(recipe, /define Package\/luci-rs\/install\n\s*\$\(call Install\/Catalogs,\$\(1\)\)/);
  // The jail gets the directory of LuCI's language packs at the start. It
  // must exist before the first pack is installed.
  assert.match(recipe, /define Package\/luci-rs\/install\n[^]*?\$\(INSTALL_DIR\) \$\(1\)\/usr\/lib\/lua\/luci\/i18n\n[^]*?endef/);
  // Only the catalog recipe needs to run. No SDK or cross-compiler.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "luci-rs-package-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const stub of ["rules.mk", "package.mk", "feeds/packages/lang/rust/rust-package.mk"]) {
    fs.mkdirSync(path.dirname(path.join(dir, stub)), { recursive: true });
    fs.writeFileSync(path.join(dir, stub), "");
  }
  const input = [
    "TOPDIR:=.", "INCLUDE_DIR:=.", "INSTALL_DIR:=mkdir -p", "include " + pkg + "/Makefile",
    "catalogs:", "\t$(call Install/Catalogs,out)", "",
  ].join("\n");
  const opts = { input, cwd: dir, encoding: "utf8" };
  const make = ["-f", "-", "catalogs"];
  const plan = execFileSync("make", ["-n", ...make], opts);
  assert.doesNotMatch(plan, /usr\/lib\/lua/);
  const codes = fs.readdirSync(path.join(pkg, "po")).filter(code => code !== "templates");
  for (const code of ["de", "es", "fr", "it", "pl", "pt_BR", "ru", "uk", "zh_Hans"]) assert.ok(codes.includes(code), code);
  const aliases = { bn_BD: "bn", nb_NO: "no", pt_BR: "pt-br", zh_Hans: "zh-cn", zh_Hant: "zh-tw" };
  const files = codes.map(code => "out/usr/share/luci-rs/i18n/luci-rs." + (aliases[code] || code) + ".lmo");
  assert.deepEqual(plan.match(/out\/\S+?\.lmo/g)?.sort(), files.slice().sort());
  if (!process.env.PO2LMO) return;
  fs.symlinkSync(path.resolve(process.env.PO2LMO), path.join(dir, "po2lmo"));
  execFileSync("make", make, { ...opts, env: { ...process.env, PATH: dir + ":" + process.env.PATH } });
  for (const [i, file] of files.entries()) {
    const bytes = fs.readFileSync(path.join(dir, file));
    const expected = testCatalog(path.join(pkg, "po", codes[i], "luci-rs.po"));
    for (let p = bytes.readUInt32BE(bytes.length - 4); p < bytes.length - 4; p += 16) {
      const key = bytes.toString("hex", p, p + 4);
      const start = bytes.readUInt32BE(p + 8);
      const value = bytes.toString("utf8", start, start + bytes.readUInt32BE(p + 12));
      assert.equal(value, expected[key], file + " " + key);
      delete expected[key];
    }
    // po2lmo can omit translations identical to the English original.
    const { entries } = require("./po").parse(fs.readFileSync(path.join(pkg, "po", codes[i], "luci-rs.po"), "utf8"));
    for (const value of Object.values(expected)) {
      assert.ok([...entries.values()].some(e => e.id === value), file + " missing " + value);
    }
  }
});
