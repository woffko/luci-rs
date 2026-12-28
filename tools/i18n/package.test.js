"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { testCatalog } = require("./test-catalog");

const repo = path.resolve(__dirname, "../..");
const pkg = path.join(repo, "openwrt/luci-rs");
const recipe = fs.readFileSync(path.join(pkg, "Makefile"), "utf8");
const name = "luci-rs-" + /^PKG_VERSION:=(.+)$/m.exec(recipe)[1];
const digest = "0123456789abcdef".repeat(4);
const codes = fs.readdirSync(path.join(pkg, "po")).filter(code => code !== "templates");
const aliases = { bn_BD: "bn", nb_NO: "no", pt_BR: "pt-br", zh_Hans: "zh-cn", zh_Hant: "zh-tw" };
const catalogs = codes.map(code => "luci-rs." + (aliases[code] || code) + ".lmo").sort();

// What the recipe needs of OpenWrt's make files, without an SDK or a compiler.
// BuildPackage expands the install section twice there, too.
const stubs = {
  "rules.mk": [
    "INSTALL_DIR:=mkdir -p", "INSTALL_BIN:=cp", "INSTALL_DATA:=cp", "INSTALL_CONF:=cp", "CP:=cp -fpR", "LN:=ln -sf",
    "define ERROR_MESSAGE", "\techo \"$(1)\" >&2", "endef",
  ],
  "package.mk": [
    "PKG_BUILD_DIR:=$(TOPDIR)/build/$(PKG_NAME)-$(PKG_VERSION)",
    "PKG_INSTALL_DIR:=$(TOPDIR)/bin-dir",
    "define Build/Prepare/Default", "\ttar -C $(PKG_BUILD_DIR)/.. -xzf $(TOPDIR)/dl/$(PKG_SOURCE)", "endef",
    "Build/Prepare=$(call Build/Prepare/Default,)",
    "define BuildPackage", "$(file >$(TOPDIR)/prerm,$(Package/$(1)/prerm))", "package:",
    "\tmkdir -p $(PKG_BUILD_DIR)", "\t$(Build/Prepare)", "\t$(call Package/$(1)/install,$$(TOPDIR)/root)", "endef",
  ],
  "feeds/packages/lang/rust/rust-package.mk": [],
  // Like po2lmo it writes no file for an empty catalog, and exits with 0.
  "tools/po2lmo": ["#!/bin/sh", '[ ! -s "$1" ] || cp "$1" "$2"'],
  "bin-dir/bin/luci-rs-bin": [],
};

function build(t, { copy, hash, args = [], tarball = () => {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "luci-rs-package-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [file, lines] of Object.entries(stubs)) {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), lines.map(line => line + "\n").join(""));
  }
  if (process.env.PO2LMO) fs.copyFileSync(process.env.PO2LMO, path.join(dir, "tools/po2lmo"));
  fs.chmodSync(path.join(dir, "tools/po2lmo"), 0o755);
  // The tarball of a tag has the whole repository.
  const po = path.join(dir, "tag", name, "openwrt/luci-rs/po");
  fs.cpSync(path.join(pkg, "po"), po, { recursive: true });
  tarball(po);
  fs.mkdirSync(path.join(dir, "dl"));
  execFileSync("tar", ["-czf", path.join(dir, "dl", name + ".tar.gz"), "-C", path.join(dir, "tag"), name]);
  let cwd = pkg;
  if (copy) {
    cwd = path.join(dir, "feeds/custom/net/luci-rs");
    fs.mkdirSync(cwd, { recursive: true });
    for (const file of copy) fs.cpSync(path.join(pkg, file), path.join(cwd, file), { recursive: true });
    const text = recipe.replace(/PKG_HASH:=.*/, "PKG_HASH:=" + (hash || "skip"));
    fs.writeFileSync(path.join(cwd, "Makefile"), text);
  }
  const { LUCI_RS_REPO, LUCI_RS_FROM_TARBALL, MAKEFLAGS, ...env } = process.env;
  const result = spawnSync("make", ["TOPDIR=" + dir, "INCLUDE_DIR=" + dir, "package", ...args], {
    cwd, encoding: "utf8", env: { ...env, PATH: path.join(dir, "tools") + ":" + env.PATH },
  });
  const root = path.join(dir, "root");
  const installed = path.join(root, "usr/share/luci-rs/i18n");
  return {
    ...result, dir, root, installed,
    lmo: fs.existsSync(installed) ? fs.readdirSync(installed).sort() : [],
  };
}

function good(result) {
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.lmo, catalogs);
}

test("the main OpenWrt package discovers all PO directories and uses LuCI file names", t => {
  assert.match(recipe, /^PKG_BUILD_DEPENDS.*\bluci-base\/host\b/m);
  for (const code of ["de", "es", "fr", "it", "pl", "pt_BR", "ru", "uk", "zh_Hans"]) assert.ok(codes.includes(code), code);
  const result = build(t);
  good(result);
  assert.doesNotMatch(result.stderr, /PKG_HASH/);
  // The jail gets the directory of LuCI's language packs at the start. It
  // must exist before the first pack is installed.
  assert.deepEqual(fs.readdirSync(path.join(result.root, "usr/lib/lua/luci/i18n")), []);
  if (!process.env.PO2LMO) return;
  for (const code of codes) {
    const file = "luci-rs." + (aliases[code] || code) + ".lmo";
    const po = path.join(pkg, "po", code, "luci-rs.po");
    const bytes = fs.readFileSync(path.join(result.installed, file));
    const expected = testCatalog(po);
    for (let p = bytes.readUInt32BE(bytes.length - 4); p < bytes.length - 4; p += 16) {
      const key = bytes.toString("hex", p, p + 4);
      const start = bytes.readUInt32BE(p + 8);
      const value = bytes.toString("utf8", start, start + bytes.readUInt32BE(p + 12));
      assert.equal(value, expected[key], file + " " + key);
      delete expected[key];
    }
    // po2lmo can omit translations identical to the English original.
    const { entries } = require("./po").parse(fs.readFileSync(po, "utf8"));
    for (const value of Object.values(expected)) {
      assert.ok([...entries.values()].some(e => e.id === value), file + " missing " + value);
    }
  }
});

test("both daemons are links to one executable, which has a name of its own", t => {
  const { root } = build(t);
  const program = path.join(root, "usr/libexec/luci-rs-bin");
  assert.ok(fs.lstatSync(program).isFile());
  for (const link of ["usr/bin/luci-rs", "usr/sbin/luci-rs-broker"]) {
    // A relative link also holds below the directory of an image.
    assert.equal(fs.readlinkSync(path.join(root, link)), "../libexec/luci-rs-bin");
    assert.equal(fs.realpathSync(path.join(root, link)), fs.realpathSync(program));
  }
});

// Round 4 (P1): these builds had a package without a single catalog.
test("a build from the release tarball has the catalogs, wherever the recipe is", t => {
  good(build(t, { args: ["LUCI_RS_FROM_TARBALL=1"] }));
  good(build(t, { copy: ["files", "po"] }));
  good(build(t, { copy: ["files"] }));
  // They are those of the tarball, like the program that looks them up.
  const other = build(t, {
    args: ["LUCI_RS_FROM_TARBALL=1"],
    tarball: po => fs.renameSync(path.join(po, "de"), path.join(po, "nb_NO")),
  });
  assert.equal(other.status, 0, other.stderr);
  assert.deepEqual(other.lmo, catalogs.map(file => file.replace(".de.", ".no.")).sort());
});

test("a package without catalogs is not built", t => {
  const none = build(t, { copy: ["files", "po"], tarball: po => fs.renameSync(po, po + ".old") });
  assert.notEqual(none.status, 0);
  assert.match(none.stderr, /no translation catalogs/);
  const empty = build(t, { copy: ["files"], tarball: po => fs.writeFileSync(path.join(po, "fr/luci-rs.po"), "") });
  assert.notEqual(empty.status, 0);
  assert.match(empty.stderr, /no translations in .*\/fr\/luci-rs\.po/);
});

// Round 4 (P2): download.pl accepts any tarball then and does not say so.
test("a tarball that was not verified is reported", t => {
  assert.match(recipe, /^ *PKG_HASH:=(?:skip|[0-9a-f]{64})$/m);
  assert.match(build(t, { copy: ["files"] }).stderr, /PKG_HASH .*not verified/);
  const pinned = build(t, { copy: ["files"], hash: digest });
  good(pinned);
  assert.doesNotMatch(pinned.stderr, /PKG_HASH/);
});

// On the standard ports luci-rs has stopped and disabled uhttpd.
test("removing the package brings uhttpd back where luci-rs had replaced it", t => {
  const { dir } = build(t);
  const log = path.join(dir, "log");
  const script = fs.readFileSync(path.join(dir, "prerm"), "utf8").replaceAll("/etc/init.d/", dir + "/init.d/");
  fs.mkdirSync(path.join(dir, "init.d"));
  for (const service of ["luci-rs", "luci-rs-broker", "uhttpd"]) {
    fs.writeFileSync(path.join(dir, "init.d", service), '#!/bin/sh\necho "${0##*/} $1" >>' + log + "\n", { mode: 0o755 });
  }
  // The gateway takes a moment to end.
  const run = (coexist, env = {}) => {
    fs.writeFileSync(log, "");
    execFileSync("sh", ["-c", [
      "config_load() { :; }", 'config_get_bool() { eval "$1=' + coexist + '"; }', "left=2",
      'pidof() { left=$((left - 1)); [ "$left" -ge 0 ]; }', 'sleep() { echo wait >>' + log + "; }", script,
    ].join("\n")], { env: { ...process.env, ...env } });
    return fs.readFileSync(log, "utf8").trim().split("\n");
  };
  const stops = ["luci-rs stop", "luci-rs-broker stop"];
  assert.deepEqual(run(0), [...stops, "wait", "wait", "uhttpd enable", "uhttpd start"]);
  assert.deepEqual(run(1), stops);
  assert.deepEqual(run(0, { PKG_UPGRADE: "1" }), stops);
  assert.deepEqual(run(0, { IPKG_INSTROOT: "/image" }), [""]);
});
