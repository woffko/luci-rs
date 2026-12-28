"use strict";
/* The gateway carries the scripts and style sheets without comments and
 * indentation (crates/luci-rs-gateway/build.rs). They have to mean what the
 * sources mean: node's own parser compares the scripts. Needs rustc. */

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, before, test } = require("node:test");

const ROOT = path.resolve(__dirname, "../..");
const FILES = [
  "common/i18n.js", "sandbox/nav.js", "sandbox/shim.js", "shell/shell.js",
  "shell/shell.css", "themes/luci-rs-compat.css", "themes/tokens.css",
];
const skip = spawnSync("rustc", ["--version"]).status === 0 || process.env.CI ? false : "there is no rustc";

let dir;
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "luci-rs-assets-"));
  if (skip) return;
  const built = spawnSync("rustc", ["--edition", "2021", "-o", path.join(dir, "prepare"), path.join(ROOT, "crates/luci-rs-gateway/build.rs")], { encoding: "utf8" });
  assert.equal(built.status, 0, built.stderr);
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

/* What the build makes of the sources, or of these texts instead. */
function prepare(texts) {
  const root = fs.mkdtempSync(path.join(dir, "run-"));
  const crate = path.join(root, "crates/gateway");
  const out = path.join(root, "out");
  fs.mkdirSync(crate, { recursive: true });
  fs.mkdirSync(out);
  for (const file of FILES) {
    const target = path.join(root, "frontend", file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, texts ? texts[file] || "" : fs.readFileSync(path.join(ROOT, "frontend", file)));
  }
  const run = spawnSync(path.join(dir, "prepare"), [], { encoding: "utf8", env: { CARGO_MANIFEST_DIR: crate, OUT_DIR: out } });
  return { ...run, read: (file) => fs.readFileSync(path.join(out, file), "utf8") };
}

/* The syntax tree of each text, without the places. It has the texts of the
 * templates, and it shows where a statement ends that has no semicolon. */
function trees(texts) {
  const script = `
    const acorn = require("internal/deps/acorn/acorn/dist/acorn");
    const texts = JSON.parse(require("fs").readFileSync(0, "utf8"));
    const plain = (key, value) => key === "start" || key === "end" ? undefined
      : typeof value === "bigint" || value instanceof RegExp ? String(value) : value;
    process.stdout.write(JSON.stringify(texts.map(text => JSON.stringify(acorn.parse(text, { ecmaVersion: "latest" }), plain))));`;
  const run = spawnSync(process.execPath, ["--expose-internals", "-e", script], { input: JSON.stringify(texts), encoding: "utf8", maxBuffer: 1 << 28 });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

test("the scripts in the gateway are the sources without comments", { skip }, () => {
  const built = prepare();
  assert.equal(built.status, 0, built.stderr);
  for (const file of FILES.filter((name) => name.endsWith(".js"))) {
    const source = fs.readFileSync(path.join(ROOT, "frontend", file), "utf8");
    const [expected, actual] = trees([source, built.read(file)]);
    assert.ok(expected === actual, file + " means something else after the build");
    assert.ok(built.read(file).length < source.length * 0.85, file + " still has its comments");
  }
});

test("so are the style sheets", { skip }, () => {
  const built = prepare();
  const plain = (css) => css.replace(/\/\*[^]*?\*\//g, "").replace(/\s+/g, " ").trim();
  for (const file of FILES.filter((name) => name.endsWith(".css"))) {
    const source = fs.readFileSync(path.join(ROOT, "frontend", file), "utf8");
    assert.equal(plain(built.read(file)), plain(source), file);
    assert.ok(built.read(file).length < source.length * 0.95, file + " still has its comments");
  }
});

test("text that only looks like a comment stays", { skip }, () => {
  const script = `/* gone */
  // gone
  const a = \`
    // kept
      /* kept */ \${ [1, 2].map((n) => {
        // gone
        return \`  \${ { n }.n }
          // kept too
        \`;
      }).join("}") }
    end\`; // stays, it has no line of its own

  const b = /[/*\`"']\\/\\/*/.test(a) ? 4 / 2 / 1 : "it's /* no comment";
  const c = "one \\
    // kept, too"
  /* gone
     // gone */
  const d = (a) / 2, e = '//' /* stays */
  /* stays */ const f = [b, c, d, e];
  /*/ gone
  gone();
  /*/
  let g = f++ / 2; g-- / 2; /**/ g;
  f;`;
  const style = `/* gone */\n/*/ gone\n.b { color: red; }\n/*/\n.a::before {\n  content: "/* kept */  // kept";\n  /* gone\n     gone */\n  background: url(//host/x.png);\n}\n`;
  const built = prepare({ "shell/shell.js": script, "shell/shell.css": style });
  assert.equal(built.status, 0, built.stderr);
  const out = built.read("shell/shell.js");
  const [expected, actual] = trees([script, out]);
  assert.equal(actual, expected);
  assert.doesNotMatch(out, /gone/);
  assert.equal(out.match(/kept/g).length, 4);
  assert.equal(built.read("shell/shell.css"), `.a::before {\ncontent: "/* kept */  // kept";\nbackground: url(//host/x.png);\n}\n`);
});

test("the build stops at what it does not understand", { skip }, () => {
  for (const [text, line] of [["a;\n'open\n", 2], ["a;\nb;\n  /* open", 3], ["`open", 1], ["`${ a", 1], ["x = /open\n", 1]]) {
    const built = prepare({ "sandbox/nav.js": text });
    assert.equal(built.status, 1, text);
    assert.ok(built.stderr.includes("nav.js:" + line + ": "), built.stderr);
  }
});
