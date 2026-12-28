"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { test } = require("node:test");
const { run } = require("./index");
const { javascript, html } = require("./extract");
const { language, parse, render, validate } = require("./po");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "luci-rs-po-"));
  t.after(() => fs.rmSync(root, { force: true, recursive: true }));
  const write = (file, text) => {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  };
  write("frontend/shell/shell.js", [
    'const label = _("Apply");',
    'const total = N_(count(x, y), "%d rule", "%d rules", "policy");',
    'const port = format(_("Move %s to %d?"), name, port);',
    'const title = _(section.title);',
    '// _("Comment")',
    '/* _("Ignored") */',
  ].join("\n"));
  write("frontend/sandbox/shim.js", 'const label = _("Apply");\n');
  write("frontend/shell/index.html", [
    '<button data-i18n data-i18n-title title="Confirm">Save &amp; Apply</button>',
    '<input aria-label="Search" data-i18n-aria-label placeholder="Find…" data-i18n-placeholder>',
  ].join("\n"));
  write("tools/i18n/messages.json", '[\n  "Access denied"\n]');
  write("crates/luci-rs-policy/src/menu.rs", 'title: "Web Server (luci-rs)".into(), // i18n');
  write("crates/luci-rs-gateway/src/search.rs", '"Appearance", // i18n');
  const po = path.join(root, "openwrt/luci-rs/po");
  const file = code => path.join(po, code, "luci-rs.po");
  for (const code of ["ru", "de", "zh_Hans"]) fs.mkdirSync(path.dirname(file(code)), { recursive: true });
  const read = filename => fs.readFileSync(filename, "utf8");
  const exec = command => run(command, root);
  exec("extract");
  exec("merge");
  return { write, file, read, exec, template: path.join(po, "templates/luci-rs.pot") };
}

test("extract includes references, attributes, messages, built-ins and contextual plurals", t => {
  const { read, template, exec } = fixture(t);
  const text = read(template);
  assert.match(text, /#: frontend\/shell\/shell.js:1\n#: frontend\/sandbox\/shim.js:1\nmsgid "Apply"/);
  assert.match(text, /msgctxt "policy"\nmsgid "%d rule"\nmsgid_plural "%d rules"/);
  for (const id of ["Save & Apply", "Confirm", "Find…", "Search", "Access denied", "Web Server (luci-rs)", "Appearance"]) {
    assert.ok(text.includes('msgid "' + id + '"'));
  }
  assert.doesNotMatch(text, /Comment|Ignored|section.title/);
  exec("extract");
  assert.equal(read(template), text);
});

test("merge and check follow source changes without reusing stale translations", t => {
  const { read, write, file, exec } = fixture(t);
  assert.throws(() => exec("check"), /empty translation/);
  for (const [code, count] of [["ru", 3], ["de", 2], ["zh_Hans", 1]]) {
    const source = read(file(code));
    assert.equal(source.match(/msgstr\[\d\]/g).length, count);
    assert.ok(source.includes("Machine-assisted"));
    let id;
    const filled = source.split("\n").map(line => {
      if (line.startsWith('msgid "')) id = JSON.parse(line.slice(6));
      if (id && line.startsWith("msgstr")) return line.replace('""', JSON.stringify("test " + id));
      return line;
    }).join("\n");
    fs.writeFileSync(file(code), filled);
  }
  assert.deepEqual(exec("check"), { messages: 10, languages: 3 });
  const de = read(file("de"));
  exec("merge");
  assert.equal(read(file("de")), de);
  write("frontend/sandbox/shim.js", '_("Different");');
  assert.throws(() => exec("check"), /Stale/);
  exec("extract");
  exec("merge");
  assert.match(read(file("de")), /msgid "Apply"\nmsgstr "test Apply"/);
  assert.match(read(file("de")), /msgid "Different"\nmsgstr ""/);
  assert.throws(() => exec("check"), /empty translation/);
});

test("placeholder identity and number, plural count, formula and context are checked", () => {
  const messages = new Map();
  const entry = { id: "%s has %d rule", plural: "%s has %d rules", refs: ["file:1"] };
  messages.set(JSON.stringify([null, entry.id]), entry);
  const lang = language("de");
  const filled = render(messages, lang)
    .replace('msgstr[0] ""', 'msgstr[0] "%s %d"')
    .replace('msgstr[1] ""', 'msgstr[1] "%2$d %1$s"');
  function check(text) { validate(messages, lang, parse(text)); }
  check(filled);
  for (const bad of ["%s", "%s %s", "%s %d %d", "%d %s", "%1$d %2$s"]) {
    assert.throws(() => check(filled.replace("%s %d", () => bad)), /placeholder/);
  }
  assert.throws(() => check(filled.replace("n != 1", "n > 1")), /Plural-Forms/);
  assert.throws(() => check(filled.replace(/msgstr\[1\].*/, "")), /plural count/);
  assert.throws(() => check(filled.replace("msgstr[1]", "msgstr[2]")), /numbering/);
  assert.throws(() => check(filled.replace("#: file:1", 'msgctxt "other"')), /missing/);
  assert.throws(() => parse(filled + '\nmsgid "%s has %d rule"\nmsgstr "a"'), /duplicate/);
});

// Round 4 (S5): the first form was compared with the singular in every language.
test("a form that stands for more than the number one has the placeholders of the plural", () => {
  const entry = { id: "One rule of %s", plural: "%2$d rules of %1$s", refs: ["file:1"] };
  const messages = new Map([[JSON.stringify([null, entry.id]), entry]]);
  const check = (code, forms) => {
    const lang = language(code);
    assert.equal(forms.length, lang.count);
    validate(messages, lang, parse(forms.reduce((text, form, i) =>
      text.replace("msgstr[" + i + '] ""', () => "msgstr[" + i + '] "' + form + '"'), render(messages, lang))));
  };
  const one = "one of %s", all = "%2$d of %1$s";
  check("de", [one, all]);
  check("de", [all, all]);
  check("pl", [one, all, all]);
  check("ar", [all, one, all, all, all, all]);
  for (const [code, forms, form] of [
    ["de", [one, one], 1], ["zh_Hans", [one], 0], ["ru", [one, all, all], 0], ["fr", [one, all], 0],
    ["ar", [one, all, all, all, all, all], 0],
  ]) {
    assert.throws(() => check(code, forms), new RegExp("placeholders in form " + form), code);
    check(code, forms.map((text, i) => i === form ? all : text));
  }
});

test("multiline entries, quotes, backslashes and translator comments survive merge", () => {
  const lang = language("fr");
  const messages = new Map();
  const id = 'Path "A"';
  const k = JSON.stringify([null, id]);
  messages.set(k, { id, refs: ["file:1"] });
  const template = render(messages, lang);
  const input = template.replace("#: file:1", "# Keep this comment")
    .replace(/msgstr ""\n$/, 'msgstr ""\n"test "\n"\\\\path"\n');
  const merged = render(messages, lang, parse(input));
  assert.ok(merged.includes("# Keep this comment"));
  assert.equal(parse(merged).entries.get(k).values[0], "test \\path");
});

test("what po2lmo reads in another way is refused", t => {
  const lang = language("de");
  const messages = new Map([[JSON.stringify([null, "Apply"]), { id: "Apply", refs: ["file:1"] }]]);
  const good = render(messages, lang).replace(/msgstr ""\n$/, 'msgstr "Anwenden"\n');
  const check = text => validate(messages, lang, parse(text));
  check(good);
  for (const [from, to, error] of [
    ["Anwenden", "\ufffdnwenden", /UTF-8/],
    ["Anwenden", "\\u0041nwenden", /escape/],
    ["Anwenden", "An\\/wenden", /escape/],
    ["Anwenden", "An\\nwenden", /escape/],
    ["Anwenden", "\u200b", /empty/],
    ["Anwenden", "\u00a0 ", /empty/],
    ['msgid "Apply"\nmsgstr "Anwenden"', 'msgstr "Anwenden"\nmsgid "Apply"', /order/],
    ['msgid "Apply"', 'msgid "Apply"\nmsgctxt "button"', /order/],
    [";\\n\"\n\n", ";\"\n\n", /header/],
    // Round 4 (S5): po2lmo sees a header, and a field that ends after "a".
    ['msgid ""', 'msgctxt "button"\nmsgid ""', /header/],
    ['msgid ""', 'msgid ""\nmsgid_plural "rules"', /header/],
    ['"Plural-Forms', '"X-Path: a\\\\nPlural-Forms: nplurals=1; plural=0;\\n"\n"Plural-Forms', /escape/],
  ]) {
    assert.ok(good.includes(from), from);
    assert.throws(() => check(good.replace(from, to)), error, to);
  }
  const { exec, file } = fixture(t);
  const bytes = fs.readFileSync(file("de"));
  fs.writeFileSync(file("de"), Buffer.concat([bytes, Buffer.from("# \xd0\n", "latin1")]));
  assert.throws(() => exec("merge"), /encoded data/);
  fs.writeFileSync(file("de"), Buffer.concat([Buffer.from("\ufeff"), bytes]));
  assert.throws(() => exec("merge"), /byte order mark/);
});

test("regular expressions do not hide the translation calls after them", () => {
  const found = [];
  const source = [
    'const a = s.replace(/"/g, "x") + _("First");',
    "const b = /[/'\"]\\//.test(s) ? _(\"Second\") : x / 2 / _(\"Third\");",
    "return /https?:\\/\\//.test(s) || _('Fourth'); // it's",
  ].join("\n");
  javascript(source, (line, id) => found.push([line, id]));
  assert.deepEqual(found, [[1, "First"], [2, "Second"], [2, "Third"], [3, "Fourth"]]);
  // Round 4 (S5): an escaped quote of the other kind.
  found.length = 0;
  javascript(String.raw`_('Say \"yes\" or "no"'); _("it\'s"); _('it\'s \\ "x"');`, (line, id) => found.push(id));
  assert.deepEqual(found, ['Say "yes" or "no"', "it's", 'it\'s \\ "x"']);
  // A comment that is not on a line of its own counts as well.
  assert.throws(() => javascript('x(); /* _("Lost") */', () => {}), /0 of 1/);
});

test("visible literals and invalid markup fail, non-UI tokens are ignored", () => {
  const warnings = [];
  const warn = (_, text) => warnings.push(text);
  javascript('el("button", { class: "btn btn-sm" }, "Remove"); banner.textContent = "try again"; f(on ? "Running (Both)" : "x");', () => {}, warn);
  html('<p title="Help">Missing text</p><!-- Ignored --><h1>luci-rs</h1>', () => {}, warn);
  assert.deepEqual(warnings, ["Remove", "try again", "Running (Both)", "Help", "Missing text"]);
  warnings.length = 0;
  javascript([
    'el("span", {}, [on ? "running" : _("x"), "Uptime:", x === "off" ? y : x || "unknown"]);',
    'b.textContent = on ? "offline" : _("x"); b.title = `${n} rows`;',
    'x.setAttribute("placeholder", "Type a name here"); x.setAttribute("data-id", "name");',
    'E("p", { class: on ? "a" : "b" }, f("inner")); if (b.title === "text") g(); el("i", null, `${n}…`);',
  ].join("\n"), () => {}, warn);
  assert.deepEqual(warnings, ["running", "Uptime:", "unknown", "offline", "${n} rows", "Type a name here"]);
  assert.throws(() => javascript('_("First " + next)', () => {}), /literal/);
  assert.throws(() => html("<label data-i18n><code>id</code></label>", () => {}), /Expected text/);
});
