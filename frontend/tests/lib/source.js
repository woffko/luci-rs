"use strict";
/* What the gateway serves besides plain files (documents, policies, content
 * types) is written in its Rust sources. The mock gateway takes these texts
 * from there, so that a page under test gets the same policy as on a device
 * and a change in the gateway cannot pass unnoticed. When a text is not found
 * any more, the test run stops with the place to adapt. */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

/** The source tree under test. LUCI_RS_ROOT names another one, for example an
 * export of an older commit, to see that a test fails there. */
const ROOT = path.resolve(process.env.LUCI_RS_ROOT || path.join(__dirname, "..", "..", ".."));
const GATEWAY = "crates/luci-rs-gateway/src";

const texts = new Map();
function rust(rel) {
  if (!texts.has(rel)) texts.set(rel, fs.readFileSync(path.join(ROOT, rel), "utf8"));
  return texts.get(rel);
}

function missing(what, rel) {
  return new Error(`frontend/tests/lib/source.js: ${what} not found in ${path.join(ROOT, rel)}`);
}

// Reads the Rust string literal ("..." or r#"..."#) that starts at or after
// `from` and returns its value.
function literalAt(src, from) {
  const raw = /r(#+)"/y;
  for (let i = from; i < src.length; i++) {
    raw.lastIndex = i;
    const m = raw.exec(src);
    if (m) {
      const start = i + m[0].length;
      const end = src.indexOf(`"${m[1]}`, start);
      return src.slice(start, end);
    }
    if (src[i] !== '"') continue;
    let out = "";
    for (let j = i + 1; j < src.length; j++) {
      const c = src[j];
      if (c === '"') return out;
      if (c !== "\\") {
        out += c;
        continue;
      }
      const e = src[++j];
      if (e === "\n") {
        // A line that ends in a backslash goes on at the next word.
        while (/\s/.test(src[j + 1])) j++;
      } else {
        out += { n: "\n", t: "\t", r: "\r", 0: "\0" }[e] || e;
      }
    }
  }
  return null;
}

// The first string literal after the match of `re`.
function literalAfter(rel, re, what) {
  const src = rust(rel);
  const m = re.exec(src);
  const text = m && literalAt(src, m.index + m[0].length);
  if (typeof text !== "string") throw missing(what, rel);
  return text;
}

const escapeAttr = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" })[c]);

/** Assets built into the gateway: served path -> { file, type }. */
function embeddedAssets() {
  const rel = `${GATEWAY}/assets.rs`;
  const src = rust(rel);
  const files = new Map();
  // Most are `prepared!`: without comments, see build.rs and assets.test.js.
  for (const m of src.matchAll(/pub const (\w+): &str = (?:include_str!\("(?:\.\.\/)+frontend\/|prepared!\(")([^"]+)"\)/g)) {
    files.set(m[1], path.join(ROOT, "frontend", m[2]));
  }
  const out = new Map();
  for (const m of src.matchAll(/"([\w./-]+)" => \("([^"]+)", (\w+)\)/g)) {
    if (files.has(m[3])) out.set(m[1], { file: files.get(m[3]), type: m[2] });
  }
  if (!out.has("shell/shell.js") || !out.has("sandbox/shim.js")) throw missing("the table of embedded assets", rel);
  return out;
}

// `content_tag()`: what the address of an embedded script carries.
function contentTag(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(path.join(ROOT, file))).digest("hex").slice(0, 12);
}

/** The shell document, with the tagged address of its script (`SHELL_DOCUMENT`). */
function shellHtml() {
  const html = fs.readFileSync(path.join(ROOT, "frontend/shell/index.html"), "utf8");
  if (!/pub static SHELL_DOCUMENT\b/.test(rust(`${GATEWAY}/assets.rs`))) return html;
  return html.replace('/assets/common/i18n.js"', '/assets/common/i18n.js?v=' + contentTag("frontend/common/i18n.js") + '"')
    .replace('/assets/shell/shell.js"', `/assets/shell/shell.js?v=${contentTag("frontend/shell/shell.js")}"`);
}

/** Which addresses the page frame may ask for, as the handlers of `routes.rs`
 * decide it:
 *  - `homeStub`: the start page inside a frame is the navigation stub
 *  - `emptyStub`: so is an address without route, view and nonce
 *  - `checksView`: the view must belong to the app and the route */
function frameRules() {
  const rel = `${GATEWAY}/routes.rs`;
  const src = rust(rel);
  const body = (name) => {
    const m = new RegExp(`\\nasync fn ${name}\\b[\\s\\S]*?\\n\\}\\n`).exec(src);
    if (!m) throw missing(`${name}()`, rel);
    return m[0];
  };
  const page = body("sandbox_app_handler");
  return {
    homeStub: /\bnav_stub\(/.test(body("shell_index")),
    emptyStub: /\bnav_stub\(/.test(page),
    checksView: /\bis_app_view\(/.test(page),
  };
}

/** Policy of the shell document for a request to `host` (without port). */
function shellCsp(host) {
  const rel = `${GATEWAY}/security.rs`;
  const base = literalAfter(rel, /pub fn shell_csp\(\) -> &'static str \{/, "shell_csp()");
  const ports = /SWITCH_HTTPS_PORTS: \[u16; \d+\] = \[([\d, ]+)\]/.exec(rust(rel));
  if (!ports) throw missing("SWITCH_HTTPS_PORTS", rel);
  const extra = ports[1].split(",").map((p) => `https://${host}:${p.trim()}`);
  const out = base.replace("connect-src 'self';", `connect-src 'self' ${extra.join(" ")};`);
  if (out === base) throw missing("connect-src 'self' in shell_csp()", rel);
  return out;
}

/** `CspProfile::for_app()` of the policy crate. */
function cspProfile(appId) {
  const rel = "crates/luci-rs-policy/src/firewall.rs";
  const src = rust(rel);
  const start = src.indexOf("pub fn for_app(app_id: &str) -> Self {");
  const end = src.indexOf("_ => Self {", start);
  if (start < 0 || end < 0) throw missing("CspProfile::for_app()", rel);
  const list = (arm, field) => {
    const m = new RegExp(`${field}: (?:Vec::new\\(\\)|vec!\\[([^\\]]*)\\])`).exec(arm);
    if (!m) throw missing(`${field} in CspProfile::for_app()`, rel);
    return Array.from((m[1] || "").matchAll(/"([^"]+)"/g), (x) => x[1]);
  };
  for (const m of src.slice(start, end).matchAll(/((?:"[\w.-]+"(?:\s*\|\s*)?)+) => Self \{([\s\S]*?)\n {12}\}/g)) {
    if (m[1].includes(`"${appId}"`)) return { connect: list(m[2], "connect_src"), frame: list(m[2], "frame_src") };
  }
  return { connect: [], frame: [] };
}

/** Policy of the frame document of `appId`, as `sandbox_csp_for_request()`. */
function sandboxCsp(appId, { host, port, scheme = "http", ttydPort = 7681, upgradesCard = false } = {}) {
  const rel = `${GATEWAY}/security.rs`;
  const flags = literalAfter(rel, /pub const SANDBOX_FLAGS: &str =/, "SANDBOX_FLAGS");
  const text = literalAfter(rel, /format!\(\s*(?="sandbox \{SANDBOX_FLAGS\})/, "the policy of sandbox_csp_for_request()");
  const { connect, frame } = cspProfile(appId);
  if (appId === "luci-mod-status-index" && upgradesCard) connect.push("https://downloads.openwrt.org");
  if (appId === "luci-app-ttyd" && host) frame.push(`${scheme}://${host}:${ttydPort}`);
  const own = ownSources({ host, port, scheme });
  const csp = text
    .replace("{SANDBOX_FLAGS}", flags)
    .replaceAll("{own}", own)
    .replace("{connect}", connect.join(" ") || "'none'")
    .replace("{frame}", frame.join(" ").replace("'self'", own) || "'none'");
  if (/[{}]/.test(csp)) throw missing("every part of the policy", rel);
  return csp;
}

/** `own_sources()`: the origin of the request next to 'self'. */
const ownSources = ({ host, port, scheme = "http" } = {}) =>
  host ? `'self' ${scheme}://${host}${port ? `:${port}` : ""}` : "'self'";

/** The frame document, as `render_sandbox_html()`. */
function sandboxHtml({ app, route, view, nonce, hasLuciBase }) {
  const rel = `${GATEWAY}/assets.rs`;
  const luciTag = hasLuciBase ? literalAfter(rel, /let luci_tag = if has_luci_base \{/, "luci_tag") : "";
  const html = literalAfter(rel, /pub fn render_sandbox_html\([\s\S]*?format!\(/, "render_sandbox_html()");
  const values = {
    app: escapeAttr(app),
    route: escapeAttr(route),
    view: escapeAttr(view),
    nonce: escapeAttr(nonce),
    has_base: hasLuciBase ? "1" : "0",
    luci_tag: luciTag,
    i18n_tag: contentTag("frontend/common/i18n.js"),
    shim_tag: contentTag("frontend/sandbox/shim.js"),
  };
  return html.replace(/\{(\w+)\}/g, (all, name) => {
    if (!(name in values)) throw missing(`a value for {${name}} of render_sandbox_html()`, rel);
    return values[name];
  });
}

/** The stub document behind `/cgi-bin/luci/...` with its policy. */
function navStub(address) {
  const rel = `${GATEWAY}/assets.rs`;
  const at = /pub fn render_nav_stub\(\) -> Response \{/;
  return {
    html: literalAfter(rel, new RegExp(`${at.source}\\s*const HTML: &str =`), "the document of render_nav_stub()"),
    csp: literalAfter(rel, new RegExp(`${at.source}[\\s\\S]*?header::CONTENT_SECURITY_POLICY,`), "the policy of render_nav_stub()")
      .replace("script-src 'self'", `script-src ${ownSources(address)}`),
  };
}

/** The document in place of a page the menu does not have, with its policy. */
function unknownPage() {
  const rel = `${GATEWAY}/assets.rs`;
  const at = /pub fn render_unknown_page\(\) -> Response \{/;
  return {
    html: literalAfter(rel, new RegExp(`${at.source}\\s*const HTML: &str =`), "the document of render_unknown_page()"),
    csp: literalAfter(rel, new RegExp(`${at.source}[\\s\\S]*?header::CONTENT_SECURITY_POLICY,`), "the policy of render_unknown_page()"),
  };
}

/** Policy of the pages of a plugin (`/app/<id>/`). */
const pluginPageCsp = () =>
  literalAfter(`${GATEWAY}/security.rs`, /const PLUGIN_PAGE_CSP: &str =/, "PLUGIN_PAGE_CSP");

/** Policy of a static file that a browser shows as a document, or null; `file`
 * is its path below /luci-static/. The rules of static_document_csp(). */
function staticDocumentCsp(type, file) {
  const rel = `${GATEWAY}/assets.rs`;
  const policy = (name) => literalAfter(rel, new RegExp(`const ${name}: &str =`), name);
  if (type.startsWith("image/svg+xml")) return policy("SVG_DOCUMENT_CSP");
  if (!type.startsWith("text/html")) return null;
  const maps = /((?:\s*\|?\s*"[^"]+")+)\s*=>\s*MAP_DOCUMENT_CSP/.exec(rust(rel));
  if (!maps) throw missing("the paths under MAP_DOCUMENT_CSP", rel);
  const isMap = [...maps[1].matchAll(/"([^"]+)"/g)].some(([, name]) => name === file);
  return policy(isMap ? "MAP_DOCUMENT_CSP" : "HTML_DOCUMENT_CSP");
}

/** A catalog as `/api/bootstrap` sends it (`i18n`), from { text: translation }.
 * The key is the hash LuCI files a text under, using the shared runtime. */
function catalog(translations) {
  const ctx = { TextEncoder };
  require("node:vm").runInNewContext(rust("frontend/common/i18n.js"), ctx);
  const { hash } = ctx.LuciI18n;
  return Object.fromEntries(Object.entries(translations).map(([text, own]) => [hash(text), own]));
}

const MIME = {
  js: "application/javascript; charset=utf-8",
  mjs: "application/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  html: "text/html; charset=utf-8",
  htm: "text/html; charset=utf-8",
  json: "application/json; charset=utf-8",
  svg: "image/svg+xml",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  webp: "image/webp",
  ico: "image/x-icon",
  woff2: "font/woff2",
  woff: "font/woff",
  ttf: "font/ttf",
  txt: "text/plain; charset=utf-8",
};
const mimeOf = (file) => MIME[path.extname(file).slice(1).toLowerCase()] || "application/octet-stream";

/** `wrap_luci_module()`: the module text as a `__luci_rs_define()` call. */
function wrapModule(id, source) {
  const deps = [];
  const params = [];
  let rest = source.replace(/^\uFEFF/, "");
  const seen = new Set(["window", "document", "L"]);
  for (;;) {
    rest = rest.replace(/^(?:[\s;]+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+/, "");
    const m = /^(['"])((?:\\.|(?!\1)[^\\\n])*)\1/.exec(rest);
    if (!m) break;
    const req = /^require[ \t]+([\w./-]+)(?:[ \t]+as[ \t]+([A-Za-z_$][\w$]*))?$/.exec(m[2]);
    if (!req && !/^use[ \t]+strict$/.test(m[2])) break;
    if (req) {
      const name = req[2] || req[1].replace(/[^A-Za-z0-9_]/g, "_");
      if (!seen.has(name)) {
        seen.add(name);
        deps.push(req[1]);
        params.push(name);
      }
    }
    rest = rest.slice(m[0].length);
  }
  const args = ["window", "document", "L", ...params].join(", ");
  return `window.__luci_rs_define(${JSON.stringify(id)}, ${JSON.stringify(deps)}, function(${args}) {\n${source}\n});\n`;
}

/** `hook_luci_runtime_classes()`. */
function hookLuciRuntime(source) {
  const at = Math.max(source.lastIndexOf("window.LuCI=LuCI;"), source.lastIndexOf("window.LuCI = LuCI;"));
  return at < 0 ? source : `${source.slice(0, at)}LuCI.__luci_rs_classes=classes;${source.slice(at)}`;
}

module.exports = {
  ROOT,
  catalog,
  cspProfile,
  embeddedAssets,
  frameRules,
  hookLuciRuntime,
  mimeOf,
  navStub,
  pluginPageCsp,
  sandboxCsp,
  sandboxHtml,
  shellCsp,
  shellHtml,
  staticDocumentCsp,
  unknownPage,
  wrapModule,
};
