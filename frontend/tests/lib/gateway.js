"use strict";
/* A mock of the luci-rs gateway for tests of the frontend.
 *
 * It serves the files of the working tree with the headers of the real gateway
 * (lib/source.js) and answers the API from a small model: one session, a
 * theme, a menu, confirmations that behave like the broker's. A test changes
 * the model (`gw.state`), scripts single calls (`gw.rpc()`, `gw.on()`), holds
 * an answer back (`gw.hold()`) and reads what arrived (`gw.requests`). */

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const fixtures = require("./fixtures");
const source = require("./source");

const COOKIE = "luci_rs_sid";
const json = (value) => JSON.stringify(value);
const hex = (n) => crypto.randomBytes(n).toString("hex");

/** An answer in the form of `BrokerResponse`. Every script may return one. */
class Reply {
  constructor(status, body, headers) {
    this.status = status;
    this.body = body;
    this.headers = headers || {};
  }
}
const reply = {
  ok: (result) => new Reply(200, { ok: true, status: 200, result }),
  fail: (status, error, extra) => new Reply(status, { ok: false, status, error, ...extra }),
  /** 403 of the Capability Firewall. */
  denied: (app, reason) =>
    new Reply(403, {
      ok: false,
      status: 403,
      error: reason,
      audit_violation: { app_id: app, reason, suggested_acl_snippet: "" },
    }),
  /** A ubus status code, e.g. 4 for "not found". */
  ubus: (code) => new Reply(200, { ok: false, status: 200, error: `ubus status ${code}`, result: { ubus_status: code } }),
  /** Any HTTP answer: `body` is a string or a Buffer. */
  raw: (status, body, headers) => new Reply(status, body, headers),
  /** The connection breaks: `fetch()` of the page rejects. */
  drop: () => new Reply(0, null),
  /** The handler answers itself, over `req.res` (node's ServerResponse). */
  taken: () => new Reply(-1, null),
};

// "POST /api/app/:app/rpc" -> { method, re, names }
function compile(spec) {
  const [method, pattern] = spec.split(" ");
  const names = [];
  const re = pattern.replace(/[.+()]/g, "\\$&").replace(/:(\w+)|\*/g, (_, name) => {
    names.push(name || "rest");
    return name ? "([^/]+)" : "(.*)";
  });
  return { method, re: new RegExp(`^${re}$`), names };
}

function matchRoute(route, method, pathname) {
  if (route.method !== "*" && route.method !== method) return null;
  const m = route.re.exec(pathname);
  if (!m) return null;
  const out = {};
  route.names.forEach((n, i) => {
    out[n] = decodeURIComponent(m[i + 1]);
  });
  return out;
}

function parseMultipart(contentType, body) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/.exec(contentType || "");
  if (!m) return null;
  const mark = Buffer.from(`--${m[1] || m[2]}`);
  const form = {};
  let at = body.indexOf(mark);
  while (at >= 0) {
    const next = body.indexOf(mark, at + mark.length);
    if (next < 0) break;
    const part = body.subarray(at + mark.length + 2, next - 2);
    const split = part.indexOf("\r\n\r\n");
    const name = /name="([^"]*)"/.exec(part.subarray(0, split).toString());
    const isFile = /filename="/.test(part.subarray(0, split).toString());
    const data = Buffer.from(part.subarray(split + 4));
    if (name) form[name[1]] = isFile ? data : data.toString();
    at = next;
  }
  return form;
}

class MockGateway {
  constructor(options = {}) {
    this.options = options;
    /** Every request in the order of arrival, see `record()`. */
    this.requests = [];
    this.state = {
      username: "root",
      password: "secret",
      menu: options.menu || fixtures.defaultMenu(),
      statusCards: options.statusCards || ["10_system.js", "20_memory.js"],
      lang: "en",
      hostname: "gw-test",
      i18n: {},
      theme: fixtures.theme(options.theme),
      serverMode: { ...fixtures.serverMode(), ...options.serverMode },
      tls: { ...fixtures.tlsStatus(), ...options.tls },
      /** `uci changes`: config -> list of [op, section, option, value]. */
      pending: {},
      stagedByApp: {},
      /** What `/api/dhcp-backend` says: a device without Kea DHCP. */
      dhcp: { v4: { kea: "off" }, v6: { kea: "off" } },
      /** root has no password. */
      rootPasswordEmpty: false,
      /** Result of `/api/uci/apply` for "nothing waits any more". */
      confirmed: true,
      /** The stored theme cannot be read. */
      themeless: false,
      /** path -> string or Buffer, for downloads and `fs.read_direct()`. */
      files: {},
      /** Hits of `/api/search`, or a function of the query. */
      search: null,
      plugins: {},
      otherSessions: [],
      ...options.state,
    };
    this.sessions = new Map();
    this.routes = [];
    this.rpcs = [];
    this.holds = [];
    this.views = new Map(Object.entries(options.views || {}));
    this.documents = new Map();
    this.confirmRules = new Map([
      ["command", { error: "running a configured command requires confirmation in the main shell" }],
      ["server-mode", { error: "switching the web server mode requires confirmation in the main shell" }],
      ["server-config", { error: "changing luci-rs listener or security policy settings requires confirmation in the main shell" }],
      ["server-tls", { error: "replacing the TLS certificate requires confirmation in the main shell" }],
    ]);
    this.confirms = new Map();
    this.tickets = new Map();
    this.uploads = [];
    /** Directories searched for `/luci-static/resources/...` (real LuCI). */
    this.resources = options.resources || [];
    this.waiters = new Set();
    this.server = http.createServer((req, res) => {
      this.handle(req, res).catch((err) => {
        this.errors.push(err);
        if (!res.headersSent) res.writeHead(500);
        res.end(String(err));
      });
    });
    /** Errors of the mock itself; a test with one of them fails. */
    this.errors = [];
  }

  async listen() {
    await new Promise((resolve, rejects) => {
      this.server.once("error", rejects);
      this.server.listen(0, "127.0.0.1", resolve);
    });
    this.port = this.server.address().port;
    this.host = "127.0.0.1";
    this.url = `http://${this.host}:${this.port}`;
    return this;
  }

  async close() {
    for (const h of this.holds) h.release();
    await new Promise((resolve) => {
      this.server.close(resolve);
      this.server.closeAllConnections();
    });
  }

  // ---- scripting ---------------------------------------------------------

  /** Answers a route itself: `gw.on("GET /api/bootstrap", (req) => reply.fail(502, "x"))`.
   * `:name` matches one path segment, `*` the rest; both arrive in `req.params`.
   * A handler that returns undefined leaves the request to the model. The
   * handler added last is asked first. Returns a function that removes it. */
  on(spec, handler) {
    const route = { ...compile(spec), handler };
    this.routes.unshift(route);
    return () => {
      this.routes = this.routes.filter((r) => r !== route);
    };
  }

  /** Answers a ubus call of a page, alone or inside a batch:
   * `gw.rpc("uci", "get", (call) => ({ values: {} }))`. The answer is the
   * result itself or a `reply`; "*" matches any object or method. `call` is
   * { app, object, method, params, confirmId, batch }. */
  rpc(object, method, answer) {
    this.rpcs.unshift({ object, method, answer });
    return this;
  }

  /** Makes a call subject to a confirmation, like the broker does for risky
   * ones. `what` is "object.method" of a ubus call or one of "command",
   * "server-mode", "server-config", "server-tls", "upload". `detail` (or a
   * function of the call and the number of the question) is what the broker
   * itself says about the action. */
  confirm(what, { error = "this privileged action requires confirmation in the main shell", detail } = {}) {
    this.confirmRules.set(what, { error, detail, asked: 0 });
    return this;
  }

  /** Forgets every open confirmation, as after their time is over. */
  expireConfirms() {
    this.confirms.clear();
  }

  /** The LuCI view module `view/<name>.js`, in the source form of LuCI. */
  view(name, text) {
    this.views.set(name, text);
    return this;
  }

  /** Serves a frame document of the test's own in place of the one of the
   * gateway, for one app: `html` is the body, `script` runs in it. */
  document(appId, { html = "", script = "" }) {
    this.documents.set(appId, { html, script });
    return this;
  }

  /** Holds back the answer to the next request that fits `match` (see
   * `calls()`). `await hold.arrived`, then `hold.release()`. */
  hold(match) {
    const h = { match };
    h.arrived = new Promise((resolve) => {
      h.arrive = resolve;
    });
    h.gate = new Promise((resolve) => {
      h.release = resolve;
    });
    this.holds.push(h);
    return h;
  }

  // ---- session -----------------------------------------------------------

  /** Opens a session without the log-in form; returns { cookie, csrf }. */
  openSession(username = this.state.username) {
    const s = { cookie: hex(32), csrf: hex(32), username, mgmt_id: hex(8) };
    this.sessions.set(s.cookie, s);
    return s;
  }

  /** Ends every session: the API answers 401 from now on. */
  expireSessions() {
    this.sessions.clear();
  }

  // ---- log ---------------------------------------------------------------

  /** The requests that fit `match`: a path ("/api/confirm"), a "METHOD path",
   * a regular expression over "METHOD path?query", or a function. A trailing
   * "*" in a path matches the rest of it. */
  calls(match) {
    return this.requests.filter((r) => MockGateway.fits(match, r));
  }

  static fits(match, r) {
    if (typeof match === "function") return Boolean(match(r));
    const line = `${r.method} ${r.path}`;
    if (match instanceof RegExp) return match.test(line + r.search);
    const wanted = match.includes(" ") ? match : `${r.method} ${match}`;
    return wanted.endsWith("*") ? line.startsWith(wanted.slice(0, -1)) : line === wanted;
  }

  /** The ubus calls that arrived, one by one, batches taken apart:
   * `gw.rpcCalls("file", "write")`. */
  rpcCalls(object, method) {
    return this.requests
      .flatMap((r) => r.rpc || [])
      .filter((c) => (!object || c.object === object) && (!method || c.method === method));
  }

  /** Waits until `count` requests fit `match`; returns them. */
  async waitForCalls(match, count = 1, timeout = 5000) {
    const until = performance.now() + timeout;
    for (;;) {
      const hits = this.calls(match);
      if (hits.length >= count) return hits;
      const left = until - performance.now();
      if (left <= 0) throw new Error(`${hits.length} of ${count} requests ${match} within ${timeout} ms`);
      await new Promise((resolve) => {
        const done = () => {
          clearTimeout(timer);
          this.waiters.delete(done);
          resolve();
        };
        const timer = setTimeout(done, left);
        this.waiters.add(done);
      });
    }
  }

  clearLog() {
    this.requests.length = 0;
  }

  // ---- serving -----------------------------------------------------------

  async handle(req, res) {
    const url = new URL(req.url, this.url);
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const type = req.headers["content-type"] || "";
    const r = {
      method: req.method,
      path: url.pathname,
      search: url.search,
      query: Object.fromEntries(url.searchParams),
      headers: req.headers,
      body: body.toString(),
      json: null,
      form: null,
      rpc: null,
      params: {},
      status: null,
      at: Date.now(),
      res,
    };
    if (type.includes("application/json")) {
      try {
        r.json = JSON.parse(r.body);
      } catch (_) {
        /* the handler answers 400 */
      }
    } else if (type.includes("multipart/form-data")) {
      r.form = parseMultipart(type, body);
    }
    const app = /^\/api\/app\/([^/]+)\/(rpc|rpc-batch)$/.exec(r.path);
    if (app && r.json) {
      const list = app[2] === "rpc" ? [r.json] : r.json.calls || [];
      r.rpc = list.map((c) => ({
        app: decodeURIComponent(app[1]),
        object: c.object,
        method: c.method,
        params: c.params || {},
        confirmId: c.confirm_id || null,
        batch: app[2] === "rpc-batch",
      }));
    }
    this.requests.push(r);
    for (const w of Array.from(this.waiters)) w();

    const held = this.holds.find((h) => !h.taken && MockGateway.fits(h.match, r));
    if (held) {
      held.taken = true;
      held.arrive(r);
      await held.gate;
    }

    const out = await this.answer(r);
    r.status = out.status;
    if (out.status === 0) {
      req.socket.destroy();
      return;
    }
    if (out.status < 0) return;
    const isText = typeof out.body === "string" || Buffer.isBuffer(out.body);
    const headers = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", ...out.headers };
    if (!isText) {
      headers["content-type"] = "application/json";
      headers["cache-control"] = "no-store";
    }
    const payload = isText ? out.body : out.body === undefined || out.body === null ? "" : json(out.body);
    if (!headers["transfer-encoding"]) headers["content-length"] = Buffer.byteLength(payload);
    if (res.destroyed) return;
    res.writeHead(out.status, headers);
    res.end(r.method === "HEAD" ? "" : payload);
  }

  async answer(r) {
    for (const route of this.routes) {
      const params = matchRoute(route, r.method, r.path);
      if (!params) continue;
      r.params = params;
      const out = await route.handler(r);
      if (out !== undefined) return out instanceof Reply ? out : reply.ok(out);
    }
    for (const [route, fn] of ROUTES) {
      const params = matchRoute(route, r.method, r.path);
      if (!params) continue;
      r.params = params;
      return fn.call(this, r);
    }
    return ROUTES.some(([route]) => route.re.test(r.path)) ? reply.raw(405, "") : reply.raw(404, "");
  }

  session(r) {
    const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([0-9a-f]+)`).exec(r.headers.cookie || "");
    return m ? this.sessions.get(m[1]) || null : null;
  }

  // The checks of a state-changing route: own origin, cookie, CSRF token.
  guard(r, needOrigin) {
    const origin = r.headers.origin;
    if (origin ? origin !== this.url : needOrigin || !["same-origin", "none", undefined].includes(r.headers["sec-fetch-site"])) {
      return reply.fail(403, "cross-origin request blocked");
    }
    if (!(r.headers.cookie || "").includes(`${COOKIE}=`) || !r.headers["x-csrf-token"]) {
      return reply.fail(401, "missing session or CSRF token");
    }
    const s = this.session(r);
    if (!s) return reply.fail(401, "session expired or invalid");
    if (s.csrf !== r.headers["x-csrf-token"]) return reply.fail(403, "invalid CSRF token");
    r.session = s;
    return null;
  }

  // The broker's confirmation store: an id belongs to one exact request and
  // is used up when it is presented.
  gate(what, description, presented, call) {
    const rule = this.confirmRules.get(what);
    if (!rule) return null;
    const digest = json([what, description]);
    const known = presented && this.confirms.get(presented);
    if (known) {
      this.confirms.delete(presented);
      if (known.approved) {
        return known.digest === digest ? null : reply.fail(403, "confirmation does not match this request");
      }
    }
    const id = hex(16);
    this.confirms.set(id, { digest, approved: false });
    rule.asked = (rule.asked || 0) + 1;
    const detail = typeof rule.detail === "function" ? rule.detail(call, rule.asked) : rule.detail;
    return reply.fail(428, rule.error, { requires_confirm: true, confirm_id: id, ...(detail ? { result: detail } : {}) });
  }

  async ubus(call) {
    const asked = this.gate(`${call.object}.${call.method}`, [call.app, call.params], call.confirmId, call);
    if (asked) return asked;
    for (const s of this.rpcs) {
      if (s.object !== "*" && s.object !== call.object) continue;
      if (s.method !== "*" && s.method !== call.method) continue;
      const out = typeof s.answer === "function" ? await s.answer(call) : s.answer;
      if (out !== undefined) return out instanceof Reply ? out : reply.ok(out);
    }
    return reply.ubus(4);
  }

  resourceFile(rel) {
    if (rel.split("/").some((s) => s === "" || s === "." || s === "..")) return null;
    for (const dir of this.resources) {
      const file = path.join(dir, rel);
      if (fs.existsSync(file) && fs.statSync(file).isFile()) return file;
    }
    return null;
  }

  // Whether the frame may load this page: `MenuIndex::is_app_view()`.
  hasView(app, route, view) {
    const has = (nodes) =>
      nodes.some((n) => {
        const own = n.route === route && n.app_id === app && n.action && n.action.type === "view" && n.action.path === view;
        return own || has(n.children);
      });
    return has(this.state.menu) || fixtures.UNLISTED_VIEWS.some((v) => v[0] === app && v[1] === route && v[2] === view);
  }

  // The answer to `/api/theme` for a stored configuration.
  storeTheme(b) {
    const old = this.state.theme.config;
    const config = { ...old, mode: b.mode, surface: b.surface, accent: b.accent, ha_role_accent: Boolean(b.ha_role_accent) };
    if (b.menu) config.menu = b.menu;
    this.state.theme = { ...fixtures.theme(config), ha_role: this.state.theme.ha_role };
    return this.state.theme;
  }
}

const ASSET_CACHE = { "cache-control": "public, max-age=300" };
const html = (text, csp, frame, status = 200) =>
  reply.raw(status, text, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": csp,
    ...(frame ? { "x-frame-options": frame } : {}),
  });
const script = (text) => reply.raw(200, text, { "content-type": "application/javascript; charset=utf-8", "cache-control": "public, max-age=60" });
function navStub() {
  const stub = source.navStub({ host: this.host, port: this.port });
  return html(stub.html, stub.csp);
}

// The routes of `routes.rs`, in its order. `this` is the mock.
const ROUTES = Object.entries({
  "GET /"(r) {
    if (source.frameRules().homeStub && r.headers["sec-fetch-dest"] === "iframe") return navStub.call(this);
    return html(source.shellHtml(), source.shellCsp(this.host), "DENY");
  },
  "GET /favicon.ico": () => reply.raw(204, ""),
  "GET /assets/*"(r) {
    const a = source.embeddedAssets().get(r.params.rest);
    if (!a) return reply.raw(404, "asset not found");
    return reply.raw(200, fs.readFileSync(a.file), { "content-type": a.type, ...ASSET_CACHE });
  },
  "GET /luci-static/resources/*"(r) {
    const file = this.resourceFile(r.params.rest);
    if (!file) return reply.raw(404, "file not found");
    const type = source.mimeOf(file);
    const headers = { "content-type": type, ...ASSET_CACHE };
    const policy = source.staticDocumentCsp(type, `resources/${r.params.rest}`);
    if (policy) headers["content-security-policy"] = policy;
    return reply.raw(200, fs.readFileSync(file), headers);
  },
  "GET /luci-static/*": () => reply.raw(404, "file not found"),
  "GET /sandbox/luci.js"() {
    const file = this.resourceFile("luci.js");
    return file ? script(source.hookLuciRuntime(fs.readFileSync(file, "utf8"))) : reply.fail(404, "luci.js not found");
  },
  "GET /sandbox/app/:app"(r) {
    const app = r.params.app;
    const { route = "", view = "", nonce = "" } = r.query;
    const rules = source.frameRules();
    if (rules.emptyStub && !route && !view && !nonce) return navStub.call(this);
    if (rules.checksView && !this.hasView(app, route, view)) {
      const page = source.unknownPage();
      return html(page.html, page.csp, null, 404);
    }
    const csp = source.sandboxCsp(app, {
      host: this.host,
      port: this.port,
      upgradesCard: this.state.statusCards.includes("11_upgrades.js"),
    });
    const own = this.documents.get(app);
    if (own) {
      const src = own.script ? `<script src="/__test/document/${encodeURIComponent(app)}.js"></script>` : "";
      return html(`<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>test</title></head><body>${own.html}${src}</body></html>`, csp, "SAMEORIGIN");
    }
    return html(
      source.sandboxHtml({
        app,
        route,
        view,
        nonce,
        hasLuciBase: this.resourceFile("luci.js") !== null,
      }),
      csp,
      "SAMEORIGIN"
    );
  },
  "GET /sandbox/app/:app/*": navStub,
  "GET /cgi-bin/luci": navStub,
  "GET /cgi-bin/luci/*": navStub,
  "GET /sandbox/mod/*"(r) {
    const id = r.params.rest.replace(/\.js$/, "");
    const name = id.startsWith("view/") ? id.slice(5) : null;
    if (name && this.views.has(name)) return script(source.wrapModule(id, this.views.get(name)));
    const file = this.resourceFile(r.params.rest);
    if (file) return script(source.wrapModule(id, fs.readFileSync(file, "utf8")));
    // Without real LuCI files every page of the menu shows a small stand-in.
    if (name && !this.resources.length) return script(source.wrapModule(id, fixtures.defaultView(name)));
    return reply.fail(404, "module not found");
  },
  "GET /__test/document/:app"(r) {
    const own = this.documents.get(r.params.app.replace(/\.js$/, ""));
    return own ? script(own.script) : reply.raw(404, "");
  },
  "GET /api/health"() {
    return new Reply(200, { ok: true, coexist: this.state.serverMode.coexist, tls: null });
  },
  "POST /api/auth/login"(r) {
    const b = r.json || {};
    if (b.username !== this.state.username || b.password !== this.state.password) return reply.fail(401, "invalid username or password");
    const s = this.openSession();
    const out = reply.ok({ username: s.username, mgmt_id: s.mgmt_id, csrf: s.csrf });
    out.headers["set-cookie"] = `${COOKIE}=${s.cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`;
    return out;
  },
  "POST /api/auth/logout"(r) {
    const s = this.session(r);
    if (s && s.csrf !== r.headers["x-csrf-token"]) return reply.fail(403, "invalid CSRF token");
    if (s) this.sessions.delete(s.cookie);
    return new Reply(200, { ok: true }, { "set-cookie": `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0` });
  },
  "POST /api/auth/verify"(r) {
    const bad = this.guard(r, true);
    if (bad) return bad;
    if ((r.json || {}).password !== this.state.password) return reply.fail(401, "invalid password");
    return reply.ok({ verified: true });
  },
  "GET /api/auth/session"(r) {
    const s = this.session(r);
    return s ? reply.ok({ username: s.username, mgmt_id: s.mgmt_id, csrf: s.csrf, remaining_secs: 1800, root_password_empty: this.state.rootPasswordEmpty }) : reply.fail(401, "not authenticated");
  },
  "GET /api/auth/sessions"(r) {
    const s = this.session(r);
    if (!s) return reply.fail(401, "not authenticated");
    const own = { mgmt_id: s.mgmt_id, username: s.username, client_ip: "127.0.0.1", remaining_secs: 1800, current: true };
    return reply.ok({ sessions: [own, ...this.state.otherSessions] });
  },
  "POST /api/auth/sessions/revoke"(r) {
    const bad = this.guard(r);
    if (bad) return bad;
    const before = this.state.otherSessions.length;
    this.state.otherSessions = this.state.otherSessions.filter((s) => s.mgmt_id !== r.json.mgmt_id);
    return before === this.state.otherSessions.length ? reply.fail(404, "session not found") : reply.ok({ revoked: true });
  },
  "GET /api/bootstrap"(r) {
    if (!this.session(r)) return reply.fail(401, "not authenticated");
    const s = this.state;
    const { live_coexist: coexist, live_https_port: https_port, live_http_port: http_port } = s.serverMode;
    return new Reply(200, {
      ok: true,
      result: { menu: s.menu, status_cards: s.statusCards, hostname: s.hostname, version: "0.1.0-r14", lang: s.lang, language_setting: s.setting || "auto", available_languages: [], i18n: s.i18n, theme: s.themeless ? null : s.theme, server: { coexist, https_port, http_port } },
    });
  },
  "GET /api/search"(r) {
    if (!this.session(r)) return reply.fail(401, "not authenticated");
    const hits = typeof this.state.search === "function" ? this.state.search(r.query.q) : this.state.search || [];
    return new Reply(200, { ok: true, result: { query: r.query.q, total_docs: 10, hits } });
  },
  "GET /api/ui/language"() {
    return new Reply(200, { ok: true, lang: this.state.lang, setting: this.state.setting || "auto", hostname: this.state.hostname });
  },
  "GET /api/i18n/:lang"(r) {
    return new Reply(200, { ok: true, lang: r.params.lang, entries: this.state.i18n });
  },
  "GET /api/theme"(r) {
    if (!this.session(r)) return reply.fail(401, "not authenticated");
    return this.state.themeless ? reply.fail(502, "rpcd did not answer with the settings") : reply.ok(this.state.theme);
  },
  "POST /api/theme"(r) {
    return this.guard(r) || reply.ok(this.storeTheme(r.json));
  },
  "GET /api/server/mode"(r) {
    return this.session(r) ? reply.ok(this.state.serverMode) : reply.fail(401, "not authenticated");
  },
  "POST /api/server/mode"(r) {
    const { confirm_id: id, ...rest } = r.json || {};
    const stop = this.guard(r, true) || this.gate("server-mode", rest, id, r);
    if (stop) return stop;
    return reply.ok({ coexist: !rest.replace_luci, https_port: rest.https_port, http_port: rest.http_port, redirect_https: rest.redirect_https, redirect_delay_ms: 2200 });
  },
  "GET /api/server/tls"(r) {
    return this.session(r) ? reply.ok(this.state.tls) : reply.fail(401, "not authenticated");
  },
  "POST /api/server/tls"(r) {
    const { confirm_id: id, ...rest } = r.json || {};
    const stop = this.guard(r, true) || (rest.source === "reload" ? null : this.gate("server-tls", rest, id, r));
    return stop || reply.ok({ source: rest.source, reloaded: true });
  },
  "POST /api/server/config"(r) {
    const { confirm_id: id, ...rest } = r.json || {};
    const stop = this.guard(r, true) || this.gate("server-config", rest, id, r);
    if (stop) return stop;
    Object.assign(this.state.serverMode, rest);
    return reply.ok({ ...rest, restarting_gateway: false, reloaded_broker: false });
  },
  "GET /api/dhcp-backend"(r) {
    return this.session(r) ? new Reply(200, { ok: true, backend: this.state.dhcp }) : reply.fail(401, "not authenticated");
  },
  "GET /api/uci/pending"(r) {
    if (!this.session(r)) return reply.fail(401, "session expired or invalid");
    return reply.ok({ changes: { changes: this.state.pending }, staged_by_app: this.state.stagedByApp });
  },
  "POST /api/uci/apply"(r) {
    const bad = this.guard(r, true);
    if (bad) return bad;
    const configs = Object.keys(this.state.pending);
    if (!configs.length) return reply.ok({ applied: false, configs: [] });
    const language_staged = (this.state.pending.luci || []).some(row => row[1] === "main" && row[2] === "lang");
    const rollback = r.json.rollback !== false;
    this.state.pending = {};
    this.state.stagedByApp = {};
    return reply.ok({ applied: true, rollback, rollback_secs: rollback ? 90 : 0, configs, language_staged });
  },
  "POST /api/uci/confirm"(r) {
    return this.guard(r, true) || reply.ok(this.state.confirmed ? { confirmed: true } : { confirmed: false, outcome: "restored", own: true });
  },
  "POST /api/uci/revert"(r) {
    const bad = this.guard(r, true);
    if (bad) return bad;
    const configs = Object.keys(this.state.pending);
    this.state.pending = {};
    this.state.stagedByApp = {};
    return reply.ok({ reverted: configs });
  },
  "POST /api/confirm"(r) {
    const bad = this.guard(r, true);
    if (bad) return bad;
    const { confirm_id: id, plugin_ws: shown } = r.json || {};
    const c = this.confirms.get(id);
    // What the operator was shown has to be what the confirmation is for.
    if (!c || (shown && json(shown) !== json(c.plugin_ws))) return reply.fail(404, "confirmation not found or expired");
    c.approved = true;
    return new Reply(200, { ok: true });
  },
  async "POST /api/app/:app/rpc"(r) {
    return this.guard(r) || this.ubus(r.rpc[0]);
  },
  // The end of the session is reported per call: the batch itself answers 200.
  async "POST /api/app/:app/rpc-batch"(r) {
    if (!r.rpc || !r.rpc.length || r.rpc.length > 64) return reply.fail(400, "RPC batch must contain between 1 and 64 calls");
    const bad = this.guard(r);
    const ofSession = bad && r.headers["x-csrf-token"] && (bad.status === 401 || bad.body.error === "invalid CSRF token");
    if (bad && !ofSession) return bad;
    const results = [];
    for (let i = 0; i < r.rpc.length; i++) {
      const out = bad || (await this.ubus(r.rpc[i]));
      if (out.status === 0) return out;
      results.push({ id: r.json.calls[i].id ?? null, requires_confirm: false, confirm_id: null, result: null, error: null, ...out.body });
    }
    return new Reply(200, { ok: true, results });
  },
  // Scripted with `gw.rpc("exec", "/bin/program", answer)`.
  async "POST /api/app/:app/exec"(r) {
    const bad = this.guard(r);
    if (bad) return bad;
    const b = r.json;
    for (const s of this.rpcs) {
      if (s.object !== "exec" || (s.method !== "*" && s.method !== b.command)) continue;
      const call = { app: r.params.app, command: b.command, args: b.args || [], timeout: b.timeout_secs };
      const out = typeof s.answer === "function" ? await s.answer(call) : s.answer;
      if (out !== undefined) return out instanceof Reply ? out : reply.ok({ code: 0, stdout: "", stderr: "", ...out });
    }
    return reply.denied(r.params.app, `no grant for ${b.command}`);
  },
  "POST /api/native/commands/run"(r) {
    const { confirm_id: id, ...rest } = r.json || {};
    const stop = this.guard(r) || this.gate("command", rest, id, r);
    return stop || reply.ok({ exitcode: 0, command: rest.section_id, stdout: "done\n", stderr: "" });
  },
  "GET /api/plugins"() {
    return new Reply(200, { ok: true, plugins: Object.values(this.state.plugins) });
  },
  "GET /api/plugins/:id/manifest"(r) {
    const p = this.state.plugins[r.params.id];
    return p ? reply.ok(p) : reply.fail(404, "plugin not found");
  },
  "POST /api/app/:app/download-ticket"(r) {
    const bad = this.guard(r);
    if (bad) return bad;
    const data = this.state.files[r.json.path];
    if (data === undefined) return reply.fail(404, "file not found");
    const id = hex(32);
    this.tickets.set(id, { path: r.json.path, name: r.json.filename || path.basename(r.json.path), data: Buffer.from(data) });
    return new Reply(200, { ok: true, result: { ticket: id, size: Buffer.byteLength(data) } });
  },
  "GET /api/download/:ticket"(r) {
    if (!this.session(r)) return reply.fail(401, "not authenticated");
    const t = this.tickets.get(r.params.ticket);
    this.tickets.delete(r.params.ticket);
    if (!t) return reply.fail(404, "download ticket expired, invalid, or already consumed");
    return reply.raw(200, t.data, {
      "content-type": "application/octet-stream",
      "cache-control": "no-store",
      "content-disposition": `attachment; filename="${t.name}"`,
    });
  },
  "POST /api/app/:app/upload"(r) {
    const bad = this.guard(r);
    if (bad) return bad;
    const f = r.form || {};
    const stop = this.gate("upload", [r.params.app, f.filename, f.chmod], f.confirm_id, { app: r.params.app, ...f });
    if (stop) return stop;
    if (!f.filedata) return reply.fail(400, "no `filedata` field received");
    this.uploads.push({ app: r.params.app, path: f.filename, mode: f.chmod, data: f.filedata });
    return reply.ok({ path: f.filename, size: f.filedata.length });
  },
}).map(([spec, fn]) => [compile(spec), fn]);

/** Starts a mock gateway on a free port of 127.0.0.1. */
async function startGateway(options) {
  return new MockGateway(options).listen();
}

module.exports = { COOKIE, MockGateway, Reply, reply, startGateway };
