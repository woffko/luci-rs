"use strict";
/* Runs the real shell.js without a browser: a stand-in for a window with as
 * much DOM as the shell's own code uses, no layout and no parser. The test
 * answers the requests and speaks as the page in the frame.
 *
 *   const { startShell, flush } = require("./lib/shell-vm");
 *   const sh = startShell({ href: "https://router.lan/#/admin/services/demo", api: (path, body) => ... });
 *   await flush();
 *   const answer = sh.send({ type: "rpc.call", object: "uci", method: "get", params: {} });
 *
 * For the logic of the shell. What depends on a real page, on styles or on
 * the browser's own rules needs lib/harness.js. */

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { ROOT } = require("./source");

const SHELL_JS = path.join(ROOT, "frontend/shell/shell.js");

/** Web Storage with a limit, in characters, for all keys and values. */
class FakeStorage {
  constructor(quota = Infinity) {
    Object.defineProperty(this, "quota", { value: quota, enumerable: false });
  }
  getItem(k) {
    return Object.hasOwn(this, String(k)) ? this[String(k)] : null;
  }
  setItem(k, v) {
    const key = String(k);
    let used = key.length + String(v).length;
    for (const x of Object.keys(this)) if (x !== key) used += x.length + this[x].length;
    if (used > this.quota) throw new DOMException("The quota has been exceeded.", "QuotaExceededError");
    // Not an assignment: "__proto__" is a key like any other.
    Object.defineProperty(this, key, { value: String(v), enumerable: true, configurable: true, writable: true });
  }
  removeItem(k) {
    delete this[String(k)];
  }
}

/** Lets everything run that waits for nothing but its turn. */
async function flush(rounds = 40) {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

function deferred() {
  const d = {};
  d.promise = new Promise((resolve, reject) => {
    d.resolve = resolve;
    d.reject = reject;
  });
  return d;
}

/** An answer that does not come before the shell gives up its request. */
const stalled = (init) => new Promise((_, reject) => init.signal.addEventListener("abort", () => reject(init.signal.reason)));

/** The DOM of one shell. Elements come into being when the shell first asks
 * for their id; index.html is not read. */
function makeDocument(base) {
  const byId = new Map();
  class Node {
    constructor() {
      this.childNodes = [];
      this.parentNode = null;
    }
    appendChild(child) {
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    remove() {
      if (this.parentNode) this.parentNode.childNodes = this.parentNode.childNodes.filter((c) => c !== this);
      this.parentNode = null;
    }
    replaceChild(fresh, old) {
      this.childNodes = this.childNodes.map((c) => (c === old ? fresh : c));
      fresh.parentNode = this;
      old.parentNode = null;
      return old;
    }
  }
  class Text extends Node {
    constructor(text) {
      super();
      this.textContent = text;
    }
  }
  class Element extends Node {
    constructor(tag) {
      super();
      this.tagName = String(tag).toUpperCase();
      this.attributes = {};
      this.listeners = {};
      this.dataset = {};
      this.style = { setProperty() {} };
      this.value = "";
      this.disabled = false;
      const classes = new Set();
      this.classes = classes;
      this.classList = {
        add: (...names) => names.forEach((n) => classes.add(n)),
        remove: (...names) => names.forEach((n) => classes.delete(n)),
        contains: (n) => classes.has(n),
        toggle: (n, on = !classes.has(n)) => {
          if (on) classes.add(n);
          else classes.delete(n);
          return Boolean(on);
        },
      };
      if (this.tagName === "IFRAME") {
        this.contentWindow = makeFrameWindow(() => new URL(this.src || "about:blank", base));
        this.contentDocument = { contentType: "text/html" };
      }
    }
    get className() {
      return Array.from(this.classes).join(" ");
    }
    set className(v) {
      this.classes.clear();
      String(v).split(/\s+/).filter(Boolean).forEach((n) => this.classes.add(n));
    }
    get id() {
      return this.attributes.id || "";
    }
    set id(v) {
      this.attributes.id = v;
      byId.set(v, this);
    }
    get textContent() {
      return this.childNodes.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      for (const c of this.childNodes) c.parentNode = null;
      this.childNodes = [];
      if (v !== "") this.appendChild(new Text(String(v)));
    }
    setAttribute(k, v) {
      if (k === "id") this.id = String(v);
      else this.attributes[k] = String(v);
    }
    getAttribute(k) {
      return k in this.attributes ? this.attributes[k] : null;
    }
    removeAttribute(k) {
      delete this.attributes[k];
    }
    addEventListener(type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    }
    async dispatch(type, init = {}) {
      for (const fn of this.listeners[type] || []) await fn({ target: this, preventDefault() {}, ...init });
    }
    click(init = {}) {
      const ev = { target: this, detail: 1, preventDefault() {}, ...init };
      return typeof this.onclick === "function" ? this.onclick(ev) : this.dispatch("click", ev);
    }
    /** Every element below this one that fits, in document order. */
    all(fits, out = []) {
      for (const c of this.childNodes) {
        if (!(c instanceof Element)) continue;
        if (fits(c)) out.push(c);
        c.all(fits, out);
      }
      return out;
    }
    querySelector() {
      return null;
    }
    querySelectorAll() {
      return [];
    }
    closest() {
      return null;
    }
    contains() {
      return false;
    }
    focus() {}
    blur() {}
    getBoundingClientRect() {
      return { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 };
    }
  }

  // What index.html hides at first, by the form of its ids.
  const startsHidden = (id) => /-(view|shell|backdrop|popover|drawer|host|banner|results|btn|error|status)$/.test(id) && id !== "theme-btn";
  const document = {
    documentElement: new Element("html"),
    body: new Element("body"),
    getElementById(id) {
      if (!byId.has(id)) {
        const node = new Element(id === "sandbox-frame" ? "iframe" : "div");
        node.id = id;
        if (startsHidden(id)) node.classList.add("hidden");
        document.body.appendChild(node);
      }
      return byId.get(id);
    },
    createElement: (tag) => new Element(tag),
    createElementNS: (_ns, tag) => new Element(tag),
    createTextNode: (text) => new Text(text),
    querySelector: () => null,
    querySelectorAll: () => [],
    listeners: {},
    addEventListener(type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
    visibilityState: "visible",
  };
  return { document, Node, Element };
}

/** The window of the page frame. `received` holds what the shell sent to the
 * page, at the window or over the page's port; `origins` the origins that the
 * messages at the window were meant for. The document in it is the one of
 * `address()`; a test that sends it elsewhere sets `at`, to null for a document
 * whose address the shell may not read. */
function makeFrameWindow(address) {
  const received = [];
  const origins = [];
  const postMessage = (m, origin) => {
    received.push(structuredClone(m));
    origins.push(origin);
  };
  return {
    received,
    origins,
    port: null,
    postMessage,
    at: undefined,
    get location() {
      if (this.at === null) throw new DOMException("Blocked a frame from accessing a cross-origin frame.", "SecurityError");
      return this.at === undefined ? address() : new URL(this.at, address());
    },
  };
}

/** The shell's end of the channel a page makes (`new MessageChannel()` in
 * shim.js). */
function makePort(received) {
  const port = {
    onmessage: null,
    closed: false,
    postMessage(m) {
      if (!port.closed) received.push(structuredClone(m));
    },
    close() {
      port.closed = true;
    },
  };
  return port;
}

/** Starts a shell. Options:
 *  - `href`: the address in the address bar
 *  - `api(path, body, init)`: answers a request with { status, json } or
 *    { status, headers, body, stream }, or a promise of it; undefined leaves
 *    it to `defaultApi()`, an exception is a broken connection. An answer that
 *    is on its way has to look at `init.signal` itself, see `stalled()`
 *  - `mode`: result of `/api/server/mode`; the start names the same mode
 *  - `sessionStorage`: another store, null, or a getter that throws;
 *    `quota`: characters the usual store takes */
function startShell(options = {}) {
  const url = new URL(options.href || "https://router.lan/");
  const { document, Node, Element } = makeDocument(url);
  const windowListeners = {};
  const dispatch = (type, ev) => (windowListeners[type] || []).forEach((fn) => fn(ev));
  const opened = [];
  const requests = [];

  let hash = url.hash;
  // The addresses "Back" goes through, the shown one last.
  const visited = [hash];
  const location = {
    origin: url.origin,
    protocol: url.protocol,
    host: url.host,
    hostname: url.hostname,
    port: url.port,
    pathname: url.pathname,
    search: url.search,
    get hash() {
      return hash;
    },
    set hash(v) {
      const next = v.startsWith("#") ? v : `#${v}`;
      if (next === hash) return;
      hash = next;
      visited.push(hash);
      setImmediate(() => dispatch("hashchange", {}));
    },
    replace: (to) => opened.push(["replace", to]),
    reload: () => opened.push(["reload"]),
  };

  async function fetchStub(target, init = {}) {
    const p = String(target);
    let body = init.body;
    if (typeof body === "string") {
      try {
        body = JSON.parse(body);
      } catch (_) {
        /* not JSON: as it is */
      }
    }
    requests.push({ path: p, body, init });
    if (init.signal) init.signal.throwIfAborted();
    const scripted = options.api ? await options.api(p, body, init) : undefined;
    const out = scripted === undefined ? defaultApi(p, options) : scripted;
    if (out.body !== undefined) {
      if (init.signal && out.stream) init.signal.addEventListener("abort", () => out.stream.abort(init.signal.reason));
      return new Response(out.body, { status: out.status, headers: out.headers });
    }
    return new Response(out.json === undefined ? "" : JSON.stringify(out.json), { status: out.status || 200 });
  }

  const window = {
    location,
    crypto: globalThis.crypto,
    innerHeight: 900,
    innerWidth: 1400,
    localStorage: new FakeStorage(),
    addEventListener(type, fn) {
      (windowListeners[type] = windowListeners[type] || []).push(fn);
    },
    matchMedia: () => ({ matches: true, addEventListener() {} }),
    open(to, target, features) {
      opened.push(["open", to, target, features]);
      return null;
    },
  };
  const context = {
    window,
    ResizeObserver: class {
      observe() {}
    },
    getComputedStyle: (node) => ({ color: node.style.color, colorScheme: "light" }),
    document,
    location,
    Node,
    Element,
    history: {
      replaceState(_state, _title, to) {
        hash = new URL(to, url).hash;
        visited[visited.length - 1] = hash;
      },
    },
    fetch: fetchStub,
    // The pauses of the shell (arming a dialog, ...) run twenty times faster.
    setTimeout(fn, ms) {
      const t = setTimeout(fn, (ms || 0) / 20);
      // What asks again for ever does not keep the test running.
      if (ms >= 30000) t.unref();
      return t;
    },
    clearTimeout,
    setInterval(fn, ms) {
      const t = setInterval(fn, ms);
      t.unref();
      return t;
    },
    clearInterval,
    requestAnimationFrame: (fn) => setImmediate(fn),
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
  };
  // What a script finds in a browser and in node alike.
  for (const name of [
    "AbortController", "AbortSignal", "ArrayBuffer", "Blob", "DOMException", "FormData", "Response",
    "TextDecoder", "TextEncoder", "URL", "URLSearchParams", "Uint8Array",
    "atob", "btoa", "console", "crypto", "performance", "structuredClone",
  ]) {
    context[name] = globalThis[name];
  }
  const session = options.sessionStorage === undefined ? new FakeStorage(options.quota) : options.sessionStorage;
  if (typeof session === "function") Object.defineProperty(context, "sessionStorage", { get: session });
  else context.sessionStorage = session;
  window.window = window;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(ROOT, "frontend/common/i18n.js"), "utf8"), context);
  vm.runInContext(fs.readFileSync(SHELL_JS, "utf8"), context, { filename: SHELL_JS });

  const $ = (id) => document.getElementById(id);
  const frame = () => $("sandbox-frame");
  const frameUrl = () => new URL(frame().src || "about:blank", url);
  const frameParams = () => frameUrl().searchParams;
  const frameApp = () => (frame().src ? decodeURIComponent(frameUrl().pathname.split("/").pop()) : null);
  let nextId = 1000;

  return {
    $,
    requests,
    opened,
    session,
    location,
    frame,
    frameParams,
    /** The app of the page in the frame, null when there is none. */
    frameApp,
    hidden: (id) => $(id).classList.contains("hidden"),
    /** The title of the browser tab. */
    title: () => document.title,
    posts: (suffix) => requests.filter((r) => r.path.endsWith(suffix) && r.init.method === "POST"),
    /** Opens a route as the address bar does. */
    go(route) {
      location.hash = `#/${route}`;
      return flush();
    },

    /** A key at the window of the shell, as { key, shiftKey, ... }. */
    key(init) {
      dispatch("keydown", { preventDefault() {}, ...(typeof init === "string" ? { key: init } : init) });
    },

    /** The operator goes to another tab of the browser, or comes back. */
    look(visibilityState) {
      document.visibilityState = visibilityState;
      for (const fn of document.listeners.visibilitychange || []) fn({});
      return flush();
    },

    /** The "Back" button of the browser. */
    back() {
      visited.pop();
      hash = visited.at(-1);
      dispatch("hashchange", {});
      return flush();
    },

    // ---- the page in the frame ----

    /** A message at the shell's window, from the document in the frame. */
    post(data, ports = [], source = frame().contentWindow, origin = "null") {
      dispatch("message", { source, origin, data: structuredClone(data), ports });
    },
    /** Sends a message as the page of the frame does; returns { id, reply() },
     * where reply() is the shell's answer once there is one. The channel is
     * opened first (`sandbox.ready`, also a message of its own here), as
     * shim.js does it. */
    send(msg) {
      const win = frame().contentWindow;
      const id = nextId++;
      const sent = { id, reply: () => win.received.find((m) => m.type === "reply" && m.id === id) };
      const nonce = frameParams().get("nonce");
      const isReady = msg.type === "sandbox.ready";
      if (isReady || !win.port) {
        const port = makePort(win.received);
        if (!win.port) win.port = port;
        const hello = { type: "sandbox.ready", id: isReady ? id : nextId++, appId: frameApp(), route: frameParams().get("route"), nonce };
        this.post({ ...hello, ...(isReady ? msg : {}) }, [port], win);
        if (isReady) return sent;
      }
      if (win.port.onmessage) win.port.onmessage({ data: structuredClone({ id, ...msg }) });
      // A shell from before the port: it listens at its window.
      else if (!win.port.closed) this.post({ id, nonce, ...msg }, [], win);
      return sent;
    },

    // ---- the confirmation dialog ----

    dialog() {
      if (this.hidden("confirm-backdrop")) return null;
      return {
        title: $("confirm-title").textContent,
        message: $("confirm-message").textContent,
        detail: $("confirm-detail").textContent,
      };
    },
    /** Waits until a dialog is up and can be answered; null after `ms`. */
    async waitDialog(ms = 3000) {
      // The wall clock of a virtual machine may jump.
      const end = performance.now() + ms;
      while (performance.now() < end) {
        if (this.dialog() && !$("confirm-ok").disabled) return this.dialog();
        await new Promise((r) => setTimeout(r, 10));
      }
      return null;
    },
    accept: () => $("confirm-ok").onclick({ detail: 1 }),
    decline: () => $("confirm-cancel").onclick({ detail: 1 }),
  };
}

const viewPage = (route, title, app, view, children) => ({ route, title, target: route, app_id: app, action: { type: "view", path: view }, children });
const nativePage = (route, title, app, name) => ({ route, title, target: route, app_id: app, action: { type: "native", path: name } });

/** The menu of `defaultApi()`: two plain pages, one with a page below it that
 * no menu lists, and pages of the shell itself. */
const MENU = [
  {
    route: "admin/services",
    segment: "services",
    title: "Services",
    target: "admin/services/demo",
    app_id: "luci-base",
    children: [
      viewPage("admin/services/demo", "Demo", "luci-app-demo", "demo"),
      viewPage("admin/services/other", "Other", "luci-app-other", "other"),
      viewPage("admin/services/unbound", "Unbound", "luci-app-unbound", "unbound/main", [
        viewPage("admin/services/unbound/zone-details", "", "luci-app-unbound", "unbound/zone-details"),
      ]),
      nativePage("admin/services/commands", "Commands", "luci-app-commands", "commands"),
      nativePage("admin/services/openvpn", "OpenVPN", "luci-app-openvpn", "openvpn"),
      nativePage("admin/services/luci-rs", "Web Server", "luci-rs-admin", "luci-rs"),
      nativePage("admin/services/uhttpd", "uHTTPd", "luci-app-uhttpd", "uhttpd-notice"),
      nativePage("admin/services/wol", "WoL", "luci-app-wol", "plugin:wol"),
      nativePage("admin/services/console", "Console", "native-console", "plugin:native-console"),
    ],
  },
];

/** The answers of a device where nothing special happens. */
const PRIMARY = { coexist: false, live_coexist: false, live_https_port: 443, live_http_port: 80, http_port: 80 };
function defaultApi(p, options = {}) {
  const ok = (result) => ({ status: 200, json: { ok: true, status: 200, result } });
  const mode = options.mode || PRIMARY;
  switch (p) {
    case "/api/auth/session":
      return ok({ csrf: "c".repeat(64), username: "root" });
    case "/api/bootstrap":
      return ok({
        menu: MENU,
        lang: "en",
        i18n: { deadbeef: "x" },
        status_cards: ["10_system.js"],
        server: { coexist: mode.live_coexist, https_port: mode.live_https_port, http_port: mode.live_http_port },
        hostname: "gw-test",
        version: "0.1.0-r14",
      });
    case "/api/ui/language":
      return { status: 200, json: { ok: true, lang: "en", setting: "auto", hostname: "gw-test" } };
    case "/api/server/mode":
      return ok(mode);
    case "/api/uci/pending":
      return ok({ changes: { changes: {} }, staged_by_app: {} });
    case "/api/server/tls":
      return ok({ tls_source: "self-signed", acme_certs: [] });
    case "/api/auth/sessions":
      return ok({ sessions: [] });
    case "/api/confirm":
      return { status: 200, json: { ok: true } };
    default:
      return ok({});
  }
}

/** The broker's demand for a confirmation. */
function need(id, error = "this privileged action requires confirmation", result = undefined) {
  return {
    status: 428,
    json: { ok: false, status: 428, error, requires_confirm: true, confirm_id: id, ...(result === undefined ? {} : { result }) },
  };
}

module.exports = { MENU, defaultApi, deferred, flush, need, stalled, startShell };
