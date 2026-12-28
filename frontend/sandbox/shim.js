/* luci-rs Sandbox Bootstrap Shim v2 (runs inside `null`-origin iframe, ZERO `unsafe-eval`).
 *
 * 100% parity with OpenWrt 25.12 `luci-base` (`luci.js`):
 * 1. Polyfills localStorage / sessionStorage / document.cookie safely in `null`-origin.
 * 2. Intercepts XMLHttpRequest, fetch, and `<form action=".../cgi-download">` to route
 *    JSON-RPC 2.0 (single + batch `/ubus`), `/cgi-bin/cgi-exec`, `/cgi-bin/cgi-upload`
 *    (Transferable ArrayBuffer), and `/cgi-bin/cgi-download` through the message channel
 *    to the shell.
 * 3. Overrides `LuCI.prototype.require` BEFORE `new LuCI(env)` so every `form.js`, `ui.js`,
 *    `uci.js`, `fs.js`, `rpc.js`, `network.js`, `firewall.js`, `tools/*.js`, and `view/*.js`
 *    loads via `<script src="/sandbox/mod/...">` -> `__luci_rs_define` -> `new _class()`
 *    without a single `eval()` or `new Function()` call!
 * 4. Renders single views (`view/<path>`) AND Overview cards (`view/status/include/*.js`). */

(() => {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const body = document.body;
  const APP_ID = body.dataset.app || "luci-base";
  const ROUTE = params.get("route") || body.dataset.route || "";
  const VIEW_PATH = params.get("view") || body.dataset.view || "";
  const NONCE = params.get("nonce") || body.dataset.nonce || "";
  const LANG = params.get("lang") || "en";
  const HIGHLIGHT = (params.get("highlight") || "").trim();
  // Path segments after the page's own route. LuCI hands them to the view as
  // arguments (`L.env.requestpath`), e.g. the section a detail page edits.
  const ROUTE_PARTS = ROUTE.split("/").filter(Boolean);
  const ARGS = (params.get("args") || "").split("/").filter(Boolean);
  // LuCI remembers the open tab per page and tells pages apart by this.
  body.dataset.page = ROUTE_PARTS.join("-");

  let seq = 1;
  const pending = new Map();
  let i18nMap = {};

  // The channel to the shell. This document makes it and hands the far end
  // over with `sandbox.ready`; it ends with this document. A document that
  // takes this one's place in the frame has no way to reach it.
  const channel = new MessageChannel();
  const port = channel.port1;

  // `send(id)` posts a request; the promise is the shell's reply to it.
  function awaitReply(send) {
    return new Promise((resolve, reject) => {
      const id = seq++;
      pending.set(id, { resolve, reject });
      send(id);
    });
  }

  function postBridge(payload, transferables) {
    return awaitReply((id) => port.postMessage({ ...payload, id }, transferables || []));
  }

  function openChannel() {
    const hello = { type: "sandbox.ready", appId: APP_ID, route: ROUTE, nonce: NONCE };
    return awaitReply((id) => window.parent.postMessage({ ...hello, id }, "*", [channel.port2]));
  }

  // A shell of an earlier release, still open in this tab after an upgrade,
  // answers at the window instead of the port.
  window.addEventListener("message", (ev) => {
    if (ev.source !== window.parent || !ev.data || ev.data.type !== "reply" || ev.data.nonce !== NONCE) return;
    const mount = document.getElementById("view");
    if (mount) mount.textContent = "The interface was updated. Reload this browser tab.";
  });

  // Live theme sync + RPC replies from Trusted App Shell
  port.onmessage = (ev) => {
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "theme.sync" && msg.theme) {
      const root = document.documentElement;
      root.setAttribute("data-theme", msg.theme.mode || "auto");
      root.setAttribute("data-surface", msg.theme.surface || "neutral");
      root.setAttribute("data-accent-tone", msg.theme.tone || "");
      const acc = msg.theme.accent || "blue";
      if (acc.startsWith("#")) {
        root.removeAttribute("data-accent");
      } else {
        root.setAttribute("data-accent", acc);
      }
      if (msg.theme.palette) {
        root.style.setProperty("--primary-color-high", msg.theme.palette.high);
        root.style.setProperty("--primary-color-medium", msg.theme.palette.medium);
        root.style.setProperty("--primary-color-low", msg.theme.palette.low);
        root.style.setProperty("--on-primary-color", msg.theme.palette.on_primary);
      }
      return;
    }

    if (msg.type === "reply" && pending.has(msg.id)) {
      const { resolve } = pending.get(msg.id);
      pending.delete(msg.id);
      resolve(msg);
    }
  };

  // 1. Safe null-origin Storage & Cookie shims. The values live in the shell,
  // per app, for as long as the browser tab does: the shell hands them back
  // when the page is opened again (LuCI keeps the open tab of a page there).
  const storageProxies = {};
  function makeStorageProxy(kind) {
    const store = new Map();
    storageProxies[kind] = store;
    return {
      get length() { return store.size; },
      key(i) { return Array.from(store.keys())[i] ?? null; },
      getItem(k) { return store.has(String(k)) ? store.get(String(k)) : null; },
      setItem(k, v) {
        store.set(String(k), String(v));
        postBridge({ type: "storage.op", op: "set", store: kind, key: String(k), value: String(v) });
      },
      removeItem(k) {
        store.delete(String(k));
        postBridge({ type: "storage.op", op: "remove", store: kind, key: String(k) });
      },
      clear() {
        store.clear();
        postBridge({ type: "storage.op", op: "clear", store: kind });
      },
    };
  }

  // Resolved when the stored values are back. LuCI starts before that and
  // keeps all of its own (open tab, features of the device) under one key: a
  // request answered earlier would have it write that key from scratch.
  let storageIsBack;
  const storageBack = new Promise((resolve) => {
    storageIsBack = resolve;
  });

  function restoreStorage(saved) {
    if (!saved || typeof saved !== "object") return;
    for (const kind of Object.keys(storageProxies)) {
      const items = saved[kind];
      if (!items || typeof items !== "object") continue;
      for (const k of Object.keys(items)) {
        if (!storageProxies[kind].has(k)) storageProxies[kind].set(k, String(items[k]));
      }
    }
  }

  for (const prop of ["localStorage", "sessionStorage"]) {
    try {
      void window[prop];
    } catch (_) {
      Object.defineProperty(window, prop, {
        configurable: true,
        value: makeStorageProxy(prop === "localStorage" ? "local" : "session"),
      });
    }
  }

  // 1b. Links. A LuCI view links to other pages with `L.url()`
  // ("/cgi-bin/luci/admin/...") or relative to its own page, and to
  // documentation with target="_blank". Neither works inside the sandbox
  // frame: the first two would load a document that does not exist here, the
  // last needs a pop-up permission the frame does not have. The shell does
  // both on the view's behalf.
  const PAGE_HOST = "luci-rs.invalid";
  const PAGE_BASE = `https://${PAGE_HOST}/cgi-bin/luci/${ROUTE_PARTS.join("/")}`;
  function linkTarget(raw) {
    const href = String(raw == null ? "" : raw).trim();
    if (!href || href.startsWith("#")) return null;
    let url;
    try {
      url = new URL(href, PAGE_BASE);
    } catch (_) {
      return null;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.host === PAGE_HOST || url.host === window.location.host) {
      const m = /^\/cgi-bin\/luci(?:\/(.*))?$/.exec(url.pathname);
      // Anything else is a file of this server: the browser fetches it.
      if (!m) return null;
      return { route: (m[1] || "").replace(/\/+$/, "") };
    }
    return { external: url.href };
  }

  function followLink(target) {
    if (target.external) {
      port.postMessage({ type: "nav.external", url: target.external });
    } else {
      port.postMessage({ type: "nav.push", route: target.route });
    }
  }

  // Bubble phase on purpose: a link the view handles itself has already
  // cancelled the default action by the time the click arrives here.
  document.addEventListener("click", (ev) => {
    if (ev.defaultPrevented || ev.button !== 0) return;
    const a = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
    if (!a || a.hasAttribute("download")) return;
    const target = linkTarget(a.getAttribute("href"));
    if (!target) return;
    ev.preventDefault();
    followLink(target);
  });

  // `window.open()` cannot open anything from this frame either.
  window.open = function (url) {
    const target = linkTarget(url);
    if (target) followLink(target);
    return null;
  };

  try {
    void document.cookie;
  } catch (_) {
    const jar = new Map();
    Object.defineProperty(document, "cookie", {
      configurable: true,
      get() {
        return Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
      },
      set(val) {
        const pair = String(val).split(";")[0];
        const eq = pair.indexOf("=");
        if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
      },
    });
  }

  // 2. SuperFastHash matching OpenWrt `.lmo` catalog keys
  function sfhHash(str) {
    const bytes = new TextEncoder().encode(str.trim().replace(/\s+/g, " "));
    if (!bytes.length) return "00000000";
    let hash = bytes.length >>> 0;
    const rem = bytes.length & 3;
    const chunks = bytes.length >>> 2;
    let i = 0;
    for (let c = 0; c < chunks; c++) {
      const low = bytes[i] | (bytes[i + 1] << 8);
      const high = bytes[i + 2] | (bytes[i + 3] << 8);
      hash = (hash + low) >>> 0;
      const tmp = (((high << 11) ^ hash) >>> 0);
      hash = (((hash << 16) ^ tmp) >>> 0);
      hash = (hash + (hash >>> 11)) >>> 0;
      i += 4;
    }
    if (rem === 3) {
      const low = bytes[i] | (bytes[i + 1] << 8);
      const last = bytes[i + 2] > 127 ? bytes[i + 2] - 256 : bytes[i + 2];
      hash = (hash + low) >>> 0;
      hash = (hash ^ (hash << 16)) >>> 0;
      hash = (hash ^ ((last << 18) >>> 0)) >>> 0;
      hash = (hash + (hash >>> 11)) >>> 0;
    } else if (rem === 2) {
      const low = bytes[i] | (bytes[i + 1] << 8);
      hash = (hash + low) >>> 0;
      hash = (hash ^ (hash << 11)) >>> 0;
      hash = (hash + (hash >>> 17)) >>> 0;
    } else if (rem === 1) {
      const last = bytes[i] > 127 ? bytes[i] - 256 : bytes[i];
      hash = (hash + (last >>> 0)) >>> 0;
      hash = (hash ^ (hash << 10)) >>> 0;
      hash = (hash + (hash >>> 1)) >>> 0;
    }
    hash = (hash ^ (hash << 3)) >>> 0;
    hash = (hash + (hash >>> 5)) >>> 0;
    hash = (hash ^ (hash << 4)) >>> 0;
    hash = (hash + (hash >>> 17)) >>> 0;
    hash = (hash ^ (hash << 25)) >>> 0;
    hash = (hash + (hash >>> 6)) >>> 0;
    return hash.toString(16).padStart(8, "0");
  }

  function translate(key, ctx) {
    const k = ctx ? `${ctx}\x01${key}` : String(key);
    return i18nMap[sfhHash(k)] || String(key);
  }
  function translatePlural(n, singular, plural, ctx) {
    const base = Number(n) === 1 ? singular : plural;
    return translate(base, ctx);
  }

  // 3. Bridge adapter for JSON-RPC 2.0 `/ubus`, `/cgi-bin/cgi-{exec,upload,download}`
  function mapBrokerToJsonRpc(id, brokerReply) {
    if (brokerReply && brokerReply.ok) {
      // uhttpd answers a call without data with the status alone, and LuCI
      // relies on it: `fs.write()` takes a table for a malformed answer, the
      // Startup page takes it for a failure.
      const data = brokerReply.result;
      const none = data == null || (typeof data === "object" && !Array.isArray(data) && !Object.keys(data).length);
      return { jsonrpc: "2.0", id, result: none ? [0] : [0, data] };
    }
    // A ubus status code (4 = not found, 2 = invalid argument, ...) is the
    // result of the call; LuCI's rpc layer expects it as `[code]`.
    const ubusStatus =
      brokerReply && brokerReply.result && Number.isInteger(brokerReply.result.ubus_status)
        ? brokerReply.result.ubus_status
        : (/^ubus status (\d+)$/.exec((brokerReply && brokerReply.error) || "") || [])[1];
    if (ubusStatus !== undefined && Number(ubusStatus) > 0) {
      return { jsonrpc: "2.0", id, result: [Number(ubusStatus)] };
    }
    const st = (brokerReply && brokerReply.status) || 500;
    if (st === 401) {
      return { jsonrpc: "2.0", id, error: { code: -32002, message: "Access denied" } };
    }
    if (st === 403) {
      return { jsonrpc: "2.0", id, result: [6] }; // UBUS_STATUS_PERMISSION_DENIED
    }
    if (st === 404) {
      return { jsonrpc: "2.0", id, result: [4] }; // UBUS_STATUS_NOT_FOUND
    }
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32000, message: (brokerReply && brokerReply.error) || "RPC failed" },
    };
  }

  async function handleJsonRpcPayload(rawBody) {
    let parsed;
    try {
      parsed = typeof rawBody === "string" ? JSON.parse(rawBody) : rawBody;
    } catch (_) {
      return { status: 400, text: JSON.stringify({ error: { code: -32700, message: "Parse error" } }) };
    }

    const isBatch = Array.isArray(parsed);
    const items = isBatch ? parsed : [parsed];
    const batchCalls = [];
    const meta = [];

    for (const item of items) {
      const id = item && item.id !== undefined ? item.id : 1;
      const m = item && item.method;
      if (m === "list") {
        // `rpc.list()` probe used by luci.js probeRPCBaseURL
        meta.push({ kind: "list", id });
      } else if (m === "call" && Array.isArray(item.params) && item.params.length >= 3) {
        const obj = String(item.params[1] || "");
        const fn = String(item.params[2] || "");
        const paramsObj = (item.params[3] && typeof item.params[3] === "object") ? item.params[3] : {};
        meta.push({ kind: "call", id, batchIdx: batchCalls.length });
        batchCalls.push({ id, object: obj, method: fn, params: paramsObj });
      } else {
        meta.push({ kind: "invalid", id });
      }
    }

    let brokerResults = [];
    if (batchCalls.length === 1) {
      const c = batchCalls[0];
      const r = await postBridge({ type: "rpc.call", object: c.object, method: c.method, params: c.params });
      brokerResults = [r];
    } else if (batchCalls.length > 1) {
      const r = await postBridge({ type: "rpc.batch", calls: batchCalls });
      if (r && r.ok && Array.isArray(r.results)) {
        brokerResults = r.results;
      } else {
        brokerResults = batchCalls.map(() => ({ ok: false, status: (r && r.status) || 502, error: r && r.error }));
      }
    }

    const out = meta.map((m) => {
      if (m.kind === "list") return { jsonrpc: "2.0", id: m.id, result: {} };
      if (m.kind === "call") return mapBrokerToJsonRpc(m.id, brokerResults[m.batchIdx]);
      return { jsonrpc: "2.0", id: m.id, error: { code: -32600, message: "Invalid Request" } };
    });

    return {
      status: 200,
      contentType: "application/json; charset=utf-8",
      text: JSON.stringify(isBatch ? out : out[0]),
    };
  }

  // Splits a cgi-exec command line into arguments with the rules of cgi-io's
  // `parse_command()`: backslash escapes the next character, single and
  // double quotes group, unquoted whitespace separates. `fs.exec_direct()`
  // escapes whitespace inside arguments this way.
  function splitCommandLine(cmd) {
    const out = [];
    let cur = "";
    let has = false;
    let quote = null;
    for (let i = 0; i < cmd.length; i++) {
      const ch = cmd[i];
      if (ch === "\\" && i + 1 < cmd.length) {
        cur += cmd[++i];
        has = true;
      } else if (quote) {
        if (ch === quote) quote = null;
        else cur += ch;
      } else if (ch === "'" || ch === '"') {
        quote = ch;
        has = true;
      } else if (/\s/.test(ch)) {
        if (has) out.push(cur);
        cur = "";
        has = false;
      } else {
        cur += ch;
        has = true;
      }
    }
    if (has) out.push(cur);
    return out;
  }

  // One parameter of an `application/x-www-form-urlencoded` body. In its
  // Latin-1 mode `fs.exec_direct()` encodes the command with `escape()`,
  // which `URLSearchParams` (UTF-8 only) would garble.
  function formParam(body, name) {
    if (body instanceof FormData || body instanceof URLSearchParams) {
      return String(body.get(name) || "");
    }
    if (typeof body !== "string") return "";
    for (const pair of body.split("&")) {
      const eq = pair.indexOf("=");
      if ((eq < 0 ? pair : pair.slice(0, eq)) !== name) continue;
      const raw = (eq < 0 ? "" : pair.slice(eq + 1)).replace(/\+/g, " ");
      try {
        return decodeURIComponent(raw);
      } catch (_) {
        return unescape(raw);
      }
    }
    return "";
  }

  function bytesFromBase64(b64) {
    const bin = atob(String(b64));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // LuCI's dispatcher actions behind "Save & Apply" and "Reset"
  // (`ui.changes`): `admin/uci/{apply_rollback,apply_unchecked,confirm,revert}`.
  // Status codes follow the stock controller.
  const UCI_ACTION_RE = /\/admin\/uci\/(apply_rollback|apply_unchecked|confirm|revert)(?:\/|$)/;
  // LuCI's menu document (`ui.menu.load()`).
  const MENU_RE = /\/cgi-bin\/luci\/admin\/menu\/?$/;
  // `L.env.ubuspath`, and `L.url("admin/ubus")`, which rpc.js falls back to.
  const UBUS_RE = /^(?:\/cgi-bin\/luci\/admin)?\/ubus(?:\/|$)/;
  const CGI_RE = /\/cgi-bin\/(cgi-exec|cgi-upload|cgi-download)\/?$/;

  // The path of an address of this server, or null for any other address.
  // Requests are told apart by it: a query may hold any text.
  function ownPath(url) {
    try {
      const u = new URL(String(url || ""), window.location.href);
      const own = u.protocol === window.location.protocol && u.host === window.location.host;
      return own ? u.pathname : null;
    } catch (_) {
      return null;
    }
  }

  async function handleUciAction(action) {
    const plain = (status, text) => ({ status, contentType: "text/plain", text: text || "" });
    if (action === "confirm") {
      const res = await postBridge({ type: "uci.confirm" });
      return plain((res && res.status) || 503, "");
    }
    if (action === "revert") {
      const res = await postBridge({ type: "uci.revert" });
      return plain(res && res.ok ? 200 : (res && res.status) || 500, (res && res.error) || "OK");
    }
    const rollback = action === "apply_rollback";
    const res = await postBridge({ type: "uci.apply", rollback });
    if (!res || !res.ok) {
      return plain((res && res.status) || 500, (res && res.error) || "apply failed");
    }
    if (!res.applied) return plain(204, "");
    if (!rollback) return plain(204, "");
    return {
      status: 200,
      contentType: "application/json; charset=UTF-8",
      text: JSON.stringify({ token: "luci-rs" }),
    };
  }

  // A static LuCI resource (`L.resource(...)`). Views read some of them with
  // XHR, e.g. the SVG templates of the graphs.
  const isStaticPath = (path) => path.startsWith("/luci-static/");

  async function handleBridgeHttp(method, url, body) {
    await storageBack;
    const path = ownPath(url) || "";
    const uciAction = UCI_ACTION_RE.exec(path);
    if (uciAction) {
      return handleUciAction(uciAction[1]);
    }
    // `ui.menu.load()`: the menu tree of this session, from the shell.
    if (MENU_RE.test(path)) {
      const res = await postBridge({ type: "menu.get" });
      return {
        status: res && res.ok ? 200 : (res && res.status) || 502,
        contentType: "application/json; charset=UTF-8",
        text: JSON.stringify((res && res.menu) || {}),
      };
    }
    if (isStaticPath(path)) {
      if (String(method || "GET").toUpperCase() !== "GET") {
        return { status: 405, contentType: "text/plain", text: "" };
      }
      const res = await postBridge({ type: "static.get", path });
      return {
        status: (res && res.status) || 502,
        contentType: (res && res.contentType) || "text/plain",
        text: (res && res.text) || "",
      };
    }
    if (UBUS_RE.test(path)) {
      return handleJsonRpcPayload(body);
    }

    // `fs.exec_direct()`: the output of a command, as text or as a blob.
    const cgi = (CGI_RE.exec(path) || [])[1];
    if (cgi === "cgi-exec") {
      const parts = splitCommandLine(formParam(body, "command").trim());
      const res = await postBridge({ type: "cgi.exec", command: parts[0] || "", args: parts.slice(1) });
      if (!res.ok) {
        return {
          status: res.status || 500,
          contentType: "text/plain; charset=utf-8",
          text: String(res.error || ""),
        };
      }
      const out = res.result || {};
      const errText = formParam(body, "stderr") === "1" && out.stderr ? String(out.stderr) : "";
      if (out.stdout_b64) {
        // Output that is not valid UTF-8 comes as bytes only. A caller that
        // wants text gets them decoded leniently, like the output of any
        // other command, and not an empty string.
        const raw = bytesFromBase64(out.stdout_b64);
        const tail = new TextEncoder().encode(errText);
        const bytes = new Uint8Array(raw.length + tail.length);
        bytes.set(raw, 0);
        bytes.set(tail, raw.length);
        return { status: 200, contentType: "application/octet-stream", text: null, bytes };
      }
      return {
        status: 200,
        contentType: "text/plain; charset=utf-8",
        text: String(out.stdout || "") + errText,
        bytes: null,
      };
    }

    // `fs.read_direct()`: the content of a file for the page. (A download
    // into the browser is a form submission, see below.)
    if (cgi === "cgi-download") {
      const res = await postBridge({ type: "cgi.read", path: formParam(body, "path") });
      if (!res.ok) {
        return { status: res.status || 403, contentType: "text/plain", text: String(res.error || "") };
      }
      return {
        status: 200,
        contentType: "application/octet-stream",
        text: null,
        bytes: new Uint8Array(res.buffer instanceof ArrayBuffer ? res.buffer : new ArrayBuffer(0)),
      };
    }

    if (cgi === "cgi-upload" && body instanceof FormData) {
      const filename = String(body.get("filename") || body.get("path") || "");
      const chmod = String(body.get("chmod") || body.get("mode") || "");
      const file = body.get("filedata") || body.get("file");
      if (!filename || !(file instanceof Blob)) {
        return { status: 400, contentType: "application/json", text: JSON.stringify({ error: "missing filedata" }) };
      }
      const buf = await file.arrayBuffer();
      const res = await postBridge(
        { type: "cgi.upload", filename, chmod, buffer: buf },
        [buf]
      );
      return {
        status: res.ok ? 200 : (res.status || 500),
        contentType: "application/json; charset=utf-8",
        text: JSON.stringify(res.ok ? (res.result || {}) : { error: res.error || "upload failed" }),
      };
    }

    return null;
  }

  function isInterceptedUrl(url) {
    const path = ownPath(url);
    return (
      path !== null &&
      (UCI_ACTION_RE.test(path) ||
        MENU_RE.test(path) ||
        isStaticPath(path) ||
        UBUS_RE.test(path) ||
        CGI_RE.test(path))
    );
  }

  // The body of `fetch(new Request(...))` in the form an XHR would send it.
  function requestBody(request) {
    if (request.method === "GET" || request.method === "HEAD") return undefined;
    const type = request.headers.get("content-type") || "";
    const copy = request.clone();
    return /^multipart\/form-data\b/i.test(type) ? copy.formData() : copy.text();
  }

  // Intercept XMLHttpRequest (used by `luci.js` `Request.request` & `ui.uploadFile`)
  const OrigXHR = window.XMLHttpRequest;
  if (OrigXHR) {
    class SandboxedXHR extends OrigXHR {
      constructor() {
        super();
        this.__lrs = null;
      }
      open(method, url, asyncFlag = true, user, pass) {
        if (isInterceptedUrl(url)) {
          this.__lrs = {
            method: String(method || "GET").toUpperCase(),
            url: String(url),
            aborted: false,
            readyState: 1,
            status: 0,
            statusText: "",
            responseText: "",
            responseType: "",
            bytes: null,
            blob: null,
            contentType: "application/json",
            listeners: {},
          };
          return;
        }
        this.__lrs = null;
        return super.open(method, url, asyncFlag, user, pass);
      }
      setRequestHeader(k, v) {
        if (this.__lrs) return;
        return super.setRequestHeader(k, v);
      }
      overrideMimeType(m) {
        if (this.__lrs) return;
        return super.overrideMimeType(m);
      }
      getResponseHeader(name) {
        if (this.__lrs) {
          return String(name).toLowerCase() === "content-type" ? this.__lrs.contentType : null;
        }
        return super.getResponseHeader(name);
      }
      getAllResponseHeaders() {
        if (this.__lrs) return `content-type: ${this.__lrs.contentType}\r\n`;
        return super.getAllResponseHeaders();
      }
      get readyState() { return this.__lrs ? this.__lrs.readyState : super.readyState; }
      get status() { return this.__lrs ? this.__lrs.status : super.status; }
      get statusText() { return this.__lrs ? this.__lrs.statusText : super.statusText; }
      get responseText() { return this.__lrs ? this.__lrs.responseText : super.responseText; }
      get responseType() { return this.__lrs ? this.__lrs.responseType : super.responseType; }
      set responseType(v) {
        if (this.__lrs) this.__lrs.responseType = String(v || "");
        else super.responseType = v;
      }
      get response() {
        const st = this.__lrs;
        if (!st) return super.response;
        if (st.responseType === "" || st.responseType === "text") return st.responseText;
        if (st.readyState !== 4) return null;
        if (st.responseType === "json") {
          try {
            return JSON.parse(st.responseText);
          } catch (_) {
            return null;
          }
        }
        if (st.responseType === "document") {
          try {
            const mime = (st.contentType || "text/html").split(";")[0].trim();
            return new DOMParser().parseFromString(
              st.responseText,
              mime.includes("xml") ? "application/xml" : "text/html"
            );
          } catch (_) {
            return null;
          }
        }
        const bytes = st.bytes || new TextEncoder().encode(st.responseText);
        if (st.responseType === "arraybuffer") {
          return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        }
        if (!st.blob) st.blob = new Blob([bytes], { type: st.contentType });
        return st.blob;
      }
      get responseURL() { return this.__lrs ? this.__lrs.url : super.responseURL; }
      // `dispatchEvent` also runs the `on...` handler of the same name: the
      // object is a real XMLHttpRequest, so the handler is called once.
      abort() {
        if (this.__lrs) {
          const st = this.__lrs;
          const inFlight = st.sent && st.readyState !== 4;
          st.aborted = true;
          if (inFlight) {
            st.readyState = 4;
            this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ProgressEvent("abort"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          }
          st.readyState = 0;
          return;
        }
        return super.abort();
      }
      send(body) {
        if (!this.__lrs) return super.send(body);
        const st = this.__lrs;
        st.sent = true;
        st.aborted = false;
        handleBridgeHttp(st.method, st.url, body)
          .then((res) => {
            if (st.aborted) return;
            if (!res) throw new Error("no response");
            st.status = res.status;
            st.statusText = res.status === 200 ? "OK" : "Error";
            st.contentType = res.contentType || "application/json";
            st.bytes = res.bytes || null;
            const wantBinary = st.responseType === "blob" || st.responseType === "arraybuffer";
            st.responseText =
              res.text != null
                ? res.text
                : !wantBinary && res.bytes
                  ? new TextDecoder().decode(res.bytes)
                  : "";
            st.readyState = 4;
            this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ProgressEvent("load"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          })
          .catch(() => {
            if (st.aborted) return;
            st.status = 0;
            st.responseText = "";
            st.readyState = 4;
            this.dispatchEvent(new Event("readystatechange"));
            this.dispatchEvent(new ProgressEvent("error"));
            this.dispatchEvent(new ProgressEvent("loadend"));
          });
      }
    }
    window.XMLHttpRequest = SandboxedXHR;
  }

  // Intercept `fetch` for `/ubus`, `/luci-static/`, and `/cgi-bin/cgi-*`
  const origFetch = typeof window.fetch === "function" ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = async function (input, init) {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.href
            : (input && input.url) || "";
      if (isInterceptedUrl(url)) {
        const reqMethod =
          (init && init.method) ||
          (input && typeof input === "object" && input.method) ||
          "GET";
        let body = init && init.body;
        if (body == null && input instanceof Request) body = await requestBody(input);
        const res = await handleBridgeHttp(reqMethod, url, body);
        if (res) {
          // A response with one of these codes may not carry a body.
          const bodyless = [204, 205, 304].includes(res.status);
          return new Response(bodyless ? null : res.bytes || res.text || "", {
            status: res.status,
            headers: { "Content-Type": res.contentType || "application/json" },
          });
        }
      }
      return origFetch(input, init);
    };
  }

  // Intercept `<form action=".../cgi-download">` (luci-app-tcpdump, adblock, filemanager)
  function maybeInterceptDownloadForm(form) {
    const action = form.getAttribute("action") || "";
    if (!action.includes("cgi-download")) return false;
    const fd = new FormData(form);
    const path = String(fd.get("path") || "");
    const filename = String(fd.get("filename") || "");
    if (!path) return false;
    postBridge({ type: "cgi.download", path, filename });
    return true;
  }
  // `<form action=".../cgi-backup">`: "Generate archive" of System > Backup.
  function maybeInterceptBackupForm(form) {
    const action = form.getAttribute("action") || "";
    if (!/\/cgi-backup(?:$|[?#])/.test(action)) return false;
    postBridge({ type: "cgi.backup" });
    return true;
  }
  const interceptForm = (form) => maybeInterceptDownloadForm(form) || maybeInterceptBackupForm(form);
  const origFormSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function () {
    if (interceptForm(this)) return;
    return origFormSubmit.call(this);
  };
  document.addEventListener(
    "submit",
    (e) => {
      if (e.target instanceof HTMLFormElement && interceptForm(e.target)) {
        e.preventDefault();
      }
    },
    true
  );

  // 4. Zero-eval module loader (`__luci_rs_define`) compatible with BOTH real `luci.js` AND fallback
  const moduleInstances = new Map();
  const loadingScripts = new Map();
  const definedFactories = new Map();
  let luciClasses = null;

  function normKey(spec) {
    return String(spec).replace(/\.js$/, "").replace(/\./g, "/");
  }
  function depToModPath(spec) {
    return `${normKey(spec)}.js`;
  }

  window.__luci_rs_define = function (moduleId, deps, factory) {
    const key = normKey(moduleId);
    definedFactories.set(key, { deps: deps || [], factory });
  };

  function instantiateFactory(key, from) {
    if (moduleInstances.has(key)) return Promise.resolve(moduleInstances.get(key));
    const def = definedFactories.get(key);
    if (!def) return Promise.reject(new Error(`Module '${key}' not defined`));

    const chain = from.concat([key]);
    return Promise.all(def.deps.map((d) => loadLuciClass(d, chain))).then((resolvedDeps) => {
      if (moduleInstances.has(key)) return moduleInstances.get(key);
      const exported = def.factory.apply(def.factory, [window, document, window.L].concat(resolvedDeps));
      let instance = exported;
      if (window.L && window.L.Class && typeof window.L.Class.isSubclass === "function" && window.L.Class.isSubclass(exported)) {
        instance = new exported();
      }
      moduleInstances.set(key, instance);
      if (luciClasses) {
        luciClasses[key] = instance;
        luciClasses[key.replace(/\//g, ".")] = instance;
      }
      // Mirror `luci.js` prototype attachment (e.g. `L.ui`, `L.rpc`, `L.uci`, `L.form`)
      if (window.L && !key.startsWith("view/")) {
        const parts = key.split("/");
        let ptr = Object.getPrototypeOf(window.L) || window.L;
        for (let i = 0; i < parts.length - 1 && ptr; i++) ptr = ptr[parts[i]];
        if (ptr) ptr[parts[parts.length - 1]] = instance;
      }
      return instance;
    });
  }

  function loadLuciClass(spec, from = []) {
    const key = normKey(spec);
    if (moduleInstances.has(key)) return Promise.resolve(moduleInstances.get(key));
    if (from.includes(key)) {
      return Promise.reject(new Error(`Circular dependency: ${key}`));
    }
    if (loadingScripts.has(key)) return loadingScripts.get(key);
    if (definedFactories.has(key)) {
      const p = instantiateFactory(key, from);
      loadingScripts.set(key, p);
      return p;
    }

    const p = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = `/sandbox/mod/${depToModPath(spec)}`;
      script.async = true;
      script.onload = () => {
        if (definedFactories.has(key)) {
          instantiateFactory(key, from).then(resolve, reject);
        } else if (moduleInstances.has(key)) {
          resolve(moduleInstances.get(key));
        } else {
          reject(new Error(`Module '${spec}' did not call __luci_rs_define`));
        }
      };
      script.onerror = () => reject(new Error(`Failed to load /sandbox/mod/${depToModPath(spec)}`));
      document.head.appendChild(script);
    });
    loadingScripts.set(key, p);
    return p;
  }

  // Fallback `window.L` when `luci-base` (`luci.js`) is not installed on disk
  function installFallbackRuntime(env) {
    if (!String.prototype.format) {
      String.prototype.format = function (...args) {
        let idx = 0;
        return this.replace(/%([sdif%])/g, (_, t) => {
          if (t === "%") return "%";
          const v = args[idx++];
          return v === undefined || v === null ? "" : String(v);
        });
      };
    }
    const BaseClass = {
      isSubclass(c) { return Boolean(c && c.__lrs_class); },
      extend(props) {
        const Sub = function (...args) {
          if (typeof this.__init__ === "function") this.__init__(...args);
        };
        Sub.__lrs_class = true;
        Sub.prototype = Object.create(this.prototype || BaseClass);
        Object.assign(Sub.prototype, props);
        Sub.extend = BaseClass.extend;
        return Sub;
      },
      super(key, args) {
        const proto = Object.getPrototypeOf(Object.getPrototypeOf(this));
        return proto && typeof proto[key] === "function" ? proto[key].apply(this, args || []) : undefined;
      },
    };

    function E(tag, attrs, children) {
      if (Array.isArray(attrs) || typeof attrs === "string" || attrs instanceof Node) {
        children = attrs;
        attrs = null;
      }
      const el = document.createElement(tag);
      if (attrs && typeof attrs === "object") {
        for (const [k, v] of Object.entries(attrs)) {
          if (v === null || v === undefined) continue;
          if (k === "style" && typeof v === "string") el.setAttribute("style", v);
          else if (k.startsWith("on") || typeof v === "function") el.addEventListener(k.replace(/^on/, ""), v);
          else el.setAttribute(k, String(v));
        }
      }
      const append = (c) => {
        if (c === null || c === undefined || c === false) return;
        if (Array.isArray(c)) c.forEach(append);
        else if (c instanceof Node) el.appendChild(c);
        else el.appendChild(document.createTextNode(String(c)));
      };
      append(children);
      return el;
    }

    const rpcFallback = {
      declare(options) {
        const expected = Array.isArray(options.params) ? options.params : [];
        return async function (...args) {
          const payload = {};
          for (let i = 0; i < expected.length; i++) {
            if (args[i] !== undefined) payload[expected[i]] = args[i];
          }
          const res = await postBridge({ type: "rpc.call", object: options.object, method: options.method, params: payload });
          if (!res.ok) throw new Error(res.error || "RPC error");
          let data = res.result;
          if (options.expect) {
            const keys = Object.keys(options.expect);
            if (keys.length === 1 && keys[0] !== "" && data && typeof data === "object" && keys[0] in data) {
              data = data[keys[0]];
            }
          }
          return typeof options.filter === "function" ? options.filter(data, args) : data;
        };
      },
      list() { return Promise.resolve({}); },
      setBaseURL() {},
      setSessionID() {},
      getSessionID() { return "__luci_rs_sandbox__"; },
    };

    const viewFallback = BaseClass.extend({
      load() { return Promise.resolve(); },
      render() { return E("div", {}); },
    });

    window._ = translate;
    window.N_ = translatePlural;
    window.E = E;
    window.L = {
      env,
      Class: BaseClass,
      tr: translate,
      rpc: rpcFallback,
      view: viewFallback,
      dom: { create: E, content(node, ch) { node.textContent = ""; if (ch instanceof Node) node.appendChild(ch); } },
      require: loadLuciClass,
      resolveDefault(p, def) { return Promise.resolve(p).catch(() => def); },
      isObject(v) { return v != null && typeof v === "object"; },
      toArray(v) { return v == null ? [] : Array.isArray(v) ? v : typeof v === "object" ? [v] : String(v).trim().split(/\s+/).filter(Boolean); },
      sortedKeys(o) { return o && typeof o === "object" ? Object.keys(o).sort() : []; },
      bind(fn, self, ...a) { return fn.bind(self, ...a); },
      url(...p) { return `#/${p.filter(Boolean).join("/")}`; },
      resource(...p) { return `/luci-static/resources/${p.filter(Boolean).join("/")}`; },
      media(...p) { return `/assets/themes/${p.filter(Boolean).join("/")}`; },
      hasViewPermission() { return true; },
      hasSystemFeature() { return false; },
      error(t, m) { throw new Error(`${t}: ${m}`); },
      raise(t, m) { throw new Error(`${t}: ${m}`); },
    };

    moduleInstances.set("baseclass", BaseClass);
    moduleInstances.set("dom", window.L.dom);
    moduleInstances.set("view", viewFallback);
    moduleInstances.set("rpc", rpcFallback);
  }

  function wireRealLuciRuntime(env) {
    if (!String.prototype.format) {
      String.prototype.format = function (...args) {
        let idx = 0;
        return this.replace(/%([sdifx%])/g, (_, t) => {
          if (t === "%") return "%";
          const v = args[idx++];
          if (t === "x") return Number(v || 0).toString(16);
          return v === undefined || v === null ? "" : String(v);
        });
      };
    }
    // Access `luci.js`'s internal `classes` registry (`baseclass`, `dom`, `poll`, `request`, `session`, `view`).
    luciClasses = window.LuCI.__luci_rs_classes || null;
    if (luciClasses) {
      for (const [k, v] of Object.entries(luciClasses)) {
        if (v != null) moduleInstances.set(normKey(k), v);
      }
    }

    // Override `LuCI.prototype.require` BEFORE `new LuCI(env)` so ZERO `eval()` is ever invoked!
    window.LuCI.prototype.require = function (name, from = []) {
      return loadLuciClass(name, from);
    };

    // Instantiate official OpenWrt `LuCI` runtime
    const L = new window.LuCI(env);
    window.L = L;
    window._ = translate;
    window.N_ = translatePlural;
    if (L.dom && typeof L.dom.create === "function") {
      window.E = L.dom.create.bind(L.dom);
    }

    // Seed built-in classes that `luci.js` keeps internal into our zero-eval registry
    if (!moduleInstances.has("baseclass")) moduleInstances.set("baseclass", L.Class);
    if (!moduleInstances.has("dom")) moduleInstances.set("dom", L.dom);
    if (!moduleInstances.has("view")) moduleInstances.set("view", L.view);
    if (!moduleInstances.has("poll")) moduleInstances.set("poll", L.Poll);
    if (!moduleInstances.has("request")) moduleInstances.set("request", L.Request);

    // `LuCI.__init__` awaits `DOMContentLoaded` before running `setupDOM()` -> `luci-loaded`.
    // Since `boot()` runs on/after `DOMContentLoaded`, fire a synthetic event if already loaded.
    if (document.readyState !== "loading") {
      document.dispatchEvent(new Event("DOMContentLoaded"));
    }
  }

  function scheduleSettingHighlight(mount, rawTerm) {
    const term = String(rawTerm || "").trim().toLowerCase();
    if (!term || term.length < 2) return;

    const tryHighlight = () => {
      const candidates = mount.querySelectorAll(
        ".cbi-value, .cbi-section > h3, .cbi-section > legend, .tr:not(.table-titles)"
      );
      let matchEl = null;
      for (const node of candidates) {
        const txt = (node.textContent || "").toLowerCase();
        if (txt.includes(term)) {
          matchEl = node;
          break;
        }
      }
      if (!matchEl) return false;

      // If the matched setting lives inside an inactive LuCI tab, activate that tab first!
      const tabContainer = matchEl.closest("[data-tab]");
      if (tabContainer && tabContainer.getAttribute("data-tab-active") !== "true") {
        const tabName = tabContainer.getAttribute("data-tab");
        const tabLink = mount.querySelector(`.cbi-tabmenu > li[data-tab="${CSS.escape(tabName)}"] > a`);
        if (tabLink) tabLink.click();
      }

      matchEl.classList.remove("luci-rs-search-hit");
      void matchEl.offsetWidth;
      matchEl.classList.add("luci-rs-search-hit");
      matchEl.scrollIntoView({ behavior: "smooth", block: "center" });
      return true;
    };

    if (tryHighlight()) return;
    let done = false;
    const obs = new MutationObserver(() => {
      if (!done && tryHighlight()) {
        done = true;
        obs.disconnect();
      }
    });
    obs.observe(mount, { childList: true, subtree: true });
    setTimeout(() => {
      if (!done) {
        tryHighlight();
        obs.disconnect();
      }
    }, 3000);
  }

  // ---- long values in table cells ----
  // A table column is never narrower than its longest unbreakable piece of
  // text, so one IPv6 address or path pushes a table out of its card where
  // stock LuCI, with a wider page, shows it whole. The theme lets a marked
  // cell break such a value (down to a least width). Only a cell that holds
  // one is marked: a short value (a MAC address, "none") is never broken.
  const LONG_VALUE = /\S{28,}/;
  const CELL_SELECTOR = ".td, td";
  const CELL_CONTROLS = 'select, textarea, input:not([type="hidden"]), .cbi-dropdown';

  function markLongCell(cell) {
    const text = cell.textContent || "";
    // The text of a form control is not laid out as text of the cell.
    const long = text.length >= 28 && LONG_VALUE.test(text) && !cell.querySelector(CELL_CONTROLS);
    if (long !== cell.hasAttribute("data-luci-rs-long")) cell.toggleAttribute("data-luci-rs-long", long);
  }

  // ---- lease lists ----
  // On a phone the theme shows a DHCP lease in two lines, so it has to know
  // which cell holds what. Only the name of its column tells, in the language
  // of the page. LuCI reads that name off the table head: in capitals, as the
  // theme draws them, when the table is filled again on a wide screen.
  const LEASE_TABLES = ".leases, .leases6, .kea-active-leases";
  const LEASE_COLUMNS = [
    ["Hostname", "host"],
    ["Host", "host"],
    ["Interface", "interface"],
    ["IPv4 address", "ipv4"],
    ["IPv6 addresses", "ipv6"],
    ["MAC address", "mac"],
    ["Remaining time", "time"],
    ["Lease time remaining", "time"],
  ];
  const columnKey = (name) => name.trim().toUpperCase();
  const leaseColumns = new Map();

  function markLeaseCell(cell) {
    const title = cell.getAttribute("data-title");
    const field = title && cell.closest(LEASE_TABLES) ? leaseColumns.get(columnKey(title)) : undefined;
    if (field) cell.setAttribute("data-luci-rs-lease", field);
  }

  function markCell(cell) {
    markLongCell(cell);
    markLeaseCell(cell);
  }

  // Called once the catalog of the language is there.
  function watchCells(root) {
    if (!root || typeof MutationObserver !== "function") return;
    for (const [name, field] of LEASE_COLUMNS) {
      leaseColumns.set(columnKey(name), field);
      leaseColumns.set(columnKey(translate(name)), field);
    }
    try {
      for (const cell of root.querySelectorAll(CELL_SELECTOR)) markCell(cell);
      // The marks are attributes, and attributes are not observed: no loop.
      new MutationObserver((records) => {
        try {
          const cells = new Set();
          for (const record of records) {
            const target = record.target.nodeType === 1 ? record.target : record.target.parentElement;
            const own = target && target.closest(CELL_SELECTOR);
            if (own) cells.add(own);
            // Only what was added is searched, never the whole table again.
            for (const node of record.addedNodes) {
              if (node.nodeType !== 1) continue;
              if (node.matches(CELL_SELECTOR)) cells.add(node);
              for (const cell of node.querySelectorAll(CELL_SELECTOR)) cells.add(cell);
            }
          }
          for (const cell of cells) if (cell.isConnected) markCell(cell);
        } catch (_err) {
          /* a layout aid: never in the way of the page */
        }
      }).observe(root, { childList: true, subtree: true, characterData: true });
    } catch (_err) {
      /* as above */
    }
  }

  async function renderSingleView(mount, viewPath) {
    const mod = await loadLuciClass(`view/${viewPath}`);
    if (HIGHLIGHT) scheduleSettingHighlight(mount, HIGHLIGHT);
    // Real OpenWrt `View.__init__()` already runs `load() -> render() -> addFooter()` into `#view`.
    if (window.L && typeof window.LuCI === "function" && mod && typeof mod.addFooter === "function") {
      return;
    }
    if (mod && typeof mod.render === "function") {
      const data = typeof mod.load === "function" ? await mod.load() : undefined;
      const rendered = await mod.render(data);
      mount.textContent = "";
      if (rendered instanceof Node) mount.appendChild(rendered);
      else if (typeof rendered === "string") mount.textContent = rendered;
    } else if (typeof mod === "function") {
      const inst = new mod();
      const data = typeof inst.load === "function" ? await inst.load() : undefined;
      const rendered = typeof inst.render === "function" ? await inst.render(data) : null;
      mount.textContent = "";
      if (rendered instanceof Node) mount.appendChild(rendered);
    }
  }

  // Helpers that LuCI's status overview page provides to its cards as
  // globals (`view/status/include/*.js` call them unqualified).
  // System > System offers the designs of stock LuCI, which do not change
  // this interface. Say so there, and lead to the setting that does. The form
  // draws its fields anew after every "Save".
  function explainDesignField(root) {
    const explain = () => {
      const field = root.querySelector('.cbi-value[data-name="_mediaurlbase"] > .cbi-value-field');
      if (!field || field.querySelector(".luci-rs-design-note")) return;
      const open = document.createElement("button");
      open.type = "button";
      open.className = "btn cbi-button";
      open.textContent = translate("Appearance of luci-rs…");
      open.addEventListener("click", () => port.postMessage({ type: "theme.open" }));
      const note = document.createElement("div");
      note.className = "cbi-value-description luci-rs-design-note";
      note.append(translate("Only for the classic LuCI interface."), " ", open);
      field.appendChild(note);
    };
    explain();
    new MutationObserver(explain).observe(root, { childList: true, subtree: true });
  }

  function installStatusHelpers() {
    const E = window.E;
    const pairs = (args, from) =>
      window.L.itemlist(E("span"), Array.prototype.slice.call(args, from));

    window.progressbar = function (selector, value, max, asBytes) {
      const bar = document.querySelector(selector);
      if (!bar || !bar.firstElementChild) return;
      const cur = parseInt(value, 10) || 0;
      const top = parseInt(max, 10) || 100;
      const pct = Math.floor((100 * cur) / top);
      const show = (n) => (asBytes ? String.format("%1024.2mB", n) : n);
      bar.firstElementChild.style.width = `${pct}%`;
      bar.setAttribute("title", "%s / %s (%d%%)".format(show(value), show(max), pct));
    };
    window.renderBox = function (title, active, children) {
      return E("div", { class: "ifacebox" }, [
        E("div", { class: "ifacebox-head center" + (active ? " active" : "") }, E("strong", {}, title)),
        E("div", { class: "ifacebox-body left" }, [pairs(arguments, 3)].concat(children || [])),
      ]);
    };
    window.renderBadge = function (icon, title) {
      return E("span", { class: "ifacebadge" }, [
        E("img", { src: icon, title: title || "" }),
        pairs(arguments, 2),
      ]);
    };
  }

  async function boot() {
    const env = {
      scriptname: "/cgi-bin/luci",
      base_url: "/sandbox/mod",
      resource: "/luci-static/resources",
      media: "/assets/themes",
      cgi_base: "/cgi-bin",
      ubuspath: "/ubus",
      documentroot: "/www",
      lang: LANG,
      pollinterval: 5,
      rpctimeout: 20,
      // Timing of "Save & Apply" (defaults of LuCI's `luci.apply` section).
      apply_rollback: 90,
      apply_holdoff: 4,
      apply_timeout: 5,
      apply_display: 1.5,
      dispatchpath: ROUTE_PARTS.slice(),
      requestpath: ROUTE_PARTS.concat(ARGS),
      sessionid: "__luci_rs_sandbox__",
      token: "__luci_rs_sandbox__",
      nodespec: { satisfied: true, readonly: false },
    };

    // Instantiate `window.L` synchronously BEFORE any `await` so `cbi.js`'s own
    // `DOMContentLoaded` listener sees a live `window.L` with zero ReferenceError.
    if (typeof window.LuCI === "function") {
      wireRealLuciRuntime(env);
    } else {
      installFallbackRuntime(env);
    }

    const ready = await openChannel();
    if (ready && ready.i18n) i18nMap = ready.i18n;
    if (ready) restoreStorage(ready.storage);
    storageIsBack();

    if (typeof window.LuCI === "function" && window.L && !window.L.loaded) {
      await new Promise((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve();
        };
        document.addEventListener("luci-loaded", finish, { once: true });
        setTimeout(finish, 5000);
      });
    }

    const mount = document.getElementById("view");
    watchCells(document.body);
    if (!VIEW_PATH) {
      mount.textContent = `App '${APP_ID}' mounted (${ROUTE}).`;
      return;
    }

    try {
      if (VIEW_PATH === "status/index" && typeof window.LuCI === "function") {
        installStatusHelpers();
      }
      if (VIEW_PATH === "system/system") explainDesignField(mount);
      await renderSingleView(mount, VIEW_PATH);
    } catch (err) {
      mount.textContent = "";
      mount.appendChild(
        window.E("div", { class: "alert-message error" }, [
          window.E("strong", {}, `Failed to load view/${VIEW_PATH}: `),
          String(err && err.message ? err.message : err),
        ])
      );
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot, { once: true });
  } else {
    boot();
  }
})();
