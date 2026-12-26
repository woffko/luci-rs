/* luci-rs Sandbox Bootstrap Shim (runs inside `null`-origin iframe with NO `unsafe-eval`).
 *
 * Responsibilities:
 * 1. Polyfills localStorage / sessionStorage / document.cookie safely in `null`-origin.
 * 2. Implements `__luci_rs_define` + script-tag module loader (`/sandbox/mod/...`).
 * 3. Provides `window.L` runtime with dummy `L.env.sessionid` (real rpcd sid never enters browser).
 * 4. Routes RPC, cgi-exec, cgi-download (`<form>` + `fetch` + `XHR`) through postMessage bridge.
 * 5. Applies live `theme.sync` tokens from Trusted App Shell. */

(() => {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const body = document.body;
  const APP_ID = body.dataset.app || "luci-base";
  const ROUTE = params.get("route") || body.dataset.route || "";
  const VIEW_PATH = params.get("view") || body.dataset.view || "";
  const NONCE = params.get("nonce") || body.dataset.nonce || "";
  const LANG = params.get("lang") || "en";

  let seq = 1;
  const pending = new Map();
  let i18nMap = {};

  function postBridge(payload) {
    return new Promise((resolve, reject) => {
      const id = seq++;
      pending.set(id, { resolve, reject });
      window.parent.postMessage({ ...payload, id, nonce: NONCE }, "*");
    });
  }

  // Receive replies and live theme updates from Trusted App Shell
  window.addEventListener("message", (ev) => {
    if (ev.source !== window.parent) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || msg.nonce !== NONCE) return;

    if (msg.type === "theme.sync" && msg.theme) {
      const root = document.documentElement;
      root.setAttribute("data-theme", msg.theme.mode || "auto");
      root.setAttribute("data-surface", msg.theme.surface || "neutral");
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
  });

  // 1. Safe in-memory Storage shim for `null`-origin sandbox (synced to Shell per-app namespace)
  function makeStorageProxy() {
    const store = new Map();
    return {
      get length() { return store.size; },
      key(i) { return Array.from(store.keys())[i] ?? null; },
      getItem(k) { return store.has(String(k)) ? store.get(String(k)) : null; },
      setItem(k, v) {
        store.set(String(k), String(v));
        postBridge({ type: "storage.op", op: "set", key: String(k), value: String(v) });
      },
      removeItem(k) {
        store.delete(String(k));
        postBridge({ type: "storage.op", op: "remove", key: String(k) });
      },
      clear() {
        store.clear();
        postBridge({ type: "storage.op", op: "clear" });
      },
    };
  }

  for (const prop of ["localStorage", "sessionStorage"]) {
    try {
      void window[prop];
    } catch (_) {
      Object.defineProperty(window, prop, {
        configurable: true,
        value: makeStorageProxy(),
      });
    }
  }

  // Safe local cookie jar fallback in `null`-origin (e.g. luci-app-olsr-viz)
  try {
    void document.cookie;
  } catch (_) {
    const jar = new Map();
    Object.defineProperty(document, "cookie", {
      configurable: true,
      get() {
        return Array.from(jar.entries())
          .map(([k, v]) => `${k}=${v}`)
          .join("; ");
      },
      set(val) {
        const pair = String(val).split(";")[0];
        const eq = pair.indexOf("=");
        if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
      },
    });
  }

  // 2. SuperFastHash compatible with OpenWrt `.lmo` catalog keys for `L.tr` / `_()`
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

  function translate(key) {
    const h = sfhHash(String(key));
    return i18nMap[h] || String(key);
  }

  // 3. Intercept `<form action=".../cgi-download">` (luci-app-tcpdump, adblock, filemanager)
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

  const origFormSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function () {
    if (maybeInterceptDownloadForm(this)) return;
    return origFormSubmit.call(this);
  };
  document.addEventListener(
    "submit",
    (e) => {
      if (e.target instanceof HTMLFormElement && maybeInterceptDownloadForm(e.target)) {
        e.preventDefault();
      }
    },
    true
  );

  // 3b. Intercept `fetch` calls to `/cgi-bin/cgi-exec` and `/cgi-bin/cgi-download`
  const origFetch = typeof window.fetch === "function" ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = async function (input, init) {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (url.includes("/cgi-bin/cgi-download")) {
        const body = init && init.body;
        let path = "";
        let filename = "";
        if (body instanceof FormData) {
          path = String(body.get("path") || "");
          filename = String(body.get("filename") || "");
        } else if (body instanceof URLSearchParams) {
          path = body.get("path") || "";
          filename = body.get("filename") || "";
        }
        if (path) {
          await postBridge({ type: "cgi.download", path, filename });
          return new Response("", { status: 200 });
        }
      }
      if (url.includes("/cgi-bin/cgi-exec")) {
        const body = init && init.body;
        let command = "";
        let args = [];
        if (body instanceof FormData || body instanceof URLSearchParams) {
          const cmd = String(body.get("command") || "").trim();
          const parts = cmd.split(/\s+/).filter(Boolean);
          command = parts[0] || "";
          args = parts.slice(1);
        }
        if (command) {
          const res = await postBridge({ type: "cgi.exec", command, args });
          const text = res.ok && res.result ? String(res.result.stdout || "") : String(res.error || "");
          return new Response(text, { status: res.ok ? 200 : (res.status || 500) });
        }
      }
      return origFetch(input, init);
    };
  }

  // 4. Built-in transport RPC & core module registry (`__luci_rs_define` without eval!)
  const moduleRegistry = new Map();
  const loadingPromises = new Map();
  const definedPromises = new Map();

  async function rpcCall(object, method, paramsObj) {
    const res = await postBridge({
      type: "rpc.call",
      object,
      method,
      params: paramsObj || {},
    });
    if (!res.ok) {
      const err = new Error(res.error || `RPC ${object}.${method} failed (${res.status})`);
      err.code = res.status;
      throw err;
    }
    return res.result;
  }

  const rpcModule = {
    declare(options) {
      const expected = Array.isArray(options.params) ? options.params : [];
      return async function (...args) {
        const payload = {};
        for (let i = 0; i < expected.length; i++) {
          if (args[i] !== undefined) payload[expected[i]] = args[i];
        }
        let data = await rpcCall(options.object, options.method, payload);
        if (options.expect) {
          const keys = Object.keys(options.expect);
          if (keys.length === 1 && data && typeof data === "object" && keys[0] in data) {
            data = data[keys[0]];
          }
        }
        return typeof options.filter === "function" ? options.filter(data, args) : data;
      };
    },
    list() {
      return rpcCall("luci", "list", {});
    },
    setBaseURL() {},
    setSessionID() {},
    getSessionID() { return "__luci_rs_sandbox__"; },
  };

  // Minimal Class & DOM helpers for standalone / fallback operation
  const BaseClass = {
    extend(props) {
      const Sub = function (...args) {
        if (typeof this.__init__ === "function") this.__init__(...args);
      };
      Sub.prototype = Object.create(this.prototype || BaseClass);
      Object.assign(Sub.prototype, props);
      Sub.extend = BaseClass.extend;
      return Sub;
    },
    super(key, args) {
      const proto = Object.getPrototypeOf(Object.getPrototypeOf(this));
      if (proto && typeof proto[key] === "function") {
        return proto[key].apply(this, args || []);
      }
      return undefined;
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
        else if (k.startsWith("on") || typeof v === "function") {
          el.addEventListener(k.replace(/^on/, ""), v);
        } else {
          el.setAttribute(k, String(v));
        }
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

  // Register guaranteed sandbox-safe RPC module (always supersedes upstream rpc.js!)
  moduleRegistry.set("rpc", rpcModule);

  function depToModPath(dep) {
    const norm = dep.replace(/\./g, "/");
    return norm.endsWith(".js") ? norm : `${norm}.js`;
  }

  window.__luci_rs_define = function (moduleId, deps, factory) {
    const key = moduleId.replace(/\.js$/, "");
    const p = Promise.all((deps || []).map((d) => loadModule(d))).then((resolved) => {
      const exported = factory.apply(null, resolved);
      moduleRegistry.set(key, exported);
      return exported;
    });
    definedPromises.set(key, p);
    return p;
  };

  function loadModule(spec) {
    const key = spec.replace(/\./g, "/").replace(/\.js$/, "");
    if (moduleRegistry.has(key)) return Promise.resolve(moduleRegistry.get(key));
    if (definedPromises.has(key)) return definedPromises.get(key);
    if (loadingPromises.has(key)) return loadingPromises.get(key);

    const p = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = `/sandbox/mod/${depToModPath(spec)}`;
      script.async = true;
      script.onload = () => {
        const def = definedPromises.get(key);
        if (def) def.then(resolve, reject);
        else if (moduleRegistry.has(key)) resolve(moduleRegistry.get(key));
        else reject(new Error(`Module '${spec}' did not call __luci_rs_define`));
      };
      script.onerror = () => reject(new Error(`Failed to load module '${spec}'`));
      document.head.appendChild(script);
    });
    loadingPromises.set(key, p);
    return p;
  }

  // Public `window.L` compatibility façade
  window._ = translate;
  window.E = E;
  window.L = {
    env: {
      cgi_base: "/cgi-bin",
      resource: "/luci-static/resources",
      media: "/assets/themes",
      lang: LANG,
      dispatchpath: ROUTE.split("/").filter(Boolean),
      sessionid: "__luci_rs_sandbox__",
      token: "__luci_rs_sandbox__",
    },
    Class: BaseClass,
    tr: translate,
    rpc: rpcModule,
    require: loadModule,
    resolveDefault(promise, defVal) {
      return Promise.resolve(promise).catch(() => defVal);
    },
    url(...parts) {
      const route = parts.filter(Boolean).join("/");
      return `#/${route}`;
    },
    hasViewPermission() {
      return true;
    },
    error(type, msg) {
      const err = new Error(`${type}: ${msg}`);
      err.name = type;
      return err;
    },
  };

  // Boot the requested view once Shell confirms ready
  async function boot() {
    const ready = await postBridge({ type: "sandbox.ready", appId: APP_ID, route: ROUTE });
    if (ready && ready.i18n) i18nMap = ready.i18n;

    const mount = document.getElementById("view");
    if (!VIEW_PATH) {
      mount.textContent = `App '${APP_ID}' mounted (${ROUTE}).`;
      return;
    }
    try {
      const mod = await loadModule(`view/${VIEW_PATH}`);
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
    } catch (err) {
      mount.textContent = "";
      mount.appendChild(
        E("div", { class: "alert-message error" }, [
          E("strong", {}, `Failed to load view/${VIEW_PATH}: `),
          String(err && err.message ? err.message : err),
        ])
      );
    }
  }

  boot();
})();
