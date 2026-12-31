/* Trusted App Shell controller v2:
 * - Auth session (HttpOnly cookie + in-memory CSRF token, zero rpcd_sid in browser)
 * - menu.d navigation + Ctrl+K palette + native `replaces` routing
 * - Theme & luci.main.accent switcher + live theme.sync to sandbox iframe
 * - Pending UCI Changes drawer (diff, apply with 90 s rollback, revert)
 * - postMessage RPC (single + batch) / cgi-exec / download-ticket / upload / storage broker
 * - Out-of-iframe privileged confirmation modal (HTTP 428)
 * - Built-in native modules: Overview (`status/include/*.js`), Custom Commands, OpenVPN */

(() => {
  "use strict";

  const { _, N_, format, setCatalog } = globalThis.LuciI18n;
  // Save the English source once. Login and bootstrap can select different
  // catalogs, and overwriting a label must never overwrite its lookup key.
  const labels = [];
  for (const attr of ["", "placeholder", "title", "aria-label", "label"]) {
    const selector = attr ? "[data-i18n-" + attr + "]" : "[data-i18n]";
    for (const node of document.querySelectorAll(selector)) {
      const text = attr ? node.getAttribute(attr) : node.textContent;
      labels.push({ node, attr, text, context: node.dataset.i18nContext });
    }
  }

  function localize(lang, entries) {
    setCatalog(lang, entries);
    for (const { node, attr, text, context } of labels) {
      const value = _(text, context);
      if (attr) node.setAttribute(attr, value);
      else node.textContent = value;
    }
  }

  /** The name of the device: on the log-in form, over the menu and in the title
   * of the browser tab. Until it is known, the name of the program is there. */
  function showHostname(name) {
    if (typeof name !== "string" || !name) return;
    for (const id of ["login-name", "brand-name"]) $(id).textContent = name;
    $("brand-name").title = name;
    $("brand-sub").textContent = "luci-rs";
    document.title = [name, "luci-rs"].join(" — ");
    fitHostname();
  }

  /** Shows the name on one line, in a smaller type if it has to be. How wide it
   * is depends on the fonts and the scale of the screen, so it is measured where
   * it stands. */
  function fitHostname() {
    for (const [id, largest, smallest] of [["login-name", 21, 14], ["brand-name", 15.5, 11]]) {
      const el = $(id);
      el.style.whiteSpace = "nowrap";
      let size = largest;
      for (; size >= smallest; size -= 0.5) {
        el.style.fontSize = size + "px";
        if (el.scrollWidth <= el.clientWidth) break;
      }
      if (size < smallest) el.style.whiteSpace = "";
    }
  }

  // The form is already usable. Never let a late response change the language
  // of a newly opened session or move focus away from the inputs.
  async function localizeLogin(start) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 300);
    try {
      const opts = { signal: ctrl.signal, cache: "no-store" };
      const choice = await fetch("/api/ui/language", opts);
      if (!choice.ok) return;
      const { ok, lang, hostname } = await choice.json();
      if (!ok) return;
      showHostname(hostname);
      if (!/^[a-z0-9-]{2,16}$/.test(lang)) return;
      const response = await fetch("/api/i18n/" + lang + "?part=shell", opts);
      if (!response.ok) return;
      const map = await response.json();
      if (ctrl.signal.aborted || startSeq !== start || state.csrf || !map.ok || map.lang !== lang) return;
      localize(lang, map.entries);
    } catch {
      // The English form remains available offline.
    } finally {
      clearTimeout(timer);
    }
  }

  // The names and the main shades of `AccentPreset` in the policy crate.
  const PRESET_SWATCHES = [
    ["maroon", "#7f1d1d"],
    ["crimson", "#dc143c"],
    ["red", "#d84b4b"],
    ["scarlet", "#ef4444"],
    ["rose", "#e11d48"],
    ["pink", "#ec4899"],
    ["coral", "#f97316"],
    ["orange", "#cf7a12"],
    ["tangerine", "#fb923c"],
    ["amber", "#f59e0b"],
    ["gold", "#facc15"],
    ["yellow", "#b08a00"],
    ["lime", "#84cc16"],
    ["olive", "#6b8e23"],
    ["green", "#2f9f5a"],
    ["forest", "#15803d"],
    ["emerald", "#10b981"],
    ["mint", "#34d399"],
    ["teal", "#0d9488"],
    ["petrol", "#0f766e"],
    ["cyan", "#06b6d4"],
    ["ocean", "#0891b2"],
    ["sky", "#23a8e0"],
    ["azure", "#0ea5e9"],
    ["cobalt", "#3b82f6"],
    ["navy", "#2563eb"],
    ["blue", "#0069d6"],
    ["indigo", "#6366f1"],
    ["periwinkle", "#818cf8"],
    ["violet", "#8b5cf6"],
    ["purple", "#7c4dff"],
    ["mauve", "#c084fc"],
    ["lavender", "#ddd6fe"],
    ["orchid", "#e879f9"],
    ["fuchsia", "#d946ef"],
    ["plum", "#a21caf"],
    ["brown", "#8b5e34"],
    ["tan", "#d2b48c"],
    ["cream", "#fff7ed"],
    ["sand", "#e7e5e4"],
    ["stone", "#78716c"],
    ["zinc", "#71717a"],
    ["white", "#f8fafc"],
    ["silver", "#cbd5e1"],
    ["gray", "#6b7280"],
    ["slate", "#475569"],
    ["charcoal", "#374151"],
    ["black", "#18181b"],
  ];

  const SVG_NS = "http://www.w3.org/2000/svg";
  const NAV_ICON_PATHS = { // Partly from Feather, see NOTICE.
    overview: ["M3 3h7v9H3z", "M14 3h7v5h-7z", "M14 12h7v9h-7z", "M3 16h7v5H3z"],
    status: ["M22 12h-4l-3 9L9 3l-3 9H2"],
    system: ["M4 21v-7", "M4 10V3", "M12 21v-9", "M12 8V3", "M20 21v-5", "M20 12V3", "M1 14h6", "M9 8h6", "M17 16h6"],
    network: ["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M2 12h20", "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"],
    services: ["M2 5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5z", "M2 15a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4z"],
    vpn: ["M12 2L4 5v6c0 5.25 3.4 9.74 8 11 4.6-1.26 8-5.75 8-11V5l-8-3z"],
    statistics: ["M18 20V10", "M12 20V4", "M6 20v-6"],
    chevron: ["M6 9l6 6 6-6"],
    default: ["M4 6h16", "M4 12h16", "M4 18h16"],
  };

  function makeSvgIcon(name, cls = "nav-ico") {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", cls);
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.9");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    // The name comes from a menu file: "constructor" is no icon.
    const known = Object.prototype.hasOwnProperty.call(NAV_ICON_PATHS, name);
    const paths = NAV_ICON_PATHS[known ? name : "default"];
    for (const d of paths) {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    return svg;
  }

  function renderBreadcrumb(parts) {
    const box = $("breadcrumb");
    box.textContent = "";
    const clean = (Array.isArray(parts) ? parts : String(parts).split(" / ")).filter(Boolean);
    clean.forEach((seg, idx) => {
      if (idx > 0) box.appendChild(el("span", { class: "crumb-sep" }, "›"));
      box.appendChild(
        el("span", { class: idx < clean.length - 1 ? "crumb-muted" : "" }, seg)
      );
    });
  }

  const state = {
    csrf: null,
    username: null,
    navTree: [],
    flatRoutes: [],
    hiddenPages: new Map(),
    statusCards: [],
    i18n: {},
    lang: "en",
    theme: {
      mode: "auto",
      surface: "neutral",
      accent: "blue",
      effectiveAccent: "blue",
      palette: null,
      haRoleAccent: false,
      haRole: null,
      menu: "sidebar",
    },
    themeKnown: false, // `theme` is what the device has stored
    dhcp: null, // the last answer of `/api/dhcp-backend`, see refreshDhcp()
    activeAppId: null,
    activeRoute: null,
    // Sandbox channel: the app identity, the address and the nonce of the
    // document the shell put into the page frame, and the message port that
    // document handed over when it started. The port belongs to that one
    // document: a page can send its frame to another document, but it cannot
    // take the port along, so only what the shell mounted speaks for the app.
    channelNonce: null,
    channelAppId: null,
    channelParams: null,
    channelPort: null,
    // When the open page was mounted again, see remountSandbox().
    channelRemounts: [],
    // route -> { node, trail: [ancestor nodes..., node] }
    routeIndex: new Map(),
    // The mode and the two ports below are those of the device, not a guess.
    serverModeKnown: false,
    serverMode: {
      coexist: true,
      httpsPort: 8443,
      httpPort: 80,
      redirectHttps: true,
      listenAddr: "0.0.0.0",
      policyMode: "enforcing",
      allowedHosts: [],
      ttydUpstream: "ws://127.0.0.1:7681/ws",
      uhttpdInstalled: false,
      uhttpdRunning: false,
    },
    tlsStatus: null,
  };

  const $ = (id) => document.getElementById(id);

  function randomNonce() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined) continue;
        if (k === "class") node.className = v;
        else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    const add = (c) => {
      if (c === null || c === undefined || c === false) return;
      if (Array.isArray(c)) c.forEach(add);
      else if (c instanceof Node) node.appendChild(c);
      else node.appendChild(document.createTextNode(String(c)));
    };
    add(children);
    return node;
  }

  // Whether an answer says that this tab has no session any more. If so, its
  // page is stopped when this returns, and the log-in form is up or the shell
  // loads again. `csrf` is the token the request belongs to: a late answer to
  // a request of an earlier session ends nothing.
  function endsSession(status, error, csrf) {
    // The answer to a password that was entered again, not to the session.
    if (error === "invalid password") return false;
    const renewed = status === 403 && error === "invalid CSRF token";
    if (status !== 401 && !renewed) return false;
    if (csrf && csrf === state.csrf) {
      if (renewed) loadShellAgain();
      else showLogin(_("Session expired. Please sign in again."));
    }
    return true;
  }

  // Somebody signed out and in again in another tab of this browser: the
  // cookie belongs to the new session, the token of this tab does not. A
  // fresh shell gets the token, the menu and the rights of that session. When
  // that was tried a moment ago it does not help, and the log-in form is up.
  const LOADED_AGAIN_KEY = "luci-rs:loaded-again";
  const LOADED_AGAIN_MS = 60000;
  function loadShellAgain() {
    const last = Number(pageStore.get(LOADED_AGAIN_KEY));
    if (Math.abs(Date.now() - last) > LOADED_AGAIN_MS && pageStore.set(LOADED_AGAIN_KEY, String(Date.now()))) {
      state.csrf = null;
      leaveView();
      window.location.reload();
    } else {
      showLogin(_("The session of this tab was replaced by another one. Please sign in again."));
    }
  }

  const noAnswer = () => _("The device did not answer. Check the connection and try again.");
  // Why a request failed, for the middle of a sentence.
  function whyFailed(res) {
    if (!res.status) return _("the device did not answer");
    return (res.json && res.json.error && _(res.json.error)) || `HTTP ${res.status}`;
  }

  // Never rejects: a request without an answer (network down, server
  // restarting, aborted) has status 0, so that no caller is left half-way.
  // An answer that ends the session is dealt with here, see endsSession().
  async function apiFetch(url, opts = {}) {
    const csrf = state.csrf;
    const headers = Object.assign({}, opts.headers || {});
    if (csrf && opts.method && opts.method !== "GET") {
      headers["X-CSRF-Token"] = csrf;
    }
    let resp;
    let text;
    try {
      resp = await fetch(url, {
        credentials: "same-origin",
        ...opts,
        headers,
      });
      text = await resp.text();
    } catch {
      return { status: 0, ok: false, json: { ok: false, error: noAnswer() } };
    }
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { ok: false, error: text || resp.statusText };
    }
    endsSession(resp.status, json && json.error, csrf);
    return { status: resp.status, ok: resp.ok, json };
  }

  /** The theme as the shell keeps it, from an answer of the broker. */
  function themeFrom(answer) {
    const cfg = answer.config || {};
    return {
      mode: cfg.mode || "auto",
      surface: cfg.surface || "neutral",
      accent: answer.accent_token || "blue",
      effectiveAccent: answer.effective_accent || "blue",
      palette: answer.palette || null,
      haRoleAccent: Boolean(cfg.ha_role_accent),
      haRole: answer.ha_role || null,
      menu: cfg.menu === "classic" ? "classic" : "sidebar",
    };
  }

  function applyThemeToDoc(docEl, theme) {
    docEl.setAttribute("data-theme", theme.mode || "auto");
    docEl.setAttribute("data-surface", theme.surface || "neutral");
    const acc = theme.effectiveAccent || theme.accent || "blue";
    if (acc.startsWith("#")) {
      docEl.removeAttribute("data-accent");
    } else {
      docEl.setAttribute("data-accent", acc);
    }
    if (theme.palette) {
      docEl.style.setProperty("--primary-color-high", theme.palette.high);
      docEl.style.setProperty("--primary-color-medium", theme.palette.medium);
      docEl.style.setProperty("--primary-color-low", theme.palette.low);
      docEl.style.setProperty("--on-primary-color", theme.palette.on_primary);
    }
  }

  function syncThemeToSandbox() {
    syncThemeToPlugin();
    if (!state.channelPort) return;
    state.channelPort.postMessage({
      type: "theme.sync",
      theme: {
        mode: state.theme.mode,
        surface: state.theme.surface,
        accent: state.theme.effectiveAccent || state.theme.accent,
        palette: state.theme.palette,
      },
    });
  }

  // Characters that a reader does not see, or that turn the direction of the
  // text around them: a page could name one file and show another. They are
  // written out where the shell shows what a page or the device said.
  const HIDDEN_CHARS = /[\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/g;
  function plainText(text) {
    return String(text).replace(
      HIDDEN_CHARS,
      (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`
    );
  }

  function showPolicyBanner(msg) {
    const banner = $("policy-banner");
    if (!msg) {
      banner.classList.add("hidden");
      banner.textContent = "";
      return;
    }
    banner.textContent = plainText(msg);
    banner.classList.remove("hidden");
  }

  // LuCI's warning on every page that root has no password. The link goes to
  // the page for it, if this account has that page.
  const PASSWORD_PAGE = "admin/system/admin";
  function showPasswordNotice(missing) {
    $("password-notice").classList.toggle("hidden", !missing);
    $("password-notice-open").classList.toggle("hidden", !resolveRouteEntry(PASSWORD_PAGE));
  }

  let passwordAsked = 0;
  let passwordShown = 0;
  /** Asks the device again: the password may have been set meanwhile, here or
   * elsewhere. Without an answer the notice stays as it is. */
  async function refreshPasswordNotice() {
    const session = state.csrf;
    const turn = ++passwordAsked;
    const { ok, json } = await apiFetch("/api/auth/session");
    if (!ok || !json?.ok || session !== state.csrf) return;
    // Answers can overtake each other: what was asked later is newer.
    if (turn < passwordShown) return;
    passwordShown = turn;
    showPasswordNotice(json.result?.root_password_empty === true);
  }

  // Whether Kea DHCP has taken over from dnsmasq and odhcpd. LuCI's pages with
  // the settings and the leases of those two show it (shim.js); they may not
  // ask themselves. What is known goes along with the page at once, so that no
  // page waits for the answer.
  const DHCP_VIEWS = ["network/dhcp", "network/interfaces", "status/index", "dashboard/index"];
  const KEA_ROUTE = "admin/services/kea";
  const DHCP_SETTLE_MS = 11000; // the device judges a Kea that has run for 10 s
  const DHCP_AGAIN_MS = 30000; // Kea can end without a word to this page
  const DHCP_LOOK_MS = 5000;
  const showsDhcp = () => DHCP_VIEWS.includes(state.channelParams?.get("view"));
  const changesKea = (call) => call.object === "luci.kea" && !/^(?:get|list|validate)/.test(call.method);

  /** For the page: the state, and where Kea's own pages are, as far as this
   * account has them. */
  function dhcpForPage() {
    if (!state.dhcp) return null;
    const has = (route) => (resolveRouteEntry(route) ? route : null);
    const kea = (page) => has(`${KEA_ROUTE}/${page}`) || has(KEA_ROUTE);
    return {
      ...state.dhcp,
      link4: kea("dhcp4"),
      link6: kea("dhcp6"),
      leases: kea("leases"),
      services: kea("services"),
      interfaces: has("admin/network/network"),
    };
  }

  let dhcpAsked = 0;
  let dhcpShown = 0;
  let dhcpAskedAt = 0;
  let dhcpTimer = null;
  /** Asks the device. Without an answer nothing is known, and the page locks
   * nothing. As long as Kea is not off for certain, the open page asks again:
   * after a while, or earlier once if Kea has only just started (`settled` is
   * that time). On a device without Kea there is one question for each page. */
  async function refreshDhcp(settled = false) {
    const session = state.csrf;
    const turn = ++dhcpAsked;
    dhcpAskedAt = performance.now();
    clearTimeout(dhcpTimer);
    const { ok, json } = await apiFetch("/api/dhcp-backend");
    // As above: what was asked later is newer.
    if (session !== state.csrf || turn < dhcpShown) return;
    dhcpShown = turn;
    const known = state.dhcp;
    state.dhcp = (ok && json?.ok && json.backend) || null;
    if ((known || state.dhcp) && state.channelPort && showsDhcp()) state.channelPort.postMessage({ type: "dhcp.sync", dhcp: dhcpForPage() });
    const families = [state.dhcp?.v4?.kea, state.dhcp?.v6?.kea];
    if (families.every((kea) => kea === "off")) return;
    const soon = !settled && (!state.dhcp || families.includes("starting"));
    askDhcpIn(soon ? DHCP_SETTLE_MS : DHCP_AGAIN_MS, soon);
  }
  const refreshShownDhcp = () => {
    if (state.csrf && showsDhcp()) refreshDhcp();
  };
  function askDhcpIn(ms, settled = false) {
    clearTimeout(dhcpTimer);
    // Out of sight it can wait until the operator comes back.
    dhcpTimer = setTimeout(() => {
      if (state.csrf && showsDhcp() && document.visibilityState === "visible") refreshDhcp(settled);
    }, ms);
  }
  // Somebody may have switched Kea in another tab.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && showsDhcp()) askDhcpIn(Math.max(0, dhcpAskedAt + DHCP_LOOK_MS - performance.now()));
  });

  function showLogin(errorMsg) {
    // Without a token no address opens a page behind the form.
    state.csrf = null;
    started = false;
    startProblem = null;
    // What the pages of the session that just ended kept in this tab.
    pageStore.clear("luci-rs:");
    // Its page too: behind the login form it would keep running and polling.
    unmountSandbox();
    showPasswordNotice(false);
    state.dhcp = null;
    // And what lies over the page, outside #app-shell. The list of the pending
    // changes may show passwords, and so may the output of a command: they go
    // from the document as well.
    closeOverlays();
    $("pending-body").textContent = "";
    $("overview-host").textContent = "";
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    const err = $("login-error");
    if (errorMsg) {
      // Unchanged text stays as it is: a screen reader reads out every change.
      if (err.textContent !== errorMsg) err.textContent = errorMsg;
      err.classList.remove("hidden");
    } else {
      err.classList.add("hidden");
    }
    // Not away from somebody who is typing the name.
    if (document.activeElement !== $("login-user")) $("login-pass").focus();
  }

  function showShell() {
    // Half typed while the start was tried again.
    $("login-pass").value = "";
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
  }

  function isPage(node) {
    return Boolean(
      node && node.title && node.action && (node.action.type === "view" || node.action.type === "native")
    );
  }

  // The navigation tree in the shape of LuCI's `admin/menu` document.
  function luciMenuTree() {
    const root = { satisfied: true, children: {} };
    const add = (node) => {
      const parts = String((node && node.route) || "").split("/").filter(Boolean);
      if (!parts.length || parts.some((seg) => seg === "__proto__" || seg === "constructor" || seg === "prototype")) return;
      let cur = root;
      for (const seg of parts) {
        if (!cur.children) cur.children = {};
        if (!Object.prototype.hasOwnProperty.call(cur.children, seg)) cur.children[seg] = { satisfied: true };
        cur = cur.children[seg];
      }
      if (node.title) cur.title = String(node.title);
      if (Number.isFinite(node.order)) cur.order = node.order;
      if (node.action && typeof node.action === "object" && node.action.type) {
        cur.action = { type: String(node.action.type) };
        if (node.action.path) cur.action.path = String(node.action.path);
      }
      for (const child of node.children || []) add(child);
    };
    for (const section of state.navTree) add(section);
    return root;
  }

  function flattenNav(nodes, trail = []) {
    for (const n of nodes) {
      const nodeTrail = [...trail, n];
      state.routeIndex.set(n.route, { node: n, trail: nodeTrail });
      const page = {
        route: n.route,
        appId: n.app_id,
        title: _(n.title || ""),
        trail: nodeTrail.map((t) => _(t.title || t.segment)).join(" / "),
        englishTrail: nodeTrail.map((t) => t.title || t.segment).join(" / "),
        action: n.action,
      };
      if (isPage(n)) {
        state.flatRoutes.push(page);
      } else if (!n.title && n.action && n.action.type === "view") {
        // A page no menu lists. Other pages link to it.
        state.hiddenPages.set(n.route, page);
      }
      if (n.children && n.children.length) {
        flattenNav(n.children, nodeTrail);
      }
    }
  }

  // Children the menu lists: titled entries that lead to a page.
  function menuChildren(node) {
    return ((node && node.children) || []).filter((c) => c.title && c.target);
  }

  // Which sections of the side menu are folded is kept in this browser
  // (localStorage of the shell's origin): nothing is sent to the device, so
  // folding a section writes nothing to its flash.
  const NAV_COLLAPSED_KEY = "luci-rs.nav.collapsed";
  const NAV_COLLAPSED_MAX = 64;

  function readCollapsedSections() {
    try {
      const raw = window.localStorage.getItem(NAV_COLLAPSED_KEY);
      const list = raw ? JSON.parse(raw) : [];
      if (!Array.isArray(list)) return new Set();
      return new Set(list.filter((v) => typeof v === "string" && v.length <= 128).slice(0, NAV_COLLAPSED_MAX));
    } catch (_e) {
      // Storage switched off or unreadable: the menu starts unfolded.
      return new Set();
    }
  }

  function writeCollapsedSections(set) {
    try {
      window.localStorage.setItem(NAV_COLLAPSED_KEY, JSON.stringify(Array.from(set).slice(0, NAV_COLLAPSED_MAX)));
    } catch (_e) {
      // Without storage the state lasts until the page is loaded again.
    }
  }

  function isClassicMenu() {
    return document.documentElement.getAttribute("data-menu") === "classic";
  }

  // Drop-down lists of the classic menu bar. One is open at a time.
  let navCloseTimer = null;

  // On a wide window a list hangs right below its entry and follows the
  // mouse. On a narrow one it is a panel below the whole bar: the way to it
  // crosses other entries, so there it opens and closes by click only.
  function navFollowsMouse() {
    return window.matchMedia("(min-width: 861px)").matches;
  }

  function setNavDropdown(section, open) {
    section.classList.toggle("open", open);
    const header = section.querySelector(".nav-group-btn");
    if (header && isClassicMenu()) header.setAttribute("aria-expanded", open ? "true" : "false");
    const list = section.querySelector(".nav-children");
    if (!list) return;
    // Side and height are measured for one opening. Left behind, the height
    // would also hold for the side menu, where the entries of a list that is
    // cut off lie over the next section.
    list.classList.remove("align-right");
    list.style.maxHeight = "";
    if (!open) return;
    closeThemePopover();
    // Keep the list inside the window: near the right edge it hangs from the
    // right end of its entry instead of the left.
    const rect = list.getBoundingClientRect();
    if (rect.right > document.documentElement.clientWidth - 4) list.classList.add("align-right");
    // A long list takes the height that is left below it and scrolls.
    list.style.maxHeight = Math.max(120, Math.floor(window.innerHeight - rect.top - 10)) + "px";
    list.scrollTop = 0;
  }

  // Shows the layer under an open menu; see `.nav-catcher` in the style sheet.
  function syncNavCatcher() {
    const classic = isClassicMenu();
    const drawer = !classic && $("sidebar").classList.contains("open");
    const list = classic && Boolean(document.querySelector("#nav-tree .nav-section.open"));
    const catcher = $("nav-catcher");
    catcher.classList.toggle("hidden", !(drawer || list));
    catcher.classList.toggle("dim", drawer);
  }

  function closeNavDropdowns(except) {
    if (navCloseTimer) {
      clearTimeout(navCloseTimer);
      navCloseTimer = null;
    }
    document.querySelectorAll("#nav-tree .nav-section.open").forEach((sec) => {
      if (sec !== except) setNavDropdown(sec, false);
    });
  }

  // Folded state (side menu) and `aria-expanded` of every section header, for
  // the layout in use.
  function syncNavSections() {
    const classic = isClassicMenu();
    const collapsed = readCollapsedSections();
    document.querySelectorAll("#nav-tree .nav-section").forEach((sec) => {
      const folded = collapsed.has(sec.dataset.section || "");
      sec.classList.toggle("collapsed", folded);
      const header = sec.querySelector(".nav-group-btn");
      if (!header) return;
      if (classic) {
        header.setAttribute("aria-haspopup", "true");
        header.setAttribute("aria-expanded", sec.classList.contains("open") ? "true" : "false");
      } else {
        header.removeAttribute("aria-haspopup");
        header.setAttribute("aria-expanded", folded ? "false" : "true");
      }
    });
  }

  // The menu lists sections and their direct entries, as the stock LuCI menu
  // does: a rail at the side, or (Themes > Menu > Classic) a bar across the
  // top with drop-down lists. Deeper levels are tabs of the opened page
  // (`renderRouteTabs`).
  function renderNavTree() {
    const container = $("nav-tree");
    container.textContent = "";

    const overviewBtn = el(
      "button",
      {
        type: "button",
        class: "nav-item nav-item-top" + (state.activeRoute === "overview" ? " active" : ""),
        onclick: () => {
          closeNavDropdowns();
          $("sidebar").classList.remove("open");
          openOverview();
        },
      },
      [makeSvgIcon("overview"), el("span", {}, _("Dashboard"))]
    );
    container.appendChild(overviewBtn);

    for (const section of state.navTree) {
      if (!section.title) continue;
      const items = menuChildren(section);
      if (!items.length) continue;

      const list = el("div", { class: "nav-children" });
      const iconKey = String(section.segment || section.title || "").toLowerCase();
      const wrap = el("div", { class: "nav-section", "data-section": section.route || iconKey });
      // The pointer that pressed the header last: a mouse opens the list by
      // moving over it, so its click must not close the list again.
      let pressedBy = "";
      const header = el(
        "button",
        {
          type: "button",
          class: "nav-group-btn",
          onpointerdown: (ev) => {
            pressedBy = ev.pointerType || "";
          },
          onclick: () => {
            const by = pressedBy;
            pressedBy = "";
            if (isClassicMenu()) {
              const open = wrap.classList.contains("open");
              if (open && by === "mouse" && navFollowsMouse()) return;
              closeNavDropdowns(wrap);
              setNavDropdown(wrap, !open);
              return;
            }
            const collapsed = readCollapsedSections();
            const key = wrap.dataset.section;
            if (collapsed.has(key)) collapsed.delete(key);
            else collapsed.add(key);
            writeCollapsedSections(collapsed);
            syncNavSections();
          },
          onkeydown: (ev) => {
            if (!isClassicMenu() || ev.key !== "ArrowDown") return;
            ev.preventDefault();
            closeNavDropdowns(wrap);
            setNavDropdown(wrap, true);
            const first = list.querySelector(".nav-item");
            if (first) first.focus();
          },
        },
        [
          el("span", { class: "nav-group-left" }, [
            makeSvgIcon(iconKey),
            el("span", {}, _(section.title || section.segment)),
          ]),
          makeSvgIcon("chevron", "nav-chevron"),
        ]
      );
      for (const item of items) {
        list.appendChild(
          el(
            "button",
            {
              type: "button",
              class: "nav-item",
              "data-route": item.route,
              "data-target": item.target,
              onclick: () => {
                closeNavDropdowns();
                $("sidebar").classList.remove("open");
                openRoute(item.target);
              },
            },
            _(item.title)
          )
        );
      }
      // Classic bar, mouse: the list follows the pointer, as in the stock
      // themes. Touch and keyboard open it with the header (click above).
      wrap.addEventListener("pointerenter", (ev) => {
        if (!isClassicMenu() || ev.pointerType !== "mouse" || !navFollowsMouse()) return;
        // Passing over the bar does not take the theme panel away; a click does.
        if (themePopoverOpen()) return;
        closeNavDropdowns(wrap);
        setNavDropdown(wrap, true);
      });
      wrap.addEventListener("pointerleave", (ev) => {
        if (!isClassicMenu() || ev.pointerType !== "mouse" || !navFollowsMouse()) return;
        if (navCloseTimer) clearTimeout(navCloseTimer);
        navCloseTimer = setTimeout(() => {
          navCloseTimer = null;
          setNavDropdown(wrap, false);
        }, 220);
      });
      wrap.appendChild(header);
      wrap.appendChild(list);
      container.appendChild(wrap);
    }
    syncNavSections();
    highlightActiveNav();
  }

  // Applies the menu layout chosen in Themes to the document.
  function applyMenuLayout() {
    const classic = state.theme.menu === "classic";
    closeNavDropdowns();
    $("sidebar").classList.remove("open");
    if (classic) document.documentElement.setAttribute("data-menu", "classic");
    else document.documentElement.removeAttribute("data-menu");
    // The search field stands above the entries of the side menu, and after them
    // in the classic bar. It moves in the document, so that Tab follows the eye.
    const search = document.querySelector(".sidebar-search-wrap");
    const place = document.querySelector(classic ? ".sidebar-footer" : ".sidebar-start");
    if (search && place && search.parentElement !== place) {
      if (classic) place.prepend(search);
      else place.append(search);
    }
    syncNavSections();
  }

  function routeWithin(route, base) {
    return route === base || route.startsWith(base + "/");
  }

  function highlightActiveNav() {
    const active = state.activeRoute || "overview";
    const items = Array.from(document.querySelectorAll(".nav-item"));
    // Prefer the entry the page lives under; an alias entry pointing at a page
    // elsewhere in the tree is marked only when no entry contains the page.
    let hit = items.find((i) => (i.dataset.route || "overview") === active);
    if (!hit) hit = items.find((i) => i.dataset.route && routeWithin(active, i.dataset.route));
    if (!hit) hit = items.find((i) => i.dataset.target === active);
    items.forEach((item) => item.classList.toggle("active", item === hit));
    // The section that holds the open page stays recognisable when its list
    // is folded (side menu) or closed (classic bar).
    document.querySelectorAll("#nav-tree .nav-section").forEach((sec) => {
      sec.classList.toggle("has-active", Boolean(hit && sec.contains(hit)));
    });
  }

  // Tabs for the menu levels below a sidebar entry (admin/<section>/<entry>/...),
  // one row per level, like the tab menu of the stock themes.
  function renderRouteTabs(route) {
    const box = $("route-tabs");
    box.textContent = "";
    const segs = String(route || "").split("/");
    let rows = 0;
    if (segs.length >= 3) {
      let node = (state.routeIndex.get(segs.slice(0, 3).join("/")) || {}).node;
      for (let depth = 3; node && rows < 3; depth++) {
        const tabs = menuChildren(node);
        if (!tabs.length) break;
        const row = el("div", { class: "route-tab-row", role: "tablist" });
        let activeTab = null;
        for (const tab of tabs) {
          const isActive = routeWithin(route, tab.route) || (!activeTab && tab.target === route);
          if (isActive && !activeTab) activeTab = tab;
          row.appendChild(
            el(
              "button",
              {
                type: "button",
                role: "tab",
                class: "route-tab" + (activeTab === tab ? " active" : ""),
                "aria-selected": activeTab === tab ? "true" : "false",
                onclick: () => openRoute(tab.target),
              },
              _(tab.title)
            )
          );
        }
        box.appendChild(row);
        rows++;
        node = activeTab;
      }
    }
    box.classList.toggle("hidden", rows === 0);
  }

  // Replaces `#sandbox-frame` with a fresh DOM iframe so a previously mounted
  // document's `contentWindow` can never overlap or receive replies/theme.sync
  // belonging to the newly mounted app (CRIT-01).
  function replaceSandboxFrame(hidden) {
    const oldFrame = $("sandbox-frame");
    const fresh = document.createElement("iframe");
    fresh.id = "sandbox-frame";
    fresh.className = hidden ? "sandbox-frame hidden" : "sandbox-frame";
    fresh.setAttribute("sandbox", "allow-scripts allow-forms allow-downloads allow-modals");
    fresh.setAttribute("referrerpolicy", "no-referrer");
    fresh.setAttribute("title", _("Sandboxed LuCI Application"));
    if (oldFrame && oldFrame.parentNode) {
      oldFrame.parentNode.replaceChild(fresh, oldFrame);
    }
    return fresh;
  }

  // Counts the views: a page in the frame or a page of the shell itself.
  let viewSeq = 0;
  // Ends the reads that the open page has started.
  let viewAbort = new AbortController();

  // For a page of the shell: a function that says whether that page is still
  // the open one. It has to ask after every wait before it writes to
  // #overview-host, which all of these pages share.
  function viewAlive() {
    const mine = viewSeq;
    return () => viewSeq === mine;
  }

  // Ends the open view: nothing it asked for is answered, asked or approved
  // from here on. Every change of the view goes through here, because it
  // goes through mountSandbox() or unmountSandbox().
  function leaveView() {
    viewSeq++;
    viewAbort.abort();
    viewAbort = new AbortController();
    cancelAllShellConfirms();
    if (state.csrf && !$("password-notice").classList.contains("hidden")) refreshPasswordNotice();
    if (pluginPage) {
      pluginPage.frame.remove();
      pluginPage = null;
    }
    if (state.channelPort) {
      state.channelPort.onmessage = null;
      state.channelPort.close();
    }
    state.channelNonce = null;
    state.channelAppId = null;
    state.channelParams = null;
    state.channelPort = null;
    state.channelRemounts = [];
  }

  // Loads a sandbox document for `appId`. The document opens the message
  // channel itself (`sandbox.ready`).
  function mountSandbox(appId, params) {
    leaveView();
    state.channelNonce = randomNonce();
    state.channelAppId = appId;
    state.channelParams = params;
    params.set("nonce", state.channelNonce);
    $("overview-host").classList.add("hidden");
    const frame = replaceSandboxFrame(false);
    frame.src = `/sandbox/app/${encodeURIComponent(appId)}?${params.toString()}`;
    refreshShownDhcp();
  }

  // Opens the page of the frame again, the menu and the address staying as
  // they are: it reloaded itself (stock LuCI does that after every "Save &
  // Apply") or left for an address that is no page. What the frame holds now
  // was not mounted by the shell and gets no channel. A page that does so
  // again and again is stopped.
  const REMOUNT_LIMIT = 5;
  const REMOUNT_WINDOW_MS = 10000;
  function remountSandbox() {
    if (!state.channelAppId) return;
    const now = performance.now();
    const recent = state.channelRemounts.filter((at) => now - at < REMOUNT_WINDOW_MS);
    if (recent.length >= REMOUNT_LIMIT) {
      unmountSandbox();
      showPolicyBanner(_("This page kept reloading itself and was stopped. Open it again from the menu."));
      return;
    }
    // The keyboard stays with the page, as when a frame loads a new document.
    // Not under an open menu: losing the focus would close it.
    const hadFocus = document.activeElement === $("sandbox-frame") && $("nav-catcher").classList.contains("hidden");
    mountSandbox(state.channelAppId, state.channelParams);
    state.channelRemounts = [...recent, now];
    if (hadFocus) $("sandbox-frame").focus();
  }

  // Unloads the sandbox document and closes its channel. Every view that is
  // not a sandbox page calls this: a merely hidden iframe would keep running
  // and keep a valid channel.
  function unmountSandbox() {
    leaveView();
    replaceSandboxFrame(true);
  }

  // -------------------------------------------------------------------------
  // Native Module 1: Overview (embeds real `view/status/include/*.js` cards!)
  // -------------------------------------------------------------------------
  function openOverview() {
    state.activeRoute = "overview";
    state.activeArgs = [];
    state.activeAppId = "luci-mod-status-index";
    showPolicyBanner(null);
    renderBreadcrumb([_("Dashboard"), _("Overview")]);
    renderRouteTabs(null);
    if (window.location.hash && window.location.hash !== "#/") {
      history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    highlightActiveNav();

    if (state.statusCards.length > 0) {
      // LuCI's own status overview view; it loads the cards that the
      // installed packages provide (`view/status/include/*.js`).
      mountSandbox(
        "luci-mod-status-index",
        new URLSearchParams({
          route: "admin/status/overview",
          view: "status/index",
          lang: state.lang,
        })
      );
      return;
    }

    unmountSandbox();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";
    host.appendChild(
      el("div", { class: "card" }, [
        el("h3", {}, _("System Overview")),
        el(
          "p",
          { class: "muted" },
          format(N_(state.flatRoutes.length, "Signed in as %s · %d installed LuCI route.", "Signed in as %s · %d installed LuCI routes."), state.username || "root", state.flatRoutes.length)
        ),
      ])
    );
  }

  // -------------------------------------------------------------------------
  // What the native pages below share
  // -------------------------------------------------------------------------

  // Why a request failed, or "" when it did not. A ubus status comes with
  // HTTP 200 and `ok: false`.
  function failure(res) {
    if (res.ok && res.json && res.json.ok) return "";
    return (res.json && res.json.error && _(res.json.error)) || `HTTP ${res.status}`;
  }

  // Reads with ubus: `{ result, error }`. What does not exist, for example a
  // configuration file of a package that nobody has set up yet, is empty.
  async function nativeRead(appId, object, method, params) {
    const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ object, method, params: params || {} }),
    });
    const result = (res.json && res.json.result) || {};
    if (result.ubus_status === 4) return { result: {}, error: "" };
    return { result, error: failure(res) };
  }

  // Whether a write is done, given the outcome of withBrokerConfirm(). The
  // operator is told when it was refused, failed, or dropped with its page.
  function writeDone(what, { res, cancelled }, alive) {
    const error = cancelled ? "" : failure(res);
    if (cancelled) {
      // Without a token the session is over, which the log-in form says.
      if (!alive() && state.csrf) showPolicyBanner(format(_("%s: not carried out, because the page was left first."), what));
    } else if (error) {
      if (!endsSession(res.status, res.json?.error, null)) showPolicyBanner(format(_("%s: %s"), what, error));
    } else if (alive()) {
      showPolicyBanner(null);
    }
    return !cancelled && !error;
  }

  async function nativeWrite(what, appId, object, method, params, alive, accepted = null) {
    const outcome = await brokerRpcCall(appId, object, method, params, accepted, alive);
    if (stagesChanges({ object, method })) refreshPending();
    return writeDone(what, outcome, alive);
  }

  // -------------------------------------------------------------------------
  // Native Module 2: Custom Commands Dashboard (`replaces` legacy commands.ut)
  // -------------------------------------------------------------------------
  async function openNativeCommands() {
    unmountSandbox();
    const alive = viewAlive();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const outputPre = el("pre", { class: "confirm-detail hidden" }, "");
    const statusBanner = el("div", { class: "banner banner-warn hidden" }, "");

    const read = await nativeRead("luci-app-commands", "uci", "get", { config: "luci", type: "command" });
    if (!alive()) return;
    const cmds = Object.entries(read.result.values || {});

    if (!cmds.length) {
      host.appendChild(
        el("div", { class: "card" }, [
          el("h3", {}, _("Custom Commands")),
          el(
            "p",
            { class: "muted" },
            read.error
              ? format(_("The custom commands could not be read: %s"), read.error)
              : _("No custom commands configured in UCI (`luci.@command[*]`).")
          ),
        ])
      );
      return;
    }

    for (const [secId, spec] of cmds) {
      const argInput = spec.param === "1"
        ? el("input", { type: "text", placeholder: _("Arguments..."), class: "input-select" })
        : null;
      const runBtn = el(
        "button",
        {
          type: "button",
          class: "btn-primary btn-sm",
          onclick: async () => {
            const extra = argInput ? argInput.value : "";
            // One dialog, with the command line as the broker reads it now.
            // The definition on this page may be older than that.
            const { res: out, cancelled } = await withBrokerConfirm(
              (confirmId) =>
                apiFetch("/api/native/commands/run", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ section_id: secId, extra_args: extra, confirm_id: confirmId }),
                }),
              {
                title: format(_("Run Custom Command: %s"), spec.name || secId),
                message: _("This executes the configured command on the router via luci-rs-broker."),
                detail: { section: secId, args: extra },
              },
              null,
              alive
            );
            if (!alive()) {
              writeDone(format(_("Command %s"), spec.name || secId), { res: out, cancelled }, alive);
              return;
            }
            if (cancelled) return;
            if (out.ok && out.json && out.json.ok && out.json.result) {
              const r = out.json.result;
              statusBanner.textContent =
                format(r.truncated ? _("Exit code: %d (%s) — the output was too long and is cut.") : _("Exit code: %d (%s)"), r.exitcode, r.command);
              statusBanner.classList.remove("hidden");
              outputPre.textContent = (r.stdout || "") + (r.stderr ? `\n--- stderr ---\n${r.stderr}` : "");
              outputPre.classList.remove("hidden");
            } else {
              statusBanner.textContent = (out.json && out.json.error && _(out.json.error)) || _("Command execution failed");
              statusBanner.classList.remove("hidden");
            }
          },
        },
        _("Run", "command button")
      );

      host.appendChild(
        el("div", { class: "card" }, [
          el("h3", {}, spec.name || secId),
          el("p", { class: "muted" }, el("code", {}, spec.command || "")),
          argInput ? el("div", { style: "margin-bottom:10px" }, argInput) : null,
          runBtn,
        ])
      );
    }

    host.appendChild(el("div", { class: "card", style: "grid-column: 1 / -1" }, [statusBanner, outputPre]));
  }

  // -------------------------------------------------------------------------
  // Native Module 3: OpenVPN Manager (`replaces` Lua CBI luci-app-openvpn)
  // -------------------------------------------------------------------------
  async function openNativeOpenVpn() {
    unmountSandbox();
    const alive = viewAlive();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const [instRead, recRead] = await Promise.all([
      nativeRead("luci-app-openvpn", "uci", "get", { config: "openvpn" }),
      nativeRead("luci-app-openvpn", "uci", "get", { config: "openvpn_recipes" }),
    ]);
    if (!alive()) return;

    const instances = instRead.result.values || {};
    const recipes = recRead.result.values || {};
    const write = (what, object, method, params) =>
      nativeWrite(what, "luci-app-openvpn", object, method, params, alive);

    const listCard = el("div", { class: "card", style: "grid-column: 1 / -1" }, [
      el("h3", {}, _("OpenVPN Instances (Native luci-rs — zero Lua)")),
    ]);

    const entries = Object.entries(instances).filter(([, v]) => v && v[".type"] === "openvpn");
    if (!entries.length) {
      listCard.appendChild(
        el(
          "p",
          { class: "muted" },
          instRead.error
            ? format(_("The OpenVPN instances could not be read: %s"), instRead.error)
            : _("No OpenVPN instances configured yet.")
        )
      );
    } else {
      for (const [name, cfg] of entries) {
        const enabled = cfg.enabled === "1";
        const toggleBtn = el(
          "button",
          {
            type: "button",
            class: enabled ? "btn-ghost btn-sm" : "btn-primary btn-sm",
            onclick: async () => {
              const done = await write(format(enabled ? _("Disable %s") : _("Enable %s"), name), "uci", "set", {
                config: "openvpn",
                section: name,
                values: { enabled: enabled ? "0" : "1" },
              });
              if (done && alive()) openNativeOpenVpn();
            },
          },
          enabled ? _("Disable", "service button") : _("Enable", "service button")
        );
        const restartBtn = el(
          "button",
          {
            type: "button",
            class: "btn-ghost btn-sm",
            onclick: () => write(_("Restart OpenVPN"), "rc", "init", { name: "openvpn", action: "restart" }),
          },
          _("Restart Service")
        );
        listCard.appendChild(
          el("div", { style: "display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--border-subtle)" }, [
            el("div", {}, [
              el("strong", {}, name),
              el("div", { class: "muted" }, cfg.config ? format(_("Config: %s"), cfg.config) : format(_("Dev: %s · Port: %s"), cfg.dev || "tun", cfg.port || "1194")),
            ]),
            el("div", { style: "display:flex;gap:8px" }, [toggleBtn, restartBtn]),
          ])
        );
      }
    }
    host.appendChild(listCard);

    // Upload `.ovpn` file card
    const nameInput = el("input", { type: "text", placeholder: _("instance_name (a-z, 0-9, _-)"), class: "input-select" });
    const fileInput = el("input", { type: "file", accept: ".ovpn,.conf" });
    const uploadMsg = el("div", { class: "muted", style: "margin-top:8px" }, "");
    const uploadCard = el("div", { class: "card" }, [
      el("h3", {}, _("Upload .ovpn Configuration")),
      el("div", { style: "display:flex;flex-direction:column;gap:8px" }, [
        nameInput,
        fileInput,
        el(
          "button",
          {
            type: "button",
            class: "btn-primary btn-sm",
            onclick: async () => {
              const name = nameInput.value.trim();
              const file = fileInput.files && fileInput.files[0];
              if (!/^[a-zA-Z0-9_-]+$/.test(name) || !file) {
                uploadMsg.textContent = _("Provide a valid instance name and .ovpn file.");
                return;
              }
              const dest = `/etc/openvpn/${name}.ovpn`;
              const uploaded = await withBrokerConfirm(
                (confirmId) => {
                  const fd = new FormData();
                  fd.append("filename", dest);
                  fd.append("chmod", "0600");
                  if (confirmId) fd.append("confirm_id", confirmId);
                  fd.append("filedata", file);
                  return apiFetch("/api/app/luci-app-openvpn/upload", { method: "POST", body: fd });
                },
                {
                  title: _("Confirm file upload (luci-app-openvpn)"),
                  message: _("Writing this file requires confirmation."),
                  detail: { path: dest, bytes: file.size },
                },
                null,
                alive
              );
              if (!writeDone(format(_("Upload of %s"), dest), uploaded, alive)) return;
              const added = await write(format(_("%s is uploaded, but its instance was not created"), dest), "uci", "add", {
                config: "openvpn",
                type: "openvpn",
                name,
                values: { config: dest, enabled: "0" },
              });
              if (added && alive()) openNativeOpenVpn();
            },
          },
          _("Upload & Create Instance")
        ),
        uploadMsg,
      ]),
    ]);
    host.appendChild(uploadCard);

    // Create from OpenWrt recipe card
    const recipeNames = Object.entries(recipes);
    if (recipeNames.length) {
      const rNameInput = el("input", { type: "text", placeholder: "new_instance", class: "input-select" });
      const rSel = el("select", { class: "input-select" });
      for (const [rk, rv] of recipeNames) {
        rSel.appendChild(el("option", { value: rk }, `${rk} — ${(rv && rv._description) || ""}`));
      }
      host.appendChild(
        el("div", { class: "card" }, [
          el("h3", {}, _("Create from Recipe")),
          el("div", { style: "display:flex;flex-direction:column;gap:8px" }, [
            rNameInput,
            rSel,
            el(
              "button",
              {
                type: "button",
                class: "btn-primary btn-sm",
                onclick: async () => {
                  const n = rNameInput.value.trim();
                  if (!/^[a-zA-Z0-9_-]+$/.test(n)) return;
                  const tpl = Object.assign({}, recipes[rSel.value] || {});
                  for (const k of Object.keys(tpl)) {
                    if (k.startsWith(".") || k.startsWith("_")) delete tpl[k];
                  }
                  tpl.enabled = "0";
                  const added = await write(format(_("Create %s"), n), "uci", "add", {
                    config: "openvpn",
                    type: "openvpn",
                    name: n,
                    values: tpl,
                  });
                  if (added && alive()) openNativeOpenVpn();
                },
              },
              _("Create Instance")
            ),
          ]),
        ])
      );
    }
  }

  // -------------------------------------------------------------------------
  // Native Module 4: Declarative Native Plugin Renderer (`luci-rs-plugin-sdk`)
  // -------------------------------------------------------------------------
  async function openDeclarativePlugin(pluginId) {
    unmountSandbox();
    const alive = viewAlive();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const res = await apiFetch(`/api/plugins/${encodeURIComponent(pluginId)}/manifest`);
    if (!alive()) return;
    if (!res.ok || !res.json || !res.json.ok || !res.json.result) {
      host.appendChild(el("div", { class: "card" }, format(_("Failed to load native plugin manifest: %s"), failure(res))));
      return;
    }
    const m = res.json.result;
    const appId = m.app_id;
    if (m.has_static_ui) {
      host.classList.add("hidden");
      openPluginPage(pluginId, _(m.title));
      return;
    }

    if (m.description) {
      host.appendChild(
        el("div", { class: "card", style: "grid-column: 1 / -1" }, [
          el("h3", {}, _(m.title)),
          el("p", { class: "muted" }, _(m.description)),
        ])
      );
    }

    for (const sec of (m.sections || [])) {
      if (sec.kind === "ubus-summary") {
        const card = el("div", { class: "card" }, [el("h3", {}, _(sec.title))]);
        const read = await nativeRead(appId, sec.ubus_object, sec.ubus_method, sec.params);
        if (!alive()) return;
        const data = read.result;
        if (read.error) card.appendChild(el("p", { class: "muted" }, format(_("This could not be read: %s"), read.error)));
        for (const f of read.error ? [] : sec.fields || []) {
          card.appendChild(
            el("div", { style: "display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border-subtle)" }, [
              el("span", { class: "muted" }, _(f.label)),
              el("strong", {}, String(data[f.key] ?? "—")),
            ])
          );
        }
        host.appendChild(card);
      } else if (sec.kind === "uci-form") {
        const card = el("div", { class: "card" }, [el("h3", {}, _(sec.title))]);
        const read = await nativeRead(appId, "uci", "get", { config: sec.config, section: sec.section });
        if (!alive()) return;
        if (read.error) {
          // No form: saving it would replace the unknown values with blanks.
          card.appendChild(el("p", { class: "muted" }, format(_("The settings could not be read: %s"), read.error)));
          host.appendChild(card);
          continue;
        }
        const vals = read.result.values || {};
        const inputs = {};
        for (const f of (sec.fields || [])) {
          const cur = vals[f.option] ?? "";
          let ctrl;
          if (f.field_type === "toggle") {
            ctrl = el("input", { type: "checkbox" });
            ctrl.checked = cur === "1" || cur === true;
          } else if (f.field_type === "select") {
            ctrl = el("select", { class: "input-select" });
            for (const opt of (f.options || [])) {
              const o = el("option", { value: opt }, _(opt));
              if (opt === cur) o.selected = true;
              ctrl.appendChild(o);
            }
          } else {
            ctrl = el("input", {
              type: f.field_type === "secret" ? "password" : f.field_type === "number" ? "number" : "text",
              placeholder: _(f.placeholder || ""),
              value: f.field_type === "secret" ? "" : String(cur),
            });
          }
          inputs[f.option] = { ctrl, type: f.field_type };
          card.appendChild(el("label", { class: "field", style: "margin-bottom:10px" }, [el("span", {}, _(f.label)), ctrl]));
        }
        card.appendChild(
          el(
            "button",
            {
              type: "button",
              class: "btn-primary btn-sm",
              onclick: async () => {
                const nextVals = {};
                for (const [k, info] of Object.entries(inputs)) {
                  if (info.type === "toggle") nextVals[k] = info.ctrl.checked ? "1" : "0";
                  else if (info.type !== "secret" || info.ctrl.value) nextVals[k] = info.ctrl.value;
                }
                await nativeWrite(
                  _(sec.title),
                  appId,
                  "uci",
                  "set",
                  { config: sec.config, section: sec.section, values: nextVals },
                  alive
                );
              },
            },
            _("Stage Changes")
          )
        );
        host.appendChild(card);
      } else if (sec.kind === "actions") {
        const row = el("div", { style: "display:flex;flex-wrap:wrap;gap:8px" });
        for (const b of (sec.buttons || [])) {
          row.appendChild(
            el(
              "button",
              {
                type: "button",
                class: b.danger ? "btn-danger btn-sm" : "btn-primary btn-sm",
                onclick: async () => {
                  if (b.confirm) {
                    const ok = await requestShellConfirm(_(b.label), format(_("Execute %s.%s?"), b.ubus_object, b.ubus_method), b.params || {}, alive);
                    if (!ok) return;
                  }
                  await nativeWrite(
                    _(b.label),
                    appId,
                    b.ubus_object,
                    b.ubus_method,
                    b.params,
                    alive,
                    b.confirm ? OWN_DIALOG : null
                  );
                },
              },
              _(b.label)
            )
          );
        }
        host.appendChild(el("div", { class: "card" }, [el("h3", {}, _(sec.title)), row]));
      }
    }
  }

  // -------------------------------------------------------------------------
  // Pages that a plugin brings along (`static_dir`, `/app/<id>/`)
  // -------------------------------------------------------------------------
  // The open one, `{ id, title, frame, asking }`, or null. It is not a sandbox:
  // it has the origin of the shell and all the rights of the session. The shell
  // asks two things for it when the broker wants them before it signs a ticket
  // (`/api/plugins/<id>/ws-ticket`): the password once more, and a
  // confirmation. `asking` is the document in the frame whose question is open.
  let pluginPage = null;
  const pluginBase = (id) => `/app/${encodeURIComponent(id)}/`;

  function openPluginPage(id, title) {
    const frame = el("iframe", {
      class: "sandbox-frame plugin-frame",
      sandbox: "allow-scripts allow-same-origin",
      referrerpolicy: "no-referrer",
      title,
    });
    pluginPage = { id, title, frame, asking: null };
    // Each time: the page may load itself again.
    frame.addEventListener("load", () => {
      if (!pluginPage || pluginPage.frame !== frame) return;
      if (closeStrayPlugin()) return;
      dropOldQuestion();
      syncThemeToPlugin();
      tellPlugin({ type: "luci-rs:csrf", csrf: state.csrf });
    });
    frame.src = `${pluginBase(id)}index.html?mode=luci-rs`;
    $("stage").appendChild(frame);
  }

  // Whether the frame shows a page of the plugin that was opened. Before the
  // first one is there it does not, and neither does it show one when the
  // gateway has answered with an error, which is JSON. An address that may not
  // be read is of another origin or of the browser's own page for an error.
  function showsPlugin() {
    try {
      const { contentWindow, contentDocument } = pluginPage.frame;
      const { origin, pathname } = contentWindow.location;
      return (
        origin === window.location.origin &&
        pathname.startsWith(pluginBase(pluginPage.id)) &&
        contentDocument.contentType === "text/html"
      );
    } catch {
      return false;
    }
  }

  // The token, the theme and the questions are for the plugin whose name the
  // operator has clicked. A frame that has gone elsewhere is closed. This keeps
  // plugins apart that behave; it stops none, as they are part of this origin.
  function closeStrayPlugin() {
    if (showsPlugin()) return false;
    const { title } = pluginPage;
    unmountSandbox();
    showPolicyBanner(format(_("%s went to another address or could not be loaded, and was closed. Open it again from the menu."), title));
    // Its own request may have been refused because the session has ended.
    checkSession();
    return true;
  }

  // A question is nobody's when the document that asked it is gone. One that
  // the page asked while it was loading is its own.
  function dropOldQuestion() {
    if (!pluginPage.asking || pluginPage.asking === pluginPage.frame.contentDocument) return;
    pluginPage.asking = null;
    cancelAllShellConfirms();
  }

  function tellPlugin(message) {
    pluginPage.frame.contentWindow.postMessage(message, window.location.origin);
  }

  function syncThemeToPlugin() {
    if (!pluginPage || !showsPlugin()) return;
    const { mode, surface } = state.theme;
    tellPlugin({ type: "luci-rs:theme", mode, surface, ...colorsInForce() });
  }

  // The colours that the theme gives now, so that no page needs the palettes.
  const PLUGIN_COLORS = {
    canvas: "--bg-canvas",
    surface: "--bg-surface",
    elevated: "--bg-elevated",
    subtle: "--bg-subtle",
    input: "--bg-input",
    border: "--border-subtle",
    border_strong: "--border-strong",
    text: "--text-primary",
    text_secondary: "--text-secondary",
    text_muted: "--text-muted",
    accent: "--accent-fill",
    on_accent: "--on-accent",
  };
  function colorsInForce() {
    const probe = document.body.appendChild(el("i"));
    // Who asks for less motion has a transition on every element (tokens.css). A
    // colour that is read at once would still be the one before.
    probe.style.setProperty("transition", "none", "important");
    const style = getComputedStyle(probe);
    const colors = {};
    for (const [name, token] of Object.entries(PLUGIN_COLORS)) {
      probe.style.color = `var(${token})`;
      // tokens.css gives some by their light. A page gets the usual notation.
      if (/^(color|oklab)\(/.test(style.color)) probe.style.color = `color-mix(in srgb, var(${token}) 100%, black)`;
      const parts = /^color\(srgb (\S+) (\S+) (\S+)\)$/.exec(style.color);
      const byte = (part) => Math.round(255 * Math.min(1, Math.max(0, part)));
      colors[name] = parts ? `rgb(${parts.slice(1).map(byte).join(", ")})` : style.color;
    }
    probe.remove();
    return { dark: getComputedStyle(document.documentElement).colorScheme === "dark", colors };
  }
  // In the mode "auto" the colours change with the system.
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", syncThemeToPlugin);

  // A question of the page. It gets one answer in every case, and there is one
  // question at a time.
  async function handlePluginMessage(msg) {
    if (closeStrayPlugin()) return;
    const page = pluginPage;
    if (msg.type === "luci-rs:plugin:session-ended") {
      checkSession();
      return;
    }
    const ask =
      msg.type === "luci-rs:plugin:step-up-required" ? askPluginPassword
      : msg.type === "luci-rs:plugin:confirm-required" ? askPluginConfirm
      : null;
    if (!ask) return;
    const profile = typeof msg.profile === "string" ? msg.profile.slice(0, 64) : "";
    const doc = page.frame.contentDocument;
    const alive = () => pluginPage === page && page.frame.contentDocument === doc;
    let answer = null;
    dropOldQuestion();
    if (!page.asking) {
      page.asking = doc;
      if (pluginNotice && $("policy-banner").textContent === pluginNotice) showPolicyBanner(null);
      answer = await ask(page, profile, msg.confirm_id, alive);
      if (page.asking === doc) page.asking = null;
    }
    if (alive()) tellPlugin(answer || { type: "luci-rs:plugin:cancelled", profile });
  }

  // Why the last question came to nothing. The next one takes the text away,
  // but no other notice of the shell.
  let pluginNotice = null;
  function showPluginFailure(title, res) {
    pluginNotice = plainText(format(_("%s: %s"), title, failure(res)));
    showPolicyBanner(pluginNotice);
  }

  // The requests of a plugin's page do not go through apiFetch(). It says when
  // one was refused because the session has ended, or belongs to a log-in in
  // another tab by now.
  async function checkSession() {
    const csrf = state.csrf;
    const { ok, json } = await apiFetch("/api/auth/session", { cache: "no-store" });
    if (ok && csrf && csrf === state.csrf && json?.result?.csrf && json.result.csrf !== csrf) loadShellAgain();
  }

  // The broker asks rpcd twice for one password and gives it 10 s each time.
  const VERIFY_TIMEOUT_MS = 30000;
  async function askPluginPassword({ title }, profile, _confirmId, alive) {
    const message = format(_("%s needs your password again to open a session (%s)."), title, profile);
    let failed = null;
    // A password that is found right counts for the whole session for a while,
    // so a question that was given up does not leave its request behind.
    const check = async (password, givenUp) => {
      const ctl = new AbortController();
      const stop = () => ctl.abort();
      const timer = setTimeout(stop, VERIFY_TIMEOUT_MS);
      givenUp.addEventListener("abort", stop);
      let res;
      try {
        res = await apiFetch("/api/auth/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password }),
          signal: ctl.signal,
        });
      } finally {
        clearTimeout(timer);
        givenUp.removeEventListener("abort", stop);
      }
      if (res.status === 401) return _("The password is wrong. Please try again.");
      if (!res.ok) failed = res;
      return null;
    };
    const entered = await requestShellPassword(_("Enter your password again"), message, alive, check);
    if (!entered || !alive()) return null;
    if (!failed) return { type: "luci-rs:plugin:step-up-verified", profile };
    showPluginFailure(title, failed);
    return null;
  }

  // What the dialog names comes from the page. The broker holds it against the
  // confirmation, so an id that stands for anything else is not approved.
  async function askPluginConfirm({ id, title }, profile, confirmId, alive) {
    if (typeof confirmId !== "string") return null;
    const message = format(_("%s is about to open a session with special rights on this device."), title);
    if (!(await requestShellConfirm(_("Confirm Privileged Action"), message, { plugin: title, profile }, alive))) return null;
    if (!alive()) return null;
    const res = await apiFetch("/api/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm_id: confirmId, plugin_ws: { plugin_id: id, profile } }),
    });
    if (!alive()) return null;
    if (res.ok) return { type: "luci-rs:plugin:confirmed", profile, confirm_id: confirmId };
    showPluginFailure(title, res);
    return null;
  }

  const trimRoute = (route) => String(route || "").replace(/^\/+|\/+$/g, "");

  // Resolves a menu route to the page behind it (`firstchild` / `alias`
  // entries carry the resolved `target`).
  function resolveRouteEntry(route) {
    const clean = trimRoute(route);
    const find = (r) => state.flatRoutes.find((e) => e.route === r) || state.hiddenPages.get(r);
    const direct = find(clean);
    if (direct) return direct;
    const indexed = state.routeIndex.get(clean);
    return indexed && indexed.node.target ? find(indexed.node.target) : undefined;
  }

  // A page and the path segments after its route. LuCI hands those to the
  // view as arguments: "admin/services/unbound/zone-details/<section>" is the
  // page "…/zone-details" editing that section. Only a view takes arguments.
  // "." and ".." are no arguments: in an address a browser takes them away.
  const DOT_SEGMENT = /^(?:\.|%2e){1,2}$/i;
  function resolveRouteWithArgs(route) {
    const clean = trimRoute(route);
    const entry = resolveRouteEntry(clean);
    if (entry) return { entry, args: [] };
    const parts = clean.split("/");
    if (parts.length > 24 || !parts.every((p) => /^[A-Za-z0-9._~%@:+,=-]{1,128}$/.test(p) && !DOT_SEGMENT.test(p))) {
      return null;
    }
    for (let n = parts.length - 1; n >= 3; n--) {
      const base = parts.slice(0, n).join("/");
      const page = resolveRouteEntry(base);
      if (page && page.route === base && page.action && page.action.type === "view") {
        return { entry: page, args: parts.slice(n) };
      }
    }
    return null;
  }

  const pagePath = (route, args) => (args && args.length ? `${route}/${args.join("/")}` : route);

  function activePath() {
    return pagePath(state.activeRoute, state.activeArgs);
  }

  // The start page of LuCI: "/cgi-bin/luci", "/cgi-bin/luci/admin" and the
  // status overview, which has a page of its own here.
  const HOME_ROUTES = ["", "admin", "admin/status/overview"];
  function isHomeRoute(route) {
    return HOME_ROUTES.includes(route) && !resolveRouteEntry(route);
  }

  // Never the address itself: a page chose it, and the banner speaks for the
  // interface.
  function showPageUnavailable(route) {
    console.warn("luci-rs: no page at", JSON.stringify(String(route).slice(0, 160)));
    showPolicyBanner(_("This page is not available on this device."));
  }

  // Where an address of stock LuCI leads: the path of a page, "overview" for
  // the Dashboard, null when this device has no page there.
  function pathForPage(route) {
    if (isHomeRoute(route)) return "overview";
    const found = resolveRouteWithArgs(route);
    return found && pagePath(found.entry.route, found.args);
  }

  function openPath(path) {
    if (path === "overview") openOverview();
    else openRoute(path);
  }

  // A link inside a page. Unlike a hand-typed address, a link to a page this
  // device does not have keeps the current page open.
  function followPageLink(raw) {
    const route = trimRoute(raw);
    const path = pathForPage(route);
    if (path) openPath(path);
    else showPageUnavailable(route);
  }

  // The frame of the current page went to an address of stock LuCI. Open
  // that page. When it is the current one, or when this device has none at
  // that address, load the current page again: its frame holds only the stub
  // now.
  function followFrameNavigation(msg) {
    let route = msg.route;
    if (typeof route !== "string") {
      const relative = typeof msg.relative === "string" ? msg.relative : "";
      // "?x=y" asked from a page is the page itself.
      if (!relative || relative === state.channelAppId) {
        remountSandbox();
        return;
      }
      // "plugins/x" asked from "admin/statistics/collectd" is
      // "admin/statistics/plugins/x", as in the address bar of stock LuCI.
      const parent = state.channelParams.get("route").split("/").slice(0, -1).join("/");
      route = `${parent}/${relative}`;
    }
    route = trimRoute(route.slice(0, 512));
    const path = pathForPage(route);
    if (path && path !== activePath()) {
      openPath(path);
      return;
    }
    remountSandbox();
    if (!path && state.channelAppId) showPageUnavailable(route);
  }

  // Whether an address leads to luci-rs itself. Next to stock LuCI, port 80 of
  // this host belongs to that. In its place luci-rs has the HTTP port too, and
  // sends a browser on to the origin of the shell.
  function isThisInterface(url) {
    if (url.origin === window.location.origin) return true;
    if (url.hostname !== window.location.hostname) return false;
    // Before the device has named its ports, any of them may be its own.
    if (!state.serverModeKnown) return true;
    const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
    const mode = state.serverMode;
    return port === mode.httpsPort || (!mode.coexist && port === mode.httpPort);
  }

  // Opens an address of another host or service in a new tab for a page. Never
  // an address of this interface: a page must not get a document of its choice
  // opened in the origin of the shell.
  function openExternalLink(raw) {
    let url;
    try {
      url = new URL(String(raw));
    } catch {
      return;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return;
    if (isThisInterface(url)) return;
    window.open(url.href, "_blank", "noopener,noreferrer");
  }

  function openRoute(route, highlightTerm) {
    const resolved = resolveRouteWithArgs(route);
    if (!resolved) {
      openOverview();
      return;
    }
    const entry = resolved.entry;
    state.activeRoute = entry.route;
    state.activeArgs = resolved.args;
    state.activeAppId = entry.appId;
    showPolicyBanner(null);
    renderBreadcrumb(entry.trail);
    renderRouteTabs(entry.route);
    const address = `#/${activePath()}`;
    if (window.location.hash !== address) {
      // Another address of this very page, of a section or of a page that is
      // replaced: it gives way. With an entry of its own in the history,
      // "Back" would lead from there to here again and again.
      const shown = trimRoute(window.location.hash.slice(1));
      const same = shown && resolveRouteWithArgs(shown);
      if (same && pagePath(same.entry.route, same.args) === activePath()) {
        history.replaceState(null, "", address);
      } else {
        window.location.hash = address;
      }
    }
    highlightActiveNav();

    // Dispatch built-in native replacements (`replaces` for commands.ut, openvpn.lua,
    // Web Server (luci-rs), uHTTPd and ttyd notices, and declarative SDK plugins)
    if (entry.action && entry.action.type === "native") {
      if (entry.action.path === "commands") {
        openNativeCommands();
        return;
      }
      if (entry.action.path === "openvpn") {
        openNativeOpenVpn();
        return;
      }
      if (entry.action.path === "luci-rs") {
        openNativeLuciRsSettings();
        return;
      }
      if (entry.action.path === "uhttpd-notice") {
        openNativeUhttpdNotice();
        return;
      }
      if (entry.action.path === "ttyd-notice") {
        openNativeTtydNotice();
        return;
      }
      if (entry.action.path && entry.action.path.startsWith("plugin:")) {
        openDeclarativePlugin(entry.action.path.slice("plugin:".length));
        return;
      }
    }

    const params = new URLSearchParams({
      route: entry.route,
      view: (entry.action && entry.action.path) || "",
      lang: state.lang,
    });
    if (highlightTerm) params.set("highlight", highlightTerm);
    if (resolved.args.length) params.set("args", resolved.args.join("/"));
    mountSandbox(entry.appId, params);
  }

  // Out-of-iframe confirmation modal. Prompts are bounded, shown one at a time,
  // and cancelled immediately on navigation (`unmountSandbox`) or logout so a
  // prompt from an unmounted app can never approve over another screen.
  const MAX_CONFIRM_QUEUE = 16;
  const confirmQueue = [];
  let confirmOpen = false;
  let activeConfirmCancel = null;
  // What had the focus before the first of several dialogs in a row.
  let confirmReturnFocus = null;

  function cancelAllShellConfirms() {
    if (typeof activeConfirmCancel === "function") {
      const fn = activeConfirmCancel;
      activeConfirmCancel = null;
      fn();
    }
    while (confirmQueue.length) {
      const item = confirmQueue.shift();
      if (item && typeof item.resolve === "function") item.resolve(false);
    }
  }

  // `alive` (optional) tells whether the page that asked is still mounted. A
  // request of a page the operator has left is answered "no" without a
  // dialog: its handler may still be running when the next page is up.
  function requestShellConfirm(title, message, detailObj, alive) {
    return requestShellDialog({ title, message, detailObj, alive });
  }

  // The same dialog with a field for the password. It stays while `check` looks
  // at what was entered, so that nobody types it into the page behind. What
  // `check` returns is the reason to ask again, or null. Resolves with false
  // when the operator has given up; the signal that `check` gets as well tells
  // it. The field may be empty: an account of OpenWrt has no password until one
  // is set.
  function requestShellPassword(title, message, alive, check) {
    return requestShellDialog({ title, message, alive, check });
  }

  function requestShellDialog(item) {
    if (confirmQueue.length >= MAX_CONFIRM_QUEUE || (typeof item.alive === "function" && !item.alive())) {
      return Promise.resolve(false);
    }
    return new Promise((resolve) => {
      confirmQueue.push({ ...item, resolve });
      showNextShellConfirm();
    });
  }

  // Tab stays in the dialog: what lies behind it gets no key.
  const BEHIND_DIALOG = ["app-shell", "theme-popover", "pending-drawer", "cmdk-backdrop"];
  function setBehindDialog(on) {
    for (const id of BEHIND_DIALOG) $(id).inert = on;
  }
  // Enter and Space go to "Cancel" unless the operator moves the focus.
  function focusConfirm() {
    $($("confirm-password-row").classList.contains("hidden") ? "confirm-cancel" : "confirm-password").focus();
  }

  // How long "Confirm" stays disabled after a dialog appears, and the pause
  // before the next queued one. A dialog that pops up under a double click, or
  // right where the previous one was, must not be approved by that click.
  const CONFIRM_ARM_MS = 600;
  const CONFIRM_NEXT_MS = 250;

  function showNextShellConfirm() {
    if (confirmOpen) return;
    let next = confirmQueue.shift();
    while (next && typeof next.alive === "function" && !next.alive()) {
      next.resolve(false);
      next = confirmQueue.shift();
    }
    if (!next) return;
    confirmOpen = true;

    const backdrop = $("confirm-backdrop");
    $("confirm-title").textContent = plainText(next.title || _("Confirm Privileged Action"));
    $("confirm-message").textContent = plainText(
      next.message || _("A sandboxed app requested a high-risk router operation.")
    );
    $("confirm-detail").textContent = plainText(
      typeof next.detailObj === "string" ? next.detailObj : JSON.stringify(next.detailObj ?? null, null, 2)
    );
    const password = $("confirm-password");
    password.value = "";
    $("confirm-detail").classList.toggle("hidden", Boolean(next.check));
    $("confirm-password-row").classList.toggle("hidden", !next.check);
    backdrop.classList.remove("hidden");

    const okBtn = $("confirm-ok");
    okBtn.className = next.check ? "btn-primary" : "btn-danger";
    let armTimer;
    const arm = () => {
      okBtn.disabled = true;
      armTimer = setTimeout(() => {
        okBtn.disabled = false;
      }, CONFIRM_ARM_MS);
    };
    arm();
    if (!confirmReturnFocus) confirmReturnFocus = document.activeElement;
    setBehindDialog(true);
    focusConfirm();

    let settled = false;
    const givenUp = new AbortController();
    const cleanup = (val) => {
      if (settled) return;
      settled = true;
      if (!val) givenUp.abort();
      clearTimeout(armTimer);
      // What was asked may hold a password as well.
      $("confirm-detail").textContent = "";
      password.value = "";
      password.onkeydown = null;
      okBtn.disabled = password.disabled = false;
      activeConfirmCancel = null;
      backdrop.classList.add("hidden");
      setBehindDialog(false);
      okBtn.onclick = null;
      $("confirm-cancel").onclick = null;
      next.resolve(val);
      setTimeout(() => {
        confirmOpen = false;
        showNextShellConfirm();
        if (!confirmOpen) returnConfirmFocus();
      }, CONFIRM_NEXT_MS);
    };
    activeConfirmCancel = () => cleanup(false);
    okBtn.onclick = async (ev) => {
      // The second click of a double click is not an answer.
      if (okBtn.disabled || (ev && ev.detail > 1)) return;
      if (next.check) {
        okBtn.disabled = password.disabled = true;
        const again = await next.check(password.value, givenUp.signal);
        if (settled) return;
        if (again) {
          $("confirm-message").textContent = plainText(again);
          password.value = "";
          password.disabled = false;
          password.focus();
          // Not at once: a second Enter would send the empty field.
          arm();
          return;
        }
      }
      cleanup(true);
    };
    password.onkeydown = (ev) => {
      if (ev.key === "Enter" && !ev.repeat && !ev.isComposing) okBtn.click();
    };
    $("confirm-cancel").onclick = () => cleanup(false);
  }

  // The keyboard goes back to where it was before the dialog, unless the
  // operator or the answer has moved it meanwhile. Not under an open menu:
  // the page taking the focus would close it.
  function returnConfirmFocus() {
    const back = confirmReturnFocus;
    confirmReturnFocus = null;
    const at = document.activeElement;
    const free = !at || at === document.body || $("confirm-backdrop").contains(at);
    if (back && back.isConnected && free && $("nav-catcher").classList.contains("hidden")) back.focus();
  }

  // Broker-held confirmation flow for high-risk requests.
  //
  // `send(confirmId)` issues the request (first with `null`). When the broker
  // answers HTTP 428 with a `confirm_id`, the operator is asked in the shell's
  // own dialog; on "Confirm" the shell approves that id through
  // `POST /api/confirm` and repeats the same request once with it. The id is
  // bound to the session and to the exact request and is used up by the
  // repeat. Nothing a sandboxed app sends can stand in for this.
  //
  // `prompt` is `{ title, message, detail }`.
  //
  // An acceptance covers what its dialog showed, is used once, and ends when
  // its page is left. `accepted` is for a request the operator has already
  // said yes to in another dialog: the `brokerWords()` of the answer that
  // dialog was made from, or OWN_DIALOG. It takes the place of the dialog only
  // while the broker still says the same.
  //
  // `alive` (optional) tells whether the page the request came from is still
  // open. Once it is not, nothing more is asked, approved or sent for it. The
  // request that carries the approval is the last step: what it started goes
  // on without its page.
  //
  // Returns `{ res, cancelled }`; `res` is never null.
  async function withBrokerConfirm(send, prompt, accepted, alive) {
    const gone = () => typeof alive === "function" && !alive();
    const left = { res: { status: 0, ok: false, json: null }, cancelled: true };
    if (gone()) return left;
    let expired = false;
    let res = await send(null);
    for (;;) {
      if (!needsConfirm(res)) return { res, cancelled: false };
      if (gone()) return left;
      if (!isCovered(res.json, accepted)) {
        // What the broker says about the action wins over what the caller
        // said, and comes first: it is what the confirmation is bound to.
        const said = brokerFields(res.json);
        const message = res.json.error ? _(res.json.error) : prompt.message;
        const yes = await requestShellConfirm(
          prompt.title,
          expired ? format(_("The confirmation expired before it was used. %s"), message) : message,
          { ...said, ...prompt.detail, ...said },
          alive
        );
        if (!yes || gone()) return left;
      }
      const confirmId = String(res.json.confirm_id);
      const approval = await apiFetch("/api/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm_id: confirmId }),
      });
      if (gone()) return left;
      if (approval.ok) {
        res = await send(confirmId);
        if (!needsConfirm(res)) return { res, cancelled: false };
      } else if (approval.status === 404) {
        res = await send(null);
      } else {
        return { res: approval, cancelled: false };
      }
      // The confirmation was too late. The broker has described the request
      // anew, and the operator reads it anew.
      accepted = null;
      expired = true;
    }
  }

  function needsConfirm(res) {
    return Boolean(res.status === 428 && res.json && res.json.requires_confirm && res.json.confirm_id);
  }

  // What the broker says about an action it wants confirmed, e.g. the real
  // `path` behind a link, beside its reason.
  function brokerFields(json) {
    const r = json && json.result;
    return r && typeof r === "object" && !Array.isArray(r) ? r : {};
  }

  // Reason and fields as one text, to compare them with what a dialog showed.
  function brokerWords(json) {
    return JSON.stringify([(json && json.error) || "", brokerFields(json)]);
  }

  // Stands for a dialog that the shell made from the request itself before it
  // asked the broker. It covers the request unless the broker names a field.
  const OWN_DIALOG = "shell";

  function isCovered(json, accepted) {
    if (accepted === OWN_DIALOG) return Object.keys(brokerFields(json)).length === 0;
    return accepted === brokerWords(json);
  }

  const SETS_PASSWORD = ["luci.setPassword", "rpc-sys.password_set"];

  // One sandbox-originated RPC call, with the confirmation flow when the
  // broker demands it. The dialog shows exactly the fields that are sent.
  // `accepted`: see withBrokerConfirm(); several calls of one batch share the
  // dialog that listed them.
  async function brokerRpcCall(appId, object, method, params, accepted, alive) {
    const callParams = params && typeof params === "object" ? params : {};
    const answer = await withBrokerConfirm(
      (confirmId) =>
        apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ object, method, params: callParams, confirm_id: confirmId }),
        }),
      {
        title: format(_("Confirm %s action"), appId),
        message: _("This privileged action requires confirmation."),
        detail: { app: appId, object, method, params: callParams },
      },
      accepted,
      alive
    );
    if (answer.res.ok && SETS_PASSWORD.includes(`${object}.${method}`)) refreshPasswordNotice();
    return answer;
  }

  // Both return "" or, when there was no usable answer, the reason. What is
  // shown on the Web Server page must come from the device, not from defaults.
  async function refreshServerMode() {
    const { ok, json } = await apiFetch("/api/server/mode");
    if (!ok || !json || !json.ok || !json.result) return (json && json.error && _(json.error)) || _("no answer");
    const r = json.result;
    const liveCoexist = typeof r.live_coexist === "boolean" ? r.live_coexist : Boolean(r.coexist);
    const livePort = Number(r.live_https_port || r.https_port || (liveCoexist ? 8443 : 443));
    state.serverMode = {
      coexist: liveCoexist,
      httpsPort: livePort,
      httpPort: Number(r.live_http_port || r.http_port || 80),
      redirectHttps: r.redirect_https !== false,
      listenAddr: String(r.listen_addr || "0.0.0.0"),
      policyMode: String(r.policy_mode || "enforcing"),
      allowedHosts: Array.isArray(r.allowed_hosts) ? r.allowed_hosts : [],
      ttydUpstream: String(r.ttyd_upstream || "ws://127.0.0.1:7681/ws"),
      uhttpdInstalled: Boolean(r.uhttpd_installed),
      uhttpdRunning: Boolean(r.uhttpd_running),
    };
    state.serverModeKnown = true;
    return "";
  }

  async function refreshTlsStatus() {
    const { ok, json } = await apiFetch("/api/server/tls");
    const known = Boolean(ok && json && json.ok && json.result);
    state.tlsStatus = known ? json.result : null;
    return known ? "" : (json && json.error && _(json.error)) || _("no answer");
  }

  function buildTargetOriginUrl(targetPort) {
    const rawHost = window.location.hostname || "127.0.0.1";
    const host = rawHost.includes(":") && !rawHost.startsWith("[") ? `[${rawHost}]` : rawHost;
    const hash = window.location.hash || "";
    const portSuffix = Number(targetPort) === 443 ? "" : `:${targetPort}`;
    return `https://${host}${portSuffix}/${hash}`;
  }

  async function triggerServerModeSwitch(errBox, btn) {
    const replaceLuci = state.serverMode.coexist;
    const targetPort = replaceLuci ? 443 : 8443;
    if (errBox) {
      errBox.classList.add("hidden");
      errBox.textContent = "";
    }

    const alive = viewAlive();
    const fail = (text) => {
      if (errBox && alive()) {
        errBox.textContent = text;
        errBox.classList.remove("hidden");
      } else {
        showPolicyBanner(text);
      }
    };
    const prompt = {
      title: replaceLuci ? _("Replace LuCI on port 443?") : _("Restore LuCI coexistence on port 8443?"),
      message: replaceLuci
        ? _("uhttpd will be stopped and disabled, luci-rs will take over HTTPS :443 (and HTTP :80 -> :443 redirect), and your browser will redirect automatically. If port 443 fails to bind, luci-rs rolls back to :8443.")
        : _("luci-rs will move back to HTTPS :8443, uhttpd will be re-enabled on :80/:443, and your browser will redirect automatically."),
      detail: {
        action: replaceLuci ? "replace_luci_on_443" : "restore_coexist_8443",
        target_https_port: targetPort,
        http_redirect_port: replaceLuci ? 80 : null,
        uhttpd: replaceLuci ? "stop + disable" : "enable + start",
        automatic_rollback: true,
      },
    };
    if (!(await requestShellConfirm(prompt.title, prompt.message, prompt.detail, alive))) return;

    if (btn) btn.disabled = true;
    // Leaving the page stops this up to the request with the approval. Then
    // the server moves, and this browser follows it from whatever page is open.
    const { res, cancelled } = await withBrokerConfirm(
      (confirmId) =>
        apiFetch("/api/server/mode", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            replace_luci: replaceLuci,
            https_port: targetPort,
            http_port: 80,
            redirect_https: true,
            confirm_id: confirmId,
          }),
        }),
      prompt,
      OWN_DIALOG,
      alive
    );
    if (btn) btn.disabled = false;
    if (cancelled) {
      writeDone(_("Switch of the server port"), { res, cancelled }, alive);
      return;
    }

    if (!res.ok || !res.json || !res.json.ok) {
      fail((res.json && res.json.error && _(res.json.error)) || _("Failed to switch server port"));
      return;
    }

    const r = res.json.result || {};
    const finalPort = Number(r.https_port || targetPort);
    const targetUrl = buildTargetOriginUrl(finalPort);
    const healthUrl = `${targetUrl.split("#")[0]}api/health`;

    $("redirect-title").textContent = replaceLuci
      ? _("Replacing LuCI on port 443…")
      : _("Restoring coexistence on port 8443…");
    $("redirect-message").textContent =
      format(_("Waiting for luci-rs on %s and redirecting automatically (your session stays signed in)…"), targetUrl);
    const link = $("redirect-link");
    link.href = targetUrl;
    link.textContent = format(_("Open %s now"), targetUrl);
    $("redirect-backdrop").classList.remove("hidden");

    // The broker answers before it moves the server, so the outcome is read
    // from the two addresses. The new one says when luci-rs has arrived in
    // the new mode (uhttpd, which may still hold that port, does not answer
    // like luci-rs). This one comes back in the old mode when the switch was
    // undone. A browser that does not yet accept the certificate on the new
    // port cannot ask there; it goes over once this address has been silent
    // for longer than an undone switch takes.
    const wantCoexist = !replaceLuci;
    const sameOrigin = new URL(targetUrl).origin === window.location.origin;
    const startedAt = Date.now();
    let wasDown = false;
    let downSince = 0;
    let finished = false;
    const go = () => {
      if (finished) return;
      finished = true;
      window.location.replace(targetUrl);
    };
    const undone = () => {
      if (finished) return;
      finished = true;
      $("redirect-backdrop").classList.add("hidden");
      fail(
        _("The switch did not take effect: luci-rs still answers on this address in the previous mode. The system log (luci-rs-broker) names the reason.")
      );
      refreshServerMode();
    };
    link.addEventListener("click", () => {
      finished = true;
    });
    while (!finished) {
      await new Promise((resolve) => setTimeout(resolve, SWITCH_POLL_MS));
      const [here, there] = await Promise.all([
        probeHealth("/api/health"),
        sameOrigin ? null : probeHealth(healthUrl),
      ]);
      if (finished) return;
      const now = Date.now();
      if (there && there.coexist === wantCoexist) return go();
      if (here) {
        if (wasDown) return here.coexist === wantCoexist ? go() : undone();
        if (now - startedAt > SWITCH_UNDONE_MS) return undone();
      } else {
        if (!wasDown || !downSince) downSince = now;
        wasDown = true;
        if (now - downSince > SWITCH_UNDONE_MS) return go();
      }
    }
  }

  const SWITCH_POLL_MS = 400;
  // Longer than the broker waits for the moved server before it undoes the
  // switch (about 12 s in all).
  const SWITCH_UNDONE_MS = 14000;

  // `/api/health` of luci-rs at `url`, or null: no answer, not luci-rs, or
  // the broker behind it is away.
  async function probeHealth(url) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 1500);
    try {
      const r = await fetch(url, { cache: "no-store", credentials: "omit", signal: ctl.signal });
      if (!r.ok) return null;
      const j = await r.json();
      return j && typeof j.coexist === "boolean" ? j : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  // Native Module: Services -> Web Server (luci-rs)
  async function openNativeLuciRsSettings() {
    unmountSandbox();
    const alive = viewAlive();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";
    host.appendChild(
      el(
        "div",
        { class: "lrs-page" },
        el("div", { class: "lrs-card" }, el("span", { class: "muted" }, _("Loading luci-rs Web Server settings…")))
      )
    );

    const [modeProblem, tlsProblem, sessRes] = await Promise.all([
      refreshServerMode(),
      refreshTlsStatus(),
      apiFetch("/api/auth/sessions"),
    ]);
    if (!alive()) return;
    if (modeProblem) {
      // The form would hold default values, and saving would store them.
      host.textContent = "";
      host.appendChild(
        el("div", { class: "lrs-page" }, [
          el("section", { class: "lrs-card" }, [
            el("div", { class: "banner banner-danger", role: "alert" }, format(_("The settings could not be read: %s"), modeProblem)),
            el("div", { class: "lrs-actions" }, [
              el("button", { type: "button", class: "btn-primary", onclick: openNativeLuciRsSettings }, _("Try again")),
            ]),
          ]),
        ])
      );
      return;
    }

    const s = state.serverMode;
    const t = state.tlsStatus || {};
    const sessions = (sessRes.ok && sessRes.json && sessRes.json.result && sessRes.json.result.sessions) || [];

    host.textContent = "";
    const page = el("div", { class: "lrs-page" });
    const topGrid = el("div", { class: "lrs-grid-2" });

    // Card 1: Port & Coexistence Mode
    const modeErr = el("div", { class: "banner banner-danger hidden", role: "alert" });
    const switchBtn = el(
      "button",
      {
        type: "button",
        class: s.coexist ? "btn-primary" : "btn-ghost",
        onclick: () => triggerServerModeSwitch(modeErr, switchBtn),
      },
      s.coexist ? _("Replace LuCI on port 443") : _("Restore LuCI coexistence (port 8443)")
    );
    topGrid.appendChild(
      el("section", { class: "lrs-card" }, [
        el("div", { class: "lrs-card-head" }, [
          el("h3", {}, _("Web Server & Port Mode")),
          el(
            "span",
            { class: s.coexist ? "lrs-badge" : "lrs-badge lrs-badge-ok" },
            format(s.coexist ? _("Coexistence (:%d)") : _("Primary (:%d)"), s.httpsPort)
          ),
        ]),
        el("div", { class: "lrs-kv" }, [
          el("div", { class: "lrs-kv-row" }, [
            el("span", { class: "muted" }, _("Active HTTPS port")),
            el("code", {}, `${s.listenAddr}:${s.httpsPort}`),
          ]),
          el("div", { class: "lrs-kv-row" }, [
            el("span", { class: "muted" }, _("HTTP redirect")),
            el(
              "span",
              {},
              s.coexist
                ? _("Handled by uHTTPd")
                : s.redirectHttps
                ? format(_("Port %d → HTTPS %d"), s.httpPort, s.httpsPort)
                : _("Disabled")
            ),
          ]),
          el("div", { class: "lrs-kv-row" }, [
            el("span", { class: "muted" }, _("Legacy LuCI (uHTTPd)")),
            el(
              "span",
              { class: s.uhttpdRunning ? "lrs-badge lrs-badge-ok" : "lrs-badge" },
              !s.uhttpdInstalled ? _("Not installed") : s.uhttpdRunning ? _("Running") : _("Stopped")
            ),
          ]),
        ]),
        el(
          "p",
          { class: "server-desc muted" },
          s.coexist
            ? _("Stops and disables uHTTPd, switches luci-rs to HTTPS :443 (with HTTP :80 redirect), and redirects your browser automatically. Rolls back to :8443 if port 443 cannot be bound.")
            : _("Moves luci-rs back to HTTPS :8443 and re-enables uHTTPd on :80/:443 (if installed).")
        ),
        modeErr,
        el("div", { class: "lrs-actions" }, [switchBtn]),
      ])
    );

    // Card 2: TLS Certificate & ACME Integration
    const tlsErr = el("div", { class: "banner banner-danger hidden", role: "alert" });
    const tlsOk = el("div", { class: "banner banner-ok hidden", role: "status" });
    const runTlsAction = async (source, domain, title, msg) => {
      tlsErr.classList.add("hidden");
      tlsOk.classList.add("hidden");
      const { res, cancelled } = await withBrokerConfirm(
        (confirmId) =>
          apiFetch("/api/server/tls", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              source,
              acme_domain: domain || null,
              confirm_id: confirmId,
            }),
          }),
        {
          title,
          message: msg,
          detail: {
            action: source,
            acme_domain: domain || null,
            target: t.tls_cert || "/etc/luci-rs/cert.pem",
          },
        },
        null,
        alive
      );
      if (!alive() && !writeDone(_("TLS certificate"), { res, cancelled }, alive)) return;
      if (cancelled) return;
      if (!res.ok || !res.json || !res.json.ok) {
        tlsErr.textContent = (res.json && res.json.error && _(res.json.error)) || _("TLS update failed");
        tlsErr.classList.remove("hidden");
        return;
      }
      const r = res.json.result || {};
      const loaded = r.reloaded !== false;
      const problems = [];
      if (!loaded) {
        problems.push(_("The web server could not be told to load the certificate. It uses the one from before until it is restarted."));
      }
      if (r.warning) problems.push(_(String(r.warning)));
      if (problems.length && alive()) {
        // Not followed by a new drawing of the page, which would remove it.
        tlsErr.textContent = problems.join(" ");
        tlsErr.classList.remove("hidden");
      } else if (problems.length) {
        showPolicyBanner(problems.join(" "));
      }
      if (problems.length || !alive()) return;
      tlsOk.textContent =
        source === "acme"
          ? format(_("ACME certificate for %s installed and reloaded. Future renewals sync automatically."), domain)
          : source === "self-signed"
          ? _("Self-signed certificate regenerated and reloaded.")
          : _("TLS certificate reloaded from disk.");
      tlsOk.classList.remove("hidden");
      setTimeout(() => {
        if (alive()) openNativeLuciRsSettings();
      }, 900);
    };

    const acmeCerts = Array.isArray(t.acme_certs) ? t.acme_certs : [];
    const tlsBadgeText = t.acme_domain
      ? format(_("ACME: %s"), t.acme_domain)
      : t.tls_source === "custom"
      ? _("Custom PEM")
      : _("Self-signed");

    const tlsChildren = [
      el("div", { class: "lrs-card-head" }, [
        el("h3", {}, _("TLS Certificate & ACME")),
        el("span", { class: t.acme_domain ? "lrs-badge lrs-badge-ok" : "lrs-badge" }, tlsBadgeText),
      ]),
      el("div", { class: "lrs-kv" }, [
        el("div", { class: "lrs-kv-row" }, [
          el("span", { class: "muted" }, _("Certificate file")),
          el("code", {}, t.tls_cert || "/etc/luci-rs/cert.pem"),
        ]),
        el("div", { class: "lrs-kv-row" }, [
          el("span", { class: "muted" }, _("SHA-256 fingerprint")),
          el("code", {}, t.fingerprint ? `${t.fingerprint.slice(0, 24)}…` : "—"),
        ]),
        el("div", { class: "lrs-kv-row" }, [
          el("span", { class: "muted" }, _("OpenWrt ACME package")),
          el(
            "span",
            { class: t.acme_installed ? "lrs-badge lrs-badge-ok" : "lrs-badge" },
            t.acme_installed ? _("Installed") : _("Not installed")
          ),
        ]),
      ]),
    ];

    if (t.acme_installed) {
      if (acmeCerts.length) {
        const sel = el(
          "select",
          { class: "input-select" },
          acmeCerts.map((c) => {
            const label = c.domain + " — " + (c.ready ? (c.active ? _("Active", "certificate") : _("Ready", "certificate")) : _("Not issued yet"));
            const opt = el("option", { value: c.domain }, label);
            if (c.active) opt.selected = true;
            return opt;
          })
        );
        const installBtn = el(
          "button",
          {
            type: "button",
            class: "btn-primary btn-sm",
            onclick: () => {
              const domain = sel.value;
              runTlsAction(
                "acme",
                domain,
                _("Install ACME TLS certificate?"),
                format(_("Copy the issued ACME certificate for %s into /etc/luci-rs and hot-reload luci-rs TLS (auto-renewals will sync via /etc/hotplug.d/acme/99-luci-rs)."), domain)
              );
            },
          },
          _("Install ACME Certificate")
        );
        const syncInstallState = () => {
          const cur = acmeCerts.find((c) => c.domain === sel.value);
          installBtn.disabled = !(cur && cur.ready);
        };
        sel.addEventListener("change", syncInstallState);
        syncInstallState();

        tlsChildren.push(
          el("div", { class: "lrs-field" }, [
            el("label", {}, _("Discovered ACME Certificates")),
            sel,
            el(
              "small",
              {},
              _("Certificates issued by OpenWrt ACME are atomically installed into /etc/luci-rs (0640 root:luci-rs) and automatically synced on renewal.")
            ),
          ]),
          el("div", { class: "lrs-actions" }, [
            installBtn,
            resolveRouteEntry("admin/services/acme")
              ? el(
                  "button",
                  {
                    type: "button",
                    class: "btn-ghost btn-sm",
                    onclick: () => openRoute("admin/services/acme"),
                  },
                  _("Open Services › ACME")
                )
              : null,
          ])
        );
      } else {
        tlsChildren.push(
          el(
            "p",
            { class: "server-desc muted" },
            _("OpenWrt ACME is installed, but no issued certificates were found yet. Configure and issue a domain certificate in Services › ACME, then install it here with one click.")
          ),
          resolveRouteEntry("admin/services/acme")
            ? el("div", { class: "lrs-actions" }, [
                el(
                  "button",
                  {
                    type: "button",
                    class: "btn-primary btn-sm",
                    onclick: () => openRoute("admin/services/acme"),
                  },
                  _("Configure in Services › ACME")
                ),
              ])
            : null
        );
      }
    } else {
      tlsChildren.push(
        el(
          "p",
          { class: "server-desc muted" },
          _("Install OpenWrt's acme + luci-app-acme packages to manage Let's Encrypt certificates here, or place your own PEM files in /etc/luci-rs/cert.pem and /etc/luci-rs/key.pem.")
        )
      );
    }

    const tlsFooterBtns = [
      el(
        "button",
        {
          type: "button",
          class: "btn-ghost btn-sm",
          onclick: () =>
            runTlsAction("reload", null, _("Reload the TLS certificate?"), _("Loads the certificate files of luci-rs again.")),
        },
        _("Reload TLS from Disk")
      ),
    ];
    if (t.acme_domain || t.tls_source !== "self-signed") {
      tlsFooterBtns.push(
        el(
          "button",
          {
            type: "button",
            class: "btn-ghost btn-sm",
            onclick: () =>
              runTlsAction(
                "self-signed",
                null,
                _("Revert to self-signed TLS certificate?"),
                _("Disconnects ACME sync for luci-rs, generates a new self-signed certificate in /etc/luci-rs, and reloads TLS.")
              ),
          },
          _("Revert to Self-Signed")
        )
      );
    }
    tlsChildren.push(tlsErr, tlsOk, el("div", { class: "lrs-actions" }, tlsFooterBtns));
    topGrid.appendChild(
      el(
        "section",
        { class: "lrs-card" },
        tlsProblem
          ? [
              el("div", { class: "lrs-card-head" }, [el("h3", {}, _("TLS Certificate & ACME"))]),
              el("p", { class: "server-desc muted" }, format(_("The state of the certificate is not available: %s"), tlsProblem)),
            ]
          : tlsChildren
      )
    );
    page.appendChild(topGrid);

    // Card 3: Listener, Security Policy & Terminal Settings
    const cfgErr = el("div", { class: "banner banner-danger hidden", role: "alert" });
    const cfgOk = el("div", { class: "banner banner-ok hidden", role: "status" });
    const listenInput = el("input", { type: "text", value: s.listenAddr, placeholder: "0.0.0.0" });
    const policySelect = el("select", {}, [
      el("option", { value: "enforcing" }, _("Enforcing — strict per-app Capability Firewall (Recommended)")),
      el("option", { value: "learning" }, _("Learning — allow & log ACL suggestions")),
      el("option", { value: "admin-unrestricted" }, _("Admin Unrestricted — operator rpcd ACL only")),
    ]);
    policySelect.value = s.policyMode || "enforcing";
    const ttydInput = el("input", {
      type: "text",
      value: s.ttydUpstream,
      placeholder: "ws://127.0.0.1:7681/ws",
    });
    const hostsInput = el(
      "textarea",
      { placeholder: _("One hostname or IP per line (leave empty to allow any valid Host header)") },
      (s.allowedHosts || []).join("\n")
    );

    const saveCfgBtn = el(
      "button",
      {
        type: "button",
        class: "btn-primary",
        onclick: async () => {
          cfgErr.classList.add("hidden");
          cfgOk.classList.add("hidden");
          const hosts = hostsInput.value
            .split(/[\s,]+/)
            .map((x) => x.trim())
            .filter(Boolean);
          // Two ways to lock oneself out. The server refuses them as well;
          // here the operator learns why before anything is sent.
          const bare = (h) => {
            const t = String(h).trim().toLowerCase();
            if (t.startsWith("[")) return t.slice(1).replace(/\](?::\d+)?$/, "");
            // `router.lan.` is the full form of `router.lan`.
            return (t.split(":").length === 2 ? t.replace(/:\d+$/, "") : t).replace(/\.$/, "");
          };
          const here = bare(window.location.hostname);
          const loopback = (h) => h === "localhost" || h === "::1" || /^127\./.test(h);
          let refusal = "";
          if (hosts.length && !hosts.map(bare).includes(here)) {
            refusal =
              format(_("The allowed hosts must include the name this page is open under (%s). Without it the gateway would refuse this browser's next request."), here);
          } else if (loopback(bare(listenInput.value)) && !loopback(here)) {
            refusal =
              _("A loopback listen address would make the interface unreachable from this browser.");
          }
          if (refusal) {
            cfgErr.textContent = refusal;
            cfgErr.classList.remove("hidden");
            return;
          }
          saveCfgBtn.disabled = true;
          // Read once: the dialog shows what is sent, also when it comes a
          // second time and the form has changed under it.
          const settings = {
            listen_addr: listenInput.value.trim(),
            policy_mode: policySelect.value,
            allowed_hosts: hosts,
            ttyd_upstream: ttydInput.value.trim(),
          };
          const { res, cancelled } = await withBrokerConfirm(
            (confirmId) =>
              apiFetch("/api/server/config", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ...settings, confirm_id: confirmId }),
              }),
            {
              title: _("Save luci-rs Server Settings?"),
              message:
                _("Updates /etc/config/luci-rs. Changing listen address, allowed hosts, or ttyd upstream restarts the luci-rs gateway."),
              detail: settings,
            },
            null,
            alive
          );
          saveCfgBtn.disabled = false;
          if (!alive()) {
            writeDone(_("Web Server settings"), { res, cancelled }, alive);
            return;
          }
          if (cancelled) return;
          if (!res.ok || !res.json || !res.json.ok) {
            cfgErr.textContent = (res.json && res.json.error && _(res.json.error)) || _("Failed to save settings");
            cfgErr.classList.remove("hidden");
            return;
          }
          const r = res.json.result || {};
          cfgOk.textContent = r.restarting_gateway
            ? _("Settings saved. Gateway is restarting to apply listener changes…")
            : _("Settings saved and applied.");
          cfgOk.classList.remove("hidden");
          refreshServerMode();
        },
      },
      _("Save Server Settings")
    );

    page.appendChild(
      el("section", { class: "lrs-card" }, [
        el("div", { class: "lrs-card-head" }, [
          el("h3", {}, _("Listener, Security Policy & Terminal")),
          el("span", { class: "lrs-badge" }, "/etc/config/luci-rs"),
        ]),
        el("div", { class: "lrs-form" }, [
          el("label", { class: "lrs-field" }, [
            _("Listen address"),
            listenInput,
            el(
              "small",
              {},
              _("0.0.0.0 (all IPv4), :: (IPv4+IPv6), or a specific LAN IP to keep the WebUI off WAN.")
            ),
          ]),
          el("label", { class: "lrs-field" }, [
            _("Capability Firewall policy mode"),
            policySelect,
            el("small", {}, _("Applies immediately on broker reload without dropping active sessions.")),
          ]),
          el("label", { class: "lrs-field" }, [
            _("ttyd WebSocket upstream"),
            ttydInput,
            el("small", {}, _("Local ttyd endpoint behind /ws/app/luci-app-ttyd.")),
          ]),
          el("label", { class: "lrs-field" }, [
            _("Allowed Host headers (optional)"),
            hostsInput,
            el("small", {}, _("Restricts accepted Host/:authority values and adds them to generated TLS SANs.")),
          ]),
        ]),
        cfgErr,
        cfgOk,
        el("div", { class: "lrs-actions" }, [
          saveCfgBtn,
          el(
            "button",
            {
              type: "button",
              class: "btn-ghost",
              onclick: openThemePopover,
            },
            _("Appearance & Color Accent…")
          ),
        ]),
      ])
    );

    // Card 4: Active WebUI Sessions
    const sessRows = sessions.map((item) => {
      const mins = Math.max(0, Math.round(Number(item.remaining_secs || 0) / 60));
      return el("tr", {}, [
        el("td", {}, [
          el("strong", {}, item.username || "—"),
          item.current
            ? el("span", { class: "lrs-badge lrs-badge-ok", style: "margin-left:8px" }, _("Current", "session"))
            : null,
        ]),
        el("td", {}, el("code", {}, item.client_ip || "—")),
        el("td", { class: "muted" }, format(N_(mins, "%d min left", "%d min left"), mins)),
        el(
          "td",
          { style: "text-align:right" },
          item.current
            ? el("span", { class: "muted" }, _("This browser"))
            : el(
                "button",
                {
                  type: "button",
                  class: "btn-danger btn-sm",
                  onclick: async () => {
                    const res = await apiFetch("/api/auth/sessions/revoke", {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({ mgmt_id: item.mgmt_id }),
                    });
                    const done = writeDone(_("Revoke session"), { res, cancelled: false }, alive);
                    if (done && alive()) openNativeLuciRsSettings();
                  },
                },
                _("Revoke", "session button")
              )
        ),
      ]);
    });
    page.appendChild(
      el("section", { class: "lrs-card" }, [
        el("div", { class: "lrs-card-head" }, [
          el("h3", {}, _("Active WebUI Sessions")),
          el("span", { class: "lrs-badge" }, format(N_(sessions.length, "%d active", "%d active", "sessions"), sessions.length)),
        ]),
        sessions.length
          ? el("table", { class: "lrs-table" }, [
              el(
                "thead",
                {},
                el("tr", {}, [
                  el("th", {}, _("Account")),
                  el("th", {}, _("Client IP")),
                  el("th", {}, _("Remaining", "session time")),
                  el("th", { style: "text-align:right" }, _("Action", "table heading")),
                ])
              ),
              el("tbody", {}, sessRows),
            ])
          : el("p", { class: "muted" }, _("No active sessions reported.")),
      ])
    );

    host.appendChild(page);
  }

  // Native Notice: Services -> uHTTPd (explains uHTTPd is legacy LuCI only)
  async function openNativeUhttpdNotice() {
    unmountSandbox();
    const alive = viewAlive();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";
    await refreshServerMode();
    if (!alive()) return;

    const s = state.serverMode;
    const actions = [
      el(
        "button",
        {
          type: "button",
          class: "btn-primary",
          onclick: () => openRoute("admin/services/luci-rs"),
        },
        _("Open Web Server (luci-rs) Settings")
      ),
    ];
    if (s.coexist && s.uhttpdRunning) {
      actions.push(
        el(
          "button",
          {
            type: "button",
            class: "btn-ghost",
            onclick: () => {
              const params = new URLSearchParams({
                route: "admin/services/uhttpd",
                view: "uhttpd/uhttpd",
                lang: state.lang,
              });
              mountSandbox("luci-app-uhttpd", params);
            },
          },
          _("Open legacy uHTTPd settings anyway")
        )
      );
    }

    host.appendChild(
      el("div", { class: "lrs-notice-box" }, [
        el("section", { class: "lrs-card" }, [
          el("div", { class: "lrs-card-head" }, [
            el("h3", {}, _("Legacy LuCI Web Server (uHTTPd)")),
            el(
              "span",
              { class: s.uhttpdRunning ? "lrs-badge lrs-badge-warn" : "lrs-badge" },
              s.uhttpdRunning ? _("Running (Coexistence)") : _("Stopped (Replaced by luci-rs)")
            ),
          ]),
          el(
            "p",
            {},
            _("You are currently managing this router through luci-rs. Settings for uHTTPd apply only to the legacy LuCI web server and do not change luci-rs ports, TLS certificates, or ACME integration.")
          ),
          el(
            "p",
            { class: "muted" },
            s.coexist
              ? _("luci-rs is currently running alongside uHTTPd. To switch luci-rs to port 443, install an ACME certificate, or adjust listener settings, use Services › Web Server (luci-rs).")
              : _("uHTTPd has been stopped and disabled because luci-rs is the primary WebUI on port 443. Manage ports, ACME TLS certificates, and security policy under Services › Web Server (luci-rs).")
          ),
          el("div", { class: "lrs-actions" }, actions),
        ]),
      ])
    );
  }

  // Native Notice: Services -> Terminal of `luci-app-ttyd`. The gateway sends
  // it only while no plugin replaces that page.
  function openNativeTtydNotice() {
    unmountSandbox();
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";
    const actions = [
      el(
        "button",
        {
          type: "button",
          class: "btn-primary",
          onclick: () => {
            const params = new URLSearchParams({
              route: "admin/services/ttyd/config",
              view: "ttyd/config",
              lang: state.lang,
            });
            mountSandbox("luci-app-ttyd", params);
          },
        },
        _("Open ttyd settings")
      ),
    ];
    // Where the packages can be removed. It cannot install the new terminal
    // from a file: apk refuses a signature it does not know.
    const software = "admin/system/package-manager";
    if (resolveRouteEntry(software)) {
      actions.push(
        el(
          "button",
          { type: "button", class: "btn-ghost", onclick: () => openRoute(software) },
          _("Open System › Software")
        )
      );
    }
    host.appendChild(
      el("div", { class: "lrs-notice-box" }, [
        el("section", { class: "lrs-card" }, [
          el("div", { class: "lrs-card-head" }, [
            el("h3", {}, _("Terminal for stock LuCI (ttyd)")),
            el("span", { class: "lrs-badge lrs-badge-warn" }, _("Not secure")),
          ]),
          el("div", {}, [
            el(
              "p",
              {},
              _("This is an old plugin made for stock LuCI, and it is not secure. It opens a port of its own on this device, does not use the sign-in and the access rights of luci-rs, and by default sends the password and everything you type over the network without encryption.")
            ),
            el(
              "p",
              {},
              _("Use the luci-rs-terminal package instead. Its terminal runs inside luci-rs, with the same encryption, sign-in and access rights. The package is not in the OpenWrt package lists: use firmware that includes it, or copy its .apk file to the device and install it over SSH with apk add --allow-untrusted. Then reload this page, and the new terminal takes the place of this menu entry.")
            ),
            el(
              "p",
              { class: "muted" },
              _("The new terminal does not stop the ttyd service. Switch ttyd off in its settings before you install it, or remove the packages luci-app-ttyd and ttyd.")
            ),
          ]),
          el("div", { class: "lrs-actions" }, actions),
        ]),
      ])
    );
  }

  // One staged change as rpcd reports it: [op, section, option?, value?].
  function describeChange(config, change) {
    const [op, section, option, value] = change;
    const target = [config, section, option].filter((p) => p !== undefined && p !== "").join(".");
    switch (op) {
      case "set":
      case "list-add":
      case "list-del":
        return value === undefined
          ? `${op}  ${config}.${section} = ${option}`
          : `${op}  ${target} = ${JSON.stringify(value)}`;
      case "add":
        return `add  ${config}.${section} (${option || "section"})`;
      case "remove":
        return `remove  ${target}`;
      default:
        return `${op}  ${change.slice(1).join(" ")}`;
    }
  }

  let pendingAsked = 0;
  let pendingShown = 0;
  let pendingNetwork = []; // the staged changes of /etc/config/network
  /** Shows the staged changes; the result is their number, if it is known. */
  async function refreshPending() {
    const csrf = state.csrf;
    const turn = ++pendingAsked;
    const { ok, json } = await apiFetch("/api/uci/pending");
    // The changes belong to the session that asked: showLogin() has removed
    // them if it is over.
    if (!ok || !json || !json.ok || csrf !== state.csrf) return null;
    const changes = (json.result && json.result.changes && json.result.changes.changes) || {};
    const stagedBy = (json.result && json.result.staged_by_app) || {};
    const count = Object.values(changes).reduce(
      (acc, list) => acc + (Array.isArray(list) ? list.length : 0),
      0
    );
    // Answers can overtake each other: what was asked later is newer.
    if (turn < pendingShown) return count;
    pendingShown = turn;
    pendingNetwork = Array.isArray(changes.network) ? changes.network.filter(Array.isArray) : [];
    $("pending-count").textContent = String(count);
    $("pending-btn").classList.toggle("hidden", count === 0 && applyState.phase !== "confirming");
    const body = $("pending-body");
    body.textContent = "";
    if (!count) {
      body.textContent = _("No pending changes.");
    }
    for (const [config, list] of Object.entries(changes)) {
      if (!Array.isArray(list) || !list.length) continue;
      const box = document.createElement("div");
      box.className = "pending-config";
      const head = document.createElement("h4");
      head.textContent = `/etc/config/${config}`;
      const apps = Array.isArray(stagedBy[config]) ? stagedBy[config] : [];
      if (apps.length) {
        const by = document.createElement("span");
        by.className = "pending-apps";
        by.textContent = format(_("changed by %s"), apps.join(", "));
        head.appendChild(by);
      }
      box.appendChild(head);
      for (const change of list) {
        if (!Array.isArray(change)) continue;
        const line = document.createElement("span");
        line.className = `pending-line op-${String(change[0]).replace(/[^a-z-]/g, "")}`;
        line.textContent = describeChange(config, change);
        box.appendChild(line);
      }
      body.appendChild(box);
    }
    $("pending-apply").disabled = count === 0 || applyRuns();
    $("pending-revert").disabled = count === 0 || applyRuns();
    return count;
  }

  function openPendingDrawer() {
    // An apply may end after its session: nothing opens over the log-in form.
    if (!state.csrf) return;
    closeThemePopover();
    $("pending-drawer").classList.remove("hidden");
  }

  // -------------------------------------------------------------------------
  // Applying staged UCI changes.
  //
  // The changes are applied with rpcd's rollback: rpcd restores the previous
  // configuration unless the apply is confirmed within `rollback_secs`. The
  // shell confirms, from here, as soon as the device answers again. That proves
  // the operator can still reach the device with the new configuration. The
  // shell owns the confirmation for applies started from a page as well, so it
  // does not depend on that page staying open.
  // -------------------------------------------------------------------------
  const APPLY_HOLDOFF_MS = 4000; // time for services to pick up the new settings
  const ROLLBACK_SECS = 90; // the broker's UCI_ROLLBACK_SECS
  // `starting`: the request that starts an apply has no answer yet.
  const applyState = { phase: "idle", starting: false, deadline: 0, promise: null };
  const applyRuns = () => applyState.starting || applyState.phase === "confirming";
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function setPendingStatus(kind, text) {
    const el = $("pending-status");
    el.className = `drawer-status ${kind || ""}`.trim();
    el.textContent = text || "";
    el.classList.toggle("hidden", !text);
  }

  // Confirms the apply `id`, or learns what became of it. The broker takes the
  // confirmation for that one only: this may be asked long after others came.
  async function confirmOnce(id) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 5000);
    try {
      const res = await apiFetch("/api/uci/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ apply_id: id }),
        signal: ctl.signal,
      });
      if (res.status === 401) return "unauth";
      const said = res.ok && res.json && res.json.result;
      if (!said) return "retry"; // for one, the device is not reachable (yet)
      if (said.confirmed === true) return "confirmed";
      if (said.outcome !== "restored") return "unknown";
      return said.own ? "restored" : "left"; // it was another session's
    } finally {
      clearTimeout(timer);
    }
  }

  // The committed setting is public. Re-read it only after confirmation,
  // never during the rollback period. Reload keeps the current route hash.
  // `alive` belongs to the page that was open at the click.
  async function checkAppliedLanguage(session, alive, result) {
    if (!session || result?.language_staged === false) return;
    if (result?.configs && !result.configs.includes("luci")) return;
    const page = alive() ? activePath() : null;
    for (let left = 3; session === state.csrf; ) {
      const { ok, json } = await apiFetch("/api/ui/language", { cache: "no-store" });
      if (session !== state.csrf) return;
      const known = ok && json?.ok && json.setting;
      if (known && json.lang !== state.lang) {
        // Another page may hold input that a reload would lose, and that of a
        // plugin a session.
        if (activePath() === page && !pluginPage) window.location.reload();
        else showPolicyBanner(_("The language was changed. Reload this browser tab to see it."));
        return;
      }
      // The setting could not be read, or the answer is from before the change.
      const settled = known && !(result?.language_staged && json.setting === state.languageSetting);
      if (settled || !--left) return;
      await sleep(1200);
    }
  }

  // The device takes up a new host name some time after the apply.
  async function refreshHostname(session, result) {
    if (result?.configs && !result.configs.includes("system")) return;
    for (const pause of [0, APPLY_HOLDOFF_MS]) {
      await sleep(pause);
      if (session !== state.csrf) return;
      const { ok, json } = await apiFetch("/api/ui/language", { cache: "no-store" });
      if (ok) showHostname(json?.hostname);
    }
  }

  // `apply`: its `id` and the `secs` that are left. `alive`: of the page that
  // was open when it was sent, null for an apply that was found waiting when
  // the shell started. `unknown`: the text for an apply whose answer was lost,
  // when nobody can tell what became of it.
  function startConfirmLoop(apply, alive, unknown, result) {
    const session = state.csrf;
    applyState.phase = "confirming";
    applyState.deadline = Date.now() + apply.secs * 1000;
    const tick = setInterval(() => {
      if (applyState.phase !== "confirming" || Date.now() > applyState.deadline) return;
      const left = Math.max(0, Math.ceil((applyState.deadline - Date.now()) / 1000));
      const doing = unknown ? _("No answer yet, checking whether the changes were applied… %ds") : _("Applying configuration changes… %ds");
      setPendingStatus("", format(doing, left));
    }, 500);
    applyState.promise = (async () => {
      await sleep(Math.min(APPLY_HOLDOFF_MS, apply.secs * 500));
      let outcome;
      let opened = false;
      for (;;) {
        outcome = await confirmOnce(apply.id);
        if (outcome !== "retry") break;
        const over = Date.now() - applyState.deadline;
        if (over >= 0) {
          if (unknown) break;
          if (state.csrf !== session) {
            outcome = "left";
            break;
          }
          // Only the device knows what became of it: a log-in at a new address
          // keeps the changes, and this address is gone for good then.
          setPendingStatus("warn", _("The device does not answer at this address. If somebody signed in at its new address in time, the changes are kept. Otherwise the previous configuration comes back."));
          if (!opened && over > 15000) {
            opened = true;
            openPendingDrawer();
          }
        }
        await sleep(over < 0 ? 1000 : 3000);
      }
      clearInterval(tick);
      if (outcome === "left" || (outcome === "unknown" && !unknown)) {
        // Nothing this session has to do with, or could say anything about.
        applyState.phase = "idle";
        setPendingStatus("", "");
        if (state.csrf) refreshPending();
        return false;
      }
      if (outcome === "unauth") {
        applyState.phase = "idle";
        setPendingStatus("", "");
        // Unless somebody has signed in again by now.
        if (!state.csrf) showLogin(_("Session expired during apply confirmation. Please sign in again."));
        return false;
      }
      if (outcome === "confirmed") {
        applyState.phase = "confirmed";
        setPendingStatus("ok", _("Configuration changes applied."));
        checkAppliedLanguage(session, alive || viewAlive(), result);
        refreshTheme();
        refreshHostname(session, result);
        // By now a page of LuCI waits for the rollback and for nothing else.
        if (alive && Date.now() > applyState.deadline) reloadOpenPage(alive);
      } else if (outcome !== "restored") {
        applyState.phase = "idle";
        setPendingStatus("err", unknown);
        openPendingDrawer();
      } else {
        // rpcd has restored the previous configuration and staged the changes
        // again.
        applyState.phase = "rolled-back";
        setPendingStatus(
          "warn",
          _("The device could not be reached in time after applying the changes, so the previous configuration was restored. The changes are still pending: edit them, apply again, or revert.")
        );
        openPendingDrawer();
      }
      refreshPending();
      refreshShownDhcp();
      return outcome === "confirmed";
    })();
    return applyState.promise;
  }

  // Whether a staged change of an interface can cut off who is connected
  // through it: it goes, or gets another address.
  function endsConnection([op, , option, value]) {
    if (op === "remove" && !option) return true;
    if (option === "disabled") return op === "set" && value === "1";
    return op !== "list-add" && ["proto", "ipaddr", "netmask"].includes(option);
  }

  // The interfaces this browser comes in by, none when the device cannot say it.
  async function inboundInterfaces() {
    const { ok, json } = await apiFetch("/api/app/luci-rs-shell/exec", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ command: "/usr/libexec/luci-peeraddr", args: [], timeout_secs: 10 }),
    });
    try {
      const names = JSON.parse(ok && json.ok ? json.result.stdout : "{}").inbound_interfaces;
      return Array.isArray(names) ? names : [];
    } catch {
      return []; // not the answer of that script
    }
  }

  // Before an apply from the panel: does it change the interface this browser
  // comes in by? Then the operator is asked, as LuCI's own "Save & Apply" on a
  // page does. False when the answer is no, or when the session ended. A device
  // that cannot say it is no reason to refuse, the previous configuration
  // comes back in any case.
  async function mayCutConnection() {
    const session = state.csrf;
    const agreed = new Set();
    let inbound = null;
    for (;;) {
      // Another tab may have staged more, also while the question was open.
      await refreshPending();
      if (state.csrf !== session) return false;
      const risky = pendingNetwork.filter(endsConnection);
      if (!risky.length) return true;
      if (!inbound) {
        inbound = await inboundInterfaces();
        if (state.csrf !== session) return false;
        continue; // that took a moment
      }
      const own = risky.filter(([, section]) => inbound.includes(section));
      const lines = own.map((change) => describeChange("network", change));
      if (lines.every((line) => agreed.has(line))) return true;
      const yes = await requestShellConfirm(
        _("Connectivity change"),
        format(_("This changes \"%s\", the interface this browser is connected through. If the device gets another address, sign in there within %d seconds. Otherwise the previous configuration comes back."), own[0][1], ROLLBACK_SECS),
        lines.join("\n")
      );
      if (!yes || state.csrf !== session) return false;
      for (const line of lines) agreed.add(line);
    }
  }

  // "Save & Apply" of the panel. The question is part of the apply: nothing
  // else is applied or reverted meanwhile. Null when there is no apply.
  async function applyFromPanel() {
    if (applyRuns()) return null;
    applyState.starting = true;
    $("pending-apply").disabled = true;
    $("pending-revert").disabled = true;
    setPendingStatus("", _("Starting configuration apply…"));
    let may = false;
    try {
      may = await mayCutConnection();
    } finally {
      applyState.starting = false;
    }
    if (may) return uciApply("luci-rs-shell", true);
    setPendingStatus("", "");
    $("pending-apply").disabled = false;
    $("pending-revert").disabled = false;
    if (state.csrf) refreshPending();
    return null;
  }

  // Starts an apply on behalf of `appId`. Returns the API response.
  async function uciApply(appId, rollback) {
    if (applyRuns()) {
      return { ok: false, status: 409, json: { ok: false, error: _("an apply is already in progress") } };
    }
    setPendingStatus("", _("Starting configuration apply…"));
    applyState.starting = true;
    $("pending-apply").disabled = true;
    $("pending-revert").disabled = true;
    const session = state.csrf;
    const alive = viewAlive();
    const id = randomNonce();
    let res;
    try {
      res = await apiFetch("/api/uci/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ app_id: appId, rollback, apply_id: id }),
      });
    } finally {
      applyState.starting = false;
    }
    const result = res.ok && res.json && res.json.result;
    if (res.status === 401) {
      setPendingStatus("", "");
      return res;
    }
    // The device may have applied the changes all the same, and would then
    // restore the previous configuration unless somebody confirms.
    if (res.status === 0 || res.status === 502 || res.status === 504) {
      const unknown =
        format(_("It is not known whether the changes were applied: %s. Changes that are still listed here are not in force: apply them again or revert them."), whyFailed(res));

      if (rollback && (await startConfirmLoop({ id, secs: ROLLBACK_SECS }, alive, unknown))) {
        return { ok: true, status: 200, json: { ok: true, result: { applied: true, rollback: true } } };
      }
      if (!rollback) {
        applyState.phase = "idle";
        setPendingStatus("err", unknown);
        refreshPending();
      }
      return { ok: false, status: res.status, json: { ok: false, error: unknown } };
    }
    if (!result) {
      applyState.phase = "idle";
      setPendingStatus("err", format(_("Apply failed: %s"), (res.json && res.json.error && _(res.json.error)) || res.status));
    } else if (!result.applied) {
      applyState.phase = "idle";
      setPendingStatus("", _("There are no changes to apply."));
    } else if (result.rollback) {
      startConfirmLoop({ id, secs: Number(result.rollback_secs) || ROLLBACK_SECS }, alive, null, result);
    } else {
      applyState.phase = "confirmed";
      setPendingStatus("ok", _("Configuration changes applied (without rollback)."));
      checkAppliedLanguage(session, alive, result);
      refreshTheme();
      refreshHostname(session, result);
    }
    refreshPending();
    refreshShownDhcp();
    return res;
  }

  async function uciRevert(appId) {
    if (applyRuns()) {
      return {
        ok: false,
        status: 409,
        json: { ok: false, error: _("cannot revert while an apply is being confirmed") },
      };
    }
    const res = await apiFetch("/api/uci/revert", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ app_id: appId }),
    });
    if (res.status === 401) return res;
    if (res.ok) {
      if (applyState.phase === "confirmed" || applyState.phase === "rolled-back") {
        applyState.phase = "idle";
      }
      setPendingStatus("", _("Pending changes were reverted."));
    } else {
      setPendingStatus("err", format(_("Revert failed: %s"), (res.json && res.json.error && _(res.json.error)) || res.status));
    }
    refreshPending();
    refreshShownDhcp();
    return res;
  }

  // Answer for a page that asks whether its apply is confirmed (LuCI's
  // `admin/uci/confirm` poll): 200 = confirmed, 204 = nothing waits for a
  // confirmation (after the rollback time: rolled back), 503 = ask again.
  async function applyStatusForPage() {
    if (applyState.phase === "confirming" && applyState.promise) {
      const done = await Promise.race([applyState.promise, sleep(3000).then(() => null)]);
      if (done === true) return 200;
      if (done === null) return 503;
    }
    if (applyState.phase === "confirmed") return 200;
    if (applyState.phase === "rolled-back") {
      return Date.now() >= applyState.deadline ? 204 : 503;
    }
    return 204;
  }

  // Stores a change of the theme settings. A request carries all of them, so
  // one that is built before the last answer came would write old values back:
  // what is chosen meanwhile waits and goes out as one request.
  let themeChange = null;
  let themeStoring = false;
  let themeStores = 0; // changes sent so far
  async function persistTheme(partial) {
    themeChange = { ...themeChange, ...partial };
    if (themeStoring) return;
    themeStoring = true;
    try {
      while (themeChange && state.csrf) {
        const change = themeChange;
        themeChange = null;
        await storeTheme(change);
      }
    } finally {
      themeChange = null;
      themeStoring = false;
    }
  }

  /** Reads the theme again after an apply: the System page of LuCI sets the
   * same colour. */
  async function refreshTheme() {
    const before = state.theme;
    const mine = themeStores;
    const { ok, json } = await apiFetch("/api/theme");
    if (!ok || !json || !json.ok || !json.result) return;
    // A choice made in the panel meanwhile is the newer one.
    if (themeStoring || mine !== themeStores) return;
    const theme = themeFrom(json.result);
    state.themeKnown = true;
    if (JSON.stringify(theme) === JSON.stringify(before)) return;
    state.theme = theme;
    applyThemeToDoc(document.documentElement, theme);
    applyMenuLayout();
    syncThemeToSandbox();
    renderThemeControls();
  }

  async function storeTheme(partial) {
    themeStores += 1;
    let res = null;
    if (!state.themeKnown) {
      // A request carries all options, and these are not the stored ones.
      res = await apiFetch("/api/theme");
      if (res.ok && res.json && res.json.ok && res.json.result) {
        state.theme = themeFrom(res.json.result);
        state.themeKnown = true;
      }
    }
    const next = {
      mode: partial.mode ?? state.theme.mode,
      surface: partial.surface ?? state.theme.surface,
      accent: partial.accent ?? state.theme.accent,
      ha_role_accent: partial.haRoleAccent ?? state.theme.haRoleAccent,
      menu: partial.menu ?? state.theme.menu ?? "sidebar",
    };
    if (state.themeKnown) {
      res = await apiFetch("/api/theme", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(next),
      });
    }
    const { ok, json } = res;
    const stored = Boolean(state.themeKnown && ok && json && json.ok && json.result);
    if (stored) {
      state.theme.mode = next.mode;
      state.theme.surface = next.surface;
      state.theme.accent = json.result.accent_token || next.accent;
      state.theme.effectiveAccent = json.result.effective_accent || state.theme.accent;
      state.theme.palette = json.result.palette || null;
      state.theme.haRoleAccent = next.ha_role_accent;
      state.theme.menu = (json.result.config && json.result.config.menu) || next.menu;
      applyThemeToDoc(document.documentElement, state.theme);
      applyMenuLayout();
      syncThemeToSandbox();
    }
    // Also after a failure: the controls show again what is in force.
    renderThemeControls();
    const err = $("theme-error");
    err.textContent = stored ? "" : format(_("The change was not saved: %s."), whyFailed(res));
    err.classList.toggle("hidden", stored);
    placeThemePopover();
  }

  function themePopoverOpen() {
    return !$("theme-popover").classList.contains("hidden");
  }

  // The panel is never open together with a menu, nor under the drawer of the
  // pending changes, which takes the same corner.
  function openThemePopover() {
    closeNavDropdowns();
    $("sidebar").classList.remove("open");
    $("pending-drawer").classList.add("hidden");
    $("theme-error").classList.add("hidden");
    $("theme-popover").classList.remove("hidden");
    placeThemePopover();
  }

  function closeThemePopover() {
    $("theme-popover").classList.add("hidden");
  }

  let themeKeepUntil = 0;
  function focusThemePopover() {
    $("theme-popover").querySelector("button").focus();
  }

  // Closes everything that lies over the page, except the dialogs that wait
  // for an answer.
  function closeOverlays() {
    closeNavDropdowns();
    closeThemePopover();
    $("sidebar").classList.remove("open");
    $("cmdk-backdrop").classList.add("hidden");
    $("sidebar-search-results").classList.add("hidden");
    $("pending-drawer").classList.add("hidden");
  }

  // The theme panel hangs below its button, wherever the layout puts that.
  function placeThemePopover() {
    if (!themePopoverOpen()) return;
    const pop = $("theme-popover");
    const rect = $("theme-btn").getBoundingClientRect();
    const top = Math.round(rect.bottom + 8);
    pop.style.top = top + "px";
    // On a small screen the panel scrolls inside itself.
    pop.style.maxHeight = Math.max(160, window.innerHeight - top - 8) + "px";
  }

  function renderThemeControls() {
    document.querySelectorAll("#mode-group button").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === state.theme.mode);
    });
    document.querySelectorAll("#menu-group button").forEach((btn) => {
      const on = btn.dataset.menu === (state.theme.menu || "sidebar");
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
    $("surface-select").value = state.theme.surface || "neutral";
    $("ha-accent-toggle").checked = Boolean(state.theme.haRoleAccent);

    const swatchBox = $("accent-swatches");
    swatchBox.textContent = "";
    for (const [name, hex] of PRESET_SWATCHES) {
      const b = el("button", {
        type: "button",
        class: "swatch" + (state.theme.accent === name ? " active" : ""),
        title: _(name),
        onclick: () => persistTheme({ accent: name }),
      });
      b.style.background = hex;
      swatchBox.appendChild(b);
    }
    if (state.theme.accent && state.theme.accent.startsWith("#")) {
      $("custom-hex-input").value = state.theme.accent;
      $("custom-hex-picker").value = state.theme.accent;
    }
  }

  // Largest file a page may read into memory with `fs.read_direct()`.
  const READ_DIRECT_LIMIT = 16 * 1024 * 1024;

  const STORAGE_MAX_KEYS = 64;
  const STORAGE_MAX_KEY = 256;
  const STORAGE_MAX_VALUE = 65536;
  // Characters, names and values, that one app may keep in both of its stores
  // together. A browser gives the whole tab about five million.
  const STORAGE_MAX_TOTAL = 256 * 1024;

  // What pages keep in this browser tab. With the storage switched off
  // nothing is kept, and nothing else fails.
  const pageStore = {
    keys(prefix) {
      try {
        return Object.keys(sessionStorage).filter((k) => k.startsWith(prefix));
      } catch {
        return [];
      }
    },
    get(key) {
      try {
        return sessionStorage.getItem(key);
      } catch {
        return null;
      }
    },
    // Says whether the value was stored.
    set(key, value) {
      try {
        sessionStorage.setItem(key, value);
        return true;
      } catch {
        return false;
      }
    },
    remove(key) {
      try {
        sessionStorage.removeItem(key);
      } catch {
        // Nothing was kept.
      }
    },
    clear(prefix) {
      for (const k of this.keys(prefix)) this.remove(k);
    },
  };

  function storagePrefix(appId, kind) {
    return `luci-rs:${appId}:${kind}:`;
  }

  // What a page of `appId` stored earlier in this browser tab.
  function storedItems(appId) {
    const out = {};
    for (const kind of ["local", "session"]) {
      const prefix = storagePrefix(appId, kind);
      // No prototype: "__proto__" is a name like any other here.
      out[kind] = Object.create(null);
      for (const k of pageStore.keys(prefix)) out[kind][k.slice(prefix.length)] = pageStore.get(k);
    }
    return out;
  }

  // The message channel of the page in the frame.
  //
  // Two messages arrive at the window. Neither proves who sent it, because a
  // page can send its frame to any document of this server, and neither gives
  // the sender more than a page that the shell opens.
  //  * `nav.request`: the gateway's stub document asks for the page whose
  //    address the frame went to.
  //  * `sandbox.ready`: a page document has started. The first one after a
  //    mount is the document the shell mounted (its bootstrap runs before any
  //    code of the app) and hands over the port of the channel. Every later
  //    one is another document in the same frame.
  // Everything else comes over the port.
  const RPC_BATCH_CHUNK = 32;
  const stagesChanges = (call) => call.object === "uci" && call.method !== "get" && call.method !== "changes";
  window.addEventListener("message", (ev) => {
    if (pluginPage && ev.source === pluginPage.frame.contentWindow) {
      if (ev.origin === window.location.origin && ev.data && typeof ev.data === "object") handlePluginMessage(ev.data);
      return;
    }
    const frame = $("sandbox-frame");
    if (!frame || ev.source !== frame.contentWindow || !state.channelAppId) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "nav.request") {
      followFrameNavigation(msg);
    } else if (msg.type === "sandbox.ready") {
      const port = ev.ports[0];
      if (!state.channelPort && port && msg.nonce === state.channelNonce && msg.appId === state.channelAppId) {
        state.channelPort = port;
        port.onmessage = (e) => handlePageMessage(e.data, port);
        syncThemeToSandbox();
        const storage = storedItems(state.channelAppId);
        const dhcp = showsDhcp() ? dhcpForPage() : null;
        port.postMessage({ type: "reply", id: msg.id, ok: true, i18n: state.i18n, lang: state.lang, storage, dhcp });
      } else {
        remountSandbox();
      }
    }
  });

  // Keep the absence of an error on success, including the plain OK of uci.revert.
  const bridgeError = (json, fallback) => json ? (json.error && _(json.error)) : fallback;

  // Limit each page to six of the broker's eight concurrent command slots.
  // Its other requests wait here while the previous page's commands can finish.
  const COMMANDS_PER_PAGE = 6;
  const commandPlaces = new WeakMap();
  /** Waits for a place; the result gives it back. */
  async function commandPlace(port) {
    if (!commandPlaces.has(port)) commandPlaces.set(port, { taken: 0, waiting: [] });
    const places = commandPlaces.get(port);
    if (places.taken < COMMANDS_PER_PAGE) places.taken += 1;
    else await new Promise((resolve) => places.waiting.push(resolve));
    return () => {
      const next = places.waiting.shift();
      if (next) next();
      else places.taken -= 1;
    };
  }

  // For an answer whose body nobody reads: it would hold its connection.
  function dropBody(resp) {
    if (resp.body) resp.body.cancel().catch(() => {});
  }

  // A message of the mounted page. `port` belongs to that page alone.
  async function handlePageMessage(msg, port) {
    if (!msg || typeof msg !== "object" || state.channelPort !== port) return;
    // Bound at receipt time (CRIT-01).
    const appId = state.channelAppId;
    // False once this page is unmounted. A handler that is still waiting for
    // an answer then stops: it asks nothing, approves nothing, sends nothing.
    const alive = () => state.channelPort === port;
    const csrf = state.csrf;
    const reply = (payload, transfer) => {
      if (alive()) port.postMessage({ type: "reply", id: msg.id, ...payload }, transfer || []);
    };
    // Only on the screen of the page that asked.
    const tellIfBlocked = (status, violation) => {
      if (!alive() || status !== 403 || !violation) return;
      showPolicyBanner(format(_("Capability Firewall blocked %s: %s"), appId, _(violation.reason)));
    };
    // After a confirmation that was not given. When the page went away before
    // the operator could answer (one that loads itself again does not wait
    // for its own requests), the operator is told: nobody else is left to say
    // that the action did not happen.
    const tellIfGone = () => {
      if (alive()) return;
      showPolicyBanner(
        format(_("An action of %s needed a confirmation, but its page was closed or loaded again first. It was not carried out."), appId)
      );
    };

    try {
      if (msg.type === "rpc.call") {
        const { res, cancelled } = await brokerRpcCall(
          appId,
          msg.object,
          msg.method,
          msg.params,
          null,
          alive
        );
        if (cancelled) {
          tellIfGone();
          reply({ ok: false, status: 403, error: _("Cancelled by operator") });
          return;
        }
        if (res.status === 401) return;
        tellIfBlocked(res.status, res.json && res.json.audit_violation);
        // Also when the page is gone by now: what it staged is there.
        if (stagesChanges(msg)) refreshPending();
        if (changesKea(msg)) refreshDhcp();
        reply({
          ok: Boolean(res.json && res.json.ok),
          status: res.status,
          result: res.json ? res.json.result : null,
          error: bridgeError(res.json, _("RPC error")),
        });
        return;
      }

      if (msg.type === "rpc.batch" && Array.isArray(msg.calls)) {
        // Forward only the call fields; chunk into <= 32-call slices so apps
        // reading many files at once (e.g. luci-app-acl across 25+ packages)
        // never hit the gateway's per-request batch limit.
        const calls = msg.calls.map((c) => ({
          id: c && c.id,
          object: String((c && c.object) || ""),
          method: String((c && c.method) || ""),
          params: c && c.params && typeof c.params === "object" ? c.params : {},
        }));
        // One result per call, in order. A chunk that fails as a whole gives
        // its own calls an error; the calls of the other chunks keep theirs.
        const rawResults = [];
        const stages = calls.some(stagesChanges);
        let unanswered = null;
        for (let off = 0; off < calls.length; off += RPC_BATCH_CHUNK) {
          if (!alive()) {
            if (stages) refreshPending();
            return;
          }
          const slice = calls.slice(off, off + RPC_BATCH_CHUNK);
          const res =
            unanswered ||
            (await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc-batch`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ calls: slice }),
            }));
          if (res.status === 401) return;
          // No answer at all: the remaining chunks are not sent.
          if (!res.status) unanswered = res;
          const chunkRes =
            res.ok && res.json && res.json.ok && Array.isArray(res.json.results)
              ? res.json.results
              : null;
          for (let i = 0; i < slice.length; i++) {
            rawResults.push(
              chunkRes && chunkRes[i]
                ? chunkRes[i]
                : {
                    id: slice[i].id,
                    ok: false,
                    status: res.status || 502,
                    error: (res.json && res.json.error) || _("RPC batch failed"),
                  }
            );
          }
        }
        // The batch endpoint answers 200 and reports the end of the session per call.
        if (rawResults.some((r) => endsSession(r.status, r.error, csrf))) return;

        const needConfirm = [];
        for (let i = 0; i < rawResults.length; i++) {
          const item = rawResults[i] || {};
          if (item.status === 428 && item.requires_confirm && calls[i]) needConfirm.push(i);
        }
        let batchAccepted = false;
        if (needConfirm.length > 1) {
          const summaryLines = needConfirm.map((i, idx) => {
            const c = calls[i];
            const reason = rawResults[i].error ? _(rawResults[i].error) : _("Requires confirmation");
            // As JSON: a file name may hold a line break and look like the
            // next entry of the list.
            const said = Object.entries(brokerFields(rawResults[i])).map(([k, v]) => `\n   ${k}: ${JSON.stringify(v)}`);
            const shown = JSON.stringify(c.params, null, 2).replace(/\n/g, "\n   ");
            return `${idx + 1}. ${c.object}.${c.method} — ${reason}${said.join("")}\n   ${shown}`;
          });
          batchAccepted = await requestShellConfirm(
            format(N_(needConfirm.length, "Confirm %s action (%d)", "Confirm %s actions (%d)"), appId, needConfirm.length),
            format(N_(needConfirm.length, "Review the %d privileged action before confirming:", "Review all %d privileged actions before confirming:"), needConfirm.length),
            summaryLines.join("\n\n"),
            alive
          );
        }
        const results = [];
        for (let i = 0; i < rawResults.length; i++) {
          let item = rawResults[i] || {};
          const call = calls[i];
          if (item.status === 428 && item.requires_confirm && call) {
            const single =
              needConfirm.length > 1 && !batchAccepted
                ? { cancelled: true }
                : await brokerRpcCall(
                    appId,
                    call.object,
                    call.method,
                    call.params,
                    batchAccepted ? brokerWords(item) : null,
                    alive
                  );
            if (!single.cancelled && single.res.status === 401) return;
            if (single.cancelled) {
              tellIfGone();
              // A "no" to a call that is not what the list showed any more
              // ends the rest as well.
              batchAccepted = false;
              item = { id: item.id, ok: false, status: 403, error: _("Cancelled by operator") };
            } else {
              const j = single.res.json || {};
              item = {
                id: item.id,
                ok: Boolean(j.ok),
                status: single.res.status,
                result: j.result === undefined ? null : j.result,
                error: j.error === undefined ? null : j.error,
                audit_violation: j.audit_violation,
              };
            }
          }
          results.push({
            id: item.id,
            ok: Boolean(item.ok),
            status: item.status,
            result: item.result === undefined ? null : item.result,
            error: item.error == null ? null : _(item.error),
            audit_violation: item.audit_violation,
          });
        }
        const blocked = results.find((r) => r.status === 403 && r.audit_violation);
        if (blocked) tellIfBlocked(blocked.status, blocked.audit_violation);
        if (stages) refreshPending();
        if (calls.some(changesKea)) refreshDhcp();
        reply({ ok: true, status: 200, results });
        return;
      }

      if (msg.type === "cgi.exec") {
        const leave = await commandPlace(port);
        let res;
        try {
          if (!alive()) return;
          res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/exec`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              command: msg.command,
              args: msg.args || [],
              timeout_secs: msg.timeout_secs || 120,
            }),
          });
        } finally {
          leave();
        }
        if (res.status === 401) return;
        reply({
          ok: Boolean(res.json && res.json.ok),
          status: res.status,
          result: res.json ? res.json.result : null,
          error: bridgeError(res.json, _("exec failed")),
        });
        return;
      }

      // "Generate archive" of System > Backup. Stock LuCI posts a form to
      // `cgi-backup`; here the broker runs the same command for an app that
      // holds the `cgi-io: backup` grant, and the shell saves the archive.
      if (msg.type === "cgi.backup") {
        const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/exec`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            command: "/sbin/sysupgrade",
            args: ["--create-backup", "-"],
            timeout_secs: 120,
          }),
        });
        if (res.status === 401) return;
        const out = res.ok && res.json && res.json.ok ? res.json.result : null;
        if (!alive()) return;
        if (!out || out.code !== 0 || !out.stdout_b64) {
          const why =
            (res.json && res.json.audit_violation && _(res.json.audit_violation.reason)) ||
            (res.json && res.json.error && _(res.json.error)) ||
            (out && String(out.stderr || "").trim().slice(0, 200)) ||
            `HTTP ${res.status}`;
          showPolicyBanner(format(_("The configuration backup could not be created: %s"), why));
          reply({ ok: false, status: res.status, error: why });
          return;
        }
        const raw = atob(out.stdout_b64);
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        const url = URL.createObjectURL(new Blob([bytes], { type: "application/gzip" }));
        const host = String(window.location.hostname || "OpenWrt").replace(
          /[^A-Za-z0-9._-]/g,
          "_"
        );
        const a = document.createElement("a");
        a.href = url;
        a.download = `backup-${host}-${new Date().toISOString().slice(0, 10)}.tar.gz`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        reply({ ok: true, status: 200 });
        return;
      }

      if (msg.type === "cgi.upload" && msg.buffer instanceof ArrayBuffer) {
        const doUpload = async (confirmId) => {
          const fd = new FormData();
          fd.append("filename", String(msg.filename || ""));
          if (msg.chmod) fd.append("chmod", String(msg.chmod));
          if (confirmId) fd.append("confirm_id", confirmId);
          fd.append("filedata", new Blob([msg.buffer]), "upload.bin");
          return apiFetch(`/api/app/${encodeURIComponent(appId)}/upload`, {
            method: "POST",
            body: fd,
          });
        };
        const { res, cancelled } = await withBrokerConfirm(doUpload, {
          title: format(_("Confirm sensitive file upload (%s)"), appId),
          message: _("Overwriting this file requires confirmation."),
          detail: { app: appId, path: msg.filename, bytes: msg.buffer.byteLength },
        }, null, alive);
        if (cancelled) {
          tellIfGone();
          reply({ ok: false, status: 403, error: _("Cancelled by operator") });
          return;
        }
        if (res.status === 401) return;
        reply({
          ok: Boolean(res.json && res.json.ok),
          status: res.status,
          result: res.json ? res.json.result : null,
          error: bridgeError(res.json, _("upload failed")),
        });
        return;
      }

      if (msg.type === "cgi.download") {
        const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/download-ticket`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: msg.path, filename: msg.filename || "" }),
        });
        if (!alive()) return;
        if (res.ok && res.json && res.json.ok && res.json.result && res.json.result.ticket) {
          const a = document.createElement("a");
          a.href = `/api/download/${encodeURIComponent(res.json.result.ticket)}`;
          // The name comes with the file. Without this an answer that is an
          // error would be shown in place of the shell.
          a.download = "";
          a.rel = "noopener";
          document.body.appendChild(a);
          a.click();
          a.remove();
          reply({ ok: true });
        } else {
          const why = (res.json && res.json.error && _(res.json.error)) || `HTTP ${res.status}`;
          // A page that sent a form does not learn that nothing will come.
          showPolicyBanner(format(_("%s could not be downloaded: %s"), String(msg.path).slice(0, 200), why));
          reply({ ok: false, error: why });
        }
        return;
      }

      // `fs.read_direct()`: the content of a file for the page itself. The
      // authorisation is the one of a download (a ticket from the broker for
      // this app and path); the bytes go back to the sandbox instead of into
      // a browser download.
      if (msg.type === "cgi.read") {
        // Leaving the page ends the transfer, also one that stalls.
        const { signal } = viewAbort;
        const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/download-ticket`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: String(msg.path || ""), filename: "" }),
        });
        if (!alive()) return;
        const ticket = res.json && res.json.ok && res.json.result && res.json.result.ticket;
        if (!ticket) {
          const status = (res.json && res.json.status) || (res.status === 200 ? 403 : res.status);
          reply({ ok: false, status, error: (res.json && res.json.error && _(res.json.error)) || _("Read denied") });
          return;
        }
        const resp = await fetch(`/api/download/${encodeURIComponent(ticket)}`, {
          credentials: "same-origin",
          signal,
        });
        if (endsSession(resp.status, null, csrf)) return;
        if (!resp.ok) {
          dropBody(resp);
          reply({ ok: false, status: resp.status, error: _("Read failed") });
          return;
        }
        if (Number(resp.headers.get("content-length") || 0) > READ_DIRECT_LIMIT) {
          dropBody(resp);
          reply({ ok: false, status: 413, error: _("File too large to read into a page") });
          return;
        }
        // A pseudo file (/proc, /sys) comes without a length, so the limit is
        // enforced while reading and not after the whole body is in memory.
        const chunks = [];
        let total = 0;
        const reader = resp.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > READ_DIRECT_LIMIT) {
            reader.cancel().catch(() => {});
            reply({ ok: false, status: 413, error: _("File too large to read into a page") });
            return;
          }
          chunks.push(value);
        }
        const joined = new Uint8Array(total);
        let at = 0;
        for (const c of chunks) {
          joined.set(c, at);
          at += c.byteLength;
        }
        const buffer = joined.buffer;
        reply({ ok: true, status: 200, buffer }, [buffer]);
        return;
      }

      // LuCI's menu tree (`ui.menu.load()`), made of the entries this session
      // may see. Views use it to find out whether another page exists.
      if (msg.type === "menu.get") {
        reply({ ok: true, status: 200, menu: luciMenuTree() });
        return;
      }

      // Static LuCI resources (`/luci-static/...`) that a view reads as text.
      // The sandbox has no network access of its own.
      if (msg.type === "static.get") {
        const path = String(msg.path || "");
        const valid =
          /^\/luci-static\/[A-Za-z0-9._\/-]{1,300}$/.test(path) &&
          !path.includes("..") &&
          !path.includes("//");
        if (!valid) {
          reply({ ok: false, status: 400 });
          return;
        }
        const resp = await fetch(path, { credentials: "same-origin", signal: viewAbort.signal });
        const limit = 2 * 1024 * 1024;
        const declared = Number(resp.headers.get("content-length") || 0);
        if (declared > limit) dropBody(resp);
        const text = declared > limit ? "" : await resp.text();
        if (declared > limit || text.length > limit) {
          reply({ ok: false, status: 413 });
          return;
        }
        reply({
          ok: resp.ok,
          status: resp.status,
          text,
          contentType: resp.headers.get("content-type") || "text/plain",
        });
        return;
      }

      if (msg.type === "storage.op") {
        const kind = msg.store === "local" ? "local" : "session";
        const prefix = storagePrefix(appId, kind);
        const key = String(msg.key == null ? "" : msg.key);
        if (msg.op === "get") {
          reply({ ok: true, value: pageStore.get(prefix + key) });
        } else if (msg.op === "set") {
          // A page keeps small things here. The store is shared by all apps
          // of the shell, so one of them may not fill it.
          const value = String(msg.value);
          let total = key.length + value.length;
          for (const store of ["local", "session"]) {
            const other = storagePrefix(appId, store);
            for (const k of pageStore.keys(other)) {
              if (k !== prefix + key) total += k.length - other.length + pageStore.get(k).length;
            }
          }
          const own = pageStore.keys(prefix);
          const fits =
            key.length <= STORAGE_MAX_KEY &&
            value.length <= STORAGE_MAX_VALUE &&
            total <= STORAGE_MAX_TOTAL &&
            (own.includes(prefix + key) || own.length < STORAGE_MAX_KEYS);
          // The page keeps its own copy, so a refusal costs it nothing before
          // it is opened again.
          if (fits && pageStore.set(prefix + key, value)) reply({ ok: true });
          else reply({ ok: false, error: _("storage limit") });
        } else if (msg.op === "remove") {
          pageStore.remove(prefix + key);
          reply({ ok: true });
        } else if (msg.op === "clear") {
          pageStore.clear(prefix);
          reply({ ok: true });
        }
        return;
      }

      if (msg.type === "nav.push" && typeof msg.route === "string") {
        followPageLink(msg.route);
        return;
      }
      if (msg.type === "nav.external" && typeof msg.url === "string") {
        openExternalLink(msg.url);
        return;
      }
      if (msg.type === "theme.open" && state.activeRoute === "admin/system/system") {
        // The panel closes when the focus goes to the page frame, so it must
        // not be there now. The message can arrive before the news that the
        // click on the page's button has moved the focus there.
        const newsToCome = document.activeElement !== $("sandbox-frame");
        themeKeepUntil = newsToCome ? Date.now() + 500 : 0;
        openThemePopover();
        focusThemePopover();
        return;
      }
      if (msg.type === "uci.dirty") {
        refreshPending();
        return;
      }

      // LuCI's `admin/uci/*` actions, used by the "Save & Apply" and "Reset"
      // buttons of every page (`ui.changes`).
      if (msg.type === "uci.apply") {
        const res = await uciApply(appId, msg.rollback !== false);
        if (res.status === 401) return;
        const result = res.ok && res.json && res.json.result;
        tellIfBlocked(res.status, res.json && res.json.audit_violation);
        reply({
          ok: Boolean(result),
          status: res.status,
          applied: Boolean(result && result.applied),
          rollback: Boolean(result && result.rollback),
          error: bridgeError(res.json, _("apply failed")),
        });
        return;
      }
      if (msg.type === "uci.confirm") {
        reply({ ok: true, status: await applyStatusForPage() });
        return;
      }
      if (msg.type === "uci.revert") {
        const res = await uciRevert(appId);
        if (res.status === 401) return;
        reply({ ok: res.ok, status: res.status, error: bridgeError(res.json, _("revert failed")) });
        return;
      }
    } catch (err) {
      reply({ ok: false, error: String(err) });
    }
  }

  // -------------------------------------------------------------------------
  // Full-Text Settings Search Engine (Inline Sidebar Quick Menu + Ctrl+K Modal)
  // -------------------------------------------------------------------------
  let searchSeq = 0;

  function activateSearchHit(hit, rawQuery) {
    $("cmdk-backdrop").classList.add("hidden");
    $("sidebar-search-results").classList.add("hidden");
    $("sidebar").classList.remove("open");
    closeThemePopover();

    if (hit.kind === "action") {
      if (hit.target === "open:server") {
        openRoute("admin/services/luci-rs");
        return;
      }
      if (hit.target === "open:theme") {
        openThemePopover();
        return;
      }
      if (hit.target === "open:pending") {
        refreshPending();
        openPendingDrawer();
        return;
      }
    }

    if (hit.target === "overview") {
      openOverview();
    } else {
      openRoute(hit.target, hit.highlight || rawQuery || "");
    }
  }

  function renderHitList(container, hits, rawQuery, selectedIdx) {
    container.textContent = "";
    if (!hits.length) {
      container.appendChild(
        el("div", { class: "search-empty" }, rawQuery ? format(_("No settings found for \"%s\""), rawQuery) : _("Type to search settings, options, or pages…"))
      );
      return;
    }
    hits.forEach((hit, idx) => {
      const children = [
        el("div", { class: "search-hit-top" }, [
          el("span", { class: "search-hit-title" }, hit.title),
          el("span", { class: "search-hit-tag" }, hit.app_id || hit.appId || "luci-rs"),
        ]),
        el("div", { class: "search-hit-trail" }, String(hit.trail || "").replace(/ \/ /g, " › ")),
      ];
      if (Array.isArray(hit.snippets) && hit.snippets.length) {
        children.push(
          el(
            "div",
            { class: "search-hit-snippets" },
            hit.snippets.slice(0, 3).map((s) => el("span", { class: "search-snippet-chip" }, s))
          )
        );
      }
      const btn = el(
        "button",
        {
          type: "button",
          role: "option",
          class: "search-hit" + (idx === selectedIdx ? " selected" : ""),
          onclick: () => activateSearchHit(hit, rawQuery),
        },
        children
      );
      container.appendChild(btn);
    });
  }

  function localDefaultHits() {
    const builtins = [
      {
        kind: "action",
        target: "open:server",
        app_id: "luci-rs",
        title: _("Web Server & Port 443"),
        trail: "luci-rs / " + _("Web Server (Port 443)"),
        snippets: [_("Replace LuCI on port 443"), _("Coexistence port 8443")],
      },
      {
        kind: "action",
        target: "open:theme",
        app_id: "luci-rs",
        title: _("Appearance & Color Accent"),
        trail: "luci-rs / " + _("Appearance & Theme"),
        snippets: [_("Dark / Light"), _("Tokyo Night"), "luci.main.accent"],
      },
    ].filter((hit) => hit.target !== "open:server" || resolveRouteEntry("admin/services/luci-rs"));
    const routes = state.flatRoutes.slice(0, 12).map((r) => ({
      kind: "route",
      target: r.route,
      app_id: r.appId,
      title: r.title,
      trail: r.trail,
      snippets: [],
    }));
    return builtins.concat(routes);
  }

  async function queryFullTextSearch(rawQuery) {
    const q = rawQuery.trim();
    // An emptied field supersedes the question before it as well.
    const mySeq = ++searchSeq;
    if (!q) return localDefaultHits();
    const params = new URLSearchParams({ q, lang: state.lang || "en", limit: "15" });
    const res = await apiFetch(`/api/search?${params.toString()}`);
    if (mySeq !== searchSeq) return null; // superseded by newer keystroke
    if (res.ok && res.json && res.json.ok && res.json.result) {
      return res.json.result.hits || [];
    }
    // Fallback to local route title filtering if backend is unreachable
    // As in the gateway: the Turkish letters i count as one.
    const folded = (s) => s.toLowerCase().replace(/\u0307/g, "").replace(/\u0131/g, "i");
    const qlc = folded(q);
    return state.flatRoutes
      .filter((r) => [r.trail, r.englishTrail, r.route].some((s) => folded(s).includes(qlc)))
      .slice(0, 15)
      .map((r) => ({
        kind: "route",
        target: r.route,
        app_id: r.appId,
        title: r.title,
        trail: r.trail,
        snippets: [],
      }));
  }

  function wireSearchController(inputEl, resultsEl, { hideWhenEmpty }) {
    let currentHits = [];
    let hitsFor = null; // the words that `currentHits` belong to
    let selectedIdx = 0;
    let debounceTimer = null;

    const update = async (forceShow) => {
      if (!started) return;
      const q = inputEl.value.trim();
      if (hideWhenEmpty && !q && !forceShow) {
        searchSeq++;
        resultsEl.classList.add("hidden");
        currentHits = [];
        hitsFor = q;
        return;
      }
      const hits = await queryFullTextSearch(q);
      if (hits === null) return;
      // The list below a field belongs to it: an answer that comes after the
      // field was left does not open it over the page again.
      if (hideWhenEmpty && document.activeElement !== inputEl) return;
      currentHits = hits;
      hitsFor = q;
      selectedIdx = 0;
      renderHitList(resultsEl, currentHits, q, selectedIdx);
      resultsEl.classList.remove("hidden");
    };

    const select = (idx) => {
      selectedIdx = idx;
      renderHitList(resultsEl, currentHits, inputEl.value.trim(), selectedIdx);
      // The list is longer than its box.
      resultsEl.querySelector(".selected").scrollIntoView({ block: "nearest" });
    };

    // Enter right after the last letter: the hits below the field are still
    // those of other words, so the answer for these comes first.
    const activateSelected = async () => {
      const q = inputEl.value.trim();
      if (q !== hitsFor) {
        clearTimeout(debounceTimer);
        await update(false);
        if (q !== hitsFor || q !== inputEl.value.trim() || document.activeElement !== inputEl) return;
      }
      if (currentHits[selectedIdx]) activateSearchHit(currentHits[selectedIdx], q);
    };

    inputEl.addEventListener("input", () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => update(false), 85);
    });
    inputEl.addEventListener("focus", () => {
      if (!hideWhenEmpty || inputEl.value.trim()) update(false);
    });
    inputEl.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        if (currentHits.length) select((selectedIdx + 1) % currentHits.length);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (currentHits.length) select((selectedIdx - 1 + currentHits.length) % currentHits.length);
      } else if (e.key === "Enter") {
        e.preventDefault();
        activateSelected();
      } else if (e.key === "Escape") {
        resultsEl.classList.add("hidden");
        inputEl.blur();
      }
    });

    return { update };
  }

  const sidebarSearchCtrl = wireSearchController(
    $("sidebar-search"),
    $("sidebar-search-results"),
    { hideWhenEmpty: true }
  );
  const cmdkSearchCtrl = wireSearchController(
    $("cmdk-input"),
    $("cmdk-results"),
    { hideWhenEmpty: false }
  );

  function openCmdk() {
    if (!started) return;
    // Nor under a dialog, which would lie over the field that is typed into.
    if (confirmOpen || !$("redirect-backdrop").classList.contains("hidden")) return;
    closeThemePopover();
    $("sidebar-search-results").classList.add("hidden");
    $("cmdk-backdrop").classList.remove("hidden");
    const input = $("cmdk-input");
    input.value = $("sidebar-search").value || "";
    cmdkSearchCtrl.update(true);
    input.focus();
  }

  // While the device does not answer, the shell asks again after this time.
  const START_RETRY_MS = 3000;
  let startTimer = null;
  // Counts the starts and the log-ins: only the latest may change the screen.
  let startSeq = 0;
  function supersedeStart() {
    clearTimeout(startTimer);
    return ++startSeq;
  }

  // The menu is there. Before that there is no page to open or to search.
  let started = false;

  // The reason why there is no menu, where a page would be, for somebody who
  // is signed in: a form for the password would not help. Log out does, when
  // another account is to try. A second try leaves the card in place, as the
  // keyboard may be on its button.
  let startProblem = null;
  function showStartProblem(text) {
    if (!startProblem) {
      unmountSandbox();
      showPolicyBanner(null);
      // From the session before, if there was one in this tab.
      state.activeRoute = null;
      renderBreadcrumb([]);
      renderRouteTabs(null);
      $("nav-tree").textContent = "";
      $("pending-btn").classList.add("hidden");
      startProblem = el("div", { class: "banner banner-danger", role: "alert" });
      const host = $("overview-host");
      host.textContent = "";
      host.appendChild(
        el("section", { class: "lrs-card" }, [
          startProblem,
          el("div", { class: "lrs-actions" }, [
            el("button", { type: "button", class: "btn-primary", onclick: () => bootstrap() }, _("Try again")),
          ]),
        ])
      );
      host.classList.remove("hidden");
      showShell();
    }
    // Unchanged text stays as it is, see showLogin().
    if (startProblem.textContent !== text) startProblem.textContent = text;
  }

  // The reason in place of the shell or, with a session, of its page. "Not
  // signed in" needs none.
  function startFailed(res) {
    if (res.status === 401) {
      showLogin(null);
      localizeLogin(startSeq);
      return;
    }
    const why = res.status
      ? format(_("The interface could not start: %s."), whyFailed(res))
      : _("The device did not answer.");
    const again = !res.status || res.status >= 500;
    const text = again ? format(_("%s Trying again…"), why) : why;
    if (state.csrf) showStartProblem(text);
    else showLogin(text);
    if (again) startTimer = setTimeout(bootstrap, START_RETRY_MS);
  }

  async function bootstrap() {
    const mine = supersedeStart();
    const sess = await apiFetch("/api/auth/session");
    if (mine !== startSeq) return;
    if (!sess.ok || !sess.json || !sess.json.ok) {
      startFailed(sess);
      return;
    }
    state.csrf = sess.json.result.csrf;
    state.username = sess.json.result.username;
    $("user-label").textContent = state.username;
    const av = $("user-avatar");
    if (av && state.username) av.textContent = state.username.charAt(0).toUpperCase();

    const boot = await apiFetch("/api/bootstrap");
    if (mine !== startSeq) return;
    if (!boot.ok || !boot.json || !boot.json.ok) {
      startFailed(boot);
      return;
    }
    const data = boot.json.result;
    state.lang = data.lang || "en";
    state.i18n = data.i18n || {};
    state.languageSetting = data.language_setting;
    localize(state.lang, state.i18n);
    showHostname(data.hostname);
    $("brand-version").textContent = data.version || "";
    state.navTree = data.menu || [];
    state.flatRoutes = [];
    state.hiddenPages = new Map();
    state.routeIndex = new Map();
    flattenNav(state.navTree);
    state.statusCards = data.status_cards || [];
    state.themeKnown = Boolean(data.theme);
    if (data.theme) {
      state.theme = themeFrom(data.theme);
      applyThemeToDoc(document.documentElement, state.theme);
      if (state.theme.haRole) {
        const badge = $("ha-badge");
        badge.textContent = state.theme.haRole;
        badge.classList.remove("hidden");
        fitHostname();
      }
    }

    // Before a page can ask for an address, see isThisInterface(). A gateway
    // of an earlier release does not say it here.
    const { coexist, https_port: httpsPort, http_port: httpPort } = data.server || {};
    if (typeof coexist === "boolean" && Number.isInteger(httpsPort) && Number.isInteger(httpPort)) {
      Object.assign(state.serverMode, { coexist, httpsPort, httpPort });
      state.serverModeKnown = true;
    } else {
      refreshServerMode();
    }

    renderNavTree();
    applyMenuLayout();
    renderThemeControls();
    showShell();
    refreshPending();
    started = true;
    startProblem = null;

    // An address without a page opens the Dashboard, here as in openRoute().
    const hashRoute = window.location.hash.replace(/^#\/?/, "");
    if (hashRoute) openRoute(hashRoute);
    else openOverview();
    showPasswordNotice(sess.json.result.root_password_empty === true);
    // An apply of this account waits for its confirmation: the device got
    // another address and this is the log-in at that one, or the browser tab
    // was loaded again.
    const waiting = sess.json.result.apply_waiting;
    if (waiting && waiting.secs > 0 && !applyRuns()) startConfirmLoop(waiting, null, null, null);
  }

  // Back / forward buttons and hand-edited links.
  window.addEventListener("hashchange", () => {
    // The start opens the address that is there when it is done.
    if (!state.csrf || !started) return;
    const hashRoute = window.location.hash.replace(/^#\/?/, "");
    if (!hashRoute) {
      if (state.activeRoute !== "overview") openOverview();
    } else if (hashRoute !== activePath()) {
      openRoute(hashRoute);
    }
  });

  // Event wiring
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("login-submit");
    btn.disabled = true;
    supersedeStart();
    const res = await apiFetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: $("login-user").value.trim(),
        password: $("login-pass").value,
      }),
    });
    btn.disabled = false;
    if (res.ok && res.json && res.json.ok) {
      $("login-pass").value = "";
      await bootstrap();
    } else {
      showLogin((res.json && res.json.error && _(res.json.error)) || _("Authentication failed"));
    }
  });

  // The plain log-in form means that the session is closed, so it comes up
  // only when the device said so. 401: there was none any more.
  $("logout-btn").addEventListener("click", async () => {
    const btn = $("logout-btn");
    btn.disabled = true;
    const res = await apiFetch("/api/auth/logout", { method: "POST" });
    btn.disabled = false;
    if (res.ok || res.status === 401) {
      // A start that is tried again would take the form for a new problem.
      supersedeStart();
      showLogin(null);
    } else if (state.csrf) {
      $("sidebar").classList.remove("open");
      showPolicyBanner(format(_("The log-out was not confirmed (%s). The session may still be open: log out again."), whyFailed(res)));
    }
  });

  $("theme-btn").addEventListener("click", () => {
    if (themePopoverOpen()) closeThemePopover();
    else openThemePopover();
  });
  document.querySelectorAll("#menu-group button").forEach((b) => {
    b.addEventListener("click", () => persistTheme({ menu: b.dataset.menu }));
  });
  $("nav-search-btn").addEventListener("click", () => {
    closeNavDropdowns();
    openCmdk();
  });
  // The menu is hidden before the log-in, and its layout and width can change.
  const headings = new ResizeObserver(fitHostname);
  for (const id of ["login-form", "sidebar"]) headings.observe($(id));
  window.addEventListener("resize", () => {
    closeNavDropdowns();
    // A wide window has no drawer. In a narrow one the drawer stays: there the
    // change may be the keyboard of a phone, opened by the drawer's own search
    // field.
    if (navFollowsMouse()) $("sidebar").classList.remove("open");
    placeThemePopover();
  });
  // A click or tap inside the page frame never reaches this document; the
  // window losing focus to the frame is the sign of it.
  window.addEventListener("blur", () => {
    closeNavDropdowns();
    $("sidebar").classList.remove("open");
    // The panel and the hits stay when the focus goes elsewhere: the colour
    // field may open a window of its own.
    const closeForFrame = (settled) => {
      const at = document.activeElement;
      if (at !== $("sandbox-frame") && !(pluginPage && at === pluginPage.frame)) return;
      // A page can take the focus by itself. What is typed into a dialog, a
      // password perhaps, must not go on in the page.
      if (confirmOpen && settled) focusConfirm();
      $("sidebar-search-results").classList.add("hidden");
      if (!themePopoverOpen() || Date.now() >= themeKeepUntil) closeThemePopover();
      // Taken back during the event, the focus would be in both documents, and
      // the next click into the page would not be noticed.
      else if (settled) focusThemePopover();
    };
    closeForFrame(false);
    // Firefox names the frame as the active element only after this event.
    setTimeout(closeForFrame, 0, true);
  });
  // In the capture phase, so before the click reaches its target: a button or
  // a search hit that opens the panel opens it after this has closed it.
  document.addEventListener(
    "click",
    (e) => {
      if (themePopoverOpen() && !(e.target instanceof Element && e.target.closest("#theme-popover, #theme-btn"))) {
        closeThemePopover();
      }
    },
    true
  );
  $("nav-catcher").addEventListener("click", () => {
    closeNavDropdowns();
    $("sidebar").classList.remove("open");
  });
  new MutationObserver(syncNavCatcher).observe($("sidebar"), {
    attributes: true,
    attributeFilter: ["class"],
    subtree: true,
  });
  document.querySelectorAll("#mode-group button").forEach((b) => {
    b.addEventListener("click", () => persistTheme({ mode: b.dataset.mode }));
  });
  $("surface-select").addEventListener("change", (e) => {
    persistTheme({ surface: e.target.value });
  });
  $("ha-accent-toggle").addEventListener("change", (e) => {
    persistTheme({ haRoleAccent: e.target.checked });
  });
  $("custom-hex-picker").addEventListener("input", (e) => {
    $("custom-hex-input").value = e.target.value;
  });
  $("custom-hex-apply").addEventListener("click", () => {
    const val = $("custom-hex-input").value.trim();
    if (/^#[0-9a-fA-F]{6}$/.test(val)) {
      persistTheme({ accent: val });
    }
  });

  $("pending-btn").addEventListener("click", () => {
    refreshPending();
    openPendingDrawer();
  });
  $("pending-close").addEventListener("click", () => {
    $("pending-drawer").classList.add("hidden");
  });
  // After an apply or a revert the open page shows stale values: load it again.
  // `alive` belongs to the page that was open at the click. Another one has
  // read its values later, and may hold input or wait for an answer. That of a
  // plugin may have a session, which would end with it.
  function reloadOpenPage(alive) {
    if (!state.csrf || !alive() || !state.activeRoute || pluginPage) return;
    const entry = resolveRouteEntry(state.activeRoute);
    if (state.channelAppId && entry && entry.action.type === "native") {
      // Settings a notice has opened. They have no address of their own.
      mountSandbox(state.channelAppId, state.channelParams);
    } else {
      openRoute(activePath());
    }
  }
  $("pending-revert").addEventListener("click", async () => {
    const alive = viewAlive();
    const res = await uciRevert("luci-rs-shell");
    if (res.ok) reloadOpenPage(alive);
  });
  $("password-notice-open").addEventListener("click", () => openRoute(PASSWORD_PAGE));
  $("pending-apply").addEventListener("click", async () => {
    const alive = viewAlive();
    const res = await applyFromPanel();
    if (!res) return;
    if (res.ok && applyState.promise && applyState.phase === "confirming") {
      await applyState.promise;
    }
    if (res.ok) reloadOpenPage(alive);
  });

  $("cmdk-open").addEventListener("click", openCmdk);
  $("cmdk-backdrop").addEventListener("click", (e) => {
    if (e.target === $("cmdk-backdrop")) $("cmdk-backdrop").classList.add("hidden");
  });
  document.addEventListener("click", (e) => {
    const wrap = document.querySelector(".sidebar-search-wrap");
    if (wrap && !wrap.contains(e.target)) {
      $("sidebar-search-results").classList.add("hidden");
    }
    if (!(e.target instanceof Element) || !e.target.closest("#nav-tree .nav-section")) {
      closeNavDropdowns();
    }
    // The side menu of a narrow screen closes with a tap next to it.
    if (!(e.target instanceof Element) || !e.target.closest("#sidebar, #mobile-menu-btn")) {
      $("sidebar").classList.remove("open");
    }
  });
  $("mobile-menu-btn").addEventListener("click", () => {
    $("sidebar").classList.toggle("open");
  });

  window.addEventListener("keydown", (e) => {
    const search = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k";
    // The browser would open a search field of its own.
    if (search) e.preventDefault();
    if (confirmOpen) {
      // The dialog has the keyboard: Escape says "no" and closes nothing below
      // it. Between two dialogs, and while the key is held down, it says
      // nothing: the next one has to be seen before it is answered.
      if (e.key === "Escape") {
        e.preventDefault();
        if (activeConfirmCancel && !e.repeat) activeConfirmCancel();
      }
      return;
    }
    if (search) openCmdk();
    else if (e.key === "Escape") closeOverlays();
  });

  bootstrap();
})();
