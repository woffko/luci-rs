/* Trusted App Shell controller:
 * - Auth session (HttpOnly cookie + in-memory CSRF token, zero rpcd_sid in browser)
 * - menu.d navigation + Ctrl+K palette
 * - Theme & luci.main.accent switcher + live theme.sync to sandbox iframe
 * - Pending UCI Changes drawer (diff, apply with 30s rollback, revert)
 * - postMessage RPC / cgi-exec / download-ticket / upload / storage broker
 * - Out-of-iframe privileged confirmation modal (HTTP 428) */

(() => {
  "use strict";

  const PRESET_SWATCHES = [
    ["blue", "#0069d6"],
    ["sky", "#23a8e0"],
    ["green", "#2f9f5a"],
    ["red", "#d84b4b"],
    ["yellow", "#b08a00"],
    ["orange", "#cf7a12"],
    ["purple", "#7c4dff"],
    ["teal", "#0d9488"],
    ["rose", "#e11d48"],
    ["slate", "#475569"],
  ];

  const state = {
    csrf: null,
    username: null,
    navTree: [],
    flatRoutes: [],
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
    },
    activeAppId: null,
    activeRoute: null,
    channelNonce: null,
  };

  const $ = (id) => document.getElementById(id);

  function randomNonce() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.csrf && opts.method && opts.method !== "GET") {
      headers["X-CSRF-Token"] = state.csrf;
    }
    const resp = await fetch(url, {
      credentials: "same-origin",
      ...opts,
      headers,
    });
    const text = await resp.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch (_) {
      json = { ok: false, error: text || resp.statusText };
    }
    return { status: resp.status, ok: resp.ok, json };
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
    const frame = $("sandbox-frame");
    if (!frame || !frame.contentWindow || !state.channelNonce) return;
    frame.contentWindow.postMessage(
      {
        type: "theme.sync",
        nonce: state.channelNonce,
        theme: {
          mode: state.theme.mode,
          surface: state.theme.surface,
          accent: state.theme.effectiveAccent || state.theme.accent,
          palette: state.theme.palette,
        },
      },
      "*"
    );
  }

  function showPolicyBanner(msg) {
    const el = $("policy-banner");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function showLogin(errorMsg) {
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    const err = $("login-error");
    if (errorMsg) {
      err.textContent = errorMsg;
      err.classList.remove("hidden");
    } else {
      err.classList.add("hidden");
    }
    $("login-pass").focus();
  }

  function showShell() {
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
  }

  function flattenNav(nodes, trail = []) {
    for (const n of nodes) {
      const nextTrail = [...trail, n.title || n.segment];
      if (n.action && (n.action.type === "view" || n.action.type === "native")) {
        state.flatRoutes.push({
          route: n.route,
          appId: n.app_id,
          title: n.title || n.segment,
          trail: nextTrail.join(" / "),
          action: n.action,
        });
      }
      if (n.children && n.children.length) {
        flattenNav(n.children, nextTrail);
      }
    }
  }

  function renderNavTree() {
    const container = $("nav-tree");
    container.textContent = "";

    const overviewBtn = document.createElement("button");
    overviewBtn.type = "button";
    overviewBtn.className = "nav-item" + (state.activeRoute === "overview" ? " active" : "");
    overviewBtn.textContent = "Overview";
    overviewBtn.addEventListener("click", () => openOverview());
    container.appendChild(overviewBtn);

    for (const section of state.navTree) {
      const groupWrap = document.createElement("div");
      const header = document.createElement("button");
      header.type = "button";
      header.className = "nav-group-btn";
      header.textContent = section.title || section.segment;

      const list = document.createElement("div");
      list.className = "nav-children";
      const leaves = [];
      const collect = (node) => {
        if (node.action && (node.action.type === "view" || node.action.type === "native")) {
          leaves.push(node);
        }
        if (node.children) node.children.forEach(collect);
      };
      collect(section);
      if (!leaves.length) continue;

      header.addEventListener("click", () => list.classList.toggle("hidden"));
      for (const leaf of leaves) {
        const item = document.createElement("button");
        item.type = "button";
        item.className = "nav-item" + (state.activeRoute === leaf.route ? " active" : "");
        item.dataset.route = leaf.route;
        item.textContent = leaf.title || leaf.segment;
        item.addEventListener("click", () => {
          $("sidebar").classList.remove("open");
          openRoute(leaf.route);
        });
        list.appendChild(item);
      }
      groupWrap.appendChild(header);
      groupWrap.appendChild(list);
      container.appendChild(groupWrap);
    }
  }

  function highlightActiveNav() {
    document.querySelectorAll(".nav-item").forEach((el) => {
      const r = el.dataset.route || "overview";
      el.classList.toggle("active", r === state.activeRoute);
    });
  }

  function openOverview() {
    state.activeRoute = "overview";
    state.activeAppId = "luci-mod-status";
    showPolicyBanner(null);
    $("breadcrumb").textContent = "Overview";
    $("sandbox-frame").classList.add("hidden");
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const summary = document.createElement("div");
    summary.className = "card";
    const h = document.createElement("h3");
    h.textContent = "System Overview";
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Signed in as ${state.username || "root"} · ${state.flatRoutes.length} installed LuCI routes · ${state.statusCards.length} status include cards detected.`;
    summary.appendChild(h);
    summary.appendChild(p);
    host.appendChild(summary);

    if (state.statusCards.length > 0) {
      const cardsBox = document.createElement("div");
      cardsBox.className = "card";
      const ch = document.createElement("h3");
      ch.textContent = "Status Include Modules";
      const ul = document.createElement("div");
      ul.className = "muted";
      ul.textContent = state.statusCards.join(", ");
      cardsBox.appendChild(ch);
      cardsBox.appendChild(ul);
      host.appendChild(cardsBox);
    }
    highlightActiveNav();
  }

  function openRoute(route) {
    const entry = state.flatRoutes.find((r) => r.route === route);
    if (!entry) {
      openOverview();
      return;
    }
    state.activeRoute = entry.route;
    state.activeAppId = entry.appId;
    state.channelNonce = randomNonce();
    showPolicyBanner(null);
    $("breadcrumb").textContent = entry.trail;
    $("overview-host").classList.add("hidden");

    const frame = $("sandbox-frame");
    frame.classList.remove("hidden");
    const params = new URLSearchParams({
      route: entry.route,
      view: entry.action.path || "",
      nonce: state.channelNonce,
      lang: state.lang,
    });
    frame.src = `/sandbox/app/${encodeURIComponent(entry.appId)}?${params.toString()}`;
    window.location.hash = `#/${entry.route}`;
    highlightActiveNav();
  }

  // Out-of-iframe confirmation modal for HTTP 428 `requires_confirm`
  function requestShellConfirm(title, message, detailObj) {
    return new Promise((resolve) => {
      const backdrop = $("confirm-backdrop");
      $("confirm-title").textContent = title || "Confirm Privileged Action";
      $("confirm-message").textContent =
        message || "A sandboxed app requested a high-risk router operation.";
      $("confirm-detail").textContent =
        typeof detailObj === "string" ? detailObj : JSON.stringify(detailObj, null, 2);
      backdrop.classList.remove("hidden");

      const cleanup = (val) => {
        backdrop.classList.add("hidden");
        $("confirm-ok").onclick = null;
        $("confirm-cancel").onclick = null;
        resolve(val);
      };
      $("confirm-ok").onclick = () => cleanup(true);
      $("confirm-cancel").onclick = () => cleanup(false);
    });
  }

  async function refreshPending() {
    const { ok, json } = await apiFetch("/api/uci/pending");
    if (!ok || !json || !json.ok) return;
    const changes = (json.result && json.result.changes && json.result.changes.changes) || {};
    const count = Object.values(changes).reduce(
      (acc, list) => acc + (Array.isArray(list) ? list.length : 0),
      0
    );
    $("pending-count").textContent = String(count);
    $("pending-btn").classList.toggle("hidden", count === 0);
    $("pending-body").textContent = count
      ? JSON.stringify(json.result, null, 2)
      : "No uncommitted UCI changes.";
  }

  async function persistTheme(partial) {
    const next = {
      mode: partial.mode ?? state.theme.mode,
      surface: partial.surface ?? state.theme.surface,
      accent: partial.accent ?? state.theme.accent,
      ha_role_accent: partial.haRoleAccent ?? state.theme.haRoleAccent,
    };
    const { ok, json } = await apiFetch("/api/theme", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(next),
    });
    if (ok && json && json.ok && json.result) {
      state.theme.mode = next.mode;
      state.theme.surface = next.surface;
      state.theme.accent = json.result.accent_token || next.accent;
      state.theme.effectiveAccent = json.result.effective_accent || state.theme.accent;
      state.theme.palette = json.result.palette || null;
      state.theme.haRoleAccent = next.ha_role_accent;
      applyThemeToDoc(document.documentElement, state.theme);
      syncThemeToSandbox();
      renderThemeControls();
    }
  }

  function renderThemeControls() {
    document.querySelectorAll("#mode-group button").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === state.theme.mode);
    });
    $("surface-select").value = state.theme.surface || "neutral";
    $("ha-accent-toggle").checked = Boolean(state.theme.haRoleAccent);

    const swatchBox = $("accent-swatches");
    swatchBox.textContent = "";
    for (const [name, hex] of PRESET_SWATCHES) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "swatch" + (state.theme.accent === name ? " active" : "");
      b.style.background = hex;
      b.title = name;
      b.addEventListener("click", () => persistTheme({ accent: name }));
      swatchBox.appendChild(b);
    }
    if (state.theme.accent && state.theme.accent.startsWith("#")) {
      $("custom-hex-input").value = state.theme.accent;
      $("custom-hex-picker").value = state.theme.accent;
    }
  }

  // Per-app isolated storage namespace in Shell sessionStorage
  function storageKey(appId, k) {
    return `luci-rs:${appId}:${k}`;
  }

  // postMessage Bridge from null-origin sandbox iframe
  window.addEventListener("message", async (ev) => {
    const frame = $("sandbox-frame");
    if (!frame || ev.source !== frame.contentWindow) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || msg.nonce !== state.channelNonce) return;

    const appId = state.activeAppId;
    const reply = (payload) => {
      if (frame.contentWindow) {
        frame.contentWindow.postMessage(
          { type: "reply", id: msg.id, nonce: state.channelNonce, ...payload },
          "*"
        );
      }
    };

    try {
      if (msg.type === "sandbox.ready") {
        syncThemeToSandbox();
        reply({ ok: true, i18n: state.i18n, lang: state.lang });
        return;
      }

      if (msg.type === "rpc.call") {
        let confirmed = false;
        const doCall = async () =>
          apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              object: msg.object,
              method: msg.method,
              params: msg.params || {},
              shell_confirmed: confirmed,
            }),
          });

        let res = await doCall();
        if (res.status === 428 && res.json && res.json.requires_confirm) {
          confirmed = await requestShellConfirm(
            `Confirm ${appId} action`,
            res.json.error,
            { app: appId, object: msg.object, method: msg.method, params: msg.params }
          );
          if (!confirmed) {
            reply({ ok: false, status: 403, error: "Cancelled by operator" });
            return;
          }
          res = await doCall();
        }
        if (res.status === 401) {
          showLogin("Session expired. Please sign in again.");
          return;
        }
        if (res.status === 403 && res.json && res.json.audit_violation) {
          showPolicyBanner(
            `Capability Firewall blocked ${appId}: ${res.json.audit_violation.reason}`
          );
        }
        if (msg.object === "uci" && msg.method !== "get" && msg.method !== "changes") {
          refreshPending();
        }
        reply({
          ok: Boolean(res.json && res.json.ok),
          status: res.status,
          result: res.json ? res.json.result : null,
          error: res.json ? res.json.error : "RPC error",
        });
        return;
      }

      if (msg.type === "cgi.exec") {
        const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/exec`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            command: msg.command,
            args: msg.args || [],
            timeout_secs: msg.timeout_secs || 30,
          }),
        });
        reply({
          ok: Boolean(res.json && res.json.ok),
          status: res.status,
          result: res.json ? res.json.result : null,
          error: res.json ? res.json.error : "exec failed",
        });
        return;
      }

      if (msg.type === "cgi.download") {
        const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/download-ticket`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: msg.path, filename: msg.filename || "" }),
        });
        if (res.ok && res.json && res.json.ok && res.json.result && res.json.result.ticket) {
          const a = document.createElement("a");
          a.href = `/api/download/${encodeURIComponent(res.json.result.ticket)}`;
          a.rel = "noopener";
          document.body.appendChild(a);
          a.click();
          a.remove();
          reply({ ok: true });
        } else {
          reply({ ok: false, error: (res.json && res.json.error) || "Download denied" });
        }
        return;
      }

      if (msg.type === "storage.op") {
        const prefix = `luci-rs:${appId}:`;
        if (msg.op === "get") {
          reply({ ok: true, value: sessionStorage.getItem(storageKey(appId, msg.key)) });
        } else if (msg.op === "set") {
          sessionStorage.setItem(storageKey(appId, msg.key), String(msg.value));
          reply({ ok: true });
        } else if (msg.op === "remove") {
          sessionStorage.removeItem(storageKey(appId, msg.key));
          reply({ ok: true });
        } else if (msg.op === "clear") {
          Object.keys(sessionStorage)
            .filter((k) => k.startsWith(prefix))
            .forEach((k) => sessionStorage.removeItem(k));
          reply({ ok: true });
        }
        return;
      }

      if (msg.type === "nav.push" && msg.route) {
        openRoute(msg.route);
        return;
      }
      if (msg.type === "uci.dirty") {
        refreshPending();
      }
    } catch (err) {
      reply({ ok: false, error: String(err) });
    }
  });

  // Command Palette (Ctrl+K)
  function openCmdk() {
    $("cmdk-backdrop").classList.remove("hidden");
    const input = $("cmdk-input");
    input.value = "";
    renderCmdkResults("");
    input.focus();
  }

  function renderCmdkResults(query) {
    const q = query.trim().toLowerCase();
    const box = $("cmdk-results");
    box.textContent = "";
    const hits = state.flatRoutes
      .filter((r) => !q || r.trail.toLowerCase().includes(q) || r.route.toLowerCase().includes(q))
      .slice(0, 20);
    for (const r of hits) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmdk-item";
      const left = document.createElement("span");
      left.textContent = r.trail;
      const right = document.createElement("span");
      right.className = "muted";
      right.textContent = r.appId;
      btn.appendChild(left);
      btn.appendChild(right);
      btn.addEventListener("click", () => {
        $("cmdk-backdrop").classList.add("hidden");
        openRoute(r.route);
      });
      box.appendChild(btn);
    }
  }

  async function bootstrap() {
    const sess = await apiFetch("/api/auth/session");
    if (!sess.ok || !sess.json || !sess.json.ok) {
      showLogin(null);
      return;
    }
    state.csrf = sess.json.result.csrf;
    state.username = sess.json.result.username;
    $("user-label").textContent = state.username;

    const boot = await apiFetch("/api/bootstrap");
    if (boot.ok && boot.json && boot.json.ok) {
      const data = boot.json.result;
      state.navTree = data.menu || [];
      state.flatRoutes = [];
      flattenNav(state.navTree);
      state.statusCards = data.status_cards || [];
      state.lang = data.lang || "en";
      state.i18n = data.i18n || {};
      if (data.theme) {
        const cfg = data.theme.config || {};
        state.theme = {
          mode: cfg.mode || "auto",
          surface: cfg.surface || "neutral",
          accent: data.theme.accent_token || "blue",
          effectiveAccent: data.theme.effective_accent || "blue",
          palette: data.theme.palette || null,
          haRoleAccent: Boolean(cfg.ha_role_accent),
          haRole: data.theme.ha_role || null,
        };
        applyThemeToDoc(document.documentElement, state.theme);
        if (state.theme.haRole) {
          const badge = $("ha-badge");
          badge.textContent = state.theme.haRole;
          badge.classList.remove("hidden");
        }
      }
    }

    renderNavTree();
    renderThemeControls();
    showShell();
    refreshPending();

    const hashRoute = window.location.hash.replace(/^#\/?/, "");
    if (hashRoute && state.flatRoutes.some((r) => r.route === hashRoute)) {
      openRoute(hashRoute);
    } else {
      openOverview();
    }
  }

  // Event wiring
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("login-submit");
    btn.disabled = true;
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
      showLogin((res.json && res.json.error) || "Authentication failed");
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    await apiFetch("/api/auth/logout", { method: "POST" });
    state.csrf = null;
    $("sandbox-frame").src = "about:blank";
    showLogin(null);
  });

  $("theme-btn").addEventListener("click", () => {
    $("theme-popover").classList.toggle("hidden");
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
    $("pending-drawer").classList.remove("hidden");
  });
  $("pending-close").addEventListener("click", () => {
    $("pending-drawer").classList.add("hidden");
  });
  $("pending-revert").addEventListener("click", async () => {
    await apiFetch("/api/app/luci-base/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ object: "uci", method: "revert", params: {} }),
    });
    refreshPending();
  });
  $("pending-apply").addEventListener("click", async () => {
    await apiFetch("/api/app/luci-base/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        object: "uci",
        method: "apply",
        params: { rollback: true, timeout: 30 },
      }),
    });
    refreshPending();
  });

  $("cmdk-open").addEventListener("click", openCmdk);
  $("cmdk-input").addEventListener("input", (e) => renderCmdkResults(e.target.value));
  $("cmdk-backdrop").addEventListener("click", (e) => {
    if (e.target === $("cmdk-backdrop")) $("cmdk-backdrop").classList.add("hidden");
  });
  $("mobile-menu-btn").addEventListener("click", () => {
    $("sidebar").classList.toggle("open");
  });

  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (!$("app-shell").classList.contains("hidden")) openCmdk();
    } else if (e.key === "Escape") {
      $("cmdk-backdrop").classList.add("hidden");
      $("theme-popover").classList.add("hidden");
      $("pending-drawer").classList.add("hidden");
    }
  });

  bootstrap();
})();
