/* Trusted App Shell controller v2:
 * - Auth session (HttpOnly cookie + in-memory CSRF token, zero rpcd_sid in browser)
 * - menu.d navigation + Ctrl+K palette + native `replaces` routing
 * - Theme & luci.main.accent switcher + live theme.sync to sandbox iframe
 * - Pending UCI Changes drawer (diff, apply with 30s rollback, revert)
 * - postMessage RPC (single + batch) / cgi-exec / download-ticket / upload / storage broker
 * - Out-of-iframe privileged confirmation modal (HTTP 428)
 * - Built-in native modules: Overview (`status/include/*.js`), Custom Commands, OpenVPN */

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
    const banner = $("policy-banner");
    if (!msg) {
      banner.classList.add("hidden");
      banner.textContent = "";
      return;
    }
    banner.textContent = msg;
    banner.classList.remove("hidden");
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
      if (n.title && n.action && (n.action.type === "view" || n.action.type === "native")) {
        state.flatRoutes.push({
          route: n.route,
          appId: n.app_id,
          title: n.title,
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

    const overviewBtn = el(
      "button",
      {
        type: "button",
        class: "nav-item" + (state.activeRoute === "overview" ? " active" : ""),
        onclick: () => openOverview(),
      },
      "Overview"
    );
    container.appendChild(overviewBtn);

    for (const section of state.navTree) {
      if (!section.title) continue;
      const leaves = [];
      const collect = (node) => {
        if (node.title && node.action && (node.action.type === "view" || node.action.type === "native")) {
          leaves.push(node);
        }
        if (node.children) node.children.forEach(collect);
      };
      collect(section);
      if (!leaves.length) continue;

      const list = el("div", { class: "nav-children" });
      const header = el(
        "button",
        {
          type: "button",
          class: "nav-group-btn",
          onclick: () => list.classList.toggle("hidden"),
        },
        section.title || section.segment
      );
      for (const leaf of leaves) {
        const item = el(
          "button",
          {
            type: "button",
            class: "nav-item" + (state.activeRoute === leaf.route ? " active" : ""),
            "data-route": leaf.route,
            onclick: () => {
              $("sidebar").classList.remove("open");
              openRoute(leaf.route);
            },
          },
          leaf.title || leaf.segment
        );
        list.appendChild(item);
      }
      container.appendChild(el("div", {}, [header, list]));
    }
  }

  function highlightActiveNav() {
    document.querySelectorAll(".nav-item").forEach((item) => {
      const r = item.dataset.route || "overview";
      item.classList.toggle("active", r === state.activeRoute);
    });
  }

  // -------------------------------------------------------------------------
  // Native Module 1: Overview (embeds real `view/status/include/*.js` cards!)
  // -------------------------------------------------------------------------
  function openOverview() {
    state.activeRoute = "overview";
    state.activeAppId = "luci-mod-status-index";
    showPolicyBanner(null);
    $("breadcrumb").textContent = "Overview";
    highlightActiveNav();

    if (state.statusCards.length > 0) {
      // Mount real OpenWrt `status/include/*.js` cards (10_system.js, 40_dhcp.js, etc.) in sandbox!
      $("overview-host").classList.add("hidden");
      state.channelNonce = randomNonce();
      const frame = $("sandbox-frame");
      frame.classList.remove("hidden");
      const params = new URLSearchParams({
        route: "admin/status/overview",
        view: "__overview__",
        cards: state.statusCards.join(","),
        nonce: state.channelNonce,
        lang: state.lang,
      });
      frame.src = `/sandbox/app/luci-mod-status-index?${params.toString()}`;
      return;
    }

    $("sandbox-frame").classList.add("hidden");
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";
    host.appendChild(
      el("div", { class: "card" }, [
        el("h3", {}, "System Overview"),
        el(
          "p",
          { class: "muted" },
          `Signed in as ${state.username || "root"} · ${state.flatRoutes.length} installed LuCI routes.`
        ),
      ])
    );
  }

  // -------------------------------------------------------------------------
  // Native Module 2: Custom Commands Dashboard (`replaces` legacy commands.ut)
  // -------------------------------------------------------------------------
  async function openNativeCommands() {
    $("sandbox-frame").classList.add("hidden");
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const outputPre = el("pre", { class: "confirm-detail hidden" }, "");
    const statusBanner = el("div", { class: "banner banner-warn hidden" }, "");

    const res = await apiFetch("/api/app/luci-app-commands/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ object: "uci", method: "get", params: { config: "luci", type: "command" } }),
    });
    const values = (res.json && res.json.result && res.json.result.values) || {};
    const cmds = Object.entries(values);

    if (!cmds.length) {
      host.appendChild(
        el("div", { class: "card" }, [
          el("h3", {}, "Custom Commands"),
          el("p", { class: "muted" }, "No custom commands configured in UCI (`luci.@command[*]`)."),
        ])
      );
      return;
    }

    for (const [secId, spec] of cmds) {
      const argInput = spec.param === "1"
        ? el("input", { type: "text", placeholder: "Arguments...", class: "input-select" })
        : null;
      const runBtn = el(
        "button",
        {
          type: "button",
          class: "btn-primary btn-sm",
          onclick: async () => {
            const extra = argInput ? argInput.value : "";
            const confirmed = await requestShellConfirm(
              `Run Custom Command: ${spec.name || secId}`,
              "This executes the configured command on the router via luci-rs-broker.",
              { section: secId, command: spec.command, args: extra }
            );
            if (!confirmed) return;
            const out = await apiFetch("/api/native/commands/run", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ section_id: secId, extra_args: extra, shell_confirmed: true }),
            });
            if (out.ok && out.json && out.json.ok && out.json.result) {
              const r = out.json.result;
              statusBanner.textContent = `Exit code: ${r.exitcode} (${r.command})`;
              statusBanner.classList.remove("hidden");
              outputPre.textContent = (r.stdout || "") + (r.stderr ? `\n--- stderr ---\n${r.stderr}` : "");
              outputPre.classList.remove("hidden");
            } else {
              statusBanner.textContent = (out.json && out.json.error) || "Command execution failed";
              statusBanner.classList.remove("hidden");
            }
          },
        },
        "Run"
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
    $("sandbox-frame").classList.add("hidden");
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const [instRes, recRes] = await Promise.all([
      apiFetch("/api/app/luci-app-openvpn/rpc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ object: "uci", method: "get", params: { config: "openvpn" } }),
      }),
      apiFetch("/api/app/luci-app-openvpn/rpc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ object: "uci", method: "get", params: { config: "openvpn_recipes" } }),
      }),
    ]);

    const instances = (instRes.json && instRes.json.result && instRes.json.result.values) || {};
    const recipes = (recRes.json && recRes.json.result && recRes.json.result.values) || {};

    const listCard = el("div", { class: "card", style: "grid-column: 1 / -1" }, [
      el("h3", {}, "OpenVPN Instances (Native luci-rs — zero Lua)"),
    ]);

    const entries = Object.entries(instances).filter(([, v]) => v && v[".type"] === "openvpn");
    if (!entries.length) {
      listCard.appendChild(el("p", { class: "muted" }, "No OpenVPN instances configured yet."));
    } else {
      for (const [name, cfg] of entries) {
        const enabled = cfg.enabled === "1";
        const toggleBtn = el(
          "button",
          {
            type: "button",
            class: enabled ? "btn-ghost btn-sm" : "btn-primary btn-sm",
            onclick: async () => {
              await apiFetch("/api/app/luci-app-openvpn/rpc", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  object: "uci",
                  method: "set",
                  params: { config: "openvpn", section: name, values: { enabled: enabled ? "0" : "1" } },
                }),
              });
              refreshPending();
              openNativeOpenVpn();
            },
          },
          enabled ? "Disable" : "Enable"
        );
        const restartBtn = el(
          "button",
          {
            type: "button",
            class: "btn-ghost btn-sm",
            onclick: async () => {
              await apiFetch("/api/app/luci-app-openvpn/rpc", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ object: "rc", method: "init", params: { name: "openvpn", action: "restart" } }),
              });
            },
          },
          "Restart Service"
        );
        listCard.appendChild(
          el("div", { style: "display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--border-subtle)" }, [
            el("div", {}, [
              el("strong", {}, name),
              el("div", { class: "muted" }, cfg.config ? `Config: ${cfg.config}` : `Dev: ${cfg.dev || "tun"} · Port: ${cfg.port || "1194"}`),
            ]),
            el("div", { style: "display:flex;gap:8px" }, [toggleBtn, restartBtn]),
          ])
        );
      }
    }
    host.appendChild(listCard);

    // Upload `.ovpn` file card
    const nameInput = el("input", { type: "text", placeholder: "instance_name (a-z, 0-9, _-)", class: "input-select" });
    const fileInput = el("input", { type: "file", accept: ".ovpn,.conf" });
    const uploadMsg = el("div", { class: "muted", style: "margin-top:8px" }, "");
    const uploadCard = el("div", { class: "card" }, [
      el("h3", {}, "Upload .ovpn Configuration"),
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
                uploadMsg.textContent = "Provide a valid instance name and .ovpn file.";
                return;
              }
              const dest = `/etc/openvpn/${name}.ovpn`;
              const fd = new FormData();
              fd.append("filename", dest);
              fd.append("chmod", "0600");
              fd.append("filedata", file);
              const up = await apiFetch("/api/app/luci-app-openvpn/upload", { method: "POST", body: fd });
              if (!up.ok) {
                uploadMsg.textContent = (up.json && up.json.error) || "Upload failed";
                return;
              }
              await apiFetch("/api/app/luci-app-openvpn/rpc", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  object: "uci",
                  method: "add",
                  params: { config: "openvpn", type: "openvpn", name, values: { config: dest, enabled: "0" } },
                }),
              });
              uploadMsg.textContent = `Uploaded ${dest} and staged UCI instance '${name}'.`;
              refreshPending();
              openNativeOpenVpn();
            },
          },
          "Upload & Create Instance"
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
          el("h3", {}, "Create from Recipe"),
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
                  await apiFetch("/api/app/luci-app-openvpn/rpc", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                      object: "uci",
                      method: "add",
                      params: { config: "openvpn", type: "openvpn", name: n, values: tpl },
                    }),
                  });
                  refreshPending();
                  openNativeOpenVpn();
                },
              },
              "Create Instance"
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
    $("sandbox-frame").classList.add("hidden");
    const host = $("overview-host");
    host.classList.remove("hidden");
    host.textContent = "";

    const res = await apiFetch(`/api/plugins/${encodeURIComponent(pluginId)}/manifest`);
    if (!res.ok || !res.json || !res.json.ok || !res.json.result) {
      host.appendChild(el("div", { class: "card" }, "Failed to load native plugin manifest."));
      return;
    }
    const m = res.json.result;
    const appId = m.app_id;

    if (m.description) {
      host.appendChild(
        el("div", { class: "card", style: "grid-column: 1 / -1" }, [
          el("h3", {}, m.title),
          el("p", { class: "muted" }, m.description),
        ])
      );
    }

    for (const sec of (m.sections || [])) {
      if (sec.kind === "ubus-summary") {
        const card = el("div", { class: "card" }, [el("h3", {}, sec.title)]);
        const r = await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ object: sec.ubus_object, method: sec.ubus_method, params: sec.params || {} }),
        });
        const data = (r.json && r.json.result) || {};
        for (const f of (sec.fields || [])) {
          card.appendChild(
            el("div", { style: "display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border-subtle)" }, [
              el("span", { class: "muted" }, f.label),
              el("strong", {}, String(data[f.key] ?? "—")),
            ])
          );
        }
        host.appendChild(card);
      } else if (sec.kind === "uci-form") {
        const card = el("div", { class: "card" }, [el("h3", {}, sec.title)]);
        const r = await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ object: "uci", method: "get", params: { config: sec.config, section: sec.section } }),
        });
        const vals = (r.json && r.json.result && r.json.result.values) || {};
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
              const o = el("option", { value: opt }, opt);
              if (opt === cur) o.selected = true;
              ctrl.appendChild(o);
            }
          } else {
            ctrl = el("input", {
              type: f.field_type === "secret" ? "password" : f.field_type === "number" ? "number" : "text",
              placeholder: f.placeholder || "",
              value: f.field_type === "secret" ? "" : String(cur),
            });
          }
          inputs[f.option] = { ctrl, type: f.field_type };
          card.appendChild(el("label", { class: "field", style: "margin-bottom:10px" }, [el("span", {}, f.label), ctrl]));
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
                await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({
                    object: "uci",
                    method: "set",
                    params: { config: sec.config, section: sec.section, values: nextVals },
                  }),
                });
                refreshPending();
              },
            },
            "Stage Changes"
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
                    const ok = await requestShellConfirm(b.label, `Execute ${b.ubus_object}.${b.ubus_method}?`, b.params || {});
                    if (!ok) return;
                  }
                  await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                      object: b.ubus_object,
                      method: b.ubus_method,
                      params: b.params || {},
                      shell_confirmed: Boolean(b.confirm),
                    }),
                  });
                },
              },
              b.label
            )
          );
        }
        host.appendChild(el("div", { class: "card" }, [el("h3", {}, sec.title), row]));
      }
    }
  }

  function openRoute(route) {
    const entry = state.flatRoutes.find((r) => r.route === route);
    if (!entry) {
      openOverview();
      return;
    }
    state.activeRoute = entry.route;
    state.activeAppId = entry.appId;
    showPolicyBanner(null);
    $("breadcrumb").textContent = entry.trail;
    window.location.hash = `#/${entry.route}`;
    highlightActiveNav();

    // Dispatch built-in native replacements (`replaces` for commands.ut, openvpn.lua, and declarative SDK plugins)
    if (entry.action && entry.action.type === "native") {
      if (entry.action.path === "commands") {
        openNativeCommands();
        return;
      }
      if (entry.action.path === "openvpn") {
        openNativeOpenVpn();
        return;
      }
      if (entry.action.path && entry.action.path.startsWith("plugin:")) {
        openDeclarativePlugin(entry.action.path.slice("plugin:".length));
        return;
      }
    }

    state.channelNonce = randomNonce();
    $("overview-host").classList.add("hidden");
    const frame = $("sandbox-frame");
    frame.classList.remove("hidden");
    const params = new URLSearchParams({
      route: entry.route,
      view: (entry.action && entry.action.path) || "",
      nonce: state.channelNonce,
      lang: state.lang,
    });
    frame.src = `/sandbox/app/${encodeURIComponent(entry.appId)}?${params.toString()}`;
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
      const b = el("button", {
        type: "button",
        class: "swatch" + (state.theme.accent === name ? " active" : ""),
        title: name,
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
          showPolicyBanner(`Capability Firewall blocked ${appId}: ${res.json.audit_violation.reason}`);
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

      if (msg.type === "rpc.batch" && Array.isArray(msg.calls)) {
        const res = await apiFetch(`/api/app/${encodeURIComponent(appId)}/rpc-batch`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ calls: msg.calls }),
        });
        if (res.status === 401) {
          showLogin("Session expired. Please sign in again.");
          return;
        }
        const results = (res.json && res.json.results) || [];
        for (const item of results) {
          if (item && item.status === 403 && item.audit_violation) {
            showPolicyBanner(`Capability Firewall blocked ${appId}: ${item.audit_violation.reason}`);
            break;
          }
        }
        if (msg.calls.some((c) => c.object === "uci" && c.method !== "get" && c.method !== "changes")) {
          refreshPending();
        }
        reply({ ok: Boolean(res.ok && res.json && res.json.ok), status: res.status, results });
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

      if (msg.type === "cgi.upload" && msg.buffer instanceof ArrayBuffer) {
        let confirmed = false;
        const doUpload = async () => {
          const fd = new FormData();
          fd.append("filename", String(msg.filename || ""));
          if (msg.chmod) fd.append("chmod", String(msg.chmod));
          if (confirmed) fd.append("shell_confirmed", "true");
          fd.append("filedata", new Blob([msg.buffer]), "upload.bin");
          return apiFetch(`/api/app/${encodeURIComponent(appId)}/upload`, {
            method: "POST",
            body: fd,
          });
        };
        let res = await doUpload();
        if (res.status === 428 && res.json && res.json.requires_confirm) {
          confirmed = await requestShellConfirm(
            `Confirm sensitive file upload (${appId})`,
            res.json.error,
            { app: appId, path: msg.filename, bytes: msg.buffer.byteLength }
          );
          if (!confirmed) {
            reply({ ok: false, status: 403, error: "Cancelled by operator" });
            return;
          }
          res = await doUpload();
        }
        reply({
          ok: Boolean(res.json && res.json.ok),
          status: res.status,
          result: res.json ? res.json.result : null,
          error: res.json ? res.json.error : "upload failed",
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
      box.appendChild(
        el(
          "button",
          {
            type: "button",
            class: "cmdk-item",
            onclick: () => {
              $("cmdk-backdrop").classList.add("hidden");
              openRoute(r.route);
            },
          },
          [el("span", {}, r.trail), el("span", { class: "muted" }, r.appId)]
        )
      );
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
    await apiFetch("/api/app/luci-rs-shell/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ object: "uci", method: "revert", params: {} }),
    });
    refreshPending();
  });
  $("pending-apply").addEventListener("click", async () => {
    await apiFetch("/api/app/luci-rs-shell/rpc", {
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
