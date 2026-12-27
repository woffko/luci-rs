# `luci-rs` Compatibility Matrix (OpenWrt 25.12)

This document maps how OpenWrt 25.12 LuCI applications (both official `openwrt/luci` packages and third-party JS `view` packages) interact with `luci-rs` sandbox tiers, CSP profiles, and built-in native replacements.

---

## 1. Compatibility Summary

- **Client-side JS `view` apps** (the vast majority of OpenWrt 25.12 `luci-app-*` and `luci-mod-*` packages) run unmodified inside the `null`-origin sandbox over bridged `ubus` JSON-RPC and native `cgi-{upload,download,exec,backup}` endpoints.
- **WebSocket terminals** (`luci-app-ttyd`) are routed through the authenticated Rust WS reverse proxy (`/ws/app/ttyd/`).
- **Legacy non-JS apps** (`luci-app-commands` `.ut` dashboard and `luci-app-openvpn` Lua CBI) are handled by built-in native replacements (`replaces`), requiring neither Lua nor `luci-compat`.

---

## 2. Client JS SDK Surface (`luci-base`)

OpenWrt 25.12 LuCI apps primarily depend on the following core `luci-base` modules (plus app-private modules under `/www/luci-static/resources/<app>/*.js`):

| `luci-base` Module | Handling in `luci-rs` Sandbox |
|---|---|
| `ui` | Loaded from `/sandbox/mod/ui.js` (zero-eval); `ui.uploadFile` XHR handed to the shell over the `MessagePort` of the page |
| `poll` | Built into `luci.js`, exposed via overridden `L.require` |
| `rpc` | Loaded from `/sandbox/mod/rpc.js`; underlying `/ubus` XHR (single + batch) bridged over the `MessagePort` of the page, without the real `sid` |
| `view` | Built into `luci.js`, exposed via overridden `L.require` |
| `form` | Loaded from `/sandbox/mod/form.js` (zero-eval), styled by `luci-rs-compat.css` |
| `uci` | Loaded from `/sandbox/mod/uci.js` over bridged `rpc` + Shell Pending Changes sync |
| `baseclass` | Built into `luci.js` (`L.Class`) |
| `network` | Loaded from `/sandbox/mod/network.js` |
| `dom` | Built into `luci.js` (`L.dom` / `E()`) |
| `fs` | Loaded from `/sandbox/mod/fs.js` over bridged `rpc` (`file.*`) |
| `tools.widgets` | Loaded from `/sandbox/mod/tools/widgets.js` |
| `validation` | Loaded from `/sandbox/mod/validation.js` |
| `firewall` / `tools.firewall` | Loaded from `/sandbox/mod/firewall.js` |
| `request` | Built into `luci.js` (`L.Request`) over intercepted `SandboxedXHR` |
| `tools.{views,network,prng,dnsrecordhandlers}` | Loaded via `/sandbox/mod/tools/*.js` |
| `session` / `uqr` | Loaded via `/sandbox/mod/*.js` |

*(Note: Automated checks so far cover unit/integration tests, V8 syntax parsing of wrapped modules, and V8 no-eval execution of `cbi.js`/`luci.js`/`rpc.js`/`uci.js`/`fs.js`/`validation.js`; full runtime testing in QEMU/real OpenWrt 25.12 hardware is still required before release.)*

---

## 3. Compatibility Tiers

| Tier | Description | Sandbox & Policy Profile |
|---|---|---|
| **Tier 1 (Pure Sandbox)** | Pure JS `view` + `ubus`/`uci`, no `cgi-io`, no external `fetch`, no subframes | `sandbox="allow-scripts allow-forms allow-downloads allow-modals"`, `connect-src 'none'`, `frame-src 'none'`, `enforcing` |
| **Tier 2 (Sandbox + Native `cgi-io`)** | Pure JS `view` using `cgi-upload` / `cgi-download` / `cgi-exec` / `cgi-backup` | Same + Rust streaming endpoints `/api/app/<id>/{upload,download-ticket,exec}` |
| **Tier 3 (Sandbox + Scoped Policy)** | Needs narrow `connect-src`, local `frame-src` (`map.html`), or WS proxy (`ttyd`) | Base sandbox + per-app `CspProfile` or authenticated `/ws/app/<id>` |
| **Tier 4 (Privileged Admin Tool)** | Wide root-level `acl.d` (`file:*`, `rpcd`, `sysupgrade`) | Sandbox + strict path checks + **Trusted Shell confirmation (`HTTP 428`) on critical mutations** |
| **Tier 5 (Legacy Non-JS)** | Lua CBI (`.lua`/`.htm`) or `.ut` template | Built-in native replacement via `replaces` (`builtin-commands`, `builtin-openvpn`) |

---

## 4. Notable Package Requirements

| Package | Special Requirements | Tier | Notes |
|---|---|---|---|
| `luci-app-kea`, `luci-app-ha-cluster`, `luci-app-mqtt-metrics`, `luci-app-network-topology`, `luci-app-apcontroller`, `luci-app-haproxy-advanced`, `luci-app-avahi`, `luci-app-frr`, `luci-app-snort3`, `luci-app-freeradius3` | Pure JS `view` over `ubus`/`uci` (`sessionStorage`, `canvas`, `svg`, status include cards) | **Tier 1** | Isolated in `null`-origin sandbox; `ha-cluster` also provides optional HA role tinting |
| `luci-app-neuroguard` | Calls read-only `session.access` | **Tier 1** | Evaluated against intersected `OperatorACL ∩ AppPolicy` |
| `luci-app-mwan3`, `luci-app-cake-autorate-rs`, `luci-app-tcpdump`, `luci-app-unbound`, `luci-app-statistics`, `luci-app-acme`, `luci-app-nlbwmon`, `luci-app-vnstat2` | `cgi-{upload,download,exec}` or `<form action=".../cgi-download">` | **Tier 2** | Form/XHR/fetch intercepted by Shim; downloads use single-use tickets |
| `luci-app-adblock`, `luci-app-banip` | Local `map.html` iframe + `log.read` + `cgi-io` | **Tier 3** | Scoped `frame-src 'self'` + `log.read` overlay. The map itself is shown; its markers are not, because the page hands them over in `sessionStorage`, which an opaque origin does not have |
| `luci-app-attendedsysupgrade`, `luci-app-tailscale-community` | External HTTPS metadata `fetch()` | **Tier 3** | Narrow `connect-src` allowlist in `CspProfile` |
| `luci-app-ttyd` | WebSocket terminal (`:7681`) | **Tier 3 + 4** | Authenticated Rust WS proxy `/ws/app/ttyd/` |
| `luci-app-acl`, `luci-app-advanced-reboot`, `luci-app-filemanager`, `luci-app-package-manager` | Wide admin capabilities (`file:*`, `uci:rpcd`, `reboot`, `apk`) | **Tier 4** | Out-of-iframe confirmation (`HTTP 428`) on high-risk actions |
| `luci-app-commands`, `luci-app-openvpn` | Legacy `.ut` dashboard / Lua CBI | **Tier 5** | Built-in native replacements (`builtin-commands`, `builtin-openvpn`) |
| `luci-mod-{system,network,status,dashboard,dsl,battstatus}` | Core system modules & `status/include/*.js` cards | **Tier 1** | Overview mounts `status/include/*.js` cards inside sandbox |
