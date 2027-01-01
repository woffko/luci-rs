# `luci-rs` Compatibility Matrix (OpenWrt 25.12)

This document maps how OpenWrt 25.12 LuCI applications (both official `openwrt/luci` packages and third-party JS `view` packages) interact with `luci-rs` sandbox tiers, CSP profiles, and built-in native views.

---

## 1. Compatibility Summary

- **Client-side JS `view` apps** (official OpenWrt 25.12 `luci-mod-*` and `luci-app-*` packages plus third-party JS apps) run unmodified inside the `null`-origin sandbox over bridged `ubus` JSON-RPC and hardened native `cgi-{upload,download,exec,backup}` endpoints.
- **Built-in native views**:
  - `admin/services/luci-rs` — native **Services › Web Server (luci-rs)** settings (Port 443 cutover/coexistence, OpenWrt ACME TLS installation, listener/policy config, active sessions).
  - `admin/services/uhttpd` · native notice explaining that `uhttpd` settings apply only to legacy LuCI, with a shortcut to `Services › Web Server (luci-rs)` and an optional coexistence escape hatch.
  - `admin/services/ttyd` (`builtin-ttyd-notice`) — native notice in place of the terminal page of `luci-app-ttyd`, see below.
  - `admin/system/commands/dashboard` (`builtin-commands`) — replaces legacy `.ut`/`.uc` Custom Commands dashboard without Lua/ucode templates.
  - `admin/vpn/openvpn` (`builtin-openvpn`) — replaces OpenWrt 25.12's Lua CBI `luci-app-openvpn` view without Lua or `luci-compat`.
- **Web terminals (`luci-app-ttyd`)**: stock `luci-app-ttyd` embeds an external-port `<iframe>` (`http://<host>:7681`), which browsers block as mixed content under HTTPS. An authenticated WS proxy (`/ws/app/luci-app-ttyd`) is present. The separate plugin package [`luci-rs-terminal`](https://github.com/woffko/luci-rs-terminal) works over Unix sockets and opens no TCP port; while it is installed, the entry of `luci-app-ttyd` is not in the menu. By default it offers a restricted diagnostics shell, and its root terminal has to be allowed in `/etc/config/luci-rs-terminal`. It does not stop `ttyd`: a `ttyd` that is installed as well goes on listening on `:7681` until it is switched off (`uci set ttyd.@ttyd[0].enable=0`, `uci commit ttyd`, `/etc/init.d/ttyd restart`) or removed. Without the plugin, a notice stands in for the page of `luci-app-ttyd`: it warns that this terminal is not secure, names `luci-rs-terminal` and links to the ttyd settings.

---

## 2. Client JS SDK Surface (`luci-base`)

OpenWrt 25.12 LuCI apps depend on the following core `luci-base` modules (plus app-private modules under `/www/luci-static/resources/<app>/*.js`):

| `luci-base` Module | Handling in `luci-rs` Sandbox |
|---|---|
| `ui` | Loaded from `/sandbox/mod/ui.js` (zero-eval); `ui.uploadFile` XHR handed to the shell over the `MessagePort` of the page; all widgets styled in `luci-rs-compat.css` |
| `poll` | Built into `luci.js`, exposed via overridden `L.require` |
| `rpc` | Loaded from `/sandbox/mod/rpc.js`; underlying `/ubus` XHR (single + chunked batch `<= 32`) bridged over the `MessagePort` of the page, without the real `sid` |
| `view` | Built into `luci.js`, exposed via overridden `L.require` |
| `form` | Loaded from `/sandbox/mod/form.js` (zero-eval), styled by `luci-rs-compat.css` |
| `uci` | Loaded from `/sandbox/mod/uci.js` over bridged `rpc` + centralized Pending Changes / Diff / Rollback |
| `baseclass` | Built into `luci.js` (`L.Class`) |
| `network` | Loaded from `/sandbox/mod/network.js` (including `luci-proto-*` ACL integration for WireGuard/etc.) |
| `dom` | Built into `luci.js` (`L.dom` / `E()`) |
| `fs` | Loaded from `/sandbox/mod/fs.js` over bridged `rpc` (`file.*`) and native `cgi-{exec,download,upload}` |
| `tools.widgets` | Loaded from `/sandbox/mod/tools/widgets.js` |
| `validation` | Loaded from `/sandbox/mod/validation.js` |
| `firewall` / `tools.firewall` | Loaded from `/sandbox/mod/firewall.js` |
| `request` | Built into `luci.js` (`L.Request`) over intercepted `SandboxedXHR` / `fetch` |
| `tools.{views,network,prng,dnsrecordhandlers}` | Loaded via `/sandbox/mod/tools/*.js` |
| `session` / `uqr` | Loaded via `/sandbox/mod/*.js` (isolated per-app storage bridge) |

Tested on OpenWrt 25.12.7 on x86_64 in a virtual machine and on real
routers. The Makefile and cross-compilation settings also cover AArch64,
ARM, MIPS, MIPSel and RISC-V.

External programs that use `/ubus` need uhttpd on another port.
luci-rs does not serve this endpoint.

## Applications from woffko

"Works" refers to the web pages. It says nothing about the installation
or operation of the underlying daemon.

| Package | Page support | Tier | Notes |
|---|---|---|---|
| [`luci-app-kea`](https://github.com/woffko/luci-app-kea) | Works with limits | 1 | Use 0.17.6 or later. **Reserve IP** does not work from the dashboard card. Use it on the Kea pages. |
| [`luci-app-ha-cluster`](https://github.com/woffko/openwrt-ha-feed) | Works with limits | 1 | Role badge with this feed or [upstream](https://github.com/pgaufillet/openwrt-ha-feed). The DHCPv4 notice requires this fork. |
| [`luci-app-mqtt-metrics`](https://github.com/woffko/mqtt-base-owrt-rs) | Works | 1 | Status and forms. |
| [`luci-app-network-topology`](https://github.com/woffko/network-topology) | Works | 1 | Map and labels. |
| [`luci-app-apcontroller`](https://github.com/woffko/apcontroller) | Works | 1 | Access point pages. |
| [`luci-app-haproxy-advanced`](https://github.com/woffko/luci-app-haproxy-advanced) | Works | 1 | Configuration pages. |
| [`luci-app-avahi`](https://github.com/woffko/luci-app-avahi) | Works | 1 | Use the packaged pages. The example manifest only illustrates the format. |
| [`luci-app-frr`](https://github.com/woffko/luci-app-frr) | Works | 1 | LuCI forms. |
| [`luci-app-snort3`](https://github.com/woffko/luci-app-snort3) | Works | 1 | LuCI forms. |
| [`luci-app-freeradius3`](https://github.com/woffko/luci-app-freeradius3) | Works | 1 | LuCI forms. |
| [`luci-app-cake-autorate-rs`](https://github.com/woffko/cake-autorate-rs-owrt) | Works | 2 | Calibration profile cards. |
| [`luci-app-tcpdump`](https://github.com/woffko/luci-app-tcpdump) | Works | 2 | Downloads use a one-time ticket valid for 30 seconds. |

Tier 1 uses the normal sandbox. This includes status cards, canvas,
SVG, session storage support and read-only `session.access` checks
against both account and application permissions. Tier 2 also uses
the gateway for file transfers or command execution. Tier 3 needs a
specific exception. Tier 4 covers administrative tools with broad
permissions. Tier 5 uses a built-in page or notice.

## 3. Compatibility Tiers

| Tier | Description | Sandbox & Policy Profile |
|---|---|---|
| **Tier 1 (Pure Sandbox)** | Pure JS `view` + `ubus`/`uci`, no `cgi-io`, no external `fetch`, no subframes | `sandbox="allow-scripts allow-forms allow-downloads allow-modals"`, `connect-src 'none'`, `frame-src 'none'`, `enforcing` |
| **Tier 2 (Sandbox + Native `cgi-io`)** | Pure JS `view` using `cgi-upload` / `cgi-download` / `cgi-exec` / `cgi-backup` | Same + Rust streaming endpoints `/api/app/<id>/{upload,download-ticket,exec}` |
| **Tier 3 (Sandbox + Scoped Policy)** | Needs narrow `connect-src`, local `frame-src` (`map.html`), or WS proxy | Base sandbox + per-app `CspProfile` or authenticated `/ws/app/<id>` |
| **Tier 4 (Privileged Admin Tool)** | Wide root-level `acl.d` (`file:*`, `rpcd`, `sysupgrade`) | Sandbox + strict symlink/path checks + **confirmation in the shell (`HTTP 428`) on critical mutations** |
| **Tier 5 (Legacy Non-JS / Native)** | Lua CBI (`.lua`/`.htm`), `.ut` template, or `luci-rs` native management | Built-in native view via `replaces` (`builtin-commands`, `builtin-openvpn`, `admin/services/luci-rs`, `admin/services/uhttpd`, `admin/services/ttyd`) |

---

## 4. Package Matrix

| Package(s) | Special Requirements | Tier | Notes |
|---|---|---|---|
| `luci-mod-{status,system,network,dashboard,dsl,battstatus}` | Core modules, `status/include/*.js` overview cards, `luci-proto-*` handlers | **Tier 1–2** | Overview mounts `status/include/*.js` inside sandbox; Backup/Flash uses native streaming upload & `cgi-backup` |
| `luci-app-firewall` | Multi-select `ui.Dropdown`, zone/interface badges, `nftables` status | **Tier 1–2** | Verified modals, multi-select protocol chips, and `nftables` tables |
| [`luci-app-mwan3`](https://openwrt.org/docs/guide-user/network/wan/multiwan/mwan3), `luci-app-unbound`, `luci-app-statistics`, `luci-app-acme`, `luci-app-nlbwmon`, `luci-app-vnstat2`, `luci-app-chrony`, `luci-app-ddns`, `luci-app-upnp`, `luci-app-wol` | `cgi-{upload,download,exec}`, `<form action=".../cgi-download">`, or bare PATH commands | **Tier 2** | Form/XHR/fetch intercepted by Shim; downloads use single-use 30 s tickets |
| `luci-app-adblock`, `luci-app-banip` | Local `map.html` iframe + `log.read` + `cgi-io` | **Tier 3** | Scoped `frame-src 'self'` + narrow `log.read` overlay. The map itself is shown; its markers are not, because the page hands them over in `sessionStorage`, which an opaque origin does not have |
| `luci-app-attendedsysupgrade`, `luci-app-tailscale-community` | External HTTPS metadata `fetch()` | **Tier 3** | Narrow `connect-src` allowlist in `CspProfile` |
| `luci-app-acl`, `luci-app-advanced-reboot`, `luci-app-filemanager`, `luci-app-package-manager` | Wide admin capabilities (`file:*`, `uci:rpcd`, `reboot`, `apk`, large batches) | **Tier 4** | Client-side batch chunking (`<= 32`) + out-of-iframe confirmation (`HTTP 428`) |
| `luci-app-commands`, `luci-app-openvpn` | Legacy `.ut` dashboard / Lua CBI | **Tier 5** | Built-in native replacements (`builtin-commands`, `builtin-openvpn`) |
| `luci-app-uhttpd` | Legacy `uhttpd` settings | **Tier 5** | Replaced by native notice linking to `Services › Web Server (luci-rs)` |
| `luci-app-ttyd` | External-port `:7681` iframe terminal | **Tier 5** | Out of the menu with the plugin package [`luci-rs-terminal`](https://github.com/woffko/luci-rs-terminal); a warning in its place without it |


Specific page permissions include reading the system log for Travelmate,
adblock and banIP, reading network settings for strongSwan and reading
DHCP settings for Unbound and SmartDNS. ClamAV can start and stop services
through `luci.setInitAction`. The account must also have the relevant rights.
