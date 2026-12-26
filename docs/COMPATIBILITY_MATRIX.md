# `luci-rs` Compatibility Matrix (OpenWrt 25.12)

All figures below come from **direct static source analysis** (no assumptions) across:
- **15 custom and forked `luci-app-*` packages** (including `luci-app-cake-autorate-rs-lite`),
- **33 targeted official OpenWrt 25.12 `luci-app-*` packages**,
- **All 107 official `luci-app-*` and 8 `luci-mod-*` packages** on the `openwrt-25.12` branch of `openwrt/luci`.

---

## 1. Ecosystem Summary

| Group | Total Packages | Pure JS `view` | Lua CBI / `.htm` | Ucode `.ut` | CGI Scripts | Use `innerHTML` |
|---|---:|---:|---:|---:|---:|---:|
| **Custom / Forked (`woffko/*`)** | **15** | **15 (100%)** | **0** | **0** | **0** | **3** |
| **Targeted Official (33 packages)** | **33** | **31 (93.9%)** | **1** (`openvpn`) | **1** (`commands`) | **0** | **6** |
| **All `openwrt-25.12` `luci-app-*`** | **107** | **104 (97.2%)** | **1** (`openvpn`) | **2** (`commands`, `bmx7`) | **1** (`bmx7`) | **24** |
| **Official `luci-mod-*`** | **8** | **6** | **1** (`luci-mod-rpc`) | **1** (`luci-mod-status` index) | **0** | **4** |

### Key Empirical Findings
1. **100% of the 15 custom/forked packages** run entirely on client-side JS over `ubus` (`rpcd-mod-ucode`, `rpcd-mod-file`, native Rust daemons) — zero Lua, zero `.ut`, zero `uhttpd` dependency.
2. **None of the 15 custom packages open browser WebSockets.** Among all 48 targeted packages, the sole WebSocket app is **`luci-app-ttyd`**.
3. **31 packages** (`mwan3`, `apcontroller`, `snort3`, `filemanager`, `nlbwmon`, `ddns`, `cloudflared`, `tailscale-community`, etc.) write to `innerHTML`, validating the `null`-origin sandbox + Capability Firewall architecture.
4. **Only 2 of the 48 targeted packages are non-JS:** `luci-app-openvpn` (Lua CBI) and `luci-app-commands` (`.ut` template). Both are covered natively in `luci-rs` via built-in `replaces` modules (`builtin-openvpn` and `builtin-commands`), eliminating any dependency on Lua or `luci-compat`.

---

## 2. Client JS SDK Surface (`luci-base`)

Across all 130 scanned packages, **99%+** of `'require ...'` imports target just **20 `luci-base` modules** (everything else is app-private modules under `/www/luci-static/resources/<app>/*.js`):

| `luci-base` Module | Custom (of 15) | Official `luci-app-*` (of 107) | `luci-mod-*` (of 8) | Handling in `luci-rs` Sandbox |
|---|---:|---:|---:|---|
| `ui` | 15 | 55 | 6 | Loaded from `/sandbox/mod/ui.js` (zero-eval); `ui.uploadFile` XHR routed via `postMessage` |
| `poll` | 14 | 34 | 6 | Built into `luci.js`, exposed via overridden `L.require` |
| `rpc` | 14 | 60 | 6 | Loaded from `/sandbox/mod/rpc.js`; underlying `/ubus` XHR (single + batch) bridged via `postMessage` without real `sid` |
| `view` | 13 | 94 | 5 | Built into `luci.js`, exposed via overridden `L.require` |
| `form` | 12 | 94 | 3 | Loaded from `/sandbox/mod/form.js` (zero-eval), styled by `luci-rs-compat.css` |
| `uci` | 11 | 65 | 4 | Loaded from `/sandbox/mod/uci.js` over bridged `rpc` + Shell Pending Changes sync |
| `baseclass` | 8 | 19 | 5 | Built into `luci.js` (`L.Class`) |
| `network` | 5 | 18 | 3 | Loaded from `/sandbox/mod/network.js` |
| `dom` | 5 | 23 | 5 | Built into `luci.js` (`L.dom` / `E()`) |
| `fs` | 5 | 55 | 5 | Loaded from `/sandbox/mod/fs.js` over bridged `rpc` (`file.*`) |
| `tools.widgets` | 4 | 51 | 2 | Loaded from `/sandbox/mod/tools/widgets.js` |
| `validation` | 1 | 5 | 2 | Loaded from `/sandbox/mod/validation.js` |
| `firewall` / `tools.firewall` | 0 | 2 | 2 | Loaded from `/sandbox/mod/firewall.js` |
| `request` | 0 | 3 | 1 | Built into `luci.js` (`L.Request`) over intercepted `SandboxedXHR` |
| `tools.{views,network,prng,dnsrecordhandlers}` | 0 | 6 | 4 | Loaded via `/sandbox/mod/tools/*.js` |
| `session` / `uqr` | 0 | 3 | 1 | Loaded via `/sandbox/mod/*.js` |

**Verified Runtime Execution:** Real unmodified OpenWrt 25.12 `cbi.js`, `luci.js`, `rpc.js`, `uci.js`, `fs.js`, and `validation.js` execute cleanly inside V8 with `codeGeneration: { strings: false }` (physically blocking `eval`/`new Function`), and **1,849 real LuCI `.js` files** wrap and parse in V8 with **0 syntax errors**.

---

## 3. Compatibility Tiers

| Tier | Description | Sandbox & Policy Profile |
|---|---|---|
| **Tier 1 (Pure Sandbox)** | Pure JS `view` + `ubus`/`uci`, no `cgi-io`, no external `fetch`, no subframes | `sandbox="allow-scripts allow-forms allow-downloads"`, `connect-src 'none'`, `frame-src 'none'`, `enforcing` |
| **Tier 2 (Sandbox + Native `cgi-io`)** | Pure JS `view` using `cgi-upload` / `cgi-download` / `cgi-exec` / `cgi-backup` | Same + Rust streaming endpoints `/api/app/<id>/{upload,download-ticket,exec}` |
| **Tier 3 (Sandbox + Scoped Policy)** | Needs narrow `connect-src`, local `frame-src` (`map.html`), or WS proxy (`ttyd`) | Base sandbox + per-app `CspProfile` or authenticated `/ws/app/<id>` |
| **Tier 4 (Privileged Admin Tool)** | Wide root-level `acl.d` (`file:*`, `rpcd`, `sysupgrade`) | Sandbox + strict path checks + **Trusted Shell confirmation (`HTTP 428`) on critical mutations** |
| **Tier 5 (Legacy Non-JS)** | Lua CBI (`.lua`/`.htm`) or `.ut` template | Built-in native replacement via `replaces` (`builtin-commands`, `builtin-openvpn`) |

---

## 4. Detailed Matrix: 15 Custom & Forked Packages

| Package | View Type / Volume | Backend (`ubus` / `rpcd` / `file`) | Special Browser APIs | Tier | Notes |
|---|---|---|---|---|---|
| **`luci-app-kea`** | JS `view` · 9 routes · 19 files (7,287 LOC) + `41_kea.js` | `rpcd/ucode/luci.kea`, `ha-cluster:nodes` (pure ubus, 0 `file`, 0 `cgi-io`) | `L.url`, status card `status/include/41_kea.js` | **Tier 1** | Full isolation; status card rendered in Overview |
| **`luci-app-ha-cluster`** | JS `view` · 7 routes · 6 files (2,593 LOC) | `libexec/rpcd/ha-cluster`, `uci` (5 configs), `file.write` `/etc/hotplug.d/keepalived/*` | `L.url` | **Tier 1** | Source of `MASTER`/`BACKUP` role for dynamic HA accent |
| **`luci-app-mwan3`** | JS `view` · 12 routes · 11 files (1,067 LOC) + `90_mwan3.js` | `mwan3:status`, `file.exec` (`mwan3`, `luci-mwan3`), `file.write` `/etc/mwan3.user` | `innerHTML`, `cgi-io: exec`, status card `90_mwan3.js` | **Tier 2** | `innerHTML` isolated; `cgi-exec` native |
| **`luci-app-cake-autorate-rs`** | JS `view` · 5 routes · 5 files (11,890 LOC) | Rust daemon, `uci` (`cake-autorate`, `sqm`, `mwan3`, `network`), `file.read/exec` | `canvas`, `blob_dl`, `L.env`, `L.url`, `style`, `cgi-io: exec` | **Tier 2** | Canvas charts run natively inside sandbox |
| **`luci-app-cake-autorate-rs-lite`** | JS `view` · 3 routes · 2 files (501 LOC) | `uci`, `file.read` `/var/run/cake-autorate/*/status.json` | None | **Tier 1** | Lightweight variant for constrained routers |
| **`luci-app-mqtt-metrics`** | JS `view` · 6 routes · 6 files (1,243 LOC) | Rust daemon `mqtt-metrics`, `uci` (`mqtt-metrics`) | `L.url` | **Tier 1** | Pure ubus + UCI |
| **`luci-app-network-topology`** | JS `view` · 3 routes · 4 files (3,494 LOC) + 1 CSS | Rust daemon `network-topology`, `uci` (`network-topology`) | `canvas`, `svg`, 2 internal JS modules (`graph.js`, `details.js`) | **Tier 1** | Full-bleed Canvas/SVG topology graph in sandbox |
| **`luci-app-neuroguard`** | JS `view` · 27 routes · 17 files (4,831 LOC) | Rust daemons `neuroguard`, `neuroguard.wifi`, `uci` (`neuroguard*`) | `L.url`, `session.access` | **Tier 1** | Uses intersected read-only `session.access` |
| **`luci-app-apcontroller`** | JS `view` · 1 route · 1 file (1,593 LOC) | `libexec/rpcd/apcontroller`, `file.write` `/usr/share/apcontroller/apcontroller.user` | `innerHTML` | **Tier 1** | `innerHTML` isolated; pure ubus |
| **`luci-app-haproxy-advanced`** | JS `view` · 9 routes · 10 files (2,321 LOC) | `rpcd/ucode/luci.haproxy-advanced`, `uci` (`haproxy-advanced`, `acme`, `firewall`, `network`, `wireless`) | `sessionStorage` | **Tier 1** | `sessionStorage` emulated per-app via Shim |
| **`luci-app-avahi`** | JS `view` · 3 routes · 2 files (432 LOC) | `rpcd/ucode/luci.avahi.uc`, `uci` (`avahi`) | None | **Tier 1** | Also ships example declarative manifest (`examples/plugins/avahi.json`) |
| **`luci-app-frr`** | JS `view` · 3 routes · 3 files (1,452 LOC) + 1 CSS | `rpcd/ucode/luci.frr.uc`, `uci` (`frr`) | None | **Tier 1** | Pure ubus + UCI |
| **`luci-app-snort3`** | JS `view` · 9 routes · 10 files (2,718 LOC) | `rpcd/ucode/luci.snort`, `uci` (`snort`, `network`) | `svg`, `blob_dl`, `innerHTML`, `L.url`, `style` | **Tier 1** | SVG charts work natively; `innerHTML` isolated |
| **`luci-app-freeradius3`** | JS `view` · 7 routes · 7 files (1,679 LOC) + 1 CSS | `rpcd/ucode/freeradius3.uc`, `uci` (`freeradius3`) | `sessionStorage`, `blob_dl`, `L.env` | **Tier 1** | `sessionStorage` + `Blob` cert downloads supported |
| **`luci-app-tcpdump`** | JS `view` · 1 route · 1 file (460 LOC) | `rpcd/ucode/luci.tcpdump.uc`, `file.read` `/tmp/luci-tcpdump/capture.pcap` | `<form action=".../cgi-download">`, `L.env` | **Tier 2** | Form intercepted by Shim → single-use `/api/download/<ticket>` |

---

## 5. Detailed Matrix: 33 Targeted Official OpenWrt 25.12 Packages

### 5.1. Routers & Installer (9 packages)

| Package | View Type / Volume | Special Requirements | Tier | Notes |
|---|---|---|---|---|
| **`luci-app-adblock`** | JS `view` · 7 files (2,226 LOC) | `cgi-{upload,download,exec}`, `iframe` (`map.html`), `log.read`, `sessionStorage`, `svg` | **Tier 3** | Local `frame-src 'self'` + `log.read` overlay |
| **`luci-app-banip`** | JS `view` · 8 files (2,364 LOC) | `cgi-{upload,download,exec}`, `iframe` (`map.html`), `log.read`, `sessionStorage`, `svg` | **Tier 3** | Local `frame-src 'self'` + `log.read` overlay |
| **`luci-app-chrony`** | JS `view` · 1 file (249 LOC) | `uci: chrony`, `file.exec` `chronyd -v` | **Tier 1** | Works out of the box |
| **`luci-app-ddns`** | JS `view` · 2 files (1,214 LOC) + `70_ddns.js` | `rpcd/ucode/ddns.uc`, `innerHTML`, `L.url` | **Tier 1** | Status card `70_ddns.js` in Overview |
| **`luci-app-firewall`** | JS `view` · 7 files (2,655 LOC) | `uci: firewall`, `tools/firewall.js`, `file.write` `/etc/firewall.user` | **Tier 1** | `tools/firewall.js` served via `/sandbox/mod/` |
| **`luci-app-package-manager`** | JS `view` · 1 file (1,330 LOC) | `cgi-upload` (`.apk`), `cgi-exec` (`package-manager-call`), `/etc/apk/repositories*` | **Tier 4** | Streaming upload + bounded exec |
| **`luci-app-unbound`** | JS `view` · 5 files (948 LOC) | `cgi-download`, `cgi-exec` (`unbound-control`), read-only `uci:dhcp`, `rc:init` | **Tier 2** | Read-only `uci:dhcp` overlay included |
| **`luci-app-upnp`** | JS `view` · 2 files (334 LOC) + `80_upnp.js` | `rpcd/ucode/luci.upnp`, `uci: upnpd` | **Tier 1** | Status card `80_upnp.js` in Overview |
| **`luci-app-wol`** | JS `view` · 1 file (292 LOC) | `rpcd/ucode/luci.wol`, `uci: luci-wol` | **Tier 1** | Also ships example manifest (`examples/plugins/wol.json`) |

### 5.2. Routers Only (8 packages)

| Package | View Type / Volume | Special Requirements | Tier | Notes |
|---|---|---|---|---|
| **`luci-app-acl`** | JS `view` · 1 file (341 LOC) | `uci: rpcd`, `cgi-io: list,read`, `/etc/passwd`, `acl.d/*.json` | **Tier 4** | `uci:rpcd` writes trigger Shell confirmation (`428`) |
| **`luci-app-advanced-reboot`** | JS `view` · 1 file (492 LOC) | `rpcd/ucode/luci.advanced-reboot`, `system:reboot`, `boot_partition` | **Tier 4** | Reboot / partition switch triggers Shell confirmation (`428`) |
| **`luci-app-attendedsysupgrade`** | JS `view` · 3 files (1,068 LOC) + `11_upgrades.js` | External HTTPS `fetch()` to ASU servers, `cgi-upload`, `rpc-sys:upgrade_start` | **Tier 3 + 4** | Narrow `connect-src` allowlist + Shell confirmation on `upgrade_start` |
| **`luci-app-commands`** | `.ut` + JS `view/commands.js` | `admin/system/commands/dashboard` (`commands.ut`) + `config` (JS) | **Tier 5** | Handled natively by `builtin-commands` + `RunConfiguredCommand` (zero `.ut`) |
| **`luci-app-filemanager`** | JS `view` · 4 files (4,288 LOC) | `file:*`, `cgi-{upload,download}`, `XHR`, `innerHTML`, `blob_dl` | **Tier 4** | Streaming IO + Shell confirmation on critical system paths |
| **`luci-app-statistics`** | JS `view` · 79 files (6,105 LOC) | `cgi-io: exec,read` (`rrdtool`), client-side chart rendering | **Tier 2** | Client JS charts run natively in sandbox |
| **`luci-app-ttyd`** | JS `view` · 2 files (124 LOC) | WebSocket terminal (`:7681`) | **Tier 3 + 4** | Authenticated Rust WS proxy `/ws/app/ttyd/` (close `:7681` on LAN) |
| **`luci-app-uhttpd`** | JS `view` · 1 file (254 LOC) | `uci: uhttpd`, `/etc/uhttpd.{crt,key}` | **Tier 1** | Relevant only in `--coexist` mode |

### 5.3. Installer Only (7 packages)

| Package | View Type / Volume | Special Requirements | Tier | Notes |
|---|---|---|---|---|
| **`luci-app-acme`** | JS `view` · 3 files (663 LOC) | `uci: acme,ddns`, `log:read`, `cgi-io: exec` | **Tier 2** | `luci-rs` reloads updated certificates on `SIGHUP` |
| **`luci-app-lldpd`** | JS `view` · 3 files (1,902 LOC) + 1 CSS | `rpcd/ucode/luci.lldpd`, `uci: lldpd` | **Tier 1** | Works out of the box |
| **`luci-app-nut`** | JS `view` · 6 files (602 LOC) | `uci: nut_{cgi,monitor,server}`, `file.exec` `ldd` | **Tier 1** | Works out of the box |
| **`luci-app-openvpn`** | **Lua CBI** (5 `.lua` + 3 `.htm`) | Only Lua package in OpenWrt 25.12 (`uci: openvpn,openvpn_recipes`, `/etc/openvpn/*`) | **Tier 5** | Replaced natively by `builtin-openvpn` (zero Lua / `luci-compat`) |
| **`luci-app-snmpd`** | JS `view` · 2 files (745 LOC) | `uci: snmpd`, `blob_dl` | **Tier 1** | Works out of the box |
| **`luci-app-sqm`** | JS `view` · 1 file (229 LOC) | `uci: sqm`, `file.read/list/exec` | **Tier 1** | Works out of the box |
| **`luci-app-strongswan-swanctl`** | JS `view` · 3 files (770 LOC) | `uci: ipsec`, read-only `uci:network`, `file.exec` `swanmon` | **Tier 1** | Read-only `uci:network` overlay included |

### 5.4. Catalog Only (9 packages)

| Package | View Type / Volume | Special Requirements | Tier | Notes |
|---|---|---|---|---|
| **`luci-app-clamav`** | JS `view` · 4 files (760 LOC) | `uci: clamav*`, `log:read`, `luci.setInitAction` | **Tier 1** | `luci.setInitAction` overlay included |
| **`luci-app-cloudflared`** | JS `view` · 3 files (330 LOC) | `uci: cloudflared`, `/etc/cloudflared/*`, `innerHTML`, `blob_dl` | **Tier 1** | `innerHTML` isolated |
| **`luci-app-coovachilli`** | JS `view` · 1 file (491 LOC) | `uci: coovachilli`, `luci-rpc:getNetworkDevices` | **Tier 1** | Works out of the box |
| **`luci-app-crowdsec-firewall-bouncer`** | JS `view` · 1 file (65 LOC) | `uci: crowdsec` | **Tier 1** | Works out of the box |
| **`luci-app-nlbwmon`** | JS `view` · 3 files (1,281 LOC) + 1 CSS | `canvas`, `cgi-upload`, `cgi-exec`, `XHR`, `innerHTML`, `blob_dl` | **Tier 2** | Streaming upload/exec + Canvas |
| **`luci-app-squid`** | JS `view` · 1 file (135 LOC) | `libexec/rpcd/luci.squid`, `/etc/squid/*` | **Tier 1** | Works out of the box |
| **`luci-app-tailscale-community`** | JS `view` · 1 file (591 LOC) | `rpcd/ucode/tailscale.uc`, external `fetch()`, `localStorage`, `innerHTML` | **Tier 3** | Scoped `connect-src` + emulated `localStorage` |
| **`luci-app-tor`** | JS `view` · 2 files (146 LOC) | `uci: tor,tor-hs`, `tor-hs-rpc:list-hs`, `/etc/tor/*` | **Tier 1** | Works out of the box |
| **`luci-app-vnstat2`** | JS `view` · 2 files (257 LOC) | `cgi-io: exec` (`vnstat`, `vnstati`), `blob_dl` | **Tier 2** | `vnstati` output via `cgi-exec` + `Blob` |

---

## 6. Remaining OpenWrt 25.12 Packages (`luci-mod-*` & 74 Other `luci-app-*`)

- **`luci-mod-system`**, **`luci-mod-network`**, **`luci-mod-status`**, **`luci-mod-dashboard`**, **`luci-mod-dsl`**, **`luci-mod-battstatus`** — supported directly (with `luci-mod-status` overview cards loaded via `view/status/include/*.js`).
- **Remaining 74 official `luci-app-*`**: 64 are pure **Tier 1**; 10 have special requirements covered by the same primitives (`adblock-fast`/`librespeed`/`dockerman` external `fetch`, `aria2`/`weechat`/`dockerman` WS proxy, `apinger`/`dockerman` iframe, `lxc`/`sshtunnel` `cgi-exec`, `olsr-viz` local cookie jar, `bmx7` legacy `.ut`).
