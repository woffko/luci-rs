# luci-rs

luci-rs is a web interface for OpenWrt 25.12 and later. Try it on port
8443 alongside LuCI. It runs your installed JavaScript LuCI applications
without changing their files.

[![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%2B%20(apk)-00B5E2?logo=openwrt)](openwrt/luci-rs/Makefile)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

The OPNsense-inspired interface has ten languages, a search across
settings and an optional [web terminal](#web-terminal).

<p align="center">
  <img src="docs/screenshots/dashboard-light-sidebar.png" alt="luci-rs Dashboard — Light Theme with Sidebar Navigation" width="100%" />
</p>

Each page runs in its own browser frame. A page can ask the router to
do something, but it never receives your rpcd session ID. In the default
mode, both your account and the application must have permission for
each call. These per-application checks are called the **Capability
Firewall**. Your network firewall rules are separate.

## Install

**Upgrading from r11 or earlier?** Use SSH for upgrades and removal.
From r15 or earlier, include your language package in the same install
command. Check [prerequisites and certificate warnings](docs/INSTALL.md)
before installing.

On the router, run `cat /etc/apk/arch`. Download the matching APK
and `SHA256SUMS` from [Releases](https://github.com/woffko/luci-rs/releases/latest). English is
built in. For another language, download the matching language package
from the same release. Copy the APKs to `/tmp`.

The packages are unsigned. Compare each digest with `SHA256SUMS` before
installing. This example uses r25 for x86_64 with German.

```sh
cd /tmp
sha256sum luci-*.apk
```

If the digests match, run these commands on the router. For English,
omit both language packages.

```sh
apk update
apk add luci-i18n-base-de
apk add --allow-untrusted ./luci-rs-0.1.0-r25_x86_64.apk ./luci-i18n-luci-rs-de-0.1.0-r25.apk
```

Sign in at `https://<router-ip>:8443/`. The first start creates a
self-signed certificate. In Safari or on iOS, use IPv4 or a hostname
without underscores. LuCI pages will not load from an IPv6 address there.

Open **Services › Web Server (luci-rs)**. **Replace LuCI on port 443**
checks the ports and stops uhttpd. If the gateway cannot bind, the router
restores uhttpd. Use **Restore LuCI coexistence (port 8443)** to switch back.
If you lose access, follow the [SSH recovery steps](docs/INSTALL.md#via-ssh-emergency-rollback).

To remove the interface and its translations, run `apk del -r luci-rs`.
Removal brings uhttpd back if luci-rs replaced it. Settings and certificates
remain. Remove the [terminal](#web-terminal) separately.

## Working with LuCI applications

The dashboard shows the status cards your packages install. On a phone,
tables collapse into lists and DHCP leases use two lines.

- Press **Ctrl+K** to find menu entries, pages, descriptions, labels and UCI
  names in English or your chosen language. Search opens actions and
  highlights settings in their tabs. It only shows pages you can open.
- Switch between the OPNsense-inspired sidebar and a classic top menu
  without reloading. The sidebar remembers collapsed sections.
- Choose automatic, light or dark mode and one of 15 palettes. Use one
  of 48 accents or a `#RRGGBB` value. Text contrast adjusts to the color.
  Forced colors and reduced motion follow system preferences.
  Install [`luci-color-patch`](https://github.com/woffko/luci-color-theme-patch) to share `luci.main.accent` with stock LuCI.
- The interface follows LuCI's language setting. Nine machine-assisted
  [translations](docs/TRANSLATING.md) supplement English.
- **OpenVPN** lists instances. Enable, disable or restart one, upload
  an `.ovpn` file or use **Create from Recipe**. **Custom Commands**
  shows the command and optional arguments for confirmation, then the
  output and exit code. Neither page needs Lua or `luci-compat`.

### DHCP and router pairs

On **Network › DHCP**, in interface dialogs and on status pages,
luci-rs checks which server handles each network, separately for IPv4
and IPv6. Where Kea has taken over, the old controls become inactive.
A warning points out competing servers. OpenWrt's Kea packages are enough
for detection. [luci-app-kea](https://github.com/woffko/luci-app-kea) adds the pages the notices link to.
Use version 0.17.6 or later with luci-rs.

When `ha-cluster` from the [woffko fork](https://github.com/woffko/openwrt-ha-feed) turns DHCPv4 off on
a BACKUP, the DHCP tab directs you to **High Availability**.

The role badge next to the version reads `master`, `backup` or
`maintenance`. With `ui.ha_role_accent` on, BACKUP also turns the accent
orange and FAULT (shown as `maintenance`) turns it red. The badge works
with color off, the default. MIXED and UNKNOWN show no badge.
The status call works with `luci-app-ha-cluster` from either
[the woffko feed](https://github.com/woffko/openwrt-ha-feed) or [upstream](https://github.com/pgaufillet/openwrt-ha-feed).

### Applying changes

The pending list groups edits by application. Choose **Revert All** to
discard them. **Save & Apply** warns before changing the interface
you are using. The router restores the old settings if the interface
cannot confirm the change within 90 seconds. If the address changes,
sign in at the new address within that time to keep it. A failed write,
for example on full flash, also triggers a rollback.

### Sessions and permissions

The web server page lists active sessions and lets you revoke them.
Sessions expire after 30 minutes idle or 12 hours total. Login limits
apply per address, per IPv6 /64 and across the router, with an exception
for known addresses. A warning stays on every page until root has a password.

For sensitive requests such as reboots, password changes and SSH key edits,
the broker can require confirmation outside the page (`HTTP 428`).
The page cannot approve its own request. **Stock LuCI's Backup / Flash
Firmware page can still flash, restore or reset without that extra prompt.**
Read the [known limits](docs/SECURITY.md#known-limits).

### Certificates

The gateway supports HTTP/2, TLS 1.2 and 1.3, and
[`X25519MLKEM768`](https://www.rfc-editor.org/rfc/rfc10024) with browsers
that offer it. Inspect the certificate source, path and fingerprint on
the web server page. Supply a PEM pair, choose **Reload TLS from Disk**,
return to the self-signed certificate or install a certificate from
[OpenWrt acme](https://openwrt.org/docs/guide-user/services/tls/acmesh). Renewals take effect without dropping
connections. HTTP-01 webroot validation still works on port 80.
[Installation](docs/INSTALL.md) covers regeneration, reloads and sysupgrade.

## Screenshots

<table>
  <tr>
    <td width="50%">
      <strong>Dark Mode (Tokyo Night) + Classic Top Menu Bar</strong><br />
      <img src="docs/screenshots/dashboard-dark-classic.png" alt="Dark Tokyo Night with Classic Top Menu Bar" />
    </td>
    <td width="50%">
      <strong>Appearance, Surfaces, Accents &amp; Menu Switcher</strong><br />
      <img src="docs/screenshots/theme-picker.png" alt="Appearance and Color Accent Picker" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Unmodified LuCI Firewall Modal &amp; Multi-Select Chips</strong><br />
      <img src="docs/screenshots/firewall-modal-dropdown.png" alt="Firewall Traffic Rule Modal with Multi-Select Protocol Dropdown" />
    </td>
    <td width="50%">
      <strong>Native Web Server Settings, Port 443 Cutover &amp; ACME TLS</strong><br />
      <img src="docs/screenshots/webserver-acme.png" alt="Services — Web Server (luci-rs) Settings Page" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Full-Text Settings Search (<code>Ctrl+K</code>)</strong><br />
      <img src="docs/screenshots/search-cmdk.png" alt="Full-Text Command Palette Search" />
    </td>
    <td width="50%" align="center">
      <strong>Mobile Responsive Layout (390 px)</strong><br />
      <img src="docs/screenshots/mobile-dashboard.png" alt="Mobile Responsive Dashboard" height="320" />
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <strong>Web Terminal (optional package <a href="https://github.com/woffko/luci-rs-terminal"><code>luci-rs-terminal</code></a>)</strong><br />
      <img src="docs/screenshots/terminal.png" alt="Jailed diagnostics shell of luci-rs-terminal inside luci-rs" />
    </td>
  </tr>
</table>

---

## Compatibility and limits

The [compatibility matrix](docs/COMPATIBILITY_MATRIX.md) lists applications
and exceptions for downloads, external requests and legacy pages.
The old uhttpd and ttyd pages show notices directing you to their alternatives.

The ports served by luci-rs have no `/ubus` endpoint. If an external
program uses it, keep uhttpd and `uhttpd-mod-ubus` on another port.
For peer role queries the [HA fork](https://github.com/woffko/openwrt-ha-feed) uses its own listener. Upgrade
every node to ha-cluster r36 or later for this feature. Keep `uhttpd`
installed on every node. Its regular service may stay off.

The r25 release has seven packages for x86_64, AArch64 and ARMv7 targets.
The x86_64 version ran on OpenWrt 25.12.7 in a VM and on physical routers.
For MIPS, MIPSel and RISC-V see the [source build notes](docs/INSTALL.md).

## Web terminal

[`luci-rs-terminal`](https://github.com/woffko/luci-rs-terminal) is a separate package that adds **Services → Terminal**: a jailed diagnostics shell (`ping`, `traceroute`), a root shell that is off until it is allowed over SSH, and on `x86_64` an optional MicroVM. It opens no TCP port. Sessions run through `luci-rs` with single-use tickets signed by the broker.

It takes the place of `luci-app-ttyd` in the menu. Where only `luci-app-ttyd` is installed, its menu entry shows a warning in place of the terminal and leads to the settings of `ttyd`, so that the service can be switched off.

There is no prebuilt terminal package yet. [Build it from source](https://github.com/woffko/luci-rs-terminal).
Installing it does not stop [ttyd](https://github.com/tsl0922/ttyd).
If installed, ttyd keeps listening on port 7681 until you
[disable it](docs/COMPATIBILITY_MATRIX.md) or remove it.

## Architecture Overview

One executable starts two processes under different accounts. The jailed
gateway serves pages without access to ubus. Only the root broker holds
rpcd session IDs, checks permissions and talks to ubus.

```mermaid
flowchart LR
    Browser["Browser\nShell + Per-App null-origin iframes\nHttpOnly Cookie + X-CSRF-Token"]
    Gateway["luci-rs (Gateway)\nu-jail · luci-rs:luci-rs · #![forbid(unsafe_code)]\nTLS/HTTP2 · JS modules · No /var/run/ubus"]
    Broker["luci-rs-broker\nroot:root · SO_PEERCRED · Session Store\nCapability Firewall · Confirmations · Safe FS/Exec"]
    System["OpenWrt 25.12\nubusd · rpcd · uci · procd · netifd"]

    Browser <-->|"HTTPS (443 / 8443)"| Gateway
    Gateway <-->|"NDJSON / Unix Socket\n(0750 root:luci-rs)"| Broker
    Broker <-->|"Native ubus / blobmsg"| System
```

The broker also handles streaming uploads, single-use 30-second download tickets and commands with bounded runtimes. See [Architecture](docs/ARCHITECTURE.md) for the broker protocol and sandbox.

## Settings

On **Services › Web Server (luci-rs)**, `listen_addr` selects a local
address, `allowed_host` restricts accepted hostnames and `policy_mode`
sets the Capability Firewall policy mode. Leave `enforcing` on for normal
use. The form checks for changes that would lock out this browser.

The button sets both port options. By hand, run the following commands.

```sh
/etc/init.d/uhttpd stop
/etc/init.d/uhttpd disable
uci set luci-rs.main.coexist='0'
uci set luci-rs.main.https_port='443'
uci commit luci-rs
/etc/init.d/luci-rs restart
```

Keep `redirect_https`
at `1`. Setting it to `0` in that mode serves the interface unencrypted
on port 80. See [all settings](docs/INSTALL.md#uci-settings).

## Build and development

Use the [OpenWrt SDK](docs/INSTALL.md) from a checkout. For development
without a router, run the [container lab](docker/README.md).

```sh
cargo test --workspace --locked
node --test frontend/tests/*.test.js
```

See [development checks](docs/DEVELOPMENT.md) for all build variants.
[Plugins](docs/PLUGINS.md) can define forms in JSON or serve their own
pages over a Unix socket, replace a route and open WebSocket sessions
with broker-signed tickets.

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md) · OpenWrt 25.12 SDK builds, installation, switching ports, and certificates.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Full architecture, privilege boundary, Capability Firewall, JavaScript modules, theming system, and Plugin SDK.
- [docs/SECURITY.md](docs/SECURITY.md) · Threat model, security boundaries, what has been hardened, known limits, and reporting guidance.
- [docs/COMPATIBILITY_MATRIX.md](docs/COMPATIBILITY_MATRIX.md) · OpenWrt 25.12 `luci-base` JS SDK surface, sandbox tiers, and tested package matrix.
- [docker/README.md](docker/README.md) · Unprivileged local OpenWrt 25.12 container lab.
- [docs/PLUGINS.md](docs/PLUGINS.md) · Writing a plugin with its own pages and WebSocket sessions: manifest, key, ticket, frames, messages.
- [docs/TRANSLATING.md](docs/TRANSLATING.md) · Languages, changing a translation, and adding a language.
- [frontend/tests/README.md](frontend/tests/README.md) · How the frontend tests work and what they need.
- [examples/plugins/](examples/plugins/) · `avahi.json` and `wol.json` illustrate the format only. Do not install them as definitions for [Avahi](https://github.com/woffko/luci-app-avahi) or Wake on LAN.

---

## License

[Apache License 2.0](LICENSE), the license of LuCI itself. [NOTICE](NOTICE) names the parts that come from other projects.

Releases up to 0.1.0-r17 were published under GPL-2.0-only. They may be used under the Apache License 2.0 as well.
