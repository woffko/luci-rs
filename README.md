# luci-rs

**A modern, compact, privilege-separated Rust WebUI engine, browser sandbox runtime, and `ubus` broker for OpenWrt 25.12+ (`apk`).**

[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20MSRV%201.89-orange?logo=rust)](Cargo.toml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%2B%20(apk)-00B5E2?logo=openwrt)](openwrt/luci-rs/Makefile)
[![Gateway Safety](https://img.shields.io/badge/gateway-%23!%5Bforbid(unsafe__code)%5D-brightgreen)](crates/luci-rs-gateway/src/lib.rs)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

`luci-rs` replaces `uhttpd`, `uhttpd-mod-ubus`, `cgi-io`, and legacy LuCI themes with a two-process Rust architecture that runs **unmodified OpenWrt 25.12 `luci-app-*` packages** inside per-app `null`-origin browser sandboxes. It is an alternative web interface for OpenWrt routers that installs beside stock LuCI, delivering an OPNsense-inspired interface, instant full-text settings search, orthogonal light/dark/accent theming, ten languages, one-click Port 443 takeover with rollback, native OpenWrt ACME TLS integration, and an optional hardened [web terminal](#web-terminal).

<p align="center">
  <img src="docs/screenshots/dashboard-light-sidebar.png" alt="luci-rs Dashboard — Light Theme with Sidebar Navigation" width="100%" />
</p>

---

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

## Key Features

### Drop-in OpenWrt 25.12 Compatibility
- Runs unmodified JavaScript `luci-app-*` and `luci-mod-*` packages (`menu.d`, `acl.d`, `view/**/*.js`, `.lmo` translations, `status/include/*.js`, `rpcd-mod-ucode`, `rpcd-mod-file`) with **zero edits to installed packages**.
- Built-in native replacements (`replaces`) for legacy non-JS apps (`luci-app-commands` `.ut` dashboard and `luci-app-openvpn` Lua CBI), requiring neither Lua nor `luci-compat`.
- Full native `.lmo` i18n engine (`SuperFastHash` parity, gettext `Plural-Forms`, RFC 4647 `Accept-Language`).
- Drop-in OpenWrt `ui.js` widget theme (`luci-rs-compat.css`) covering `ui.Dropdown` (single, multi-select chips, `-- custom --`), `ui.Combobox`, `ui.ComboButton`, `ui.DynamicList`, `ui.FileUpload`, `ui.RangeSlider`, modals, tabs, zone/interface badges, and responsive phone tables.

### Security by Construction
- **Two-process privilege separation:**
  - `luci-rs` (**unprivileged gateway**, `luci-rs:luci-rs`, `procd` `ujail`, `#![forbid(unsafe_code)]`, only `CAP_NET_BIND_SERVICE`) handles TLS 1.2/1.3 (post-quantum key exchange `X25519MLKEM768` with browsers that offer it), HTTP/2, static assets, JS module wrapping, and UI serving—with **zero access to `/var/run/ubus`**.
  - `luci-rs-broker` (**privileged broker**, `root:root`, `SO_PEERCRED` peer authentication) is the sole holder of `ubus_rpc_session` tokens, enforcing ACLs and safe file/exec operations. Real `rpcd` session IDs **never reach the browser or gateway memory**.
- **Per-app `null`-origin browser sandbox:** Every `luci-app-*` runs inside `<iframe sandbox="allow-scripts allow-forms allow-downloads allow-modals">` (without `allow-same-origin`) over a `MessagePort` that the shell hands to that page only.
- **Zero `'unsafe-eval'`:** Server-side LuCI JS module wrapping (`/sandbox/mod/*.js` → `__luci_rs_define`) runs unmodified OpenWrt `luci-base` (`luci.js`, `form.js`, `ui.js`, `rpc.js`, `uci.js`, `fs.js`, `network.js`) under strict `script-src 'self'`.
- **Per-App Capability Firewall:** Every RPC is authorized against the intersection $\text{OperatorACL}(\text{rpcd}) \cap \text{AppPolicy}(\text{app\_id})$, with `enforcing` (default), `learning` (logs minimal `acl.d` diffs), and `admin-unrestricted` modes, plus **broker-held out-of-iframe confirmations (`HTTP 428`)** for calls and files that lead to root access (password change, SSH keys, init scripts, `system.reboot`, TLS/server changes). [Known limits](docs/SECURITY.md#known-limits) lists what is not asked for.
- **Hardened native `cgi-io` replacement:** Streaming chunked uploads/downloads with `O_NOFOLLOW`, single-use 30 s download tickets, and bounded `process_group(0)` subprocess execution with automatic kill-on-drop.

### Modern UX, Theming & Operations
- **Dual navigation layouts:** Switch live between the **OPNsense-inspired Sidebar Rail** (with persisted collapsed section state) and a **Classic Top Menu Bar**.
- **Orthogonal theming (`luci-color-patch` compatible):** `Auto` / `Light` / `Dark` modes × 15 surfaces (`Neutral`, `Graphite`, `Sand`, `Nord`, `Gruvbox`, `Solarized`, `Everforest`, `Rosé Pine`, `Atom One`, `High Contrast`, `Catppuccin Latte`, `Tokyo Night`, `Catppuccin Mocha`, `Dracula`, `Midnight Black`) × one accent color shared with stock LuCI (`luci.main.accent`: the 48 names of `luci-color-patch`) + validated custom `#RRGGBB` hex colors with WCAG contrast + optional HA cluster role tinting.
- **Ten languages:** English, Russian, Ukrainian, German, French, Spanish, Italian, Polish, Brazilian Portuguese, and Simplified Chinese. Each but English is a package of its own, `luci-i18n-luci-rs-<lang>`. The language is the one chosen in LuCI (`luci.main.lang`); pages and menu entries of LuCI use the installed `luci-i18n-*` packages ([docs/TRANSLATING.md](docs/TRANSLATING.md)).
- **Full-text settings search (`Ctrl+K`):** Indexes menu titles, descriptions, and view option labels across installed packages, filtered per session ACL, with direct jump & highlight inside tabs.
- **Safe coexistence & one-click Port 443 takeover:** Installs cleanly on **`:8443`** alongside existing `uHTTPd` (`:443`) by default. Switch to primary mode (`:443` + HTTP `:80` redirect) from **`Services › Web Server (luci-rs)`** with pre-flight port checks and automatic rollback if `:443` cannot be bound.
- **OpenWrt ACME TLS integration:** Discovers certificates issued by OpenWrt `acme` (`/etc/ssl/acme/`, `/etc/acme/<domain>{,_ecc}/`), installs them atomically into `/etc/luci-rs/{cert,key}.pem`, and hot-reloads TLS on `SIGHUP` automatically via `/etc/hotplug.d/acme/99-luci-rs` without dropping active connections.
- **Extensible Plugin SDK:** Declarative JSON manifests (`/usr/share/luci-rs/apps/*.json`) and Unix-socket plugins (`/var/run/luci-rs-plugins/`) with `replaces` route shadowing (`luci-rs-plugin-sdk`). Socket plugins can bring their own pages and hold WebSocket sessions with tickets signed by the broker ([docs/PLUGINS.md](docs/PLUGINS.md)).

### Web Terminal

[`luci-rs-terminal`](https://github.com/woffko/luci-rs-terminal) is a separate package that adds **`Services › Terminal`**: a jailed diagnostics shell (`ping`, `traceroute`), a root shell that is off until it is allowed over SSH, and on `x86_64` an optional MicroVM. It opens no TCP port; sessions run through `luci-rs` with single-use tickets signed by the broker.

It takes the place of `luci-app-ttyd` in the menu. Where only `luci-app-ttyd` is installed, its menu entry shows a warning in place of the terminal and leads to the settings of `ttyd`, so that the service can be switched off.

---

## Architecture Overview

```mermaid
flowchart LR
    Browser["Browser\nTrusted App Shell + Per-App null-origin iframes\nHttpOnly Cookie + X-CSRF-Token"]
    Gateway["luci-rs (Gateway)\nu-jail · luci-rs:luci-rs · #![forbid(unsafe_code)]\nTLS/HTTP2 · Zero-eval JS wrap · NO /var/run/ubus"]
    Broker["luci-rs-broker\nroot:root · SO_PEERCRED · Session Store\nCapability Firewall · Confirmations · Safe FS/Exec"]
    System["OpenWrt 25.12\nubusd · rpcd · uci · procd · netifd"]

    Browser <-->|"HTTPS (443 / 8443)"| Gateway
    Gateway <-->|"NDJSON / Unix Socket\n(0750 root:luci-rs)"| Broker
    Broker <-->|"Native ubus / blobmsg"| System
```

| Process | User / Isolation | Responsibilities |
|---|---|---|
| `/usr/bin/luci-rs` | `luci-rs:luci-rs` + `procd` `ujail` (`no_new_privs`, `CAP_NET_BIND_SERVICE`) | HTTPS/HTTP2 listener, static/wrapped JS serving, Shell UI, search index, body budgets |
| `/usr/sbin/luci-rs-broker` | `root:root` (`0750 root:luci-rs` socket dir) | `SO_PEERCRED`, session store (`cookie <-> rpcd_sid`), Capability Firewall, `ubus` client, streaming uploads/downloads, ACME/cutover |

The two are separate processes under separate accounts, but one executable, `/usr/libexec/luci-rs-bin`: both paths are links to it, and the name under which it starts selects the daemon, as with BusyBox. A router stores the libraries that both use only once.

| Architecture | Package (`.apk`) | Installed | In a firmware image (SquashFS) |
|---|---:|---:|---:|
| `x86_64` | 2.5 MB | 5.3 MB | 2.0 MB |
| `aarch64` | 2.4 MB | 4.6 MB | 1.9 MB |
| `arm` (ARMv7) | 2.0 MB | 3.5 MB | 1.6 MB |
| `mipsel` | 2.7 MB | 6.8 MB | 2.0 MB |

Release 0.1.0-r16. A language package adds 12 to 15 KB, installed 24 to 41 KB.

Supported OpenWrt 25.12 target families: **`x86_64`**, **`aarch64`**, **`arm`**, **`mips`/`mipsel`** (pure-Rust `tls-rustcrypto`), and **`riscv64`**.

---

## Quick Start (OpenWrt 25.12+)

### 1. Build the `.apk` with the OpenWrt 25.12 SDK

```bash
# In the SDK: the recipe needs Rust from the packages feed and po2lmo from the luci feed
./scripts/feeds update packages luci && ./scripts/feeds install rust luci-base

# Link the package recipe into your OpenWrt 25.12 SDK
ln -s /path/to/luci-rs/openwrt/luci-rs /path/to/openwrt-sdk/package/luci-rs

# Compile (uses the tracked Cargo.lock with --locked)
make -C /path/to/openwrt-sdk package/luci-rs/compile LUCI_RS_REPO=/path/to/luci-rs V=s
```

### 2. Install in Coexistence Mode (`:8443`)

```sh
apk add --allow-untrusted /tmp/luci-rs-0.1.0-r*.apk

# Optional: another language than English, for example Russian. LuCI's own
# language package makes the language available, the other one translates luci-rs.
apk add luci-i18n-base-ru
apk add --allow-untrusted /tmp/luci-i18n-luci-rs-ru-0.1.0-r*.apk

# Optional: the web terminal, built from its own repository
apk add --allow-untrusted /tmp/luci-rs-terminal-0.1.0-r*.apk
```

On first install, `luci-rs` starts on **`https://<router-ip>:8443/`** without touching your existing `uHTTPd` (`:80`/`:443`) so you can verify everything safely before switching ports.

### 3. Switch to Port 443 or Install an ACME Certificate

Open **`Services › Web Server (luci-rs)`** in the web interface to:
- Switch between **Coexistence (`:8443`)** and **Replace LuCI on port `443`** (with automatic rollback on bind failure),
- Install an existing OpenWrt `acme` certificate (with automatic renewal sync via `/etc/hotplug.d/acme/99-luci-rs`),
- Configure `listen_addr`, `allowed_host`, and `policy_mode`, or revoke active WebUI sessions.

See [docs/INSTALL.md](docs/INSTALL.md) for multi-architecture builds, certificates, and the switch to port 443 and back.

---

## UCI Configuration (`/etc/config/luci-rs`)

| Section & Option | Default | Description |
|---|---|---|
| `main.enabled` | `1` | Enable or disable the `luci-rs` gateway service |
| `main.coexist` | `1` | `1`: listen alongside `uHTTPd` on `https_port`; `0`: own `:443` + HTTP `:80` redirect |
| `main.https_port` | `8443` | HTTPS port (`443` when `coexist '0'`) |
| `main.http_port` | `80` | HTTP redirect port (used when `coexist '0'`) |
| `main.redirect_https` | `1` | Redirect HTTP requests to HTTPS (`308`) when `coexist '0'` |
| `main.listen_addr` | `0.0.0.0` | Bind IPv4/IPv6 literal (`::` or a specific LAN IP to keep WebUI off WAN) |
| `main.allowed_host` | *(list)* | Optional `Host` header allowlist (also added as SANs to generated TLS certificates) |
| `main.policy_mode` | `enforcing` | Capability Firewall mode: `enforcing`, `learning`, or `admin-unrestricted` |
| `main.tls_cert` / `tls_key` | `/etc/luci-rs/{cert,key}.pem` | TLS certificate and private key paths (`0644` / `0640 root:luci-rs`) |
| `main.ttyd_upstream` | `ws://127.0.0.1:7681/ws` | Local address of a running `ttyd`; not used by `luci-rs-terminal` |
| `main.acme_domain` | *(unset)* | OpenWrt ACME domain automatically synced on `issued`/`renewed` hotplug events |
| `ui.mode` | `auto` | Theme mode: `auto`, `light`, or `dark` |
| `ui.surface` | `neutral` | Surface palette. Follow the mode: `neutral`, `graphite`, `sand`, `nord`, `gruvbox`, `solarized`, `everforest`, `rose-pine`, `atom-one`, `contrast`. Always light: `catppuccin-latte`. Always dark: `tokyo-night`, `catppuccin-mocha`, `dracula`, `midnight` |
| `ui.accent` | `blue` | Used only while `luci.main.accent` is not set; the accent color is shared with stock LuCI |
| `ui.menu` | `sidebar` | Navigation layout: `sidebar` or `classic` |
| `ui.ha_role_accent` | `0` | Tint accent automatically by `ha-cluster` node role (`1` to enable) |

---

## Development & Verification

```bash
# Formatting, strict Clippy, and full workspace unit + integration test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# The same for the features of the package: tls-ring, and tls-rustcrypto on MIPS
for tls in tls-ring tls-rustcrypto; do
  cargo clippy -p luci-rs-gateway -p luci-rs-bin --no-default-features --features "$tls" --all-targets --locked -- -D warnings
  cargo test -p luci-rs-gateway -p luci-rs-bin --no-default-features --features "$tls" --locked
done

# Unsafe code outside peercred.rs, and 64-bit atomics, which 32-bit MIPS lacks
sh .github/scripts/check-sources.sh

# Frontend tests; those that need a browser are skipped without Playwright and Chromium
node frontend/tests/run.js

# Translations: catalogs and tools
node tools/i18n check
node --test tools/i18n/*.test.js

# OpenWrt service scripts: the paths they accept and mount
sh openwrt/luci-rs/tests/path-checks.sh

# Unprivileged OpenWrt 25.12 container lab (no --privileged)
cd docker && docker compose up --build
```

---

## Documentation Map

- [docs/INSTALL.md](docs/INSTALL.md) — OpenWrt 25.12 SDK builds, installation, Port 443 cutover, and certificates.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Full architecture, privilege boundary, Capability Firewall, zero-eval JS runtime, theming system, and Plugin SDK.
- [docs/SECURITY.md](docs/SECURITY.md) — Threat model, security boundaries, what has been hardened, known limits, and how to report a vulnerability.
- [docs/COMPATIBILITY_MATRIX.md](docs/COMPATIBILITY_MATRIX.md) — OpenWrt 25.12 `luci-base` JS SDK surface, sandbox tiers, and tested package matrix.
- [docker/README.md](docker/README.md) — Unprivileged local OpenWrt 25.12 container lab.
- [docs/PLUGINS.md](docs/PLUGINS.md) — Writing a plugin with its own pages and WebSocket sessions: manifest, key, ticket, frames, messages.
- [docs/TRANSLATING.md](docs/TRANSLATING.md) — Languages, changing a translation, and adding a language.
- [frontend/tests/README.md](frontend/tests/README.md) — How the frontend tests work and what they need.
- [examples/plugins/](examples/plugins/) — Example declarative JSON plugin manifests (`avahi.json`, `wol.json`).

---

## License

[Apache License 2.0](LICENSE), the license of LuCI itself. [NOTICE](NOTICE) names the parts that come from other projects.

Releases up to 0.1.0-r17 were published under GPL-2.0-only. They may be used under the Apache License 2.0 as well.
