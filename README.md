# luci-rs

A modern, compact, privilege-separated Rust WebUI engine, sandbox runtime, and `ubus` broker for **OpenWrt 25.12+ (`apk`)**, engineered for **zero modification to existing `luci-app-*` packages**, strong browser-side isolation, and gradual migration to native modules.

## Key Goals

- **Drop-in `luci-app-*` compatibility:** Runs unmodified OpenWrt 25.12 JavaScript LuCI apps (`menu.d`, `acl.d`, `view/**/*.js`, `.lmo`, `rpcd-mod-ucode`, `status/include/*.js`) — verified against **15/15 (100%)** custom/forked packages and **104/107 (97.2%)** official `openwrt-25.12` `luci-app-*` packages (plus built-in native replacements for `luci-app-commands` and `luci-app-openvpn`), without `uhttpd`, `uhttpd-mod-ubus`, or `cgi-io`.
- **Security by construction:**
  - Two-process privilege separation: unprivileged `luci-rs` gateway (HTTPS/HTTP2/WS, `#![forbid(unsafe_code)]`, `procd` `ujail`, **zero access to `ubusd`**) ↔ privileged `luci-rs-broker` (`root:root`, `SO_PEERCRED`).
  - Real `rpcd` session IDs (`ubus_rpc_session`) **never leave `luci-rs-broker`** and are never exposed to the browser or web gateway memory.
  - Every `luci-app-*` executes inside a `null`-origin sandbox (`<iframe sandbox="allow-scripts allow-forms allow-downloads">` without `allow-same-origin`) behind a `postMessage` RPC bridge and a **Per-App Capability Firewall**: `Allowed = OperatorACL ∩ AppPolicy(app_id)`.
  - Zero `'unsafe-eval'`: server-side LuCI JS module wrapping (`__luci_rs_define`) executes real `luci-base` (`cbi.js`, `luci.js`, `rpc.js`, `uci.js`, `fs.js`, `validation.js`) under strict `script-src 'self'`.
- **Modern UI & color accents (`luci-color-patch` compatible):** Unified Trusted App Shell with `auto`/`light`/`dark` modes, 4 surface palettes (`neutral`, `sand`, `tokyo-night`, `catppuccin-mocha`), all 6 canonical `luci.main.accent` presets (`blue`, `sky`, `green`, `red`, `yellow`, `orange`) + 4 extended presets + validated `#RRGGBB` custom colors + optional HA cluster role tinting, `Ctrl+K` Command Palette, and centralized Pending Changes / Diff / 30s Rollback.
- **Compact & multi-architecture:** Release binaries stripped with LTO + `opt-level = "z"` (`luci-rs` ~3.7 MB / ~1.3 MB SquashFS, `luci-rs-broker` ~1.6 MB / ~0.6 MB SquashFS); supports `aarch64_generic`, `x86_64`, `arm_cortex-*`, `mips`/`mipsel` (pure-Rust `tls-rustcrypto`), and `riscv64`.
- **Gradual native evolution:** Declarative JSON manifests (`/usr/share/luci-rs/apps/*.json`) and Unix-socket plugins (`luci-rs-plugin-sdk`) with `replaces` shadowing allow replacing legacy LuCI screens one at a time.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — full architecture, privilege-separation boundary, Capability Firewall, zero-eval JS runtime, theming system, native Plugin SDK, and packaging design.
- [docs/COMPATIBILITY_MATRIX.md](docs/COMPATIBILITY_MATRIX.md) — empirical compatibility matrix from static scanning of **15 custom/forked**, **33 targeted official**, and all **107 official `luci-app-*` + 8 `luci-mod-*`** packages on `openwrt-25.12`.
- [docs/AUDIT_BRIEF.md](docs/AUDIT_BRIEF.md) — independent external security & architecture audit brief.
- [docker/README.md](docker/README.md) — unprivileged OpenWrt 25.12 container lab instructions.

## Quick Start (Development & Testing)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# OpenWrt 25.12 container lab (intentionally without --privileged)
cd docker && docker compose up --build
```

## License

`GPL-2.0-only` (see [Cargo.toml](Cargo.toml)).
