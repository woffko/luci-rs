# Installation, Packaging & Operations Guide

This guide covers building `luci-rs` for OpenWrt 25.12+ (`apk`), installing safely alongside `uhttpd`, switching to Port 443, configuring OpenWrt ACME TLS certificates, and rolling back if needed.

---

## 1. Prerequisites (OpenWrt 25.12+)

Runtime dependencies declared by `openwrt/luci-rs/Makefile`:
- `luci-base` (provides unmodified `luci.js`, `form.js`, `ui.js`, `rpc.js`, `uci.js`, `fs.js`, `network.js`, and icons)
- `rpcd`, `rpcd-mod-file`, `rpcd-mod-ucode`, `rpcd-mod-luci`
- `procd-ujail` (mount and capability jail for the unprivileged gateway)
- `px5g-mbedtls` (makes the self-signed TLS certificate; the init script takes `openssl` if there is no `px5g`). It cannot be installed next to `px5g-wolfssl` or `px5g-standalone`: remove those first.

`luci-rs` itself does not require `uhttpd`, `uhttpd-mod-ubus`, `cgi-io`,
`lua` or `luci-compat`. Keep `uhttpd` installed for HA peer role queries.
External clients that need `/ubus` require both `uhttpd` and `uhttpd-mod-ubus`
on another port.

---

## Download a package

**Before upgrading**, use SSH for r11 and earlier. If you have r15 or
earlier, install the language package in the same command. Read the
[first start notes](#2-safe-installation-coexistence-on-port-8443) about
certificate generation and Safari before you connect.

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

The following files are for r25.

| Architecture | File | Examples of targets |
|---|---|---|
| `x86_64` | `luci-rs-0.1.0-r25_x86_64.apk` | x86/64 |
| `aarch64_cortex-a53` | `luci-rs-0.1.0-r25_aarch64_cortex-a53.apk` | mediatek/filogic, mvebu/cortexa53 |
| `aarch64_cortex-a72` | `luci-rs-0.1.0-r25_aarch64_cortex-a72.apk` | bcm27xx/bcm2711, mvebu/cortexa72 |
| `aarch64_cortex-a76` | `luci-rs-0.1.0-r25_aarch64_cortex-a76.apk` | bcm27xx/bcm2712 |
| `aarch64_generic` | `luci-rs-0.1.0-r25_aarch64_generic.apk` | rockchip/armv8, armsr/armv8 |
| `arm_cortex-a7_neon-vfpv4` | `luci-rs-0.1.0-r25_arm_cortex-a7_neon-vfpv4.apk` | ipq40xx, sunxi/cortexa7, mediatek/mt7623 |
| `arm_cortex-a15_neon-vfpv4` | `luci-rs-0.1.0-r25_arm_cortex-a15_neon-vfpv4.apk` | armsr/armv7, ipq806x |

Open `https://<router-ip>:8443/`. The [first installation notes](#2-safe-installation-coexistence-on-port-8443)
cover certificate issues, language packages and what to expect after an upgrade.

## 2. Safe Installation (Coexistence on Port `8443`)

For downloaded packages, follow [Download a package](#download-a-package).
Check the warnings below before installing. For an APK you built yourself,
the equivalent commands are as follows.


```sh
scp -O luci-rs-*.apk root@192.168.1.1:/tmp/
ssh root@192.168.1.1 'apk add --allow-untrusted /tmp/luci-rs-*.apk && rm -f /tmp/luci-rs-*.apk'
```

The interface is in English then. For another language install `luci-i18n-base-<lang>` of LuCI, which makes the language available and has the texts of the pages and the menu, and `luci-i18n-luci-rs-<lang>` with the texts of `luci-rs` itself, in the same way as above (see [TRANSLATING.md](TRANSLATING.md)). A reload of the page is enough to see it. Up to 0.1.0-r15 all languages were in `luci-rs` itself: when you upgrade from there, install the language package in the same command.

What happens on install:
1. Creates the unprivileged `luci-rs:luci-rs` system user and group, both with the number 6443 (up to 0.1.0-r19 the first free one from 32768). An account that exists already keeps its number.
2. Uses an existing `luci.main.accent` color choice (if [`luci-color-patch`](https://github.com/woffko/luci-color-theme-patch) was used). No setting of LuCI is changed.
3. Reloads `rpcd` to pick up `/usr/share/rpcd/acl.d/luci-rs.json`.
4. Generates a persistent self-signed ECDSA P-256 TLS certificate in `/etc/luci-rs/cert.pem` (`0644`) and `/etc/luci-rs/key.pem` (`0640 root:luci-rs`) covering the router hostname, `allowed_host` entries, and global IPs. It is made with `px5g` and valid for 824 days; Apple platforms refuse a longer time. The `px5g-mbedtls` of OpenWrt 25.12.0 to 25.12.6 writes the names correctly but not the addresses: to trust the certificate for an address, upgrade it to release 12 or later and run `/etc/init.d/luci-rs regen_cert`.
5. Starts `luci-rs-broker` (`root:root`) and `luci-rs` (jailed `luci-rs:luci-rs`), two processes of the one executable `/usr/libexec/luci-rs-bin`, on **`https://<router-ip>:8443/`**. In Safari and on iOS, use an IPv4 address or a name without an underscore: the browser cannot load LuCI pages from an IPv6 address.
6. Leaves your existing `uhttpd` on ports `80` / `443` untouched.

Verify both daemons and listener state:

```sh
ps w | grep luci-rs | grep -v grep
logread -e luci-rs | tail -n 20
```

Use the same command to upgrade. Both services change to the new version a few seconds after `apk` has finished, and luci-rs asks for your password again. The **Software** page can upgrade the package too, but only one that came from a package feed: `apk` ties a package that was installed from a file to that file, and then answers "OK" without a change.

The **Software** page can also remove luci-rs. It ends with an error message, because the interface that shows the page is gone by then; the removal itself is complete.

On devices with 0.1.0-r11 or older, upgrade and remove the package over SSH only: there the broker still ends `apk` together with itself, half-way through. If an upgrade broke off like that, run it again.

`apk del -r luci-rs` removes the package together with its language packages, as the **Software** page does. Without `-r`, `apk` keeps `luci-rs` as long as one of them is installed, and only says so. [`luci-rs-terminal`](https://github.com/woffko/luci-rs-terminal) does not depend on luci-rs and stays: remove it by name. `/etc/config/luci-rs` and `/etc/luci-rs` stay behind. If luci-rs was in the place of `uhttpd`, the removal starts `uhttpd` again and sets `coexist` and `https_port` back to coexistence on port `8443`, so that a later installation does not ask for the same ports.

---

## 3. Replace LuCI on port 443 or restore coexistence

### Via the Web Interface

Navigate to **`Services › Web Server (luci-rs)`**:
1. Click **Replace LuCI on port 443** and confirm in the shell dialog.
2. `luci-rs-broker` runs a pre-flight check to verify no unexpected daemon owns ports `443`/`80`, stops and disables `uhttpd`, switches `luci-rs` to `:443` (plus HTTP `:80` → HTTPS `:443` redirect), waits for the gateway to own the ports, and redirects your browser automatically.
3. If either port cannot be bound, `luci-rs-broker` **automatically rolls back** to `:8443` and restores `uhttpd`.
4. To switch back at any time, click **Restore LuCI coexistence (port 8443)** on the same page.

### Via SSH (Emergency Rollback)

If you ever need to revert to `uhttpd` manually over SSH:

```sh
uci set luci-rs.main.coexist='1'
uci set luci-rs.main.https_port='8443'
uci commit luci-rs
/etc/init.d/luci-rs restart
# uhttpd does not try again when a port is still taken by the old process.
while netstat -ltnp | grep -E ':(80|443) .*luci-rs'; do sleep 1; done
/etc/init.d/uhttpd enable
/etc/init.d/uhttpd start
```

---

## 4. TLS Certificates & OpenWrt ACME Integration

### Automatic OpenWrt `acme` Integration

If [OpenWrt's `acme` package](https://openwrt.org/docs/guide-user/services/tls/acmesh) (e.g. `acme-acmesh` + `luci-app-acme`) is installed and has issued a certificate:
1. Open **`Services › Web Server (luci-rs)`** → **TLS Certificate & ACME**.
2. Select the discovered domain and click **Install ACME Certificate**.
3. `luci-rs-broker` validates the PEM certificate and private key, stages both files atomically into `/etc/luci-rs/cert.pem` (`0644`) and `/etc/luci-rs/key.pem` (`0640 root:luci-rs`), stores `luci-rs.main.acme_domain`, and sends `SIGHUP` to `luci-rs` for zero-downtime TLS hot-reload.
4. Future renewals are automatically synced by `/etc/hotplug.d/acme/99-luci-rs` on `issued` and `renewed` ACME hotplug events.

The `webroot` validation (HTTP-01), the default of the `acme` package, goes on to work after luci-rs has replaced `uhttpd`: port `80` then answers `/.well-known/acme-challenge/<token>` itself, from the directory of the `acme` package (`/var/run/acme/challenge`) or from `/www`. It shows only files that hold the answer to their own token. The `standalone` and `alpn` validations need the port for themselves and do not work next to any web server.

### Custom PEM Certificate Pair

Place your certificate chain and unencrypted private key in `/etc/luci-rs/`:

```sh
(umask 077; cp fullchain.pem /etc/luci-rs/cert.pem; cp privkey.pem /etc/luci-rs/key.pem)
chown root:luci-rs /etc/luci-rs/cert.pem /etc/luci-rs/key.pem
chmod 0644 /etc/luci-rs/cert.pem
chmod 0640 /etc/luci-rs/key.pem
/etc/init.d/luci-rs sighup
```

### Regenerating the Self-Signed Certificate

```sh
/etc/init.d/luci-rs regen_cert
```

---

## 5. Hardening Recommendations

- **Bind to your management LAN IP** instead of `0.0.0.0` if you do not rely solely on firewall rules:
  ```sh
  uci set luci-rs.main.listen_addr='192.168.1.1'
  uci commit luci-rs
  /etc/init.d/luci-rs restart
  ```
- **Set `allowed_host`** to the hostname(s) and IP(s) you use to access the router (strictly enforced on every request and redirect):
  ```sh
  uci add_list luci-rs.main.allowed_host='router.lan'
  uci add_list luci-rs.main.allowed_host='192.168.1.1'
  uci commit luci-rs
  /etc/init.d/luci-rs restart
  ```
- **Keep `policy_mode 'enforcing'`** (the default). If you install a custom third-party `luci-app-*` that triggers a policy denial, inspect the suggested minimal `acl.d` diff logged by `luci-rs-broker` (or switch temporarily to `learning` mode) rather than disabling enforcement globally.

---

## 6. Upgrading & Preserved Files

- `/etc/config/luci-rs` is listed in `conffiles` and preserved across `apk` upgrades and `sysupgrade` (`/lib/upgrade/keep.d/luci-rs`).
- `/etc/luci-rs/` (TLS certificate and key) is preserved across `sysupgrade`.
- Hot-reload menus, ACLs, i18n catalogs, and TLS certificates without dropping active connections:
  ```sh
  /etc/init.d/luci-rs-broker reload
  /etc/init.d/luci-rs sighup
  ```

## DHCP and API clients

On **Network › DHCP**, in interface dialogs and on status pages,
luci-rs checks which server handles each network, separately for IPv4
and IPv6. Where Kea has taken over, the old controls become inactive.
A warning points out competing servers. OpenWrt's Kea packages are enough
for detection. [luci-app-kea](https://github.com/woffko/luci-app-kea) adds the pages the notices link to.
Use version 0.17.6 or later with luci-rs.

When `ha-cluster` from the [woffko fork](https://github.com/woffko/openwrt-ha-feed) turns DHCPv4 off on
a BACKUP, the DHCP tab directs you to **High Availability**.

The ports served by luci-rs have no `/ubus` endpoint. If an external
program uses it, keep uhttpd and `uhttpd-mod-ubus` on another port.
For peer role queries the [HA fork](https://github.com/woffko/openwrt-ha-feed)
uses its own listener. Every node needs ha-cluster r36 or later and the
`uhttpd` package. Its regular service may stay off.

## UCI settings

The button for **Replace LuCI on port 443** sets both `coexist` and
`https_port`. By hand, run the following commands.

```sh
/etc/init.d/uhttpd stop
/etc/init.d/uhttpd disable
uci set luci-rs.main.coexist='0'
uci set luci-rs.main.https_port='443'
uci commit luci-rs
/etc/init.d/luci-rs restart
```

Leave
`redirect_https` on to keep the interface off plain HTTP.

| Section & Option | Default | Description |
|---|---|---|
| `main.enabled` | `1` | Enable or disable the `luci-rs` gateway service |
| `main.coexist` | `1` | `1` leaves uhttpd alone. `0` enables the HTTP listener as well as HTTPS. |
| `main.https_port` | `8443` | HTTPS port in either mode |
| `main.http_port` | `80` | HTTP port when `coexist` is `0` |
| `main.redirect_https` | `1` | `1` redirects to HTTPS (308). With `coexist` off, `0` serves the interface over unencrypted HTTP. |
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
| `ui.ha_role_accent` | `0` | Tint accent automatically by [`ha-cluster`](https://github.com/woffko/openwrt-ha-feed) node role (also works with [upstream](https://github.com/pgaufillet/openwrt-ha-feed)) (`1` to enable) |

If the configured certificate and key cannot be used, a fallback certificate keeps the interface reachable. Check the certificate shown by the browser.

## Package sizes

| Architecture | Package (`.apk`) | Installed | In a firmware image (SquashFS) |
|---|---:|---:|---:|
| `x86_64` | 2.5 MB | 5.3 MB | 2.0 MB |
| `aarch64` | 2.4 MB | 4.6 MB | 1.9 MB |
| `arm` (ARMv7) | 2.0 MB | 3.5 MB | 1.6 MB |
| `mipsel` (source build) | 2.7 MB | 6.8 MB | 2.0 MB |

All measurements above are for 0.1.0-r16. Its language packages added 12 to 15 KB, installed 24 to 41 KB.

For r25 the downloads are 2.49 MiB (x86_64), 2.40 MiB (AArch64) and
1.99 MiB (ARMv7). Language packages are 13.4 to 15.8 KB each.
The Makefile and cross-compilation settings also cover `mips` and
`mipsel` (`tls-rustcrypto`) and `riscv64`. These require a source build.
CI cross-compiles for AArch64, ARM, RISC-V and x86_64. MIPS checks
cover the build settings only.

## Building an OpenWrt 25.12 `.apk` package

### Using the OpenWrt 25.12 SDK

`openwrt/luci-rs/Makefile` uses the standard OpenWrt `feeds/packages/lang/rust/rust-package.mk` integration (`PKG_LICENSE:=Apache-2.0`, `PKG_LICENSE_FILES:=LICENSE NOTICE`, `PKG_BUILD_DEPENDS:=rust/host luci-base/host`, and `--locked` against the tracked `Cargo.lock`).

- **From a local git checkout** (automatic when `openwrt/luci-rs` is symlinked into the SDK, or via `LUCI_RS_REPO=/path/to/luci-rs`):

```bash
# 1. Point the SDK at the luci-rs recipe (symlink or src-link feed)
ln -s /path/to/luci-rs/openwrt/luci-rs /path/to/openwrt-sdk/package/luci-rs

# 2. In the SDK: Rust from the packages feed, po2lmo (translations) from the luci feed
./scripts/feeds update packages luci && ./scripts/feeds install rust luci-base

# 3. Build the .apk package
make -C /path/to/openwrt-sdk \
  package/luci-rs/clean \
  package/luci-rs/compile \
  LUCI_RS_REPO=/path/to/luci-rs \
  V=s -j"$(nproc)"
```

**Use a checkout for current releases.** The standalone recipe below
expects a tag such as `v0.1.0`. Published tags include the package revision
(for example `v0.1.0-r25`). The following tarball procedure and release
checklist do not apply to those tags.

- **From a tagged GitHub release tarball** (standard standalone OpenWrt feed mode, or force with `LUCI_RS_FROM_TARBALL=1`):
  When `openwrt/luci-rs/` is copied standalone into an OpenWrt package feed (no enclosing `Cargo.lock`), the Makefile automatically switches to `PKG_SOURCE`, `PKG_SOURCE_URL`, and `PKG_HASH` for release tag `v$(PKG_VERSION)`. For strictly offline buildbots, vendor crates with `cargo vendor` or pre-populate `DL_DIR/cargo`.
  The translations come from the tarball as well: `Makefile` and `files/` are all that the feed needs. While `PKG_HASH` is `skip`, the build accepts any tarball and prints a warning.

The resulting packages are written to:
```text
<sdk>/bin/packages/<arch>/base/luci-rs-0.1.0-r*.apk
<sdk>/bin/packages/<arch>/base/luci-i18n-luci-rs-<lang>-0.1.0-r*.apk
```

The language packages (`de`, `es`, `fr`, `it`, `pl`, `pt-br`, `ru`, `uk`, `zh-cn`) are the same for every architecture. An SDK with its original configuration builds them all. In a full build tree, or an SDK in which `CONFIG_ALL` is switched off, they follow the languages chosen for LuCI (`LuCI → 2. Modules → Translations` in `make menuconfig`) once `luci-rs` is selected.

### Release Checklist

1. Tag the release commit `v<PKG_VERSION>` and push the tag.
2. Take the digest of exactly the file that the recipe downloads:
   ```sh
   curl -fL -o luci-rs-0.1.0.tar.gz https://codeload.github.com/woffko/luci-rs/tar.gz/v0.1.0
   sha256sum luci-rs-0.1.0.tar.gz
   ```
3. Put it into `PKG_HASH` in `openwrt/luci-rs/Makefile` in a commit **after** the tag. The tarball contains this Makefile, so it cannot carry its own digest.
4. Build once from the download, with that file removed from the SDK's `dl/` directory and `LUCI_RS_FROM_TARBALL=1`. The warning about `PKG_HASH` must be gone.
5. Publish the recipe in a feed only with this digest, never with `skip`. Do not move a tag that is published: use a new version, and set `PKG_HASH` back to `skip` until that one is tagged.

### Architecture TLS Provider Selection

`openwrt/luci-rs/Makefile` automatically chooses the appropriate TLS backend per architecture:

| Target Family | Cargo Features | TLS Provider |
|---|---|---|
| `x86_64`, `aarch64`, `arm`, `riscv64` | `--no-default-features --features tls-ring` | `ring` |
| `mips`, `mipsel`, `mips64`, `mips64el` | `--no-default-features --features tls-rustcrypto` | `rustls-rustcrypto`, pure Rust |

The feature `ephemeral-cert`, which is on by default for a plain `cargo build`, lets the gateway make a certificate itself (`--generate-cert`, or a temporary one at every start without a certificate). The package does without it: that code is only needed where neither `px5g` nor `openssl` is at hand, such as in the container of `docker/`.

---
