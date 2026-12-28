# Audit fixes (branch `audit-fixes-20261226`)

This branch answers the independent audit of commit `ff0e100`
(`docs/AUDIT_REPORT.md` in the audited checkout). It lists what changed for
each finding, how the change was checked, and what is still open.

## How the changes were checked

| Check | Where | Result |
|---|---|---|
| `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` | development host | clean, all tests pass |
| Package build with the OpenWrt SDK 25.12 (x86_64) from this checkout | SDK | `luci-rs-0.1.0-r2.apk` builds with `--locked` |
| Walk of every menu page, luci-rs next to stock LuCI on the same system (policy banners, visible tooltips, overlapping blocks, horizontal overflow, page errors, failed requests) | QEMU, OpenWrt 25.12.7 x86_64 with 76 pages of 20 LuCI packages | no page flagged |
| Save & Apply from a page, apply and revert from the pending-changes drawer, rollback when the confirmation does not arrive, one confirmation dialog for a save that changes `dropbear` (decline and accept) | QEMU | 25 of 25 checks pass |
| A sandboxed page cannot act under another app's identity | QEMU | 9 of 9 checks pass |
| Certificate created once and kept across restarts | QEMU | same fingerprint after restart |
| Clean install of the SDK-built package, and upgrade from the previous package with a changed config | QEMU | services start, config kept, certificate created, all walks and tests above repeated on the packaged build |
| Upgrade from the previous package on a router (x86_64, OpenWrt 25.12.7, 25 LuCI apps) | router | services start, certificate stored, shell and assets served, stock LuCI untouched; the page walk on this device is still to do |

State-changing tests ran in the QEMU lab only.

## Findings

### High

| Finding | Status | Change |
|---|---|---|
| HIGH-01 command injection in `RunConfiguredCommand` | fixed | Commands run as an argument vector without a shell; templates with shell syntax are refused; the Custom Commands ACL group is required. |
| HIGH-02 app identity taken from mutable shell state | fixed | The sandbox channel is bound to the app it was mounted for (per-mount nonce); another view unloads the document first; identity fields in messages are ignored. |
| HIGH-03 `shell_confirmed` set by the caller | fixed | The broker holds pending confirmations (`confirm_id`); only the trusted shell approves them through `POST /api/confirm`. |
| HIGH-04 applied configuration was never confirmed | fixed | `uci apply` with rollback is followed by `uci confirm`; unchecked apply commits first; revert works per config; LuCI's own `admin/uci/*` actions are bridged, so the page buttons behave as in stock LuCI. |
| HIGH-05 package not buildable from the repository | fixed | The recipe builds the checkout it lives in, `Cargo.lock` is tracked, builds use `--locked`. |

### Medium

| Finding | Status | Change |
|---|---|---|
| MED-01 no header or idle timeout | fixed | TLS handshake, request-head and first-request timeouts, HTTP/2 keep-alive pings, 128 connections per listener. No per-address limit yet. |
| MED-02 `accept()` error ends the listener | fixed | Listeners retry; a listener that cannot bind is a start-up failure. |
| MED-03 `Origin` check ignored scheme and port | fixed | Scheme, host and port are compared; the terminal WebSocket requires an `Origin`. |
| MED-04 socket-plugin actions not authorized | fixed | The broker authorizes plugin actions; socket paths must stay in the plugin socket directory. |
| MED-05 interrupted upload committed | fixed | An upload is committed only when complete, always by atomic replace. |
| MED-06 sandbox relied on the iframe attribute | fixed | The sandbox document carries the `sandbox` CSP directive; a test keeps it equal to the iframe attribute. |
| MED-07 `exec` ACL matching differed from `rpcd` | fixed | Executable alone first, then the whole command line; `file.stat` needs `list`, `file.remove` needs `write`; bracket sets in patterns; `file.exec` resolves the executable before the ACL check as `rpcd` does. |
| MED-08 base grant exposes `network` / `wireless` | open, by decision | The base grant is now what the device's own `luci-base` ACL groups grant, exactly as in stock LuCI, instead of a list in the code. Stock LuCI gives every page these configs; removing them breaks the status pages of most packages. Config-less `uci apply/confirm/revert` needs a UCI write grant of the app. Stricter isolation needs per-package allow lists. |
| MED-09 contradicting limits | fixed | Output cap 16 MiB with kill on overflow, broker deadline 130 s, gateway 140 s and 24 MiB; ubus status codes reach the page as LuCI expects them. |
| MED-10 port takeover reports success wrongly | fixed, not run on hardware | Ports are checked before and after the switch; the gateway is recognised by its executable. |
| MED-11 supply chain | partly | `Cargo.lock` tracked and `--locked` everywhere. Open: `cargo audit` / `cargo deny` in CI, actions pinned by hash, the pre-release TLS provider for MIPS. |
| MED-12 translation cache grows without bound | fixed | Only installed languages are served; the cache is bounded. |
| MED-13 no stored certificate | fixed | The init script creates a certificate and key once (`luci-rs --generate-cert`, fallback `px5g` / `openssl`), valid 825 days, with the device's names and addresses. |

### Low and informational

| Finding | Status | Change |
|---|---|---|
| LOW-01 login limiter | fixed | Backend errors are not counted, locked buckets are not evicted, wrong passwords from all addresses together are limited to 40 per minute. No per-account budget. |
| LOW-02 staged uploads | fixed | Swept with their session and at start. |
| LOW-03 symbolic links in paths | open | The broker still matches the textual path; `rpcd` resolves and checks again. |
| LOW-04 smaller ACL deviations | fixed | Groups merge as in `rpcd`, the real upload grant is checked, `policy_mode` follows a reload. |
| LOW-05 gateway-supplied paths in menu checks | fixed | The broker evaluates `depends` from its own copy of `menu.d`. |
| LOW-06 service definition | partly | `listen_addr` option; the unused seccomp dependency is gone. Open: certificates outside `/etc/luci-rs` are mounted as single files; services start at installation. |
| LOW-07 Docker lab defaults | open | |
| LOW-08 blocking work on the runtime thread | open | |
| LOW-09 download details | fixed | Ticket limits per session and in total (128 / 512: one statistics page reads about fifty files in parallel). |
| LOW-10 session invalidation | fixed | Other sessions end after every successful password change. |
| INFO-01 … INFO-06 | open | Documentation and hardening notes. |
| INFO-07 live-install observations | fixed | See the next section. |

## Page rendering and function (INFO-07 and later findings)

Found by walking every page next to stock LuCI and fixed in this branch:

- **Menu.** The tree follows LuCI's dispatcher: first-level entries in the
  sidebar, deeper levels as tabs of the page, `depends` evaluated as in stock
  LuCI, aliases and `firstchild` entries resolved.
- **Theme.** `frontend/themes/luci-rs-compat.css` covers the class vocabulary
  LuCI views use: tooltips stay hidden until hovered, page actions are a
  normal block at the end of the page, interface and zone badges, tables that
  never grow wider than their card, modal dialogs, dynamic lists, file
  browser, progress bars, tabs. The rules are written for this project; no
  LuCI theme CSS was copied.
- **Dashboard.** The stock status overview view runs with the status cards of
  all packages.
- **Per-app policy.** A page may use what the device's base ACL groups grant
  every LuCI page. A `cgi-io` function is a transport: an app that holds a
  matching file grant may use it, and the concrete path or command line is
  still checked for that app.
- **Bridge.** JSON `null` arguments are encoded as libubox does (they made
  every `fs.exec()` call fail). `fs.read_direct()` returns the file content
  to the page instead of starting a browser download. `fs.exec_direct()`
  passes binary output (rrdtool graphs) and honours `responseType`. Static
  LuCI resources can be read by views. Requests above the broker's
  concurrency limit wait instead of failing.

## Known gaps

- The Custom Commands page refuses command templates that need a shell
  (pipes, redirections).
- The pages of packages that exist only on the target router (not in the
  official feeds) have not been walked yet.
- MED-10 (port takeover) was not run on a device.
- No MIPS build was made. Without the ring provider the binary cannot create
  certificates; the init script then needs `px5g` or `openssl`.
- The documents `ARCHITECTURE.md` and `AUDIT_BRIEF.md` still describe the
  confirmation flag and the shell-based command runner of `ff0e100`.

## Build and try

```sh
# In an OpenWrt 25.12 SDK. The packages feed has rust/host, the luci feed has
# po2lmo, which compiles the translations:
./scripts/feeds update packages luci
./scripts/feeds install rust luci-base
ln -s /path/to/luci-rs/openwrt/luci-rs package/luci-rs
make package/luci-rs/compile V=s
# -> bin/packages/<arch>/base/luci-rs-0.1.0-r2.apk

# On the router (coexistence mode, HTTPS on port 8443, uhttpd untouched):
apk add --allow-untrusted /tmp/luci-rs-0.1.0-r2.apk
```
