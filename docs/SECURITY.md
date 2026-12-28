# Security Model & Audit Overview

`luci-rs` is engineered as a defense-in-depth replacement for OpenWrt's legacy web stack (`uhttpd` + `uhttpd-mod-ubus` + `cgi-io`). This document summarizes the threat model, architectural boundaries, and verification practices.

---

## 1. Threat Model

`luci-rs` defends against four primary classes of web-router compromise:

1. **Malicious or XSS-compromised `luci-app-*` package:** Many third-party and stock LuCI JavaScript views construct HTML via `innerHTML`. In stock LuCI, XSS in *any* view steals the operator's `ubus_rpc_session` token (`sid`) and gains full root-equivalent control over every `ubus` object on the router.
2. **Gateway compromise / memory-safety bug in the network-facing server:** Exposing an HTTP/TLS parser directly to `/var/run/ubus` (via `/usr/share/acl.d/`) allows local `ubus` calls without `ubus_rpc_session` to bypass `rpcd` ACLs entirely.
3. **Cross-Site Request Forgery (CSRF), Cross-Site WebSocket Hijacking (CSWSH), and Host-header / open-redirect attacks** from a browser visiting untrusted websites on the LAN.
4. **Unauthenticated DoS** against flash/RAM-constrained OpenWrt routers (slowloris, HTTP/2 stream fan-out, gzip bombs, runaway child processes).

Out of scope:
- Compromise of the Linux kernel or physical/SSH root access on the router.
- A fully authorized root operator intentionally modifying router configuration after passing Trusted Shell confirmation.

---

## 2. Core Security Invariants

### 2.1. Two-Process Privilege Separation
- **`luci-rs` Gateway (`/usr/bin/luci-rs`):**
  - Compiled with `#![forbid(unsafe_code)]`.
  - Runs as unprivileged `luci-rs:luci-rs` inside a `procd` `ujail` (`no_new_privs=1`, capability set restricted to `CAP_NET_BIND_SERVICE` only).
  - Has **no `/usr/share/acl.d/` grant** and **no access to `/var/run/ubus`**.
  - Never holds or sees real `rpcd` `ubus_rpc_session` IDs.
- **`luci-rs-broker` (`/usr/sbin/luci-rs-broker`):**
  - Runs as `root:root` behind `/var/run/luci-rs-broker/broker.sock` (`0750 root:luci-rs`).
  - Authenticates every peer connection via `SO_PEERCRED` against the dynamically resolved `luci-rs` account (the only `unsafe` block in the workspace is quarantined to `crates/luci-rs-broker/src/peercred.rs`).
  - Owns the entire session table (`cookie_token -> rpcd_sid`), injects `ubus_rpc_session` server-side on every `ubus` call, and recursively scrubs `ubus_rpc_session` from all responses.

### 2.2. Per-App Browser Sandbox & Zero `'unsafe-eval'`
- The **Trusted App Shell** runs on the router origin with strict CSP (`script-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'`), `HttpOnly; Secure; SameSite=Strict` cookies, and constant-time `X-CSRF-Token` verification on every mutating endpoint.
- Every legacy `luci-app-*` runs inside `<iframe sandbox="allow-scripts allow-forms allow-downloads allow-modals">` **without `allow-same-origin`**, giving it a unique opaque `null` origin.
- Each mount receives a fresh `<iframe>` element and a fresh 256-bit ephemeral `channelNonce`; replies are bound to the receiving `event.source` and nonce.
- Stock `luci-base` modules are wrapped server-side (`/sandbox/mod/*.js` → `__luci_rs_define`) so `LuCI.prototype.require` executes cleanly with **zero `eval()` or `new Function()`**.
- Static HTML/SVG assets served under `/luci-static/` are isolated with a `sandbox` CSP header so package documents cannot execute in the shell's origin.

### 2.3. Per-App Capability Firewall & Broker-Held Confirmations (`HTTP 428`)
- Every sandboxed RPC is checked against the intersection:
  $$\text{Allowed} = \text{rpcd.session.access}(\text{operator}) \;\cap\; \text{AppPolicy}(\text{app\_id})$$
- `session.{login,list,set,grant,destroy}` are **hard-denied** from every sandbox in all policy modes.
- High-risk mutations (e.g., `system.reboot`, `rpc-sys.upgrade_start`, `luci.setPassword`, `uci:rpcd` / `dropbear` / `luci-rs` writes, sensitive file writes such as `/etc/shadow`, `/etc/dropbear/authorized_keys`, `/etc/rc.local`, `/etc/crontabs/*`, `/etc/apk/keys/*`, and custom command execution) require a **single-use, session-bound, request-digest-bound confirmation** (`HTTP 428`) approved by the operator in the Trusted App Shell outside the iframe.

### 2.4. Hardened File, Upload, Download & Exec Handling
- **No-symlink writes & reads:** Staging, commits, downloads, and ACME installs canonicalize parent paths, enforce `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, lock `(dev, ino)` across streamed chunks, and strip SUID/SGID/exec bits (`mode & 0o666`).
- **Backup archive inspection:** Rejects path traversal, absolute paths, devices, FIFOs, unsafe symlinks/hardlinks, and gzip bombs (enforcing both declared tar size and decompressed byte ceilings + CRC32 trailer drain).
- **Bounded command execution:** Direct `exec` without invoking a shell (`env_clear()`, fixed `PATH`), `process_group(0)`, output and wall-clock caps, concurrency limits, and process-group `SIGKILL` on timeout or client disconnect.

### 2.5. Plugins with Pages and WebSocket Sessions
- **The gateway cannot make a ticket.** A session of a plugin needs a ticket signed by the broker with the key of that plugin. The key directory is not mounted into the gateway's jail, and the broker refuses a key file that the group `luci-rs` can read.
- **A taken-over gateway** sees the cookies, the CSRF tokens and the passwords that pass through it. While somebody is signed in it can ask for tickets with the rights of that account, repeat a password it has seen and approve the confirmation itself. With that password it can also sign in on its own, at any time until the password is changed. It cannot sign a ticket, and it gets none for a profile that rpcd does not grant the account.
- **What the password and the confirmation protect against:** a page in the sandbox, a mistake, and a browser that was left open. Not a taken-over gateway. A daemon that has to withstand that must limit what its profiles can do.
- **Browser frames are filtered.** A browser cannot send the notices of the broker or the state messages of the daemon.
- **Pages of a plugin have the origin of the shell** (`allow-same-origin`) and are therefore as trusted as the shell. The strict CSP keeps out inline scripts and other hosts, not the plugin itself. Manifests are only read from `/usr/share/luci-rs/apps`, which only root can write.
- **Read rights are enough for a profile**, as far as `luci-rs` is concerned. A plugin whose profile changes the system has to grant that right through the `write` section of its ACL file ([PLUGINS.md](PLUGINS.md#rights)).

---

## 3. Iterative Independent Security Audits

`luci-rs` undergoes structured, adversarial external code and lab audits before release:

| Round | Scope | Outcome |
|---|---|---|
| **Round 1** | Full initial codebase (`ubus`, `lmo`, `policy`, `broker`, `gateway`, `plugin-sdk`, frontend, OpenWrt packaging) | Identified critical/high/medium findings across sandbox nonce binding, symlink canonicalization, `file.exec` env filtering, slowloris/HTTP2 limits, and init-script quoting; remediated with regression tests. |
| **Round 2** | Adversarial re-audit + side-by-side QEMU/hardware OpenWrt 25.12.7 lab comparison across 115+ pages and 400+ dialogs | Hardened TLS path validation, `BodyBudget`, HTTP/2 stream limits, `procd` reload/cutover rollback, backup downloads, and real-world table/mobile parity. |
| **Round 3** | Independent verification of Round 2 fixes (`AUDIT_ROUND3_FIX_BRIEF.md`) | Ongoing pre-release hardening pass targeting remaining edge cases before tagging `v0.1.0`. |

---

## 4. Reporting a Vulnerability

If you discover a security issue in `luci-rs`:
1. Please do **not** open a public issue with exploit details before a fix is available.
2. Report privately via GitHub Security Advisories or direct maintainer contact, including the affected commit, exact `file:line`, and a minimal reproduction.
