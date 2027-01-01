# Security Model

`luci-rs` takes the place of OpenWrt's web stack (`uhttpd` + `uhttpd-mod-ubus` + `cgi-io`). This document says what it protects against and how, what has been hardened, and what is not covered.

---

## 1. Threat Model

`luci-rs` defends against four primary classes of web-router compromise:

1. **Malicious or XSS-compromised `luci-app-*` package:** Many third-party and stock LuCI JavaScript views construct HTML via `innerHTML`. In stock LuCI, XSS in *any* view steals the operator's `ubus_rpc_session` token (`sid`) and gains full root-equivalent control over every `ubus` object on the router.
2. **Gateway compromise / memory-safety bug in the network-facing server:** Exposing an HTTP/TLS parser directly to `/var/run/ubus` (via `/usr/share/acl.d/`) allows local `ubus` calls without `ubus_rpc_session` to bypass `rpcd` ACLs entirely.
3. **Cross-Site Request Forgery (CSRF), Cross-Site WebSocket Hijacking (CSWSH), and Host-header / open-redirect attacks** from a browser visiting untrusted websites on the LAN.
4. **Unauthenticated DoS** against flash/RAM-constrained OpenWrt routers (slowloris, HTTP/2 stream fan-out, gzip bombs, runaway child processes).

Out of scope:
- Compromise of the Linux kernel or physical/SSH root access on the router.
- A fully authorized root operator intentionally modifying router configuration after confirming the action in the shell.

---

## 2. Core Security Invariants

### 2.1. Two-Process Privilege Separation
- The two processes share the read-only executable `/usr/libexec/luci-rs-bin`, which holds no right of its own (no set-uid bit, no file capabilities). Each gets its account, jail and capabilities from its init script.
- **`luci-rs` Gateway (`/usr/bin/luci-rs`):**
  - Compiled with `#![forbid(unsafe_code)]`.
  - Runs as unprivileged `luci-rs:luci-rs` inside a `procd` `ujail` (`no_new_privs=1`, capability set restricted to `CAP_NET_BIND_SERVICE` only).
  - Has **no `/usr/share/acl.d/` grant** and **no access to `/var/run/ubus`**.
  - Never holds or sees real `rpcd` `ubus_rpc_session` IDs.
- **`luci-rs-broker` (`/usr/sbin/luci-rs-broker`):**
  - Runs as `root:root` behind `/var/run/luci-rs-broker/broker.sock` (`0750 root:luci-rs`).
  - Authenticates every peer connection via `SO_PEERCRED` against the dynamically resolved `luci-rs` account.
  - Has the only `unsafe` code of the workspace, in one file, `crates/luci-rs-broker/src/peercred.rs`: three calls into the C library (`getsockopt` for the peer credentials, `lchown`, `kill` for a process group) and one in a test. The compiler refuses it everywhere else, and the CI looks for it.
  - Owns the entire session table (`cookie_token -> rpcd_sid`), injects `ubus_rpc_session` server-side on every `ubus` call, and recursively scrubs `ubus_rpc_session` from all responses.

### 2.2. Per-App Browser Sandbox & Zero `'unsafe-eval'`
- **The shell** runs on the router origin with strict CSP (`script-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'`), `HttpOnly; Secure; SameSite=Strict` cookies, and constant-time `X-CSRF-Token` verification on every mutating endpoint.
- Every legacy `luci-app-*` runs inside `<iframe sandbox="allow-scripts allow-forms allow-downloads allow-modals">` **without `allow-same-origin`**, giving it a unique opaque `null` origin.
- Each mount gets a fresh `<iframe>` and a fresh 256-bit nonce. Before any code of the app runs, the page document makes a `MessageChannel` and hands one end to the shell, which takes it once per mount and only from that frame, with that nonce and the app it mounted. Everything else goes over this `MessagePort`, so no other document can speak for the app or read an answer meant for it.
- Stock `luci-base` modules are wrapped server-side (`/sandbox/mod/*.js` → `__luci_rs_define`) so `LuCI.prototype.require` executes cleanly with **zero `eval()` or `new Function()`**.
- Static HTML/SVG assets served under `/luci-static/` are isolated with a `sandbox` CSP header so package documents cannot execute in the shell's origin.

### 2.3. Per-App Capability Firewall & Broker-Held Confirmations (`HTTP 428`)
- In enforcing mode, both the account and the application must have permission for each call.
  $$\text{Allowed} = \text{rpcd.session.access}(\text{operator}) \;\cap\; \text{AppPolicy}(\text{app\_id})$$
- `session.{login,list,set,grant,destroy}` are **hard-denied** from every sandbox in all policy modes.
- High-risk mutations (e.g., `system.reboot`, `rpc-sys.upgrade_start`, `luci.setPassword`, `uci:rpcd` / `dropbear` / `luci-rs` writes, sensitive file writes such as `/etc/shadow`, `/etc/dropbear/authorized_keys`, `/etc/rc.local`, `/etc/crontabs/*`, `/etc/apk/keys/*`, and the commands of `luci-app-commands`) require a **single-use, session-bound, request-digest-bound confirmation** (`HTTP 428`) approved by the operator in the shell outside the iframe.

### 2.4. Hardened File, Upload, Download & Exec Handling
- **No-symlink writes & reads:** Staging, commits, downloads, and ACME installs canonicalize parent paths, enforce `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, lock `(dev, ino)` across streamed chunks, and strip SUID/SGID/exec bits (`mode & 0o666`).
- **Backup archive inspection:** `/api/app/<id>/inspect-backup` can refuse path traversal, absolute paths, devices, FIFOs, unsafe symlinks/hardlinks, and gzip bombs. No page uses it yet: restoring a backup on the page of stock LuCI is not checked by it, see [Known Limits](#known-limits).
- **Mode of `file.write`:** Only the permission bits go to `rpcd`, never SUID, SGID or sticky. Below `/etc/luci-uploads/`, where every view may write, the bits for execution are taken out as well.
- **Bounded command execution:** Direct `exec` without invoking a shell (`env_clear()`, fixed `PATH`; only `luci-peeraddr` also gets the two addresses of the connection), `process_group(0)`, output and wall-clock caps, concurrency limits, and process-group `SIGKILL` on timeout or client disconnect.

### 2.5. Plugins with Pages and WebSocket Sessions
- **The gateway cannot make a ticket.** A session of a plugin needs a ticket signed by the broker with the key of that plugin. The key directory is not mounted into the gateway's jail, and the broker refuses a key file that the group `luci-rs` can read.
- **A taken-over gateway** sees the cookies, the CSRF tokens and the passwords that pass through it. While somebody is signed in it can ask for tickets with the rights of that account, repeat a password it has seen and approve the confirmation itself. With that password it can also sign in on its own, at any time until the password is changed. It cannot sign a ticket, and it gets none for a profile that rpcd does not grant the account.
- **What the password and the confirmation protect against:** a page in the sandbox, a mistake, and a browser that was left open. Not a taken-over gateway. A daemon that has to withstand that must limit what its profiles can do.
- **Browser frames are filtered.** A browser cannot send the notices of the broker or the state messages of the daemon.
- **Pages of a plugin have the origin of the shell** (`allow-same-origin`) and are therefore as trusted as the shell. The strict CSP keeps out inline scripts and other hosts, not the plugin itself. Manifests are only read from `/usr/share/luci-rs/apps`, which only root can write.
- **Read rights are enough for a profile**, as far as `luci-rs` is concerned. A plugin whose profile changes the system has to grant that right through the `write` section of its ACL file ([PLUGINS.md](PLUGINS.md#rights)).

### 2.6. TLS Key Exchange
- **Recorded traffic:** With TLS 1.3 the gateway prefers `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)), which joins X25519 and ML-KEM-768. Who records a connection now and has a quantum computer later has to break both. Browsers of today offer it. A client that does not, and any client with TLS 1.2, gets X25519, P-256 or P-384 as before; such a connection has no protection of this kind.
- **The certificate stays classical.** Browsers take no post-quantum certificates yet (December 2026). Its signature only matters while a connection is being made, not for recorded traffic.
- **ML-KEM comes from the `ml-kem` crate**, pure Rust and without an independent audit. A fault in it would leave what X25519 alone gives. The client's share is checked as FIPS 203 and the RFC demand, with both TLS providers.

---

## 3. What Has Been Hardened

The code was reviewed in several rounds in December 2026, before the first release. The findings were fixed with regression tests: `tests/audit_regression.rs` of the broker and of the gateway, `frontend/tests/`, and `openwrt/luci-rs/tests/`. These reviews are not a certification. [ARCHITECTURE.md](ARCHITECTURE.md) has the details and the limits in numbers.

| Against | Protection | Details |
|---|---|---|
| A page that runs under the rights of another app | The page address has to name a view of that app; the app and its port are fixed when the shell mounts the page | 3.2 |
| A page that hides what it asks for | The confirmation is drawn by the shell and names the real file behind a link and the command line; characters that hide or turn text are written out. It holds once, for exactly that request | 3.2 |
| A document of a package that is opened by itself | HTML and SVG below `/luci-static/` get an opaque origin and a policy of their own | 3.2 |
| Writes and commands that go through a symbolic link | The place the link leads to needs the right as well, and a refusal does not tell what exists | 3.3 |
| A command that outlives its request | Fixed environment, limits for time and output; the whole process group is ended with the request, except the package manager, which may be replacing luci-rs itself | 3.4 |
| Guessing of passwords | Limits per address, per IPv6 `/64` and in total; an address that signed in within 7 days is not kept out by the guesses of others | 3.1 |
| Exhaustion without a session | No request body is read before the session is proven, except the log-in form; places for connections, stalled streams and large files are limited | 3.6 to 3.8 |
| A change of ports, certificate or theme that goes wrong | Checked first, taken back when a step fails, refused while other changes are staged; a key that does not match the certificate is not installed | 3.5 |
| The WebSocket proxy as a way to other hosts | Connects to the device itself only; needs the session, the own `Origin` and the write right for `luci-app-ttyd` | 3.4 |
| Plugins | Rights are checked before the daemon hears of a connection; tickets are signed by the broker; sockets are not reached through symbolic links | 3.9 |

### Known Limits

- **Rights of a page are those of its package.** What the ACL file of a package grants, its page can do without a question, unless it is on the list for confirmations. That list names places and calls that lead to root access; it cannot know every program that reads a file.
- **Commands of a page run without a prompt from the shell** when the ACL file grants them. The page Backup / Flash Firmware of stock LuCI flashes, restores a backup and resets the device in this way; the dialogs there are its own, and `sysupgrade` unpacks the backup as it is.
- **Every page may read what stock LuCI gives to all pages**, among it the network and the wireless configuration with its keys, if the account may. It may also learn the address the browser comes from.
- **Every signed-in account learns which DHCP server serves which network:** `GET /api/dhcp-backend` gives the names of the networks and says where Kea, dnsmasq and odhcpd serve, also to an account that may read none of their settings, but no address, device name, lease or text of a configuration.
- **A policy cannot stop every way out.** `preconnect`, `dns-prefetch` and WebRTC reach other hosts from a sandboxed page. A page can also draw anything in its own frame, a false question for the password included. The shell asks for the password of the account only in its log-in form and in a dialog above the page.
- **`file.read` and `file.md5`** are judged by the path as written. If a granted path is a symbolic link, its target is not checked before `rpcd` 2026.07.19.
- **`luci-rs-admin` is a right for administrators.** Whoever may write it can change the listener, the certificate and the policy for all accounts, and stop or start every service.
- **Log-in limits count addresses, not accounts.** While somebody uses up the total limit, nobody can sign in from an address that has not done so within 7 days or since the last start of the broker.
- **A flood of connections from ever new addresses** can take all places of a listener. Keep the interface off networks you do not trust.
- **`ttyd`** listens on a port of its own if it is installed, without the protection described here.

### External clients

The gateway exposes no `/ubus` endpoint. Keep uhttpd with `uhttpd-mod-ubus`
on another port for external clients that require it.

---

## 4. Reporting a Vulnerability

If you discover a security issue in `luci-rs`:
1. Please do **not** open a public issue with exploit details before a fix is available.
2. Open the **Security** tab and choose [Report a vulnerability](https://github.com/woffko/luci-rs/security/advisories/new)
   to report it privately. Include the affected commit, the exact
   `file:line` and a minimal reproduction. Leave sensitive details
   out of public discussions.
