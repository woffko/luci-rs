# `luci-rs` Architecture

**Target OS:** OpenWrt 25.12+ (`apk`, `procd`, `ubusd`, `rpcd`, `rpcd-mod-ucode`, `rpcd-mod-file`, `procd-ujail`)  
**Target Architectures:** `aarch64_generic`, `x86_64`, `arm_cortex-*`, `mips` / `mipsel`, `riscv64`

---

## 1. How luci-rs runs LuCI applications

The browser loads a shell and one isolated frame per application. The
gateway serves the installed LuCI files, wraps their JavaScript modules
and applies `luci-rs-compat.css`. The shell manages menus and separate
choices for light or dark mode, palette and accent.

The broker keeps the rpcd session and checks each request. The gateway
has no direct access to ubus. You can run luci-rs without uhttpd,
uhttpd-mod-ubus, cgi-io or a LuCI theme. External programs that need
`/ubus` still need a separate server. See the [matrix](COMPATIBILITY_MATRIX.md).

On devices such as mt7621 (mipsel_24kc with 16–32 MB of flash), size
matters. The Rust build uses `opt-level = "z"`, LTO, stripped binaries
and the device's musl. Tokio runs on a single thread. At idle the
processes use a few MB of memory.

The `luci-rs-plugin-sdk` supports JSON forms and Unix socket services.
A plugin can use `replaces` to take over one route at a time.

### Design Rationale (OpenWrt 25.12 Ecosystem)

The architecture is shaped by how modern OpenWrt 25.12 LuCI applications work in practice (see [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md)):
- Nearly all OpenWrt 25.12 `luci-app-*` packages are pure client-side JS `view` modules backed by `ubusd` (`rpcd-mod-ucode`, `rpcd-mod-file`, `rpcd-mod-rc`, or native daemons). The rare non-JS exceptions (`luci-app-openvpn` Lua CBI, `luci-app-commands` `.ut` dashboard) are covered by built-in native replacements.
- Many third-party and official LuCI views write directly to `innerHTML`, which justifies running each app inside a `null`-origin sandbox iframe behind a Per-App Capability Firewall.
- Legacy `cgi-io` usage across the ecosystem reduces to four operations: `cgi-upload`, `cgi-download`, `cgi-exec`, and `cgi-backup`.

---

## 2. High-Level Architecture

```mermaid
flowchart TB
    subgraph Browser["Browser (LAN / Management)"]
        subgraph Shell["shell (origin: https://router, strict CSP: script-src 'self')"]
            Nav["Sidebar (menu.d + native) · Ctrl+K · Theme & Accent · Pending Changes / Diff / Rollback"]
            Auth["Auth UI · Out-of-iframe Confirm (HTTP 428) · Native Modules (Commands, OpenVPN, Plugins)"]
            Bridge["RPC & Storage Bridge (one MessagePort per mounted page)"]
            subgraph Sandbox["Per-App Sandbox (<iframe sandbox='allow-scripts allow-forms allow-downloads allow-modals'> without allow-same-origin)"]
                Shim["Bootstrap Shim: XHR/fetch/form/storage intercept + zero-eval L.require + CSS tokens"]
                SDK["Unmodified OpenWrt luci-base (cbi.js, luci.js, form.js, ui.js, uci.js, fs.js, network.js)"]
                App["Unmodified /www/luci-static/resources/view/<app>/*.js (wrapped via /sandbox/mod/)"]
            end
        end
    end

    Bridge <-->|"MessagePort (JSON-RPC single/batch, storage, theme.sync, upload/download)"| Shim
    Shell <-->|"HTTPS (TLS 1.2/1.3, HTTP/2) · HttpOnly Cookie + X-CSRF-Token\nWSS /ws/app/{id}"| Gateway

    subgraph Router["OpenWrt 25.12+ Router"]
        Gateway["luci-rs (gateway)\nUser: luci-rs:luci-rs · procd ujail + CAP_NET_BIND_SERVICE\n#![forbid(unsafe_code)] · NO access to /var/run/ubus!"]
        Broker["luci-rs-broker\nUser: root:root · /var/run/luci-rs-broker/broker.sock (0750 root:luci-rs)\nSO_PEERCRED · Session Store (cookie <-> rpcd_sid) · Capability Firewall"]
        Ubusd["ubusd / rpcd / rpcd-mod-ucode / rpcd-mod-file / netifd / procd"]
        Ttyd["ttyd (127.0.0.1:7681 / local WS)"]
        Plugins["Optional Socket Plugins (/var/run/luci-rs-plugins/<id>/plugin.sock)"]
    end

    Gateway <-->|"NDJSON over Unix socket (SO_PEERCRED, 256 KiB cap)"| Broker
    Gateway <-->|"Authenticated WS Reverse Proxy"| Ttyd
    Gateway -.->|"Body JSON or framed WebSocket sessions over Unix socket"| Plugins
    Broker -.->|"Signed notice: web session ended"| Plugins
    Broker <-->|"Native binary ubus/blobmsg"| Ubusd
```

---

## 3. Privilege Separation & Security Model

### 3.1. Two-Process Isolation Without Ambient `ubus` Access

Granting an unprivileged web server direct access to `ubusd` via `/usr/share/acl.d/*.json` exposes a severe escalation class on OpenWrt: local `ubus` calls that omit `ubus_rpc_session` bypass `rpcd` ACL enforcement (`if (!sid) return true`). `luci-rs` eliminates this class structurally:

Both processes run `/usr/libexec/luci-rs-bin` (`crates/luci-rs-bin`). The installed paths are links to it, and the name of the link selects the daemon; `luci-rs-bin gateway|broker` does the same without a link. What separates the two is the account, the jail and the capabilities that `procd` gives each process, not the file on the disk: a gateway that was taken over cannot become `root` by starting the same file under the other name. The file has a third name on purpose: BusyBox `pidof luci-rs` also looks at the name of the executable, and must find the gateway only. For the same reason the broker recognizes the gateway by the name of the process and never by its executable alone (`cutover.rs`).

1. **`luci-rs` Gateway (`/usr/bin/luci-rs`):**
   - Runs as unprivileged `luci-rs:luci-rs` inside `procd` `ujail` with `no_new_privs=1`.
   - Holds only `CAP_NET_BIND_SERVICE` (`/etc/capabilities/luci-rs.json`) for `:80`/`:443` (and defaults to `--coexist` on `:8443` alongside `uhttpd` on fresh install).
   - **Has NO `/usr/share/acl.d/` entry and `/var/run/ubus` is never mounted into its jail.**
   - Compiled with `#![forbid(unsafe_code)]`.
   - **Never stores or sees real `rpcd` `sid` values** — passes only the opaque session cookie and CSRF token to `luci-rs-broker`.

2. **`luci-rs-broker` Privileged Broker (`/usr/sbin/luci-rs-broker`):**
   - Runs as **`root:root`** (explicitly NOT `gid=luci-rs`, so files written via UCI/uploads/staging never inherit the web server's group).
   - Listens on `/var/run/luci-rs-broker/broker.sock` inside a `0750 root:luci-rs` directory (`staging/` is `0700 root:root`).
   - Verifies every connection via `SO_PEERCRED` using portable `libc` structs (confining all `unsafe` code in the entire workspace strictly to `crates/luci-rs-broker/src/peercred.rs`) and dynamically resolves the `luci-rs` UID from `/etc/passwd` (no hardcoded numeric UIDs).
   - **Sole owner of the session table (`cookie_token -> { rpcd_sid, username, csrf_token, created_at, last_seen, ip, ua }`):**
     - `cookie_token` and `csrf_token` are 256-bit CSPRNG hex tokens.
     - Browser receives `Set-Cookie: luci_rs_sid=<cookie_token>; HttpOnly; Secure; SameSite=Strict; Path=/`.
     - Every mutating request verifies idle timeout (30 min), absolute timeout (12 h), constant-time CSRF (`X-CSRF-Token`), and **unconditionally injects `ubus_rpc_session = rpcd_sid`** into every `ubus` call while scrubbing `ubus_rpc_session` from all responses.
     - Background renewer refreshes `rpcd_sid` every 60 s, distinguishing `Phase::Lookup` (`rpcd` restart — keep session) from `Phase::Invoke` (`STATUS_NOT_FOUND` — evict session).
     - Logout, session revocation, and password changes immediately invoke `session.destroy`, unless the `rpcd` session is still in use. While an apply waits for its confirmation, `rpcd` answers every log-in of the account with the session that applied; the last web session that has it takes it along, and one of stock LuCI is never destroyed.
     - Login uses a fail-closed decoy probe against passwordless `rpcd` and a concurrency-safe rate limiter (applied to both login and password verification). It counts wrong passwords and attempts in flight per client address (5 and 2), wrong passwords and attempts in flight together per IPv6 `/64` (20 a minute) and wrong passwords in total (40 a minute). An address that logged in within the last 7 days is exempt from the limit of its `/64` and from the total of the strangers, so nobody can lock the administrator out by guessing; known addresses share a total of their own (40 a minute).
   - Reads `/etc/shadow` for one thing: whether `root` has an empty password. Only yes or no leaves the process, to a signed-in session, and the shell shows LuCI's warning over every page until a password is set.
   - Tells on which networks [Kea DHCP](https://kea.readthedocs.io/) has taken over from dnsmasq and odhcpd (`GET /api/dhcp-backend`), so that their settings there can be shown as inactive. It asks `procd`, `netifd`, `rpcd` and odhcpd, looks for Kea's sockets in `/proc` and reads Kea's configuration; the rules are in `dhcp_backend.rs`. Taken over means proven: Kea has run for 10 s, has a socket that receives the requests of clients on the device of the network and a subnet for it, and dnsmasq and odhcpd are set not to serve it. The address of a socket is no proof: it stays listed when `netifd` makes the device anew, and Kea hears nobody from then on. A configuration that Kea has not read yet does not count: Kea is asked over its control socket when it last read one, and without an answer the time of its start is taken. Whatever is not known leaves the settings open. One answer serves for a second, and without Kea the question costs one look at `/etc/init.d/kea`.
   - OpenWrt packages suffice for detection. [luci-app-kea](https://github.com/woffko/luci-app-kea) supplies the pages linked from the notices.

### 3.2. Browser Per-App Sandbox

- **The shell** runs on the router origin with strict CSP:
  ```http
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' https://<this host>:443 https://<this host>:8443; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Cache-Control: no-store
  ```
  The two ports are for a change of the server mode: the shell asks there whether the gateway has arrived.
- **Each `luci-app-*`** runs inside:
  ```html
  <iframe
    sandbox="allow-scripts allow-forms allow-downloads allow-modals"
    referrerpolicy="no-referrer"
    src="/sandbox/app/<app-id>?route=<route>&view=<view>&nonce=<ephemeral>"
  ></iframe>
  ```
  - **Without `allow-same-origin`:** the iframe has a unique opaque `null` origin. It has no access to `document.cookie`, parent DOM, the shell's storage, CSRF token, or credentialed `fetch`.
  - **Zero `'unsafe-eval'`:** stock `luci.js` uses `eval()` inside `LuCI.prototype.require`. `luci-rs` serves wrapped modules from `/sandbox/mod/<path>.js` (`window.__luci_rs_define(id, deps, function(window, document, L, ...) { ... })`, cached by `(mtime, size, ino)` with line numbers preserved) and overrides `LuCI.prototype.require` before `new LuCI(env)`. Real OpenWrt 25.12 `cbi.js`, `luci.js`, `rpc.js`, `uci.js`, `fs.js`, and `validation.js` execute cleanly under V8 `codeGeneration: { strings: false }`.
  - **Per-App CSP Profiles (`CspProfile`):**
    - Default (most apps): `connect-src 'none'; frame-src 'none'`.
    - External metadata (`luci-app-attendedsysupgrade`, `luci-app-tailscale-community`): narrow HTTPS allowlist in `connect-src` (safe because `null` origin carries no router cookies).
    - *`'self'` by name:* the document has an opaque origin, and WebKit (Safari, every browser on iOS) compares `'self'` with that. The policy therefore names the origin of the request next to each `'self'`. A policy cannot name an IPv6 address or a host with an underscore, so under such an address WebKit shows no LuCI page.
    - Local subframe (`luci-app-adblock`, `luci-app-banip`): `frame-src 'self'` for local `map.html`.
    - Terminal (`luci-app-ttyd`): `frame-src 'self'` + authenticated `/ws/app/luci-app-ttyd`.
  - **Documents a Package Ships** (`/luci-static/**.html`, `.svg`): an app page can send its own frame to one, with data in the address, so such a document gets an opaque origin and no more ways out than the app page. SVG: no script. HTML: scripts and styles inline or from the device, no `connect-src`, no forms, no pop-ups. The `map.html` of adblock and banIP may also load from `unpkg.com` (Leaflet) and `*.basemaps.cartocdn.com` (map tiles).
    - *What a policy cannot stop:* a document opened as a page of its own can navigate to any address (`location`, a link, `<meta http-equiv=refresh>`, a download link). Inside the interface the shell's `frame-src 'self'` refuses that request, but Chromium may already have looked up the host name and opened a connection. `<link rel=preconnect>`, `<link rel=dns-prefetch>` and WebRTC (STUN) reach other hosts from every sandboxed document, app pages included; Chromium implements neither CSP `webrtc 'block'` nor `X-DNS-Prefetch-Control` for them.
  - **Page address:** the policy follows from `<app-id>` alone, so the gateway serves the page document only when the menu entry `<route>` belongs to that app and opens that `<view>` (plus LuCI's own status overview for the Dashboard). Any other mix gets a plain 404 document without script: a page cannot have its own code run under the wider policy of another app.
  - **Bridge:**
    - The page document makes a `MessageChannel` and hands one end to the shell with its first message, `sandbox.ready`. The shell takes it once per mount, and only with the 256-bit nonce and the app it mounted; the document does this before any code of the app runs. Everything else goes over that port. A page may send its own frame to any document of the router, but the port ends with the page document, so no other document can speak for the app or receive an answer meant for it.
    - A second `sandbox.ready` means that the page loaded itself again, as stock LuCI does after every "Save & Apply". The shell then mounts the same page anew, with a new nonce and a new port; menu position, address and stored values stay. More than 5 times in 10 seconds stops the page. The shell reports a confirmation that was still open for the old document as not carried out.
    - At the window itself the shell only accepts `sandbox.ready` and `nav.request`, and only from the page frame. `nav.request` comes from the document the gateway serves for addresses of stock LuCI inside the frame (`/cgi-bin/luci/...`, a relative address, `/`) and names a page to open, as a link does.
    - A page may send `rpc.call`, `rpc.batch`, `cgi.exec`, `cgi.read`, `cgi.backup`, `cgi.download` (single-use 30 s ticket), `cgi.upload` (`Transferable ArrayBuffer`), `static.get`, `storage.op` (values of its own app), `menu.get`, `nav.push`, `nav.external`, `theme.open`, `uci.apply`, `uci.confirm`, `uci.revert` and `uci.dirty`. The shell sends `theme.sync` on its own.
    - The stored values of a page live in the `sessionStorage` of the shell, at most 256 KiB per app, and end with the session.
  - **Confirmation dialog:** the broker answers a high-risk request with HTTP 428, a one-time `confirm_id`, a reason and, where the request alone does not say what it does, details in `result` (`path`: the real file behind a link; `command`: the command line). An acceptance covers exactly what the dialog showed, is used once, and ends when its page is left. One save has one dialog that lists its calls; a call that the broker describes differently when it is repeated, or whose confirmation has expired, is shown again. Characters that hide or turn text are written out as `\uXXXX`. While the dialog is up it has the keyboard: `Escape` answers "no" and closes nothing else, `Ctrl+K` does nothing.
  - **Pages of the shell itself** (Commands, OpenVPN, plugins, Web Server) follow the same rules. They share one element of the window, so each asks after every wait whether it is still open.
  - **End of the session:** a 401 stops the open page and brings up the log-in form. `invalid CSRF token` means that the session was renewed in another tab: the shell loads itself again, once. A log-out that the broker did not confirm is not shown as done, and the browser keeps its cookie.
  - **Menus and panels:** the theme panel is open or a menu is, not both. A click elsewhere closes either; one into the page reaches the shell only as the loss of the focus. The order of the layers is written down in `shell.css` and tested in `assets.rs`. The log-in form closes all of them and removes the list of the pending changes, which may hold passwords.
  - **"Save & Apply":** `rpcd` restores the previous configuration unless the shell confirms within 90 s. The shell does so as soon as the device answers again, also when the answer to the apply itself was lost. `rpcd` does not notice a change that it could not write, and with a full flash an empty file is left. The broker therefore compares the configuration after the apply with the one it had to become; if they differ, it has `rpcd` restore the previous one and answers `507`. "Apply unchecked" goes the same way, but the broker confirms.

### 3.3. Per-App Capability Firewall

In enforcing mode, the broker allows a call only when the account and
the application both have permission. This application policy is separate
from the network firewall.

$$\text{Allowed}(sid, app, scope, obj, fn) = \text{rpcd.session.access}(sid, scope, obj, fn) \;\land\; \text{AppPolicy}(app, scope, obj, fn)$$

- **Sources of `AppPolicy(app)`:**
  1. ACL groups from `/usr/share/rpcd/acl.d/*.json` bound via `menu.d` `depends.acl` and matching filename stem.
  2. `is_minimal_base_read`: the reads that `luci.js` / `network.js` / `tools/widgets.js` need (`system:{info,board}`, `luci:{getFeatures,getInitList,getTimezones,getLocaltime,getVersion}`, `luci-rpc:{getNetworkDevices,getWirelessDevices,getHostHints,getBoardJSON}`, `network.interface:dump`, `network.device:status`, `network:get_proto_handlers`, `uci:{changes,configs}`, the UCI configs `luci`, `system`, `network` and `wireless`, `file.list("/www/luci-static/resources/preload")`, and `session.access`, whose answer is cut to what the page may do). It also has one program, `/usr/libexec/luci-peeraddr` without arguments: "Save & Apply" of every page asks it which interface the browser comes in by, and only the ACL of `luci-mod-network` names it.
  3. `base_groups_allow`: what stock LuCI gives to every page through the ACL groups `unauthenticated`, `luci-base` and `luci-base-network-status` (`BASE_GROUPS`). The `read` sections count, and of the `write` sections only the upload field: `cgi-io: upload`, and writing and removing below `/etc/luci-uploads/`.
  4. Narrow per-app compatibility overlays (`app_compat_overlay`).
  5. **Hard-deny in every sandbox (even under `admin-unrestricted`):** `session.{login,list,set,grant,destroy}`.
- **Paths and programs are judged where they lead.** A path is authorised as the page wrote it first, before the file system is looked at, so a refusal says nothing about what exists. When a symbolic link other than the OS aliases (`/var -> /tmp`, `/var/run -> /run`) is on the way, `file.write` and `file.remove` are authorised once more for the place it leads to, and `rpcd` is given that place. The confirmation names this file (`result.path` of the `428`) and holds for it only. `file.exec` and `cgi-exec` share one gate, `authorize_exec`: directory links of the program are judged in the same way, the last component is not followed, because ACLs grant links such as `/sbin/reboot`. Reads through ubus (`file.read`, `file.md5`) are judged by the path as written only; `rpcd` 2026.07.19 and later checks the target against the session.
- **Three policy modes (`uci: luci-rs.main.policy_mode`):**
  - `enforcing` (default) — rejects out-of-policy calls and returns structured audit violation details.
  - `learning` — permits within the operator's `rpcd` ACL while logging a ready-to-paste minimal `acl.d` JSON snippet.
  - `admin-unrestricted` — explicit opt-in for root-equivalent admin tools (`filemanager`, `acl`).
- **Confirmations, in every mode:** high-risk actions (`system.reboot`, `rpc-sys.upgrade_start`, `luci.setPassword`, `uci:rpcd` write, writing `/etc/shadow`, `/etc/dropbear/authorized_keys`, `/etc/rc.local`, `/etc/apk/keys/*` or a device below `/dev`, removing a directory that holds such a file) return `HTTP 428 Precondition Required` for out-of-iframe confirmation in the shell. Commands are not among them (`file.exec`, `cgi-exec`): status pages run them all the time, and they need a grant in an ACL file like everything else.

### 3.4. Hardened `cgi-io` & WebSocket Reverse Proxy

- **Streaming Downloads (`POST /api/app/<id>/download-ticket` → `GET /api/download/<ticket>`):** Single-use 30 s session-bound tickets; broker verifies ACL + `open_regular_nofollow` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`) and locks `(dev, ino)` across 128 KiB chunks (zero TOCTOU, zero tmpfs duplication, zero `sid` in URLs/forms).
- **Streaming Uploads (`POST /api/app/<id>/upload`):** 64 MiB cap, 128 KiB chunks streamed to `0600` files in `/var/run/luci-rs-broker/staging` with RAII `Drop` cleanup on abort/error, strips SUID/SGID/exec bits (`mode & 0o666`), refuses at the start to overwrite symlinks, directories, FIFOs and devices, and checks again before the file is replaced.
- **Backup Inspection (`inspect_backup_tar_gz`):** `POST /api/app/<id>/inspect-backup`, not used by any page yet: LuCI's own page restores a backup with `sysupgrade`. Streaming decompression cap against gzip bombs (checking both declared tar sizes and actual decompressed byte limit + gzip CRC32 trailer) and strict rejection of absolute paths, `..`, devices, FIFOs, and unsafe symlinks/hardlinks.
- **The connection of the browser (`luci-peeraddr`):** This one program gets `REMOTE_ADDR` and `SERVER_ADDR` in addition to the fixed environment, as from the web server of stock LuCI. The gateway takes both from the socket of the request, never from its text. With the answer LuCI warns before an apply that changes the interface the browser is connected through. The panel of the pending changes, which applies without a page, asks the same question.
- **Signing in at a new address:** Every apply with rollback has an id that the shell chooses. The broker keeps the last ones: the account, the `rpcd` session, the time that is left and what became of it, once it has seen that the files were written. A shell of that account that starts meanwhile, at the new address of the device or in a reloaded tab, confirms the apply after the usual pause, as stock LuCI does. A confirmation names its apply, so a forgotten tab cannot confirm a later one, and the shell says "restored" only when the broker has said so.
- **Subprocess Execution (`run_bounded_command`):** Direct `exec` without a shell (or broker-fetched UCI command for `RunConfiguredCommand`), `env_clear()`, fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `process_group(0)` with `SIGKILL` of the entire process group on timeout, on output cap overflow, and when the client is gone. The package manager is the exception, because it may be replacing luci-rs itself: it goes on without its client, and it leaves the cgroup of the broker, whose members procd kills when the broker ends. For that a shell starts it, with a fixed script and the command line as arguments. Only one such operation runs at a time, whether its caller still waits or not. Output is cut (`truncated` in the answer of `RunConfiguredCommand`) or sent as base64 (`CgiExec`) when its JSON text would not fit the 24 MiB that the gateway takes.
- **WebSocket Proxy (`/ws/app/{app_id}`):** Requires valid `HttpOnly` session cookie, mandatory same-origin `Origin` header (anti-CSWSH), and broker `AuthorizeWs` write-level ACL verification before `101 Switching Protocols` to local `ttyd` (`Sec-WebSocket-Protocol: tty`). The proxy speaks plain `ws://`, so it connects only to a loopback address; `localhost` is mapped, not looked up. Another `ttyd_upstream` in an older configuration is logged at start and refused with 403, while the web interface itself still starts. At most 8 sessions, 4 per address; a message or frame above 1 MiB in either direction ends the session.
- **Unified `Host` Validation:** Enforced before `:80 -> :443` redirect and on every request, blocking host-header injection and open redirects.

### 3.5. Changing the Listener Settings

- **One change at a time.** Requests that change `luci-rs.main` hold one flag from the first look at the present settings until the gateway has restarted; another one gets `409`. A request also ends with `409` when the session has other staged `luci-rs` changes, which the commit would save unseen, or when an apply waits for its confirmation. If a step of the change fails, what was staged for it is reverted.
- **A listen address must be able to take connections.** The broker binds a TCP listener to it and refuses multicast and broadcast addresses, which Linux would bind as well. An address that stays the same is not tested again: it may belong to an interface that is down or to the other node of a pair. The init script accepts such an address and `procd` retries without limit.
- **Mode switch (`cutover.rs`).** The ports are checked before anything changes. After the restart the old gateway process has to be gone and the new one has to own every port of the mode; otherwise the old settings are written back. `uhttpd` never retries a port it could not bind, so it is started only when the gateway has left the web ports.
- **Certificate and key (`acme.rs`, `tls_pair.rs`).** The broker installs an ACME pair only when the public key in the key file is the one in the certificate; the comparison reads the DER structure and needs no crypto library. When the files do not tell (Ed25519, an EC key without its public part), the pair is installed and the log says so. Both files replace the old ones, or none does. If `acme_domain` cannot be stored afterwards, the certificate stays and the answer has a `warning`.

### 3.6. Request Bodies

What a request may cost the gateway before it is refused is decided in `gate.rs` and `budget.rs`:

- **No body without a session.** Cookie and CSRF token are checked before a body is read, against an answer of the broker that is at most 60 s old. That the headers are there proves nothing. A refusal always comes from the broker, and after a 401 or a log-out the remembered answer is dropped. The handlers and the broker keep all their own checks.
- **The log-in form** is the one body that is read without a session: at most 8 KiB, 30 s and two at a time per connection. It shares no budget, so other traffic cannot keep an operator out.
- **JSON bodies** are at most 512 KiB long (one call to the broker: 256 KiB). All of them together may take 24 MiB, those of one session 4 MiB. A body is charged by its declared length while it arrives, then by an estimate that counts objects, arrays and elements, because `{"":0},` takes 100 times its length when parsed. Over budget: 503 with `Retry-After`; too large for any budget: 413.
- **A batch** of calls has 120 s in all. The calls run one after the other; those without an answer by then are answered with 504 each.
- **Commands** wait for their turn: the broker runs eight at a time and refuses the next. The shell sends at most six of one page and keeps the others back; the gateway lets a command wait up to 25 s for one of the eight places, without a connection to the broker.
- **Uploads** (64 MiB) are streamed and take nothing from the budget, but the session is checked first as well.
- An HTTP/1 peer that is refused while it still sends gets 10 s to finish, so that it sees the answer.

### 3.7. Connections

Each listener (`serve.rs`) has 128 places, at most 32 for one address:

- A peer never waits for a place, because it would hold up everybody behind it. When all places are taken, a newcomer gets the place of the oldest connection without a session of whoever holds most of them, counted per network (IPv4 address, IPv6 /64) and then per address. A host with many addresses gains nothing, and hosts of one LAN do not share a cap.
- A connection on which a live session was seen is never closed for a newcomer. That covers uploads and downloads. A WebSocket leaves the table at the upgrade.
- A connection without a session is shut down gracefully after 10 minutes. Requests in flight finish; an open log-in page simply connects again.
- Of a connection with requests in flight, something has to move within 150 s. Each HTTP/2 stream has its own limit of 160 s, which runs only while the peer has to act: a stream whose peer sends no more, or takes no more of its answer, is reset, and the others go on. A handler that works is not cut.
- An HTTP/2 ping goes out every 20 s and may take 90 s: during a download it waits behind the data on its way, which takes long on a slow line.
- Not covered: a flood of connections from ever new addresses.

The broker takes 32 requests at a time. The gateway (`broker_client.rs`) sends at most 28 and lets the others wait:

- **18 places are for sessions**: requests with a cookie that the broker has confirmed since the gateway started and not refused since. This decides who waits for whom and nothing about rights.
- **10 places are for everybody else**: two for unknown cookies, four for log-ins, two for the challenges of a certificate authority, and two for what is asked without a cookie (`/api/health` and the language of the log-in page, one question at a time for all who ask). The broker has two log-ins of one address in progress and refuses its next one at once, so those of one client never fill the four. Nobody holds one place while waiting for another, so neither made-up cookies nor log-ins hold up a session or each other.
- A place is taken until the broker has answered, also when the client has left in the meantime. The broker is told: it ends a command (but not the package manager) and makes no session of a log-in.
- Of unknown cookies and of log-ins, 256 each may wait, for 10 s. When the queue is full, whoever has most requests in it gives one up, by the rule for connections above, and gets a 503.

### 3.8. Responses in Flight

Static files, wrapped modules and catalogs need no session, and a peer may ask for them many times without reading an answer. What that can cost is bounded by what is installed, not by the number of requests:

- **One buffer for one content** (`shared_buf.rs`). All responses for a file refer to the same buffer, also when the cache has given the file up in the meantime: it remembers every buffer that a response still holds and hands that one out again. The caches keep at most 4 MiB of static files, 4 MiB of modules and 8 MiB of catalogs by themselves.
- **Files above 1 MiB** are read from disk in pieces of 64 KiB. Each such response holds an open file, so there are 32 places (`slots.rs`), 8 for one address and 16 for one IPv6 /64. Without a place the answer is 503 with `Retry-After`. The place belongs to the response body and comes back when the body ends or the stream is cut.

### 3.9. Pages and WebSocket Sessions of Plugins

A socket plugin can bring its own pages and hold sessions over a WebSocket. [PLUGINS.md](PLUGINS.md) has the whole interface; the division of work is this:

- **The broker decides** (`server/plugin_ws.rs`, `plugin_ticket.rs`). It checks the ACL group of the wanted profile with rpcd, asks for the password when it was not entered within 120 s and for a confirmation when the manifest wants one, and signs a ticket that is valid for 30 s. The key is read from the plugin's file for every ticket.
- **The gateway carries** (`plugin_ws.rs`). It has neither the key nor a way to it: `/var/run/luci-rs-broker-keys` is not mounted into its jail. It lets only the frames through that a browser may send, writes control messages anew so that no key occurs twice, and ends the connection when the web session is gone.
- **The daemon checks for itself**, with the signature of the broker.
- **The shell asks the operator** (`openPluginPage` in `shell.js`). The password goes from the shell to the broker, not through the page of the plugin.
- **The end of a web session** is told to the daemon by the broker with a signed notice, whatever ended it: sign-out, revocation, a changed password, expiry. Only the plugins that the session got a ticket for are told.
- `/ws/app/<id>` belongs to a loaded plugin with `ws_socket`; every other id goes the way to `ttyd` as before (3.4).

---

## 4. On-the-Fly Compatibility, `.lmo` i18n, and Built-in Native Modules

- **Dynamic Discovery (`SIGHUP` reloadable):** Reads `/usr/share/luci/menu.d/*.json`, `/usr/share/rpcd/acl.d/*.json`, `/usr/lib/lua/luci/i18n/*.lmo`, `/www/luci-static/resources/view/status/include/*.js`, and `/usr/share/luci-rs/apps/*.json`.
- **Language selection and host name.** Without a session the broker tells only the committed `luci.main.lang` option, read through ubus, and the host name. The log-in page shows both, as in stock LuCI: who can open it learns the name of the device. The public, uncached `GET /api/ui/language` and authenticated `/api/bootstrap` both use `luci-rs-lmo` to resolve that preference. An empty, automatic or malformed setting selects by `Accept-Language`, including English quality weights. All requests of the same moment share one broker request, and its answer serves for a second: the endpoint is open to everybody and must not take the places of the session commands. `/api/ui/language` waits 250 ms for it and bootstrap 3 s. A setting that could not be read in time is `null` and not `auto`; the gateway then uses the last one it knows. A missing explicitly selected language uses English. Codes are lowercased and underscores become hyphens.
- **Catalogs.** The gateway checks the modification times of `/usr/lib/lua/luci/i18n` and `/usr/share/luci-rs/i18n` at login and language selection. Only the packs in the first, which is LuCI's, make a language available. A change refreshes the installed languages and clears the parsed and serialized caches. For an installed language, `/usr/share/luci-rs/i18n/luci-rs.<lang>.lmo` fills gaps in the LuCI map. LuCI wins on duplicate keys, including the plural rule.
- **Login and apply.** The English form works immediately. A background language request followed by `/api/i18n/<lang>?part=shell` has a shared 300 ms deadline. This part leaves out the texts of the LuCI pages, which are most of the merged map. Bootstrap supplies the shell and frames with the merged map. After a successful apply that included the language option, the shell asks for the language again, up to three times while the setting is unknown or still the old one, and reloads the same route if the language changed. If the operator has opened another page meanwhile, a notice asks for the reload instead, because that page may hold input. With rollback enabled, this happens only after confirmation.
- **Runtime and search.** The shell and page frames load the same content-tagged `frontend/common/i18n.js` before their controllers. It implements LuCI's canonical hash, indexed plural keys, a bounded expression parser and placeholder formatting. Each document sets its own language. Route keys, icons, stored section IDs and `menu.get` stay independent of display text. Search matches both languages and returns the visible labels for highlighting. See [Translating luci-rs](TRANSLATING.md) for catalog maintenance and testing.
- **Built-in Native Replacements (`replaces`) for the 2 Non-JS Legacy Packages:**
  - `builtin-commands` (`replaces: admin/system/commands/dashboard`) · replaces `commands.ut` / `commands.uc`; broker fetches `luci.@command[section_id]` from UCI and executes with confirmation in the shell (`HTTP 428`).
  - `builtin-openvpn` (`replaces: admin/vpn/openvpn`) — replaces OpenWrt 25.12's only Lua CBI app (`luci-app-openvpn`), supporting instance management, `rc:init`, `openvpn_recipes`, and `.ovpn` uploads without Lua or `luci-compat`.
- **Notices in place of a page.** `builtin-uhttpd-notice` and `builtin-ttyd-notice` stand in for the pages of `luci-app-uhttpd` and `luci-app-ttyd`. The one for ttyd says why that terminal is not secure and names [`luci-rs-terminal`](https://github.com/woffko/luci-rs-terminal); its settings stay one click away, so that the service can be switched off. A plugin that names the page in `replaces` takes the entry out of the menu (`MenuIndex::supersede`), and links to it open the plugin. The notice and the way to the ttyd settings go with the entry; the `ttyd` service itself is not touched.

---

## 5. Theming & `luci.main.accent` Compatibility (`luci-color-patch`)

The optional [`luci-color-patch`](https://github.com/woffko/luci-color-theme-patch) package lets stock LuCI use the same accent.

The visual layer is organized along two orthogonal axes plus optional cluster context:

1. **Mode & Surface:** `auto` / `light` / `dark` combined with one of 15 palettes (`Surface` in the policy crate, blocks in `themes/tokens.css`). Ten follow the mode (`neutral`, `graphite`, `sand`, `nord`, `gruvbox`, `solarized`, `everforest`, `rose-pine`, `atom-one`, `contrast`), `catppuccin-latte` is always light, and `tokyo-night`, `catppuccin-mocha`, `dracula` and `midnight` are always dark.
2. **Color Accent (`luci.main.accent`):**
   - One color for stock LuCI and `luci-rs`: the 48 names of the "Interface Color" field that [`luci-color-patch`](https://github.com/woffko/luci-color-theme-patch) adds to System > System. The theme panel offers all of them and any `#RRGGBB` value.
   - Stock LuCI knows names only. For a value, `luci-rs` stores the nearest name in `luci.main.accent` and the value in `luci-rs.ui.accent`. The value counts as long as that name stands; another name was chosen later, on the System page, and counts instead. The shell reads the theme again after every apply.
   - A change of the theme is stored in both configs or in neither. It is refused while the session has other staged changes of them, which the commit would store unseen, and while an apply waits for its confirmation.
   - The accent may be any colour, so a rule does not use it as it is where text is involved: `--accent-text` is the accent as text, `--accent-fill` with `--on-accent` a button, `--accent-bar` a bar below the text of the page, `--sidebar-accent` a mark in the menu. `themes/tokens.css` derives them with relative colours; a browser without these gets a simple mix. An accent that can be read keeps its shade.
   - Text has a contrast of at least 4.5 on every surface with every accent, and of 7 on `contrast`. `frontend/tests/theme-contrast.test.js` computes it from the style sheets, also for a new surface, accent or rule.
   - Corners have three sizes, tokens in `themes/tokens.css`: `--radius-xs` (4 px) for labels and chips, `--radius-sm` (6 px) for buttons, fields, tabs and entries of a menu, `--radius-md` (8 px) for cards, dialogs and messages. There are no pills: applications use buttons as cards with a whole paragraph. `luci-rs-compat.css` brings the corners that some applications set themselves to these sizes, and `frontend/tests/theme-corners.test.js` checks both style sheets.
3. **Cluster role.** The broker reads `role` from `ubus call ha-cluster status`.
   Install `luci-app-ha-cluster` from [the woffko feed](https://github.com/woffko/openwrt-ha-feed) or
   [upstream](https://github.com/pgaufillet/openwrt-ha-feed). The version badge shows `master`, `backup` or
   `maintenance` even if role colors are off. With `luci-rs.ui.ha_role_accent`
   on, BACKUP is orange and FAULT appears as `maintenance` in red.
   MIXED and UNKNOWN have no badge.
4. **Menu layout (`luci-rs.ui.menu`):** `sidebar` (the default: a rail at the side, an off-canvas drawer on narrow screens) or `classic` (a bar across the top whose sections open drop-down lists, as in the stock LuCI themes; on narrow screens the bar wraps and a list is a panel below it). The choice is made in the Themes panel and stored with the other theme options. Which sections of the side menu are folded is kept in the browser (`localStorage` key `luci-rs.nav.collapsed`), never on the device.
5. **Live Sync & Anti-Injection:** Every accent is validated server-side against the preset allowlist or `^#[0-9a-fA-F]{6}$`, then synced live into the active sandbox iframe via `theme.sync`.
6. **Tables of LuCI pages (`luci-rs-compat.css`, with two marks set by the shim):** a table of nine or more columns is set tighter; the filter row of a table section takes the widths of its columns; the shim marks a cell that holds a long unbreakable value (`data-luci-rs-long`: an IPv6 address, a path) so that only such a cell may break a value. Up to 720 px a table is a list of records, one line per field with the column name to the left, and the filter row shows only while a filter is set; a table of two columns without column names stays a table; a DHCP lease list shows a lease in two lines, in every language: the shim finds the columns by their names in the loaded catalog and marks the cells (`data-luci-rs-lease`); a line that LuCI keeps whole (`nowrap`) may wrap. The boxes of the Dashboard's Network card take the width of their longest line.

---

## 6. Workspace Layout

```text
luci-rs/
├── Cargo.toml                      # Workspace (edition 2021, MSRV 1.89, panic="unwind", opt-level="z", LTO)
├── .cargo/config.toml              # Cross-compilation musl linkers
├── .github/
│   ├── workflows/ci.yml            # fmt, clippy, tests, the features of the package, oldest Rust, JS/sh checks, musl cross-checks
│   └── scripts/                    # Search for unsafe code and 64-bit atomics, and its test
├── crates/
│   ├── luci-rs-ubus/               # Pure-Rust native ubus/blobmsg codec & async Unix client
│   ├── luci-rs-lmo/                # Pure-Rust .lmo reader, Plural-Forms evaluator, Accept-Language
│   ├── luci-rs-policy/             # menu.d & acl.d parsers, Capability Firewall, CSP, accent model
│   ├── luci-rs-broker/             # Privileged broker (root:root): SO_PEERCRED, sessions, ubus, fs_safe
│   ├── luci-rs-plugin-sdk/         # Declarative JSON & Unix-socket native plugin SDK (`replaces`)
│   ├── luci-rs-gateway/            # Unprivileged gateway (#![forbid(unsafe_code)]): TLS/H2/WS/Shell/Shim
│   └── luci-rs-bin/                # The installed executable: starts one of the two, by its name
├── frontend/
│   ├── common/                     # Translation runtime of the shell and pages (i18n.js)
│   ├── shell/                      # shell (index.html, shell.css, shell.js)
│   ├── sandbox/                    # Zero-eval Bootstrap Shim (shim.js), navigation stub (nav.js)
│   ├── themes/                     # Design tokens (tokens.css) + LuCI compat theme (luci-rs-compat.css)
│   └── tests/                      # Tests of the scripts, with and without a browser (see its README.md)
├── examples/plugins/               # Example declarative manifests (avahi.json, wol.json)
├── tools/i18n/                     # Extracts, merges and checks the translations
├── openwrt/luci-rs/
│   ├── Makefile                    # OpenWrt 25.12 apk recipe
│   ├── files/                      # Init scripts, default configuration, capabilities, ACL file, ACME hotplug script
│   ├── po/                         # Translations of the shell
│   └── tests/                      # Tests of the init and hotplug scripts
├── docker/                         # Unprivileged OpenWrt 25.12 container lab
└── docs/                           # This file, COMPATIBILITY_MATRIX, INSTALL, PLUGINS, SECURITY, TRANSLATING, screenshots
```

### Size of the Binaries

The scripts and style sheets of `frontend/` are part of the executable. `crates/luci-rs-gateway/build.rs` leaves out their comments, indentation and empty lines, about a quarter of them, so lines and columns that a browser reports are not those of the sources. `frontend/tests/assets.test.js` compares the syntax trees of both. They are not compressed: SquashFS and `apk` do that better for the whole file than `gzip` for each part.

The [README](../README.md#architecture-overview) has the sizes of the package. It links the executable dynamically against the musl of the device; the container lab builds a static one, which is a little larger.
