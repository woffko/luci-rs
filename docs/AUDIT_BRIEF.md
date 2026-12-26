# External Security & Architecture Audit Brief — `luci-rs`

> **Audience:** Independent external auditor (Security / Systems Rust / Browser Security / OpenWrt 25.12)  
> **Target Repository:** `luci-rs` (all commits up to current `HEAD`)  
> **Required Report Output File:** **`docs/AUDIT_REPORT.md`**  
> **Audit Posture:** Zero-trust / Adversarial Review — **do not take any claim in `docs/ARCHITECTURE.md` or inline comments on faith.** Verify every security boundary, protocol invariant, and OpenWrt packaging detail directly against the source code and executable tests.

---

## 1. Project Context & Threat Model

`luci-rs` is a privilege-separated Rust WebUI gateway, `ubus` broker, and browser sandbox runtime for **OpenWrt 25.12+ (`apk`)**, intended to replace `uhttpd`, `uhttpd-mod-ubus`, `cgi-io`, and stock LuCI themes while running unmodified `luci-app-*` packages across 5 router architecture families (`aarch64`, `x86_64`, `arm`, `mips`/`mipsel`, `riscv64`).

### Trust Boundaries Under Review

1. **Untrusted JS inside per-app sandbox** (`<iframe sandbox="allow-scripts allow-forms allow-downloads">` without `allow-same-origin`, covering 31+ real LuCI apps with `innerHTML`) → **Trusted App Shell** (`postMessage` + 256-bit `channelNonce` + out-of-iframe confirmation).
2. **LAN / Management Network (HTTP/HTTPS/WSS)** → **Unprivileged `luci-rs` gateway** (`user=luci-rs:luci-rs`, `procd` `ujail`, `CAP_NET_BIND_SERVICE`, `#![forbid(unsafe_code)]`, **no `/usr/share/acl.d/` and no `/var/run/ubus` mount**).
3. **`luci-rs` gateway** → **Privileged `luci-rs-broker`** (`user=root:root`, `/var/run/luci-rs-broker/broker.sock` in `0750 root:luci-rs`, `SO_PEERCRED`, broker-owned `cookie <-> rpcd_sid` table, Per-App Capability Firewall `OperatorACL ∩ AppPolicy`).
4. **`luci-rs-broker`** → **`ubusd` / `rpcd` / Router Filesystem / Subprocesses** (binary `blobmsg`, `O_NOFOLLOW`, `0700 root:root` staging, `run_bounded_command`).
5. **`luci-rs` gateway** → **Local `ttyd`** (`/ws/app/ttyd`) and **External Unix-socket Plugins** (`/var/run/luci-rs-plugins/*`).

---

## 2. In-Scope Inventory

- **Docs & CI:** `README.md`, `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY_MATRIX.md`, `Cargo.toml`, `.cargo/config.toml`, `.github/workflows/ci.yml`
- **Rust Crates:**
  - `crates/luci-rs-ubus/src/{lib,blob,client}.rs` — native `ubus`/`blobmsg` codec & async Unix socket client
  - `crates/luci-rs-lmo/src/{lib,plural,negotiate}.rs` — binary `.lmo` reader, `Plural-Forms` evaluator, `Accept-Language` negotiator
  - `crates/luci-rs-policy/src/{lib,accent,acl,menu,firewall}.rs`, `tests/corpus_check.rs` — `menu.d`/`acl.d` parsers, Capability Firewall, CSP profiles, `luci.main.accent` model
  - `crates/luci-rs-broker/src/{lib,main,peercred,protocol,session,fs_safe,ubus_bridge,server}.rs` — privileged broker (all `unsafe` code is intended to live solely in `peercred.rs`)
  - `crates/luci-rs-plugin-sdk/src/lib.rs` — declarative JSON & Unix-socket native plugin SDK
  - `crates/luci-rs-gateway/src/{lib,main,config,broker_client,security,js_wrap,tls,ws_proxy,assets,routes}.rs`, `tests/gateway_e2e.rs` — HTTPS/H2/WS gateway, JS wrapper, download tickets, streaming uploads
- **Embedded Frontend (`include_str!`):**
  - `frontend/shell/{index.html,shell.css,shell.js}`
  - `frontend/sandbox/shim.js`
  - `frontend/themes/{tokens.css,luci-rs-compat.css}`
- **Packaging, Examples & Container Lab:**
  - `openwrt/luci-rs/Makefile`, `openwrt/luci-rs/files/{luci-rs.config,luci-rs.init,luci-rs-broker.init,luci-rs.capabilities,luci-rs.uci-defaults,luci-rs.keep}`
  - `examples/plugins/{avahi.json,wol.json}`
  - `docker/{Dockerfile.openwrt-25.12,docker-compose.yml,entrypoint.sh,README.md}`

---

## 3. Mandatory Audit Areas (A1–A10)

Actively attempt to break each area and document concrete findings, edge cases, race conditions, DoS vectors, and OpenWrt 25.12 incompatibilities:

### A1. Privilege Separation, `SO_PEERCRED`, `ujail`, and FFI
- Audit every `unsafe` block in `crates/luci-rs-broker/src/peercred.rs` for cross-architecture correctness (`x86_64`, `aarch64`, `armv7`, `mips`/`mipsel` big/little endian, unsigned `c_char`, `ucred` layout, `kill(-pgid, SIGKILL)` guards against `pgid <= 0`).
- Audit `openwrt/luci-rs/files/luci-rs.init` and `luci-rs-broker.init`:
  - Confirm `luci-rs-broker` runs strictly as `root:root` and never creates files owned by group `luci-rs`.
  - Check `procd_add_jail` bind mounts and `SIGHUP` TLS cert reload behavior when `acme.sh` rotates symlinks or atomically replaces `/etc/uhttpd.{crt,key}`.
  - Verify `luci-rs` truly cannot reach `/var/run/ubus/ubus.sock`.
  - Evaluate blast radius if `luci-rs` itself is compromised (what can a compromised gateway do via `broker.sock` without a valid user session vs with an active user session?).

### A2. Binary `ubus` / `blobmsg` Wire Codec (`crates/luci-rs-ubus`)
- Verify binary compatibility with real OpenWrt `ubusd` on both little-endian and big-endian (`mips`) targets: `ubus_msghdr`, `blob_attr`, `blobmsg_hdr`, `pad4`, byte order of `u16`/`u32`/`u64`/`f64`, tables, arrays, and booleans.
- Test malformed/hostile inputs: integer overflows, `MAX_DEPTH`, `MAX_MSG_LEN`, embedded NULs, `seq` mismatch, infinite frame loops, and `Phase::Lookup` vs `Phase::Invoke` during `rpcd` restarts.

### A3. Authentication, Sessions, CSRF, and Rate Limiting
- Confirm `rpcd_sid` and raw `cookie` can never leak to the browser, API JSON responses, error strings, or logs.
- Audit the fail-closed decoy probe in `rpcd_login` against edge cases (passwordless `rpcd`, transient socket errors).
- Audit `RateLimiter`: concurrent bursts, `X-Forwarded-For` trust (verify it is NOT trusted), IPv6 `/64` bucketing, `MAX_TRACKED_IPS` exhaustion, and legitimate user lockout DoS.
- Audit CSRF and `Origin`/`Sec-Fetch-Site` enforcement on **every** state-changing route (`POST /api/auth/logout`, `/api/app/*`, `/api/theme`, `/api/native/commands/run`, `/api/plugins/*/action`, `/api/auth/sessions/revoke`).
- Critically assess `shell_confirmed: bool`: can an attacker or compromised gateway/client send `shell_confirmed: true` directly without an out-of-iframe confirmation? Should broker enforce a server-issued confirmation challenge / password re-auth token instead of a plain boolean?

### A4. Per-App Capability Firewall (`crates/luci-rs-policy`, `ubus_bridge.rs`, `server.rs`)
- Audit `extract_rpc_checks`, `group_allows`, `glob_match`, and `canonical_clean_path`:
  - Can `file.exec` ACLs be bypassed via dangerous arguments to an allowed binary or via symlinks?
  - Can `app_id` be spoofed across contexts (e.g., invoking `/api/app/luci-rs-shell/rpc` or `/api/app/luci-app-filemanager/rpc`)?
  - Are `MinimalBaseRead` or `app_compat_overlay` overly broad or leaky?
  - Audit config-less `uci.{apply,commit,revert}` and intersected `session.access`.
  - Verify `Enforcing` vs `Learning` vs `AdminUnrestricted` transitions and edge cases.

### A5. Browser Sandbox, CSP, `postMessage`, Zero-Eval `js_wrap`, and XSS
- Audit `js_wrap.rs`: can block comments `/* 'require x'; */`, multi-line template literals `` ` 'require x'; ` ``, or crafted `module_id` values break or inject into `__luci_rs_define`?
- Audit `frontend/sandbox/shim.js` and `frontend/shell/shell.js`:
  - `event.source` and `channelNonce` checks; risks of `postMessage(..., "*")` for `null`-origin iframes.
  - DOM XSS, prototype pollution (`__proto__`), or unsafe attribute rendering across `openDeclarativePlugin`, `openNativeOpenVpn`, `openNativeCommands`, `cmdk`, and `navTree`.
  - Compatibility of `SandboxedXHR`, `fetch`, `FormData`, `localStorage`, `document.cookie`, and `L.require` with real OpenWrt 25.12 apps (`form.js`, `ui.js`, `network.js`, `firewall.js`, `kea`, `tcpdump`, `filemanager`, `adblock`, `ttyd`).
- Audit CSP headers in `security.rs` (Shell and every `CspProfile`).

### A6. File Operations, `cgi-{upload,download,exec,backup}`, and `RunConfiguredCommand`
- **Pay special attention to `handle_run_configured_command`** (`crates/luci-rs-broker/src/server.rs`):
  - `extra_args` is concatenated into `/bin/sh -c` when UCI `param='1'`. Assess shell metacharacter injection risk and recommend safe argument passing or argv-level execution.
- Audit `UploadBegin` / `UploadChunk` / `UploadFinish` / `UploadAbort`:
  - Orphaned staging files on abrupt HTTP disconnect before `UploadAbort` (TTL pruning vs immediate Drop);
  - Symlink/TOCTOU races in `commit_staged_file` (especially across filesystems or into non-root directories);
  - Multipart field ordering assumptions (`filename` before `filedata`) in `api_app_upload`.
- Audit `DownloadTicketStore` + `AuthorizeDownload` + `ReadDownloadChunk`: TOCTOU, ticket replay/hijacking, `Content-Disposition` header injection.
- Audit `inspect_backup_tar_gz`: gzip bombs, trailing garbage bombs, tar-slip, hardlinks, sparse entries, and PAX extended headers.

### A7. HTTP, TLS, `Host` Validation, and WebSocket Proxy (`crates/luci-rs-gateway`)
- Audit `Host` validation and `:80 -> :443` redirector for open redirects, IPv6 literals, non-standard ports, and `//evil.com` paths.
- Audit `/ws/app/{app_id}` (`ws_proxy.rs`): CSWSH protection, `Origin` requirement, long-lived WS connections holding `MAX_CONCURRENT_TLS_CONNS` permits (connection-slot DoS), cleanup on half-close, and `Sec-WebSocket-Protocol` validation.
- Audit HTTP DoS posture: missing header/body read timeouts (Slowloris), request body size caps on JSON endpoints, panic isolation in spawned tasks.
- Audit TLS setup (`tls.rs`): `tls-ring` vs `tls-rustcrypto` (`0.1.0-pre.0` pre-release maturity/security for MIPS!), error handling on cert reload.

### A8. `.lmo` Localization, `luci.main.accent` Theming, and Native Plugin SDK
- `crates/luci-rs-lmo`: bounds checking in `LmoArchive::parse`, recursion depth and arithmetic edge cases (`div`/`rem` by zero, `i64::MIN / -1` overflow!) in `plural.rs`.
- `crates/luci-rs-policy/src/accent.rs`: CSS injection resistance, WCAG contrast computation, malformed UCI inputs.
- `crates/luci-rs-plugin-sdk` + `api_plugin_action`:
  - Symlink escape under `/var/run/luci-rs-plugins/` when connecting to `socket_path`;
  - Authorization check in `api_plugin_action` (does checking only `uci:luci:read` fail to enforce `manifest.required_acl`?);
  - Socket permission interaction inside `ujail`.

### A9. OpenWrt 25.12 Packaging (`openwrt/luci-rs/*`) and Docker Lab (`docker/*`)
- Audit `openwrt/luci-rs/Makefile` against real OpenWrt 25.12 `rust-package.mk` and `apk` behavior:
  - Verify `Build/Compile` with workspace `--manifest-path` and `PKG_INSTALL_DIR` when building two binaries (`luci-rs-broker` and `luci-rs`).
  - Check boot race between `START=49` (`luci-rs-broker`) and `START=50` (`luci-rs`) before `broker.sock` is ready.
  - Check `USERID:=luci-rs:luci-rs`, BusyBox `ash` compatibility, and Docker lab security (no `--privileged`).

### A10. Code Quality, Concurrency, Dependencies, and Supply Chain
- Confirm absence of `.unwrap()` / `.expect()` / `panic!()` / `todo!()` in production paths.
- Check for lock contention or deadlocks (especially holding `std::sync::RwLock` guards across `.await` points).
- Review dependency tree (`Cargo.toml`, pre-release crates, binary size impact on 16 MB flash routers, `cargo audit` if available).

---

## 4. Reproducible Verification Commands

Run from the repository root:

```bash
# 1. Formatting, strict Clippy, and all unit + integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Verify unsafe is strictly confined to peercred.rs
grep -rnE '\bunsafe\s*(\{|fn|impl|trait|extern)' crates/ --include="*.rs"

# 3. Validate frontend JS and OpenWrt/Docker POSIX shell scripts
node --check frontend/shell/shell.js
node --check frontend/sandbox/shim.js
sh -n docker/entrypoint.sh
sh -n openwrt/luci-rs/files/luci-rs.init
sh -n openwrt/luci-rs/files/luci-rs-broker.init
sh -n openwrt/luci-rs/files/luci-rs.uci-defaults

# 4. Cross-check musl targets (when installed via rustup)
cargo check --workspace --target x86_64-unknown-linux-musl
cargo check -p luci-rs-gateway --no-default-features --features tls-rustcrypto --target aarch64-unknown-linux-musl
cargo check -p luci-rs-gateway --no-default-features --features tls-rustcrypto --target riscv64gc-unknown-linux-musl

# 5. Optional real OpenWrt 25.12 corpus & V8 zero-eval execution tests
# LUCI_RS_CORPUS_DIRS=/path/to/openwrt-luci:/path/to/custom-feeds cargo test -p luci-rs-policy --test corpus_check -- --nocapture
# LUCI_RS_JS_CORPUS_DIRS=/path/to/openwrt-luci:/path/to/custom-feeds cargo test -p luci-rs-gateway --test gateway_e2e wraps_real_openwrt_js_corpus -- --nocapture
# LUCI_RS_LUCI_BASE_DIR=/path/to/openwrt-luci/modules/luci-base/htdocs/luci-static/resources cargo test -p luci-rs-gateway --test gateway_e2e executes_real_luci_base_under_v8_no_eval -- --nocapture
```

---

## 5. Required Report Format (`docs/AUDIT_REPORT.md`)

**Write the complete audit report in English to `docs/AUDIT_REPORT.md`** using the following structure:

1. **Executive Summary & Verdict:**
   - Overall verdict: **`GO`** / **`CONDITIONAL GO (fix blockers first)`** / **`NO-GO`**.
   - Summary table of finding counts by severity (`Critical`, `High`, `Medium`, `Low`, `Info`) and by area (`A1`–`A10`).
   - Exact list of commands executed by the auditor and their outcomes.
2. **Detailed Findings (required template for EVERY finding):**
   - **ID & Title:** e.g. `[HIGH-01] Shell metacharacter injection in RunConfiguredCommand when param='1'`
   - **Area:** `A1`–`A10`
   - **Location:** exact file path and line numbers (`crates/.../src/foo.rs:123-145`)
   - **Root Cause:** concise technical explanation
   - **Exploit Scenario / PoC:** concrete request, payload, or sequence of steps
   - **Recommended Fix:** concrete secure patch or architectural change
3. **Verified Controls:**
   - Security guarantees that were inspected and confirmed solid, with exact file/line references.
4. **Prioritized Remediation Roadmap:**
   - `P0` — Blockers before first deployment on a real router
   - `P1` — Required before v0.1.0 / feed publication
   - `P2` — Defense-in-depth improvements and hardening
