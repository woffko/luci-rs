# Independent External Security & Code Audit Brief — Round 2

## 1. Objective

Perform an adversarial, independent **Round 2** code, security, packaging, and UI/UX audit of **`luci-rs`** on branch `main` after merging `audit-fixes-20261226` and applying the full Round 2 hardening, ACME TLS integration, native Web Server settings page, and CSS/layout fix pack.

Write the complete audit report to:
`docs/AUDIT_REPORT_ROUND2.md`

Every finding must cite exact `file:line`, concrete reproduction/exploit mechanics, real severity (`Critical` / `High` / `Medium` / `Low` / `Info`), and a minimal concrete fix. Do not invent speculative findings; verify every claim directly against the source files and test suite.

---

## 2. Scope & Changes Since Round 1 (`ff0e100..HEAD`)

### 2.1. Trusted App Shell & Sandbox Isolation
- **`frontend/shell/shell.js`**:
  - Per-mount `<iframe>` DOM node replacement (`replaceSandboxFrame`), receipt-time `boundNonce` / `boundWindow` capture, and gating `theme.sync` on `sandbox.ready` (remediation of Round 2 CRIT-01 cross-app nonce leakage).
  - Bounded confirmation queue (`MAX_CONFIRM_QUEUE = 16`), automatic cancellation on `unmountSandbox()` / `showLogin()`, per-call reason listing in batched confirmation modals, and `401` handling inside batch retry loops.
  - Client-side `rpc.batch` chunking (`RPC_BATCH_CHUNK = 32`) for large batches (e.g., `luci-app-acl` across 25+ installed packages).
  - New built-in native views:
    - **`Services -> Web Server (luci-rs)`** (`admin/services/luci-rs`): Port 443 takeover/coexistence, OpenWrt ACME TLS certificate discovery & one-click atomic installation, listener/security policy/allowed-host/ttyd-upstream config, and active sessions management.
    - **`Services -> uHTTPd`** (`admin/services/uhttpd`): Native notice explaining `uHTTPd` applies only to legacy LuCI, with a redirect to `admin/services/luci-rs` and optional coexistence escape hatch.
- **`frontend/sandbox/shim.js`**:
  - Same-origin/relative URL check in `isInterceptedUrl()`, Fetch-spec `"GET"` default in `window.fetch`, binary zero-decode optimization for `blob`/`arraybuffer` XHR responses, `document` responseType, `abort` and `loadend` events.

### 2.2. Privileged Broker & Capability Firewall
- **`crates/luci-rs-broker/src/acme.rs` & `server.rs`**:
  - Discovery of OpenWrt ACME certificates (`/etc/config/acme`, `/etc/acme/<domain>{,_ecc}/`, `/etc/ssl/acme/`), canonical containment under ACME roots, PEM validation, atomic `O_CREAT|O_EXCL|O_NOFOLLOW` installation into `/etc/luci-rs/{cert,key}.pem` (`root:luci-rs`, `0644`/`0640`), broker-held confirmation (`GetTlsStatus`, `ApplyTlsCert`), and `SetServerConfig`.
- **`crates/luci-rs-broker/src/fs_safe.rs` & `server.rs`**:
  - Intermediate parent-directory symlink canonicalization (`resolve_parent_realpath`) across `CgiExec`, `AuthorizeDownload`, `ReadDownloadChunk`, `UploadBegin`, and TOCTOU re-check in `UploadFinish`.
  - Offloading blocking filesystem/archive operations (`commit_staged_file`, `inspect_backup_tar_gz`, `read_regular_chunk_locked`, upload chunk writes, `SIGHUP` reloads) onto `tokio::task::spawn_blocking`.
  - `CgiExec` space rejection (`b <= 0x20`), `NotFound -> 404` mapping, binary `stdout` omission when `stdout_b64` is emitted, and `/proc` zero-`st_size` chunk reading.
  - `file.exec` `params.env` allowlist (`validate_file_exec_env`), gated executable probing (`may_probe_file_exec`), rejection of `/` in bare names, and forwarding resolved executable path to `ubus.call`.
  - RAII `RateLimitGuard` drop guard for `RateLimiter::inflight`.
  - Quote-aware template lexer (`split_command_words`, `unsupported_template_syntax`) in `cmdline.rs`.
  - PID-change verification on async `procd restart` and coexistence `:443` guard in `cutover.rs`.
- **`crates/luci-rs-broker/src/main.rs`**:
  - Loading built-in native modules (`register_builtin_native_modules`) and `PluginRegistry::apply_to_menu` in the broker on startup and `SIGHUP`.
- **`crates/luci-rs-policy/src/firewall.rs` & `menu.rs`**:
  - Read-only `base_groups_allow`, excluding `luci-mod-system`/`luci-mod-network` from `with_status_includes`, expanded `CONFIRM_FILES`/`CONFIRM_TREES` (`/etc/profile.d`, `/etc/rc.d`, `/etc/apk/repositories*`, `/etc/luci-rs`).
  - Field-wise `depends` merging and `Bool(false)` UCI predicate evaluation in `menu.rs`.

### 2.3. Unprivileged Gateway
- **`crates/luci-rs-gateway/src/serve.rs`**: Per-IP connection cap, `ActivityIo` + `ActivityService` stalled-body and idle HTTP/2 watchdog, immediate retry on client-aborted `accept()` errors.
- **`crates/luci-rs-gateway/src/security.rs`, `routes.rs`, `tls.rs`, `ws_proxy.rs`**:
  - Request-aware `sandbox_csp_for_request` (`luci-app-ttyd` same-host port, `luci-mod-status-index` conditional `downloads.openwrt.org` for `11_upgrades.js`).
  - Same-origin + CSRF enforcement on `POST /api/auth/logout`, `/api/auth/sessions/revoke`, `/api/auth/verify`, `/api/app/{app_id}/inspect-backup`, `/api/server/tls`, `/api/server/config`.
  - Per-session ACL filtering in `GET /api/search`, chunked framing for `/proc`/`/sys` downloads, Apple `<= 825`-day self-signed cert span (824 days), WebSocket connect/idle timeouts and periodic session-revocation teardown.

### 2.4. OpenWrt Packaging & Init Hardening
- **`openwrt/luci-rs/files/luci-rs.init`**: POSIX positional argument construction (`set -f; set --`) eliminating `$CERT_NAMES` injection/globbing, `chown root:luci-rs` + `0640` key permissions, directory-level `ujail` mount for `SIGHUP` cert reload, fail-closed `listen_addr` validation, `sighup` and `regen_cert` extra commands, full `stop; start` on `reload_service`.
- **`openwrt/luci-rs/files/luci-rs.acme-hotplug`**: Automatic `/etc/hotplug.d/acme/99-luci-rs` sync hook on `issued|renewed`.
- **`openwrt/luci-rs/Makefile`**: `PKG_RELEASE:=4`, MIPS `+px5g-mbedtls` dependency, non-destructive `postinst` preserving disabled services on upgrade.

### 2.5. Theme, Dropdowns, Form Inputs & Button Layout (`frontend/themes/luci-rs-compat.css`, `frontend/shell/shell.css`)
- Complete `ui.Dropdown` / `ui.Combobox` / `ui.ComboButton` parity with OpenWrt `ui.js`: horizontal flex bar with compact inline chips for `multiple` dropdowns, hidden `> ul > li > form` when closed + `pointer-events: none` on checkboxes (eliminating CSP-blocked inline `onclick="event.preventDefault()"` checkbox/selection desync and closed-box click refusal), strict `[display]` visibility (fixing optional single-selects stacking placeholder `unspecified` above selected value), `[multiple][empty] > .more` placeholder display, removal of hardcoded `top:` conflicting with upward `ul.style.bottom`, `transition: max-height` for `transitionend` focus, `.focus` class selector (replacing broken `[focus]`), inline `.hide-close` & single-row `-- custom --` create input, right-aligned ComboButton menus, and `overflow-x: auto` restricted to non-dropdown sections so popups are never clipped.
- `ui.DynamicList` flush `32px` right-anchored `::after` hit-box matching `ui.js`'s `rect.right - ev.clientX <= afterWidth` removal math, corrected `.dragging` / `.drag-over` classes, aligned `+` button, uniform `36px` inputs/selects/`.control-group` password reveal buttons, `ui.RangeSlider`, `.cbi-select`, `select[multiple]`, empty radio/checkbox `<label>` gap fix, wrapped `.cbi-tooltip.error` / `.warning`, and `.lrs-field` focus states.
- Fixes for `.td .cbi-dropdown.btn` cascade/height collisions (Diagnostics, AP Controller), `.pager` flex-grow buttons (Software), untitled `.cbi-value` / `form.SectionValue` grid collapse (Backup/Flash, DHCP), `.td` mid-word IP/MAC breaks & wide `nftables` overflow, button color/hover specificity, `.control-group` / `.diag-action` alignment, and neutral info alert styling under red HA accent.

---

## 3. Specific Questions for the Round 2 Auditor

1. **Can any sandboxed app still escape its `app_id`, steal another mount's `channelNonce`, or abuse `nav.push` / `confirmQueue`?**
2. **Are there any remaining symlink, TOCTOU, path-canonicalization, or privilege-escalation vectors in `acme.rs`, `fs_safe.rs`, `server.rs`, `luci-rs.init`, or `luci-rs.acme-hotplug`?**
3. **Can `SetServerConfig`, `ApplyTlsCert`, or `SetServerMode` be abused for UCI injection, flag injection, arbitrary file overwrite, or lockout?**
4. **Does `serve.rs` still allow unauthenticated slowloris / HTTP/2 / per-IP / broker-semaphore starvation?**
5. **Are there any functional regressions in stock OpenWrt 25.12 LuCI views (forms, tabs, uploads, downloads, `ttyd`, `acl`, `nftables`, `uhttpd`, `acme`, `overview`) or CSS regressions?**

---

## 4. Verification Baseline to Run

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
node --check frontend/shell/shell.js frontend/sandbox/shim.js
sh -n openwrt/luci-rs/files/luci-rs.init openwrt/luci-rs/files/luci-rs-broker.init openwrt/luci-rs/files/luci-rs.acme-hotplug openwrt/luci-rs/files/luci-rs.uci-defaults
```
