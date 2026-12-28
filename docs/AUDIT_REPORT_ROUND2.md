# luci-rs audit, round 2

- **Audited commit:** `a776d13` (`main`), 2026-12-27.
- **Task:** `docs/AUDIT_ROUND2_BRIEF.md`: an adversarial review of the code, the
  security model, the packaging and the user interface, with the five questions
  of the brief, plus a second pass over every Round 1 finding.
- **Fix branch:** `audit-round2-fixes-20261227` (on top of `a776d13`, not
  pushed). Section 7 lists its commits and what each one fixes.
- **Outcome in one paragraph:** 58 findings: two High (root file damage
  through a `..` in the TLS paths; memory exhaustion without a login over
  HTTP/2), 18 Medium, 34 Low and 4 Info. Both High and 14 of the 18 Medium
  findings are fixed in the branch; the other four Medium ones are narrowed.
  Of the Low and Info findings 28 are fixed, 5 partly and 5 are open
  (section 8). No way was found for a sandboxed page to act as another app
  or to approve its own confirmation.

## 1. Method and limits

1. Five independent source reviews of `a776d13`, one per area of the brief
   (shell and sandbox; ACME, TLS and server settings in the broker; file,
   exec and policy code in the broker; gateway; packaging), and a sixth pass
   that re-checked every Round 1 finding. Each reported item was then checked
   against the source again before it entered this report; items that did not
   hold were dropped.
2. A lab: OpenWrt 25.12.7 x86-64 in QEMU with stock LuCI and luci-rs side by
   side and the application set of a real router (65 ACL groups, 178 menu
   routes). A browser driver walked every menu page and every dialog a page
   opens in both interfaces and compared what they show (section 6). Targeted
   browser tests cover links between pages, the backup download, Save & Apply
   with rollback, the message channel, and the port switch in both directions
   and with a forced failure.
3. Reproductions marked *lab* were run there. Reproductions marked *source*
   follow from the code and were not executed.

Not covered: MIPS, ARM and RISC-V builds (only x86-64 was built and run), the
`tls-rustcrypto` provider, real ACME issuance, and load measurements on small
hardware. Numbers such as "400 MiB per connection" are derived from limits in
the source, not measured.

## 2. Verification baseline

| Check | `a776d13` | fix branch |
|---|---|---|
| `cargo fmt --all -- --check` | clean | clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | clean | clean |
| `cargo test --workspace --locked` | 127 passed, 0 failed | 172 passed, 0 failed |
| `node --check frontend/shell/shell.js frontend/sandbox/shim.js` | ok | ok (also `frontend/sandbox/nav.js`) |
| `sh -n` on the init scripts, uci-defaults and ACME hook | ok | ok |
| `openwrt/luci-rs/tests/path-checks.sh` | not present | all pass |

A green baseline at `a776d13` did not mean the behaviour was covered: the
stalled-body test passed with the watchdog removed (R2-G8), the test named
after the search filter sent no search request, and no test exercised
`idle_timeout`, HTTP/2 or a TLS reload with a bad pair.

## 3. Answers to the five questions

**1. Can a sandboxed page leave its sandbox, learn another mount's nonce, or
abuse `nav.push` or the confirmation queue?**
No escape and no identity confusion were found. The app id is bound when the
shell receives a message, every mount gets a new frame and nonce, and replies
are checked against the frame window. The confirmation flow had real gaps:
a page that was already left could still raise a dialog under its old name
(R2-S1), a queued dialog appeared under the second click of a double click
(R2-S2), and two dialogs did not show what the broker was about to do (R2-S4,
R2-S9). All four are fixed. `nav.push` had no sender at all in the audited
shim; it now carries page links and can only name a route of the menu.

**2. Symlink, TOCTOU or privilege escalation in `acme.rs`, `fs_safe.rs`,
`server.rs`, the init script or the hotplug hook?**
Yes. A `..` in `tls_cert` or `tls_key` passed the prefix test of the init
script and the hook, while the broker checked the default path instead of the
configured one: root changed owner and mode of, deleted or overwrote any file
(R2-P1, High). The directory of a TLS path became a jail mount (R2-P2). File
writes through ubus were judged by their text, not by where they land
(R2-B1). The ACME source directory came from operator-controlled UCI
(R2-B6). The upload, download and exec handlers resolve parents and open
without following links; no flaw was found there beyond an existence oracle
(R2-B5).

**3. Can `SetServerConfig`, `ApplyTlsCert` or `SetServerMode` be abused?**
All three need the `luci-rs-admin` ACL group and a shell confirmation, and a
sandboxed page cannot reach them. Within that: `ApplyTlsCert` reached R2-P1;
`SetServerConfig` accepted any address, any host list and any terminal
upstream and restarted the server without a way back (R2-S3, R2-B4);
`SetServerMode` could end with no luci-rs listener at all after a rollback
(R2-B9) and started a stopped uhttpd on a mere port change (R2-B8). The
group's description understates what it grants (R2-B10, open).

**4. Slowloris, HTTP/2 abuse, per-IP limits, starvation of the broker
semaphore in `serve.rs`?**
Header slowloris and unfinished TLS handshakes were bounded already. Still
possible at `a776d13`: memory exhaustion without a login through HTTP/2
stream fan-out (R2-G1, High), connection slots held for ever (R2-G2), and a
regression that cut every response longer than 60 s (R2-G3). The broker
semaphore could not be pinned by unauthenticated requests, but an
authenticated operator's long commands could take all 32 broker connections
(R2-B11), and the global login budget let anyone lock the administrator out
(R2-B12).

**5. Functional and CSS regressions in stock LuCI views?**
Several, found by the page and dialog comparison: nearly every `fs.exec()`
call was refused (R2-U1), links between pages and to documentation did
nothing (R2-U2), the configuration backup did not download (R2-U3), the
WireGuard peer editor did not open (R2-U5), uploads through
`form.FileUpload` were refused for most apps (R2-U6), and several tables and
widgets overflowed or were clipped (R2-U9). Section 6 has the full list.

## 4. Findings

Severity is for the attacker or precondition named in each finding. Line
numbers refer to `a776d13`. "Fixed" names the commit of the fix branch.

Short paths: `B/` = `crates/luci-rs-broker/src/`, `G/` =
`crates/luci-rs-gateway/src/`, `P/` = `crates/luci-rs-policy/src/`, `OW/` =
`openwrt/luci-rs/`, `shell.js` = `frontend/shell/shell.js`, `shim.js` =
`frontend/sandbox/shim.js`.

### 4.1 Summary

| ID | Severity | Finding | Status |
|---|---|---|---|
| R2-P1 | High | `..` in a TLS path: root re-owns, deletes or overwrites any file | Fixed `50c4404`, `3a09e60` |
| R2-G1 | High | Memory exhaustion without a login over HTTP/2 | Fixed `7b8db53`, `04394af` |
| R2-P2 | Medium | Directory of a TLS path becomes a jail mount | Fixed `50c4404` |
| R2-P3 | Medium | Every commit of the `luci-rs` config restarts the web server | Fixed `50c4404` |
| R2-G2 | Medium | Connection slots can be held for ever | Partly fixed `7b8db53` |
| R2-G3 | Medium | Idle watchdog cuts responses that take longer than 60 s | Fixed `7b8db53` |
| R2-S1 | Medium | A page that was left still raises confirmation dialogs | Fixed `5a0b4c7` |
| R2-S2 | Medium | Confirmation dialog accepts the second click of a double click | Fixed `5a0b4c7` |
| R2-S3 | Medium | Web Server settings lock the operator out, no way back | Partly fixed `3a09e60`, `04394af`, `90c4480` |
| R2-S4 | Medium | Custom Commands dialog shows another command than the one that runs | Fixed `90c4480` |
| R2-B1 | Medium | `file.write` / `file.remove` judged by the text of the path | Fixed `3a09e60` |
| R2-B2 | Medium | ACME install is not validated, not transactional, always "reloaded" | Partly fixed `3a09e60`, `019cde7` |
| R2-B9 | Medium | A switch undone for an unreleased port leaves no luci-rs listener | Fixed `171de2e` |
| R2-B11 | Medium | Commands the broker runs outlive their client and take every broker connection | Fixed `019cde7` |
| R2-B12 | Medium | Wrong passwords from several addresses keep the administrator out | Mitigated `019cde7` |
| R2-U1 | Medium | `fs.exec()` without an environment is refused | Fixed `2414b33` |
| R2-U2 | Medium | Links between pages and to other sites do nothing | Fixed `5a0b4c7`, `b74592e` |
| R2-U3 | Medium | Configuration backup does not download | Fixed `5a0b4c7` |
| R2-U5 | Medium | WireGuard interface dialog: peer editor does not open | Fixed `ede8837` |
| R2-U6 | Medium | `form.FileUpload` is refused for most apps | Fixed `3a09e60` |
| R2-B3 | Low | Terminal upstream may be any host | Fixed `3a09e60` |
| R2-B4 | Low | `listen_addr` may be an address the device does not have | Fixed `3a09e60` |
| R2-B5 | Low | Path resolved before it is authorised: existence oracle | Fixed `019cde7` |
| R2-B6 | Low | ACME source directory from UCI; TLS status without an ACL check | Partly fixed `019cde7` |
| R2-B7 | Low | Self-signed regeneration deletes first and reports success | Fixed `50c4404`, `3a09e60` |
| R2-B8 | Low | Mode switch details (three items) | One of three fixed `019cde7` |
| R2-B10 | Low | `luci-rs-admin` grants more than its description says | Open |
| R2-B13 | Low | Session-wide `uci` methods pass as the read of a config | Fixed `019cde7` |
| R2-B14 | Low | Download chunks authorised by the resolved path only | Fixed `3a09e60` |
| R2-G4 | Low | Search shows pages below a route the session may not see | Fixed `62948ba` |
| R2-G5 | Low | Terminal frame source does not match what the view frames | Open (owner decision) |
| R2-G6 | Low | WebSocket proxy: caps, idle time, session check | One of three fixed `1121f79` |
| R2-G7 | Low | TLS reload swaps in a temporary certificate; a bad pair ends the start | Fixed `92bc1de`, `019cde7`; one part open |
| R2-G8 | Low | Tests that pass without the behaviour they name | Fixed `7b8db53`, `04394af` |
| R2-G9 | Low | No fairness in the queue to the broker | Open |
| R2-S5 | Low | One failed batch chunk fails every call; expired session unseen | Fixed `5a0b4c7` |
| R2-S6 | Low | Port-switch probe is blocked by the shell's own CSP | Fixed `019cde7` |
| R2-S7 | Low | Re-entering the Web Server page destroys the page the operator moved to | Fixed `5a0b4c7` |
| R2-S8 | Low | XHR and fetch shims deviate from the DOM | Fixed `5a0b4c7` |
| R2-S9 | Low | Upload confirmation shows the caller's spelling of the path | Fixed `90c4480` |
| R2-S10 | Low | In-page file read buffers a body of unknown size | Fixed `5a0b4c7` |
| R2-S11 | Low | HTML and SVG below `/luci-static` run in the origin of the interface | Fixed `b74592e` |
| R2-S12 | Low | 401 and failure paths leave views hanging | Partly fixed `5a0b4c7` |
| R2-P4 | Low | An invalid `allowed_host` list turns the Host check off | Fixed `50c4404` |
| R2-P5 | Low | A truncated pair blocks the start; hook without sync | Fixed `50c4404` |
| R2-P6 | Low | A linked certificate dangles inside the jail | Fixed `50c4404` |
| R2-P7 | Low | MIPS dependency invisible to the package metadata | Fixed `50c4404` (not built) |
| R2-P8 | Low | Respawn limit with a fixed `listen_addr` | Fixed `50c4404` |
| R2-U4 | Low | Text of a command with non-UTF-8 output arrives empty | Fixed `5a0b4c7` |
| R2-U7 | Low | Open tab of a page is forgotten | Fixed `5a0b4c7` |
| R2-U8 | Low | Menu of a view, programs behind a link, `#tabmenu` | Fixed `4d1c32d` |
| R2-U9 | Low | Layout: tables leave their card, chips and names are clipped | Fixed `ede8837`, `5a0b4c7` |
| R2-U10 | Low | DHCP dialog shows a policy banner | Fixed `2414b33` |
| R2-U11 | Low | Two elements with the id `modal_overlay` | Fixed `b74592e` |
| R2-P9 | Info | Post-install upgrade test never matches | Fixed `50c4404` |
| R2-B15 | Info | `false` in `depends.uci` differs from stock LuCI | Fixed `019cde7` |
| R2-B16 | Info | Command template lexer differs from the stock controller | Open |
| R2-G10 | Info | Bootstrap filter fails open; health and search details | Open |

### 4.2 High

#### R2-P1 High: a `..` in `tls_cert` or `tls_key` makes root re-own, delete or overwrite any file

- **Attacker:** an operator whose rpcd ACL is only `luci-rs-admin` (write to
  the `luci-rs` config and `luci.setInitAction`), which is not meant to be
  root.
- **Where:** `OW/files/luci-rs.init:55-63` (start), `:209-223`
  (`regen_cert`); `OW/files/luci-rs.acme-hotplug:20-21`, `:44-57`;
  `B/server.rs:1315-1324` (`read_tls_uci`), `:1434-1441`, `:1554-1565`;
  `P/acl.rs:347-366`.
- **Mechanism:** both scripts guard with `case "$p" in /etc/luci-rs/*)`,
  which `/etc/luci-rs/../shadow` matches. The broker does check, but
  `read_tls_uci` replaces a value that `canonical_clean_path` rejects (any
  `..`) by the default path, so its check runs on the default while the
  script uses the configured value.
- **Reproduction (source; the non-destructive form was run in the lab):**
  1. `uci set luci-rs.main.tls_key=/etc/luci-rs/../../root/victim; uci commit luci-rs; /etc/init.d/luci-rs restart`:
     the file becomes `root:luci-rs 0640`. With `/bin/busybox` as the value no
     applet can be executed any more.
  2. With `tls_cert=/etc/luci-rs/../passwd`, `tls_key=/etc/luci-rs/../shadow`,
     `POST /api/server/tls {"source":"self-signed"}` plus the confirmation:
     both files are removed and replaced by a certificate and a key. The
     answer is 200 `"reloaded": true`.
  3. With `acme_domain` set, the next renewal copies the ACME key onto the
     path, for example below `/www/luci-static`, where it can be fetched
     without a login.
- **Fix:** one validator in the init script and the hook (absolute, only
  `[A-Za-z0-9._/-]`, no empty, `.` or `..` component), and root creates,
  replaces or re-owns files only directly inside `/etc/luci-rs`. The broker
  answers 400 for a value it cannot canonicalise.
- **Status:** fixed in `50c4404` (scripts, `tests/path-checks.sh`) and
  `3a09e60` (broker; test
  `round2_tls_paths_outside_the_managed_directory_are_refused`). Lab: the
  start is refused with a log line and the victim file keeps owner and mode.

#### R2-G1 High: memory exhaustion without a login through HTTP/2 streams

- **Attacker:** any host that reaches the HTTPS port.
- **Where:** `G/serve.rs:374-378` (no stream limit: hyper's default of 200);
  `G/routes.rs:163-236` (no body limit except for uploads: 2 MiB default, no
  deadline); JSON handlers collect the body before they check origin or
  cookie (for example `G/routes.rs:540-542`); `G/assets.rs:134`,
  `G/routes.rs:949`, `G/js_wrap.rs:93`, `:152` (a full copy per request).
- **Reproduction (source):** one HTTP/2 connection, 200 streams of
  `POST /api/auth/login` with 2,097,151 body bytes each and no END_STREAM,
  PINGs answered: about 400 MiB per connection, 32 connections per address.
  The response side works the same way with a zero receive window and
  `GET /luci-static/resources/ui.js`.
- **Fix:** announce a small number of streams, read bodies in a middleware
  with a size limit per route, a deadline and a memory budget per client,
  share static and catalogue buffers.
- **Status:** fixed in `7b8db53` (32 streams) and `04394af` (16 KiB for
  `/api/auth/*`, a budget of 24 MiB in total and 12 MiB per client, 30 s per
  body, shared buffers). Tests: `round2_request_bodies_are_bounded_by_size_deadline_and_budget`,
  `round2_static_module_and_i18n_responses_share_one_buffer`,
  `http2_concurrent_streams_are_capped`. Remaining, not measured: hyper's
  HTTP/1 write buffer of about 400 KiB per connection, and the catalogue that
  bootstrap serialises per request.

### 4.3 Medium

#### R2-P2 Medium: the directory of a TLS path becomes a jail mount

- **Precondition:** none for the first form (an operator who reuses
  `/etc/uhttpd.crt`); the `luci-rs-admin` operator for the second.
- **Where:** `OW/files/luci-rs.init:188-195`.
- **Mechanism:** `dirname` of the UCI value is passed to ujail as a read-only
  mount. `tls_cert=/etc/x.pem` puts all of `/etc` into the gateway jail;
  `/x.pem` puts `/`. A value with `:` is read by procd as `source:target`, so
  `/etc:/www/luci-static/resources/icons/c.pem` mounts `/etc` where the
  gateway serves files without a login.
- **Reproduction (source):** set the two values, restart, then
  `GET /luci-static/resources/icons/passwd`.
- **Fix and status:** the validator of R2-P1 excludes `:`, blanks and glob
  characters; a pair outside `/etc/luci-rs` is mounted as two files again.
  Fixed in `50c4404`. Lab: a pair outside the directory and a pair behind
  links both start and serve.

#### R2-P3 Medium: every commit of the `luci-rs` config restarts the web server

- **Precondition:** none (functional regression).
- **Where:** `OW/files/luci-rs.init:225-234` (`reload_service` is `stop;
  start` behind a reload trigger); callers `B/server.rs:3086-3111` (theme),
  `:1505-1518` (ACME), `:1089-1095`, `:1240-1243`.
- **Reproduction (lab):** click an accent colour: the log shows "shutting
  down on SIGTERM" and a new PID one second later; every connection drops.
- **Fix and status:** `reload_service` registers the instance again and sends
  SIGHUP; procd restarts only when the command line or the jail changed.
  Fixed in `50c4404`. Lab: a theme change and a certificate renewal keep the
  PID.

#### R2-G2 Medium: connection slots can be held for ever

- **Attacker:** a LAN host with four IPv4 addresses, or one IPv6 /64.
- **Where:** `G/serve.rs:305` (exact address as key), `:62-63` (128 in all,
  32 per address), `:418-424` with `:126-153` (stall judged by raw socket
  I/O, which HTTP/2 keep-alive pings refresh).
- **Reproduction (source):** 4 addresses × 32 connections, each with one POST
  whose body never ends while pings are answered: the accept loop waits for a
  slot and every other client stays in the kernel queue.
- **Status:** partly fixed in `7b8db53`: a stall is judged by body movement
  (test `stalled_http2_request_body_is_dropped_although_pings_are_answered`), an IPv6
  /64 counts as one client. Open: one cheap request per timeout still keeps a
  connection, and the longest-idle connection is not evicted when no slot is
  free.

#### R2-G3 Medium: the idle watchdog cuts responses that take longer than 60 s

- **Precondition:** none (regression in the audited delta).
- **Where:** `G/serve.rs:198-204`, `:229-233` (the in-flight guard is dropped
  when the handler returns the response head), `:412-417`.
- **Reproduction (source; covered by a new test):** download a file whose
  transfer takes more than 60 s over HTTP/1.1: the connection is closed after
  60 to 65 s with a partial file.
- **Status:** fixed in `7b8db53`; the guard travels with the response body.
  Tests for slow and large responses over HTTP/1 and HTTP/2.

#### R2-S1 Medium: a page that was left still raises confirmation dialogs

- **Attacker:** script of a sandboxed app that holds a grant for a call of
  the confirmation class.
- **Where:** `shell.js:2051-2418` (handler), `:2090`, `:2127-2153`, `:2167`,
  `:2181`, `:2253`, `:1034`.
- **Reproduction (source):** post an `rpc.call` of that class and at once
  `nav.push` to another page. The first handler is still waiting for the
  broker; when the 428 arrives, "Confirm *old app* action" appears over the
  new page, and confirming runs the call under the old app id. A long
  `rpc.batch` keeps sending chunks after the page is gone.
- **Status:** fixed in `5a0b4c7`: every step checks that its channel is still
  the current one, queued dialogs of a dead channel are dropped, a batch
  stops at the next chunk.

#### R2-S2 Medium: the confirmation dialog accepts the second click of a double click

- **Attacker:** as R2-S1; needs a double click or a held Enter key.
- **Where:** `shell.js:981-1010` (`:1005`, `:1008`).
- **Mechanism:** closing a dialog shows the next queued one in the same task,
  at the same place, with the confirm button armed. Up to 17 can be queued.
- **Status:** fixed in `5a0b4c7`: the button is disabled for 600 ms, a click
  with `detail > 1` is ignored, focus starts on Cancel, the next dialog comes
  after 250 ms. Batch parameters are printed indented again.

#### R2-S3 Medium: Web Server settings lock the operator out, with no way back

- **Precondition:** a typing mistake by the `luci-rs-admin` operator.
- **Where:** `shell.js:1536-1582`; `G/routes.rs:1177-1210`;
  `B/server.rs:960-975`, `:999-1022`, `:1066-1115`; `G/main.rs:161-168`.
- **Reproduction (source):**
  `POST /api/server/config {"listen_addr":"203.0.113.7",...}` plus the
  confirmation: the gateway cannot bind and the interface is gone. A host
  list without the name in the address bar makes every later request answer
  400.
- **Status:** partly fixed. The broker refuses an address the device does not
  have (`3a09e60`, test
  `round2_server_config_refuses_a_foreign_address_and_a_remote_terminal`),
  the gateway refuses a host list without the host of the request
  (`04394af`), the form refuses both before sending (`90c4480`), and the
  service respawns without a limit (`50c4404`). Open: there is still no
  rollback when the server does not come back, and the handler does not wait
  for a running mode switch.

#### R2-S4 Medium: the Custom Commands dialog shows another command than the one that runs

- **Attacker:** script of an app with write access to the `luci` config, in
  a second tab.
- **Where:** `shell.js:485-529`; `B/server.rs:3157-3270`.
- **Mechanism:** the page asked in a dialog of its own, with the definition
  it had loaded earlier, and then approved the broker's request unseen. The
  broker binds its confirmation to the definition it reads at that moment.
- **Reproduction (source):** open the dashboard, stage
  `uci set luci.<section>.command=...` from the other tab, click Run: the
  dialog shows the old command, root runs the new one.
- **Status:** fixed in `90c4480`: the broker's 428 carries the command line
  and the shell shows that one (test
  `round2_command_confirmation_names_the_command_line`).

#### R2-B1 Medium: `file.write` and `file.remove` are judged by the text of the path

- **Attacker:** script of an app with a broad file write grant and no exec
  grant (stock example: a file browser with `"/*": ["write"]`).
- **Where:** `B/server.rs:1937-1998` (`handle_app_rpc` evaluates the lexical
  path only); `P/firewall.rs:474-545`, `:562-579`.
- **Mechanism:** (a) the confirmation rule and the per-app policy do not see
  where a write lands: `/lib64/functions.sh` is `/lib/functions.sh`,
  `/var/spool/cron/crontabs/root` is `/etc/crontabs/root`. (b) Places that
  give root code execution as directly as the listed ones were missing:
  `/etc/rc.common`, `/etc/inittab`, `/etc/rc.button`, `/etc/ppp`, the
  `udhcpc` and `odhcp6c` user scripts, `/etc/modules.d`, `/etc/sysctl.*`,
  `/www`, `/boot`, `/proc/sys/kernel/core_pattern` and others.
- **Reproduction (source):** `rpc.call file.write {"path":"/lib64/functions.sh",...}`
  from such an app: no dialog.
- **Status:** fixed in `3a09e60` (the target of a write is resolved and
  judged; the list is extended; test
  `round2_file_write_is_judged_where_it_lands`), `/etc/firewall.user` added
  in `019cde7`. The rule stays a list of places, see section 8.

#### R2-B2 Medium: the ACME install is not validated, not transactional, and always reports "reloaded"

- **Precondition:** the `luci-rs-admin` operator installs a pair the gateway
  cannot load, or the install fails half way.
- **Where:** `B/acme.rs:56-90`, `:327-340`; `B/server.rs:1488-1496`,
  `:1518-1527`; `G/main.rs:61-68`.
- **Mechanism:** the PEM check is a substring test (a combined file with a
  private key passes as a certificate and would be installed world-readable).
  The key is renamed before the certificate is written. The result of the
  reload is ignored. At the next start a pair that does not match ends the
  gateway; in takeover mode no web interface is left.
- **Reproduction (source):** `install_tls_pair_atomic` with an existing
  directory as certificate target returns an error after the key was already
  replaced.
- **Status:** partly fixed. Both files are staged before either is renamed
  and the real reload outcome is returned (`3a09e60`); a certificate file
  with a private key and an encrypted key are refused, and a pair on disk
  that cannot be used no longer ends the start: a temporary certificate is
  served until the pair is good (`019cde7`, test
  `start_with_an_unusable_pair_serves_a_temporary_certificate`). Open: the
  broker does not check that key and certificate belong together before it
  installs them.

#### R2-B9 Medium: a switch undone for an unreleased port leaves no luci-rs listener

- **Precondition:** a port of the new mode is still held after uhttpd was
  stopped (a uhttpd that does not stop, or a program that takes the port in
  that moment).
- **Where:** `B/cutover.rs:216-238` (`:234-235`): the old mode is written
  back and the gateway is left alone, on the grounds that it was not
  restarted yet. The commit of the new mode fires the reload trigger
  (`OW/files/luci-rs.init:232-234`), so procd has already defined the service
  for the new ports. The restore uses `/sbin/uci`, which fires no trigger.
- **Reproduction (lab):** make `uhttpd stop` do nothing and click "Replace
  LuCI on port 443". The broker logs the rollback; UCI says port 8443; the
  gateway keeps failing to bind 443 and 80; no luci-rs interface answers on
  either port.
- **Status:** fixed in `171de2e`: the gateway is started again after the old
  mode is back and before uhttpd returns. Lab: the gateway is back on 8443
  and the shell says that the switch did not take effect.

#### R2-B11 Medium: commands the broker runs outlive their client and take every broker connection

- **Attacker:** an authenticated operator with any exec grant for a command
  that runs long (this is the open half of Round 1 MED-09).
- **Where:** `B/server.rs:3346-3349`, `:3373-3416`; `B/fs_safe.rs:210-288`.
- **Reproduction (source):** 32 `POST /api/app/<id>/exec` requests, each
  connection dropped at once: the commands keep their broker connections for
  up to 120 s and further connections, log-in included, are shed.
- **Status:** fixed in `019cde7`: a command is killed with its process group
  when the client has gone (test
  `dropping_the_call_kills_the_whole_process_group`), and at most eight run
  at one time.

#### R2-B12 Medium: wrong passwords from several addresses keep the administrator out

- **Attacker:** anyone who reaches the log-in page with eight or more source
  addresses; no credentials.
- **Where:** `B/session.rs:23-24`, `:328-330` (introduced by the Round 1 fix
  of LOW-01).
- **Reproduction (source; the existing test asserts it):** 40 wrong
  passwords per minute make `try_acquire` refuse every attempt, the right
  password included, for as long as it continues.
- **Status:** mitigated in `019cde7`: a client that logged in successfully
  during the last seven days is not refused for the failures of others (its
  own limit still applies). Open by design: after a broker restart, or from a
  new address, the administrator can still be kept out; the alternative
  costs the bound on distributed guessing.

#### R2-U1 Medium: `fs.exec()` without an environment is refused

- **Precondition:** none (regression of the Round 1 HIGH-04 fix).
- **Where:** `B/server.rs:119-125`: an `env` that is not an object is an
  error, and LuCI's `fs.exec()` sends `"env": null` whenever a view gives no
  environment.
- **Reproduction (lab):** System > Backup, tab Configuration, "Open list...":
  403; the same for nearly every command a view runs through `file.exec`.
- **Status:** fixed in `2414b33`; the test `round2_high04_file_exec_sanitizes_env`
  now covers null, string and array.

#### R2-U2 Medium: links between pages and to other sites do nothing

- **Precondition:** none.
- **Where:** `shim.js` has no handling of anchors, `window.open` or
  `location`; the frame has no `allow-popups` (`shell.js:395`,
  `G/security.rs:326`); `P/menu.rs:606-613` drops untitled entries, which
  are pages (`admin/status/nftables/iptables`,
  `admin/services/unbound/zone-details`); the gateway has no route for
  `/cgi-bin/luci/...`.
- **Reproduction (lab):** the "Software" link of an alert, the README link
  of adblock, "iptables" on the firewall status page, the Edit button of the
  Unbound zones (`location.href = L.url(...)`): nothing happens, or the frame
  shows a 404.
- **Status:** fixed in `5a0b4c7` (anchors, relative links, hidden pages,
  path arguments as `L.env.requestpath`, external links in a new tab) and
  `b74592e` (script navigation: the gateway answers LuCI addresses with a
  stub that asks the shell for the page). Lab: ten link cases pass.

#### R2-U3 Medium: the configuration backup does not download

- **Where:** `shim.js:635-649` intercepts only `cgi-download`;
  `G/security.rs:384` (`form-action 'none'`).
- **Reproduction (lab):** System > Backup, "Generate archive": nothing
  happens in luci-rs; stock LuCI downloads 41 kB.
- **Status:** fixed in `5a0b4c7`: the form goes to the shell, the broker runs
  the command `cgi-backup` runs under the `cgi-io: backup` grant, the shell
  saves the archive. Lab: same size, gzip header. Limit: the archive passes
  the exec output cap of 16 MiB.

#### R2-U5 Medium: the WireGuard interface dialog cannot edit peers

- **Where:** `P/firewall.rs:173-190`: an app gets the ACL groups its menu
  entries name and the ACL file of its own name. The groups of the
  `luci-proto-*` packages have neither and so belong to no app. The dialog of the
  network pages calls `luci.wireguard` and gets 403.
- **Reproduction (lab):** Network > Interfaces, edit a WireGuard interface:
  the Public Key field is invalid and the peer editor does not open.
- **Status:** fixed in `ede8837` (test
  `protocol_handler_groups_belong_to_the_network_app`).

#### R2-U6 Medium: `form.FileUpload` is refused for most apps

- **Precondition:** none (regression of the audited delta).
- **Where:** `P/firewall.rs:414-435`: base groups are read-only now, and
  stock `luci-base` grants the upload directory in its write section. Only
  two apps carry that grant themselves.
- **Reproduction (source):** an 802.1X certificate upload on the wireless
  page, or a file field of ddns, tor, chrony: `UploadBegin` answers 403.
- **Status:** fixed in `3a09e60`: every view may use `/etc/luci-uploads`
  again; nothing else of the base write section is shared.

### 4.4 Low

**R2-B3 Terminal upstream may be any host.** `B/server.rs:985-997`,
`G/ws_proxy.rs:87-88`, `:133-148`. Any `ws://host:port` is accepted and the
gateway relays frames to it in clear text for sessions with the ttyd ACL.
Fixed in `3a09e60`: loopback only, `wss://` refused. Open: the gateway does
not repeat the check.

**R2-B4 `listen_addr` may be an address the device does not have.** See
R2-S3. Fixed in `3a09e60`.

**R2-B5 A path is resolved before it is authorised.**
`B/server.rs:2321-2331`, `:2506-2517`, `:2603-2614`, `:2694-2705`. An app
without any grant learns from 404, 400 or 403 whether a path exists. Small
in practice, since the stock base group grants `list` on `/*`. Fixed in
`019cde7` (test `round2_ungranted_paths_do_not_reveal_whether_they_exist`).

**R2-B6 ACME source directory from UCI; TLS status without an ACL check.**
`B/acme.rs:180-183`, `:117-125`, `:93-104`; `B/server.rs:1356-1399`.
`state_dir` was accepted when it started with `/` and had no `..`, so `/tmp`
or `/` worked and made the containment check empty. Fixed in `019cde7`: only
a directory that nobody but its owner can write to, never `/`. Open:
`GetTlsStatus` lists issued domains for every session.

**R2-B7 Self-signed regeneration deletes first and reports success.**
`OW/files/luci-rs.init:220-221`, `B/server.rs:1562-1570`. Fixed in `50c4404`
and `3a09e60` (the new pair is built beside the old one; the exit status is
returned; test `round2_self_signed_regeneration_reports_the_outcome`).

**R2-B8 Mode switch details.** (a) `B/cutover.rs:200-203`: a port change
while already next to uhttpd enables and starts a uhttpd the administrator
had stopped. Fixed in `019cde7`. (b) `B/cutover.rs:262-278`: when the PID
set never changes the loop falls through to the port check, which the old
process satisfies on a shared port. Open. (c) `B/server.rs:801-845`: the
rollback baseline is read with the operator's session and silently becomes
the default when the read fails. Open.

**R2-B10 `luci-rs-admin` grants more than its description says.**
`OW/files/luci-rs.rpcd-acl.json:3`, `B/server.rs:955-966`, `:1143-1154`,
`:1416-1427`. The group also turns the per-app policy off for every operator,
replaces the TLS identity, and holds `luci.setInitAction` for every init
script. Open: document it as management-plane administration or ask for a
stronger grant.

**R2-B13 Session-wide `uci` methods pass as the read of a config.**
`B/ubus_bridge.rs:223-231`, `P/firewall.rs:296`, `:610-613`.
`uci rollback {"config":"luci"}` is classified as a read of `luci`, which
every app may do, although rpcd acts on the whole session. An app can roll
back the operator's pending apply. Fixed in `019cde7` (test
`session_wide_uci_methods_are_judged_by_method`).

**R2-B14 Download chunks are authorised by the resolved path only.**
`B/server.rs:2577`, `:2616-2650`. An ACL that names `/var/...` does not
cover the resolved `/tmp/...`: `fs.read_direct()` of such a file fails after
the ticket was granted. Fixed in `3a09e60`.

**R2-G4 Search shows pages below a route the session may not see.**
`G/search.rs:148`. Titles and setting labels of an app the session lacks
the ACL for. Fixed in `62948ba` (test
`round2_search_hides_pages_below_a_route_the_session_may_not_see`).

**R2-G5 Terminal frame source.** `G/routes.rs:445-447`,
`G/security.rs:355-368`. The policy allows `https://host:<port>`, the stock
view frames `http://host:7681` unless ttyd serves TLS. Lab: the browser
blocks the frame ("violates ... frame-src"). The terminal talks to ttyd
directly, not through the proxy the documentation describes. Open, owner
decision: a native terminal page over `/ws/app/luci-app-ttyd`, or scheme and
port from the `ttyd` config.

**R2-G6 WebSocket proxy.** (a) `G/serve.rs:396-401`, `:315-316`: an upgraded
connection leaves the connection caps. Open. (b) `G/ws_proxy.rs:157`, `:177`,
`:203`: pings reset the idle clock, so the idle timeout never fires. Fixed in
`1121f79`. (c) `G/ws_proxy.rs:206-216`: the session check does not touch the
session, so a terminal-only user is cut at the idle limit. Open.

**R2-G7 TLS reload and start.** (a) `G/tls.rs:91-98`, `:120-132`: a SIGHUP
while a file is missing swapped the running certificate for a temporary one.
Fixed in `92bc1de`. (b) A pair on disk that cannot be used ended the start.
Fixed in `019cde7`. (c) On `tls-rustcrypto` builds a pair that does not match
is accepted and every handshake fails. Open, needs a MIPS build.

**R2-G8 Tests that pass without the behaviour they name.**
`crates/luci-rs-gateway/tests/serve_limits.rs:186-192` (the route answers
405 at once), `crates/luci-rs-gateway/tests/audit_regression.rs:713-836` (no
search request).
Fixed in `7b8db53` and `04394af`.

**R2-G9 No fairness in the queue to the broker.**
`G/broker_client.rs:27`, `:73`, `:104`: 24 places, first come first served,
no bound on waiters. One address can queue thousands of cheap requests ahead
of real ones. Not measured. Open: a cap on requests in flight per client.

**R2-S5 Batches.** `shell.js:2125-2153`, `:2218`; `shim.js:241-246`. One
failed chunk made the view see every call as failed, and an expired session,
which `/rpc-batch` reports per call, was not noticed. Fixed in `5a0b4c7`.

**R2-S6 The port-switch probe is blocked by the shell's own CSP.**
`shell.js:1195-1213`, `G/security.rs:319`. The browser left after a fixed
2.2 s whatever the outcome. Fixed in `019cde7`: `connect-src` names this
host on the two switch ports, `/api/health` answers with CORS for exactly
those origins, and the shell reads the outcome. Lab: both directions in
3 to 4 s with the session kept; a forced failure ends with a message on the
old address.

**R2-S7 Re-entry of the Web Server page.** `shell.js:1348`, `:1664`,
`:1218`. A timer reopened the page after the operator had moved on. Fixed in
`5a0b4c7`.

**R2-S8 XHR and fetch shims.** `shim.js:554-604`, `:616`, `:624`. Every
`on*` handler ran twice, `abort()` fired for a finished request, a failed
request fired no `readystatechange`, `fetch()` ignored `URL` objects and
threw for 204. Fixed in `5a0b4c7`.

**R2-S9 Upload confirmation shows the caller's path.** `shell.js:2253-2257`,
`B/server.rs:2685-2765`. Fixed in `90c4480`.

**R2-S10 In-page file read.** `shell.js:2307-2322`. A `/proc` download has
no length, so the size check ran after the whole body was buffered. Fixed in
`5a0b4c7`.

**R2-S11 HTML and SVG below `/luci-static`.** `G/assets.rs:141-151`,
`:189-191`. Opened by its address, such a file of a package ran in the origin
of the interface with the operator's session. Fixed in `b74592e`: served
with a `sandbox` policy; the shell opens a new tab only for another origin
(test `round2_navigation_stub_and_static_documents`).

**R2-S12 401 and failure paths.** `shell.js:2097`, `:2137`, `:2184`, `:490`,
`:1084`, `:1239`, `:1543`, `:2713-2716`. Partly fixed in `5a0b4c7` (the
log-in form unmounts the page and clears page storage). Open: no reply to
the view on 401, native views treat 401 as empty data, a rejected request
leaves a button disabled.

**R2-P4 Invalid `allowed_host` entries.** `OW/files/luci-rs.init:31-39`,
`:175`. With no valid entry left, no `--allow-host` was passed and any Host
was accepted. Fixed in `50c4404`; lab: the start is refused.

**R2-P5 Truncated pair, hook without sync.** `OW/files/luci-rs.init:55`,
`:66-69`; `OW/files/luci-rs.acme-hotplug:48-57`. Fixed in `50c4404`.

**R2-P6 Linked certificate.** `OW/files/luci-rs.init:185-195`. Fixed in
`50c4404` (file mounts).

**R2-P7 MIPS dependency.** `OW/Makefile:30-36`, `:50`. Fixed in `50c4404`;
not built for MIPS.

**R2-P8 Respawn limit.** `OW/files/luci-rs.init:199`. Fixed in `50c4404`.

**R2-U4 Command output that is not UTF-8.** `shim.js:397-405`, `:579-584`.
Fixed in `5a0b4c7`.

**R2-U7 Open tab forgotten.** `shim.js:75-93`: storage writes went to the
shell and were never read back, and LuCI keeps the open tab there. Fixed in
`5a0b4c7` (bounded per app, cleared at log-out).

**R2-U8 Menu of a view, programs behind a link, `#tabmenu`.** `ui.menu.load()`
was a network request the sandbox blocks (three pages logged a CSP error); a
program named by the target of a link (`/sbin/logread`) was refused; views
that use the theme's `#tabmenu` element failed. Fixed in `4d1c32d`.

**R2-U9 Layout.** `frontend/themes/luci-rs-compat.css:1611-1627`
(`.ifacebadge` did not wrap: the tables of the firewall status page grew to
several thousand pixels); long addresses in table cells pushed the last
column out of the card (System > Software, Unbound zones); the chosen
entries of a closed multi-select and long file names were clipped. Fixed in
`ede8837` and `5a0b4c7`.

**R2-U10 DHCP dialog.** The protocol handler reads
`/proc/sys/kernel/hostname`; the policy refused it and showed a banner.
Fixed in `2414b33`.

**R2-U11 Duplicate id.** `G/assets.rs:68`. Fixed in `b74592e`.

### 4.5 Info

**R2-P9** `OW/Makefile:117-125`, `:131-133`: the upgrade test never matched
because `default_postinst` removes the uci-defaults file first. Fixed in
`50c4404`.

**R2-B15** `P/menu.rs:114`, `:116-131`: `false` in `depends.uci` asked for
absence; stock LuCI ignores it for a config and asks only that a section
exists. No stock menu uses it. Fixed in `019cde7`.

**R2-B16** `B/cmdline.rs`: a backtick is not a quote character, and a word
with a quoted part is not checked for shell syntax, so `echo "a"|sh` runs
with a literal argument instead of being refused. No injection: nothing
passes through a shell. Open.

**R2-G10** `G/routes.rs:772-811`: the bootstrap menu filter hides nothing
when the broker answers with an error (titles only; calls are still
checked). `/api/health` needs no session. `/api/search` returns the number
of all documents (`G/routes.rs:908-922`), and each query makes the broker
filter the menu again, which reads up to 64 configs (`B/server.rs:1578`).
Open.

## 5. Round 1 findings, second pass

Status at `a776d13` / status on the fix branch.

| ID | `a776d13` | Fix branch | Note |
|---|---|---|---|
| HIGH-01 | Fixed | Fixed | |
| HIGH-02 | Fixed | Fixed | Identity is still the URL segment the shell sends; no bypass found |
| HIGH-03 | Partial | Partial | Broker-held confirmation works; the rule is a list of places (extended here), exec is never confirmed, no password re-check |
| HIGH-04 | Fixed | Fixed | The env check refused `null` (R2-U1) |
| HIGH-05 | Partial | Partial | Source is the local checkout, no pinned source hash, no SDK job in CI |
| MED-01 | Fixed | Fixed | Rest in R2-G2 |
| MED-02 | Fixed | Fixed | |
| MED-03 | Fixed | Fixed | |
| MED-04 | Fixed | Fixed | |
| MED-05 | Fixed | Fixed | |
| MED-06 | Fixed | Fixed | Static HTML and SVG were left out (R2-S11) |
| MED-07 | Fixed | Fixed | |
| MED-08 | Open | Open | Owner decision: `network` and `wireless` stay readable for every app |
| MED-09 | Partial | Fixed | R2-B11; results are still returned whole |
| MED-10 | Fixed | Fixed | R2-B8, R2-B9 found in the same code |
| MED-11 | Partial | Partial | Mutable action tags, no `cargo audit`, no MIPS or ARMv7 check, pre-release `rustls-rustcrypto` |
| MED-12 | Fixed | Fixed | |
| MED-13 | Fixed | Fixed | Not built for MIPS |
| LOW-01 | Partial | Partial | R2-B12 |
| LOW-02 | Fixed | Fixed | |
| LOW-03 | Partial | Partial | Writes are judged where they land (R2-B1); reads through ubus are still matched by text; rpcd 2026.07.19 and later checks the target against the session, older rpcd does not |
| LOW-04 | Partial | Partial | R2-B13 fixed; `set_app_mode` has no caller outside a test |
| LOW-05 | Partial | Partial | `GetServerMode` runs `/etc/init.d/uhttpd running` for every authenticated call |
| LOW-06 | Partial | Partial | Default `0.0.0.0`, service starts on first install, no seccomp profile |
| LOW-07 | Open | Open | Docker files |
| LOW-08 | Partial | Partial | Both runtimes are single-threaded; the gateway reads files on the runtime thread |
| LOW-09 | Partial | Partial | Fixed `Content-Length` for regular files |
| LOW-10 | Partial | Partial | A password changed outside the interface leaves sessions valid |
| INFO-01 | Open | Open | Documentation |
| INFO-02 | Accepted | Accepted | |
| INFO-03 | Open | Open | No `webrtc 'block'`; CSP profile follows the URL app id |
| INFO-04 | Accepted | Accepted | |
| INFO-05 | Accepted | Accepted | |
| INFO-06 | Open | Open | Documentation and unmaintained crates |
| INFO-07 | Fixed | Fixed | |

`docs/AUDIT_FIXES.md` of `main` lists HIGH-03, HIGH-05, MED-09, LOW-01,
LOW-04, LOW-05, LOW-09 and LOW-10 as fixed; they were partial at `a776d13`.

## 6. Page and dialog comparison with stock LuCI

Lab only. The driver opened every menu page of both interfaces (115 pages),
every tab inside a page and every dialog a page opens (Edit, Add, "..."
buttons, nested dialogs): 434 recorded steps in stock LuCI, 378 of them
distinct states. For each state it recorded the text, the controls, alerts
and console errors, and the widths of tables against their container.

Results for the fix branch:

- The built package (release 6) reached 374 states against 378 in stock
  LuCI. Not reached: the terminal frame (R2-G5). Different on purpose:
  luci-rs shows pages of its own for the uHTTPd settings (a notice), Custom
  Commands and OpenVPN.
- Three status pages (Processes, Firewall, Network topology settings) in the
  dialog walk and five NeuroGuard pages in the page walk were recorded before
  their data had arrived, during load peaks on the host. Each was opened
  again and shows what stock LuCI shows. Time until content, measured for
  five pages without that load: 0.2 to 0.4 s in luci-rs, 0.25 to 0.35 s in
  stock LuCI.
- Page walk of the built package: 116 pages, no error other than the
  terminal frame and two that stock LuCI shows as well (the file manager's
  missing config, banIP's missing runtime file).
- One earlier run showed 25 empty pages. The host was overloaded by
  unrelated builds at that time; a repeat without that load did not show
  them, and that run is not used as evidence here.
- Differences that were defects are R2-U1 to R2-U11 above and are fixed.
- Differences that are not defects: text of closed drop-downs and tab bars
  (comparison noise), counts that depend on live data (processes, leases),
  and the buttons of a parent dialog that stock LuCI leaves reachable under a
  nested one.
- One observation about use, not a defect: a change to `dropbear`, `rpcd` or
  `luci-rs` asks for confirmation when it is staged, not when it is applied,
  so "Add instance" on the SSH page opens the dialog before Save & Apply.
- Not walked: the routers' own configuration. The lab has the same package
  set and menu, but not the same data.

## 7. The fix branch

`audit-round2-fixes-20261227`, on top of `a776d13`. Package release 6.

The package was built for x86-64 from `171de2e` with the OpenWrt SDK. In
the lab, upgrades from release 2 and from release 4 keep the configuration
and the certificate, move both services to the new binaries and re-own a
key that release 2 left with the gateway account. On that package the lab
tests pass: Save & Apply with rollback (25 of 25), links between pages (10
of 10), the backup download, the message channel checks, the port switch
in both directions, and the five start rules of section 4 (a `..` in a TLS
path, an invalid host list, a pair outside `/etc/luci-rs`, a reload that
keeps the process, a key owned by the gateway account).

| Commit | Subject | Findings |
|---|---|---|
| `4d1c32d` | menu for views, programs behind a symlink, `#tabmenu` | R2-U8 |
| `ede8837` | protocol handler grants for the network pages; badges wrap | R2-U5, R2-U9 |
| `50c4404` | packaging: TLS paths checked before root uses them; no restart on every commit | R2-P1 to R2-P9, R2-B7 |
| `3a09e60` | broker: TLS path check, real target of file writes, upload directory, download path | R2-P1, R2-B1 to R2-B4, R2-B7, R2-B14, R2-U6, R2-S3 |
| `2414b33` | `file.exec` with a null environment; host name for the DHCP handler | R2-U1, R2-U10 |
| `5a0b4c7` | shell and sandbox: page links, backup download, confirmation dialog, layout | R2-S1, R2-S2, R2-S5, R2-S7, R2-S8, R2-S10, R2-S12, R2-U2 to R2-U4, R2-U7, R2-U9 |
| `7b8db53` | gateway: a request is in flight until its response body ends | R2-G1 to R2-G3, R2-G8 |
| `62948ba` | gateway: search hides pages below a hidden route | R2-G4 |
| `92bc1de` | gateway: a TLS reload never swaps in a temporary certificate | R2-G7 |
| `1121f79` | gateway: WebSocket pings are not activity | R2-G6 |
| `04394af` | gateway: request-body budget, shared buffers, current host stays allowed | R2-G1, R2-G8, R2-S3 |
| `90c4480` | the confirmation dialog shows what the broker will do; lock-out checks | R2-S3, R2-S4, R2-S9 |
| `b74592e` | script navigation between pages; static documents get their own origin | R2-U2, R2-U11, R2-S11 |
| `019cde7` | findings of the second review round | R2-B2, R2-B5, R2-B6, R2-B8, R2-B11 to R2-B13, R2-B15, R2-G7, R2-S6 |
| `171de2e` | a switch undone for an unreleased port starts the gateway in the old mode | R2-B9 |

Tests added: 45 in all (127 at `a776d13`, 172 on the branch), among them the
ones named in section 4.
Public items that changed in the gateway crate:
`ConnLimits.h2_max_concurrent_streams`, `GatewayConfig.ws_idle_timeout` and
`.ws_session_check_interval`, `AppState.i18n_json` and `.static_cache`,
`serve_luci_static(cache, ..)`, `ModuleWrapper::load_*` returning `Bytes`,
`routes::build_router_with_budget`.

Behaviour an administrator will notice after the upgrade:

- The service refuses to start when `tls_cert` or `tls_key` is not a plain
  absolute path, or when every `allowed_host` entry is invalid. The log line
  names the reason.
- Changing the theme or renewing the certificate no longer drops connections.
- A certificate pair that cannot be loaded gives a temporary self-signed
  certificate and an error in the log instead of a server that does not
  start.
- At most eight commands run at one time through the broker; a ninth gets
  503.

## 8. Open items

Decisions for the owner:

1. **Confirmation rule (HIGH-03).** It is a list of places and methods. The
   alternative is to confirm every write below `/etc` except a short list.
   Adding `firewall` or `uhttpd` to the confirmed configs would raise a
   dialog at every staging of a firewall change.
2. **Terminal (R2-G5).** Native page over the proxy, or frame with scheme and
   port from the `ttyd` config. Postponed by the owner on 2026-12-27 (see
   section 9): the terminal page works neither in stock LuCI nor in luci-rs
   on the owner's routers, and the terminal probably has to be started
   inside a fuller isolation (some kind of virtualisation) first.
3. **Log-in budget (R2-B12).** Lock-out against distributed guessing, or
   availability for the administrator.
4. **`luci-rs-admin` (R2-B10).** Document its reach or split it.
5. **MED-08.** `network` and `wireless` readable by every app.

Work left:

- No rollback when `SetServerConfig` leaves the server unreachable (R2-S3);
  PID check and rollback baseline of the mode switch (R2-B8 b, c).
- The broker does not check that an ACME key and certificate belong together
  (R2-B2); `GetTlsStatus` without an ACL check (R2-B6).
- Connection caps: eviction of the longest-idle connection, upgraded
  sockets, a cap on requests in flight per client (R2-G2, R2-G6 a, R2-G9).
- WebSocket session check without touch (R2-G6 c); mismatched pair on
  `tls-rustcrypto` (R2-G7 c).
- 401 paths in the shell (R2-S12); command template lexer (R2-B16);
  bootstrap filter and search cost (R2-G10).
- Round 1 items that stay partial or open (section 5), in particular
  HIGH-05 and MED-11 (reproducible source and CI).
- The backup archive is limited to 16 MiB by the exec output cap (R2-U3).

Not verified in this round: any architecture but x86-64, real ACME issuance,
memory and CPU under attack traffic on small hardware.

## 9. Addendum: found after the report

Added on 2026-12-27, on the branch `feature-classic-menu-20261227` (it is
based on the fix branch of section 7).

**R2-B17 (Medium, function) A command without a path is refused; Network >
Diagnostics does not run anything.** `B/server.rs:2546-2551` at `a776d13`
(since `d165aa2`). The Diagnostics page of OpenWrt 25.12 runs `ping`,
`ping6`, `traceroute`, `traceroute6`, `nslookup` and `arp-scan` by name with
`fs.exec_direct()`. cgi-io looks such a command up in the search path of the
service (`lookup_executable`), as rpcd does for `file.exec`. The broker
answered 400 "command must be a clean absolute path", and the page showed
"InvalidArgumentError: Error" for every button. Reported by the owner from a
router; reproduced in the lab. The page and dialog comparison of section 6
missed it: the walkers open pages and dialogs but press no button that runs
a command.

Fixed: the broker resolves a name without a path as cgi-io does (the first
executable file of that name in `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`) and
then authorises the resolved path as before. A caller who may not run the
name gets one refusal whether a program of that name exists or not; "not
found" is told only to a caller whom the policy and rpcd would let run it
from the search path. Test
`cgi_exec_looks_a_bare_program_name_up_in_the_search_path`. Lab: ping,
traceroute and nslookup give the same output in luci-rs and in stock LuCI.
One difference stays: stock LuCI shows the output while the command runs,
luci-rs shows it when the command has ended.

**R2-U12 (Low, function) The upgrade question of the Dashboard cannot be
answered.** `P/firewall.rs:783-789` at `a776d13`. The card
`11_upgrades.js` of luci-app-attendedsysupgrade asks once whether to look
for new firmware and stores the answer with `uci set
attendedsysupgrade.client.login_check_for_upgrades`. The compatibility
overlay gave the Dashboard read access to that config only, so the answer
was refused ("Permission denied" in the page) and the question came back
with every visit, on a device where the option is not set yet. Found while
testing the menu. Fixed: the overlay also lets the Dashboard stage a change
to `attendedsysupgrade`, and to no other config. The change is staged, as in
stock LuCI: the operator applies it. Test
`dashboard_may_store_the_answer_of_the_upgrade_question_only`. Lab: after
the answer the page shows the staged change, as stock LuCI does.

### 9.1 Comparison on the owner's routers

On 2026-12-27 the owner allowed a view-only pass over both routers with the
web interface logged in. Release 7 was installed first. The walkers of
section 6 ran behind a request filter in the browser: GET requests pass; of
the POST requests only log-in, log-out, read calls and a short list of
status commands pass; everything else is stopped in the browser and
counted. Pages: 119 on each router, luci-rs and stock LuCI. Dialogs: 423
states in stock LuCI and 416 in luci-rs on one router, 421 and 412 on the
other. No change reached a router: `uci changes` was empty on both after
the pass, and the logs of luci-rs hold no error.

What the filter stopped limits the comparison. A page that saves its form
before it opens a dialog (LuCI does this on several pages) got that save
stopped on both sides, so the dialogs behind it were compared in the lab
only. The three pages of the owner's traffic shaper application were
compared without their status data. One page with many tabs ran into the
time limit of the walker in luci-rs (seven of nine tabs); that page was
compared in full in the lab.

The pass found no difference in function. It found layout differences that
the lab, with its nearly empty tables, could not show:

**R2-U13 (Low, layout) The filter row of table sections widens the table.**
With "Table Filters" on (System > System), LuCI adds a row of text fields
below the column titles. A text field is about twenty characters wide by
itself and the theme did not size these, so every column was at least that
wide: Firewall > Zones was 292 px wider than its card, Port Forwards and
Traffic Rules 5 px. Fixed: a filter field takes the width of its column.

**R2-U14 (Low, layout) A table of many columns leaves its card.** The page
is narrower in luci-rs than in stock LuCI: the side menu and the card take
about 150 px. A table of nine or more columns (a list of wireless clients,
a list of interfaces with addresses, the static leases) was up to 152 px
wider than its card; where the card holds a drop-down it cannot scroll, and
the last column stood outside it. Fixed: such a table is set tighter (cell
padding 6 px, text 12.5 px) in a wide window.

**R2-U15 (Low, layout) Short values broke, long ones did not.** A value in
`<code>` or `<var>` could break anywhere (an earlier fix on this branch, for
long paths), so a MAC address came out in three lines once its column was
squeezed. An IPv6 address in plain text could not break at all and set the
least width of its table. Fixed: the frame script marks a cell that holds a
value of 28 characters or more without a space; only a marked cell may
break a value, and it keeps a least width. The mark follows the content
(rows added or replaced by a poll, text changed in place). A select with
buttons after it in the same cell keeps a width on which two small buttons
fit side by side.

**R2-U16 (Low, layout, phone) Stacked tables were tall; long addresses
widened the Dashboard.** Below 720 px a table is shown as one record per
row. Each field took two lines (name above value): a list of 24 DHCP
leases on the Dashboard was 7092 px high, 4472 px in stock LuCI. A table
of two columns without column names (the System, Memory and Storage cards
of the Dashboard) was stacked too, and an IPv6 address in the Network card
made that card scroll sideways. Reported by the owner from a phone. Fixed:

- a field is one line, the column name to the left of the value; an empty
  field is left out;
- a table of two columns without column names stays a table;
- a lease list (`table.leases`, `table.leases6` and the list of the Kea
  application) shows a lease in two lines: host name, interface and the
  button, then the addresses and the time left. Where a column is known by
  its English name the name is left out; in another language, and for
  DUID and IAID, it stays, small, in front of the value;
- the boxes of the Network card break a long address.

**R2-U17 (Low, layout) A line that LuCI keeps whole runs out of its box.**
The boxes of the Dashboard's Network card hold lines of the class `nowrap`
(a name with its value). The theme gave every box an equal share of the row
and a fixed least width of 96 px, so a line longer than the share (an IPv6
address with its prefix) ran out of its box by about 50 px, over the next
box or the edge of the card. Stock LuCI sizes a box by its content. Fixed:
a box is at least as wide as its longest line and never wider than the
card; boxes that do not fit go to the next row.

**R2-U18 (Low, layout, phone) A pass over all pages at phone width.** After
release 8 all pages of both routers (118 each) were opened at 390 px,
view-only, and every element that scrolls sideways or leaves its
card was listed. A text area and a graph scroll inside themselves by design
and are not counted. What was left, and is fixed:

- a `nowrap` line longer than the screen, in a box of the Network card and
  in a table cell (Network > Interfaces scrolled sideways by 26 px): on a
  phone such a line wraps, after its name first, then inside the value. The
  same for a long label in a cell and for a value shown with `<output>`;
- a table of two columns that stays a table (R2-U16) could be wider than
  its card when the first column holds a long name (the rule lists of
  Status > Firewall, 49 px): the table takes the width of its card and the
  last column gives way;
- a section that an application lays out as columns side by side, with an
  inline `display: flex`, cut its second column off: the columns go below
  each other;
- LuCI sets the width of the action column in pixels on each cell, from
  the widest row. Measured in a wider window (a phone turned upright
  afterwards), that width did not fit: in a stacked record the cell takes
  the row;
- the head line of an interface in the status page of the MultiWAN
  application wraps instead of running out of its frame;
- the name of a field starts left also where the cell is set right.

One page still scrolls sideways as a whole on a phone: the File Manager.
Its list has column widths in pixels and its own resize handles; that is
the layout of the application, the same in stock LuCI.

Not changed: in a window between about 760 and 1100 px wide, Firewall >
Zones (and other tables with several controls per row) scrolls inside its
card, with or without the filter row. Stock LuCI is wider there by the
width of the side menu; the classic menu layout gives luci-rs the same
width.

### 9.2 Top bar

At the owner's request the port chip ("Port 8443") is gone from the top
right corner. The same settings are on the page Services > luci-rs (Web
Server), which the menu and the search (Ctrl+K, "port 443") open. The top
bar keeps the pending-changes button and the theme chip. The shell no
longer asks for the TLS status at start-up; the settings page asks for it
when it opens.

### 9.3 Terminal

**Terminal page, note of the owner.** The terminal (ttyd) page works neither
in stock LuCI nor in luci-rs on the owner's routers. It is left for later
on the owner's instruction, with their note that the terminal probably has
to be started inside a fuller isolation (some kind of virtualisation). R2-G5
stays open with that note; nothing was changed for it.
