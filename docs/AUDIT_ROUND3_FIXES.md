# Round 3 fixes

Answers the round 3 fix brief for `feature-classic-menu-20261227` (`d6a586f`, package r10). Branch: `audit-round3-fixes-20261227`, package r11.

All 31 items are done. Each P0 and P1 item has at least one regression test that was seen failing on the code of `d6a586f`; where a test uses a function that did not exist there, the table says "new API".

Test names stand without their path:

| Short | File |
|---|---|
| broker | `crates/luci-rs-broker/tests/audit_regression.rs` |
| settings | `crates/luci-rs-broker/tests/server_settings.rs` |
| gateway | `crates/luci-rs-gateway/tests/audit_regression.rs` |
| limits | `crates/luci-rs-gateway/tests/serve_limits.rs` |
| e2e | `crates/luci-rs-gateway/tests/gateway_e2e.rs` |
| `*.test.js` | `frontend/tests/` (new; `node frontend/tests/run.js`) |
| path-checks | `openwrt/luci-rs/tests/path-checks.sh` |

## P0

| ID | Commit | Test |
|---|---|---|
| R3-B1 | `d2d55b1` | broker: `round3_file_write_through_a_file_link_needs_the_grant_of_its_target`, `round3_rpcd_is_asked_about_the_target_of_a_file_link`, `round3_learning_mode_reports_the_target_of_a_file_link` |
| R3-P1 | `e812780` | path-checks: section "what start_service accepts and mounts (R3-P1)" |
| R3-G1 | `7d1df62`, `9a6da63`, `fb49d18`, `6ad4406` | gateway: `round3_no_body_is_read_without_a_proven_session`, `round3_the_gate_follows_the_brokers_sessions`, `round3_refused_and_stalled_requests_stay_with_their_connection`, `round3_connections_with_a_session_keep_their_places`; limits: `round3_one_host_cannot_fill_the_listener`, `round3_neighbours_in_one_ipv6_64_do_not_share_a_cap`, `round3_a_connection_without_a_session_has_to_leave` |
| R3-G2 | `c5603d1` | gateway: `round3_evicted_content_is_shared_with_responses_in_flight`, `round3_large_static_files_are_limited_and_give_their_place_back` |
| R3-S1 | `9aaaa90`, `b1f31f3` | `shell-confirm.test.js`: the `R3-S1` tests; `shell-native.test.js` |
| R3-S2 | `892e8c3`, `191260e` | gateway: `round3_page_address_must_name_a_view_of_its_app`, `round3_page_address_is_bounded`; `sandbox-channel.test.js`, `shell-channel.test.js`: the `R3-S2` tests |

## P1

| ID | Commit | Test |
|---|---|---|
| R3-P2 | `4886b31` | path-checks: section "the hook (R3-P2)" |
| R3-B2 | `8b39d35` | broker: `round3_file_exec_is_judged_by_the_real_directory`, `round3_rpcd_is_asked_about_the_real_directory_of_a_program` |
| R3-B3 | `d2d55b1`, `9aaaa90` | broker: `round3_write_confirmation_names_the_real_file`, `round3_write_confirmation_is_bound_to_the_real_file`; gateway: `round3_batch_confirmation_names_the_real_target`; `shell-confirm.test.js`, `shell-flows.test.js`: the `R3-B3` tests |
| R3-B4 | `6d74975`, `adf5a97` | `cutover.rs`: `a_listen_address_must_be_able_to_accept_connections`; settings: `round3_server_config_checks_the_unspecified_address_too` |
| R3-B5 | `8b39d35`, `d2d55b1` | broker: `round3_ungranted_writes_do_not_reveal_what_exists`, `round3_ungranted_exec_does_not_reveal_what_exists`, `round3_a_sibling_applet_does_not_run_the_granted_one` |
| R3-G3 | `9b38ca8` | limits: `round3_a_stalled_http2_stream_ends_alone`, `round3_answers_that_nobody_takes_do_not_stay_for_ever` |
| R3-G4 | `9a6da63` | gateway: `round3_a_small_body_of_unknown_length_is_charged_as_small` |
| R3-G5 | `9a6da63` | gateway: `round3_a_document_of_tiny_elements_is_refused_before_it_is_parsed` |
| R3-S3 | `2207a56` | `shell-bridge.test.js`: `R3-S3 a port that only leads back to the shell is no outside address` |
| R3-S4 | `6919e12` | `shell-bridge.test.js`: the `R3-S4` tests |
| R3-S5 | `982043f` | `sandbox-channel.test.js`, `shell-channel.test.js`: the `R3-S5` tests |
| R3-S6 | `36d9eab`, `0b83bae` | `shell-session.test.js`, `shell-flows.test.js`: the `R3-S6` tests |
| R3-S7 | `dc8b23d` | `shell-ui.test.js`: the `R3-S7` tests |
| R3-S8 | `f3445af` | `shell-ui.test.js`: `R3-S8 a list opened in the classic bar keeps no size in the side menu` |
| R3-S9 | `f3445af` | `shell-ui.test.js`: `R3-S9 widening the window closes the drawer of the narrow one` |
| R3-S10 | `f3445af`, `1df7f63` | `shell-ui.test.js`: the `R3-S10` tests; `assets.rs`: `shell_layers_are_ordered` |
| R3-S11 | `b23a487` | `shell-session.test.js`: the `R3-S11` tests |

## P2

| ID | Commit | Test |
|---|---|---|
| R3-B6 | `69ed4f3` | `uci_apply.rs`: `round3_dashboard_stages_only_the_answer_of_the_upgrade_question` |
| R3-B7 | `6d74975`, `adf5a97` | `cutover.rs`: `rollback_waits_for_the_gateway_to_leave_the_web_ports_before_uhttpd_returns`, `an_old_gateway_that_never_exits_is_not_taken_for_a_finished_switch`; settings: `round3_server_config_is_refused_while_a_mode_switch_runs`, `round3_server_changes_need_a_readable_baseline` |
| R3-B8 | `d3414d4`, `e812780`, `4886b31` | `acme.rs`: `a_key_of_another_certificate_is_not_installed`, `a_pem_file_is_not_a_link_and_not_too_long`; settings: `round3_one_file_for_certificate_and_key_is_refused`; path-checks: section "creating and replacing the pair (R3-B8)" |
| R3-B9 | `9a30096`, `3491144` | settings: `round3_tls_status_needs_the_luci_rs_grant`, `round3_server_mode_asks_procd_for_uhttpd`; broker: `round3_command_output_always_fits_the_answer`, `round3_an_administrator_with_a_live_session_stays_known`; `fs_safe.rs`: `a_background_child_dies_with_the_dropped_call_after_the_leader_left` (guard) |
| R3-G6 | `3102284` | e2e: `round3_terminal_proxy_stays_on_this_device`, `round3_terminal_sessions_and_messages_are_bounded` |
| R3-G7 | `c5603d1`, `2049dcc`, `711aba9`, `750ac37`, `dbc34b3` | gateway: `round3_static_documents_cannot_send_data_out`, `round3_upload_is_aborted_when_its_request_is_dropped`, `round3_search_follows_the_present_rights_of_the_session`; `tls.rs`: `reload_with_half_a_pair_reports_the_missing_file`; `shared_buf.rs`: `only_regular_files_within_the_limit_are_read` (new API) |
| R3-S12 | `a848d7f`, `5790d9d` | gateway: `round3_frame_addresses_without_a_page_get_the_stub`; `sandbox-channel.test.js`, `shell-channel.test.js`: the `R3-S12` tests |
| R3-S13 | `cbc8563`, `002f990`, `d952145` | `shell-ui.test.js`, `phone-tables.test.js`: the `R3-S13` tests and `a lease is two lines on a phone` |

## Where the fix differs from the brief

| ID | Difference | Reason |
|---|---|---|
| R3-B1 | A link is followed after a second authorisation of its target, not refused. | Stock LuCI writes through links, for example `/etc/resolv.conf`. |
| R3-B9 (3) | The process guard is not disarmed after `wait()`. | A background child would survive a dropped call again (R2-B11). Only the needless second kill is gone. |
| R3-G1 | The session is proven by the broker (remembered for 60 s), not by the presence of headers. The budget counts per session, connections per full address, and a full listener gives a newcomer the oldest connection without a session. | A header proves nothing, and hosts of a LAN share an IPv6 `/64`. |
| R3-G3 | The time-out of a stream sits in the HTTP/2 executor (160 s), not in the body. | hyper does not poll a body while the peer gives no window. |
| R3-G6 | A foreign `ttyd_upstream` is refused at the connection, not at the start. | One wrong option must not take the whole interface away. |
| R3-S2 | A page talks to the shell over a `MessagePort`. A second `sandbox.ready` mounts the page again (at most 5 times in 10 s) instead of removing it. | Stock LuCI reloads its page after every "Save & Apply"; removing it left an empty page. |
| R3-S3 | An address with `user:password@` still opens. The HTTP port is refused only when luci-rs has replaced stock LuCI. | luci-app-ustreamer uses such addresses; in coexistence the port is stock LuCI. |
| R3-B8 | A pair that cannot be judged (Ed25519, an EC key without its public part) is installed with a warning in the log. | It may well be right, and a refusal would stop renewals. |
| R3-P2 | A refused `state_dir` ends the hook and keeps the installed pair. | The default directory could only hold an older certificate. |
| R3-S13 | The filter row shows on a phone while a filter is set or its field has the focus. | It disappeared while the text was being deleted. |

## Further defects found and fixed

| Defect | Commit |
|---|---|
| LuCI pages reported an error after every successful file write, removal and service action, and left out the steps that follow: Scheduled Tasks did not reload cron, a form that writes a file first (Samba) lost its other settings. Test: `sandbox-channel.test.js`, the last two tests. | `f15ee4f` |
| Removing `/etc`, `/root`, `/overlay` and similar directories, and writing below `/dev` or to `/proc/sysrq-trigger`, asked for no confirmation. | `678bbe9` |
| `file.lstat` was not judged by its path. | `154469b` |
| An upload to a link or device failed only after the transfer. | `c029b0f` |
| A mode switch reported success although the old gateway never left; a failed `uci` call in its rollback went unnoticed. | `6d74975` |
| Saving server settings also stored other staged changes of `luci-rs`; a failed step stayed staged. | `adf5a97` |
| Five wrong passwords of one host locked out its whole IPv6 `/64`. | `3491144` |
| A batch could take longer than the browser waits; a request over 256 KiB ended as "Broken pipe". | `f7ac7d2`, `d2ff25e` |
| The maps of adblock and banIP were refused by the browser. | `2049dcc` |
| LuCI's open tab was lost on every reload of a page. | `191260e` |
| An apply whose answer was lost was not confirmed, so the device rolled it back. | `6a43075` |
| Pages of the shell (Commands, OpenVPN, plugins, Web Server) ignored failed writes and wrote into the next page. | `b1f31f3` |
| A failed log-out looked like a finished one. | `0b83bae` |
| Pending changes, the search and the theme panel stayed over the log-in form. | `ee0f088` |
| Lease lists on a phone had their layout in English only. | `d952145` |
| The Web Server page showed defaults when it could not read the settings, and saving stored them. | `5048074`, `b5096bb` |
| Storing the theme answered success although nothing was stored, and also stored other staged changes. | `0072924` |
| More than eight graphs of luci-app-statistics never appeared; a refused download left no message. | `fca1121`, `12be755` |
| The colour picker of the theme panel was a line of a few pixels. | `2264c53` |
| The gateway did not build for 32-bit MIPS, which the package lists: it used 64-bit atomics. | `f1fc7bb` |
| A large download over a slow line with a long queue (measured from 256 kbit/s to 1 Mbit/s) was cut after 40 to 50 s, because an HTTP/2 ping waited behind it. | `f1fc7bb` |
| A theme that could not be read was replaced by the default one with the next change. | `2fe92f6`, `da38e91` |
| A commit that took longer than 3 s was reported as failed and happened all the same; a port mode could be stored without a switch. | `2fe92f6` |
| When the answer to a confirmation was lost, the shell said that the old configuration was back, although the new one was in force. | `da38e91` |
| An apply from the drawer loaded the page that was open at its end again, with everything typed there; a second click on Save & Apply hid the state of the first. | `da38e91` |
| The theme panel, opened from the System page, could close again with the click that opened it. | `d108a94` |
| The dialog before flashing asked to compare a checksum it did not show, and its longer check boxes, among them the warning about "Force upgrade", ran out of the window. | `f15ee4f`, `42c95c0` |
| The buttons of a long dialog were below the edge of a phone held sideways; a repeated dialog for the server settings showed other values than it sent. | `da38e91` |

## Requested by the owner beside the audit

System > System > Language and Style (`0072924`, `786589a`): the swatches of "Interface Color" can be seen; the colour is one for both interfaces, whichever sets it; "Design" says that it is for the classic interface and leads to the theme panel. Tests: `crates/luci-rs-broker/tests/theme.rs`, `accent.rs`, `shell-theme.test.js`. The language of the interface is a separate task.

## What an administrator may notice

- After the update the interface may have another colour: the one chosen last on LuCI's System page. A colour chosen in the theme panel from now on holds for both interfaces.
- Actions that asked nothing before and ask now: removing one of the directories above, writing below `/dev`.
- The service does not start when `tls_cert` or `tls_key` exists but is no regular file; the system log names it. r10 started with a temporary certificate.
- `ttyd_upstream` must be on this device.
- Changing the theme, the server settings or the certificate is refused while other changes of the same configuration are staged, or while an apply waits for its confirmation. The message says what to do.
- A page address that belongs to no menu entry shows "This page is not available on this device."

## Left open on purpose

- The terminal page (ttyd, R2-G5): postponed by the owner.
- The answer to an upload has a SHA-256 but no MD5; LuCI shows the sums it gets.
- `file.read` and `file.md5` follow a link below a granted pattern without asking about its target.
- A policy cannot stop a document from opening connections by `preconnect`, `dns-prefetch` or WebRTC; see ARCHITECTURE.md 3.2.
- Wildcard menu entries (dockerman), wildcard ACME names, percent-encoded route arguments, query strings of links, the markers on the maps of adblock and banIP.
- The Wi-Fi MAC filter option on the Dashboard: a decision of the owner.
- "Save mtdblock" of System > Backup / Flash Firmware: the broker sends regular files only, so the page gets a refusal, which is shown now.
- On a line that needs minutes for what is queued (256 kbit/s with 512 KiB, 128 kbit/s with 256 KiB), the end of a large download can still be cut after three to four minutes.
- A mode switch whose commit takes longer than 30 s is still reported as failed and may be stored later (3 s before).
- rpcd does not report a commit that could not write the file (full overlay), so the broker cannot either.

## Verification

- The acceptance commands of the brief pass without a warning: 288 Rust tests, `node --check`, `sh -n`, path-checks. The 190 frontend tests pass with Chromium and the LuCI feed of OpenWrt 25.12.6.
- `luci-rs-0.1.0-r11.apk` for x86_64 (SHA-256 `3ffcf4ff66825d88d844dec6929a80c266ccb11ef14d5c7c10e84cd54d852b25`) was installed over r10 on an OpenWrt 25.12.6 virtual machine, beside stock LuCI and in its place. Settings, certificate and key stayed as they were, and the interface came back after a restart of the machine. Save, Apply, the rollback, the change of the port mode, uploads and the stock pages Startup, Scheduled Tasks, SSH-Keys and Flash Firmware were run on it.
- Both programs pass `cargo check` for 32-bit MIPS.
- Not done: r11 has not run on a real router, and no browser other than Chromium was used.
