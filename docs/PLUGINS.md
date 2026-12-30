# Writing a Plugin with Pages and WebSocket Sessions

A plugin is a package that puts a manifest into `/usr/share/luci-rs/apps/<any name>.json`. There are two kinds:

- `"declarative"`: forms and tables described in the manifest. No daemon, see [examples/plugins/](../examples/plugins/).
- `"socket"`: a daemon of the plugin that answers on a Unix socket. It can also bring its own pages and hold WebSocket sessions, for example for a console.

This document describes the second kind with pages and sessions. `<id>` is the `id` of the manifest. `luci-rs` treats every plugin alike: names of profiles, their meaning and what the daemon does with a session are the plugin's own matter.

## 1. Who Does What

| Part | Task |
|---|---|
| Gateway (`luci-rs`) | Serves the pages, checks origin and session, carries frames between browser and daemon, stops frames that a browser must not send. It never sees the key. |
| Broker (`luci-rs-broker`) | Checks the rights of the account, asks for the password and the confirmation, signs the ticket, tells the daemon when a web session has ended. |
| Shell | Shows the page in a frame and asks the operator for the page, so that the page needs no field for the password and no dialog of its own. That is no protection from the page, see [Pages](#4-pages). |
| Daemon of the plugin | Checks the ticket itself, opens the session, enforces its own limits. |

The daemon must not trust the gateway. The gateway only carries the ticket; what counts is the signature of the broker and what the ticket says.

Password and confirmation guard against a mistake, a forgotten tab and a session that somebody else got hold of. They do not guard against the pages of a plugin: these have the origin of the shell, so a hostile one could draw the dialog itself, read what is typed into the real one, or approve a confirmation in the operator's name.

## 2. Manifest

```json
{
  "id": "example-console",
  "title": "Console",
  "route": "admin/services/example-console",
  "order": 60,
  "app_id": "example-console",
  "required_acl": ["example-console-view"],
  "kind": {
    "type": "socket",
    "socket_path": "/var/run/luci-rs-plugins/example-console/plugin.sock",
    "ws_socket": "/var/run/luci-rs-plugins/example-console/plugin.sock",
    "static_dir": "/usr/share/luci-rs/apps/example-console/www",
    "ticket_key_path": "/var/run/luci-rs-broker-keys/example-console.key",
    "ws_profiles": {
      "view": { "acl": "example-console-view" },
      "admin": { "acl": "example-console-admin", "step_up": true, "confirm": true }
    }
  }
}
```

| Field | Rule |
|---|---|
| `app_id` | The name of the plugin for the menu and the rights. It is the ACL group that `/action` needs when `required_acl` is empty. |
| `required_acl` | ACL groups the account needs to see the menu entry and to use `/action`. The WebSocket looks at the groups of the profiles only. If a file in `/usr/share/luci/menu.d` has the same route, that entry stays as it is, with its own title, order and ACL groups, and only opens the plugin: name the same groups in both. |
| `socket_path` | Must be there. Below `/var/run/luci-rs-plugins`; takes the requests of `POST /api/plugins/<id>/action`, see below. A daemon that only holds sessions may name its `ws_socket` here. |
| `static_dir` | `/usr/share/luci-rs/apps/<id>/www` or a directory below it. The directory carries the `id` exactly, and there is no symbolic link anywhere below `/usr/share/luci-rs/apps`. |
| `ws_socket` | Below `/var/run/luci-rs-plugins`. |
| `ticket_key_path` | A file directly in `/var/run/luci-rs-broker-keys`. |
| `ws_profiles` | Name to `acl`, `step_up`, `confirm`; at most 16. |
| `ws_acl_groups`, `require_step_up` | For a plugin without profiles: each group is a profile of its own name, and `require_step_up` asks for the password. |

`ws_socket` needs a `ticket_key_path` and at least one profile or group. A manifest that breaks a rule is refused as a whole, with a line in the log.

For `POST /api/plugins/<id>/action` with `{"action": "…", "payload": …}` the gateway connects to `socket_path`, writes one line of JSON, `{"plugin_id", "action", "username", "readonly", "payload"}`, and reads one line, `{"ok": true, "result": …}` or `{"ok": false, "error": "…"}`, of at most 2 MiB within 15 s. With `readonly` the daemon must refuse everything that changes something. It is set unless the account has `write` on every group of `required_acl`; a group without a `write` section makes it `true` for everybody, root included.

The route is a menu entry of its own. An entry named in `replaces` leaves the menu and the search together with the pages below it, and links to them open the plugin, for accounts that may open both. An account that may not open the plugin sees neither of them. The entry stays in the menu, and opens the plugin, when a page of another package is below it, or when the menu has no section for the route of the plugin. Of two plugins that replace each other, the one whose `id` sorts first stays. If the package also ships a page for stock LuCI, use the same route in both.

### Rights

A profile is allowed when rpcd grants the session `read` on the ACL group of the profile. An account with `list read '*'` has that for every group that has a `read` section with at least one entry; an empty section grants nothing, not even to root. If the group needs no other right, let it name itself: `"read": { "access-group": { "example-console-view": [ "read" ] } }`. For a profile that can change the system, put the right into `write`, so that only accounts with write rights on the group get it:

```json
{
  "example-console-admin": {
    "description": "Open the console with full rights",
    "write": { "access-group": { "example-console-admin": [ "read" ] } }
  }
}
```

### Making It Known

Gateway and broker read the manifests at their start and on `SIGHUP`, rpcd reads the ACL files at a log-in and at a reload. A package has to tell all three, after the installation and after the removal:

```sh
/etc/init.d/rpcd reload
/etc/init.d/luci-rs-broker reload
/etc/init.d/luci-rs sighup
```

Without the first line, accounts that are signed in do not have the new groups. The menu of an open browser tab changes when the tab is loaded again.

A directory below `/var/run/luci-rs-plugins` belongs to one plugin. Take one of your own, named after your `id` or your daemon. Of two manifests with a socket in the same directory, the one whose file name comes first in the alphabet keeps it, whichever was installed first; the other is refused, and so is a connection if the socket, or a directory on the way to it, is a symbolic link.

`/var/run/luci-rs-plugins` is mounted into the jail of the gateway when the gateway starts. The init script of `luci-rs` creates it first, so a plugin that is installed later works without a restart. Do not delete or replace that directory; create a directory of your own in it.

### Who May Reach the Socket

The gateway connects as user and group `luci-rs`, the broker as root. The group needs search rights on the directory of the plugin and write rights on the socket, for example `2750 root:luci-rs` and `0660`. If the browser gets 502 `the plugin is not running` and the log says `Permission denied`, this is the reason.

`/var/run/luci-rs-plugins` itself is `0750 root:luci-rs`. A daemon that does not run as root therefore needs `luci-rs` as a further group and a directory that belongs to its own user, or it binds the socket before it gives up its rights.

## 3. The Key

The daemon or its init script makes the key, for example 32 random bytes as hex. `luci-rs` does not create `/var/run/luci-rs-broker-keys`, and it is gone after a restart of the device: the init script of each plugin creates it if it is missing, as `0711 root:root`. The broker reads the file anew for every ticket and accepts it only if it

- is a regular file, not a link, and belongs to root,
- has 32 to 1024 bytes, not counting a line end at the end of the file,
- gives no rights to others, is not writable by the group, and does not belong to the group `luci-rs` with group read rights.

So a daemon that does not run as root gets its key as `0640 root:<own group>`. The directory is shared by all plugins and is not part of the gateway's jail. Do not take it over for the group of one plugin.

## 4. Pages

`GET /app/<id>/<file>`, and `/app/<id>/` for `index.html`, serve `static_dir` to a browser with a live session. The headers are `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: SAMEORIGIN` and

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline';
  font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'
```

So there is no inline script, no `eval` and nothing from another host. The shell loads `/app/<id>/index.html?mode=luci-rs` in `<iframe sandbox="allow-scripts allow-same-origin">`. That also means: no forms that are submitted (not even a `submit` event; use buttons with click handlers), no `alert`, `confirm` or `prompt`, no downloads and no new windows. The frame has the whole width of the window next to the menu. The path above it begins 12 px from the left edge, a good place for a heading of the page too.

**A page of a plugin is as trusted as the shell itself.** It has the origin of the web interface and could reach into it. LuCI applications run in frames without an origin for that reason; a plugin does not. Only packages that may be trusted with root should bring such pages, which holds for every package that installs a daemon.

The shell speaks only with pages below `/app/<id>/` of the plugin that the operator has opened. When the frame goes anywhere else, to another plugin for example, or when a page of it cannot be loaded, the shell closes it and says so. This keeps plugins apart that behave, and nothing more. Links to other places do not belong into the frame.

### Messages

All messages are objects sent with `postMessage` to the own origin. Both sides check `event.origin` and `event.source`.

| From | Message | When |
|---|---|---|
| Shell | `{type: "luci-rs:theme", mode, surface, dark, colors}` | After the frame has loaded and on every change. `mode`: `auto`, `light`, `dark`. `surface`: the name of the palette; there may be new ones. `dark`: whether the colours are dark ones now. `colors`: the colours in force, as CSS values: `canvas`, `surface`, `elevated`, `subtle`, `input`, `border`, `border_strong`, `text`, `text_secondary`, `text_muted`, `accent`, `on_accent`. `accent` is the colour of a button and `on_accent` that of the text on it. A page that uses these needs no palettes of its own. Corners are not part of the message: luci-rs has 4 px for labels, 6 px for buttons and fields, 8 px for cards and dialogs. |
| Shell | `{type: "luci-rs:csrf", csrf}` | After the frame has loaded. |
| Page | `{type: "luci-rs:plugin:step-up-required", profile}` | The ticket request was answered with `step_up_required`. |
| Page | `{type: "luci-rs:plugin:confirm-required", profile, confirm_id}` | The ticket request was answered with `requires_confirm`. `profile` is the one that was requested. |
| Page | `{type: "luci-rs:plugin:session-ended"}` | A request was answered with 401, or with 403 `invalid CSRF token`. The shell looks at the session itself. It shows the log-in form if the session has ended, and loads the whole tab again if somebody has signed in anew in another one. |
| Shell | `{type: "luci-rs:plugin:step-up-verified", profile}` | The password was right. Ask for the ticket again. |
| Shell | `{type: "luci-rs:plugin:confirmed", profile, confirm_id}` | The operator agreed. Ask for the ticket again with this `confirm_id`. |
| Shell | `{type: "luci-rs:plugin:cancelled", profile}` | No agreement: the operator said no, another question was open, or the check failed. In the last case the shell shows the reason. |

A question belongs to the document that asked it. It ends when the page loads itself again. While the session lives, the shell never loads the page of a plugin again by itself, for example after Save & Apply, because a session would end with it. If the page shows settings, it has to read them again itself.

## 5. The Ticket

```
POST /api/plugins/<id>/ws-ticket
Content-Type: application/json
X-CSRF-Token: <token>

{"requested_profile": "admin", "confirm_id": null}
```

| Status | Answer |
|---|---|
| 200 | `{"ok": true, "status": 200, "result": {"ticket": "<ticket>"}}` |
| 428 | `{"ok": false, "status": 428, "error": "…", "result": {"step_up_required": true}}`: the password was not entered within the last 120 s. |
| 428 | `{"ok": false, "status": 428, "error": "…", "requires_confirm": true, "confirm_id": "…", "result": {"plugin": "…", "profile": "…"}}` |
| other | `error` says why: 401 no session or no `X-CSRF-Token` in the request (so wait for `luci-rs:csrf`), 403 wrong token, origin or missing right, 404 no such plugin, 502 and 503 the device could not do it. |

The password is asked before the confirmation. An approved confirmation is good for one ticket of the same plugin and profile. The dialog names the plugin that is open and the `profile` of the message, and the broker approves a `confirm_id` only if it was given out for exactly these two. For any other the page gets `luci-rs:plugin:cancelled`, and the shell shows the reason.

The ticket is `base64url(payload) "." base64url(mac)`, without padding, with

```
mac = HMAC-SHA256(key, "luci-rs-plugin-ws-ticket-v1\n" + base64url(payload))
```

The payload is JSON:

| Field | Meaning |
|---|---|
| `v` | 1 |
| `jti` | 32 hex digits, different in every ticket. The daemon must accept each one only once. |
| `iat`, `exp` | Unix time in seconds; `exp` is `iat` + 30. |
| `plugin_id` | `<id>`. The daemon must refuse another one. |
| `session_id` | Public id of the web session. Not the cookie. |
| `username`, `client_ip` | For the log of the daemon. |
| `allowed_profiles`, `requested_profile` | What the account may use, and what it asked for. |
| `step_up` | Whether the password was entered again in this web session within the last 120 s. One entry counts for every ticket in that time, whatever the profile. |

## 6. The WebSocket

`GET /ws/app/<id>` needs the session cookie, the own `Origin` and the right to at least one profile of the plugin. Without that right the answer is 403, and the daemon hears nothing of it. Every message is binary and one frame: one byte tag and the payload, at most 65537 bytes. On the Unix socket each frame has its length in front, as 32 bits, big endian.

| Tag | Content | Browser to daemon | Daemon to browser |
|---|---|---|---|
| `0x00` | Data | yes | yes |
| `0x01` | Size as JSON, `{"cols": 120, "rows": 36}` | yes | no |
| `0x02` | Flow control: `0x01` stop, `0x00` go on | yes | no |
| `0x03` | State as JSON | no | yes |
| `0x04` | Control as JSON with `op` | `open_session`, `kill_session` | yes |

- The first message must be `0x04` with `{"op": "open_session", "ticket": "…", …}` and must come within 5 s. It has at most 8 KiB, tag included. A ticket takes up to 2.5 KiB of that; the rest is for a few dozen fields of the plugin, not for long lists.
- Later only `0x04` with `{"op": "kill_session"}` is allowed, with no other key and in at most 256 bytes. The daemon gets the first one; the gateway drops any that follow.
- The gateway reads a `0x04` payload and writes it anew. The daemon sees every key once.
- A frame that a browser must not send ends the connection with close code 1008 and a reason, a text message with 1003. A message over 1 MiB just ends the connection.
- Close code 1000 means that the connection to the daemon has ended, also when it has crashed; a daemon that ends a session as planned should say so in a state message (`0x03`) first. 1008 with `session ended` that the web session is over, 1011 that the daemon does not answer as described here.
- Data from the browser keeps the web session alive, output does not.
- The gateway pings the browser every 30 s. Without a sign of life for 90 s, or if the browser takes no output for as long, the connection ends. Taking output is a sign of life. The daemon sees nothing of the pings.
- After `kill_session` the daemon has 5 s to end the session, then the gateway closes the connection. The time in which a slow browser holds up the last output does not count, up to 90 s in all.
- Sessions count together with the other WebSockets: 8 in all, 4 for one address.

Everything from the browser arrives in order, also what it sends right before it closes the connection; the daemon has 2 s to take that. "Go on" and `kill_session` are therefore behind the input that was sent before them. A daemon that stops reading its socket while the output is stopped locks itself up: the program waits for its output, the daemon for the program, and the "go on" is never read. Go on reading while the output is stopped, and take the stop as lifted when your queue for input is full. The gateway keeps up to 1 MiB of input that the daemon does not take. When that is full and the daemon has taken nothing for 90 s, the session ends with 1011 `the plugin takes no input`. The gateway notices only larger steps, so a daemon that reads less than about 2 KB/s then counts as one that takes nothing.

A frame may arrive at the daemon in pieces, with pauses between them. Read into a buffer that outlives the wait; a `read_exact` inside `select!` loses what it has read when another branch wins.

## 7. When the Web Session Ends

On sign-out, revocation and expiry, and for the other sessions of an account whose password is changed in the web interface, the broker connects to `ws_socket` and sends one frame for each session. It does the same for all live web sessions when it stops, since they end with it, and for a plugin that a reload takes out or gives another socket or key. A plugin is told only of web sessions that got a ticket for it; for the others it cannot have anything open:

```
0x04 {"op": "revoke_session", "signed_revoke": "<payload>.<mac>"}
```

It is signed like a ticket, with `luci-rs-plugin-ws-revoke-v1\n` in place of the first line. The payload has `v`, `jti`, `iat`, `exp`, `plugin_id` and `session_id`. The broker waits up to 500 ms for one frame as the answer and logs an `error`.

There are at most 16 of these connections to one daemon at a time; the other notices wait for their turn, and none is left out. Only a broker that stops waits no longer than 2 s for all of them together. While 64 or more are under way or waiting, the plugin gets no new tickets: the browser gets 503, and the system log says why.

The daemon has to end every session with that `session_id`. A ticket that was signed just before stays valid for up to 30 s, so the daemon has to remember the `session_id` for that long and refuse tickets that name it.

There is no notice when the broker crashes, when the daemon cannot be reached, or after `passwd` in a shell, which ends no web session. The gateway then closes the connection at its next look at the web session, within 30 s. For the rest the daemon needs limits of its own: a time without input and a longest duration.
