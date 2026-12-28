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
| Shell | Shows the page in a frame and asks the operator. The password never passes through the page. |
| Daemon of the plugin | Checks the ticket itself, opens the session, enforces its own limits. |

The daemon must not trust the gateway. The gateway only carries the ticket; what counts is the signature of the broker and what the ticket says.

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
| `static_dir` | `/usr/share/luci-rs/apps/<id>/www` or a directory below it. The directory carries the `id` exactly, and there is no symbolic link anywhere below `/usr/share/luci-rs/apps`. |
| `ws_socket` | Below `/var/run/luci-rs-plugins`. |
| `ticket_key_path` | A file directly in `/var/run/luci-rs-broker-keys`. |
| `ws_profiles` | Name to `acl`, `step_up`, `confirm`; at most 16. |
| `ws_acl_groups`, `require_step_up` | For a plugin without profiles: each group is a profile of its own name, and `require_step_up` asks for the password. |

`ws_socket` needs a `ticket_key_path` and at least one profile or group. A manifest that breaks a rule is refused as a whole, with a line in the log.

The route is a menu entry of its own. `replaces` does not hide the entry it names, it only makes that entry open the plugin. If the package also ships a page for stock LuCI, use the same route in both.

### Rights

A profile is allowed when rpcd grants the session `read` on the ACL group of the profile. An account with `list read '*'` has that for every group that has a `read` section. For a profile that can change the system, put the right into `write`, so that only accounts with write rights on the group get it:

```json
{
  "example-console-admin": {
    "description": "Open the console with full rights",
    "write": { "access-group": { "example-console-admin": [ "read" ] } }
  }
}
```

### Making It Known

Gateway and broker read the manifests at their start and on `SIGHUP`. A package has to tell both, after the installation and after the removal:

```sh
/etc/init.d/luci-rs-broker reload
/etc/init.d/luci-rs sighup
```

`/var/run/luci-rs-plugins` is mounted into the jail of the gateway when the gateway starts. The init script of `luci-rs` creates it first, so a plugin that is installed later works without a restart. Do not delete or replace that directory; create a directory of your own in it.

## 3. The Key

The daemon or its init script makes the key, for example 32 random bytes as hex. The broker reads the file anew for every ticket and accepts it only if it

- is a regular file, not a link, and belongs to root,
- has 32 to 1024 bytes, without line ends at the end of the file,
- gives no rights to others, is not writable by the group, and does not belong to the group `luci-rs` with group read rights.

`/var/run/luci-rs-broker-keys` is shared by all plugins and is not part of the gateway's jail. Do not take it over for the group of one plugin.

## 4. Pages

`GET /app/<id>/<file>`, and `/app/<id>/` for `index.html`, serve `static_dir` to a browser with a live session. The headers are `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline';
  font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'
```

So there is no inline script, no `eval` and nothing from another host. The shell loads `/app/<id>/index.html?mode=luci-rs` in `<iframe sandbox="allow-scripts allow-same-origin">`.

**A page of a plugin is as trusted as the shell itself.** It has the origin of the web interface and could reach into it. LuCI applications run in frames without an origin for that reason; a plugin does not. Only packages that may be trusted with root should bring such pages, which holds for every package that installs a daemon.

### Messages

All messages are objects sent with `postMessage` to the own origin. Both sides check `event.origin` and `event.source`.

| From | Message | When |
|---|---|---|
| Shell | `{type: "luci-rs:theme", mode, surface}` | After the frame has loaded and on every change. `mode`: `auto`, `light`, `dark`. `surface`: `neutral`, `sand`, `tokyo-night`, `catppuccin-mocha`. |
| Shell | `{type: "luci-rs:csrf", csrf}` | After the frame has loaded. |
| Page | `{type: "luci-rs:plugin:step-up-required", profile}` | The ticket request was answered with `step_up_required`. |
| Page | `{type: "luci-rs:plugin:confirm-required", profile, confirm_id}` | The ticket request was answered with `requires_confirm`. |
| Shell | `{type: "luci-rs:plugin:step-up-verified", profile}` | The password was right. Ask for the ticket again. |
| Shell | `{type: "luci-rs:plugin:confirmed", profile, confirm_id}` | The operator agreed. Ask for the ticket again with this `confirm_id`. |
| Shell | `{type: "luci-rs:plugin:cancelled", profile}` | The operator said no, or another question was open. |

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
| other | `error` says why: 401 no session, 403 wrong token, origin or missing right, 404 no such plugin, 502 and 503 the device could not do it. |

The password is asked before the confirmation. An approved confirmation is good for one ticket of the same plugin and profile.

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
| `step_up` | Whether the password was entered for this ticket. |

## 6. The WebSocket

`GET /ws/app/<id>` needs the session cookie and the own `Origin`. Every message is binary and one frame: one byte tag and the payload, at most 65537 bytes. On the Unix socket each frame has its length in front, as 32 bits, big endian.

| Tag | Content | Browser to daemon | Daemon to browser |
|---|---|---|---|
| `0x00` | Data | yes | yes |
| `0x01` | Size as JSON, `{"cols": 120, "rows": 36}` | yes | no |
| `0x02` | Flow control: `0x01` stop, `0x00` go on | yes | no |
| `0x03` | State as JSON | no | yes |
| `0x04` | Control as JSON with `op` | `open_session`, `kill_session` | yes |

- The first message must be `0x04` with `{"op": "open_session", "ticket": "…", …}` and must come within 5 s. Later only `0x04` with `kill_session` is allowed.
- The gateway reads a `0x04` payload and writes it anew. The daemon sees every key once.
- A frame that a browser must not send ends the connection with close code 1008 and a reason, a text message with 1003.
- Close code 1000 means that the daemon has ended the session, 1008 with `session ended` that the web session is over, 1011 that the daemon does not answer as described here.
- Data from the browser keeps the web session alive, output does not.
- Sessions count together with the other WebSockets: 8 in all, 4 for one address.

A frame may arrive at the daemon in pieces, with pauses between them. Read into a buffer that outlives the wait; a `read_exact` inside `select!` loses what it has read when another branch wins.

## 7. When the Web Session Ends

On sign-out, revocation, a changed password or expiry the broker connects to `ws_socket` and sends one frame:

```
0x04 {"op": "revoke_session", "signed_revoke": "<payload>.<mac>"}
```

It is signed like a ticket, with `luci-rs-plugin-ws-revoke-v1\n` in place of the first line. The payload has `v`, `jti`, `iat`, `exp`, `plugin_id` and `session_id`. The broker waits up to 500 ms for one frame as the answer and logs an `error`.

The daemon has to end every session with that `session_id`. A ticket that was signed just before stays valid for up to 30 s, so the daemon has to remember the `session_id` for that long and refuse tickets that name it.
