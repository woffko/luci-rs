# OpenWrt 25.12 Lab for `luci-rs`

Local container lab for testing `luci-rs` and `luci-rs-broker` alongside real OpenWrt `ubusd`, `rpcd`, `luci-base`, and installed `luci-app-*` packages.

> **Security note:** Run the container **without `--privileged`** to protect the host watchdog and hardware devices.

## Running

```bash
cd docker
docker compose up --build
```

Once started, open `https://127.0.0.1:8443` and sign in as `root` with an empty password. To use a password, set one in the running container:

```bash
docker compose exec openwrt-lab passwd root
```

The lab starts the gateway directly, without the init script, so no certificate is stored: a temporary self-signed ECDSA certificate is generated at every start unless `/etc/luci-rs/cert.pem` and `/etc/luci-rs/key.pem` exist. The key has to be readable by the group `luci-rs`.

## What It Is Not

Only `ubusd`, `rpcd`, the broker and the gateway run in the container. `procd`, `netifd` and the init scripts do not, so there is no `ujail` around the gateway, and pages that ask for the state of the system, the network or the services stay empty or report an error. Moving to port 443 and the start of services need a virtual machine or a router.

## Translations

The image has no `luci-rs` catalogs, so with a LuCI language pack in the container the shell stays mostly English. To see the translations, compile them with the `po2lmo` of an OpenWrt SDK and copy the results, for example `po2lmo openwrt/luci-rs/po/ru/luci-rs.po luci-rs.ru.lmo`, to `/usr/share/luci-rs/i18n/` in the container.

## Testing Custom & Third-Party `luci-app-*` Packages

1. By default the lab runs with `LUCI_RS_POLICY_MODE=learning`, logging out-of-policy RPC calls along with minimal suggested `acl.d` JSON diffs.
2. Switch to `LUCI_RS_POLICY_MODE=enforcing` in `docker-compose.yml` to test strict Capability Firewall enforcement.
3. To test local packages (e.g. [`luci-app-kea`](https://github.com/woffko/luci-app-kea), [`luci-app-haproxy-advanced`](https://github.com/woffko/luci-app-haproxy-advanced), [`luci-app-network-topology`](https://github.com/woffko/network-topology)), mount their `htdocs/luci-static/resources/...`, `root/usr/share/luci/menu.d/...`, and `root/usr/share/rpcd/acl.d/...` directories read-only into the container.
