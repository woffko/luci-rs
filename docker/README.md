# OpenWrt 25.12 Lab for `luci-rs`

Локальный Docker-стенд для проверки `luci-rs` + `luci-rs-broker` с настоящими `ubusd`, `rpcd`, `luci-base` и установленными `luci-app-*` пакетами.

> **Важно:** контейнер намеренно запускается **без `--privileged`** (защита от доступа к хостовому watchdog и устройствам).

## Запуск

```bash
cd docker
docker compose up --build
```

После старта интерфейс доступен по адресу `https://127.0.0.1:8443` (самоподписанный TLS-сертификат генерируется автоматически, если `/etc/uhttpd.{crt,key}` отсутствуют).

## Тестирование сторонних и кастомных `luci-app-*`

1. По умолчанию стенд стартует с `LUCI_RS_POLICY_MODE=learning` — вызовы вне `acl.d` логируются с готовым JSON-диффом.
2. После проверки переключите `LUCI_RS_POLICY_MODE=enforcing` в `docker-compose.yml`.
3. Для монтирования локальных `luci-app-*` (например, `luci-app-kea`, `luci-app-haproxy-advanced`, `luci-app-network-topology`) добавьте read-only volume-бинды на `/www/luci-static/resources/view/...`, `/usr/share/luci/menu.d/...` и `/usr/share/rpcd/acl.d/...`.
