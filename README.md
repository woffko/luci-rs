# luci-rs

Современный, компактный и безопасный веб-движок и интерфейс для **OpenWrt 25.12+ (`apk`)** на Rust, спроектированный с упором на **нулевую переделку существующих `luci-app-*` пакетов**, строгую песочницу в браузере и нативную расширяемость.

## Ключевые цели

- **Совместимость без правок пакетов:** нативный запуск всех современных JS-приложений OpenWrt 25.12 (`menu.d`, `acl.d`, `view/**/*.js`, `.lmo`, `rpcd-mod-ucode`, `status/include/*.js`) — включая **15/15 (100%)** кастомных и форкнутых `luci-app-*` и **104/107 (97,2%)** официальных `luci-app-*` OpenWrt 25.12 без `uhttpd`, `uhttpd-mod-ubus` и `cgi-io`.
- **Безопасность по умолчанию:**
  - Двухпроцессная изоляция: непривилегированный `luci-rs` (HTTP/TLS/WS, `#![forbid(unsafe_code)]`, **без доступа к `ubusd`**) ↔ `luci-rs-broker` (`root:root`, `SO_PEERCRED`).
  - Реальный `rpcd` `sid` **никогда не покидает `luci-rs-broker`** и не попадает ни в браузер, ни в память веб-сервера.
  - Каждое `luci-app-*` работает в `null`-origin песочнице (`<iframe sandbox="allow-scripts allow-forms allow-downloads">`) за `postMessage` RPC-мостом с **Per-App Capability Firewall**: $\text{Права} = \text{ACL оператора} \cap \text{ACL приложения}$.
- **Современный UI и цветовые оттенки:** единая оболочка, тёмная/светлая темы, цветовые акценты (`blue`, `sky`, `green`, `red`, `yellow`, `orange`, кастомный hex, опциональная подсветка HA-роли) с полной обратной совместимостью с `luci.main.accent` (`luci-color-patch`), централизованный `Pending Changes / Diff / Rollback`.
- **Мультиархитектурность и малый вес:** целевой размер статического musl-бинарника **~2–3 МБ**, RAM в простое **~5–10 МБ**, полная поддержка `aarch64_generic`, `x86_64`, `arm_cortex-*`, `mips`/`mipsel`, `riscv64`.
- **Плавный путь в будущее:** встроенный нативный plugin SDK с механизмом `replaces` позволяет постепенно переводить ключевые сервисы на нативные экраны `luci-rs` по одному, не ломая меню.

## Документация

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — полная архитектура, протоколы, модель безопасности, цветовые темы, нативный SDK, упаковка `apk` и план разработки.
- [docs/COMPATIBILITY_MATRIX.md](docs/COMPATIBILITY_MATRIX.md) — эмпирическая матрица совместимости по результатам статического сканирования **15 кастомных/форкнутых**, **33 целевых официальных**, а также **всех 107 `luci-app-*` и 8 `luci-mod-*`** ветки `openwrt-25.12`.

## Быстрый старт (разработка и тесты)

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# OpenWrt 25.12 Docker-стенд (без --privileged)
cd docker && docker compose up --build
```

## Лицензия

`GPL-2.0-only` (см. [Cargo.toml](Cargo.toml)).
