# Техническое задание на независимый внешний аудит `luci-rs`

> **Кому:** Внешнему независимому аудитору (Security / Architecture / Rust / OpenWrt 25.12)  
> **Объект аудита:** Репозиторий `/home/w0w/luci-rs` (все ветки/коммиты до текущего `HEAD`)  
> **Куда записать итоговый отчёт:** **`/home/w0w/luci-rs/docs/AUDIT_REPORT.md`**  
> **Режим аудита:** Zero-trust / Adversarial Review — **ни одно утверждение из `docs/ARCHITECTURE.md` или комментариев не принимается на веру**; каждая гарантия безопасности и совместимости должна быть проверена непосредственно по исходному коду и воспроизводимым тестам.

---

## 1. Контекст проекта и модель угроз

`luci-rs` — полностью написанный на Rust веб-сервер, брокер привилегий и браузерная песочница для **OpenWrt 25.12+ (`apk`)**, призванный заменить `uhttpd` + `uhttpd-mod-ubus` + `cgi-io` + темы LuCI с сохранением совместимости с неизменёнными пакетами `luci-app-*` (15 кастомных/форкнутых + 33 целевых официальных + остальная экосистема OpenWrt 25.12) на 5 семействах архитектур (`aarch64`, `x86_64`, `arm`, `mips`/`mipsel`, `riscv64`).

### Заявленные границы доверия (Trust Boundaries), которые нужно проверить на пробой

1. **Недоверенный браузерный код внутри песочницы** (`<iframe sandbox="allow-scripts allow-forms allow-downloads">` без `allow-same-origin` — в т.ч. 31 реальный пакет LuCI с `innerHTML`) → **Trusted App Shell** (мост `postMessage` + `channelNonce` + out-of-iframe подтверждения).
2. **Сеть LAN / Management (HTTP/HTTPS/WSS)** → **Непривилегированный шлюз `luci-rs`** (`user=luci-rs:luci-rs`, `ujail`, `CAP_NET_BIND_SERVICE`, `#![forbid(unsafe_code)]`, **без `/usr/share/acl.d/` и без доступа к `/var/run/ubus`**).
3. **Шлюз `luci-rs`** → **Привилегированный брокер `luci-rs-broker`** (`user=root:root`, сокет `/var/run/luci-rs-broker/broker.sock` с `0750 root:luci-rs`, проверка `SO_PEERCRED`, хранение `cookie <-> rpcd_sid` исключительно в памяти брокера, Per-App Capability Firewall `OperatorACL ∩ AppPolicy`).
4. **Брокер `luci-rs-broker`** → **`ubusd` / `rpcd` / файловая система роутера / подпроцессы** (`blobmsg`, `O_NOFOLLOW`, staging `0700 root:root`, `run_bounded_command`).
5. **Шлюз `luci-rs`** → **Локальный `ttyd`** (`/ws/app/ttyd`) и **внешние Unix-сокетные плагины** (`/var/run/luci-rs-plugins/*`).

---

## 2. Инвентарь файлов в объёме аудита

- **Документация:** `README.md`, `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY_MATRIX.md`
- **Workspace и CI:** `Cargo.toml`, `.cargo/config.toml`, `.github/workflows/ci.yml`
- **Rust-крейты:**
  - `crates/luci-rs-ubus/src/{lib,blob,client}.rs` — бинарный кодек `ubus`/`blobmsg` и async-клиент
  - `crates/luci-rs-lmo/src/{lib,plural,negotiate}.rs` — парсер `.lmo`, вычислитель `Plural-Forms`, `Accept-Language`
  - `crates/luci-rs-policy/src/{lib,accent,acl,menu,firewall}.rs` и `tests/corpus_check.rs` — парсеры `menu.d`/`acl.d`, Capability Firewall, CSP-профили, `luci.main.accent`
  - `crates/luci-rs-broker/src/{lib,main,peercred,protocol,session,fs_safe,ubus_bridge,server}.rs` — привилегированный брокер (единственный файл с `unsafe` — `peercred.rs`)
  - `crates/luci-rs-plugin-sdk/src/lib.rs` — декларативные и сокетные нативные плагины
  - `crates/luci-rs-gateway/src/{lib,main,config,broker_client,security,js_wrap,tls,ws_proxy,assets,routes}.rs` и `tests/gateway_e2e.rs` — HTTP/2 + `rustls` HTTPS + WS-прокси + JS-обёрточник
- **Фронтенд (встроенный через `include_str!`):**
  - `frontend/shell/{index.html,shell.css,shell.js}`
  - `frontend/sandbox/shim.js`
  - `frontend/themes/{tokens.css,luci-rs-compat.css}`
- **OpenWrt 25.12 Packaging & Примеры & Lab:**
  - `openwrt/luci-rs/Makefile`, `openwrt/luci-rs/files/{luci-rs.config,luci-rs.init,luci-rs-broker.init,luci-rs.capabilities,luci-rs.uci-defaults,luci-rs.keep}`
  - `examples/plugins/{avahi.json,wol.json}`
  - `docker/{Dockerfile.openwrt-25.12,docker-compose.yml,entrypoint.sh,README.md}`

---

## 3. Обязательный чеклист направлений аудита (10 областей)

Проверьте каждую область целенаправленно на реальные уязвимости, логические ошибки, race conditions, DoS и несовместимости с OpenWrt 25.12:

### A1. Разделение привилегий, `SO_PEERCRED`, `ujail` и FFI
- Проверьте все `unsafe`-блоки в `crates/luci-rs-broker/src/peercred.rs`: корректность типов `libc` на `x86_64`, `aarch64`, `armv7`, `mips`/`mipsel` (в т.ч. беззнаковый `c_char`, big-endian, `getsockopt(SO_PEERCRED)`, `kill(-pgid, SIGKILL)` при `pgid <= 0`!).
- Проверьте `openwrt/luci-rs/files/luci-rs.init` и `luci-rs-broker.init`:
  - Действительно ли `luci-rs-broker` работает от `root:root` и не создаёт файлы с группой `luci-rs`?
  - Работает ли `procd_add_jail` + `SIGHUP` перезагрузка TLS-сертификата при обновлении `acme.sh` (особенно если `/etc/uhttpd.crt` — symlink или заменяется через `rename`)?
  - Может ли `luci-rs` подключиться к `ubusd`?
  - Может ли скомпрометированный `luci-rs` (имеющий доступ к `broker.sock`) злоупотребить API брокера без валидной сессии?

### A2. Протокол `ubus` / `blobmsg` (`crates/luci-rs-ubus`)
- Бинарная совместимость с реальным OpenWrt `ubusd` на little-endian и big-endian (`mips`): заголовки `ubus_msghdr`, `blob_attr`, `blobmsg_hdr`, выравнивание `pad4`, порядок байт `u16`/`u32`/`u64`/`f64`, bool, table, array.
- Обработка некорректных/вредоносных фреймов: integer overflow, `MAX_DEPTH`, `MAX_MSG_LEN`, встроенный `\0`, `seq` spoofing, защита от бесконечного чтения и зависания.
- Корректность различения `Phase::Lookup` vs `Phase::Invoke` при рестарте `rpcd`.

### A3. Аутентификация, сессии, CSRF и Rate Limiting
- Может ли реальный `rpcd_sid` или raw `cookie` утечь в браузер, JSON-ответы, ошибки или логи?
- Проверить fail-closed decoy-проверку при логине (`rpcd_login`) на edge cases.
- Проверить `RateLimiter`: обход через параллельные запросы, `X-Forwarded-For`, IPv6 `/64` бакетинг, переполнение `MAX_TRACKED_IPS`, локаут легитимных пользователей (DoS).
- Проверить CSRF и `Origin`/`Sec-Fetch-Site` на **всех** мутирующих эндпоинтах (`POST /api/auth/logout`, `/api/app/*`, `/api/theme`, `/api/native/commands/run`, `/api/plugins/*/action`, `/api/auth/sessions/revoke`).
- Проверить дизайн флага `shell_confirmed`: может ли скомпрометированный клиент/скрипт напрямую передать `shell_confirmed: true` в обход модального подтверждения Trusted Shell? Требуется ли серверный challenge/re-auth токен вместо булевого флага?

### A4. Per-App Capability Firewall (`crates/luci-rs-policy` + `ubus_bridge.rs` + `server.rs`)
- Проверить `extract_rpc_checks`, `group_allows`, `glob_match`, `canonical_clean_path`:
  - Возможен ли обход через `file.exec` (подстановка опасных аргументов в разрешённую команду, разделители, symlink)?
  - Возможен ли обход `app_id` (например, вызов `/api/app/luci-rs-shell/rpc` или `/api/app/luci-app-filemanager/rpc` из другого контекста)?
  - Не создаёт ли `MinimalBaseRead` или `app_compat_overlay` лишних прав или утечки чувствительных данных?
  - Проверить `uci.apply` / `uci.commit` / `uci.revert` и `session.access` пересечение.
  - Проверить взаимодействие `Learning` vs `Enforcing` vs `AdminUnrestricted`.

### A5. Песочница браузера, CSP, `postMessage`, Zero-Eval `js_wrap` и XSS
- Проверить `js_wrap.rs`: можно ли сломать или обойти парсер `'require ...';` через блочные комментарии `/* ... */`, многострочные template literals `` `...` ``, строковые литералы или спецсимволы в `module_id`?
- Проверить `frontend/sandbox/shim.js` и `frontend/shell/shell.js`:
  - Проверка `ev.source`, `nonce`, утечки при `postMessage(..., "*")` (для `null`-origin targetOrigin вынужденно `"*"` — оценить риски и способы защиты).
  - Наличие XSS / DOM-инъекций / прототипного загрязнения (`__proto__`) в `shell.js` и `shim.js` (включая рендер `openDeclarativePlugin`, `openNativeOpenVpn`, `openNativeCommands`, `cmdk`, `navTree`).
  - Реальная совместимость `shim.js` (`SandboxedXHR`, `fetch`, `FormData`, `localStorage`, `document.cookie`, `L.require`, `new _class()`) с реальными пакетами OpenWrt 25.12 (`form.js`, `ui.js`, `network.js`, `firewall.js`, `luci-app-kea`, `luci-app-tcpdump`, `luci-app-filemanager`, `luci-app-adblock`, `luci-app-ttyd`).
- Проверить CSP заголовки в `security.rs` (Shell и все профили `CspProfile`).

### A6. Файловые операции, `cgi-{upload,download,exec,backup}` и `RunConfiguredCommand`
- **Особое внимание к `handle_run_configured_command`** (`crates/luci-rs-broker/src/server.rs`):
  - `extra_args` конкатенируется в строку для `/bin/sh -c`! Оценить риск command injection, если команда в UCI имеет `param='1'`, и предложить безопасную передачу аргументов (`sh -c "$cmd \"\$@\"" -- ...` или разбор argv без shell)!
- Проверить `UploadBegin` / `UploadChunk` / `UploadFinish` / `UploadAbort`:
  - Утечка staged-файлов при обрыве HTTP-соединения на клиенте во время загрузки;
  - Symlink/TOCTOU в `commit_staged_file` (особенно при записи в каталоги, доступные непривилегированным пользователям, или между файловыми системами);
  - Проверка порядка полей multipart (`filename` vs `filedata`) в `api_app_upload`.
- Проверить `DownloadTicketStore` + `AuthorizeDownload` + `ReadDownloadChunk`: TOCTOU, подмена тикета, утечка файлов, `Content-Disposition` injection.
- Проверить `inspect_backup_tar_gz` на gzip-бомбы, tar-slip, hardlinks, sparse files, PAX extended headers (`pax_extensions`).

### A7. HTTP / TLS / Host / WebSocket Proxy (`crates/luci-rs-gateway`)
- Валидация `Host` и редирект `:80 -> :443` (open redirect, IPv6, нестандартные порты, `//evil.com`).
- WebSocket-прокси `/ws/app/{app_id}` (`ws_proxy.rs`): CSWSH, проверка `Origin`, DoS по числу открытых WS-соединений (удержание слота семафора `MAX_CONCURRENT_TLS_CONNS`), закрытие upstream при разрыве клиента, валидация `Sec-WebSocket-Protocol`.
- HTTP DoS: отсутствие таймаутов чтения заголовков/тела (Slowloris), отсутствие лимита размера JSON-тела на обычных маршрутах (проверить дефолтный `DefaultBodyLimit` Axum), обработка паник в `tokio::spawn`.
- TLS: `rustls` конфигурация, `tls-ring` vs `tls-rustcrypto` (статус pre-release `0.1.0-pre.0` для MIPS!), обработка ошибок чтения сертификата.

### A8. `.lmo` парсер, `luci.main.accent` темы и Native Plugin SDK
- `crates/luci-rs-lmo`: границы массивов, `idx_offset`, глубина/время парсинга `Plural-Forms` (нет ли stack overflow или division by zero / `i64::MIN / -1` overflow!).
- `crates/luci-rs-policy/src/accent.rs`: CSS-инъекция, контрастность WCAG, поведение при повреждённых UCI-значениях.
- `crates/luci-rs-plugin-sdk` + `api_plugin_action`:
  - Проверить `socket_path` на symlink-атаку внутри `/var/run/luci-rs-plugins/`!
  - Проверить, достаточно ли проверки `uci:luci:read` в `api_plugin_action` для авторизации вызова сокетного плагина (должен ли проверяться `manifest.required_acl` и права конкретного плагина!).
  - Проверить, может ли `luci-rs-broker` / `luci-rs` иметь конфликт прав доступа к сокету плагина в `ujail`.

### A9. OpenWrt 25.12 Packaging (`openwrt/luci-rs/*`) и Docker Lab (`docker/*`)
- Корректность `openwrt/luci-rs/Makefile` под OpenWrt 25.12 `rust-package.mk` и `apk`:
  - `Build/Compile` с `--manifest-path` и `PKG_INSTALL_DIR` (проверить, как именно `rust-package.mk` кладёт бинарники при сборке workspace с 2 бинарниками!).
  - `USERID:=luci-rs:luci-rs`, порядок старта `START=49` / `START=50` (race condition если `luci-rs` стартует до появления `broker.sock`!).
  - Безопасность `docker/docker-compose.yml` и `docker/entrypoint.sh` (нет `--privileged`, минимальные capabilities).

### A10. Качество кода, зависимости, ошибки и тестируемость
- Проверка отсутствия `.unwrap()` / `.expect()` / `panic!()` / `todo!()` в прод-коде (вне `#[cfg(test)]`).
- Потенциальные дедлоки на `tokio::sync::Mutex` / `std::sync::RwLock` (особенно удержание `std::sync::RwLock` через `.await`!).
- Оценка зависимостей (включая `rustls-rustcrypto` pre-release, размер бинарников для 16 МБ flash, `cargo audit` / известные CVE).

---

## 4. Воспроизводимые команды для проверки

Запускайте из `/home/w0w/luci-rs`:

```bash
# 1. Форматирование, строгий Clippy и все unit + integration тесты
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Проверка локализации unsafe
grep -rnE '\bunsafe\s*(\{|fn|impl|trait|extern)' crates/ --include="*.rs"

# 3. Проверка JS и POSIX shell-скриптов
node --check frontend/shell/shell.js
node --check frontend/sandbox/shim.js
sh -n docker/entrypoint.sh
sh -n openwrt/luci-rs/files/luci-rs.init
sh -n openwrt/luci-rs/files/luci-rs-broker.init
sh -n openwrt/luci-rs/files/luci-rs.uci-defaults

# 4. Кросс-проверка musl таргетов (если установлены в rustup)
cargo check --workspace --target x86_64-unknown-linux-musl
cargo check -p luci-rs-gateway --no-default-features --features tls-rustcrypto --target aarch64-unknown-linux-musl
cargo check -p luci-rs-gateway --no-default-features --features tls-rustcrypto --target riscv64gc-unknown-linux-musl

# 5. (Опционально, если доступен клон openwrt/luci и локальные пакеты)
# LUCI_RS_CORPUS_DIRS=... cargo test -p luci-rs-policy --test corpus_check -- --nocapture
# LUCI_RS_JS_CORPUS_DIRS=... cargo test -p luci-rs-gateway --test gateway_e2e wraps_real_openwrt_js_corpus -- --nocapture
# LUCI_RS_LUCI_BASE_DIR=... cargo test -p luci-rs-gateway --test gateway_e2e executes_real_luci_base_under_v8_no_eval -- --nocapture
```

---

## 5. Требования к формату отчёта (`/home/w0w/luci-rs/docs/AUDIT_REPORT.md`)

**Обязательно запишите полный отчёт в файл `/home/w0w/luci-rs/docs/AUDIT_REPORT.md`.**

Отчёт должен содержать:

1. **Executive Summary & Verdict:**
   - Итоговый вердикт: **`GO`** / **`CONDITIONAL GO (fix blockers first)`** / **`NO-GO`**.
   - Сводная таблица количества находок по критичности (`Critical`, `High`, `Medium`, `Low`, `Info`) и по областям `A1`–`A10`.
   - Список команд, которые аудитор реально выполнил, и их результаты.
2. **Детальные находки (обязательный шаблон для КАЖДОЙ находки):**
   - **ID и заголовок:** например `[HIGH-01] Shell injection в RunConfiguredCommand при param='1'`
   - **Область:** `A1`..`A10`
   - **Локация:** точный путь файла и номера строк (`crates/.../src/foo.rs:123-145`)
   - **Суть проблемы:** техническое объяснение без воды
   - **Сценарий эксплуатации / PoC:** конкретный запрос, payload или последовательность действий
   - **Рекомендуемое исправление:** конкретный безопасный патч / архитектурное изменение
3. **Матрица проверенных гарантий (Verified Controls):**
   - Что проверено и **подтверждено** как корректно реализованное (со ссылками на код).
4. **Приоритизированный план исправлений (Remediation Roadmap):**
   - `P0 (до первого запуска на реальном роутере)`
   - `P1 (до релиза v0.1.0 / публикации в feed)`
   - `P2 (улучшения и hardening)`
