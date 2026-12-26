# Архитектура `luci-rs`

**Статус:** Архитектурная спецификация v1.0  
**Целевая ОС:** OpenWrt 25.12+ (`apk`, `procd`, `ubusd`, `rpcd`, `rpcd-mod-ucode`, `rpcd-mod-file`)  
**Целевые архитектуры:** `aarch64_generic`, `x86_64`, `arm_cortex-*`, `mips` / `mipsel`, `riscv64`  
**Репозиторий:** `/home/w0w/luci-rs`

---

## 1. Контекст и архитектурные цели

`luci-rs` — полностью написанный на Rust веб-сервер, брокер привилегий и современный UI-runtime для OpenWrt 25.12+, который:

1. **Заменяет `uhttpd`, `uhttpd-mod-ubus`, `cgi-io` и темы LuCI**, сохраняя 100% бинарную/файловую совместимость с установленными пакетами `luci-app-*` (без модификации их файлов и `Makefile`).
2. **На лету модернизирует UX и визуальный слой** всех `luci-app-*` за счёт единого Trusted App Shell, современной дизайн-системы (светлая/тёмная тема + цветовые оттенки `luci.main.accent`) и подменного клиентского runtime.
3. **Радикально повышает безопасность** по сравнению как со штатным LuCI (утечка `sid` в JS, отсутствие изоляции между приложениями, открытый порт `ttyd`), так и с проектами класса Verso (где прямой `acl.d` на `ubusd` пробивает депривилегизацию, а закрытый набор виджетов делает невозможной работу сложных приложений вроде `network-topology`, `filemanager`, `ttyd`, `kea`, `neuroguard`).
4. **Остаётся сверхкомпактным** для встраиваемых роутеров (включая `mt7621` / `mipsel_24kc` с 16–32 МБ flash): целевой размер статических musl-бинарников ~2–3 МБ, потребление RAM в простое ~5–10 МБ.
5. **Обеспечивает плавную эволюцию к нативным модулям** через собственный декларативный/Rust Plugin API с механизмом `replaces`, позволяющим заменять отдельные LuCI-приложения нативными экранами по одному.

### Эмпирическое обоснование (по итогам сканирования экосистемы OpenWrt 25.12)

Перед проектированием просканированы исходные коды **130 пакетов** (подробности в [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md)):
- **15 из 15 (100%)** кастомных и форкнутых `luci-app-*` — чистые клиентские JS `view` (`0` Lua, `0` `.ut`, `0` CGI-скриптов, `0` браузерных WebSocket).
- **104 из 107 (97,2%)** официальных `luci-app-*` ветки `openwrt-25.12` — чистые JS `view` (только `luci-app-openvpn` использует Lua CBI, и лишь `luci-app-commands` + `luci-app-bmx7` используют `.ut`-шаблоны).
- **31 пакет** (3 кастомных, 24 официальных `luci-app-*`, 4 `luci-mod-*`) содержит прямые `innerHTML`-стоки — это напрямую обосновывает необходимость браузерной песочницы и Per-App Capability Firewall.
- Все бэкенды работают через стандартный `ubusd` (`rpcd-mod-ucode`, `rpcd-mod-file`, `rpcd-mod-rc`, нативные Rust-демоны), а все `cgi-io`-зависимости сводятся ровно к 4 операциям: `cgi-upload`, `cgi-download`, `cgi-exec`, `cgi-backup`.

---

## 2. Высокоуровневая архитектура

```mermaid
flowchart TB
    subgraph Browser["Браузер (LAN / Management)"]
        subgraph Shell["Trusted App Shell (origin: https://router, strict CSP: script-src 'self')"]
            Nav["Sidebar (menu.d + native) · Ctrl+K · Тема & Accent · Pending Changes / Diff / Rollback"]
            Auth["Auth UI · Подтверждение опасных действий (re-auth) · Нативные модули"]
            Bridge["postMessage RPC & Storage Broker (проверка source + channelNonce)"]
            subgraph Sandbox["Per-App Sandbox (<iframe sandbox='allow-scripts allow-forms allow-downloads'> без allow-same-origin)"]
                Shim["Bootstrap Shim: перехват fetch/XHR/form/storage + L.env (dummy sid) + CSS-токены"]
                SDK["Совместимый LuCI JS SDK (form/ui/rpc/uci/fs/network/firewall/poll/widgets)"]
                App["Неизменённый /www/luci-static/resources/view/<app>/*.js"]
            end
        end
    end

    Bridge <-->|"postMessage (JSON-RPC, storage, theme-sync, download-ticket)"| Shim
    Shell <-->|"HTTPS (TLS 1.2/1.3, HTTP/2) · HttpOnly Cookie + X-CSRF-Token + X-App-Id\nWSS /ws/app/ttyd"| Gateway

    subgraph Router["OpenWrt 25.12+ Router"]
        Gateway["luci-rs (webui-gateway)\nUser: luci-rs:luci-rs · ujail + seccomp + CAP_NET_BIND_SERVICE\n#![forbid(unsafe_code)] · НЕТ доступа к ubusd!"]
        Broker["luci-rs-broker\nUser: root:root · Сокет /var/run/luci-rs-broker/broker.sock (0750 root:luci-rs)\nSO_PEERCRED · Session Store (cookie <-> sid) · Capability Firewall"]
        Ubusd["ubusd / rpcd / rpcd-mod-ucode / rpcd-mod-file / netifd / procd"]
        Ttyd["ttyd (127.0.0.1 / Unix socket)"]
        CgiOpt["luci-rs-cgi (опц., on-demand для Lua/ucode)"]
    end

    Gateway <-->|"Length-prefixed JSON/CBOR over Unix socket (SO_PEERCRED)"| Broker
    Gateway <-->|"Authenticated WS Reverse Proxy"| Ttyd
    Broker <-->|"Native binary ubus/blobmsg (libc)"| Ubusd
    Broker -.->|"On-demand (timeout + process_group kill)"| CgiOpt
```

---

## 3. Модель разделения привилегий и безопасности

### 3.1. Двухпроцессная архитектура без «ambient ubus»

Главная ошибка, выявленная при аудите альтернативных решений на OpenWrt, — выдача непривилегированной веб-оболочке прямого доступа к `ubusd` (`/usr/share/acl.d/*.json` с `uci.*`, `session.list`, `rc.init`, `service.delete`). В OpenWrt `rpcd` при локальном вызове без `ubus_rpc_session` пропускает проверку ACL (`if (!sid) return true`), что даёт веб-процессу немедленный путь к root RCE даже без единого залогиненного пользователя.

В `luci-rs` эта проблема исключена конструктивно:

1. **`luci-rs` (Gateway — `/usr/bin/luci-rs`):**
   - Работает под выделенным непривилегированным пользователем `luci-rs:luci-rs` внутри `procd` `ujail` + `seccomp` + `no_new_privs=1`.
   - Единственная Linux capability — `CAP_NET_BIND_SERVICE` (для `:80`/`:443`; при занятости портов `uhttpd` автоматически стартует в режиме сосуществования на `:8443`).
   - **Не имеет ни одной записи в `/usr/share/acl.d/` и не подключается к `/var/run/ubus/ubus.sock`.**
   - Компилируется с `#![forbid(unsafe_code)]`.
   - **Не хранит в своей памяти реальные `rpcd` `sid`** — оперирует только непрозрачным `session_cookie` и `csrf_token`, передавая их в `luci-rs-broker`.

2. **`luci-rs-broker` (Privileged Broker — `/usr/sbin/luci-rs-broker`):**
   - Работает от **`root:root`** (принципиально НЕ с `gid=luci-rs`, чтобы файлы, создаваемые через `uci`/`apk`/`sysupgrade`/записи конфигов, никогда не наследовали группу веб-сервера).
   - Слушает Unix-сокет `/var/run/luci-rs-broker/broker.sock` внутри каталога `0750 root:luci-rs`, с явным `chown(root:luci-rs)` и `chmod 0660` только на файл сокета.
   - На каждое соединение проверяет `SO_PEERCRED` (через крейт `libc`, корректно для `x86_64`, `aarch64`, `arm`, `mips`, `riscv64`): допускается только `uid == uid("luci-rs")` или `uid == 0`.
   - **Единственный владелец таблицы сессий (`cookie_token -> { rpcd_sid, username, csrf_token, created_at, last_seen, ip, ua }`):**
     - `cookie_token` и `csrf_token` — по 256 бит из `getrandom`.
     - В браузер уходит `Set-Cookie: luci_rs_sid=<cookie_token>; HttpOnly; Secure; SameSite=Strict; Path=/` (или `SameSite=Lax` для top-level GET-переходов).
     - На каждый запрос брокер проверяет idle-таймаут (30 мин), absolute-таймаут (12 ч), constant-time CSRF (`X-CSRF-Token`) и **обязательно передаёт `ubus_rpc_session = rpcd_sid`** во все `rpcd`-вызовы.
     - Фоновый renewer продлевает `rpcd_sid` каждые 60 с, отличая `PhaseLookup` (рестарт `rpcd` — не разлогинивать!) от `PhaseInvoke` (`UBUS_STATUS_NOT_FOUND` — сессия уничтожена).
     - При logout, отзыве сессии или смене пароля брокер **немедленно** вызывает `session.destroy` в `rpcd`.
     - Логин защищён от беспарольного `rpcd` (fail-closed decoy-проба) и per-IP rate-limiter'ом (с `/64`-бакетингом для IPv6 и ограничением параллельных in-flight попыток, распространяющимся также на `Verify` при смене пароля/прошивке).

### 3.2. Песочница в браузере (Per-App Sandbox)

- **Trusted App Shell** работает в основном origin с жёстким CSP:
  ```http
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Cache-Control: no-store
  ```
- **Каждое `luci-app-*`** монтируется внутри:
  ```html
  <iframe
    sandbox="allow-scripts allow-forms allow-downloads"
    referrerpolicy="no-referrer"
    src="/sandbox/app/<app-id>?route=<route>&nonce=<ephemeral>"
  ></iframe>
  ```
  - **Без `allow-same-origin`:** iframe имеет уникальный `null`-origin — нет доступа к `document.cookie`, родительскому DOM, `localStorage` оболочки, CSRF-токену и credentialed `fetch` на роутер.
  - **Отказ от `'unsafe-eval'` даже внутри песочницы:** штатный `luci.js` загружает JS-вьюхи через `new Function(...)`. В `luci-rs` эндпоинт `/sandbox/mod/<path>.js` на лету (с кешированием по `(mtime, size, ino)`) переписывает заголовок `'require foo.bar as bar';` в стандартную обёртку модуля `__luci_rs_define("view/...", ["foo.bar"], function(bar) { ... })` и отдаёт как обычный `<script src="...">`. Это позволяет держать `script-src 'self'` **без `'unsafe-eval'`** (с редким fallback только если конкретный сторонний пакет явно вызывает `eval`).
  - **Per-App CSP профили:**
    - Базовый профиль (44 из 48 приложений): `connect-src 'none'; frame-src 'none'`.
    - Профиль `external-meta` (для `luci-app-attendedsysupgrade`, `luci-app-tailscale-community`, `luci-app-adblock-fast`): узкий allowlist `connect-src` на их API-домены (`https://sysupgrade.openwrt.org https://downloads.openwrt.org`, `https://controlplane.tailscale.com`) — безопасно, так как `null`-origin не передаёт никаких cookie роутера.
    - Профиль `local-subframe` (для `luci-app-adblock`, `luci-app-banip` — локальный `map.html`): `frame-src https://<router>/luci-static/resources/view/<app>/`.
    - Профиль `ws-terminal` (для `luci-app-ttyd`): `frame-src https://<router>/ws/app/ttyd/`.
  - **Протокол `postMessage` Bridge:**
    - Оболочка принимает сообщения **только** при `event.source === activeIframe.contentWindow` и совпадении одноразового `channelNonce` (32 байта, выдаётся при монтировании iframe).
    - Поддерживаемые типы сообщений:
      - `rpc.call` / `rpc.batch` → `POST /api/app/<app-id>/rpc` (с `X-CSRF-Token` и cookie оболочки)
      - `cgi.exec` → `POST /api/app/<app-id>/exec` (потоковый вывод, отмена через `AbortController`)
      - `cgi.download` → запрос одноразового 30-секундного тикета `POST /api/app/<app-id>/download-ticket`, затем скачивание через браузер по `/api/download/<ticket>` (без передачи `sid`!)
      - `cgi.upload` → передача файла (потоково из `<input type="file">` или `Transferable ArrayBuffer`) → `POST /api/app/<app-id>/upload`
      - `storage.get/set/remove` → изолированное per-app хранилище (в памяти оболочки / `sessionStorage["luci-rs:<app-id>:..."]`), прозрачно эмулирующее `localStorage`/`sessionStorage` в `null`-origin
      - `nav.push` / `nav.title` / `uci.dirty` → синхронизация URL-маршрута, заголовка вкладки и счётчика несохранённых изменений в шапке Trusted Shell
      - `shell.confirm` → запрос подтверждения критичного действия в нативном модальном окне Trusted Shell (вне iframe!)
      - `theme.sync` (Shell → Sandbox) → мгновенная синхронизация `data-darkmode`, `data-accent` и CSS-токенов без перезагрузки iframe.

### 3.3. Per-App Capability Firewall

На каждый вызов от приложения `<app-id>` `luci-rs-broker` вычисляет пересечение прав:

$$\text{Allowed}(sid, app, scope, obj, fn) = \text{rpcd.session.access}(sid, scope, obj, fn) \;\land\; \text{AppPolicy}(app, scope, obj, fn)$$

**Источники `AppPolicy(app)`:**
1. Все группы из `/usr/share/rpcd/acl.d/*.json`, привязанные к пакету `<app-id>` (через `menu.d` `depends.acl` + имя файла `luci-app-<id>.json`).
2. Минимальный **read-only базовый профиль** (`MinimalBaseRead`), необходимый движку `luci.js` / `network.js` / `ui.js` для рендера страниц:
   - `ubus`: `system:info,board`, `uci:get,changes`, `session:access` (причём `session.access` возвращает пересечённый результат — приложение видит только то, что разрешено *именно ему*!).
   - `uci`: `read` на `luci` (язык, тема, акцент).
   - **Жёсткий запрет для всех песочниц:** `session.{login,list,set,grant,destroy}` всегда запрещены в песочнице и доступны только нативной странице `System → Access` в Trusted Shell.
3. **Защита от эскалации через `file.*` и `uci.*`:**
   - Вызовы `file.read`, `file.write`, `file.list`, `file.stat`, `file.exec`, `file.remove` проверяются по точным glob-паттернам `file` из `acl.d/<app>.json` **после канонизации пути** (запрет `..`, NUL, проверка `O_NOFOLLOW` при записи).
   - Вызовы `uci.set/add/delete/order/revert/commit/apply` проверяются по списку `uci` из `acl.d/<app>.json`.
4. **Три режима политики (настраиваются глобально или per-app в `/etc/config/luci-rs`):**
   - `enforcing` (по умолчанию) — блокирует любой вызов вне `AppPolicy`, пишет событие в Security Audit Log.
   - `learning` — пропускает вызов (в рамках ACL оператора!), но фиксирует нарушение и генерирует готовый минимальный JSON-дифф для `acl.d` (удобно при добавлении новых сторонних форков).
   - `admin-unrestricted` — явный opt-in для приложений-комбайнов уровня root (`luci-app-filemanager`, `luci-app-commands`, `luci-app-acl`), при этом **критичные мутации** (запись в `/etc/shadow`, `/etc/rc.local`, `/etc/dropbear/authorized_keys`, `rpc-sys.upgrade_start`, смена пароля) перехватываются Trusted Shell с требованием явного подтверждения/re-auth вне iframe.

### 3.4. Безопасная реализация `cgi-io` и WebSocket-прокси

- **Стриминг загрузок (`upload`) и скачиваний (`download`):**
  - Временные файлы загрузки хранятся в `/var/run/luci-rs-broker/staging` (`0700 root:root`), пишутся потоково с проверкой `Content-Length` и лимитом байт (`take(limit + 1)`), удаляются через RAII `Drop`-гард при любом выходе (полностью исключена утечка tmpfs, как в Go `MultipartForm`).
  - Архивы `.tar.gz` перед передачей в `sysupgrade -r` проверяются потоково с **лимитом распакованных байт** (защита от gzip-бомб) и проверкой типов записей (`symlink`/`hardlink`/устройства/пути с `/` и `..`).
  - `cgi-exec` выполняется через `Command` с `env_clear()`, фиксированным `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `process_group(0)`, таймаутом и лимитом stdout/stderr (с отменой при разрыве HTTP-соединения клиента — критично для `unbound-control` в `luci-app-unbound`).
- **WebSocket-прокси (`/ws/app/ttyd/`):**
  - `luci-rs` проверяет `HttpOnly`-сессию, `Origin` / `Sec-Fetch-Site` и ACL приложения `luci-app-ttyd` перед HTTP `101 Switching Protocols`.
  - Проксирует фреймы на локальный `ttyd` (`127.0.0.1:7681` или Unix-сокет), что позволяет убрать `ttyd` с внешних интерфейсов LAN.
- **Защита HTTP `:80` и заголовка `Host`:**
  - Единый `Host`-валидатор применяется **до** редиректа `:80 -> :443` (никаких open-redirect по `r.Host`).
  - Метаданные TLS-сертификата кешируются при загрузке и по `SIGHUP` (ноль криптопроверок на запрос).
  - Секретные параметры никогда не передаются в CLI-аргументах процессов (не светятся в `/proc/<pid>/cmdline`).

---

## 4. Трансформация `luci-app-*` на лету (совместимость + современный UX)

### 4.1. Обнаружение меню, ACL, переводов и Status-виджетов

`luci-rs` читает стандартные директории OpenWrt 25.12 без конвертации пакетов (перечитывает по `SIGHUP` или `inotify` на каталогах после `apk add`/`apk del`):
- `/usr/share/luci/menu.d/*.json` — строит иерархию навигации, учитывая `order`, `action` (`view`, `firstchild`, `alias`, `template`, `call`, `function`), `depends` (`acl`, `uci`, `fs`).
- `/usr/share/rpcd/acl.d/*.json` — строит индекс `AppPolicy` и видимость пунктов меню для текущего оператора.
- `/usr/lib/lua/luci/i18n/*.lmo` (и `/usr/share/luci/i18n/*.lmo`) — встроенный **нативный Rust-парсер `.lmo`** (~100 LOC, бинарная таблица FNV/SFH-хешей) отдаёт готовый JSON-словарь выбранного языка на клиент, сохраняя совместимость со всеми `luci-i18n-*`.
  - Переговор языка `Accept-Language` корректно учитывает `en` с его `q`-весом (плюс явный выбор языка в шапке/UCI) и использует полноценные CLDR-правила плюрализации (включая `en`, `ru`, `sl`, `de` и т.д.).
- `/www/luci-static/resources/view/status/include/*.js` — автодискавери карточек статуса (`10_system.js`..`60_wifi.js`, `41_kea.js`, `90_mwan3.js`, `70_ddns.js`, `80_upnp.js`, `11_upgrades.js`) для страницы **Overview / Status**.

### 4.2. Клиентский Bootstrap Shim и стратегия совместимости JS SDK

Вместо рискованного переписывания 10 000+ строк `form.js`/`ui.js` с нуля в первый день (что сломало бы тонкие DOM-зависимости `kea`, `haproxy-advanced`, `cake-autorate-rs`, `mwan3`), используется **двухэтапная эволюционная стратегия**:

- **Этап 1 (100% совместимость с первого дня — Transport & Theme Layer):**
  - Внутри песочницы `Bootstrap Shim` до загрузки приложения:
    1. Инициализирует `window.L` с `L.env = { sessionid: "__luci_rs_sandbox__", cgi_base: "/cgi-bin", resource: "/luci-static/resources", ... }` — реальный `sid` не передаётся.
    2. Патчит `rpc.js` (`L.rpc`), `request.js`, `ui.uploadFile`, `window.fetch`, `XMLHttpRequest`, `HTMLFormElement.prototype.submit` (для `<form action=".../cgi-download">`, как в `luci-app-tcpdump`) и `localStorage`/`sessionStorage` — прозрачно маршрутизируя их через `postMessage`-мост.
    3. Подгружает совместимые базовые модули LuCI SDK (`baseclass`, `dom`, `view`, `form`, `ui`, `uci`, `fs`, `network`, `firewall`, `poll`, `validation`, `tools/*`), **отвязанные от `eval`/`new Function`** за счёт серверной обёртки модулей.
    4. Подключает **современную CSS-тему `luci-rs-compat.css`**, которая сопоставляет все `.cbi-section`, `.cbi-map`, `.cbi-value`, `.table`, `.tr`, `.td`, `.cbi-button`, `.modal`, `.alert-message`, `.cbi-tabmenu` с современными дизайн-токенами (типографика, сетка, отступы, адаптивность, focus-ring, скелетоны, единые цвета с Trusted Shell).
- **Этап 2 (Инкрементальная модернизация виджетов):**
  - Постепенная замена ключевых примитивов (`ui.Modal`, `ui.Notification`, `ui.Table`, `ui.Combobox`, `form.Flag` → современные переключатели, вкладки, мобильные таблицы) при сохранении DOM-классов и публичных методов SDK, с автоматическими Playwright/headless smoke-тестами на всех 15 кастомных приложениях.

### 4.3. Единый UCI Staging, Diff, Rollback и опциональная история

Поскольку все вызовы `uci.{set,add,delete,order,revert,changes,apply,confirm}` из всех 47 приложений проходят через `luci-rs-broker`:
- Брокер ведёт **персональный трекер staged-изменений** с привязкой к `<app-id>` (видно, какое именно приложение внесло правку).
- При любом `uci.set` брокер уведомляет Trusted Shell → в шапке мгновенно обновляется индикатор **Pending Changes (N)**.
- Панель **Pending Changes** показывает человекочитаемый diff (с маскировкой секретных опций), список затрагиваемых сервисов и запускает `uci.apply` с аппаратным/таймерным откатом (30 с) и автоматическим подтверждением `uci.confirm`.
- Опциональный пакет `luci-rs-history` (фича Cargo `history-sqlite`, отключаемая для 16 МБ роутеров) записывает историю применённых конфигов в WAL SQLite с инкрементальным rollup (без ежечасной перезаписи 31–90 дней, чтобы не изнашивать NAND-флеш) и HMAC-отпечатками секретов.

### 4.4. Обработка 2 редких legacy-пакетов (`openvpn` и `commands`)

Сканирование показало, что из всех 48 целевых пакетов **только 2** не являются JS `view`:
- `luci-app-openvpn` (единственный Lua CBI во всём OpenWrt 25.12),
- `luci-app-commands` (2 небольших `.ut`-шаблона).

Предусмотрены два чистых варианта (не взаимоисключающих):
1. **Опциональный пакет `luci-rs-cgi`:** on-demand запуск `ucode`/Lua-обработчика только в момент открытия legacy-маршрута (0 МБ RAM в простое, жёсткий таймаут + `process_group(0)` kill + обёртка HTML в тот же sandbox + `luci-rs-compat.css`).
2. **Встроенная/нативная замена в `luci-rs`:** компактные нативные экраны для `Commands` и `OpenVPN` (~300–500 LOC каждый), объявляющие `replaces`, что позволяет вообще не ставить `luci-compat` / `luci-lua-runtime` на роутер.

---

## 5. Система тем и цветовых оттенков (совместимость с `luci-color-patch`)

Архитектура оформления построена на **двух ортогональных осях** (плюс опциональный контекст роутера):

1. **Ось яркости / поверхности (`mode` / `surface`):**
   - `auto` (по `prefers-color-scheme`), `light`, `dark`.
   - Поверхностные палитры: `neutral` (чистый Slate), `sand` (тёплый), `tokyo-night`, `catppuccin-mocha`.
2. **Ось цветового акцента (`accent`):**
   - **100% обратная совместимость с `luci-color-patch`:** `luci-rs` читает и сохраняет **`luci.main.accent`** (с опциональным переопределением в `luci-rs.ui.accent`), поэтому все существующие роутеры сразу сохраняют свой цвет и не требуют `awk`-патчей после `sysupgrade`.
   - **Встроенные пресеты (6 канонических из `luci-color-patch` + расширенные):**
     - `blue` (default), `sky`, `green`, `red`, `yellow`, `orange` (точные оттенки `--primary-color-{high,medium,low}` из `luci-color-patch`),
     - дополнительно: `purple`, `teal`, `rose`, `slate`,
     - опционально: произвольный `#RRGGBB` с автоматическим вычислением `high`/`medium`/`low` и контрастного `--on-primary-color` (WCAG 2.2 AA ≥ 4.5:1) через CSS `oklch` / `color-mix()`.
3. **Опциональная динамическая подсветка роли HA-кластера (`luci-rs.ui.ha_accent = 1`):**
   - При наличии `ubus` объекта `ha-cluster` (`roles` / `status`) оболочка может автоматически подкрашивать верхнюю акцентную полосу/бейдж по роли узла (`MASTER` → базовый акцент, `BACKUP` → `orange`/`yellow`, `MAINTENANCE` → `red`), не ломая ручной выбор.
4. **Мгновенная синхронизация и защита от CSS-инъекции:**
   - Rust валидирует `accent` строгим allowlist-ом (или `^#[0-9a-fA-F]{6}$`).
   - Изменение темы/оттенка в шапке мгновенно применяет `data-theme` + `data-accent` в Trusted Shell и шлёт `theme.sync` в активный sandbox-iframe.

---

## 6. Нативный Plugin API (для новых модулей и постепенной миграции)

Чтобы со временем переводить ключевые сервисы (`kea`, `ha-cluster`, `neuroguard`, `apcontroller`, `network-topology`, `cake-autorate-rs`) на нативный ультрабыстрый UI **без 40 фоновых процессов**, `luci-rs` поддерживает единый нативный контракт плагинов:

- **Три способа поставки модуля:**
  1. **Декларативный (JSON/TOML-манифест в `/usr/share/luci-rs/apps/<id>.json`):** 0 бинарников и 0 процессов; описывает UCI-формы, таблицы статуса из `ubus`, действия — подходит для простых сервисов (`avahi`, `chrony`, `wol`, `upnp`, `lldpd`, `nut`, `snmpd`, `clamav`, `cloudflared`).
  2. **Встроенные модули ядра (`luci-rs`):** Overview/Dashboard (с карточками `status/include/*.js` + нативными метриками), System Access/Sessions/TLS/Theme, Pending Changes/History, Packages (`apk`), Firmware (`owut`/sysupgrade).
  3. **Внешний Unix-сокетный плагин (`/var/run/luci-rs-plugins/<id>/plugin.sock`):** для тяжёлых сервисов с собственной логикой; в отличие от Verso поддерживает **SSE/WebSocket-стриминг**, **интерактивные графики (time-series)**, **SVG/Canvas data-слоты** и **потоковое скачивание бинарников**, а также не пакует снапшоты в HTTP-заголовки (передача в теле запроса, нет потолка 1 МБ).
- **Механизм `replaces`:** манифест нативного модуля указывает `"replaces": ["admin/services/kea", "admin/status/kea"]`. Как только такой модуль установлен, `luci-rs` автоматически скрывает соответствующие legacy-пункты `menu.d` и отдаёт нативный экран по тому же URL.

---

## 7. Структура Rust Workspace и крейты

```text
/home/w0w/luci-rs/
├── Cargo.toml                  # Rust workspace (edition 2021/2024, MSRV pinned)
├── .cargo/config.toml          # musl cross-linkers (aarch64, x86_64, armv7, mipsel, mips, riscv64)
├── crates/
│   ├── luci-rs-ubus/           # Pure-Rust native ubus/blobmsg клиент (libc ABI, depth/size limits, ctx timeouts)
│   ├── luci-rs-policy/         # Парсер menu.d & acl.d, AppPolicy, Capability Firewall (enforcing/learning)
│   ├── luci-rs-lmo/            # Парсер бинарных .lmo каталогов LuCI + Negotiate + CLDR pluralization
│   ├── luci-rs-broker/         # Привилегированный демон (root:root): sessions, ubus, UCI staging, cgi-io, files
│   ├── luci-rs-gateway/        # Веб-сервер (#![forbid(unsafe_code)]): TLS/HTTP2/WS, Shell, Sandbox, JS wrapper, themes
│   ├── luci-rs-history/        # Опц. SQLite история конфигов/метрик (feature-gated)
│   └── luci-rs-plugin-sdk/     # Общие типы для декларативных и сокетных нативных плагинов
├── frontend/                   # Минимальные статические ассеты (встраиваются через include_bytes!/rust-embed)
│   ├── shell/                  # Trusted App Shell (HTML + vanilla JS/ESM без тяжёлых фреймворков + CSS tokens)
│   ├── sandbox/                # Bootstrap Shim (postMessage RPC, fetch/XHR/form/storage перехват, module loader)
│   └── themes/                 # Дизайн-токены + luci-rs-compat.css + 6+ пресетов luci-color-patch
├── openwrt/                    # OpenWrt 25.12+ feed packaging (apk)
│   ├── luci-rs/Makefile        # Стандартный OpenWrt package Makefile (все 5 архитектур)
│   └── luci-rs/files/          # /etc/init.d/luci-rs{,-broker}, /etc/config/luci-rs, /etc/capabilities/luci-rs.json
├── docker/                     # Тестовый стенд OpenWrt 25.12 (без --privileged!) с реальными luci-app-*
└── docs/
    ├── ARCHITECTURE.md
    └── COMPATIBILITY_MATRIX.md
```

### Оценка ресурсов и профили сборки

| Профиль сборки | Включённые фичи | Размер бинарников (strip + LTO + `opt-level="z"`) | RAM в простое | Целевые устройства |
|---|---|---:|---:|---|
| **`luci-rs-lite`** | `gateway` + `broker` (или 1 multi-call бинарник), TLS (`rustls`), `ubus`, `policy`, `lmo`, `cgi-io`, WS-прокси, themes | **~2,0–2,8 МБ** | **~5–8 МБ** | `mipsel_24kc` (`mt7621`), `arm_cortex-*` (16–32 МБ flash, 128 МБ RAM) |
| **`luci-rs`** (full) | + `history-sqlite` + встроенные нативные страницы Overview/Packages/Maintenance | **~3,5–4,5 МБ** | **~8–14 МБ** | `aarch64_generic` (`rockchip-armv8`), `x86_64`, `riscv64` (≥64–128 МБ flash) |

**Принципы мультиархитектурности (уроки аудита Verso):**
- Все системные константы (`SOL_SOCKET`, `SO_PEERCRED`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`, `IN_NONBLOCK`, `ENOBUFS`, ioctl) берутся **только из крейта `libc`** — никаких ручных констант под x86/ARM.
- **Никаких зашитых числовых UID (`6000`):** пользователь `luci-rs` создаётся через `adduser`/динамический свободный системный UID при установке пакета, а `luci-rs-broker` резолвит UID `luci-rs` по `/etc/passwd` при старте.
- **Один `tokio::runtime` в режиме `current_thread`** (для 1–2 ядерных роутеров, с опцией `multi_thread` для `x86_64`/`aarch64`) + `panic = "unwind"` в обработчиках запросов/воркеров (чтобы ошибка одного запроса никогда не роняла демон целиком).
- **CI с первого дня:** GitHub Actions на `cargo test`, `cargo clippy -- -D warnings`, cross-check для всех 5 таргетов (`x86_64`, `aarch64`, `armv7`, `mipsel`, `riscv64`) и `osv-scanner` / `cargo-audit`.

---

## 8. Поэтапный план реализации

### Фаза 1 — Ядро и брокер (MVP Core)
1. `luci-rs-ubus`: native binary `ubus`/blobmsg-клиент с лимитами глубины/размера и `tokio`-таймаутами; unit + integration тесты против OpenWrt 25.12 Docker-стенда.
2. `luci-rs-broker`: `SO_PEERCRED`, хранение сессий `cookie <-> rpcd_sid`, `login`/`logout`/`renew`/`destroy`, `Host` & CSRF проверка, нативный `uci` staging/apply/confirm/revert, `cgi-{upload,download,exec,backup}`.
3. `luci-rs-policy` & `luci-rs-lmo`: парсеры `menu.d`, `acl.d`, `.lmo`, Capability Firewall (`enforcing` + `learning` + `admin-unrestricted`).

### Фаза 2 — Gateway, Trusted Shell, Песочница и Цветовые акценты (MVP UI)
4. `luci-rs-gateway`: `rustls` HTTPS + HTTP `:80` редирект (с режимом сосуществования на `:8443` рядом с `uhttpd`), WebSocket-прокси для `ttyd`, серверная обёртка JS-модулей (без `unsafe-eval`).
5. **Trusted App Shell + Темизация:** современный сайдбар из `menu.d`, `Ctrl+K` поиск, Pending Changes drawer, система тем `light/dark/auto` + 6 оттенков `luci.main.accent` (+ расширенные/custom hex + HA-роль).
6. **Sandbox Bootstrap Shim + `luci-rs-compat.css`:** `null`-origin iframe, `postMessage` RPC/storage/download/upload/form-перехват, рендер карточек `view/status/include/*.js`.

### Фаза 3 — Прогон совместимости по парку (48 пакетов)
7. Автоматизированный прогон в OpenWrt 25.12 Docker-стенде + на реальных роутерах (`mt7621`, `rockchip-armv8`, `x86_64`) всех **15 кастомных/форкнутых** и **33 официальных** `luci-app-*` в режиме `learning` → фиксация точных `AppPolicy`-профилей → перевод в `enforcing`.
8. Опциональные пакеты `luci-rs-cgi` (для `openvpn`/`commands`) и `luci-rs-history` (SQLite).

### Фаза 4 — Упаковка `apk` и первые нативные модули
9. OpenWrt 25.12 feed `Makefile` для всех 5 архитектур + интеграция с вашим установщиком и каталогом.
10. Нативный Plugin API (`replaces`) и первые нативные экраны (Overview, System Access/Themes/Updates, далее — приоритетные флагманы по выбору: `kea`, `ha-cluster`, `cake-autorate-rs`, `network-topology`, `neuroguard`).
