# Матрица совместимости `luci-rs` с пакетами LuCI (OpenWrt 25.12)

Данные ниже получены **прямым статическим сканированием исходного кода** (без допущений):
- **15 кастомных/форкнутых пакетов** (ваши локальные репозитории в `/home/w0w` и GitHub `woffko/*`, включая `luci-app-cake-autorate-rs-lite`).
- **33 целевых официальных пакета** из вашего списка + **все 107 официальных `luci-app-*` и 8 `luci-mod-*`** ветки `openwrt-25.12` репозитория `openwrt/luci`.

---

## 1. Сводные цифры по экосистеме

| Группа | Всего пакетов | Чистый JS `view` | Lua CBI / `.htm` | Ucode `.ut` | CGI-скрипты | Используют `innerHTML` |
|---|---:|---:|---:|---:|---:|---:|
| **Кастомные / форки (`woffko/*`)** | **15** | **15 (100%)** | **0** | **0** | **0** | **3** |
| **Целевые официальные (ваш список)** | **33** | **31 (93,9%)** | **1** (`openvpn`) | **1** (`commands`) | **0** | **6** |
| **Вся ветка `openwrt-25.12` `luci-app-*`** | **107** | **104 (97,2%)** | **1** (`openvpn`) | **2** (`commands`, `bmx7`) | **1** (`bmx7`) | **24** |
| **Официальные модули `luci-mod-*`** | **8** | **6** | **1** (`luci-mod-rpc`) | **1** (`luci-mod-status` index) | **0** | **4** |

### Главные выводы сканирования для архитектуры `luci-rs`
1. **100% ваших 15 кастомных/форкнутых пакетов** работают без Lua, без `.ut` и без `uhttpd` — целиком на клиентском JS поверх `ubus` (`rpcd-mod-ucode`, `rpcd-mod-file`, нативные Rust-демоны).
2. **Ни один из 15 кастомных пакетов не открывает браузерный WebSocket** (совпадения `WebSocket` в `cake-autorate-rs` и `haproxy-advanced` — только тексты подсказок UI). Единственный WebSocket-пакет из всего списка 48 пакетов — **`luci-app-ttyd`**.
3. **24+ официальных и 3 кастомных пакета используют `innerHTML`** (`mwan3`, `apcontroller`, `snort3`, `filemanager`, `nlbwmon`, `ddns`, `cloudflared`, `tailscale-community` и др.) — это прямое подтверждение ценности `null`-origin песочницы + Capability Firewall.
4. **Из 107 официальных `luci-app-*` OpenWrt 25.12 только 2 пакета из вашего списка не на JS `view`:** `luci-app-openvpn` (Lua CBI) и `luci-app-commands` (`.ut` ucode-шаблон).

---

## 2. Необходимая поверхность клиентского JS SDK (`luci-base`)

По частоте `'require ...'` во всех 130 просканированных пакетах **99%+** экосистемы опирается всего на **20 базовых модулей** (все остальные `require` — внутренние библиотеки самих приложений из `/www/luci-static/resources/<app>/*.js`):

| Модуль `luci-base` | В кастомных (из 15) | В официальных `luci-app-*` (из 107) | В `luci-mod-*` (из 8) | Роль в `luci-rs` Sandbox |
|---|---:|---:|---:|---|
| `ui` | 15 | 55 | 6 | UI-виджеты, модалки, уведомления, `ui.uploadFile` (→ `postMessage`) |
| `poll` | 14 | 34 | 6 | Периодический опрос статуса (пауза при скрытии вкладки) |
| `rpc` | 14 | 60 | 6 | **Подменяется на `postMessage` → `/api/app/<id>/rpc` (без `sid`!)** |
| `view` | 13 | 94 | 5 | Базовый класс экрана (`load`/`render`/`handleSave`/`handleSaveApply`) |
| `form` | 12 | 94 | 3 | Декларативные UCI-формы (`Map`, `GridSection`, `TypedSection`, `Tab`...) |
| `uci` | 11 | 65 | 4 | Чтение/запись UCI поверх `rpc` + уведомление Shell о Pending Changes |
| `baseclass` | 8 | 19 | 5 | Базовый ООП-класс (`Class.extend`) |
| `network` | 5 | 18 | 3 | Модель интерфейсов/устройств поверх `ubus` |
| `dom` | 5 | 23 | 5 | `E(...)`, манипуляция DOM |
| `fs` | 5 | 55 | 5 | `read`/`write`/`list`/`stat`/`exec` поверх `rpc` (`file` + `cgi-exec`) |
| `tools.widgets` | 4 | 51 | 2 | `DeviceSelect`, `NetworkSelect`, `ZoneSelect` и др. |
| `validation` | 1 | 5 | 2 | Валидаторы типов (`ipaddr`, `cidr`, `port`, `hostname`...) |
| `firewall` / `tools.firewall` | 0 | 2 | 2 | Модель зон и виджеты `firewall` |
| `request` | 0 | 3 | 1 | HTTP-запросы (`cgi-download`, локальные ресурсы → `postMessage`) |
| `tools.views` / `tools.network` / `tools.prng` / `tools.dnsrecordhandlers` | 0 | 6 | 4 | Вспомогательные утилиты из `luci-base` / `luci-mod-network` |
| `session` / `uqr` | 0 | 3 | 1 | Local session helper / QR-код генератор |

**Перехват в Bootstrap Shim (обязательные хуки):**
- `L.env` (`cgi_base`, `resource`, `media`, `lang`, `dispatchpath`, `sessionid: "__luci_rs_sandbox__"`).
- `L.url(...)` (маршрутизация навигации через `postMessage` `nav.push`).
- `localStorage` / `sessionStorage` (эмуляция per-app хранилища в `null`-origin).
- `HTMLFormElement.prototype.submit` и `submit`-событие для `<form action="/cgi-bin/cgi-download">` (скачивание через одноразовый тикет).
- `window.fetch` и `XMLHttpRequest` для перехвата `/cgi-bin/cgi-{upload,download,exec,backup}` и `/ubus`.
- Разрешение read-only `session.access` (пересечённого с `AppPolicy`) — используется, например, в `luci-app-neuroguard/wifi.js:41`.

---

## 3. Классы совместимости в `luci-rs`

| Класс | Описание | Профиль песочницы / CSP |
|---|---|---|
| **Tier 1 (Pure Sandbox)** | Чистый JS `view` + `ubus`/`uci`, без `cgi-io`, внешних `fetch` и под-фреймов | `sandbox="allow-scripts allow-forms allow-downloads"`, `connect-src 'none'`, `frame-src 'none'`, ACL `enforcing` |
| **Tier 2 (Sandbox + Native `cgi-io`)** | Чистый JS `view`, но использует `cgi-upload` / `cgi-download` / `cgi-exec` / `cgi-backup` | То же + потоковые эндпоинты `/api/app/<id>/{upload,download-ticket,exec}` в Rust |
| **Tier 3 (Sandbox + Special Policy)** | Требует узкий `connect-src` (внешний HTTPS JSON), локальный `frame-src` (`map.html`) или WS-прокси (`ttyd`) | Базовый sandbox + точечный per-app CSP-профиль или `/ws/app/<id>` |
| **Tier 4 (Privileged Admin Tool)** | Пакет с широкими root-правами в собственном `acl.d` (`file:*`, `rpcd`, `sysupgrade`) | Sandbox + `admin-unrestricted` / строгие пути + **подтверждение опасных действий в Trusted Shell (re-auth)** |
| **Tier 5 (Legacy Non-JS)** | Lua CBI (`.lua`/`.htm`) или `.ut`-шаблон | Опциональный `luci-rs-cgi` (on-demand) либо компактная нативная замена с `replaces` |

---

## 4. Детальная матрица: 15 кастомных и форкнутых пакетов

| Пакет | Тип / Объём JS | Бэкенд (`ubus` / `rpcd` / `file`) | Особые браузерные API | Класс | Заметки для `luci-rs` |
|---|---|---|---|---|---|
| **`luci-app-kea`** | JS `view` · 9 маршрутов · 19 файлов (7 287 LOC) + `41_kea.js` | `rpcd/ucode/luci.kea`, `ha-cluster:nodes` (чистый ubus, 0 `file`, 0 `cgi-io`) | `L.url`, статус-карточка `status/include/41_kea.js` | **Tier 1** | Идеальная изоляция, статус-карточка подхватится в Overview. Кандидат №1 на будущий нативный модуль. |
| **`luci-app-ha-cluster`** | JS `view` · 7 маршрутов · 6 файлов (2 593 LOC) | `libexec/rpcd/ha-cluster` (sh), `uci` (5 конфигов), `file.write` `/etc/hotplug.d/keepalived/*` | `L.url` | **Tier 1** | Источник роли `MASTER`/`BACKUP` для динамического акцента шапки `luci-rs`. |
| **`luci-app-mwan3`** | JS `view` · 12 маршрутов · 11 файлов (1 067 LOC) + `90_mwan3.js` | `mwan3:status`, `file.exec` (`mwan3`, `luci-mwan3`), `file.write` `/etc/mwan3.user` | `innerHTML`, `cgi-io: exec`, статус-карточка `90_mwan3.js` | **Tier 2** | `innerHTML` изолируется в песочнице; `cgi-exec` покрыт нативно. |
| **`luci-app-cake-autorate-rs`** | JS `view` · 5 маршрутов · 5 файлов (11 890 LOC) | Rust-демон, `uci` (`cake-autorate`, `sqm`, `mwan3`, `network`), `file.read/exec` | `canvas`, `blob_dl`, `L.env`, `L.url`, `style`, `cgi-io: exec` | **Tier 2** | Интерактивный `canvas` работает нативно в sandbox без ограничений виджетов. |
| **`luci-app-cake-autorate-rs-lite`** | JS `view` · 3 маршрута · 2 файла (501 LOC) | `uci`, `file.read` `/var/run/cake-autorate/*/status.json` | Нет | **Tier 1** | Лёгкая версия для слабых роутеров (`mt7621`). |
| **`luci-app-mqtt-metrics`** | JS `view` · 6 маршрутов · 6 файлов (1 243 LOC) | Rust-демон `mqtt-metrics`, `uci` (`mqtt-metrics`) | `L.url` | **Tier 1** | Чистый ubus + UCI, нулевые риски совместимости. |
| **`luci-app-network-topology`** | JS `view` · 3 маршрута · 4 файла (3 494 LOC) + 1 CSS | Rust-демон `network-topology`, `uci` (`network-topology`) | `canvas`, `svg`, 2 внутренних JS-модуля (`graph.js`, `details.js`) | **Tier 1** | Граф Canvas/SVG рендерится нативно в песочнице на полной ширине. |
| **`luci-app-neuroguard`** | JS `view` · 27 маршрутов · 17 файлов (4 831 LOC) | Rust-демоны `neuroguard`, `neuroguard.wifi`, `uci` (`neuroguard*`) | `L.url`, `session.access` | **Tier 1** | Требует разрешения read-only `session.access` (учтено в `MinimalBaseRead`). |
| **`luci-app-apcontroller`** | JS `view` · 1 маршрут · 1 файл (1 593 LOC) | `libexec/rpcd/apcontroller` (sh), `file.write` `/usr/share/apcontroller/apcontroller.user` | `innerHTML` | **Tier 1** | `innerHTML` изолируется в песочнице; чистый ubus. |
| **`luci-app-haproxy-advanced`** | JS `view` · 9 маршрутов · 10 файлов (2 321 LOC) | `rpcd/ucode/luci.haproxy-advanced`, `uci` (`haproxy-advanced`, `acme`, `firewall`, `network`, `wireless`) | `sessionStorage` (применяемые состояния) | **Tier 1** | `sessionStorage` прозрачно эмулируется через Bootstrap Shim. |
| **`luci-app-avahi`** | JS `view` · 3 маршрута · 2 файла (432 LOC) | `rpcd/ucode/luci.avahi.uc`, `uci` (`avahi`) | Нет | **Tier 1** | Простой чистый ubus + UCI (отличный кандидат на декларативный JSON-плагин). |
| **`luci-app-frr`** | JS `view` · 3 маршрута · 3 файла (1 452 LOC) + 1 CSS | `rpcd/ucode/luci.frr.uc`, `uci` (`frr`) | Нет | **Tier 1** | Чистый ubus + UCI, секреты уже изолированы в `set_secret`/`secret_status`. |
| **`luci-app-snort3`** | JS `view` · 9 маршрутов · 10 файлов (2 718 LOC) | `rpcd/ucode/luci.snort`, `uci` (`snort`, `network`) | `svg`, `blob_dl`, `innerHTML`, `L.url`, `style` | **Tier 1** | SVG-графики `snort/charts.js` работают в песочнице; `innerHTML` изолирован. |
| **`luci-app-freeradius3`** | JS `view` · 7 маршрутов · 7 файлов (1 679 LOC) + 1 CSS | `rpcd/ucode/freeradius3.uc`, `uci` (`freeradius3`) | `sessionStorage`, `blob_dl`, `L.env` | **Tier 1** | `sessionStorage` + `Blob`-скачивание CA-сертификатов работают в sandbox. |
| **`luci-app-tcpdump`** | JS `view` · 1 маршрут · 1 файл (460 LOC) | `rpcd/ucode/luci.tcpdump.uc`, `file.read` `/tmp/luci-tcpdump/capture.pcap` | `<form action=".../cgi-download">`, `L.env` | **Tier 2** | Перехват `<form>` в Shim → одноразовый тикет `/api/download/<ticket>` без утечки `sid`. |

---

## 5. Детальная матрица: 33 целевых официальных пакета OpenWrt 25.12

### 5.1. Роутеры и установщик (9 пакетов)

| Пакет | Тип / Объём JS | Особые требования | Класс | Примечание |
|---|---|---|---|---|
| **`luci-app-adblock`** | JS `view` · 7 файлов (2 226 LOC) | `cgi-{upload,download,exec}`, `iframe` (`map.html`), `sessionStorage`, `svg`, `blob_dl` | **Tier 3** | Локальный `frame-src` для `map.html` + `cgi-io` |
| **`luci-app-banip`** | JS `view` · 8 файлов (2 364 LOC) | `cgi-{upload,download,exec}`, `iframe` (`map.html`), `sessionStorage`, `blob_dl` | **Tier 3** | Локальный `frame-src` для `map.html` + `cgi-io` |
| **`luci-app-chrony`** | JS `view` · 1 файл (249 LOC) | `uci: chrony`, `file.exec` `chronyd -v` | **Tier 1** | Работает из коробки |
| **`luci-app-ddns`** | JS `view` · 2 файла (1 214 LOC) + `70_ddns.js` | `rpcd/ucode/ddns.uc`, `innerHTML`, `L.url` | **Tier 1** | Статус-карточка `70_ddns.js` в Overview |
| **`luci-app-firewall`** | JS `view` · 7 файлов (2 655 LOC) | `uci: firewall`, `tools/firewall.js`, `file.write` `/etc/firewall.user` | **Tier 1** | `tools/firewall.js` подгружается из `/luci-static/resources/` |
| **`luci-app-package-manager`** | JS `view` · 1 файл (1 330 LOC) | `cgi-upload` (`.apk`), `cgi-exec` (`package-manager-call`), запись `/etc/apk/repositories*` | **Tier 4** | Опасные операции (`install`/`remove`/`upgrade`) — под контролем ACL; опциональная нативная замена |
| **`luci-app-unbound`** | JS `view` · 5 файлов (948 LOC) | `cgi-download` (`request.post`), `cgi-exec` (стриминг + abort `unbound-control`), `rc:init` | **Tier 2** | Важна поддержка отмены `cgi-exec` по `AbortController` |
| **`luci-app-upnp`** | JS `view` · 2 файла (334 LOC) + `80_upnp.js` | `rpcd/ucode/luci.upnp`, `uci: upnpd` | **Tier 1** | Статус-карточка `80_upnp.js` в Overview |
| **`luci-app-wol`** | JS `view` · 1 файл (292 LOC) | `rpcd/ucode/luci.wol`, `uci: luci-wol` | **Tier 1** | Работает из коробки |

### 5.2. Только роутеры (8 пакетов)

| Пакет | Тип / Объём JS | Особые требования | Класс | Примечание |
|---|---|---|---|---|
| **`luci-app-acl`** | JS `view` · 1 файл (341 LOC) | `uci: rpcd`, `cgi-io: list,read`, чтение `/etc/passwd` и `acl.d/*.json` | **Tier 4** | Управление ACL `rpcd` — требовать подтверждение в Trusted Shell |
| **`luci-app-advanced-reboot`** | JS `view` · 1 файл (492 LOC) | `rpcd/ucode/luci.advanced-reboot`, `system:reboot`, `poweroff` | **Tier 1** | Работает из коробки (можно добавить подтверждение перезагрузки в Shell) |
| **`luci-app-attendedsysupgrade`** | JS `view` · 3 файла (1 068 LOC) + `11_upgrades.js` | Внешний `fetch()` к `downloads.openwrt.org` / ASU-серверу, `cgi-upload`, `rpc-sys:upgrade_start` | **Tier 3 + 4** | Узкий `connect-src` на ASU-сервер + re-auth в Trusted Shell перед `upgrade_start` |
| **`luci-app-commands`** | `.ut` + JS (35 LOC) | `ucode/template/commands{,_public}.ut`, `commands.uc` | **Tier 5** | Рекомендуется простая нативная замена в `luci-rs` (~250 LOC) либо `luci-rs-cgi` |
| **`luci-app-filemanager`** | JS `view` · 4 файла (4 288 LOC) | `file:*` (`/*`), `cgi-{upload,download}`, `XHR`, `innerHTML`, `blob_dl` | **Tier 4** | Потоковый upload/download без утечки tmpfs; `innerHTML` изолирован; защита критичных путей (`/etc/shadow` и др.) |
| **`luci-app-statistics`** | JS `view` · 79 файлов (6 105 LOC) | `cgi-io: exec,read` (`rrdtool`), клиентский рендер графиков, `blob_dl` | **Tier 2** | В OpenWrt 25.12 графики рендерятся клиентским JS (`rrdtool.js`) — работает в sandbox нативно |
| **`luci-app-ttyd`** | JS `view` · 2 файла (124 LOC) | `<iframe src="... :7681">` → WebSocket-терминал | **Tier 3 + 4** | Rust WS-прокси `/ws/app/ttyd/` + закрытие порта `7681` в LAN |
| **`luci-app-uhttpd`** | JS `view` · 1 файл (254 LOC) | `uci: uhttpd`, запись `/etc/uhttpd.{crt,key}` | **Tier 1** | Нужен только в режиме сосуществования с `uhttpd` |

### 5.3. Только установщик (7 пакетов)

| Пакет | Тип / Объём JS | Особые требования | Класс | Примечание |
|---|---|---|---|---|
| **`luci-app-acme`** | JS `view` · 3 файла (663 LOC) | `uci: acme,ddns`, `log:read`, `cgi-io: exec` | **Tier 2** | После выпуска сертификата `luci-rs` подхватит его по `SIGHUP` |
| **`luci-app-lldpd`** | JS `view` · 3 файла (1 902 LOC) + 1 CSS | `rpcd/ucode/luci.lldpd`, `uci: lldpd` | **Tier 1** | Работает из коробки |
| **`luci-app-nut`** | JS `view` · 6 файлов (602 LOC) | `uci: nut_{cgi,monitor,server}`, `file.exec` `ldd` | **Tier 1** | Работает из коробки |
| **`luci-app-openvpn`** | **Lua CBI** (5 `.lua` + 3 `.htm`) | Единственный Lua-пакет во всём OpenWrt 25.12! `file.write` `/etc/openvpn/*`, `cgi-io: upload` | **Tier 5** | Либо `luci-rs-cgi` (с `luci-compat`), либо нативная замена в `luci-rs` (~400 LOC без зависимости от Lua) |
| **`luci-app-snmpd`** | JS `view` · 2 файла (745 LOC) | `uci: snmpd`, `blob_dl` | **Tier 1** | Работает из коробки |
| **`luci-app-sqm`** | JS `view` · 1 файл (229 LOC) | `uci: sqm`, `file.read/list/exec` | **Tier 1** | Работает из коробки |
| **`luci-app-strongswan-swanctl`** | JS `view` · 3 файла (770 LOC) | `uci: ipsec`, `file.exec` `swanmon` | **Tier 1** | Работает из коробки |

### 5.4. Только каталог (9 пакетов)

| Пакет | Тип / Объём JS | Особые требования | Класс | Примечание |
|---|---|---|---|---|
| **`luci-app-clamav`** | JS `view` · 4 файла (760 LOC) | `uci: clamav*`, `log:read`, init scripts | **Tier 1** | Работает из коробки |
| **`luci-app-cloudflared`** | JS `view` · 3 файла (330 LOC) | `uci: cloudflared`, `file.write` `/etc/cloudflared/*`, `innerHTML`, `blob_dl` | **Tier 1** | `innerHTML` изолирован в песочнице |
| **`luci-app-coovachilli`** | JS `view` · 1 файл (491 LOC) | `uci: coovachilli`, `luci-rpc:getNetworkDevices` | **Tier 1** | Работает из коробки |
| **`luci-app-crowdsec-firewall-bouncer`** | JS `view` · 1 файл (65 LOC) | `uci: crowdsec` | **Tier 1** | Работает из коробки |
| **`luci-app-nlbwmon`** | JS `view` · 3 файла (1 281 LOC) + 1 CSS | `canvas`, `cgi-upload`, `cgi-exec` (`nlbwmon-action`), `XHR`, `innerHTML`, `blob_dl` | **Tier 2** | Canvas + потоковый backup/restore работают в песочнице |
| **`luci-app-squid`** | JS `view` · 1 файл (135 LOC) | `libexec/rpcd/luci.squid` (sh), `file.write` `/etc/squid/*` | **Tier 1** | Работает из коробки |
| **`luci-app-tailscale-community`** | JS `view` · 1 файл (591 LOC) | `rpcd/ucode/tailscale.uc`, внешний `fetch()` (`derpMapUrl`), `localStorage`, `innerHTML` | **Tier 3** | Узкий `connect-src` на `derpMapUrl` + эмуляция `localStorage` |
| **`luci-app-tor`** | JS `view` · 2 файла (146 LOC) | `uci: tor,tor-hs`, `tor-hs-rpc:list-hs`, `file.write` `/etc/tor/*` | **Tier 1** | Работает из коробки |
| **`luci-app-vnstat2`** | JS `view` · 2 файла (257 LOC) | `cgi-io: exec` (`vnstat`, `vnstati`), `blob_dl` | **Tier 2** | Генерация графиков `vnstati -o -` работает через `cgi-exec` + `Blob` |

---

## 6. Остальные пакеты OpenWrt 25.12 (`luci-app-*` и `luci-mod-*`)

### Базовые системные модули (`luci-mod-*`, 8 шт.)
- **`luci-mod-system`** (17 JS), **`luci-mod-network`** (9 JS + `tools/network.js` + `dnsrecordhandlers.js`), **`luci-mod-status`** (21 JS + `status/include/*.js`), **`luci-mod-dashboard`** (11 JS), **`luci-mod-dsl`** (3 JS), **`luci-mod-battstatus`** (1 JS) — полностью работают в `luci-rs` (при этом `admin_status/index.ut` из `luci-mod-status` заменяется нативным загрузчиком карточек `status/include/*.js` в Trusted Shell).
- **`luci-mod-rpc`** — устаревший Lua JSON-RPC API (`/cgi-bin/luci/rpc/*`), используется только внешними Lua-клиентами, в браузерном UI не нужен.

### Остальные 74 официальных `luci-app-*` из `openwrt-25.12`
- **64 из 74** — чистый **Tier 1** (JS `view`, нулевые спец-требования).
- **10 пакетов со спец-требованиями** (учтены в архитектуре):
  - **Внешний `fetch` (Tier 3):** `luci-app-adblock-fast`, `luci-app-librespeed`, `luci-app-dockerman`.
  - **WebSocket (Tier 3):** `luci-app-aria2`, `luci-app-weechat`, `luci-app-dockerman` (покрываются тем же обобщённым WS-прокси `/ws/app/<id>`).
  - **Вложенный `iframe` (Tier 3):** `luci-app-apinger`, `luci-app-dockerman`.
  - **`cgi-exec` (Tier 2):** `luci-app-lxc`, `luci-app-sshtunnel`.
  - **`document.cookie` (Shim):** `luci-app-olsr-viz` (эмулируется локальным per-app cookie jar в Bootstrap Shim).
  - **Legacy `.ut` + CGI (Tier 5):** `luci-app-bmx7` (`luci-rs-cgi`).

---

## 7. Итог готовности к старту разработки

Реализация **4 базовых подсистем** в `luci-rs` (`ubus`/`broker` + `Capability Firewall` + `Sandbox Bootstrap Shim` + нативный `cgi-{upload,download,exec,backup}` + `WS-прокси`) даёт покрытие:
- **15 / 15 (100%)** всех ваших кастомных и форкнутых `luci-app-*`,
- **31 / 33 (93,9%)** целевых официальных пакетов без единого Lua/ucode-рантайма (и **33 / 33 (100%)** с нативными заменами для `commands` и `openvpn` или с `luci-rs-cgi`),
- **~97% всей официальной экосистемы `openwrt-25.12` `luci-app-*`**.
