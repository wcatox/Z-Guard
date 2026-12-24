<div align="center">

# Z-Guard

**Персональный туннель и обход DPI на Rust**  
WireGuard (`gotatun`) поверх обфусцированного UDP / ICMP CGNAT · локальный обход DPI · Smart DNS

[![Release](https://img.shields.io/github/v/release/wcatox/Z-Guard?label=Release&color=brightgreen)](https://github.com/wcatox/Z-Guard/releases/latest)
[![Docs](https://img.shields.io/badge/Docs-MkDocs-009688?logo=materialformkdocs&logoColor=white)](https://wcatox.github.io/Z-Guard/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Быстрый старт](#быстрый-старт) •
[Скачать](https://github.com/wcatox/Z-Guard/releases/latest) •
[Как работает](#как-работает) •
[FAQ](#частые-вопросы) •
[Безопасность](#проверка-обновлений) •
[Oracle Cloud Free](docs/oracle-cloud.md)

</div>

---

## Быстрый старт

### 0. Без VPS — режим Z-Guard Easy (Windows, Android, Linux)

Если своего сервера нет, можно подключиться в один клик через **Cloudflare WARP** (работает автономно на каждом устройстве):

1. **Windows:** скачайте **`Z-Guard-*-windows-x64-setup.exe`** (или `.zip`) из [Releases](https://github.com/wcatox/Z-Guard/releases/latest), откройте вкладку **«Z-Guard Easy»** и нажмите **«Включить Easy»** (ключи хранятся в **Windows DPAPI**).
2. **Android / TV:** откройте **+** (**Профили**), переключитесь на **«WARP (Easy)»** и нажмите **«Включить Easy (WARP)»** (ключи хранятся в **Android Keystore**; при желании можно импортировать JSON профиля с ПК).
3. **Linux / OpenWrt:** запустите `sudo zguard-client --warp --warp-scan --mode full` (профиль сохраняется в `/etc/zguard/warp-profile.json` с правами `0600`).
4. Если провайдер блокирует стандартный `engage.cloudflareclient.com`, нажмите **«Проверка WARP»** (или `--warp-scan`) — клиент просканирует пул IP/портов Cloudflare реальным WireGuard-хендшейком и сам выберет самый быстрый рабочий эндпоинт.

Доступны режимы **Весь трафик** / **Раздельная**, **Smart DNS** для Gemini / AI Studio (`dns.comss.one`, работает даже в режиме «Весь трафик»), выбор **MTU** (`1280` / `1360` / `1420`), проверка выхода (`cloudflare.com/cdn-cgi/trace`) и лёгкий тест скорости. Обычный профиль VPS и `Z-Guard Easy` переключаются взаимно без конфликтов.

---

### 1. Сервер (VPS)

Поддерживаются **Ubuntu 22.04 / 24.04** и **Debian 12+** (`x86_64` / `aarch64`, от 512 МБ RAM, KVM).

```bash
curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/install.sh -o /tmp/zguard-install.sh && sudo bash /tmp/zguard-install.sh && rm -f /tmp/zguard-install.sh
```

Установщик спросит **транспорт** (`hybrid` — рекомендуемый), **порт** (`51820`) и **доступ к панели** (по умолчанию только внутри туннеля `10.66.66.1:8080`).

- Меню управления на VPS: `zguard` (статус, ссылки `zguard://`, транспорт, логи, обновления).
- Пароль веб-панели: `/opt/zguard/panel-credentials.txt`.
- **Важно:** в облачном файрволе (Oracle Cloud, AWS, GCP, Hetzner) откройте входящий **UDP 51820** и **ICMP** (Echo Request/Reply). Нужен бесплатный VPS? См. [гайд по Oracle Cloud Always Free](docs/oracle-cloud.md).

> [!CAUTION]
> Если выбрать внешний доступ к веб-панели (`0.0.0.0:8080`), она работает по обычному **HTTP** без шифрования. Для повседневного использования оставляйте панель только внутри туннеля (`10.66.66.1:8080`).

### 2. Windows

1. Скачайте со страницы [Releases](https://github.com/wcatox/Z-Guard/releases/latest):
   - **`Z-Guard-*-windows-x64-setup.exe`** — установщик (рекомендуется; данные в `%APPDATA%\Z-Guard` сохраняются при обновлениях);
   - **`Z-Guard-*-windows-x64.zip`** — портативная сборка (распакуйте в папку без кириллицы, например `C:\Z-Guard\`).
2. Запустите `Z-Guard` (нужны права администратора для Wintun и WinDivert).
3. Импортируйте ссылку **`zguard://...`** из веб-панели (`http://10.66.66.1:8080`) или меню `zguard` *(либо сразу используйте встроенный режим **Z-Guard Easy** без VPS)*.
4. Выберите режим (`Раздельная` или `Весь трафик`) и нажмите **Подключить**.

### 3. Android и Android TV

1. Установите **`Z-Guard-*-android.apk`** из [Releases](https://github.com/wcatox/Z-Guard/releases/latest) (Android 8.0+, `arm64-v8a` / `armeabi-v7a` / `x86_64`, поддержка пульта Leanback).
2. Нажмите **+** и вставьте ссылку **`zguard://...`** *(или переключитесь на вкладку **«WARP (Easy)»** — работает без VPS и без ПК)*.
3. Нажмите кнопку питания и подтвердите системный запрос `VpnService`.

Доступны плитка быстрых настроек в шторке (поддерживает и VPS, и WARP), фильтр приложений, режимы **Умная** (Fake-IP с автообучением) / **Весь трафик**, **Smart DNS** и переключение `АВТО` / `ICMP` / `UDP`.

### 4. Linux Desktop

```bash
# Ubuntu / Debian (.deb из Releases)
sudo dpkg -i zguard-client_*_amd64.deb

# Или универсальный установщик (Ubuntu / Debian / Arch / Fedora)
curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/linux/install-linux.sh -o /tmp/zguard-linux.sh && sudo bash /tmp/zguard-linux.sh && rm -f /tmp/zguard-linux.sh

# Запуск (свой VPS)
sudo zguard-client --link 'zguard://...' --mode split
# Запуск (без VPS — Cloudflare WARP + автоподбор + Smart DNS)
sudo zguard-client --warp --warp-scan --mode full --smart-dns dns.comss.one
# или в фоне:
sudo systemctl enable --now zguard-client
```

### 5. Роутер OpenWrt

Поддерживаются OpenWrt **23.05 / 24.10** (`.ipk`), **25.x / snapshot** (`.apk`) и Keenetic (Entware).

```sh
opkg update && opkg install kmod-tun nftables ip-full
opkg install zguard_*_<arch>.ipk luci-app-zguard_*_all.ipk
```

Откройте **LuCI → VPN → Z-Guard**, вставьте ссылку `zguard://...`, выберите режим (`Split` / `Full`), включите **Masquerade LAN clients** и нажмите **Save & Apply**.

---

## Как работает

| Компонент | Назначение |
| :--- | :--- |
| **`zguard-server`** | Rust-сервер на `gotatun` (WireGuard), встроенный DNS `10.66.66.1:53`, веб-панель `10.66.66.1:8080`, автообновление с проверкой Ed25519 |
| **`zguard-desktop`** | Нативный Windows-клиент (`iced`, Wintun, трей), локальный DPI-обход (`WinDivert` + `zapret2`/Lua), Smart DNS, `CloudSync` |
| **`android`** | Kotlin + Rust JNI (`VpnService`, `gotatun`, Fake-IP `198.18.0.0/16` + прямая проба `198.19.0.0/16`, фильтр приложений) |
| **`zguard-client`** | Linux / OpenWrt / Keenetic демон (`/dev/net/tun` или `kmod-wireguard`, `fw3`/`fw4`, `fq_codel`, LuCI UI) |

### Режимы и транспорты

- **Раздельная маршрутизация (`electrovelik`):** в туннель идут только домены из `vpn-domains.txt`, `autohostlist.txt` и заданные подсети; `direct-dpi.txt` идёт напрямую с обходом DPI.
- **Весь трафик (`full`):** весь IPv4-трафик (и DNS) идёт через туннель (IPv6 на клиентах экранируется от утечек).
- **Транспорты:** `hybrid` *(рекомендуется на сервере)* · `udp_wgobfs` (UDP + обфускация `wgobfs`) · `icmp_cgnat` (ICMP Echo с восстановлением ID за CGNAT) · **WARP** (встроенный `Z-Guard Easy` на Windows, Android и Linux/OpenWrt с автоподбором эндпоинтов и `reserved`/`client_id`).
- **ИИ-агент (опционально):** работает со своим API-ключом (OpenRouter, Gemini, NVIDIA NIM, OpenAI, Groq, DeepSeek, Anthropic, Custom) — резолвит хвосты `autohostlist` с защитой от корневых CDN, подбирает стратегии `zapret2`, помогает с маршрутизацией и диагностикой.

История изменений публикуется на странице [**Releases**](https://github.com/wcatox/Z-Guard/releases).

---

## Частые вопросы

<details>
<summary><b>Подключается, но сайты не открываются / нет handshake</b></summary>

1. Откройте в облачном файрволе провайдера входящие **UDP** (порт `51820` по умолчанию) и **ICMP**.
2. Проверьте статус на VPS: `zguard` → пункт `1` (должны работать `zguard-server.service` и интерфейс `zg0`).
3. Попробуйте переключить транспорт между `icmp_cgnat` и `udp_wgobfs`.

</details>

<details>
<summary><b>Антивирус ругается или мешает другой DPI-обход на Windows</b></summary>

- Добавьте папку с `Z-Guard.exe` в исключения антивируса (из-за драйверов **WinDivert** и **Wintun**).
- Не запускайте одновременно с другими утилитами на базе WinDivert (`winws`, `winws2`, `zapret`).

</details>

<details>
<summary><b>В раздельном режиме сайты из <code>vpn-domains.txt</code> идут мимо туннеля</b></summary>

Отключите встроенный **DoH** в браузере — он обходит локальный DNS `127.0.0.1:53`. При необходимости используйте Smart DNS внутри Z-Guard.

</details>

<details>
<summary><b>Как обновить сервер</b></summary>

Запустите `zguard` на VPS → пункт **6** (или обновитесь в веб-панели `http://10.66.66.1:8080`). Клиенты и настройки сохраняются.

</details>

---

## Проверка обновлений

Каждый релиз содержит `SHA256SUMS.txt`, подпись Ed25519 `SHA256SUMS.txt.sig` и открытый ключ `zguard-release.pub`:

```bash
sha256sum -c SHA256SUMS.txt
openssl pkeyutl -verify -pubin -inkey zguard-release.pub \
  -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

<details>
<summary><b>Сборка из исходников</b></summary>

```bash
# Сервер (Linux)
cd rust && cargo build --release -p zguard-server

# Тесты и линтер
cd rust && cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
```

```powershell
# Windows клиент (MSVC)
cd rust
cargo +stable-x86_64-pc-windows-msvc build --release -p zguard-desktop
```

```bash
# Android APK (после сборки JNI через cargo-ndk в android/rust-jni)
cd android && ./gradlew assembleRelease
```

</details>

<details>
<summary><b>Структура репозитория</b></summary>

```text
Z-Guard/
├── install.sh             # Установщик VPS (Ubuntu / Debian)
├── scripts/zguard-menu.sh # Консольное меню `zguard`
├── rust/crates/           # proto, core, dpi, windows, desktop, linux, cli, server
├── android/               # Kotlin + Rust JNI (смартфоны и Android TV)
├── openwrt/               # Пакеты .ipk / .apk и LuCI UI
├── linux/                 # Сборщик .deb, systemd и установщик Linux Desktop
├── windows/zguard.iss     # Установщик Inno Setup
├── docker/                # Dockerfile и docker-compose.yml
└── docs/                  # Документация MkDocs
```

</details>

<details>
<summary><b>Настройка <code>dpi-config.lua</code> (zapret2 / Lua)</b></summary>

Поддерживаются и Lua-таблица `zguard = { ... }`, и сырые аргументы `zapret2` / `winws2` через `--new` (`--filter-tcp`, `--filter-udp`, `--filter-l7`, `--hostlist*`, `--lua-desync=fake|multisplit|multidisorder`).

```lua
zguard = {
  autohostlist = { enabled = true, fail_threshold = 3, fail_time = 60, stall_timeout_secs = 5 },
  zapret2 = [[
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=1,midsld
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=11
  ]]
}
```

</details>

<details>
<summary><b>VirusTotal (срез v2.0.1)</b></summary>

| Файл | Результат | Отчёт |
| :--- | :--- | :--- |
| `Z-Guard-2.0.1-windows-x64-setup.exe` | 1 / 58 | [VT](https://www.virustotal.com/gui/file/6dad682ed60d3afea20887a65ef149c5019e38a372abc635168d4e69b5ebeab5) |
| `Z-Guard.exe` | 1 / 69 | [VT](https://www.virustotal.com/gui/file/93218c26742c3cc82a4f73ba7b4ca57974f0521df0d8cc97ce4ac8afce14bbc6) |
| `Z-Guard-2.0.1-windows-x64.zip` | 2 / 65 | [VT](https://www.virustotal.com/gui/file/142fd550aeffe52164b2028b1007b1efb68756e8a4a59d650fbe8b9f57eba2e8) |
| `Z-Guard-2.0.1-android.apk` | 0 / 67 | [VT](https://www.virustotal.com/gui/file/f79db759f56a75c5ef9a8c74a3ca964d2c1bd9b5288b26dcf60de3c9c10fac7e) |
| `zguard-client-linux-amd64` | 0 / 64 | [VT](https://www.virustotal.com/gui/file/0fa8d1c68f0e05efdd69deddc518e5d53c5d01f50ab65a4f6e849abe2085d5a0) |
| `zguard-client_2.0.1-1_amd64.deb` | 0 / 47 | [VT](https://www.virustotal.com/gui/file/c8a96c7c9f41c42226c4eb6c92e5360fb7c66b28cd635529a31b246e608ed2fb) |
| `zguard-server-linux-amd64` | 0 / 64 | [VT](https://www.virustotal.com/gui/file/24004109c415762626dd80766fd309344821661034f8c53a5fcee9362ecc42cd) |

Единичные эвристические срабатывания на Windows вызваны драйвером **WinDivert** и отсутствием платной EV-подписи. Исходный код открыт, релизы собираются в GitHub Actions.

</details>

---

**Ссылки:** [Документация](https://wcatox.github.io/Z-Guard/) · [Oracle Cloud Free](docs/oracle-cloud.md) · [SECURITY.md](SECURITY.md) · [AGENTS.md](AGENTS.md) · [Лицензия MIT](LICENSE)
