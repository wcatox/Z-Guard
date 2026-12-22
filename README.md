<div align="center">

# Z-Guard

**Персональный туннель и обход DPI на Rust**  
WireGuard-совместимый протокол (`gotatun`) поверх обфусцированного UDP / ICMP CGNAT + локальный движок обхода DPI и Smart DNS

[![Release](https://img.shields.io/github/v/release/wcatox/Z-Guard?label=Release&color=brightgreen)](https://github.com/wcatox/Z-Guard/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B-orange?logo=rust&logoColor=white)](rust/Cargo.toml)
[![Linux VPS](https://img.shields.io/badge/Server-Ubuntu%20%7C%20Debian-E95420?logo=ubuntu&logoColor=white)](#часть-1-быстрое-развёртывание-сервера-vps)
[![Windows](https://img.shields.io/badge/Client-Windows-0078D6?logo=windows&logoColor=white)](#часть-2-подключение-с-windows)
[![Android](https://img.shields.io/badge/Client-Android%20%26%20TV-3DDC84?logo=android&logoColor=white)](#часть-3-подключение-с-android-и-android-tv)
[![Linux](https://img.shields.io/badge/Client-Linux%20Desktop-FCC624?logo=linux&logoColor=black)](#часть-4-подключение-с-linux-desktop)
[![OpenWrt](https://img.shields.io/badge/Router-OpenWrt%2023.05%2B-00B5E2?logo=openwrt&logoColor=white)](#часть-5-установка-на-роутер-openwrt)
[![Docs](https://img.shields.io/badge/Docs-MkDocs%20Material-009688?logo=materialformkdocs&logoColor=white)](https://wcatox.github.io/Z-Guard/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Скачать (Releases)](https://github.com/wcatox/Z-Guard/releases/latest) •
[Интерфейс](#-интерфейс-v20) •
[Возможности](#-что-это-и-как-работает) •
[Режимы работы](#-режимы-маршрутизации-и-транспорты) •
[Установка сервера](#часть-1-быстрое-развёртывание-сервера-vps) •
[Клиенты (Win / Android / TV / Linux)](#часть-2-подключение-с-windows) •
[Роутеры OpenWrt](#часть-5-установка-на-роутер-openwrt) •
[Документация](https://wcatox.github.io/Z-Guard/) •
[Частые вопросы](#-частые-вопросы-и-решение-проблем)

</div>

---

## 🎨 Интерфейс (v2.5)

<table>
  <tr>
    <td align="center" width="39%"><b>Windows клиент (<code>Z-Guard.exe</code>)</b><br/><br/><img src="docs/assets/preview-windows.png" alt="Z-Guard Windows UI" width="100%"/></td>
    <td align="center" width="39%"><b>Веб-панель сервера (<code>10.66.66.1:8080</code>)</b><br/><br/><img src="docs/assets/preview-panel.png" alt="Z-Guard Web Panel UI" width="100%"/></td>
    <td align="center" width="22%"><b>Android / TV</b><br/><br/><img src="docs/assets/preview-android.png" alt="Z-Guard Android UI" width="185"/></td>
  </tr>
</table>

---

## ⚡ Что это и как работает

**Z-Guard** объединяет собственный сервер на VPS и нативные клиенты для Windows, Android / Android TV, Linux Desktop и роутеров OpenWrt:

- **Сервер на Linux VPS (`zguard-server`)** — написан на Rust поверх `gotatun` (WireGuard), поддерживает маскировку трафика `wgobfs` и `udp2icmp:cgnat` (в том числе одновременно в гибридном режиме), встроенную веб-панель управления на `10.66.66.1:8080`, **встроенный DNS `10.66.66.1:53`** и консольное меню `zguard`.
- **Клиент для Windows (`zguard-desktop`)** — нативное приложение с иконкой в трее, Wintun-адаптером, локальным DPI-движком (`zguard-dpi` на WinDivert с `zapret2`/`winws2`-совместимыми правилами), умным DNS (`127.0.0.1:53`, поддержка DoT/DoH/plain) и синхронизацией списков `CloudSync`.
- **Клиент для Android и Android TV (`android`)** — приложение на базе `VpnService` и Rust JNI (`gotatun` + обфускация), с поддержкой смартфонов и ТВ-приставок (мультиархитектура `arm64-v8a` / `armeabi-v7a` / `x86_64`, `LEANBACK_LAUNCHER`, D-pad управление с пульта), импортом `zguard://`, умной маршрутизацией через Fake-IP (`198.18.0.0/15`), фильтром приложений, Smart DNS и **плиткой быстрых настроек (Quick Settings Tile)** для переключения VPN из шторки уведомлений.
- **Клиент для Linux Desktop и роутеров OpenWrt (`zguard-client`)** — нативный демон на Rust (`/dev/net/tun`, поддержка `x86_64`, `ARM`, `ARM64`, `MIPS` / `MIPSel`), пакеты `.deb` + `systemd` для ПК, а также пакеты `.ipk` (OpenWrt 23.05 / 24.10), `.apk` (25.x / snapshot) и веб-интерфейс **LuCI (`luci-app-zguard`)** с NAT для LAN-клиентов роутера.

> [!NOTE]
> **Оптимизация задержки (`fq_codel`).** Сервер и клиенты при необходимости настраивают `fq_codel` на туннельном интерфейсе и WAN для снижения джиттера и буферблота под нагрузкой (видео, торренты, игры).

---

## 🧭 Архитектура

```mermaid
flowchart LR
  subgraph CL["Клиенты"]
    W["Windows · Z-Guard.exe + WinDivert"]
    A["Android / TV · Probe + AutoHostList"]
    R["OpenWrt / Keenetic · NFQUEUE"]
    L["Linux Desktop · zguard-client"]
  end

  subgraph TR["Транспорты"]
    U["UDP wgobfs"]
    I["ICMP CGNAT"]
    H["Hybrid"]
  end

  SRV["zguard-server · gotatun<br/>Web Panel 10.66.66.1:8080"]

  W --> U
  W --> I
  A --> U
  A --> I
  R --> U
  L --> I
  U --> SRV
  I --> SRV
  H --> SRV
```

Клиенты подключаются к серверу через один из трёх транспортов обфускации; сервер на `gotatun` поднимает WireGuard-туннель и внутреннюю веб-панель `http://10.66.66.1:8080`.

---

## 🆕 Что нового в v2.7.1 (Z-Guardian)

- **Android (`Z-Guard Space`)**: плавные анимации открытия/закрытия bottom-sheet без мелькания (`OnPreDrawListener` + аппаратный слой), исправлен видимый текст в переключателях транспорта/маршрутизации, компактный бейдж `ЗАЩИЩЕНО`, поднятая композиция сцены, сглаженные формы островков, единый стиль и толщина иконок (`Маршруты`, `+ Профиль`, `Приложения`, `ИИ-агент`), белая нижняя полоса навигации в цвет планеты (с тёмным индикатором жестов) и обновлённая монохромная иконка приложения.

### Основные изменения v2.7.0 (Z-Guardian)

> [!IMPORTANT]
> **Редизайн Android-клиента (Z-Guard Space) + комплексный аудит безопасности и стабильности:**
> - **Android / TV (`Z-Guard Space`)**: полностью переработанный нативный монохромный интерфейс — глубокий звёздный фон с астероидами, органические белые островки с переключателями транспорта (`АВТО`/`ICMP`/`UDP`) и маршрутизации (`УМНАЯ`/`Весь трафик`), кнопка питания с живой анимацией, вращающийся горизонт планеты с таймером сессии, скоростью, трафиком и пингом, и белые скруглённые bottom-sheet панели (`Маршруты`, `Профили`, `Приложения`, `ИИ-агент`, `Журнал и DPI`, `Настройки`, `Панель сервера`).
> - Исправлен статичный бейдж `6` из прототипа — на главном экране отображается только реальное количество доменов из `autohostlist.txt` (скрывается при `0`), добавлены реальный переключатель скрытия адреса профиля и управление анимацией.
> - **Аудит и исправления (все платформы)**: fail-closed DNS в `Full`-режиме даже для нераспарсенных запросов, фикс обрезания кириллических `'Т'`/`'Ч'` в Lua DPI-парсере, проверка `symlink_metadata` при старте сервера, ограничение и чтение тела `/sub/` только после проверки rate-limit и токена, `Keystore`-защита без fallback в открытый текст на Android, сериализация сохранений ИИ (`AtomicLong`/`aiSaveExec`), защита несохранённых правок в редакторах Desktop/Web, фикс сборки `zguard-linux`.

### Основные изменения v2.5.0 (Z-Guardian)

> [!IMPORTANT]
> **ИИ-агент и мультипровайдерная интеграция (Windows, Android/TV, веб-панель VPS):**
> - Поддержка **OpenRouter, Google Gemini, NVIDIA NIM, OpenAI, Groq, DeepSeek, Anthropic Claude** и кастомных OpenAI-совместимых эндпоинтов, загрузка списка моделей, проверка соединения и 4 настраиваемых системных промпта, с синхронизацией через `/sub/{token}` и локальным режимом.
> - **Резолвер хвостов (`autohostlist`)** с защитой от «CDN-взрыва» (блокировка корневых CDN `googleapis.com`, `cloudfront.net`, `akamaihd.net`, `cloudflare.com` и др.), **ИИ-тренер стратегий `zapret2` (`--lua-desync=`) / `zapret1`** с компактной телеметрией и автооткатом, **NL-маршрутизация с превью diff** и **ИИ-доктор сети** (без утечки ключей и секретов).
> - **Обновлённый минималистичный UI Android/TV**, отдельная вкладка **«ИИ-агент»** на Windows, поддержка `zapret` v1 + `zapret2`/Lua, а также исправления ICMP/UDP хендшейка и потоковой скорости на ПК.

### Основные изменения v2.0.1 / v2.0.0

> [!NOTE]
> **Восстановлена полная скорость и стабильный пинг на ПК + кратно снижено потребление ОЗУ:**
> - Убран потолок `.worker_threads(2)` в движке `gotatun` (`zguard-desktop`, `zguard-server`, `zguard-linux`), из-за которого на многопоточных ПК пропускная способность падала и появлялся джиттер пинга.
> - GUI `Z-Guard.exe` переведён с тяжёлого GPU-бэкенда `wgpu` (DirectX 12 / Vulkan) на лёгкий CPU-рендерер `tiny-skia`, исключающий выделение GPU-буферов и фоновые потоки видеодрайвера без потери качества UI.

> [!NOTE]
> **Единый графитово-изумрудный дизайн (`#0F1012` + `#10E07A`) и новые векторные иконки** для Windows, Android/TV, веб-панели и OpenWrt LuCI, **полноценный установщик Windows (`*-windows-x64-setup.exe`)** в дополнение к портативному `.zip`, а также скрытие деталей профиля и настраиваемая подсказка DoH.

> [!NOTE]
> **Security Core:** зануление ключей (`WgObfs`, генератор WireGuard) в памяти, кэшированный `Aes128Gcm`, constant-time проверка логина и zero-alloc `verify_session`, `SameSite=Strict`, скрытие `priv_key` из `/api/status`, обязательная проверка `SHA256SUMS.txt` и безопасные временные файлы в апдейтере.

> [!NOTE]
> **Оптимизация RAM (без урезания функционала):** `Arc<PanelConfig>` CoW-снимки на сервере, кэширование парсинга Lua/логов в `zguard-desktop`, лимиты `IcmpIdMap` (`4096`), оптимизация каналов JNI и `onTrimMemory` на Android.

---

## 🔀 Режимы маршрутизации и транспорты

### Режимы маршрутизации

| Режим | Как называется в UI | Принцип работы |
| :--- | :--- | :--- |
| **Split** (`electrovelik`) | Windows: **Раздельная маршрутизация**<br>Android: **Умная (списки)** | Через туннель идут только домены из `vpn-domains.txt` и заданные подсети. Домены из `direct-dpi.txt` открываются напрямую через локальный DPI-обход (на Windows). Недоступные хосты автоматически добавляются в `autohostlist.txt`. |
| **Full** (`full`) | **Весь трафик** | Весь трафик устройства направляется в зашифрованный туннель. На Android можно дополнительно ограничить туннель только выбранными приложениями. |

### Поддерживаемые транспорты обфускации

| Транспорт | Описание | Где работает |
| :--- | :--- | :--- |
| `hybrid` | Одновременный приём **ICMP CGNAT** и **UDP `wgobfs`** на одном сервере — клиент может переключаться без перенастройки VPS | Сервер (`zguard-server`) |
| `icmp_cgnat` | Инкапсуляция WireGuard-пакетов в ICMP Echo с обфускацией `wgobfs` и восстановлением ID за CGNAT | Сервер, Windows, Android |
| `udp_wgobfs` | WireGuard поверх UDP с потоковой обфускацией заголовков и полезной нагрузки (`wgobfs`) | Сервер, Windows, Android |

---

## 🚀 Быстрый старт

### Часть 1. Быстрое развёртывание сервера (VPS)

#### Требования к VPS

| Параметр | Минимальные (1–10 устройств) | Оптимальные (15–50+ устройств, 4K) |
| :--- | :--- | :--- |
| **CPU** | 1 vCPU (`x86_64` или `ARM64`) | 2 vCPU (AMD EPYC / Ryzen или ARM64 Ampere) |
| **RAM** | 512 МБ (рекомендуется от 1 ГБ; сам `zguard-server` занимает ~20–40 МБ) | 2 ГБ |
| **Диск** | от 10 ГБ (бинарник ~3 МБ, запас под ОС и swap 2 ГБ при сборке из исходников) | 15–20 ГБ SSD/NVMe |
| **Сеть** | 100 Мбит/с, от 500 ГБ–1 ТБ/мес, белый IPv4 | 500 Мбит/с – 1 Гбит/с, 2–5 ТБ/мес или безлимит |
| **ОС / KVM** | Ubuntu 22.04 / 24.04 или Debian 12+ на KVM (root, `/dev/net/tun`, доступ к `iptables`/`nftables`/ICMP) | Ubuntu 22.04 / 24.04 или Debian 12+ на KVM |

> [!NOTE]
> Для режимов `icmp_cgnat` и `hybrid` важно, чтобы сам хостер не резал входящий и исходящий **ICMP**. На некоторых дешёвых или защищённых Anti-DDoS площадках ICMP ограничивают — в таком случае используйте транспорт `udp_wgobfs`.

#### Установка

Поддерживаются **Ubuntu 22.04 / 24.04** и **Debian 12+** (`x86_64` / `aarch64`). Выполните на сервере:

```bash
curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/install.sh -o /tmp/zguard-install.sh && sudo bash /tmp/zguard-install.sh && rm -f /tmp/zguard-install.sh
```

Скрипт интерактивно предложит выбрать:
1. **Транспорт** (`hybrid` — рекомендуется, `icmp_cgnat` или `udp_wgobfs`).
2. **Порт WireGuard** (по умолчанию `51820`).
3. **Доступ к веб-панели** (по умолчанию только внутри туннеля `10.66.66.1:8080`).

После установки:
- Вызовите `zguard` в терминале VPS для открытия меню управления (статус, ссылки `zguard://`, смена транспорта, сброс пароля, логи, включение TCP BBR, обновления).
- Пароль от веб-панели сохраняется в `/opt/zguard/panel-credentials.txt`.
- Подключитесь клиентом и откройте веб-панель: **`http://10.66.66.1:8080`**.

> [!CAUTION]
> **Что делает `install.sh` на VPS и требования к файрволу:**
> - **Системные изменения:** устанавливает пакеты (`iptables`, `nftables`, `iproute2`, `curl`, `git`, `build-essential`, `pkg-config`, `python3`), записывает `/etc/sysctl.d/99-zguard.conf` (`ip_forward=1`, `icmp_ratelimit=0`, `tcp_bbr`), создаёт каталог `/opt/zguard` (`0700`) и systemd-службу `zguard-server.service`.
> - **Правила `iptables`:** точечно добавляет в начало `INPUT`/`FORWARD` правила `ACCEPT` для `UDP 51820` (выбранного порта), `ICMP echo-request/reply` и интерфейса `zg0` (без сброса существующих правил провайдера).
> - **Облачный файрвол VPS:** на **Oracle Cloud, AWS, GCP, Hetzner** и аналогичных площадках обязательно откройте в веб-панели провайдера (Security Lists / Firewall) входящий **UDP 51820** и **ICMP** (Echo Request/Reply), иначе клиенты не смогут подключиться. Если на VPS включён `ufw` или `firewalld`, разрешите эти же порты/ICMP или отключите конфликтующий файрвол.
> - **Веб-панель `0.0.0.0:8080`:** при выборе внешнего доступа панель работает по **нешифрованному HTTP** — пароль и cookie передаются открытым текстом. Для повседневной работы оставляйте доступ только внутри туннеля (`10.66.66.1:8080`).

> [!TIP]
> Нужен бесплатный VPS? Подробная пошаговая инструкция по развёртыванию на **Oracle Cloud Always Free** (лимиты, настройка Security Lists и `nftables`/`iptables`) находится в [`docs/oracle-cloud.md`](docs/oracle-cloud.md) и на [сайте документации](https://wcatox.github.io/Z-Guard/oracle-cloud/).

---

### Часть 2. Подключение с Windows

1. Скачайте клиент со страницы [**Releases**](https://github.com/wcatox/Z-Guard/releases/latest) в удобном формате:
   - **Установщик (рекомендуется):** **`Z-Guard-*-windows-x64-setup.exe`** — классический мастер установки (устанавливает `Z-Guard.exe`, `WinDivert.dll`, `WinDivert64.sys` и `wintun.dll` в `C:\Program Files\Z-Guard`, создаёт ярлыки в меню «Пуск» / на рабочем столе и чистый деинсталлятор в «Параметрах»). Профиль и списки хранятся в `%APPDATA%\Z-Guard` и не затираются при обновлениях.
   - **Портативная версия:** **`Z-Guard-*-windows-x64.zip`** — распакуйте в любую папку без кириллицы и лишних пробелов (например, `C:\Z-Guard\`) и запустите `Z-Guard.exe`.
2. Запустите `Z-Guard` — приложение откроется, поднимет Wintun-адаптер и появится в системном трее.
3. Скопируйте ссылку **`zguard://...`** из веб-панели (`http://10.66.66.1:8080`) или консольного меню `zguard` и импортируйте её в окне клиента.
4. Выберите режим (**Раздельная маршрутизация** или **Весь трафик**) и нажмите **Подключить**.

> [!TIP]
> Клиенту требуются права администратора (вшит манифест `requireAdministrator`) для создания Wintun-адаптера, управления маршрутами и работы драйвера WinDivert. Для портативной сборки выбирайте путь без кириллицы (например, `C:\Z-Guard\`).

Настройки и списки (редактируются прямо в интерфейсе или в папке клиента):
- `vpn-domains.txt` — домены, которые идут через WireGuard-туннель.
- `direct-dpi.txt` — домены, которые идут напрямую с обходом DPI.
- `autohostlist.txt` — список автообучения при сбоях TLS-соединения.
- `smart-dns-domains.txt` — домены для резолвинга через персональный Smart DNS.
- `dpi-config.lua` — правила обхода DPI (поддерживает пресеты и кастомные флаги `zapret2` / `winws2`).
- **CloudSync** — автоматическая синхронизация списков и `dpi-config.lua` с веб-панелью сервера.

---

### Часть 3. Подключение с Android и Android TV

1. Скачайте **`Z-Guard-v*-android.apk`** со страницы [**Releases**](https://github.com/wcatox/Z-Guard/releases/latest) и установите на смартфон или ТВ-приставку (в одном APK собраны `arm64-v8a`, `armeabi-v7a` и `x86_64`, Android 8.0+ / `minSdk 26`).
2. Откройте приложение (на **Android TV** иконка появится в главном меню Leanback; поддерживается навигация пультом через **D-pad**).
3. Вставьте ссылку **`zguard://...`** (или отсканируйте QR-код из веб-панели).
4. Нажмите кнопку подключения и подтвердите системный запрос на создание VPN (`VpnService`).
5. При необходимости выберите режим (**Умная (списки)** с Fake-IP или **Весь трафик**), транспорт (`Из профиля`, `ICMP CGNAT`, `UDP wgobfs`) и фильтр по приложениям.
6. На смартфоне или планшете можно добавить **плитку быстрых настроек Z-Guard** в шторку Android и включать/выключать VPN одним тапом (первый запуск после установки нужно сделать из приложения для выдачи разрешения `VpnService`).

> [!NOTE]
> **Android AutoHostList (Probe).** Клиент раздаёт два разных Fake-IP-диапазона, чтобы разделить туннель и прямые подключения: `198.18.0.0/16` — адреса доменов из `vpn-domains.txt` и `autohostlist.txt`, трафик которых идёт **через WireGuard-туннель**; `198.19.0.0/16` — адреса для **прямой пробы (probe)** неизвестных зарубежных доменов: соединение идёт **напрямую мимо туннеля**, а при сбое или DPI-блокировке (таймаут / TCP `RST` после `ClientHello`) домен автоматически добавляется в `autohostlist.txt` и переводится в **WireGuard-туннель**. Благодаря этому маршрутизация настраивается автоматически, без ручного ведения списков.

---

### Часть 4. Подключение с Linux Desktop

1. **Ubuntu / Debian (`.deb`):** скачайте `zguard-client_*_amd64.deb` (или `arm64.deb`) со страницы [**Releases**](https://github.com/wcatox/Z-Guard/releases/latest) и установите:
   ```bash
   sudo dpkg -i zguard-client_*_amd64.deb
   ```
Либо воспользуйтесь универсальным скриптом для Ubuntu / Debian / Arch / Fedora:
    ```bash
    curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/linux/install-linux.sh -o /tmp/zguard-linux.sh && sudo bash /tmp/zguard-linux.sh && rm -f /tmp/zguard-linux.sh
    ```
2. Импортируйте профиль и запустите службу:
   ```bash
   sudo zguard-client --link 'zguard://...' --mode split
   # или через systemd в фоне:
   sudo systemctl enable --now zguard-client
   ```

---

### Часть 5. Установка на роутер OpenWrt

Поддерживаются **OpenWrt 23.05 / 24.10** (`.ipk` через `opkg`) и **OpenWrt 25.x / snapshot** (сборка `.apk` через `openwrt/build-apk.sh`), а также популярные архитектуры роутеров (`aarch64_cortex-a53`, `aarch64_generic`, `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a9`, `x86_64`, `mipsel_24kc`, `mips_24kc`).

1. Установите зависимости на роутере:
   ```sh
   opkg update && opkg install kmod-tun nftables ip-full
   ```
2. Скачайте пакет под архитектуру вашего роутера и пакет веб-интерфейса LuCI со страницы [**Releases**](https://github.com/wcatox/Z-Guard/releases/latest) и установите:
   ```sh
   opkg install zguard_*_<arch>.ipk luci-app-zguard_*_all.ipk
   ```
3. Откройте веб-интерфейс роутера **LuCI → VPN → Z-Guard**, вставьте ссылку `zguard://...`, выберите режим (`Split` / `Full`), включите **Masquerade LAN clients** и нажмите **Save & Apply**.

> [!NOTE]
> **fw3 / fw4 и Keenetic (Entware).** Пакеты одинаково работают с классическим **fw3** (iptables) и современным **fw4** (nftables): интерфейс `zg0`, маршруты, NAT и симметричный MSS-клэмпинг (`iifname`/`oifname`) настраиваются автоматически, а hotplug-скрипты `zguard` восстанавливают конфигурацию после `fw3`/`fw4 reload` и переподключения WAN. На **Keenetic** с установленным **Entware** тот же статический (`musl`) `zguard-client` запускается как демон Entware (`/opt/etc/init.d`) и использует NFQUEUE-обход DPI поверх транспортов `udp_wgobfs` / `icmp_cgnat` / `hybrid`.

> [!NOTE]
> **DNS на роутере, низкий пинг Wi-Fi и Kernel WireGuard.** Начиная с `v1.2.0` локальный DNS-прокси роутера (`127.0.0.1:5353`) работает в **обоих режимах (`Split` и `Full`)**, использует встроенный DNS-форвардер на сервере (`10.66.66.1:53`) и отсекает `AAAA`/`HTTPS` для туннельных доменов — это исправляет работу Gemini/AI и убирает лишние задержки по Wi-Fi. Дополнительно на `zg0` включается **`fq_codel`** с пониженным `txqueuelen`, а в LuCI доступен просмотр логов (`/tmp/zguard-last.log`). На роутерах с установленным `kmod-wireguard` клиент автоматически использует встроенное в ядро WireGuard для криптографии (Generic Netlink `SET_DEVICE`), сохраняя обфускацию `wgobfs` / `icmp_cgnat` в userspace (`--engine auto|kernel|userspace`).

> [!TIP]
> Сервер и клиент также можно запускать в **Docker** (`docker/Dockerfile.server`, `docker/Dockerfile.client`, `docker/docker-compose.yml`).

---

## 🛠 Для продвинутых пользователей

<details>
<summary><b>Архитектура и структура репозитория</b></summary>

```text
Z-Guard/
├── install.sh                     # Автоустановщик и мигратор сервера (Ubuntu / Debian)
├── scripts/zguard-menu.sh         # Консольное меню управления `zguard` на VPS
├── docs/                          # Документация MkDocs Material
│   ├── index.md
│   └── oracle-cloud.md
├── rust/                          # Cargo workspace (v2.7.1)
│   ├── crates/
│   │   ├── zguard-proto/          # Протокол, ссылки zguard://, wgobfs, udp2icmp
│   │   ├── zguard-core/           # Списки доменов, Smart DNS (DoT/DoH/plain), CloudSync
│   │   ├── zguard-dpi/            # Локальный DPI-движок (WinDivert + парсер zapret2/Lua)
│   │   ├── zguard-windows/        # Wintun-адаптер, маршруты iphlpapi, процессы
│   │   ├── zguard-desktop/        # Windows GUI-клиент на iced + трей
│   │   ├── zguard-linux/          # Linux / OpenWrt клиент (`zguard-client`, TUN/kmod-wg + fq_codel + nftables)
│   │   ├── zguard-cli/            # Консольный клиент и диагностические пробы
│   │   └── zguard-server/         # Сервер (gotatun + wgobfs/ICMP + DNS 10.66.66.1:53 + axum панель + updater)
│   └── assets/                    # Fake TLS/QUIC/STUN/Discord бинарники и WinDivert lib/def
├── openwrt/                       # Пакеты OpenWrt (.ipk / .apk), procd, UCI и LuCI UI
├── linux/                         # Установщик, systemd-юнит и сборщик .deb для Linux Desktop
├── windows/                       # Скрипт установщика Windows (Inno Setup: zguard.iss)
├── docker/                        # Dockerfile для сервера/клиента и docker-compose.yml
└── android/                       # Android и Android TV клиент (Kotlin + VpnService + Quick Settings Tile)
    ├── app/                       # UI, настройки, VPN-сервис, плитка шторки
    └── rust-jni/                  # Rust JNI-библиотета (gotatun + Fake-IP DNS + транспорт)
```

</details>

<details>
<summary><b>Настройка DPI-стратегий (<code>dpi-config.lua</code>) и списков маршрутизации</b></summary>

В `dpi-config.lua` можно использовать либо Lua-таблицу `zguard = { ... }`, либо чистый формат аргументов `zapret2` / `winws2` (разделитель профилей — `--new`).

Пример базовой конфигурации:

```lua
zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 3,
    fail_time = 60,
    stall_timeout_secs = 5,
  },

  zapret2 = [[
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=1,midsld
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=11
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
  ]]
}
```

Поддерживаемые параметры `zguard-dpi`:
- **Фильтры**: `--filter-tcp`, `--filter-udp`, `--filter-l7` (`tls`, `quic`, `discord`, `stun`), `--out-range`.
- **Списки**: `--hostlist`, `--hostlist-exclude`, `--hostlist-auto`, `--hostlist-auto-fail-threshold`, `--hostlist-auto-fail-time`.
- **Действия (`--lua-desync` / `--dpi-desync`)**: `fake` (`blob=fake_default_tls` / `fake_default_quic`, `tcp_md5`, `badsum`, `tcp_seq`, `ip_ttl`, `repeats`), `multisplit`, `multidisorder` с позициями (`1`, `midsld`, `sni`, `sniext+1`).

</details>

<details>
<summary><b>Сборка из исходников (Rust и Android)</b></summary>

#### Сервер (`zguard-server`, Linux)
```bash
cd rust
cargo build --release -p zguard-server
```

#### Клиент для Windows (`zguard-desktop`, MSVC)
Требуется toolchain `stable-x86_64-pc-windows-msvc` и MSVC Build Tools 2022:
```powershell
cd rust
cargo +stable-x86_64-pc-windows-msvc build --release -p zguard-desktop
```

#### Тесты и линтер
```bash
cd rust
cargo test
cargo clippy --all-targets -- -D warnings
```

#### Клиент для Android
1. Соберите JNI-библиотеку под `arm64-v8a` в `android/rust-jni/` (с установленным Android NDK и таргетом `aarch64-linux-android`).
2. Соберите APK через Gradle:
```bash
cd android
./gradlew assembleRelease
```

</details>

<details>
<summary><b>Разработка с AI-агентами и используемые скиллы</b></summary>

Правила и архитектура для AI-ассистентов зафиксированы в **[AGENTS.md](AGENTS.md)**. Основные требования при работе с проектом:

- **Глобальные Rust-скиллы (`actionbook/rust-skills`):**
  - Маршрутизация и стиль: `rust-router`, `coding-guidelines`, `rust-learner`;
  - Механика и надёжность (`m01`–`m07`): `m01-ownership`, `m02-resource`, `m03-mutability`, `m04-zero-cost`, `m05-type-driven`, `m06-error-handling`, `m07-concurrency`;
  - Архитектура, FFI и производительность (`m09`–`m15` + `unsafe`): `unsafe-checker` *(WinDivert / Wintun / Netlink / JNI)*, `m09-domain`, `m10-performance`, `m11-ecosystem`, `m12-lifecycle`, `m13-domain-error`, `m14-mental-model`, `m15-anti-pattern`;
  - Домены и LSP-анализ: `domain-cli`, `domain-web`, `domain-cloud-native`, `rust-code-navigator`, `rust-call-graph`, `rust-symbol-analyzer`, `rust-trait-explorer`, `rust-deps-visualizer`, `rust-refactor-helper`, `rust-skill-creator`, `rust-daily`, а также процессные `investigate-first`, `surgical-patch`, `safe-refactor`, `lean-build`, `verify-and-stop`.
- **Дизайн и UI (`zguard-desktop`, `Z-Guard.exe`):**
  - Локальный скилл **`unslop`** (9-проходная зачистка AI-слопа, сетка 4 px, тихий нейтральный хром).
  - Рекомендованные внешние скиллы из каталога GitHub Skills: [`nextlevelbuilder/ui-ux-pro-max-skill`](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill), [`pbakaus/impeccable`](https://github.com/pbakaus/impeccable), [`Dammyjay93/interface-design`](https://github.com/Dammyjay93/interface-design), [`oil-oil/oil-ui`](https://github.com/oil-oil/oil-ui) и [`morganlinton/BeautifulRust`](https://github.com/morganlinton/BeautifulRust).
  - **Принцип палитры (фирменный ярко-зелёный без токсичности):** дизайн строится вокруг бренд-акцента `#10E07A` / `#00E676` с тёмным текстом `#09110D` на абсолютно нейтральном матовом графите — при полном отказе от свечений (glow), градиентов, цветных/зелёных рамок на карточках, токсичных фоновых заливок и россыпи декоративных пилюль.

</details>

---

## ❓ Частые вопросы и решение проблем

<details>
<summary><b>Туннель подключается, но сайты не открываются / нет handshake</b></summary>

1. **Проверьте фаервол облачного провайдера** (особенно в Oracle Cloud / AWS / GCP): должны быть открыты входящие **UDP** на выбранном порту (по умолчанию `51820`) и **ICMP** (для транспорта `icmp_cgnat` / `hybrid`).
2. Проверьте статус сервиса на VPS командой `zguard` → пункт `1` (должны быть активны `zguard-server.service` и интерфейс `zg0`).
3. Если провайдер режет один из протоколов, переключите транспорт в меню `zguard` или в клиенте между `icmp_cgnat` и `udp_wgobfs`.

</details>

<details>
<summary><b>Конфликт с антивирусом или другим DPI-обходом на Windows</b></summary>

- Драйвер **WinDivert** и **Wintun** могут блокироваться строгими настройками антивируса — добавьте папку с `Z-Guard.exe` в исключения.
- Не запускайте параллельно с другими утилитами на базе WinDivert (`winws`, `winws2`, `zapret` и т.п.) — перехватчики будут мешать друг другу.

</details>

<details>
<summary><b>В режиме «Раздельная маршрутизация» сайты из <code>vpn-domains.txt</code> идут мимо VPN</b></summary>

> [!NOTE]
> При включённом **DoH (DNS-over-HTTPS)** в браузере запросы уходят в обход локального DNS `127.0.0.1:53`, поэтому клиент не видит обращение к домену и не может динамически направить его в туннель.

Отключите встроенный DoH в настройках браузера (Chrome / Edge / Firefox) — при необходимости используйте встроенный **Smart DNS** (DoT/DoH) внутри самого Z-Guard.

</details>

<details>
<summary><b>Как обновить сервер</b></summary>

Подключитесь к VPS по SSH, запустите `zguard` и выберите пункт **6) Проверить и установить обновление с GitHub**, либо обновитесь из веб-панели `http://10.66.66.1:8080`. Настройки и клиенты в `/opt/zguard/panel.json` сохраняются. При обновлении до `v2.0.0` на сервере автоматически поднимается встроенный DNS-форвардер `10.66.66.1:53` и `fq_codel` на `zg0`.

</details>

---

## 🔐 Проверка подлинности обновлений (SHA-256 + Ed25519)

Каждый релиз сопровождается контрольными суммами и криптографической подписью, которые собирает CI (workflow **Release** → job **finalize-release**):

- **`SHA256SUMS.txt`** — SHA-256 всех артефактов релиза;
- **`SHA256SUMS.txt.sig`** — подпись `SHA256SUMS.txt` ключом **Ed25519** (закрытый ключ хранится в секрете `ZGUARD_RELEASE_SIGNING_KEY`);
- **`zguard-release.pub`** — публичный Ed25519-ключ для проверки подписи.

Проверка скачанных файлов:

```bash
# 1. Целостность по SHA-256
sha256sum -c SHA256SUMS.txt

# 2. Подлинность подписи Ed25519
openssl pkeyutl -verify -pubin -inkey zguard-release.pub \
  -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Меню `zguard` и веб-панель при самообновлении сверяют хеш загруженного бинарника с `SHA256SUMS.txt` и проверяют подпись `SHA256SUMS.txt.sig`, прежде чем заменить рабочий файл — это защищает от подмены артефакта при обновлении.

> [!TIP]
> Если подпись недоступна (секрет `ZGUARD_RELEASE_SIGNING_KEY` не задан), выкладывается только `SHA256SUMS.txt`, и обновление проверяется по SHA-256. Все файлы — со страницы [**Releases**](https://github.com/wcatox/Z-Guard/releases/latest).

---

## 🛡 Проверка безопасности (VirusTotal)

Результаты проверки бинарников релиза **`v2.0.1`** ([контрольные суммы `SHA256SUMS.txt`](https://github.com/wcatox/Z-Guard/releases/tag/v2.0.1)):

| Файл | Результат | Отчёт VirusTotal |
| :--- | :--- | :--- |
| `Z-Guard-2.0.1-windows-x64-setup.exe` | **1 / 58** | [Открыть отчёт](https://www.virustotal.com/gui/file/6dad682ed60d3afea20887a65ef149c5019e38a372abc635168d4e69b5ebeab5) |
| `Z-Guard.exe` *(Windows GUI)* | **1 / 69** | [Открыть отчёт](https://www.virustotal.com/gui/file/93218c26742c3cc82a4f73ba7b4ca57974f0521df0d8cc97ce4ac8afce14bbc6) |
| `Z-Guard-2.0.1-windows-x64.zip` | **2 / 65** | [Открыть отчёт](https://www.virustotal.com/gui/file/142fd550aeffe52164b2028b1007b1efb68756e8a4a59d650fbe8b9f57eba2e8) |
| `Z-Guard-2.0.1-android.apk` | **0 / 67** | [Открыть отчёт](https://www.virustotal.com/gui/file/f79db759f56a75c5ef9a8c74a3ca964d2c1bd9b5288b26dcf60de3c9c10fac7e) |
| `zguard-client-linux-amd64` | **0 / 64** | [Открыть отчёт](https://www.virustotal.com/gui/file/0fa8d1c68f0e05efdd69deddc518e5d53c5d01f50ab65a4f6e849abe2085d5a0) |
| `zguard-client_2.0.1-1_amd64.deb` | **0 / 47** | [Открыть отчёт](https://www.virustotal.com/gui/file/c8a96c7c9f41c42226c4eb6c92e5360fb7c66b28cd635529a31b246e608ed2fb) |
| `zguard-server-linux-amd64` | **0 / 64** | [Открыть отчёт](https://www.virustotal.com/gui/file/24004109c415762626dd80766fd309344821661034f8c53a5fcee9362ecc42cd) |

<details>
<summary><b>Пояснение по единичным срабатываниям (False Positives)</b></summary>

- **Kaspersky (`Not-a-virus:HEUR:RiskTool.Multi.WinDivert.gen`) и Elastic (`Windows.Rootkit.WinDivert`)** — классическая реакция в архиве `Z-Guard-2.0.1-windows-x64.zip` на легитимный драйвер перехвата пакетов **WinDivert** (`WinDivert64.sys`), который необходим для локального обхода DPI. Это стандартное поведение для любых утилит на базе WinDivert (`zapret`, `GoodbyeDPI` и т.п.).
- **Microsoft (`Trojan:Win32/Wacatac.B!ml`) и SecureAge (`Malicious`)** — машинно-обучаемая эвристика на новый неподписанный цифровой подписью EV бинарник (`Z-Guard.exe` / установщик Inno Setup `setup.exe`). Весь исходный код открыт в этом репозитории и собирается прозрачно через GitHub Actions.

</details>

---

## 📄 Документация и лицензия

- 📖 Полная документация: **[wcatox.github.io/Z-Guard](https://wcatox.github.io/Z-Guard/)**
- ☁️ Гайд по бесплатному VPS: **[Сервер на Oracle Cloud](docs/oracle-cloud.md)**
- 🔒 Политика безопасности: **[SECURITY.md](SECURITY.md)**
- ⚖️ Лицензия: **[MIT](LICENSE)**
