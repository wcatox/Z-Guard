# Z-Guard Docs

**Z-Guard** — гибридный VPN + DPI-инструмент на базе **Rust (`gotatun`)** для обхода блокировок и ТСПУ.

## Архитектура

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

## Компоненты

- **Z-Guard Server (`zguard-server`)** — сервер для Ubuntu/Debian: встроенный движок WireGuard на `gotatun` + гибридная обфускация **ICMP (CGNAT) + UDP (wgobfs)**, веб-панель с QR-кодами и профилями `zguard://`, CLI-меню `zguard`.
- **Z-Guard Desktop (`zguard-desktop` → `Z-Guard.exe`)** — клиент для Windows: туннель + DPI-обход через WinDivert + умный Split-DNS и маршрутизация.
- **Z-Guard Android & TV (`android`)** — клиент для смартфонов и Android TV (D-pad, Leanback, `arm64-v8a` / `armeabi-v7a` / `x86_64`) на базе `VpnService` и Rust JNI.
- **Z-Guard Linux & OpenWrt (`zguard-client`)** — клиент для ПК Linux (`.deb` + `systemd`) и роутеров OpenWrt 23.05+ / 24.10 / 25.x (`.ipk` / `.apk` + веб-интерфейс LuCI).

## Быстрая установка сервера

```bash
curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/install.sh -o /tmp/zguard-install.sh && sudo bash /tmp/zguard-install.sh && rm -f /tmp/zguard-install.sh
```

После установки:

- интерактивное меню управления и обновлений на VPS: `zguard`;
- веб-панель доступна **внутри туннеля**: `http://10.66.66.1:8080`.

## Android AutoHostList (Probe)

Клиент Android/TV поднимает `VpnService` с раздельными Fake-IP-диапазонами, чтобы не смешивать туннельные и прямые соединения:

- **`198.18.0.0/16`** — адреса, выданные локальным DNS-прокси для доменов из `vpn-domains.txt` и `autohostlist.txt`: такой трафик идёт **через туннель** WireGuard;
- **`198.19.0.0/16`** — адреса для **прямой пробы (probe)** неизвестных зарубежных доменов: клиент пропускает соединение **напрямую мимо туннеля**, а при сбое или DPI-блокировке (таймаут / TCP `RST` после `ClientHello`) автоматически добавляет домен в `autohostlist.txt` и переводит его в **WireGuard-туннель**.

Таким образом Android-клиент автоматически разделяет маршруты VPN и прямых подключений без ручного ведения списков, а проблемные хосты со временем попадают в `autohostlist.txt`.

## Роутеры: OpenWrt (fw3 / fw4) и Keenetic (Entware)

- **OpenWrt 23.05 / 24.10** устанавливаются из `.ipk` через `opkg`, **OpenWrt 25.x / snapshot** — из `.apk`. Пакет корректно работает и с **fw3** (iptables-бэкенд), и с **fw4** (nftables): клиент поднимает интерфейс `zg0` и управляет маршрутами/NAT через `nftables`, а hotplug-скрипты `zguard` восстанавливают настройки после `fw3`/`fw4 reload` и переподключения WAN.
- **Keenetic** с установленным **Entware** использует тот же статический `zguard-client` (musl) и NFQUEUE-обход DPI: клиент запускается как обычный демон Entware (`/opt/etc/init.d`), а обфускация трафика работает поверх тех же транспортов `udp_wgobfs` / `icmp_cgnat` / `hybrid`.

> [!NOTE]
> Для DPI-обхода через **NFQUEUE** на роутере нужны модули ядра `nfnetlink_queue` / `xt_NFQUEUE` (fw3) либо `nft_queue` (fw4) — они входят в типовые образы OpenWrt и Entware-сборки Keenetic.

## Проверка подлинности обновлений (Ed25519 + SHA-256)

Каждый релиз сопровождается файлами контрольных сумм и подписью, которые формирует CI (`workflow` Release → job `finalize-release`):

1. **SHA-256** — `SHA256SUMS.txt` со сжатой сводкой всех артефактов релиза.
2. **Ed25519** — `SHA256SUMS.txt.sig`, подпись от `SHA256SUMS.txt`, созданная закрытым ключом из секрета `ZGUARD_RELEASE_SIGNING_KEY` (публичный ключ — `zguard-release.pub`).

Проверка после скачивания:

```bash
# 1) проверить целостность по SHA-256
sha256sum -c SHA256SUMS.txt

# 2) проверить подлинность подписи Ed25519
openssl pkeyutl -verify -pubin -inkey zguard-release.pub \
  -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Веб-панель и меню `zguard` при самообновлении сверяют хеш загруженного бинарника с `SHA256SUMS.txt` и проверяют подпись `SHA256SUMS.txt.sig`, прежде чем заменить рабочий файл, — это защищает от подмены артефакта при обновлении.

## Разделы

- [Сервер на Oracle Cloud](oracle-cloud.md) — бесплатный VPS в Oracle Cloud Always Free: лимиты 2026 года, регистрация из России, настройка сети и портов под Z-Guard.

## Ссылки

- [Репозиторий GitHub](https://github.com/wcatox/Z-Guard)
- [Релизы (скачать)](https://github.com/wcatox/Z-Guard/releases/latest)
- [Лицензия MIT](https://github.com/wcatox/Z-Guard/blob/main/LICENSE)
