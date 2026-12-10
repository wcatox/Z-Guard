# Z-Guard Docs

**Z-Guard** — гибридный VPN + DPI-инструмент на базе **Rust (`gotatun`)** для обхода блокировок и ТСПУ.

## Компоненты

- **Z-Guard Server (`zguard-server`)** — сервер для Ubuntu/Debian: встроенный движок WireGuard на `gotatun` + гибридная обфускация **ICMP (CGNAT) + UDP (wgobfs)**, веб-панель с QR-кодами и профилями `zguard://`, CLI-меню `zguard`.
- **Z-Guard Desktop (`zguard-desktop`)** — клиент для Windows: туннель + DPI-обход через WinDivert + умный Split-DNS и маршрутизация.
- **Z-Guard Android & TV (`android`)** — клиент для смартфонов и Android TV (D-pad, Leanback, `arm64-v8a` / `armeabi-v7a` / `x86_64`) на базе `VpnService` и Rust JNI.
- **Z-Guard Linux & OpenWrt (`zguard-client`)** — клиент для ПК Linux (`.deb` + `systemd`) и роутеров OpenWrt 23.05+ / 24.10 / 25.x (`.ipk` / `.apk` + веб-интерфейс LuCI).

## Быстрая установка сервера

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/install.sh)
```

После установки:

- интерактивное меню управления и обновлений на VPS: `zguard`;
- веб-панель доступна **внутри туннеля**: `http://10.66.66.1:8080`.

## Разделы

- [Сервер на Oracle Cloud](oracle-cloud.md) — бесплатный VPS в Oracle Cloud Always Free: лимиты 2026 года, регистрация из России, настройка сети и портов под Z-Guard.

## Ссылки

- [Репозиторий GitHub](https://github.com/wcatox/Z-Guard)
- [Лицензия MIT](https://github.com/wcatox/Z-Guard/blob/main/LICENSE)
