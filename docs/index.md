# Z-Guard Docs

**Z-Guard** — гибридный VPN + DPI-инструмент на базе **Rust (`gotatun`)** для обхода блокировок и ТСПУ.

## Компоненты

- **Z-Guard Server (`zguard-server`)** — сервер для Ubuntu/Debian: встроенный движок WireGuard на `gotatun` + гибридная обфускация **ICMP (CGNAT) + UDP (wgobfs)**, веб-панель с QR-кодами и профилями `zguard://`, CLI-меню `zguard`.
- **Z-Guard Desktop (`zguard-desktop`)** — клиент для Windows: туннель + DPI-обход через WinDivert + умный Split-DNS и маршрутизация.
- **Z-Guard Android (`android`)** — клиент на базе Android VpnService с Rust JNI (`gotatun` + обфускация).

## Быстрая установка сервера

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/wcatox/z-guard/main/install.sh)
```

После установки:

- интерактивное меню управления и обновлений на VPS: `zguard`;
- веб-панель доступна **внутри туннеля**: `http://10.66.66.1:8080`.

## Разделы

- [Сервер на Oracle Cloud](oracle-cloud.md) — бесплатный VPS в Oracle Cloud Always Free: лимиты 2026 года, регистрация из России, настройка сети и портов под Z-Guard.

## Ссылки

- [Репозиторий GitHub](https://github.com/wcatox/Z-Guard)
- [Лицензия MIT](https://github.com/wcatox/Z-Guard/blob/main/LICENSE)
