# Z-Guard

Гибридный VPN + DPI-инструмент на базе **Rust (`gotatun`)**:
- **Z-Guard Server (`zguard-server`)** — встроенный движок WireGuard на `gotatun` + гибридная обфускация `ICMP (CGNAT) + UDP (wgobfs)`, веб-панель с QR-кодами и CLI-меню `zguard`.
- **Z-Guard Desktop (`zguard-desktop`)** — клиент для Windows (туннель + WinDivert DPI-обход + умный Split-DNS / маршрутизация).
- **Z-Guard Android (`android`)** — Android VpnService-клиент с Rust JNI (`gotatun` + обфускация).

## Быстрая установка сервера (Ubuntu/Debian)

    sudo bash <(curl -fsSL https://raw.githubusercontent.com/wcatox/z-guard/main/install.sh)

После установки:
- Интерактивное меню управления и обновлений на VPS: `zguard`
- Веб-панель доступна внутри туннеля: `http://10.66.66.1:8080`

## Лицензия
[MIT](LICENSE)