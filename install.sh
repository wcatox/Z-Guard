#!/usr/bin/env bash
set -euo pipefail

# Z-Guard Unified Rust Server Installer & Migrator (Ubuntu 22.04/24.04 & Debian 12+)
# Usage: curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/install.sh -o /tmp/zguard-install.sh && sudo bash /tmp/zguard-install.sh && rm -f /tmp/zguard-install.sh

REPO="${ZGUARD_REPO:-wcatox/Z-Guard}"

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Запусти от root: sudo bash install.sh"
    exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64)  DL_ARCH="amd64" ;;
    aarch64) DL_ARCH="arm64" ;;
    *) echo "[ERROR] Неподдерживаемая архитектура: $ARCH_RAW"; exit 1 ;;
esac

WAN_IFACE="$(ip route show default | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
WAN_IFACE="${WAN_IFACE:-ens3}"

echo "=============================================="
echo "  ⚡ Z-Guard Rust Server Installer"
echo "  Arch: $ARCH_RAW | WAN: $WAN_IFACE"
echo "=============================================="
echo ""
echo "Выбери транспорт обфускации:"
echo "  1) Гибрид (ICMP + UDP + wgobfs) — оба протокола работают одновременно (рекомендуется)"
echo "  2) Только ICMP + wgobfs (CGNAT)"
echo "  3) Только UDP  + wgobfs"
read -rp "Выбор [1]: " TR_CHOICE </dev/tty || TR_CHOICE="1"
case "${TR_CHOICE:-1}" in
    2) TRANSPORT="icmp_cgnat" ;;
    3) TRANSPORT="udp_wgobfs" ;;
    *) TRANSPORT="hybrid" ;;
esac

read -rp "Порт WireGuard [51820]: " WG_PORT </dev/tty || WG_PORT="51820"
WG_PORT="${WG_PORT:-51820}"

read -rp "Альтернативный UDP порт (0 — пропустить) [443]: " ALT_PORT </dev/tty || ALT_PORT="443"
ALT_PORT="${ALT_PORT:-443}"
if ! [[ "$ALT_PORT" =~ ^[0-9]+$ ]] || [ "$ALT_PORT" -gt 65535 ]; then
    echo "[WARN] Некорректный порт: $ALT_PORT, пропускаем"
    ALT_PORT=0
fi

echo "Доступ к веб-панели:"
echo "  1) Только внутри туннеля 10.66.66.1:8080 (рекомендуется)"
echo "  2) Открыть наружу 0.0.0.0:8080"
read -rp "Выбор [1]: " BIND_CHOICE </dev/tty || BIND_CHOICE="1"
if [ "${BIND_CHOICE:-1}" = "2" ]; then
    PANEL_LISTEN="0.0.0.0:8080"
else
    PANEL_LISTEN="10.66.66.1:8080"
fi

echo ""
echo "[1/5] Устанавливаем зависимости и настраиваем firewall точечно (без flush, OUTPUT/InstanceServices не трогаем)..."

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iptables nftables iproute2 curl git build-essential pkg-config python3

# Вставляем правила строго в начало цепочки — выше любых REJECT/DROP,
# не меняя политику по умолчанию и не удаляя чужие правила.
ensure_ipt_rule() {
    local chain="$1"
    shift
    if ! iptables -C "$chain" "$@" 2>/dev/null; then
        iptables -I "$chain" 1 "$@"
    fi
}

ensure_ipt_rule INPUT -p udp --dport "$WG_PORT" -m comment --comment zguard -j ACCEPT
if [ "$ALT_PORT" -gt 0 ]; then
    ensure_ipt_rule INPUT -p udp --dport "$ALT_PORT" -m comment --comment zguard -j ACCEPT
fi
ensure_ipt_rule INPUT -p icmp --icmp-type echo-request -m comment --comment zguard -j ACCEPT
ensure_ipt_rule INPUT -p icmp --icmp-type echo-reply -m comment --comment zguard -j ACCEPT
ensure_ipt_rule FORWARD -i zg0 -j ACCEPT
ensure_ipt_rule FORWARD -o zg0 -j ACCEPT
if [ "$PANEL_LISTEN" = "0.0.0.0:8080" ]; then
    echo "[WARN] Панель будет доступна по ПЛОХОМУ HTTP на 0.0.0.0:8080 — пароль и куки идут открытым текстом."
    echo "[WARN] Рекомендовано: доступ только из туннеля 10.66.66.1:8080 (перезапустите install.sh и выберите вариант 1)."
    ensure_ipt_rule INPUT -p tcp --dport 8080 -m comment --comment zguard -j ACCEPT
fi

echo "[2/5] Настраиваем sysctl и останавливаем старые сервисы (данные panel.json сохраняются)..."
modprobe tcp_bbr 2>/dev/null || true
cat << 'EOF' > /etc/sysctl.d/99-zguard.conf
net.ipv4.ip_forward=1
net.ipv4.icmp_ratelimit=0
net.core.rmem_max=26214400
net.core.wmem_max=26214400
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_mtu_probing=1
EOF
sysctl --system >/dev/null 2>&1 || true
# icmp_echo_ignore_all теперь управляется zguard-server в рантайме
# (IcmpEchoSysctlGuard) — сбрасываем возможный унаследованный "=1".
sysctl -w net.ipv4.icmp_echo_ignore_all=0 >/dev/null 2>&1 || true

systemctl disable --now wg-quick@wg0 2>/dev/null || true
systemctl disable --now zguard.service 2>/dev/null || true
systemctl disable --now zguard-panel.service 2>/dev/null || true
nft delete table inet zguard 2>/dev/null || true
nft delete table ip zguard 2>/dev/null || true
nft delete table ip zguard_nat 2>/dev/null || true

mkdir -p /opt/zguard
if [ -f /opt/zguard/panel.json ]; then
    cp /opt/zguard/panel.json /opt/zguard/panel.json.bak
fi

echo "[3/5] Устанавливаем zguard-server..."
DL_URL="https://github.com/${REPO}/releases/latest/download/zguard-server-linux-${DL_ARCH}"
if curl -fsSL -o /opt/zguard/zguard-server.new "$DL_URL" 2>/dev/null; then
    # Сверяем SHA-256 с SHA256SUMS.txt, если он есть в релизе.
    SUMS_URL="https://github.com/${REPO}/releases/latest/download/SHA256SUMS.txt"
    if curl -fsSL -o /tmp/zguard-SHA256SUMS.txt "$SUMS_URL" 2>/dev/null; then
        EXPECTED_SHA="$(awk -v f="zguard-server-linux-${DL_ARCH}" \
            '{ name = $2; sub(/^\*?\.?\//, "", name); if (name == f || name ~ ("/" f "$")) { print $1; exit } }' \
            /tmp/zguard-SHA256SUMS.txt)"
        ACTUAL_SHA="$(sha256sum /opt/zguard/zguard-server.new | awk '{print $1}')"
        if [ -z "$EXPECTED_SHA" ]; then
            echo "[ERROR] zguard-server-linux-${DL_ARCH} не найден в SHA256SUMS.txt — обновитесь до более нового релиза или соберите из исходников"
            rm -f /opt/zguard/zguard-server.new /tmp/zguard-SHA256SUMS.txt
            exit 1
        fi
        if [ "$(echo "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')" != "$ACTUAL_SHA" ]; then
            echo "[ERROR] SHA-256 скачанного бинарника не совпадает с SHA256SUMS.txt — установка прервана"
            rm -f /opt/zguard/zguard-server.new /tmp/zguard-SHA256SUMS.txt
            exit 1
        fi
        echo "[OK] SHA-256 релиза сверен с SHA256SUMS.txt"
    else
        echo "[WARN] SHA256SUMS.txt в релизе не найден — целостность бинарника не проверена"
    fi
    rm -f /tmp/zguard-SHA256SUMS.txt
    chmod +x /opt/zguard/zguard-server.new
    mv /opt/zguard/zguard-server.new /opt/zguard/zguard-server
else
    echo "[INFO] Релиз не найден — собираем zguard-server из исходников GitHub..."
    MEM_KB="$(awk '/MemTotal:/ {print $2}' /proc/meminfo)"
    SWAP_KB="$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)"
    if [ "${MEM_KB:-0}" -lt 1600000 ] && [ "${SWAP_KB:-0}" -lt 1000000 ] && [ ! -f /swapfile ]; then
        echo "[INFO] Добавляем 2 GiB swapfile для сборки Rust..."
        umask 077
        fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
        grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi
    if ! command -v cargo >/dev/null 2>&1 && [ ! -x /root/.cargo/bin/cargo ]; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    fi
    export PATH="/root/.cargo/bin:${PATH}"
    rm -rf /tmp/zguard-src
    git clone --depth 1 "https://github.com/${REPO}.git" /tmp/zguard-src
    (cd /tmp/zguard-src/rust && CARGO_BUILD_JOBS=1 cargo build --release -p zguard-server)
    cp /tmp/zguard-src/rust/target/release/zguard-server /opt/zguard/zguard-server
    chmod +x /opt/zguard/zguard-server
    cp /tmp/zguard-src/scripts/zguard-menu.sh /usr/local/bin/zguard 2>/dev/null || true
    rm -rf /tmp/zguard-src
fi

if [ ! -f /usr/local/bin/zguard ]; then
    curl -fsSL -o /usr/local/bin/zguard "https://raw.githubusercontent.com/${REPO}/main/scripts/zguard-menu.sh" || true
fi
chmod +x /usr/local/bin/zguard 2>/dev/null || true

echo "[4/5] Создаём systemd-сервис zguard-server.service..."
cat << EOF > /etc/systemd/system/zguard-server.service
[Unit]
Description=Z-Guard Unified Rust Server (gotatun + Hybrid Obfs + Panel)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/zguard
ExecStart=/opt/zguard/zguard-server --listen ${PANEL_LISTEN} --data /opt/zguard/panel.json
Restart=always
RestartSec=2
LimitNOFILE=65535
ExecStopPost=-/sbin/sysctl -w net.ipv4.icmp_echo_ignore_all=0

[Install]
WantedBy=multi-user.target
EOF

echo "[5/5] Инициализируем конфиг и запускаем узел..."
INIT_ARGS="--data /opt/zguard/panel.json --transport \"${TRANSPORT}\" --port \"${WG_PORT}\""
if [ "$ALT_PORT" -gt 0 ]; then
    INIT_ARGS="${INIT_ARGS} --alt-port \"${ALT_PORT}\""
fi
eval "/opt/zguard/zguard-server ${INIT_ARGS} --init-only"
systemctl daemon-reload
systemctl enable --now zguard-server.service

echo ""
echo "=============================================="
echo "  ✅ Z-Guard Rust Server установлен и запущен!"
echo "  Панель:      http://${PANEL_LISTEN}"
echo "  Пароль:      /opt/zguard/panel-credentials.txt"
echo "  Консоль:     набери команду 'zguard' для меню и обновлений"
echo "=============================================="