#!/usr/bin/env bash
set -u

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Запусти от root: sudo zguard" >&2
    exit 1
fi

BIN="/opt/zguard/zguard-server"
DATA="/opt/zguard/panel.json"
CRED="/opt/zguard/panel-credentials.txt"
REPO="${ZGUARD_REPO:-wcatox/Z-Guard}"

GREEN='\033[1;32m'
DIM='\033[0;37m'
GRAY='\033[1;30m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
NC='\033[0m'

pause_key() {
    echo ""
    read -rp "Нажми Enter для продолжения..." _ </dev/tty
}

get_state_line() {
    local active="inactive" tr="?" cnt="0"
    if systemctl is-active --quiet zguard-server.service 2>/dev/null; then
        active="${GREEN}active${NC}"
    else
        active="${RED}stopped${NC}"
    fi
    if [ -f "$DATA" ] && command -v python3 >/dev/null 2>&1; then
        tr="$(python3 -c 'import json; d=json.load(open("'"$DATA"'")); print(d.get("server",{}).get("transport","?"))' 2>/dev/null || echo "?")"
        cnt="$(python3 -c 'import json; d=json.load(open("'"$DATA"'")); print(len(d.get("clients",[])))' 2>/dev/null || echo "0")"
    fi
    local cc="?"
    cc="$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo "?")"
    echo -e "Статус: ${active} ${GRAY}|${NC} ${GREEN}${tr}${NC} ${GRAY}|${NC} Клиенты: ${GREEN}${cnt}${NC} ${GRAY}|${NC} TCP: ${GREEN}${cc}${NC}"
}

while true; do
    clear 2>/dev/null || true
    VER="$("$BIN" --version 2>/dev/null || echo 'zguard-server')"
    echo -e "${GREEN}╔══════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║${NC}  Z-Guard Server Menu   ${DIM}${VER}${NC}"
    echo -e "${GREEN}╠══════════════════════════════════════════════════════╣${NC}"
    echo -e "${GREEN}║${NC}  $(get_state_line)"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo "  1) Статус узла и интерфейсов (systemd / zg0 / nft)"
    echo "  2) Показать все ссылки zguard:// и пароль панели"
    echo "  3) Переключить транспорт (hybrid / icmp_cgnat / udp_wgobfs)"
    echo "  4) Сбросить пароль веб-панели"
    echo "  5) Живые логи сервера (Ctrl+C чтобы вернуться)"
    echo "  6) Проверить и установить обновление с GitHub (${REPO})"
    echo "  7) Перезапустить zguard-server"
    echo "  8) Включить / выключить TCP BBR (fq + bbr)"
    echo "  0) Выход"
    echo ""
    read -rp "Выбор: " CH </dev/tty || break
    case "$CH" in
        1)
            echo ""
            systemctl status zguard-server.service --no-pager -n 15 || true
            echo ""
            ip -br addr show zg0 2>/dev/null || true
            pause_key
            ;;
        2)
            echo ""
            if [ -f "$CRED" ]; then
                echo -e "${YELLOW}=== Доступ к веб-панели ===${NC}"
                cat "$CRED"
            fi
            echo ""
            echo -e "${YELLOW}=== Ссылки zguard:// ===${NC}"
            "$BIN" --data "$DATA" --print-links || true
            pause_key
            ;;
        3)
            echo ""
            echo "  1) hybrid     — ICMP + UDP одновременно (рекомендуется)"
            echo "  2) icmp_cgnat — только ICMP + wgobfs"
            echo "  3) udp_wgobfs — только UDP + wgobfs"
            read -rp "Выбор [1]: " TR </dev/tty
            case "${TR:-1}" in
                2) MODE="icmp_cgnat" ;;
                3) MODE="udp_wgobfs" ;;
                *) MODE="hybrid" ;;
            esac
            WAS_ACTIVE=0
            if systemctl is-active --quiet zguard-server.service 2>/dev/null; then
                WAS_ACTIVE=1
                if ! systemctl stop zguard-server.service; then
                    echo -e "${RED}Не удалось остановить zguard-server.service${NC}"
                    pause_key
                    continue
                fi
            fi
            if "$BIN" --data "$DATA" --transport "$MODE" --init-only >/dev/null; then
                if systemctl start zguard-server.service; then
                    echo -e "${GREEN}Готово: транспорт ${MODE}${NC}"
                else
                    echo -e "${RED}Конфиг обновлён, но не удалось запустить zguard-server.service${NC}"
                fi
            else
                echo -e "${RED}Ошибка смены транспорта${NC}"
                [ "$WAS_ACTIVE" -eq 1 ] && systemctl start zguard-server.service || true
            fi
            pause_key
            ;;
        4)
            echo ""
            read -rsp "Новый пароль (мин. 10 символов): " NP </dev/tty
            echo ""
            if [ "${#NP}" -lt 10 ]; then
                NP=""
                echo -e "${RED}Пароль должен быть не короче 10 символов${NC}"
                pause_key
                continue
            fi
            WAS_ACTIVE=0
            if systemctl is-active --quiet zguard-server.service 2>/dev/null; then
                WAS_ACTIVE=1
                if ! systemctl stop zguard-server.service; then
                    NP=""
                    echo -e "${RED}Не удалось остановить zguard-server.service${NC}"
                    pause_key
                    continue
                fi
            fi
            if printf '%s\n' "$NP" | "$BIN" --data "$DATA" --reset-password-stdin; then
                NP=""
                if [ "$WAS_ACTIVE" -eq 1 ]; then
                    if systemctl start zguard-server.service; then
                        echo -e "${GREEN}Пароль обновлён, сервис перезапущен${NC}"
                    else
                        echo -e "${RED}Пароль обновлён, но сервис не запустился${NC}"
                    fi
                else
                    echo -e "${GREEN}Пароль обновлён${NC}"
                fi
            else
                NP=""
                echo -e "${RED}Не удалось обновить пароль${NC}"
                [ "$WAS_ACTIVE" -eq 1 ] && systemctl start zguard-server.service || true
            fi
            pause_key
            ;;
        5)
            echo ""
            journalctl -u zguard-server.service -f -n 40 || true
            ;;
        6)
            echo ""
            echo -e "${YELLOW}Проверяем обновления в ${REPO}...${NC}"
            "$BIN" check-update --repo "$REPO" || true
            echo ""
            read -rp "Установить обновление сейчас? [y/N]: " GO </dev/tty
            if [[ "${GO:-n}" =~ ^[YyДд]$ ]]; then
                "$BIN" update --repo "$REPO" || echo -e "${RED}Ошибка обновления${NC}"
            fi
            pause_key
            ;;
        7)
            systemctl restart zguard-server.service
            echo -e "${GREEN}Сервис перезапущен.${NC}"
            pause_key
            ;;
        8)
            echo ""
            CUR_CC="$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo 'cubic')"
            CUR_QD="$(cat /proc/sys/net/core/default_qdisc 2>/dev/null || echo '?')"
            echo -e "Текущий TCP congestion control: ${YELLOW}${CUR_CC}${NC} (qdisc: ${CUR_QD})"
            if [ "$CUR_CC" = "bbr" ]; then
                read -rp "Выключить BBR и вернуть cubic? [y/N]: " ANS </dev/tty
                if [[ "${ANS:-n}" =~ ^[YyДд]$ ]]; then
                    rm -f /etc/sysctl.d/99-zguard-bbr.conf
                    sed -i '/default_qdisc=fq/d;/tcp_congestion_control=bbr/d' /etc/sysctl.d/99-zguard.conf 2>/dev/null || true
                    sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
                    sysctl --system >/dev/null 2>&1 || true
                    echo -e "${GREEN}TCP BBR выключен (активен cubic)${NC}"
                fi
            else
                read -rp "Включить TCP BBR + fq? [Y/n]: " ANS </dev/tty
                if [[ ! "${ANS:-y}" =~ ^[NnНн]$ ]]; then
                    modprobe tcp_bbr 2>/dev/null || true
                    cat << 'EOF' > /etc/sysctl.d/99-zguard-bbr.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
                    sysctl --system >/dev/null 2>&1 || true
                    NEW_CC="$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo '?')"
                    if [ "$NEW_CC" = "bbr" ]; then
                        echo -e "${GREEN}TCP BBR включён (fq + bbr)${NC}"
                    else
                        echo -e "${RED}Не удалось включить BBR (активен: ${NEW_CC})${NC}"
                    fi
                fi
            fi
            pause_key
            ;;
        0|q|Q)
            break
            ;;
    esac
done