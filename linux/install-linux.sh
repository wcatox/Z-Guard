#!/usr/bin/env bash
set -euo pipefail

# Z-Guard Linux desktop installer (Ubuntu/Debian, Arch, Fedora).
#
#   curl -fsSL https://raw.githubusercontent.com/wcatox/Z-Guard/main/linux/install-linux.sh -o /tmp/zguard-linux.sh && sudo bash /tmp/zguard-linux.sh && rm -f /tmp/zguard-linux.sh
#   sudo bash install-linux.sh --link 'zguard://...'
#   sudo bash install-linux.sh --bin ./zguard-client
#
# Options:
#   -b, --bin PATH     install this local zguard-client binary instead of downloading
#   -l, --link LINK    import a zguard:// link into /etc/zguard/profile.json
#   -r, --repo SLUG    GitHub release repository (default: wcatox/Z-Guard)
#   -a, --arch ARCH    force amd64 | arm64 for the download
#       --no-deps      skip installing iproute2/nftables with the distro package manager
#   -h, --help         show this help
#
# What it does:
#   * /usr/bin/zguard-client
#   * /etc/zguard (mode 0700) for the profile and the domain lists
#   * /etc/systemd/system/zguard-client.service
# No address, key or token is written by this script: the tunnel settings come
# from --link or from the profile file you put into /etc/zguard yourself.

REPO="${ZGUARD_REPO:-wcatox/Z-Guard}"
BIN=""
LINK="${ZGUARD_LINK:-}"
ARCH=""
WANT_DEPS=1

BIN_DIR="/usr/bin"
CONF_DIR="/etc/zguard"
PROFILE="$CONF_DIR/profile.json"
UNIT_PATH="/etc/systemd/system/zguard-client.service"
SERVICE="zguard-client"

log() { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die() {
    echo "install-linux: $*" >&2
    exit 1
}

usage() { sed -n '6,23p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        -b | --bin) BIN="${2:?--bin needs a path}"; shift 2 ;;
        -l | --link) LINK="${2:?--link needs a value}"; shift 2 ;;
        -r | --repo) REPO="${2:?--repo needs a value}"; shift 2 ;;
        -a | --arch) ARCH="${2:?--arch needs a value}"; shift 2 ;;
        --no-deps) WANT_DEPS=0; shift ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

if [ -n "$LINK" ]; then
    case "$LINK" in
        zguard://*) ;;
        *) die "--link must start with zguard://" ;;
    esac
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "run as root, or install sudo"
    SUDO="sudo"
fi

case "$(uname -m)" in
    x86_64 | amd64) HOST_ARCH=amd64 ;;
    aarch64 | arm64) HOST_ARCH=arm64 ;;
    *) die "unsupported architecture: $(uname -m) (pass --arch)" ;;
esac
ARCH="${ARCH:-$HOST_ARCH}"
case "$ARCH" in
    amd64 | arm64) ;;
    *) die "unsupported --arch: $ARCH (use amd64 or arm64)" ;;
esac

command -v systemctl >/dev/null 2>&1 || die "systemd (systemctl) is required"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)"

# ------------------------------------------------------------- dependencies

pkg_manager() {
    [ -f /etc/os-release ] || return 1
    . /etc/os-release
    case "${ID:-} ${ID_LIKE:-}" in
        *debian* | *ubuntu*) echo apt ;;
        *arch*) echo pacman ;;
        *fedora* | *rhel*) echo dnf ;;
        *) return 1 ;;
    esac
}

install_deps() {
    [ "$WANT_DEPS" -eq 1 ] || return 0
    command -v ip >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && return 0

    step "Installing routing tools (iproute2, nftables)"
    local pm
    pm="$(pkg_manager)" || {
        log "[warn] unknown distro — install iproute2 and nftables yourself."
        return 0
    }
    (
        case "$pm" in
            apt)
                $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq &&
                    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 nftables
                ;;
            pacman) $SUDO pacman -S --noconfirm --needed iproute2 nftables ;;
            dnf) $SUDO dnf install -y iproute nftables ;;
        esac
    ) || log "[warn] automatic install failed."
    if ! command -v ip >/dev/null 2>&1 || ! command -v nft >/dev/null 2>&1; then
        log "[warn] 'ip' and/or 'nft' still missing — install iproute2 and nftables manually."
    fi
}

install_deps

# ------------------------------------------------------------- binary

step "Placing $SERVICE"
if [ -n "$BIN" ]; then
    [ -f "$BIN" ] || die "binary not found: $BIN"
    $SUDO install -m 755 "$BIN" "$BIN_DIR/$SERVICE"
    log "installed local binary: $BIN"
else
    URL="https://github.com/$REPO/releases/latest/download/$SERVICE-linux-$ARCH"
    SUMS_URL="https://github.com/$REPO/releases/latest/download/SHA256SUMS.txt"
    TMP="$(mktemp "${TMPDIR:-/tmp}/zguard-client.XXXXXX")"
    SUMS_TMP="$(mktemp "${TMPDIR:-/tmp}/SHA256SUMS.XXXXXX")"
    trap 'rm -f "$TMP" "$SUMS_TMP"' EXIT
    command -v curl >/dev/null 2>&1 || die "curl is required (or pass --bin)"
    log "downloading $URL"
    if ! curl -fsSL --retry 3 -o "$TMP" "$URL"; then
        die "download failed — check the tag/arch, build locally
  (cd rust && cargo build --release -p zguard-linux)
and rerun with:  --bin rust/target/release/zguard-client"
    fi
    if curl -fsSL -o "$SUMS_TMP" "$SUMS_URL" 2>/dev/null; then
        EXPECTED_SHA="$(awk -v f="$SERVICE-linux-$ARCH" \
            '{ name = $2; sub(/^\*?\.?\//, "", name); if (name == f || name ~ ("/" f "$")) { print $1; exit } }' \
            "$SUMS_TMP")"
        ACTUAL_SHA="$(sha256sum "$TMP" | awk '{print $1}')"
        if [ -z "$EXPECTED_SHA" ]; then
            die "$SERVICE-linux-$ARCH не найден в SHA256SUMS.txt — установка прервана"
        elif [ "$(echo "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')" != "$ACTUAL_SHA" ]; then
            die "SHA-256 скачанного бинарника не совпадает с SHA256SUMS.txt — установка прервана"
        else
            log "[OK] SHA-256 релиза сверен с SHA256SUMS.txt"
        fi
    elif [ "${ZGUARD_ALLOW_UNSIGNED_INSTALL:-0}" = "1" ]; then
        log "[WARN] SHA256SUMS.txt в релизе не найден — обход разрешён ZGUARD_ALLOW_UNSIGNED_INSTALL=1"
    else
        die "SHA256SUMS.txt в релизе не найден — установка без проверки целостности запрещена (для обхода: ZGUARD_ALLOW_UNSIGNED_INSTALL=1)"
    fi
    $SUDO install -m 755 "$TMP" "$BIN_DIR/$SERVICE"
    rm -f "$TMP" "$SUMS_TMP"
    trap - EXIT
fi

$SUDO install -d -m 700 "$CONF_DIR"
$SUDO chmod 700 "$CONF_DIR"

# ------------------------------------------------------------- systemd unit

step "Writing $UNIT_PATH"
UNIT_SRC="$SCRIPT_DIR/zguard-client.service"
if [ -f "$UNIT_SRC" ]; then
    $SUDO install -m 644 "$UNIT_SRC" "$UNIT_PATH"
else
    $SUDO tee "$UNIT_PATH" >/dev/null <<'EOF'
[Unit]
Description=Z-Guard Linux client (obfuscated tunnel, routing and local DNS proxy)
Documentation=https://github.com/wcatox/Z-Guard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/zguard-client --profile /etc/zguard/profile.json --lists-dir /etc/zguard
Restart=on-failure
RestartSec=3
TimeoutStopSec=20
LimitNOFILE=65535
UMask=0077
StandardOutput=journal
StandardError=journal
SyslogIdentifier=zguard-client

[Install]
WantedBy=multi-user.target
EOF
fi
$SUDO tee /etc/sysctl.d/99-zguard-ping.conf >/dev/null <<'EOF'
net.ipv4.ping_group_range=0 2147483647
EOF
$SUDO sysctl -w net.ipv4.ping_group_range="0 2147483647" >/dev/null 2>&1 || true

$SUDO systemctl daemon-reload

# ------------------------------------------------------------- profile

if [ -n "$LINK" ]; then
    step "Importing the link into $PROFILE"
    # Pass the link via stdin into the root shell environment so it never appears
    # in /proc/*/cmdline, and use --init-only so no tunnel is started here.
    printf '%s\n' "$LINK" | $SUDO sh -c \
        'IFS= read -r ZGUARD_LINK; export ZGUARD_LINK; exec "$1" --init-only --profile "$2" --lists-dir "$3"' \
        _ "$BIN_DIR/$SERVICE" "$PROFILE" "$CONF_DIR" \
        || die "failed to import profile — is the link valid?"
    [ -f "$PROFILE" ] || die "profile was not created — is the link valid?"
    $SUDO chmod 600 "$PROFILE"
    log "profile saved: $PROFILE"
elif [ -f "$PROFILE" ]; then
    log "existing profile kept: $PROFILE"
else
    log "[info] no profile yet — add one:"
    log "       ZGUARD_LINK='zguard://...' $SERVICE --init-only --profile $PROFILE --lists-dir $CONF_DIR"
    log "       or copy your own JSON to $PROFILE"
fi

if $SUDO systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
    step "Restarting running $SERVICE service"
    $SUDO systemctl restart "$SERVICE"
fi

# ------------------------------------------------------------- done

cat <<EOF

============================================================
 Z-Guard client installed ($ARCH)

 start   : sudo systemctl start $SERVICE
 stop    : sudo systemctl stop $SERVICE
 status  : systemctl status $SERVICE --no-pager
 logs    : journalctl -u $SERVICE -f
 enable  : sudo systemctl enable $SERVICE   (start on boot)
============================================================
EOF
