#!/usr/bin/env bash
set -euo pipefail

# Build a Debian package for the Z-Guard Linux client from a prebuilt binary.
#
#   bash linux/build-deb.sh [options]
#
# Options:
#   -b, --bin PATH       prebuilt zguard-client binary or a directory holding it
#                        (default: $ZGUARD_BIN, then the local cargo build output)
#   -a, --arch ARCH      package architecture: amd64 | arm64 (default: read from the binary)
#   -v, --version VER    package version (default: workspace version in rust/Cargo.toml)
#   -r, --revision NUM   package revision (default: 1)
#   -m, --maintainer STR Maintainer field (default: wcatox)
#   -o, --out DIR        output directory (default: linux/out-deb)
#   -h, --help           show this help
#
# The package ships /usr/bin/zguard-client, /lib/systemd/system/zguard-client.service
# and an empty /etc/zguard (0700) for the profile and downloaded lists.

PACKAGE="zguard-client"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

BIN="${ZGUARD_BIN:-}"
ARCH=""
VERSION=""
REVISION="1"
MAINTAINER="${MAINTAINER:-wcatox <wcatox@users.noreply.github.com>}"
OUTDIR="$SCRIPT_DIR/out-deb"

die() {
    echo "build-deb: $*" >&2
    exit 1
}

usage() {
    sed -n '6,19p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        -b | --bin) BIN="${2:?--bin needs a path}"; shift 2 ;;
        -a | --arch) ARCH="${2:?--arch needs a value}"; shift 2 ;;
        -v | --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
        -r | --revision) REVISION="${2:?--revision needs a value}"; shift 2 ;;
        -m | --maintainer) MAINTAINER="${2:?--maintainer needs a value}"; shift 2 ;;
        -o | --out) OUTDIR="${2:?--out needs a path}"; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

command -v dpkg-deb >/dev/null 2>&1 ||
    die "dpkg-deb not found — install it with: sudo apt-get install dpkg-dev"

# ---------------------------------------------------------------- binary

locate_binary() {
    local candidate
    for candidate in \
        "$BIN/$PACKAGE" \
        "$BIN/$PACKAGE-linux-$1" \
        "$REPO_ROOT/rust/target/release/$PACKAGE" \
        "$SCRIPT_DIR/$PACKAGE" \
        "$SCRIPT_DIR/$PACKAGE-linux-$1"; do
        if [ -f "$candidate" ]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

if [ -z "$BIN" ]; then
    BIN="$(locate_binary "${ARCH:-amd64}" || true)"
    [ -n "$BIN" ] || die "no prebuilt $PACKAGE binary found — pass --bin PATH
  build one first:  (cd rust && cargo build --release -p zguard-linux)"
elif [ -d "$BIN" ]; then
    DIR="$BIN"
    BIN=""
    for candidate in "$DIR/$PACKAGE" "$DIR/$PACKAGE-linux-${ARCH:-amd64}"; do
        if [ -f "$candidate" ]; then
            BIN="$candidate"
            break
        fi
    done
    [ -n "$BIN" ] || die "no $PACKAGE binary inside the directory given by --bin"
fi

[ -f "$BIN" ] || die "binary not found: $BIN"
[ -x "$BIN" ] || die "not executable: $BIN"

# ---------------------------------------------------------------- architecture

host_arch() {
    case "$(uname -m)" in
        x86_64 | amd64) echo amd64 ;;
        aarch64 | arm64) echo arm64 ;;
        *) die "unknown host architecture: $(uname -m) — pass --arch" ;;
    esac
}

if [ -z "$ARCH" ]; then
    if command -v file >/dev/null 2>&1; then
        case "$(file -b "$BIN" 2>/dev/null || echo)" in
            *"x86-64"* | *"AMD Athlon"*) ARCH=amd64 ;;
            *aarch64* | *ARM64*) ARCH=arm64 ;;
            *) ARCH="$(host_arch)" ;;
        esac
    else
        ARCH="$(host_arch)"
    fi
fi

case "$ARCH" in
    amd64 | arm64) ;;
    *) die "unsupported architecture: $ARCH (use amd64 or arm64)" ;;
esac

# ---------------------------------------------------------------- version

if [ -z "$VERSION" ]; then
    VERSION="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "$REPO_ROOT/rust/Cargo.toml" | head -1)"
fi
[ -n "$VERSION" ] || VERSION="0.0.0"
printf '%s\n' "$VERSION" | grep -Eq '^[0-9][A-Za-z0-9.~+:-]*$' ||
    die "invalid version: $VERSION"

PKG_VERSION="$VERSION"
case "$REVISION" in
    '' | 0) ;;
    *) PKG_VERSION="$VERSION-$REVISION" ;;
esac

UNIT="$SCRIPT_DIR/zguard-client.service"
[ -f "$UNIT" ] || die "service unit not found: $UNIT"

# ---------------------------------------------------------------- package tree

WORK="$(mktemp -d "${TMPDIR:-/tmp}/zguard-deb.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

ROOT="$WORK/$PACKAGE"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/lib/systemd/system"
mkdir -p "$ROOT/etc"
mkdir -m 700 "$ROOT/etc/zguard"

install -m 755 "$BIN" "$ROOT/usr/bin/$PACKAGE"
install -m 644 "$UNIT" "$ROOT/lib/systemd/system/$PACKAGE.service"

cat > "$ROOT/DEBIAN/control" <<EOF
Package: $PACKAGE
Version: $PKG_VERSION
Architecture: $ARCH
Maintainer: $MAINTAINER
Section: net
Priority: optional
Depends: iproute2, nftables
Homepage: https://github.com/wcatox/Z-Guard
Description: Z-Guard obfuscated tunnel client for Linux
 Split and full routing client with a local DNS proxy and downloadable
 domain lists. Installs the zguard-client binary, its systemd unit and an
 empty /etc/zguard directory (mode 0700) for the profile and the lists.
 .
 Start it with: systemctl enable --now zguard-client.service
EOF

cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

mkdir -p /etc/zguard
chmod 700 /etc/zguard

# Allow unprivileged ICMP DGRAM sockets for icmp_cgnat transport.
if [ -d /etc/sysctl.d ]; then
    printf 'net.ipv4.ping_group_range=0 2147483647\n' > /etc/sysctl.d/99-zguard-ping.conf
fi
sysctl -w net.ipv4.ping_group_range="0 2147483647" >/dev/null 2>&1 || true

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ "$1" = "configure" ] && systemctl is-active --quiet zguard-client.service 2>/dev/null; then
        systemctl restart zguard-client.service >/dev/null 2>&1 || true
    fi
fi

exit 0
EOF

cat > "$ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop zguard-client.service >/dev/null 2>&1 || true
    systemctl disable zguard-client.service >/dev/null 2>&1 || true
fi

exit 0
EOF

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm"

mkdir -p "$OUTDIR"
DEST="$OUTDIR/${PACKAGE}_${PKG_VERSION}_${ARCH}.deb"
rm -f "$DEST"

dpkg-deb --root-owner-group --build "$ROOT" "$DEST"

SIZE="$(du -h "$DEST" | cut -f1)"
echo ""
echo "built  $DEST  ($SIZE)"
echo "  binary : $BIN ($ARCH)"
echo "  version: $PKG_VERSION"
echo "install  sudo dpkg -i '$(basename "$DEST")' && sudo systemctl enable --now zguard-client"
