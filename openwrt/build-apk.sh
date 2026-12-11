#!/usr/bin/env bash
set -euo pipefail

# Build OpenWrt 25.x / snapshot .apk packages (apk-tools v3) from prebuilt zguard-client binaries.
# Usage:
#   ./openwrt/build-apk.sh <version> <arch> <binary_path> <out_dir>
# Example:
#   ./openwrt/build-apk.sh 0.2.0 aarch64_cortex-a53 target/aarch64-unknown-linux-musl/release/zguard-client dist/openwrt
#   ./openwrt/build-apk.sh 0.2.0 all - dist/openwrt   # builds luci-app-zguard-<ver>-r1.apk

VERSION="${1:?usage: build-apk.sh <version> <arch|all> <binary_path> <out_dir>}"
ARCH="${2:?missing arch}"
BIN_PATH="${3:-}"
OUT_DIR="${4:-dist/openwrt}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT_DIR"

if ! command -v apk >/dev/null 2>&1; then
    echo "[ERROR] 'apk' (apk-tools v3 from OpenWrt 25.x/snapshot or Alpine) is required to build .apk packages." >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ "$ARCH" = "all" ]; then
    ROOT="$WORK/luci-root"
    mkdir -p "$ROOT/usr/share/luci/menu.d" "$ROOT/usr/share/rpcd/acl.d" \
             "$ROOT/www/luci-static/resources/view/zguard"
    cp "$SCRIPT_DIR/luci-app-zguard/root/usr/share/luci/menu.d/luci-app-zguard.json" \
       "$ROOT/usr/share/luci/menu.d/"
    cp "$SCRIPT_DIR/luci-app-zguard/root/usr/share/rpcd/acl.d/luci-app-zguard.json" \
       "$ROOT/usr/share/rpcd/acl.d/"
    cp "$SCRIPT_DIR/luci-app-zguard/htdocs/luci-static/resources/view/zguard/zguard.js" \
       "$ROOT/www/luci-static/resources/view/zguard/"

    OUT_FILE="$OUT_DIR/luci-app-zguard-${VERSION}-r1.apk"
    apk mkpkg \
        --info "name:luci-app-zguard" \
        --info "version:${VERSION}-r1" \
        --info "description:LuCI web interface for Z-Guard" \
        --info "arch:noarch" \
        --info "license:MIT" \
        --info "origin:zguard" \
        --info "url:https://github.com/wcatox/Z-Guard" \
        --info "depends:zguard luci-base" \
        --files "$ROOT" \
        --output "$OUT_FILE"
    echo "Built $OUT_FILE"
else
    [ -f "$BIN_PATH" ] || { echo "[ERROR] Binary not found: $BIN_PATH" >&2; exit 1; }
    ROOT="$WORK/pkg-root"
    mkdir -p "$ROOT/usr/bin" "$ROOT/usr/libexec" "$ROOT/etc/init.d" "$ROOT/etc/config" \
             "$ROOT/etc/zguard" "$ROOT/etc/hotplug.d/iface" "$ROOT/etc/hotplug.d/firewall"
    cp "$BIN_PATH" "$ROOT/usr/bin/zguard-client"
    chmod 0755 "$ROOT/usr/bin/zguard-client"
    cp "$SCRIPT_DIR/zguard/files/zguard.init" "$ROOT/etc/init.d/zguard"
    chmod 0755 "$ROOT/etc/init.d/zguard"
    cp "$SCRIPT_DIR/zguard/files/zguard.config" "$ROOT/etc/config/zguard"
    chmod 0600 "$ROOT/etc/config/zguard"
    cp "$SCRIPT_DIR/zguard/files/zguard.dns-watch" "$ROOT/usr/libexec/zguard-dns-watch"
    chmod 0755 "$ROOT/usr/libexec/zguard-dns-watch"
    cp "$SCRIPT_DIR/zguard/files/zguard.hotplug-iface" "$ROOT/etc/hotplug.d/iface/95-zguard"
    chmod 0755 "$ROOT/etc/hotplug.d/iface/95-zguard"
    cp "$SCRIPT_DIR/zguard/files/zguard.hotplug-firewall" "$ROOT/etc/hotplug.d/firewall/95-zguard"
    chmod 0755 "$ROOT/etc/hotplug.d/firewall/95-zguard"

    OUT_FILE="$OUT_DIR/zguard-${VERSION}-r1-${ARCH}.apk"
    apk mkpkg \
        --info "name:zguard" \
        --info "version:${VERSION}-r1" \
        --info "description:Z-Guard WireGuard + obfuscation client for OpenWrt" \
        --info "arch:${ARCH}" \
        --info "license:MIT" \
        --info "origin:zguard" \
        --info "url:https://github.com/wcatox/Z-Guard" \
        --info "depends:kmod-tun nftables ip-full" \
        --files "$ROOT" \
        --output "$OUT_FILE"
    echo "Built $OUT_FILE"
fi
