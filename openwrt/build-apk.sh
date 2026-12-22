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

    LUCI_POSTINST="$WORK/luci.post-install"
    LUCI_POSTRM="$WORK/luci.post-deinstall"
    cat >"$LUCI_POSTINST" <<'EOF'
#!/bin/sh
rm -rf /tmp/luci-modulecache /tmp/luci-indexcache
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd restart >/dev/null 2>&1 || true
[ -x /etc/init.d/uhttpd ] && /etc/init.d/uhttpd reload >/dev/null 2>&1 || true
exit 0
EOF
    cat >"$LUCI_POSTRM" <<'EOF'
#!/bin/sh
rm -rf /tmp/luci-modulecache /tmp/luci-indexcache
exit 0
EOF
    chmod 0755 "$LUCI_POSTINST" "$LUCI_POSTRM"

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
        --script "post-install:$LUCI_POSTINST" \
        --script "post-deinstall:$LUCI_POSTRM" \
        --files "$ROOT" \
        --output "$OUT_FILE"
    echo "Built $OUT_FILE"
else
    [ -f "$BIN_PATH" ] || { echo "[ERROR] Binary not found: $BIN_PATH" >&2; exit 1; }
    ROOT="$WORK/pkg-root"
    mkdir -p "$ROOT/usr/bin" "$ROOT/usr/libexec" "$ROOT/etc/init.d" "$ROOT/etc/config" \
             "$ROOT/etc/zguard" "$ROOT/etc/hotplug.d/iface" "$ROOT/etc/hotplug.d/firewall"
    chmod 0700 "$ROOT/etc/zguard"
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

    ZG_POSTINST="$WORK/zguard.post-install"
    ZG_PRERM="$WORK/zguard.pre-deinstall"
    cat >"$ZG_POSTINST" <<'EOF'
#!/bin/sh
mkdir -p /etc/zguard
chmod 700 /etc/zguard
[ -f /etc/config/zguard ] && chmod 600 /etc/config/zguard
/etc/init.d/zguard enable >/dev/null 2>&1 || true
[ "$(uci -q get zguard.main.enabled)" = "1" ] && /etc/init.d/zguard restart >/dev/null 2>&1 || true
exit 0
EOF
    cat >"$ZG_PRERM" <<'EOF'
#!/bin/sh
/etc/init.d/zguard stop >/dev/null 2>&1 || true
/etc/init.d/zguard disable >/dev/null 2>&1 || true
exit 0
EOF
    chmod 0755 "$ZG_POSTINST" "$ZG_PRERM"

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
        --script "post-install:$ZG_POSTINST" \
        --script "pre-deinstall:$ZG_PRERM" \
        --files "$ROOT" \
        --output "$OUT_FILE"
    echo "Built $OUT_FILE"
fi
