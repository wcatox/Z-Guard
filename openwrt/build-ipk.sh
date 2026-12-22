#!/bin/sh
# Build OpenWrt .ipk packages for Z-Guard (opkg: OpenWrt 23.05 / 24.10).
#
#   sh build-ipk.sh [options]
#
# Options:
#   -b, --bin PATH      prebuilt zguard-client binary, or a directory holding them
#   -a, --arch ARCH     build only this architecture (default: every known one)
#   -o, --out DIR       output directory for .ipk files (default: ./out-ipk)
#   -v, --version VER   package version (default: 2.7.0)
#   -r, --release NUM   package release suffix (default: 1)
#   -z, --zguard-only   skip luci-app-zguard
#   -l, --luci-only     skip the zguard client packages
#   -h, --help          show this help
#
# When --bin points to a directory, the first existing candidate is used:
#   zguard-client-<arch>   <arch>/zguard-client   zguard-client-<arch>.gz   zguard-client
#
# An .ipk is a plain tar holding debian-binary, control.tar.gz and data.tar.gz,
# which is what opkg (and `install -m 644 *.ipk` flows) expect.

set -eu

VERSION=2.7.0
RELEASE=1
ARCHS="aarch64_cortex-a53 aarch64_generic arm_cortex-a7_neon-vfpv4 arm_cortex-a9 mipsel_24kc mips_24kc x86_64"
SECTION=net
DESCRIPTION="Z-Guard obfuscated tunnel client for OpenWrt routers"
LUCI_DESCRIPTION="LuCI web interface for Z-Guard"
MAINTAINER="${MAINTAINER:-wcatox}"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
FILES_DIR="$SCRIPT_DIR/zguard/files"
LUCI_DIR="$SCRIPT_DIR/luci-app-zguard"
OUTDIR="$SCRIPT_DIR/out-ipk"
BIN="${ZGUARD_BIN:-}"
ARCH=""
WANT_ZGUARD=1
WANT_LUCI=1

case "$(uname -s 2>/dev/null || echo unknown)" in
Darwin) TARFLAGS="--format=gnutar --numeric-owner --uid=0 --gid=0" ;;
*) TARFLAGS="--format=gnu --owner=0 --group=0 --numeric-owner" ;;
esac

die() {
	echo "build-ipk: $*" >&2
	exit 1
}

usage() {
	sed -n '3,22p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
	case "$1" in
	-b | --bin) BIN=${2:?"--bin needs a path"}; shift 2 ;;
	-a | --arch) ARCH=${2:?"--arch needs a value"}; shift 2 ;;
	-o | --out | -d | --outdir) OUTDIR=${2:?"needs a path"}; shift 2 ;;
	-v | --version) VERSION=${2:?"--version needs a value"}; shift 2 ;;
	-r | --release) RELEASE=${2:?"--release needs a value"}; shift 2 ;;
	-z | --zguard-only) WANT_ZGUARD=1; WANT_LUCI=0; shift ;;
	-l | --luci-only) WANT_ZGUARD=0; WANT_LUCI=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option: $1 (see --help)" ;;
	esac
done

if [ -n "$ARCH" ]; then
	known=0
	for a in $ARCHS; do
		[ "$a" = "$ARCH" ] && known=1
	done
	[ "$known" = "1" ] || die "unknown architecture: $ARCH (known: $ARCHS)"
fi

[ -f "$FILES_DIR/zguard.init" ] || die "missing $FILES_DIR/zguard.init"
[ -f "$FILES_DIR/zguard.config" ] || die "missing $FILES_DIR/zguard.config"
[ -f "$FILES_DIR/zguard.dns-watch" ] || die "missing $FILES_DIR/zguard.dns-watch"
[ -f "$FILES_DIR/zguard.hotplug-iface" ] || die "missing $FILES_DIR/zguard.hotplug-iface"
[ -f "$FILES_DIR/zguard.hotplug-firewall" ] || die "missing $FILES_DIR/zguard.hotplug-firewall"
[ -d "$LUCI_DIR" ] || die "missing $LUCI_DIR"

for tool in tar gzip; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

TMPROOT=$(mktemp -d "${TMPDIR:-/tmp}/zguard-ipk.XXXXXX" 2>/dev/null) ||
	TMPROOT=/tmp/zguard-ipk.$$
cleanup() { rm -rf "$TMPROOT"; }
trap cleanup EXIT INT TERM

mkdir -p "$OUTDIR"

# find_binary <arch> -> prints a usable binary path, or returns 1
find_binary() {
	arch=$1
	[ -n "$BIN" ] || return 1

	if [ -f "$BIN" ]; then
		echo "$BIN"
		return 0
	fi
	[ -d "$BIN" ] || return 1

	for cand in "$BIN/zguard-client-$arch" "$BIN/$arch/zguard-client" \
		"$BIN/zguard-client-$arch.gz" "$BIN/$arch/zguard-client.gz" \
		"$BIN/zguard-client"; do
		[ -f "$cand" ] || continue
		case "$cand" in
		*.gz)
			out="$TMPROOT/zguard-client-$arch"
			gunzip -c "$cand" >"$out" || die "failed to decompress $cand"
			chmod 755 "$out"
			echo "$out"
			;;
		*) echo "$cand" ;;
		esac
		return 0
	done
	return 1
}

# pack <output.ipk> <payload dir> <control dir>
pack() {
	ipk=$1
	payload=$2
	control=$3
	stage="$TMPROOT/stage.$$"

	rm -rf "$stage"
	mkdir -p "$stage"
	printf '2.0\n' >"$stage/debian-binary"
	tar $TARFLAGS -czf "$stage/data.tar.gz" -C "$payload" .
	tar $TARFLAGS -czf "$stage/control.tar.gz" -C "$control" .
	# OpenWrt opkg expects a gzip-compressed tar (.tar.gz) for .ipk
	tar $TARFLAGS -czf "$ipk" -C "$stage" ./debian-binary ./data.tar.gz ./control.tar.gz
	rm -rf "$stage"

	ls -l "$ipk"
}

build_zguard_ipk() {
	arch=$1
	src=$2
	root="$TMPROOT/zguard-$arch"
	data="$root/data"
	control="$root/control"

	rm -rf "$root"
	mkdir -p "$data/usr/bin" "$data/usr/libexec" "$data/etc/init.d" \
		"$data/etc/config" "$data/etc/zguard" \
		"$data/etc/hotplug.d/iface" "$data/etc/hotplug.d/firewall" "$control"

	cp "$src" "$data/usr/bin/zguard-client"
	chmod 755 "$data/usr/bin/zguard-client"
	cp "$FILES_DIR/zguard.init" "$data/etc/init.d/zguard"
	chmod 755 "$data/etc/init.d/zguard"
	cp "$FILES_DIR/zguard.config" "$data/etc/config/zguard"
	chmod 600 "$data/etc/config/zguard"
	chmod 700 "$data/etc/zguard"

	# dnsmasq watchdog + firewall/iface hotplug: keep NAT/DPI/no-resolv alive
	# across WAN re-dial and `fw4 reload`, and only publish no-resolv while the
	# client is running.
	cp "$FILES_DIR/zguard.dns-watch" "$data/usr/libexec/zguard-dns-watch"
	chmod 755 "$data/usr/libexec/zguard-dns-watch"
	cp "$FILES_DIR/zguard.hotplug-iface" "$data/etc/hotplug.d/iface/95-zguard"
	chmod 755 "$data/etc/hotplug.d/iface/95-zguard"
	cp "$FILES_DIR/zguard.hotplug-firewall" "$data/etc/hotplug.d/firewall/95-zguard"
	chmod 755 "$data/etc/hotplug.d/firewall/95-zguard"

	size=$(du -sk "$data" 2>/dev/null | cut -f1)
	[ -n "$size" ] || size=1

	cat >"$control/control" <<EOF
Package: zguard
Version: ${VERSION}-${RELEASE}
Section: ${SECTION}
Category: Network
Architecture: ${arch}
Maintainer: ${MAINTAINER:-wcatox}
Source: https://github.com/wcatox/Z-Guard
Depends: kmod-tun, ip-full, nftables
Description: ${DESCRIPTION}
 zguard-client creates an obfuscated tunnel interface (zg0), runs a local DNS
 proxy and installs the routes needed for split or full tunnelling.
Installed-Size: ${size}
EOF

	cat >"$control/conffiles" <<EOF
/etc/config/zguard
EOF

	cat >"$control/postinst" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0

mkdir -p /etc/zguard
chmod 700 /etc/zguard
[ -f /etc/config/zguard ] && chmod 600 /etc/config/zguard

# Autostart only when the user already enabled the service in UCI.
/etc/init.d/zguard enable >/dev/null 2>&1 || true
[ "$(uci -q get zguard.main.enabled)" = "1" ] && /etc/init.d/zguard restart >/dev/null 2>&1

exit 0
EOF

	cat >"$control/prerm" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0

/etc/init.d/zguard stop >/dev/null 2>&1
/etc/init.d/zguard disable >/dev/null 2>&1

exit 0
EOF

	chmod 755 "$control/postinst" "$control/prerm"

	pack "$OUTDIR/zguard_${VERSION}-${RELEASE}_${arch}.ipk" "$data" "$control"
}

build_luci_ipk() {
	root="$TMPROOT/luci-app-zguard"
	data="$root/data"
	control="$root/control"

	rm -rf "$root"
	mkdir -p "$data" "$control"

	cp -R "$LUCI_DIR/root/." "$data/"
	mkdir -p "$data/www"
	cp -R "$LUCI_DIR/htdocs/." "$data/www/"

	size=$(du -sk "$data" 2>/dev/null | cut -f1)
	[ -n "$size" ] || size=1

	cat >"$control/control" <<EOF
Package: luci-app-zguard
Version: ${VERSION}-${RELEASE}
Section: ${SECTION}
Category: LuCI
Architecture: all
Maintainer: ${MAINTAINER:-wcatox}
Source: https://github.com/wcatox/Z-Guard
Depends: zguard, luci-base
Description: ${LUCI_DESCRIPTION}
 Web UI to configure the Z-Guard tunnel: enable/disable, connection link,
 routing mode, transport override, DNS listen address and LAN masquerade.
Installed-Size: ${size}
EOF

	cat >"$control/postinst" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0

rm -rf /tmp/luci-modulecache /tmp/luci-indexcache
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd restart >/dev/null 2>&1
[ -x /etc/init.d/uhttpd ] && /etc/init.d/uhttpd reload >/dev/null 2>&1

exit 0
EOF

	cat >"$control/postrm" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0

rm -rf /tmp/luci-modulecache /tmp/luci-indexcache

exit 0
EOF

	chmod 755 "$control/postinst" "$control/postrm"

	pack "$OUTDIR/luci-app-zguard_${VERSION}-${RELEASE}_all.ipk" "$data" "$control"
}

if [ "$WANT_LUCI" = "1" ]; then
	echo "==> luci-app-zguard (all)"
	build_luci_ipk
fi

if [ "$WANT_ZGUARD" = "1" ]; then
	for arch in $ARCHS; do
		[ -n "$ARCH" ] && [ "$ARCH" != "$arch" ] && continue

		if src=$(find_binary "$arch"); then
			echo "==> zguard ($arch) from $src"
			build_zguard_ipk "$arch" "$src"
		elif [ -n "$BIN" ]; then
			die "no binary for $arch under $BIN"
		else
			echo "==> zguard ($arch): no binary, writing control-only placeholder"
			echo "    pass --bin <path> to build-ipk.sh (see --help)"
		fi
	done

fi

echo "==> done, packages in $OUTDIR"
