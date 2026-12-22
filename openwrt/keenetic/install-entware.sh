#!/bin/sh
# Install Z-Guard client on a Keenetic (or any router) running Entware.
#
#   sh install-entware.sh <path-to-zguard-client-binary>
#
# Environment:
#   ZGUARD_LINK   optional zguard:// link to pre-seed /opt/etc/zguard/profile.json
#   ZGUARD_ENABLE 1 (default) to start the service now; placing S99zguard in
#                 /opt/etc/init.d is also how Entware autostarts it on boot.
#
# Requirements: Entware must already be installed (/opt/bin/opkg). The tunnel
# needs the `ip` tool (iproute2). NAT/DPI additionally need iptables and, at
# kernel level, nf-queue; Z-Guard uses whatever backend the router has (it
# auto-detects nftables vs iptables).

set -eu

BIN="${1:-}"
[ -n "$BIN" ] || {
	echo "usage: sh install-entware.sh <path-to-zguard-client-binary>" >&2
	exit 2
}
[ -f "$BIN" ] || { echo "zguard: binary not found: $BIN" >&2; exit 1; }

OPKG=/opt/bin/opkg
[ -x "$OPKG" ] || {
	echo "zguard: Entware not found at /opt (install it first: https://help.keenetic.com)." >&2
	exit 1
}

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

ENABLE="${ZGUARD_ENABLE:-1}"
STATE_DIR=/opt/etc/zguard
INITD=/opt/etc/init.d
CONF="$STATE_DIR/zguard.conf"

echo "==> Entware package refresh"
"$OPKG" update >/dev/null 2>&1 || true

echo "==> Installing runtime dependencies (best effort)"
for pkg in iproute2 iptables ca-bundle curl zoneinfo; do
	"$OPKG" install "$pkg" >/dev/null 2>&1 || echo "    (skip $pkg)"
done
# Kernel helpers for the iptables NFQUEUE DPI path (may already be built-in).
for kmod in kmod-nf-ipt kmod-ipt-nfqueue kmod-ipt-connlimit; do
	"$OPKG" install "$kmod" >/dev/null 2>&1 || true
done

echo "==> Installing zguard-client"
mkdir -p "$STATE_DIR" /opt/bin
chmod 700 "$STATE_DIR"
TMP_BIN="/opt/bin/.zguard-client.tmp.$$"
cp "$BIN" "$TMP_BIN"
chmod 755 "$TMP_BIN"
mv -f "$TMP_BIN" /opt/bin/zguard-client

echo "==> Installing init script $INITD/S99zguard"
cp "$SCRIPT_DIR/S99zguard" "$INITD/S99zguard"
chmod 755 "$INITD/S99zguard"

if [ ! -f "$CONF" ]; then
	echo "==> Writing default $CONF"
	cat >"$CONF" <<'EOF'
# Z-Guard client configuration for Entware / Keenetic.
# Sourced as a shell file by /opt/etc/init.d/S99zguard. Values here are the
# defaults baked into the init script; uncomment to override.
ENABLED=1
MODE=split
TRANSPORT=auto
ENGINE=auto
IFNAME=zg0
DNS_LISTEN=127.0.0.1:5353
DNS_REDIRECT=0
UPSTREAM_DNS=77.88.8.8
ROUTER_NAT=1
DPI=1
# Keenetic usually has no dnsmasq; set this to a drop-in you actually load to
# auto-override router DNS in split mode, e.g. /opt/etc/dnsmasq.d/zguard.conf.
#DNSMASQ_CONF=
EOF
	chmod 600 "$CONF"
fi

chmod 600 "$CONF"
if [ -n "${ZGUARD_LINK:-}" ]; then
	case "$ZGUARD_LINK" in
		zguard://*) ;;
		*) echo "zguard: invalid ZGUARD_LINK (must start with zguard://)" >&2; exit 1 ;;
	esac
	case "$ZGUARD_LINK" in
		*'
'*) echo "zguard: invalid ZGUARD_LINK (contains newline)" >&2; exit 1 ;;
	esac
	echo "==> Storing ZGUARD_LINK in $CONF (the client imports it on first start)"
	esc_link="$(printf '%s' "$ZGUARD_LINK" | sed "s/'/'\\\\''/g")"
	tmp="$CONF.tmp.$$"
	(
		umask 077
		grep -v '^LINK=' "$CONF" >"$tmp" 2>/dev/null || true
		printf "LINK='%s'\n" "$esc_link" >>"$tmp"
	)
	chmod 600 "$tmp"
	mv -f "$tmp" "$CONF"
fi

# Best-effort autostart hook. Entware's own rc already runs every S?? script at
# boot; on stock Keenetic that rc is invoked from a persistent init hook, so
# also drop a marker users can wire into `rc.custom`/`ndm` if not present.
if [ ! -e /opt/etc/init.d/rc.unslung ]; then
	echo "==> note: no /opt/etc/init.d/rc.unslung found; S99zguard will only autostart"
	echo "    once Entware runs its init.d scripts at boot (add S99zguard to your"
	echo "    Keenetic startup hook if they do not)."
fi

if [ "$ENABLE" = "1" ]; then
	echo "==> Starting Z-Guard"
	"$INITD/S99zguard" restart || true
else
	echo "==> ZGUARD_ENABLE=0, not starting (run: $INITD/S99zguard start)"
fi

echo "==> done."
echo "    config:  $CONF"
echo "    state:   $STATE_DIR (profile.json, vpn-domains.txt, direct-dpi.txt, dpi-config.lua ...)"
echo "    logs:    /var/log/zguard.log   (logread -e zguard)"
echo "    control: $INITD/S99zguard {start|stop|restart|status}"
