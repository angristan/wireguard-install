#!/usr/bin/env bash
# Runs on an Ubuntu 26.04 host, outside Docker. Checks that wg-quick can run
# the installer's firewall rule scripts under Ubuntu's wg-quick AppArmor profile.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="${SCRIPT_DIR}/../wireguard-install.sh"
NIC=wg9
MARKER=/tmp/wg9-postup-ran
LIBRARY=$(mktemp)

if [[ ! -f /etc/apparmor.d/wg-quick ]]; then
	echo "FAIL: /etc/apparmor.d/wg-quick is missing; this test needs a host that ships it" >&2
	exit 1
fi
if ! command -v wg-quick >/dev/null; then
	apt-get update -qq && apt-get install -y -qq wireguard-tools >/dev/null
fi

cleanup() {
	wg-quick down "$NIC" 2>/dev/null || true
	rm -f "/etc/wireguard/${NIC}.conf" "/etc/wireguard/add-${NIC}-rules.sh" "$MARKER" "$LIBRARY"
}
trap cleanup EXIT

mkdir -p /etc/wireguard
cat >"/etc/wireguard/add-${NIC}-rules.sh" <<SCRIPT
#!/bin/sh
touch $MARKER
SCRIPT
chmod 700 "/etc/wireguard/add-${NIC}-rules.sh"
cat >"/etc/wireguard/${NIC}.conf" <<CONF
[Interface]
Address = 10.99.0.1/24
PrivateKey = $(wg genkey)
PostUp = /etc/wireguard/add-${NIC}-rules.sh
CONF
chmod 600 "/etc/wireguard/${NIC}.conf"

# Load the installer's functions without running it
awk '$0 != "main \"$@\"" { print }' "$INSTALLER" >"$LIBRARY"
LOG_FILE=""
# shellcheck source=/dev/null
source "$LIBRARY"

removeWgQuickAppArmor
if wg-quick up "$NIC" 2>/dev/null; then
	echo "FAIL: wg-quick ran the rule script without the override; the profile isn't confining it" >&2
	exit 1
fi
echo "PASS: the wg-quick profile blocks the rule script without the override"

configureWgQuickAppArmor
rm -f "$MARKER"
wg-quick up "$NIC"
if [[ ! -f $MARKER ]]; then
	echo "FAIL: wg-quick came up but the rule script didn't run" >&2
	exit 1
fi
echo "PASS: wg-quick runs the rule script with the override"
wg-quick down "$NIC"

removeWgQuickAppArmor
if grep -Fqx "$APPARMOR_WG_QUICK_RULE" "$APPARMOR_WG_QUICK_LOCAL" 2>/dev/null; then
	echo "FAIL: uninstall left the AppArmor override in place" >&2
	exit 1
fi
echo "PASS: uninstall removes the override"
