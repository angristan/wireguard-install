#!/usr/bin/env bash

set -euo pipefail

WG_INTERFACE=${WG_INTERFACE:-wg0}
WG_PORT=${WG_PORT:-51820}
WG_SERVER_IPV4=${WG_SERVER_IPV4:-10.77.0.1}
WG_CLIENT_IPV4=${WG_CLIENT_IPV4:-10.77.0.2}
WG_SERVER_IPV6=${WG_SERVER_IPV6:-fd77:77:77::1}
WG_CLIENT_IPV6=${WG_CLIENT_IPV6:-fd77:77:77::2}
WG_ENDPOINT=${WG_ENDPOINT:-wireguard-server}
CLIENT_NAME=${CLIENT_NAME:-testclient}
CLIENT_CONFIG=${CLIENT_CONFIG:-/shared/testclient.conf}
CLIENT_IPV6=${CLIENT_IPV6:-n}
FULL_TUNNEL_TEST=${FULL_TUNNEL_TEST:-n}
WG_ALLOWED_IPV4=${WG_ALLOWED_IPV4:-${WG_SERVER_IPV4%.*}.0/24}
WG_ALLOWED_IPV6=${WG_ALLOWED_IPV6:-fd77:77:77::/64}
WG_DNS_1=${WG_DNS_1:-1.1.1.1}
WG_DNS_2=${WG_DNS_2:-1.0.0.1}
INTERACTIVE_INSTALL=${INTERACTIVE_INSTALL:-n}
EXPECTED_FIREWALL_BACKEND=${EXPECTED_FIREWALL_BACKEND:-}
REVOKEE_NAME=${REVOKEE_NAME:-revokee}

INSTALLER=(/opt/wireguard-install.sh --no-log --no-color)

has_systemd() {
	[[ -d /run/systemd/system ]]
}

wait_for_file() {
	local file=$1 timeout=$2
	for ((i = 0; i < timeout; i++)); do
		[[ -f $file ]] && return 0
		sleep 1
	done
	echo "Timed out waiting for $file" >&2
	return 1
}

# Rules from all backends, without packet counters, so two snapshots can be compared.
firewall_snapshot() {
	{
		if command -v iptables >/dev/null; then
			iptables -S || true
			iptables -t nat -S || true
		fi
		if command -v ip6tables >/dev/null; then
			ip6tables -S || true
			ip6tables -t nat -S || true
		fi
		if command -v nft >/dev/null; then
			nft list ruleset || true
		fi
		if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
			firewall-cmd --list-all || true
			firewall-cmd --list-rich-rules || true
		fi
	} 2>/dev/null | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'
}

restart_wireguard() {
	if has_systemd; then
		systemctl restart "wg-quick@${WG_INTERFACE}"
	else
		wg-quick down "$WG_INTERFACE"
		wg-quick up "$WG_INTERFACE"
	fi
}

echo "=== WireGuard server E2E ==="

if [[ $CLIENT_IPV6 != "y" && $CLIENT_IPV6 != "n" ]]; then
	echo "CLIENT_IPV6 must be y or n." >&2
	exit 1
fi
if [[ $FULL_TUNNEL_TEST != "y" && $FULL_TUNNEL_TEST != "n" ]]; then
	echo "FULL_TUNNEL_TEST must be y or n." >&2
	exit 1
fi

if [[ ! -c /dev/net/tun ]]; then
	mkdir -p /dev/net
	mknod /dev/net/tun c 10 200
	chmod 600 /dev/net/tun
fi

if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	if [[ $CLIENT_IPV6 == "y" ]]; then
		allowed_ips="0.0.0.0/0,::/0"
	else
		allowed_ips="0.0.0.0/0"
	fi
elif [[ $CLIENT_IPV6 == "y" ]]; then
	allowed_ips="${WG_ALLOWED_IPV4},${WG_ALLOWED_IPV6}"
else
	allowed_ips="$WG_ALLOWED_IPV4"
fi

if [[ $INTERACTIVE_INSTALL == "y" ]]; then
	echo "Running WireGuard installer interactively..."
	# Without a terminal, read ignores the prefilled defaults, so every
	# prompt gets an explicit answer. "Press any key" reads one character.
	answers=("$WG_ENDPOINT" eth0 "$WG_INTERFACE")
	if [[ $CLIENT_IPV6 == "y" ]]; then
		answers+=(3 "$WG_SERVER_IPV4" "$WG_SERVER_IPV6")
	else
		answers+=(1 "$WG_SERVER_IPV4")
	fi
	# 7 is the "Custom" DNS choice
	answers+=("$WG_PORT" 7 "$WG_DNS_1" "$WG_DNS_2" "$allowed_ips" 1)
	{
		printf '%s\n' "${answers[@]}"
		printf 'x%s\n' "$CLIENT_NAME"
	} | timeout 900 "${INSTALLER[@]}" interactive
	cp "/root/${CLIENT_NAME}.conf" "$CLIENT_CONFIG"
else
	echo "Running WireGuard installer..."
	install_args=(
		install
		--endpoint "$WG_ENDPOINT"
		--public-interface eth0
		--wg-interface "$WG_INTERFACE"
		--server-ipv4 "$WG_SERVER_IPV4"
		--port "$WG_PORT"
		--dns-primary "$WG_DNS_1"
		--dns-secondary "$WG_DNS_2"
		--client "$CLIENT_NAME"
		--output "$CLIENT_CONFIG"
	)
	if [[ $CLIENT_IPV6 == "y" ]]; then
		install_args+=(--server-ipv6 "$WG_SERVER_IPV6" --client-ipv6)
	else
		install_args+=(--no-client-ipv6)
	fi
	if [[ $FULL_TUNNEL_TEST == "n" ]]; then
		install_args+=(--allowed-ips "$allowed_ips")
	fi
	"${INSTALLER[@]}" "${install_args[@]}"
fi

echo "Checking IPv6 Router Advertisement handling..."
/opt/e2e/ipv6-router-advertisement.sh /opt/wireguard-install.sh

echo "Validating generated server files..."
test -f "/etc/wireguard/${WG_INTERFACE}.conf"
test -f /etc/wireguard/params
test -f "$CLIENT_CONFIG"
grep -Fq "Address = ${WG_SERVER_IPV4}/24" "/etc/wireguard/${WG_INTERFACE}.conf"
grep -Fq "ListenPort = ${WG_PORT}" "/etc/wireguard/${WG_INTERFACE}.conf"
grep -Fq "Endpoint = ${WG_ENDPOINT}:${WG_PORT}" "$CLIENT_CONFIG"
grep -Fq "Address = ${WG_CLIENT_IPV4}/32" "$CLIENT_CONFIG"
grep -Fq "DNS = " "$CLIENT_CONFIG"
if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	if [[ $CLIENT_IPV6 == "y" ]]; then
		grep -Fq "AllowedIPs = 0.0.0.0/0,::/0" "$CLIENT_CONFIG"
	else
		grep -Fq "AllowedIPs = 0.0.0.0/0" "$CLIENT_CONFIG"
	fi
elif [[ $CLIENT_IPV6 == "n" ]]; then
	grep -Fq "AllowedIPs = ${WG_ALLOWED_IPV4}" "$CLIENT_CONFIG"
fi
if [[ $CLIENT_IPV6 == "y" ]]; then
	grep -Fq "Address = ${WG_SERVER_IPV4}/24,${WG_SERVER_IPV6}/64" "/etc/wireguard/${WG_INTERFACE}.conf"
	grep -Fq "Address = ${WG_CLIENT_IPV4}/32,${WG_CLIENT_IPV6}/128" "$CLIENT_CONFIG"
	if [[ $FULL_TUNNEL_TEST == "n" ]]; then
		grep -Fq "AllowedIPs = ${WG_ALLOWED_IPV4},${WG_ALLOWED_IPV6}" "$CLIENT_CONFIG"
	fi
fi

grep -Fq "DNS = ${WG_DNS_1},${WG_DNS_2}" "$CLIENT_CONFIG"

echo "Checking the WireGuard service..."
if has_systemd; then
	systemctl is-enabled --quiet "wg-quick@${WG_INTERFACE}"
	systemctl is-active --quiet "wg-quick@${WG_INTERFACE}"
	test "$(sysctl -n net.ipv4.ip_forward)" = 1
	if [[ $CLIENT_IPV6 == "y" ]]; then
		test "$(sysctl -n net.ipv6.conf.all.forwarding)" = 1
	fi
elif ! ip link show "$WG_INTERFACE" >/dev/null 2>&1; then
	# Alpine containers do not run OpenRC.
	wg-quick up "$WG_INTERFACE"
fi
wg show "$WG_INTERFACE"
ip address show "$WG_INTERFACE"

echo "Checking firewall rules..."
add_rules="/etc/wireguard/add-${WG_INTERFACE}-rules.sh"
if grep -q firewall-cmd "$add_rules"; then
	firewall_backend=firewalld
elif grep -q '^nft ' "$add_rules"; then
	firewall_backend=nftables
else
	firewall_backend=iptables
fi
echo "Firewall backend: $firewall_backend"
if [[ -n $EXPECTED_FIREWALL_BACKEND && $firewall_backend != "$EXPECTED_FIREWALL_BACKEND" ]]; then
	echo "Expected the $EXPECTED_FIREWALL_BACKEND firewall backend, got $firewall_backend" >&2
	exit 1
fi
firewall_snapshot >/tmp/firewall-before
if ! grep -Fq "${WG_SERVER_IPV4%.*}." /tmp/firewall-before; then
	echo "No firewall rule for the WireGuard subnet" >&2
	cat /tmp/firewall-before >&2
	exit 1
fi
# Restarting the service must not duplicate or lose rules. Neither must
# running the add script while the rules exist, as when saved rules are
# restored at boot (#578).
restart_wireguard
"/etc/wireguard/add-${WG_INTERFACE}-rules.sh"
firewall_snapshot >/tmp/firewall-after
# Minimal images do not ship diff.
if [[ $(</tmp/firewall-before) != "$(</tmp/firewall-after)" ]]; then
	echo "Firewall rules changed after restarting WireGuard" >&2
	echo "Before:" >&2
	cat /tmp/firewall-before >&2
	echo "After:" >&2
	cat /tmp/firewall-after >&2
	exit 1
fi

echo "Exercising client management commands..."
"${INSTALLER[@]}" client list --format json >/tmp/clients.json
grep -Fq "\"name\":\"${CLIENT_NAME}\"" /tmp/clients.json

"${INSTALLER[@]}" client add second --output /shared/second.conf
test -f /shared/second.conf
grep -Fq "### Client second" "/etc/wireguard/${WG_INTERFACE}.conf"

"${INSTALLER[@]}" client revoke second --force
if grep -Fq "### Client second" "/etc/wireguard/${WG_INTERFACE}.conf"; then
	echo "Client second still present after revoke" >&2
	exit 1
fi

echo "Checking default client config paths..."
# Client files are named after the client, so the WireGuard apps can use the
# file name as the tunnel name (15 characters at most).
"${INSTALLER[@]}" client add third
grep -Fq "### Client third" "/etc/wireguard/${WG_INTERFACE}.conf"
test -f /root/third.conf
# Files from older versions of the script, and an unrelated file with the same name
cp /root/third.conf "/root/${WG_INTERFACE}-client-third.conf"
mkdir -p /home/e2e-user
echo "not a WireGuard config" >/home/e2e-user/third.conf
"${INSTALLER[@]}" client revoke third --force
for removed in /root/third.conf "/root/${WG_INTERFACE}-client-third.conf"; do
	if [[ -e $removed ]]; then
		echo "$removed still present after revoke" >&2
		exit 1
	fi
done
if [[ ! -f /home/e2e-user/third.conf ]]; then
	echo "Revoke removed an unrelated file with the client's name" >&2
	exit 1
fi
echo "not a WireGuard config" >/root/fourth.conf
if "${INSTALLER[@]}" client add fourth >/tmp/add-existing.log 2>&1; then
	echo "client add overwrote an existing file at the default path" >&2
	exit 1
fi
grep -Fqx "not a WireGuard config" /root/fourth.conf
rm -rf /root/fourth.conf /home/e2e-user

"${INSTALLER[@]}" client add "$REVOKEE_NAME" --output "/shared/${REVOKEE_NAME}.conf"

touch /shared/server-ready
echo "WireGuard server E2E setup complete."

echo "Waiting for the client to request the revocation..."
wait_for_file /shared/revoke-request 300
# The connected client shows by name, with a handshake.
"${INSTALLER[@]}" server status --format json >/tmp/status.json
"${INSTALLER[@]}" server status
if ! grep -Eq "\"name\":\"${REVOKEE_NAME}\",.*\"latest_handshake\":[1-9]" /tmp/status.json; then
	echo "server status does not show a handshake for ${REVOKEE_NAME}" >&2
	cat /tmp/status.json >&2
	exit 1
fi
"${INSTALLER[@]}" client list
"${INSTALLER[@]}" client revoke "$REVOKEE_NAME" --force
touch /shared/revoked

echo "Waiting for the client tests..."
wait_for_file /shared/client-done 300

if ! has_systemd; then
	# The test started the interface without OpenRC, so it stops it the same way.
	wg-quick down "$WG_INTERFACE"
fi

# Uninstall removes the client files it wrote to home directories.
"${INSTALLER[@]}" client add leftover
test -f /root/leftover.conf

echo "Uninstalling WireGuard..."
"${INSTALLER[@]}" uninstall --force

leftovers=()
for path in /etc/wireguard /etc/sysctl.d/99-wireguard.conf /root/leftover.conf; do
	[[ -e $path ]] && leftovers+=("$path")
done
ip link show "$WG_INTERFACE" >/dev/null 2>&1 && leftovers+=("interface $WG_INTERFACE")
# Clear the command cache, which still holds the removed wg.
hash -r
command -v wg >/dev/null && leftovers+=("wg command")
if has_systemd; then
	systemctl is-enabled --quiet "wg-quick@${WG_INTERFACE}" 2>/dev/null && leftovers+=("enabled wg-quick@${WG_INTERFACE}")
	systemctl is-active --quiet "wg-quick@${WG_INTERFACE}" && leftovers+=("active wg-quick@${WG_INTERFACE}")
fi
if [[ -f /etc/apparmor.d/local/wg-quick ]] && grep -q 'rules.sh' /etc/apparmor.d/local/wg-quick; then
	leftovers+=("AppArmor rule")
fi
firewall_snapshot >/tmp/firewall-uninstalled
if grep -E "${WG_SERVER_IPV4%.*}\\.|${WG_INTERFACE}" /tmp/firewall-uninstalled; then
	leftovers+=("firewall rules")
fi
if [[ ${#leftovers[@]} -gt 0 ]]; then
	printf 'Left after uninstall: %s\n' "${leftovers[@]}" >&2
	exit 1
fi

touch /shared/server-done
echo "WireGuard server E2E complete."

# Without systemd, this script is the container's main process. Keep the
# container running so the test runner can read the results.
if [[ $$ -eq 1 ]]; then
	exec tail -f /dev/null
fi
