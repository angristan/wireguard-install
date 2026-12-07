#!/usr/bin/env bash

set -euo pipefail

CLIENT_CONFIG=${CLIENT_CONFIG:-/shared/testclient.conf}
REVOKEE_CONFIG=${REVOKEE_CONFIG:-/shared/revokee.conf}
SERVER_READY=${SERVER_READY:-/shared/server-ready}
WG_SERVER_IPV4=${WG_SERVER_IPV4:-10.77.0.1}
WG_SERVER_IPV6=${WG_SERVER_IPV6:-fd77:77:77::1}
WG_INTERFACE=${WG_INTERFACE:-testclient}
REVOKEE_INTERFACE=${REVOKEE_INTERFACE:-revokee}
CLIENT_IPV6=${CLIENT_IPV6:-n}
FULL_TUNNEL_TEST=${FULL_TUNNEL_TEST:-n}
DNS_TEST_NAME=${DNS_TEST_NAME:-one.one.one.one}

echo "=== WireGuard client E2E ==="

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

wait_for_file() {
	local file=$1 timeout=$2
	for ((i = 1; i <= timeout; i++)); do
		[[ -f $file ]] && return 0
		echo "Waiting for $file... ($i/$timeout)"
		sleep 1
	done
	echo "Timed out waiting for $file" >&2
	return 1
}

# Retries a ping for up to 30 seconds.
ping_retry() {
	for _ in {1..30}; do
		if ping "$@" -c 1 -W 2 >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done
	return 1
}

dump_network() {
	wg show >&2 || true
	ip route >&2 || true
	ip -6 route >&2 || true
}

wait_for_file "$SERVER_READY" 180
test -f "$CLIENT_CONFIG"
test -f "$REVOKEE_CONFIG"

echo "Checking that a revoked client loses access..."
cp "$REVOKEE_CONFIG" "/tmp/${REVOKEE_INTERFACE}.conf"
# Only one tunnel at a time should change the DNS settings.
sed -i '/^DNS = /d' "/tmp/${REVOKEE_INTERFACE}.conf"
wg-quick up "/tmp/${REVOKEE_INTERFACE}.conf"
if ! ping_retry "$WG_SERVER_IPV4"; then
	echo "The client to revoke could not reach $WG_SERVER_IPV4 before the revocation." >&2
	dump_network
	exit 1
fi
touch /shared/revoke-request
wait_for_file /shared/revoked 120
if ping -c 3 -W 2 "$WG_SERVER_IPV4" >/dev/null 2>&1; then
	echo "The revoked client can still reach $WG_SERVER_IPV4." >&2
	exit 1
fi
# A new handshake must fail too.
wg-quick down "/tmp/${REVOKEE_INTERFACE}.conf"
wg-quick up "/tmp/${REVOKEE_INTERFACE}.conf"
if ping -c 3 -W 2 "$WG_SERVER_IPV4" >/dev/null 2>&1; then
	echo "The revoked client reconnected to $WG_SERVER_IPV4." >&2
	exit 1
fi
wg-quick down "/tmp/${REVOKEE_INTERFACE}.conf"
echo "The revoked client has no access."

cp "$CLIENT_CONFIG" "/tmp/${WG_INTERFACE}.conf"

echo "Bringing up client tunnel..."
wg-quick up "/tmp/${WG_INTERFACE}.conf"
trap 'wg-quick down "/tmp/${WG_INTERFACE}.conf" >/dev/null 2>&1 || true' EXIT

echo "Waiting for tunnel connectivity..."
if ! ping_retry "$WG_SERVER_IPV4"; then
	echo "Could not reach $WG_SERVER_IPV4 through WireGuard tunnel." >&2
	dump_network
	exit 1
fi
echo "Ping through tunnel succeeded."
if [[ $CLIENT_IPV6 == "y" ]]; then
	if ! ping_retry -6 "$WG_SERVER_IPV6"; then
		echo "Could not reach $WG_SERVER_IPV6 through WireGuard tunnel." >&2
		dump_network
		exit 1
	fi
	echo "IPv6 ping through tunnel succeeded."
fi

echo "Checking client DNS settings..."
dns_servers=$(sed -n 's/^DNS = //p' "/tmp/${WG_INTERFACE}.conf" | tr ',' ' ')
for server in $dns_servers; do
	if ! grep -Eq "^nameserver ${server//./\\.}$" /etc/resolv.conf; then
		echo "/etc/resolv.conf does not use $server from the client config:" >&2
		cat /etc/resolv.conf >&2
		exit 1
	fi
done
echo "/etc/resolv.conf uses the tunnel DNS servers: $dns_servers"

# The server lists the hosts behind it and whether its access policy lets
# clients reach them: another client, a LAN host and an internet host. A
# blocked host must be rejected by the server firewall, which answers with an
# ICMP error. A lost packet could have other causes.
echo "Checking the access policy..."
while read -r name address expected; do
	ping_args=()
	server_address=$WG_SERVER_IPV4
	if [[ $address == *:* ]]; then
		ping_args=(-6)
		server_address=$WG_SERVER_IPV6
	fi
	if [[ $expected == "allowed" ]]; then
		if ! ping_retry "${ping_args[@]}" "$address"; then
			echo "The access policy should allow $name ($address), but it isn't reachable." >&2
			dump_network
			exit 1
		fi
	else
		ping_output=$(ping "${ping_args[@]}" -c 2 -W 2 "$address" 2>&1 || true)
		if grep -q ' bytes from ' <<<"$ping_output"; then
			echo "The access policy should block $name ($address), but it is reachable." >&2
			exit 1
		fi
		if ! grep -q "^From ${server_address} " <<<"$ping_output"; then
			echo "The server firewall didn't reject the ping to $name ($address):" >&2
			echo "$ping_output" >&2
			exit 1
		fi
	fi
	echo "$name ($address): $expected"
done </shared/policy-expectations

if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	# All traffic goes through the tunnel, so this query reaches the
	# client's DNS servers through the server's NAT.
	echo "Resolving $DNS_TEST_NAME through the tunnel..."
	if ! getent ahostsv4 "$DNS_TEST_NAME"; then
		echo "Could not resolve $DNS_TEST_NAME through the tunnel." >&2
		cat /etc/resolv.conf >&2
		dump_network
		exit 1
	fi
fi

wg show "$WG_INTERFACE"
wg-quick down "/tmp/${WG_INTERFACE}.conf"
trap - EXIT
touch /shared/client-done
echo "WireGuard client E2E complete."
