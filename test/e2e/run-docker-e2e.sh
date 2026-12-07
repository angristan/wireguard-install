#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/../.." && pwd)

SERVER_BASE_IMAGE=${SERVER_BASE_IMAGE:-${BASE_IMAGE:-ubuntu:24.04}}
CLIENT_BASE_IMAGE=${CLIENT_BASE_IMAGE:-debian:13}
CLIENT_IPV6=${CLIENT_IPV6:-n}
FULL_TUNNEL_TEST=${FULL_TUNNEL_TEST:-n}
ENABLE_NFTABLES=${ENABLE_NFTABLES:-n}
ENABLE_FIREWALLD=${ENABLE_FIREWALLD:-n}
INTERACTIVE_INSTALL=${INTERACTIVE_INSTALL:-n}
FIREWALL_BACKEND_OVERRIDE=${FIREWALL_BACKEND_OVERRIDE:-}
RUN_ID=${RUN_ID:-$(date +%s)-$$}
NETWORK="wireguard-e2e-${RUN_ID}"
CLIENT_NETWORK="wireguard-e2e-client-${RUN_ID}"
VOLUME="wireguard-e2e-shared-${RUN_ID}"
SERVER_IMAGE="wireguard-e2e-server:${RUN_ID}"
CLIENT_IMAGE="wireguard-e2e-client:${RUN_ID}"
SERVER_CONTAINER="wireguard-e2e-server-${RUN_ID}"
PROBE_CONTAINER="wireguard-e2e-probe-${RUN_ID}"
FULL_TUNNEL_IPV4=${FULL_TUNNEL_IPV4:-172.29.0.30}
WG_ENDPOINT=${WG_ENDPOINT:-wireguard-server}

server_has_systemd() {
	docker exec "$SERVER_CONTAINER" test -d /run/systemd/system 2>/dev/null
}

server_running() {
	[[ $(docker inspect -f '{{.State.Running}}' "$SERVER_CONTAINER" 2>/dev/null) == "true" ]]
}

server_file_exists() {
	docker exec "$SERVER_CONTAINER" test -f "$1" 2>/dev/null
}

server_failed() {
	if ! server_running; then
		return 0
	fi
	server_has_systemd && docker exec "$SERVER_CONTAINER" systemctl is-failed --quiet wireguard-e2e.service
}

print_server_logs() {
	if server_running && server_has_systemd; then
		docker exec "$SERVER_CONTAINER" journalctl --no-pager -o cat -u wireguard-e2e.service || true
	else
		docker logs "$SERVER_CONTAINER" 2>&1 || true
	fi
}

print_server_failure() {
	echo "Server logs:" >&2
	print_server_logs >&2
	if server_running && server_has_systemd; then
		echo "WireGuard service logs:" >&2
		docker exec "$SERVER_CONTAINER" journalctl --no-pager -u 'wg-quick@*' >&2 || true
	fi
}

# Waits for a file in the shared volume, failing early if the server test fails.
wait_for_server_file() {
	local file=$1 timeout=$2
	for ((i = 1; i <= timeout; i++)); do
		if server_file_exists "$file"; then
			return 0
		fi
		if server_failed; then
			echo "Server test failed." >&2
			print_server_failure
			return 1
		fi
		if ((i % 10 == 0)); then
			echo "Waiting for $file... ($i/$timeout)"
		fi
		sleep 1
	done
	echo "Timed out waiting for $file." >&2
	print_server_failure
	return 1
}

cleanup() {
	docker rm -f "$PROBE_CONTAINER" >/dev/null 2>&1 || true
	docker rm -f "$SERVER_CONTAINER" >/dev/null 2>&1 || true
	docker volume rm "$VOLUME" >/dev/null 2>&1 || true
	docker network rm "$CLIENT_NETWORK" >/dev/null 2>&1 || true
	docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cd "$REPO_ROOT"

if ! docker info >/dev/null 2>&1; then
	echo "Docker is not available." >&2
	exit 1
fi

# The installer detects the backend from the running firewall service.
if [[ $ENABLE_FIREWALLD == "y" ]]; then
	EXPECTED_FIREWALL_BACKEND=firewalld
elif [[ $ENABLE_NFTABLES == "y" ]]; then
	EXPECTED_FIREWALL_BACKEND=nftables
else
	EXPECTED_FIREWALL_BACKEND=iptables
fi
EXPECTED_FIREWALL_BACKEND=${FIREWALL_BACKEND_OVERRIDE:-$EXPECTED_FIREWALL_BACKEND}
if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	WG_ENDPOINT=host.docker.internal
fi

echo "Building E2E server image from ${SERVER_BASE_IMAGE}..."
docker build \
	--build-arg "BASE_IMAGE=${SERVER_BASE_IMAGE}" \
	--build-arg "ENABLE_NFTABLES=${ENABLE_NFTABLES}" \
	--build-arg "ENABLE_FIREWALLD=${ENABLE_FIREWALLD}" \
	-t "$SERVER_IMAGE" \
	-f test/e2e/Dockerfile.server .
echo "Building E2E client image from ${CLIENT_BASE_IMAGE}..."
docker build \
	--build-arg "BASE_IMAGE=${CLIENT_BASE_IMAGE}" \
	-t "$CLIENT_IMAGE" \
	-f test/e2e/Dockerfile.client .

echo "Creating Docker network and shared volume..."
docker network create --subnet=172.29.0.0/24 "$NETWORK" >/dev/null
if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	docker network create --subnet=172.30.0.0/24 "$CLIENT_NETWORK" >/dev/null
fi
docker volume create "$VOLUME" >/dev/null

if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	echo "Starting full-tunnel probe container..."
	docker run -d \
		--name "$PROBE_CONTAINER" \
		--network "$NETWORK" \
		--ip "$FULL_TUNNEL_IPV4" \
		busybox tail -f /dev/null >/dev/null
fi

echo "Starting WireGuard server container..."
server_run_args=(
	-d
	--name "$SERVER_CONTAINER"
	--hostname wireguard-server
	--privileged
	--cgroupns private
	--tmpfs /run
	--tmpfs /run/lock
	--network "$NETWORK"
	--network-alias wireguard-server
	--ip 172.29.0.10
	-v "${VOLUME}:/shared"
	-e "CLIENT_IPV6=${CLIENT_IPV6}"
	-e "FULL_TUNNEL_TEST=${FULL_TUNNEL_TEST}"
	-e "FIREWALL_BACKEND_OVERRIDE=${FIREWALL_BACKEND_OVERRIDE}"
	-e "WG_ENDPOINT=${WG_ENDPOINT}"
	-e "INTERACTIVE_INSTALL=${INTERACTIVE_INSTALL}"
	-e "EXPECTED_FIREWALL_BACKEND=${EXPECTED_FIREWALL_BACKEND}"
)
if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	server_run_args+=(-p 51820:51820/udp)
fi
server_run_args+=("$SERVER_IMAGE")
docker run "${server_run_args[@]}" >/dev/null

echo "Waiting for the server setup..."
wait_for_server_file /shared/server-ready 900

echo "Running WireGuard client container..."
client_run_args=(
	--rm
	--name "wireguard-e2e-client-${RUN_ID}"
	--hostname wireguard-client
	--privileged
	-v "${VOLUME}:/shared"
	-e "CLIENT_IPV6=${CLIENT_IPV6}"
	-e "FULL_TUNNEL_TEST=${FULL_TUNNEL_TEST}"
	-e "FULL_TUNNEL_IPV4=${FULL_TUNNEL_IPV4}"
)
if [[ $FULL_TUNNEL_TEST == "y" ]]; then
	client_run_args+=(
		--network "$CLIENT_NETWORK"
		--ip 172.30.0.20
		--add-host host.docker.internal:host-gateway
	)
else
	client_run_args+=(
		--network "$NETWORK"
		--ip 172.29.0.20
	)
fi
client_run_args+=("$CLIENT_IMAGE")
if ! docker run "${client_run_args[@]}"; then
	echo "Client test failed." >&2
	print_server_failure
	exit 1
fi

echo "Waiting for the server to uninstall WireGuard..."
wait_for_server_file /shared/server-done 300

echo "Server logs:"
print_server_logs

echo "Docker E2E passed."
