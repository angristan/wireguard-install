#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2329

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/.." && pwd)
SCRIPT="${REPO_ROOT}/wireguard-install.sh"

TEST_TMP=$(mktemp -d)
trap 'rm -rf "${TEST_TMP}"' EXIT

export WG_DIR="${TEST_TMP}/wireguard"
export PARAMS_FILE="${WG_DIR}/params"
export LOG_FILE=""
export OUTPUT_FORMAT="table"

pass() {
	echo "ok - $1"
}

fail() {
	echo "not ok - $1" >&2
	if [[ -f ${TEST_TMP}/stdout ]]; then
		echo "--- stdout ---" >&2
		cat "${TEST_TMP}/stdout" >&2
	fi
	if [[ -f ${TEST_TMP}/stderr ]]; then
		echo "--- stderr ---" >&2
		cat "${TEST_TMP}/stderr" >&2
	fi
	exit 1
}

assert_success() {
	local name="$1"
	shift
	if "$@" >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
		pass "$name"
	else
		fail "$name"
	fi
}

assert_true() {
	local name="$1"
	shift
	if "$@"; then
		pass "$name"
	else
		fail "$name"
	fi
}

assert_false() {
	local name="$1"
	shift
	if "$@"; then
		fail "$name"
	else
		pass "$name"
	fi
}

assert_eq() {
	local name="$1"
	local expected="$2"
	local actual="$3"

	if [[ $actual == "$expected" ]]; then
		pass "$name"
	else
		echo "expected: $expected" >"${TEST_TMP}/stdout"
		echo "actual:   $actual" >>"${TEST_TMP}/stdout"
		fail "$name"
	fi
}

assert_file_contains() {
	local name="$1"
	local file="$2"
	local pattern="$3"

	if grep -Fq -- "$pattern" "$file"; then
		pass "$name"
	else
		echo "missing pattern: $pattern" >"${TEST_TMP}/stdout"
		echo "file: $file" >>"${TEST_TMP}/stdout"
		sed -n '1,160p' "$file" >>"${TEST_TMP}/stdout"
		fail "$name"
	fi
}

assert_file_not_contains() {
	local name="$1"
	local file="$2"
	local pattern="$3"

	if grep -Fq -- "$pattern" "$file"; then
		echo "unexpected pattern: $pattern" >"${TEST_TMP}/stdout"
		echo "file: $file" >>"${TEST_TMP}/stdout"
		fail "$name"
	else
		pass "$name"
	fi
}

assert_fails() {
	local name="$1"
	shift
	if "$@" >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
		fail "$name"
	else
		pass "$name"
	fi
}

load_script_functions() {
	local library_file="${TEST_TMP}/wireguard-install-lib.sh"
	awk '$0 != "main \"$@\"" { print }' "$SCRIPT" >"$library_file"
	source "$library_file"
}

write_fake_commands() {
	local bin_dir="${TEST_TMP}/bin"
	mkdir -p "$bin_dir"
	PATH="${bin_dir}:$PATH"
	export PATH

	cat >"${bin_dir}/systemctl" <<'EOF'
#!/bin/sh
if [ "$1" = "is-active" ] && [ "$2" = "--quiet" ]; then
	[ "$3" = "$FAKE_ACTIVE_SERVICE" ]
	exit $?
fi
exit 1
EOF
	chmod +x "${bin_dir}/systemctl"

	cat >"${bin_dir}/firewall-cmd" <<'EOF'
#!/bin/sh
[ -n "$FAKE_FIREWALL_CMD_LOG" ] && echo "$*" >>"$FAKE_FIREWALL_CMD_LOG"
case "$1" in
--get-zone-of-interface=*) echo "no zone" ;;
--get-default-zone) echo "public" ;;
esac
exit 0
EOF
	chmod +x "${bin_dir}/firewall-cmd"

	cat >"${bin_dir}/nft" <<'EOF'
#!/bin/sh
exit 0
EOF
	chmod +x "${bin_dir}/nft"

	# Keeps the rules in $FAKE_IPTABLES_RULES. -C succeeds when the rule exists.
	cat >"${bin_dir}/iptables" <<'EOF'
#!/bin/sh
table=filter
if [ "$1" = "-t" ]; then
	table=$2
	shift 2
fi
action=$1
shift
rule="$(basename "$0") $table $*"
case "$action" in
-C) grep -Fqx -- "$rule" "$FAKE_IPTABLES_RULES" ;;
-I | -A) echo "$rule" >>"$FAKE_IPTABLES_RULES" ;;
-N | -X) ;;
-F)
	grep -Fv -- "$(basename "$0") $table $1 " "$FAKE_IPTABLES_RULES" >"${FAKE_IPTABLES_RULES}.tmp" || true
	mv "${FAKE_IPTABLES_RULES}.tmp" "$FAKE_IPTABLES_RULES"
	;;
*) exit 1 ;;
esac
EOF
	chmod +x "${bin_dir}/iptables"
	cp "${bin_dir}/iptables" "${bin_dir}/ip6tables"
}

# Runs a script function with closed stdin. Prints its exit status, or "hung"
# when it still runs after 5 seconds.
exit_status_without_input() {
	local pid status=0
	bash -c 'source "$1"; LOG_FILE=""; shift; "$@"' _ "${TEST_TMP}/wireguard-install-lib.sh" "$@" </dev/null >/dev/null 2>&1 &
	pid=$!
	for _ in {1..50}; do
		if ! kill -0 "$pid" 2>/dev/null; then
			wait "$pid" || status=$?
			echo "$status"
			return
		fi
		sleep 0.1
	done
	kill "$pid"
	wait "$pid" 2>/dev/null || true
	echo hung
}

set_common_config() {
	SERVER_PUB_IP="vpn.example.com"
	SERVER_PUB_NIC="eth0"
	SERVER_WG_NIC="wg0"
	SERVER_WG_IPV4="10.66.66.1"
	SERVER_WG_IPV6="fd42:42:42::1"
	SERVER_PORT="51820"
	SERVER_PRIV_KEY="server-private-key"
	SERVER_PUB_KEY="server-public-key"
	CLIENT_IPV4="y"
	CLIENT_IPV6="y"
	CLIENT_DNS_1="1.1.1.1"
	CLIENT_DNS_2="2606:4700:4700::1111"
	ALLOWED_IPS="0.0.0.0/0,::/0"
	ROUTE_INTERNET="y"
	CLIENT_TO_CLIENT="n"
	LOCAL_NETWORKS=""
	MTU="1420"
	FIREWALL_BACKEND="iptables"
}

assert_success "top-level help" bash "$SCRIPT" --no-log --no-color --help
assert_file_contains "top-level help mentions install" "${TEST_TMP}/stdout" "install       Install and configure WireGuard"
assert_success "install help" bash "$SCRIPT" --no-log --no-color install --help
assert_file_contains "install help mentions endpoint" "${TEST_TMP}/stdout" "--endpoint <host>"
assert_success "client add help" bash "$SCRIPT" --no-log --no-color client add --help
assert_file_contains "client add help mentions output path" "${TEST_TMP}/stdout" "--output <path>"
assert_success "server status help" bash "$SCRIPT" --no-log --no-color server status --help
assert_file_contains "server status help mentions json" "${TEST_TMP}/stdout" "--format <fmt>"
assert_file_not_contains "installer avoids Arch package database sync" "$SCRIPT" "pacman -Sy &>/dev/null"
assert_file_not_contains "installer avoids unattended Arch full upgrade" "$SCRIPT" "pacman --needed --noconfirm -Syu"
assert_file_not_contains "installed menu avoids user wording" "$SCRIPT" "Add a new user"
assert_file_not_contains "installed menu avoids users wording" "$SCRIPT" "List all users"
assert_file_not_contains "installed menu avoids revoke user wording" "$SCRIPT" "Revoke existing user"
assert_file_contains "installed menu uses add client wording" "$SCRIPT" "Add a new client"
assert_file_contains "installed menu uses list clients wording" "$SCRIPT" "List all clients"
assert_file_contains "installed menu uses revoke client wording" "$SCRIPT" "Revoke existing client"

load_script_functions
write_fake_commands
set_common_config

rpm_curl_minimal_bin="${TEST_TMP}/rpm-curl-minimal-bin"
mkdir -p "$rpm_curl_minimal_bin"
cat >"${rpm_curl_minimal_bin}/dnf" <<'EOF'
#!/bin/sh
echo "package:$3:" >>"$FAKE_PKG_LOG"
if [ "$1" = "install" ] && [ "$2" = "-y" ] && [ "$3" = "curl-minimal" ]; then
	printf '%s\n' '#!/bin/sh' 'exit 0' >"$FAKE_BIN/curl"
	/bin/chmod +x "$FAKE_BIN/curl"
	exit 0
fi
exit 1
EOF
chmod +x "${rpm_curl_minimal_bin}/dnf"
if (
	PATH="$rpm_curl_minimal_bin"
	export PATH
	FAKE_BIN="$rpm_curl_minimal_bin"
	FAKE_PKG_LOG="${TEST_TMP}/rpm-curl-minimal.log"
	export FAKE_BIN FAKE_PKG_LOG
	OS=fedora
	installCurlCommand
) >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
	pass "RPM curl helper installs curl-minimal when curl is missing"
else
	fail "RPM curl helper installs curl-minimal when curl is missing"
fi
assert_file_contains "RPM curl helper prefers curl-minimal" "${TEST_TMP}/rpm-curl-minimal.log" "package:curl-minimal:"
assert_file_not_contains "RPM curl helper avoids full curl when minimal works" "${TEST_TMP}/rpm-curl-minimal.log" "package:curl:"

rpm_curl_fallback_bin="${TEST_TMP}/rpm-curl-fallback-bin"
mkdir -p "$rpm_curl_fallback_bin"
cat >"${rpm_curl_fallback_bin}/dnf" <<'EOF'
#!/bin/sh
echo "package:$3:" >>"$FAKE_PKG_LOG"
if [ "$1" = "install" ] && [ "$2" = "-y" ] && [ "$3" = "curl" ]; then
	printf '%s\n' '#!/bin/sh' 'exit 0' >"$FAKE_BIN/curl"
	/bin/chmod +x "$FAKE_BIN/curl"
	exit 0
fi
exit 1
EOF
chmod +x "${rpm_curl_fallback_bin}/dnf"
if (
	PATH="$rpm_curl_fallback_bin"
	export PATH
	FAKE_BIN="$rpm_curl_fallback_bin"
	FAKE_PKG_LOG="${TEST_TMP}/rpm-curl-fallback.log"
	export FAKE_BIN FAKE_PKG_LOG
	OS=fedora
	installCurlCommand
) >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
	pass "RPM curl helper falls back to full curl when curl-minimal is unavailable"
else
	fail "RPM curl helper falls back to full curl when curl-minimal is unavailable"
fi
assert_file_contains "RPM curl helper tries curl-minimal first" "${TEST_TMP}/rpm-curl-fallback.log" "package:curl-minimal:"
assert_file_contains "RPM curl helper can fall back to full curl" "${TEST_TMP}/rpm-curl-fallback.log" "package:curl:"

install_prompt_log="${TEST_TMP}/install-prompts.log"
if (
	set +u
	set_common_config
	# Install options answer the access policy questions, so none are set here.
	unset ROUTE_INTERNET CLIENT_TO_CLIENT LOCAL_NETWORKS
	APPROVE_INSTALL=y
	CLIENT_DNS_1="9.9.9.9"
	CLIENT_DNS_2="149.112.112.112"
	INSTALL_PROMPT_LOG="$install_prompt_log"
	export INSTALL_PROMPT_LOG
	detect_server_network() {
		DETECTED_IPV4="198.51.100.10"
		DETECTED_IPV6=""
		DETECTED_NIC="eth0"
	}
	has_ipv6_connectivity() {
		return 1
	}
	shuf() {
		echo 51820
	}
	read() {
		local prompt=""
		local default=""
		local target=""
		while [[ $# -gt 0 ]]; do
			case "$1" in
			-r | -e)
				shift
				;;
			-rp | -p)
				prompt="$2"
				shift 2
				;;
			-i)
				default="$2"
				shift 2
				;;
			*)
				target="$1"
				shift
				;;
			esac
		done

		echo "$prompt" >>"$INSTALL_PROMPT_LOG"
		if [[ -n $target ]]; then
			case "$prompt" in
			"Client IP versions"*)
				printf -v "$target" "3"
				;;
			"MTU choice"*)
				printf -v "$target" "2"
				;;
			*)
				printf -v "$target" "%s" "$default"
				;;
			esac
		fi
	}
	installQuestions
) >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
	pass "interactive install prompts for prefilled install settings"
else
	fail "interactive install prompts for prefilled install settings"
fi
assert_file_contains "interactive install prompts for prefilled endpoint" "$install_prompt_log" "IPv4 or IPv6 public address or hostname: "
assert_file_contains "interactive install prompts for prefilled public interface" "$install_prompt_log" "Public interface: "
assert_file_contains "interactive install prompts for prefilled WireGuard interface" "$install_prompt_log" "WireGuard interface name: "
assert_file_contains "interactive install prompts for client IP mode" "$install_prompt_log" "Client IP versions [1-3]: "
assert_file_contains "interactive install prompts for prefilled server IPv4" "$install_prompt_log" "Server WireGuard IPv4: "
assert_file_contains "interactive install prompts for prefilled server IPv6" "$install_prompt_log" "Server WireGuard IPv6: "
assert_file_contains "interactive install prompts for prefilled server port" "$install_prompt_log" "Server WireGuard port [1-65535]: "
assert_file_contains "interactive install prompts for DNS provider" "$install_prompt_log" "DNS [1-7]: "
assert_file_contains "interactive install prompts for prefilled primary DNS" "$install_prompt_log" "Primary DNS resolver: "
assert_file_contains "interactive install prompts for prefilled secondary DNS" "$install_prompt_log" "Secondary DNS resolver (optional): "
assert_file_contains "interactive install asks about internet routing" "$install_prompt_log" "Route client internet traffic through the VPN? [y/n]: "
assert_file_contains "interactive install asks about client-to-client access" "$install_prompt_log" "Allow clients to reach each other? [y/n]: "
assert_file_contains "interactive install prompts for prefilled AllowedIPs" "$install_prompt_log" "Allowed IPs list for generated clients: "
assert_file_contains "interactive install prompts for MTU mode" "$install_prompt_log" "MTU choice [1-2]: "
assert_file_contains "interactive install prompts for prefilled custom MTU" "$install_prompt_log" "MTU [576-65535]: "

cmd_install_log="${TEST_TMP}/cmd-install.log"
if (
	installWireGuard() {
		{
			echo "NON_INTERACTIVE_INSTALL=${NON_INTERACTIVE_INSTALL:-}"
			echo "NEW_CLIENT=${NEW_CLIENT:-}"
		} >"$cmd_install_log"
	}
	cmd_install -i --no-client
) >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
	pass "interactive install honors no-client flag"
else
	fail "interactive install honors no-client flag"
fi
assert_file_contains "interactive install remains interactive with no-client flag" "$cmd_install_log" "NON_INTERACTIVE_INSTALL=n"
assert_file_contains "interactive install skips initial client with no-client flag" "$cmd_install_log" "NEW_CLIENT=n"

assert_true "version_ge accepts newer version" version_ge "2.1" "2.0"
assert_true "version_ge accepts equal version" version_ge "2.0" "2.0"
assert_false "version_ge rejects older version" version_ge "1.9" "2.0"

assert_true "valid IPv4 accepted" is_valid_ipv4 "10.66.66.1"
assert_false "invalid IPv4 rejected" is_valid_ipv4 "999.66.66.1"
assert_true "valid IPv6 accepted" is_valid_ipv6 "fd42:42:42::1"
assert_false "invalid IPv6 rejected" is_valid_ipv6 "not-an-ip"
assert_true "valid client name accepted" is_valid_client_name "alice_01-prod"
assert_false "invalid client name rejected" is_valid_client_name "alice.example"
assert_true "valid interface name accepted" is_valid_interface_name "wg0"
assert_false "long interface name rejected" is_valid_interface_name "wireguardinterface"
assert_false "WireGuard interface name with a dash rejected" is_valid_interface_name "wg-home"
assert_true "VLAN public interface accepted" is_valid_public_interface_name "bond0.10"
assert_true "public interface with a dash accepted" is_valid_public_interface_name "br-lan"
assert_false "public interface with a slash rejected" is_valid_public_interface_name "eth0/1"
assert_false "public interface named .. rejected" is_valid_public_interface_name ".."
assert_false "long public interface name rejected" is_valid_public_interface_name "enp0s31f6.10000x"

assert_eq "compact IPv6 network" "fd42:42:42::" "$(get_ipv6_network "fd42:42:42::1")"
assert_eq "expanded IPv6 network" "fd42:42:42:42::" "$(get_ipv6_network "fd42:42:42:42::1")"
assert_eq "IPv4 server address list" "10.66.66.1/24" "$(CLIENT_IPV4=y CLIENT_IPV6=n buildAddressList)"
assert_eq "dual-stack client address list" "10.66.66.2/32,fd42:42:42::2/128" "$(CLIENT_IPV4=y CLIENT_IPV6=y CLIENT_WG_IPV4=10.66.66.2 CLIENT_WG_IPV6=fd42:42:42::2 buildClientAddressList)"
assert_eq "dual-stack DNS list" "1.1.1.1,2606:4700:4700::1111" "$(buildDnsList)"
assert_eq "hostname endpoint" "vpn.example.com:51820" "$(normalizeEndpoint)"
assert_eq "IPv6 endpoint gets brackets" "[2001:db8::1]:51820" "$(SERVER_PUB_IP=2001:db8::1 normalizeEndpoint)"

if (
	set_common_config
	validate_configuration
) >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
	pass "valid configuration passes"
else
	fail "valid configuration passes"
fi

if (
	set_common_config
	SERVER_PORT=99999
	validate_configuration
) >"${TEST_TMP}/stdout" 2>"${TEST_TMP}/stderr"; then
	fail "invalid configuration fails"
else
	pass "invalid configuration fails"
fi

(
	set_common_config
	ROUTE_INTERNET=n
	CLIENT_DNS_1=""
	CLIENT_DNS_2=""
	writeParams
	unset CLIENT_DNS_1 CLIENT_DNS_2
	loadParams
	assert_eq "new clients keep their own DNS when internet routing is disabled" "" "$(buildDnsList)"

	CLIENT_DNS_1="10.0.0.53"
	writeParams
	unset CLIENT_DNS_1 CLIENT_DNS_2
	loadParams
	assert_eq "new clients keep a single custom resolver" "10.0.0.53" "$(buildDnsList)"

	echo "SERVER_WG_NIC=wg0" >"$PARAMS_FILE"
	unset CLIENT_DNS_1 CLIENT_DNS_2
	loadParams
	assert_eq "missing DNS settings use the defaults" "1.1.1.1,1.0.0.1" "$(buildDnsList)"
)

set_common_config
writeParams
assert_file_contains "params file writes interface" "$PARAMS_FILE" "SERVER_WG_NIC=wg0"
assert_file_contains "params file writes MTU" "$PARAMS_FILE" "MTU=1420"

rm -f "${WG_DIR}/add-wg0-rules.sh" "${WG_DIR}/rm-wg0-rules.sh"
FAKE_ACTIVE_SERVICE="firewalld"
export FAKE_ACTIVE_SERVICE
createFirewallScripts
assert_eq "firewalld backend selected" "firewalld" "$FIREWALL_BACKEND"
# firewalld keeps the rules in its permanent configuration, so they survive
# "firewall-cmd --reload" (#314). The PostUp script has nothing to add.
if grep -q 'firewall-cmd' "${WG_DIR}/add-wg0-rules.sh"; then
	fail "firewalld add script has no runtime rules"
else
	pass "firewalld add script has no runtime rules"
fi
FAKE_FIREWALL_CMD_LOG="${TEST_TMP}/firewall-cmd.log"
export FAKE_FIREWALL_CMD_LOG
(
	run_cmd_fatal() { shift && "$@"; }
	configureFirewalld
	echo "FIREWALLD_PORT_ZONE=$FIREWALLD_PORT_ZONE" >"${TEST_TMP}/firewalld-zone"
)
assert_file_contains "firewalld port uses the default zone" "${TEST_TMP}/firewalld-zone" "FIREWALLD_PORT_ZONE=public"
assert_file_contains "firewalld opens the port permanently" "$FAKE_FIREWALL_CMD_LOG" "--permanent --zone=public --add-port=51820/udp"
assert_file_contains "firewalld adds the interface to its zone" "$FAKE_FIREWALL_CMD_LOG" "--permanent --zone=wireguard-install --add-interface=wg0"
assert_file_contains "firewalld masquerades IPv4 client traffic" "$FAKE_FIREWALL_CMD_LOG" "--permanent --policy=wireguard-egress --add-rich-rule=rule family=ipv4 source address=10.66.66.0/24 destination not address=10.66.66.0/24 masquerade"
assert_file_contains "firewalld applies the permanent rules" "$FAKE_FIREWALL_CMD_LOG" "--reload"
unset FAKE_FIREWALL_CMD_LOG

rm -f "${WG_DIR}/add-wg0-rules.sh" "${WG_DIR}/rm-wg0-rules.sh"
FAKE_ACTIVE_SERVICE="nftables"
createFirewallScripts
assert_eq "nftables backend selected" "nftables" "$FIREWALL_BACKEND"
assert_file_contains "nftables add script creates table" "${WG_DIR}/add-wg0-rules.sh" "nft add table inet wireguard_wg0"
assert_file_contains "nftables remove script deletes table" "${WG_DIR}/rm-wg0-rules.sh" "nft delete table inet wireguard_wg0"

rm -f "${WG_DIR}/add-wg0-rules.sh" "${WG_DIR}/rm-wg0-rules.sh"
FAKE_ACTIVE_SERVICE="none"
FIREWALL_BACKEND_OVERRIDE="nftables"
createFirewallScripts
assert_eq "firewall backend override selected" "nftables" "$FIREWALL_BACKEND"
assert_file_contains "firewall backend override creates nft rules" "${WG_DIR}/add-wg0-rules.sh" "nft add table inet wireguard_wg0"
unset FIREWALL_BACKEND_OVERRIDE

rm -f "${WG_DIR}/add-wg0-rules.sh" "${WG_DIR}/rm-wg0-rules.sh"
FAKE_ACTIVE_SERVICE="none"
createFirewallScripts
assert_eq "iptables backend selected" "iptables" "$FIREWALL_BACKEND"
assert_file_contains "iptables add script opens port" "${WG_DIR}/add-wg0-rules.sh" "iptables -I INPUT -i eth0 -p udp --dport 51820 -j ACCEPT"
assert_file_contains "iptables remove script removes NAT" "${WG_DIR}/rm-wg0-rules.sh" "iptables -t nat -D POSTROUTING -s 10.66.66.0/24 -o eth0 -j MASQUERADE"

# Saved rules can be restored at boot before WireGuard starts. Running the add
# script again must not add them twice.
FAKE_IPTABLES_RULES="${TEST_TMP}/iptables-rules"
export FAKE_IPTABLES_RULES
: >"$FAKE_IPTABLES_RULES"
sh "${WG_DIR}/add-wg0-rules.sh"
rules_once=$(sort "$FAKE_IPTABLES_RULES")
sh "${WG_DIR}/add-wg0-rules.sh"
assert_file_contains "iptables add script sends client traffic to the policy chain" "$FAKE_IPTABLES_RULES" "iptables filter FORWARD -i wg0 -j wireguard-wg0"
assert_eq "iptables add script does not duplicate rules" "$rules_once" "$(sort "$FAKE_IPTABLES_RULES")"

# Prompts must stop the script when the input ends, for example when the SSH
# session closes, instead of retrying forever at 100% CPU (#566).
assert_eq "client name prompt stops without input" "1" "$(exit_status_without_input newClient)"
assert_eq "yes/no prompt stops without input" "1" "$(exit_status_without_input prompt_yes_no "Continue?" n answer)"
assert_eq "menu stops without input" "1" "$(exit_status_without_input manageMenu)"

# Commands run by the script must not read the answers meant for its prompts.
command_output=$(printf 'testclient\n' | VERBOSE=1 LOG_FILE="" run_cmd "Reading input" cat)
if [[ $command_output == *testclient* ]]; then
	fail "commands get no input"
else
	pass "commands get no input"
fi

# Client list and server status name peers after the "### Client" lines.
set_common_config
mkdir -p "$WG_DIR"
cat >"${WG_DIR}/wg0.conf" <<'EOF'
[Interface]
Address = 10.66.66.1/24,fd42:42:42::1/64
ListenPort = 51820
PrivateKey = server-private-key

### Client alice
[Peer]
PublicKey = alice-public-key=
PresharedKey = alice-psk
AllowedIPs = 10.66.66.2/32,fd42:42:42::2/128

### Client bob
[Peer]
PublicKey = bob-public-key=
PresharedKey = bob-psk
AllowedIPs = 10.66.66.3/32, fd42:42:42::3/128
EOF
handshake_epoch=$(($(date +%s) - 120))
cat >"${TEST_TMP}/bin/wg" <<EOF
#!/bin/sh
[ "\$1 \$2" = "show wg0" ] || exit 1
case "\$3" in
"") exit 0 ;;
latest-handshakes) printf 'alice-public-key=\t${handshake_epoch}\nbob-public-key=\t0\nmanual-peer-key=\t0\n' ;;
dump)
	printf 'server-private-key\tserver-public-key\t51820\toff\n'
	printf 'alice-public-key=\talice-psk\t203.0.113.5:40000\t10.66.66.2/32,fd42:42:42::2/128\t${handshake_epoch}\t2048\t4096\toff\n'
	printf 'manual-peer-key=\t(none)\t(none)\t10.66.66.9/32\t0\t0\t0\toff\n'
	;;
*) exit 1 ;;
esac
EOF
chmod +x "${TEST_TMP}/bin/wg"

clients_json=$(OUTPUT_FORMAT=json listClients)
assert_eq "client list JSON has addresses and handshakes" \
	'{"clients":[ {"name":"alice","public_key":"alice-public-key=","allowed_ips":"10.66.66.2/32,fd42:42:42::2/128","latest_handshake":'"$handshake_epoch"'} ,{"name":"bob","public_key":"bob-public-key=","allowed_ips":"10.66.66.3/32,fd42:42:42::3/128","latest_handshake":0} ]}' \
	"$(tr '\n' ' ' <<<"$clients_json" | sed 's/ $//')"
clients_table=$(OUTPUT_FORMAT=table listClients)
assert_eq "client list table shows addresses and handshake" \
	"1)    alice            10.66.66.2/32, fd42:42:42::2/128     2m ago" \
	"$(grep -F 'alice' <<<"$clients_table" | sed 's/^ *//')"

status_json=$(OUTPUT_FORMAT=json listConnectedClients)
assert_eq "server status JSON names known peers" "1" "$(grep -c '"name":"alice","public_key":"alice-public-key="' <<<"$status_json")"
assert_eq "server status JSON has null name for unknown peers" "1" "$(grep -c '"name":null,"public_key":"manual-peer-key="' <<<"$status_json")"
status_table=$(OUTPUT_FORMAT=table listConnectedClients)
assert_eq "server status table names known peers" "1" "$(grep -c '^ *alice  *203.0.113.5:40000 ' <<<"$status_table")"
assert_eq "server status table shortens unknown peer keys" "1" "$(grep -c '^ *manual-peer-... ' <<<"$status_table")"
rm -f "${TEST_TMP}/bin/wg" "${WG_DIR}/wg0.conf"

# Prints the DNS line clients get for the given settings.
client_dns_for() {
	(
		unset DNS_PROVIDER CLIENT_DNS_1 CLIENT_DNS_2
		CLIENT_IPV4=y
		CLIENT_IPV6=y
		for setting in "$@"; do
			eval "$setting"
		done
		applyDnsProvider
		buildDnsList
	) 2>/dev/null
}

assert_eq "default DNS is Cloudflare over IPv4" "1.1.1.1,1.0.0.1" "$(client_dns_for)"
assert_eq "IPv6-only clients get IPv6 resolvers" "2606:4700:4700::1111,2606:4700:4700::1001" "$(client_dns_for CLIENT_IPV4=n)"
assert_eq "DNS provider preset" "9.9.9.9,149.112.112.112" "$(client_dns_for DNS_PROVIDER=quad9)"
assert_eq "custom DNS without --dns" "10.0.0.53" "$(client_dns_for CLIENT_DNS_1=10.0.0.53)"
assert_eq "custom DNS with --dns custom" "10.0.0.53,10.0.0.54" "$(client_dns_for DNS_PROVIDER=custom CLIENT_DNS_1=10.0.0.53 CLIENT_DNS_2=10.0.0.54)"
assert_fails "preset with custom resolvers fails" client_dns_for DNS_PROVIDER=quad9 CLIENT_DNS_1=10.0.0.53
assert_fails "custom provider without resolver fails" client_dns_for DNS_PROVIDER=custom
assert_fails "unknown DNS provider fails" client_dns_for DNS_PROVIDER=nope
# cmd_install exits on an invalid option, so run it in a subshell
install_options() (
	cmd_install "$@"
)
assert_fails "unknown DNS provider option fails" install_options --dns nope
assert_file_contains "unknown DNS provider error lists providers" "${TEST_TMP}/stderr" "Valid providers: cloudflare quad9"

# Access policies
assert_true "IPv4 network CIDR is valid" is_valid_ipv4_cidr 192.168.1.0/24
assert_false "IPv4 CIDR with host bits is invalid" is_valid_ipv4_cidr 192.168.1.1/24
assert_false "IPv4 CIDR without prefix is invalid" is_valid_ipv4_cidr 192.168.1.0
assert_true "IPv6 network CIDR is valid" is_valid_ipv6_cidr fd00:1::/64
assert_false "IPv6 CIDR with host bits is invalid" is_valid_ipv6_cidr fd00:1::1/64
assert_true "full IPv6 network CIDR is valid" is_valid_ipv6_cidr 2001:db8:0:0:0:0:0:0/32
assert_true "nested IPv4 networks overlap" cidrs_overlap 10.66.66.0/24 10.0.0.0/8
assert_false "neighbor IPv4 networks don't overlap" cidrs_overlap 192.168.1.0/24 192.168.2.0/24
assert_true "ULA network is in fc00::/7" cidrs_overlap fd42:42:42::/64 fc00::/7
assert_false "neighbor IPv6 networks don't overlap" cidrs_overlap fd42:42:42::/64 fd42:42:43::/64

# Prints the AllowedIPs and DNS line clients get for the given settings.
policy_for() {
	(
		set_common_config
		unset DNS_PROVIDER
		CLIENT_DNS_1=""
		CLIENT_DNS_2=""
		for setting in "$@"; do
			eval "$setting"
		done
		validate_access_policy
		applyPolicyDns
		echo "allowed=$(policy_allowed_ips) dns=$(buildDnsList)"
	) 2>/dev/null
}

assert_eq "default policy routes all traffic" "allowed=0.0.0.0/0,::/0 dns=1.1.1.1,1.0.0.1" "$(policy_for)"
assert_eq "without internet routing, clients route the VPN and local networks and keep their DNS" \
	"allowed=10.66.66.0/24,fd42:42:42::/64,192.168.1.0/24,fd00:1::/64 dns=" \
	"$(policy_for ROUTE_INTERNET=n 'LOCAL_NETWORKS="192.168.1.0/24, fd00:1::/64,192.168.1.0/24"')"
assert_eq "without internet routing, a LAN resolver is kept" \
	"allowed=10.66.66.0/24,fd42:42:42::/64,192.168.1.0/24 dns=192.168.1.2" \
	"$(policy_for ROUTE_INTERNET=n LOCAL_NETWORKS=192.168.1.0/24 CLIENT_DNS_1=192.168.1.2)"
assert_eq "without internet routing, clients route to a resolver outside the local networks" \
	"allowed=10.66.66.0/24,fd42:42:42::/64,10.0.0.53/32 dns=10.0.0.53" \
	"$(policy_for ROUTE_INTERNET=n CLIENT_DNS_1=10.0.0.53)"
assert_fails "local network with host bits fails" policy_for LOCAL_NETWORKS=192.168.1.1/24
assert_fails "local network overlapping the VPN subnet fails" policy_for LOCAL_NETWORKS=10.66.0.0/16
assert_fails "IPv6 local network without IPv6 clients fails" policy_for CLIENT_IPV6=n LOCAL_NETWORKS=fd00:1::/64
assert_fails "invalid internet routing value fails" policy_for ROUTE_INTERNET=maybe

# bash 3.2 can't parse a case statement inside $( ), so this is a function.
detect_with_fake_routes() (
	set_common_config
	ip() {
		case "$*" in
		"-4 -o route show type unicast scope link")
			printf '%s\n' \
				"192.168.1.0/24 dev eth1 proto kernel scope link src 192.168.1.10" \
				"203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.10" \
				"10.66.66.0/24 dev wg0 proto kernel scope link src 10.66.66.1" \
				"172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1"
			;;
		"-6 -o route show type unicast")
			printf '%s\n' \
				"fd00:1::/64 dev eth1 proto kernel metric 256 pref medium" \
				"fd42:42:42::/64 dev wg0 proto kernel metric 256 pref medium" \
				"fd00:2::/64 via fd00:1::1 dev eth1 metric 1024 pref medium" \
				"2001:db8::/64 dev eth0 proto kernel metric 256 pref medium"
			;;
		esac
	}
	detect_private_local_networks
)
detected_networks=$(detect_with_fake_routes)
assert_eq "suggested local networks are the connected private networks" "192.168.1.0/24,172.17.0.0/16,fd00:1::/64" "$detected_networks"

# The iptables chain applies the policy in order: allowed destinations first,
# then the rejected ones.
iptables_chain_for() {
	(
		set_common_config
		for setting in "$@"; do
			eval "$setting"
		done
		iptablesPolicyRules 4 | sed -n 's/^iptables -A wireguard-wg0 //p'
	)
}
assert_eq "default policy isolates clients and blocks private ranges" \
	"-d 10.66.66.0/24 -j REJECT|-d 10.0.0.0/8 -j REJECT|-d 100.64.0.0/10 -j REJECT|-d 127.0.0.0/8 -j REJECT|-d 169.254.0.0/16 -j REJECT|-d 172.16.0.0/12 -j REJECT|-d 192.168.0.0/16 -j REJECT|-j ACCEPT" \
	"$(iptables_chain_for CLIENT_DNS_1= CLIENT_DNS_2= | paste -sd'|' -)"
assert_eq "local networks, DNS resolvers and client-to-client traffic are allowed before the blocks" \
	"-d 192.168.1.0/24 -j ACCEPT|-d 10.0.0.53/32 -p udp --dport 53 -j ACCEPT|-d 10.0.0.53/32 -p tcp --dport 53 -j ACCEPT|-d 10.66.66.0/24 -j ACCEPT|-j REJECT" \
	"$(iptables_chain_for ROUTE_INTERNET=n CLIENT_TO_CLIENT=y LOCAL_NETWORKS=192.168.1.0/24 CLIENT_DNS_1=10.0.0.53 CLIENT_DNS_2= | paste -sd'|' -)"

echo "All tests passed."
