#!/bin/bash
# shellcheck disable=SC1090,SC1091,SC2034
# SC1090/SC1091: Not following /etc/os-release or /etc/wireguard/params (sourced dynamically)
# SC2034: Variables are used indirectly through configuration helpers and CLI state

# Secure WireGuard server installer
# https://github.com/angristan/wireguard-install

readonly SCRIPT_NAME="wireguard-install"
readonly WG_DIR="${WG_DIR:-/etc/wireguard}"
readonly PARAMS_FILE="${PARAMS_FILE:-${WG_DIR}/params}"
readonly DEFAULT_SERVER_WG_NIC="wg0"
readonly DEFAULT_SERVER_WG_IPV4="10.66.66.1"
readonly DEFAULT_SERVER_WG_IPV6="fd42:42:42::1"
readonly DEFAULT_CLIENT_DNS_1="1.1.1.1"
readonly DEFAULT_CLIENT_DNS_2="1.0.0.1"
readonly DEFAULT_DNS_PROVIDER="cloudflare"
DNS_PROVIDERS=(cloudflare quad9 quad9-unfiltered google opendns adguard custom)
DNS_PROVIDER_LABELS=(
	"Cloudflare (anycast: worldwide)"
	"Quad9 (anycast: worldwide except France, blocks malicious domains)"
	"Quad9 unfiltered (anycast: worldwide except France)"
	"Google (anycast: worldwide)"
	"OpenDNS (anycast: worldwide except France and Portugal)"
	"AdGuard DNS (anycast: worldwide, blocks ads and trackers)"
	"Custom"
)
readonly DEFAULT_ALLOWED_IPS_IPV4="0.0.0.0/0"
readonly DEFAULT_ALLOWED_IPS_IPV6="::/0"
readonly FIREWALLD_ZONE="wireguard-install"
# Private, shared, loopback and link-local ranges. With internet routing,
# clients can't reach them unless they are local networks. They include
# home and cloud LANs, and cloud metadata services such as 169.254.169.254.
PROTECTED_IPV4_NETWORKS=(10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16)
PROTECTED_IPV6_NETWORKS=(::1/128 fc00::/7 fe80::/10)
readonly FIREWALLD_POLICY="wireguard-egress"
readonly MAX_INTERFACE_NAME_LENGTH=15
readonly MAX_CLIENT_NAME_LENGTH=64

# Logging configuration
# Set VERBOSE=1 to see command output, VERBOSE=0 (default) for quiet mode.
# Set LOG_FILE to customize log location, or LOG_FILE="" to disable file logging.
VERBOSE=${VERBOSE:-0}
LOG_FILE=${LOG_FILE-wireguard-install.log}
OUTPUT_FORMAT=${OUTPUT_FORMAT:-table}

if [[ -t 1 ]] || [[ ${FORCE_COLOR:-0} == "1" ]]; then
	COLOR_RESET='\033[0m'
	COLOR_RED='\033[0;31m'
	COLOR_GREEN='\033[0;32m'
	COLOR_YELLOW='\033[0;33m'
	COLOR_BLUE='\033[0;34m'
	COLOR_CYAN='\033[0;36m'
	COLOR_DIM='\033[0;90m'
	COLOR_BOLD='\033[1m'
else
	COLOR_RESET=''
	COLOR_RED=''
	COLOR_GREEN=''
	COLOR_YELLOW=''
	COLOR_BLUE=''
	COLOR_CYAN=''
	COLOR_DIM=''
	COLOR_BOLD=''
fi

_log_to_file() {
	if [[ -n $LOG_FILE ]]; then
		echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >>"$LOG_FILE"
	fi
}

log_info() {
	[[ $OUTPUT_FORMAT == "json" ]] && return
	echo -e "${COLOR_BLUE}[INFO]${COLOR_RESET} $*"
	_log_to_file "[INFO] $*"
}

log_warn() {
	[[ $OUTPUT_FORMAT == "json" ]] && return
	echo -e "${COLOR_YELLOW}[WARN]${COLOR_RESET} $*"
	_log_to_file "[WARN] $*"
}

log_error() {
	echo -e "${COLOR_RED}[ERROR]${COLOR_RESET} $*" >&2
	_log_to_file "[ERROR] $*"
	if [[ -n $LOG_FILE ]]; then
		echo -e "${COLOR_YELLOW}        Check the log file for details: ${LOG_FILE}${COLOR_RESET}" >&2
	fi
}

log_fatal() {
	echo -e "${COLOR_RED}[ERROR]${COLOR_RESET} $*" >&2
	_log_to_file "[FATAL] $*"
	if [[ -n $LOG_FILE ]]; then
		echo -e "${COLOR_YELLOW}        Check the log file for details: ${LOG_FILE}${COLOR_RESET}" >&2
		_log_to_file "Script exited with error"
	fi
	exit 1
}

log_success() {
	[[ $OUTPUT_FORMAT == "json" ]] && return
	echo -e "${COLOR_GREEN}[OK]${COLOR_RESET} $*"
	_log_to_file "[OK] $*"
}

log_debug() {
	if [[ $VERBOSE -eq 1 && $OUTPUT_FORMAT != "json" ]]; then
		echo -e "${COLOR_DIM}[DEBUG]${COLOR_RESET} $*"
	fi
	_log_to_file "[DEBUG] $*"
}

log_prompt() {
	if [[ ${NON_INTERACTIVE_INSTALL:-n} != "y" ]]; then
		echo -e "${COLOR_CYAN}$*${COLOR_RESET}"
	fi
	_log_to_file "[PROMPT] $*"
}

log_header() {
	if [[ ${NON_INTERACTIVE_INSTALL:-n} != "y" && $OUTPUT_FORMAT != "json" ]]; then
		echo ""
		echo -e "${COLOR_BOLD}${COLOR_BLUE}=== $* ===${COLOR_RESET}"
		echo ""
	fi
	_log_to_file "=== $* ==="
}

log_menu() {
	if [[ ${NON_INTERACTIVE_INSTALL:-n} != "y" && $OUTPUT_FORMAT != "json" ]]; then
		echo "$@"
	fi
}

run_cmd() {
	local desc="$1"
	shift

	if [[ $OUTPUT_FORMAT != "json" ]]; then
		echo -e "${COLOR_DIM}> $*${COLOR_RESET}"
	fi
	_log_to_file "[CMD] $*"

	# Commands get no input, so a package manager can't wait for an answer
	# nobody sees, or read the answers meant for the script's prompts.
	local ret
	if [[ $VERBOSE -eq 1 ]]; then
		if [[ -n $LOG_FILE ]]; then
			"$@" </dev/null 2>&1 | tee -a "$LOG_FILE"
			ret=${PIPESTATUS[0]}
		else
			"$@" </dev/null
			ret=$?
		fi
	else
		if [[ -n $LOG_FILE ]]; then
			"$@" </dev/null >>"$LOG_FILE" 2>&1
			ret=$?
		else
			"$@" </dev/null >/dev/null 2>&1
			ret=$?
		fi
	fi

	if [[ $ret -eq 0 ]]; then
		log_debug "$desc completed successfully"
	elif [[ ${RUN_CMD_WARN_ONLY:-0} == "1" ]]; then
		log_warn "$desc failed with exit code $ret"
	else
		log_error "$desc failed with exit code $ret"
	fi
	return "$ret"
}

run_cmd_optional() {
	local desc="$1"
	shift
	RUN_CMD_WARN_ONLY=1 run_cmd "$desc" "$@" || true
}

run_cmd_fatal() {
	local desc="$1"
	shift
	if ! run_cmd "$desc" "$@"; then
		log_fatal "$desc failed"
	fi
}

show_help() {
	cat <<-EOF
		WireGuard installer and manager

		Usage: $SCRIPT_NAME <command> [options]

		Commands:
			install       Install and configure WireGuard
			uninstall     Remove WireGuard and generated configuration
			client        Manage WireGuard clients
			server        Show server status
			interactive   Launch the interactive menu

		Global Options:
			--verbose     Show detailed command output
			--log <path>  Log file path (default: wireguard-install.log)
			--no-log      Disable file logging
			--no-color    Disable colored output
			-h, --help    Show help

		Run '$SCRIPT_NAME <command> --help' for command-specific help.
	EOF
}

show_install_help() {
	cat <<-EOF
		Install and configure WireGuard

		Usage: $SCRIPT_NAME install [options]

		Options:
			-i, --interactive       Run the interactive install wizard
			--endpoint <host>       Public IP or hostname for client configs
			--public-interface <if> Public network interface (auto-detected)
			--wg-interface <if>     WireGuard interface name (default: wg0)
			--server-ipv4 <addr>    Server WireGuard IPv4 (default: 10.66.66.1)
			--server-ipv6 <addr>    Server WireGuard IPv6 (default: fd42:42:42::1)
			--client-ipv4           Enable IPv4 client addressing (default)
			--no-client-ipv4        Disable IPv4 client addressing
			--client-ipv6           Enable IPv6 client addressing (default)
			--no-client-ipv6        Disable IPv6 client addressing
			--port <num>            WireGuard UDP port
			--port-random           Use a random port (49152-65535)
			--dns <provider>        Client DNS provider (default: cloudflare)
			                        Providers: cloudflare, quad9, quad9-unfiltered,
			                        google, opendns, adguard, custom
			--dns-primary <addr>    Custom primary DNS resolver (implies --dns custom)
			--dns-secondary <addr>  Custom secondary DNS resolver (optional)
			--route-internet        Route client internet traffic through the VPN (default)
			--no-route-internet     Only route the VPN subnet and local networks
			--client-to-client      Allow clients to reach each other
			--no-client-to-client   Isolate clients from each other (default)
			--local-network <cidr>  Allow clients to reach a network on the server's
			                        side, such as 192.168.1.0/24. Repeat for more.
			--allowed-ips <list>    AllowedIPs for generated clients
			                        (default: from the options above)
			--mtu <size>            WireGuard MTU (576-65535)
			--client <name>         Initial client name (default: client)
			--output <path>         Output path for the initial client config
			--no-client             Skip initial client creation

		Examples:
			$SCRIPT_NAME install
			$SCRIPT_NAME install --endpoint vpn.example.com --port 51820
			$SCRIPT_NAME install --dns adguard
			$SCRIPT_NAME install --dns-primary 10.0.0.53
			$SCRIPT_NAME install --no-route-internet --local-network 192.168.1.0/24
			$SCRIPT_NAME install --client-to-client
			$SCRIPT_NAME install --no-client-ipv6 --client alice --output /tmp/alice.conf
			$SCRIPT_NAME install -i
	EOF
}

show_uninstall_help() {
	cat <<-EOF
		Remove WireGuard, its configuration, and the client files it wrote to
		/root and /home.

		Usage: $SCRIPT_NAME uninstall [options]

		Options:
			-f, --force   Skip confirmation prompt
	EOF
}

show_client_help() {
	cat <<-EOF
		Manage WireGuard clients

		Usage: $SCRIPT_NAME client <subcommand> [options]

		Subcommands:
			add <name>     Add a new client
			list           List clients
			revoke <name>  Revoke a client

		Run '$SCRIPT_NAME client <subcommand> --help' for more info.
	EOF
}

show_client_add_help() {
	cat <<-EOF
		Add a new WireGuard client

		Usage: $SCRIPT_NAME client add <name> [options]

		Options:
			--ipv4 <addr>    Client WireGuard IPv4
			--ipv6 <addr>    Client WireGuard IPv6
			--output <path>  Output path for client config (default: ~/<name>.conf)

		Examples:
			$SCRIPT_NAME client add alice
			$SCRIPT_NAME client add bob --output /tmp/bob.conf
			$SCRIPT_NAME client add charlie --ipv4 10.66.66.50
	EOF
}

show_client_list_help() {
	cat <<-EOF
		List WireGuard clients with their VPN addresses and last handshake

		Usage: $SCRIPT_NAME client list [options]

		Options:
			--format <fmt>  Output format: table or json (default: table)

		Examples:
			$SCRIPT_NAME client list
			$SCRIPT_NAME client list --format json
	EOF
}

show_client_revoke_help() {
	cat <<-EOF
		Revoke a WireGuard client

		Usage: $SCRIPT_NAME client revoke <name> [options]

		Options:
			-f, --force   Skip confirmation prompt

		Examples:
			$SCRIPT_NAME client revoke alice
			$SCRIPT_NAME client revoke bob --force
	EOF
}

show_server_help() {
	cat <<-EOF
		Server management

		Usage: $SCRIPT_NAME server <subcommand> [options]

		Subcommands:
			status   Show WireGuard peer status
	EOF
}

show_server_status_help() {
	cat <<-EOF
		Show WireGuard peer status: endpoint, last handshake and transfer per client

		Usage: $SCRIPT_NAME server status [options]

		Options:
			--format <fmt>  Output format: table or json (default: table)

		Examples:
			$SCRIPT_NAME server status
			$SCRIPT_NAME server status --format json
	EOF
}

version_ge() {
	local ver1="$1"
	local ver2="$2"
	[[ "$(printf '%s\n%s' "$ver1" "$ver2" | sort -V | head -n1)" == "$ver2" ]]
}

json_escape() {
	local str="$1"
	str="${str//\\/\\\\}"
	str="${str//\"/\\\"}"
	str="${str//$'\n'/\\n}"
	str="${str//$'\r'/\\r}"
	str="${str//$'\t'/\\t}"
	printf '%s' "$str"
}

isRoot() {
	[[ $EUID -eq 0 ]]
}

isWireGuardInstalled() {
	[[ -e $PARAMS_FILE ]]
}

requireWireGuard() {
	if ! isWireGuardInstalled; then
		log_fatal "WireGuard is not installed. Run '$SCRIPT_NAME install' first."
	fi
}

requireNoWireGuard() {
	if isWireGuardInstalled; then
		log_fatal "WireGuard is already installed. Use '$SCRIPT_NAME client' to manage clients or '$SCRIPT_NAME uninstall' to remove it."
	fi
}

loadParams() {
	requireWireGuard
	source "$PARAMS_FILE"
	CLIENT_IPV4=${CLIENT_IPV4:-y}
	CLIENT_IPV6=${CLIENT_IPV6:-y}
	# An empty value means the client should omit that resolver.
	CLIENT_DNS_1=${CLIENT_DNS_1-$DEFAULT_CLIENT_DNS_1}
	CLIENT_DNS_2=${CLIENT_DNS_2-$DEFAULT_CLIENT_DNS_2}
}

checkVirt() {
	local virt=""
	if command -v virt-what &>/dev/null; then
		virt=$(virt-what)
	elif command -v systemd-detect-virt &>/dev/null; then
		virt=$(systemd-detect-virt)
	fi

	if [[ $virt == "openvz" ]]; then
		log_fatal "OpenVZ is not supported."
	fi
	if [[ $virt == "lxc" ]]; then
		log_fatal "LXC is not supported yet. WireGuard can run in LXC only when the host has the kernel module and the container is configured for it."
	fi
}

isContainer() {
	[[ -f /.dockerenv ]] || grep -qE '(docker|lxc|containerd)' /proc/1/cgroup 2>/dev/null
}

checkOS() {
	if [[ -e /etc/os-release ]]; then
		source /etc/os-release
	else
		log_fatal "Could not detect operating system: /etc/os-release is missing."
	fi

	OS="${ID}"
	case "$ID" in
	debian | raspbian)
		# Debian testing and unstable have no VERSION_ID
		if [[ -n ${VERSION_ID:-} ]] && ! version_ge "$VERSION_ID" "12"; then
			log_fatal "Your version of Debian (${VERSION_ID}) is not supported. Please use Debian 12 or later."
		fi
		OS=debian
		;;
	ubuntu)
		if ! version_ge "$VERSION_ID" "22.04"; then
			log_fatal "Your version of Ubuntu (${VERSION_ID}) is not supported. Please use Ubuntu 22.04 or later."
		fi
		;;
	fedora)
		if ! version_ge "$VERSION_ID" "44"; then
			log_fatal "Your version of Fedora (${VERSION_ID}) is not supported. Please use Fedora 44 or later."
		fi
		;;
	centos | almalinux | rocky | rhel)
		if ! version_ge "${VERSION_ID%%.*}" "8"; then
			log_fatal "Your version (${VERSION_ID}) is not supported. Please use version 8 or later."
		fi
		OS=centos
		;;
	ol)
		if ! version_ge "${VERSION_ID%%.*}" "8"; then
			log_fatal "Your version of Oracle Linux (${VERSION_ID}) is not supported. Please use version 8 or later."
		fi
		OS=oracle
		;;
	amzn)
		if [[ $PRETTY_NAME =~ ^Amazon\ Linux\ 2023 ]]; then
			OS=amzn2023
		else
			log_fatal "Your version of Amazon Linux is not supported. Please use Amazon Linux 2023."
		fi
		;;
	opensuse-tumbleweed)
		OS=opensuse
		;;
	opensuse-leap)
		OS=opensuse
		if ! version_ge "${VERSION_ID%%.*}" "16"; then
			log_fatal "Your version of openSUSE Leap (${VERSION_ID}) is not supported. Please use Leap 16 or later."
		fi
		;;
	arch)
		OS=arch
		;;
	alpine)
		OS=alpine
		if ! command -v virt-what &>/dev/null; then
			if ! (apk update && apk add virt-what) &>/dev/null; then
				log_warn "Failed to install virt-what. Continuing without virtualization check."
			fi
		fi
		;;
	*)
		if [[ -e /etc/arch-release ]]; then
			OS=arch
		elif [[ -e /etc/alpine-release ]]; then
			OS=alpine
		elif [[ -e /etc/oracle-release ]]; then
			OS=oracle
		else
			log_fatal "It looks like you aren't running this installer on a Debian, Ubuntu, Fedora, openSUSE, CentOS, Amazon Linux 2023, Oracle Linux, Arch Linux, Alpine Linux, Rocky Linux or AlmaLinux system."
		fi
		;;
	esac
}

checkArchPendingKernelUpgrade() {
	if [[ $OS != "arch" ]]; then
		return 0
	fi

	if isContainer; then
		log_info "Running in a container, skipping Arch kernel module checks."
		return 0
	fi

	local running_kernel
	running_kernel=$(uname -r)
	if [[ ! -d "/lib/modules/${running_kernel}" ]]; then
		log_fatal "Kernel modules for the running kernel (${running_kernel}) were not found. Reboot before installing WireGuard."
	fi

	if ! command -v checkupdates &>/dev/null; then
		log_warn "checkupdates is not installed, skipping Arch pending kernel upgrade check to avoid mutating pacman databases."
		log_warn "Install pacman-contrib for this preflight check, or make sure the system is fully upgraded and rebooted before installing."
		return 0
	fi

	log_info "Checking for pending kernel upgrades on Arch Linux..."
	local updates checkupdates_status pending_kernels
	updates=$(checkupdates 2>/dev/null)
	checkupdates_status=$?
	if [[ $checkupdates_status -ne 0 && $checkupdates_status -ne 2 ]]; then
		log_warn "Unable to check pending Arch updates without mutating pacman databases, skipping kernel upgrade check."
		return 0
	fi

	pending_kernels=$(grep -E '^(linux|linux-lts|linux-zen|linux-hardened)[[:space:]]' <<<"$updates" || true)
	if [[ -n $pending_kernels ]]; then
		log_warn "Linux kernel upgrade(s) are pending:"
		while read -r line; do
			log_info "  $line"
		done <<<"$pending_kernels"
		log_fatal "Upgrade and reboot before running this script so WireGuard can load against the running kernel."
	fi

	log_success "No pending kernel upgrades."
}

initialCheck() {
	log_debug "Checking root privileges..."
	if ! isRoot; then
		log_fatal "Sorry, you need to run this script as root."
	fi

	log_debug "Detecting operating system..."
	checkOS
	log_debug "Detected OS: $OS (${PRETTY_NAME:-unknown})"

	checkVirt
}

is_valid_port() {
	local port="$1"
	[[ $port =~ ^[0-9]+$ ]] && ((port >= 1 && port <= 65535))
}

validate_port() {
	if ! is_valid_port "$1"; then
		log_fatal "Invalid port: $1. Must be a number between 1 and 65535."
	fi
}

is_valid_mtu() {
	local mtu="$1"
	[[ $mtu =~ ^[0-9]+$ ]] && ((mtu >= 576 && mtu <= 65535))
}

validate_mtu() {
	if ! is_valid_mtu "$1"; then
		log_fatal "Invalid MTU: $1. Must be a number between 576 and 65535."
	fi
}

is_valid_client_name() {
	local name="$1"
	[[ $name =~ ^[a-zA-Z0-9_-]+$ ]] && [[ ${#name} -le $MAX_CLIENT_NAME_LENGTH ]]
}

validate_client_name() {
	local name="$1"
	if [[ -z $name ]]; then
		log_fatal "Client name cannot be empty."
	fi
	if ! [[ $name =~ ^[a-zA-Z0-9_-]+$ ]]; then
		log_fatal "Invalid client name: $name. Only alphanumeric characters, underscores, and hyphens are allowed."
	fi
	if [[ ${#name} -gt $MAX_CLIENT_NAME_LENGTH ]]; then
		log_fatal "Client name too long: ${#name} characters. Maximum is $MAX_CLIENT_NAME_LENGTH."
	fi
}

is_valid_interface_name() {
	local name="$1"
	[[ $name =~ ^[a-zA-Z0-9_]+$ ]] && [[ ${#name} -le $MAX_INTERFACE_NAME_LENGTH ]]
}

validate_interface_name() {
	if ! is_valid_interface_name "$1"; then
		log_fatal "Invalid interface name: $1. Use alphanumeric characters or underscores, max $MAX_INTERFACE_NAME_LENGTH characters."
	fi
}

# Public interfaces can also have dots and dashes, as in VLAN interfaces such
# as bond0.10. The WireGuard interface can't, because nftables table names
# include it.
is_valid_public_interface_name() {
	local name="$1"
	[[ $name =~ ^[a-zA-Z0-9_.-]+$ && $name != "." && $name != ".." ]] && [[ ${#name} -le $MAX_INTERFACE_NAME_LENGTH ]]
}

validate_public_interface_name() {
	if ! is_valid_public_interface_name "$1"; then
		log_fatal "Invalid public interface name: $1. Use alphanumeric characters, dots, dashes or underscores, max $MAX_INTERFACE_NAME_LENGTH characters."
	fi
}

is_valid_ipv4() {
	local ip="$1"
	local octet
	[[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
	IFS='.' read -r -a octets <<<"$ip"
	for octet in "${octets[@]}"; do
		((octet >= 0 && octet <= 255)) || return 1
	done
}

is_valid_ipv6() {
	local ip="$1"
	[[ $ip =~ ^[0-9a-fA-F:]+$ ]] && [[ $ip == *:* ]]
}

is_valid_dns() {
	local dns="$1"
	[[ -z $dns ]] && return 0
	is_valid_ipv4 "$dns" || is_valid_ipv6 "$dns"
}

# Prints the 32-bit value of an IPv4 address.
ipv4_to_int() {
	local a b c d
	IFS='.' read -r a b c d <<<"$1"
	echo $(((10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d))
}

# Prints the netmask of an IPv4 prefix length as a 32-bit value.
ipv4_prefix_mask() {
	if (($1 == 0)); then
		echo 0
	else
		echo $(((0xFFFFFFFF << (32 - $1)) & 0xFFFFFFFF))
	fi
}

# Succeeds for a network-aligned IPv4 CIDR such as 192.168.1.0/24.
is_valid_ipv4_cidr() {
	local cidr="$1" address prefix
	[[ $cidr == */* ]] || return 1
	address=${cidr%/*}
	prefix=${cidr##*/}
	is_valid_ipv4 "$address" || return 1
	[[ $prefix =~ ^(0|[1-9][0-9]?)$ ]] && ((prefix >= 1 && prefix <= 32)) || return 1
	local ip mask
	ip=$(ipv4_to_int "$address")
	mask=$(ipv4_prefix_mask "$prefix")
	(((ip & mask) == ip))
}

# Prints the eight 16-bit groups of an IPv6 address, separated by spaces.
expand_ipv6_address() {
	local address="$1" left right part
	local -a left_parts=() right_parts=() groups=()
	[[ $address == *:* && $address =~ ^[0-9a-fA-F:]+$ ]] || return 1
	if [[ $address == *::* ]]; then
		[[ ${address#*::} != *::* ]] || return 1
		left=${address%%::*}
		right=${address#*::}
		[[ -z $left ]] || IFS=':' read -r -a left_parts <<<"$left"
		[[ -z $right ]] || IFS=':' read -r -a right_parts <<<"$right"
		((${#left_parts[@]} + ${#right_parts[@]} < 8)) || return 1
	else
		IFS=':' read -r -a left_parts <<<"$address"
		((${#left_parts[@]} == 8)) || return 1
	fi
	for part in ${left_parts[@]+"${left_parts[@]}"}; do
		[[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
		groups+=("$((16#$part))")
	done
	while ((${#groups[@]} + ${#right_parts[@]} < 8)); do
		groups+=(0)
	done
	for part in ${right_parts[@]+"${right_parts[@]}"}; do
		[[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
		groups+=("$((16#$part))")
	done
	echo "${groups[*]}"
}

# Succeeds for a network-aligned IPv6 CIDR such as fd00:1::/64.
is_valid_ipv6_cidr() {
	local cidr="$1" prefix groups group remaining
	[[ $cidr == */* ]] || return 1
	prefix=${cidr##*/}
	[[ $prefix =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((prefix >= 1 && prefix <= 128)) || return 1
	groups=$(expand_ipv6_address "${cidr%/*}") || return 1
	remaining=$prefix
	for group in $groups; do
		if ((remaining >= 16)); then
			remaining=$((remaining - 16))
		elif ((remaining > 0)); then
			(((group & ((1 << (16 - remaining)) - 1)) == 0)) || return 1
			remaining=0
		else
			((group == 0)) || return 1
		fi
	done
}

# Succeeds when two CIDRs of the same family share addresses.
cidrs_overlap() {
	local first="$1" second="$2" prefix
	prefix=${first##*/}
	((${second##*/} < prefix)) && prefix=${second##*/}
	if [[ $first == *.* ]]; then
		[[ $second == *.* ]] || return 1
		local mask
		mask=$(ipv4_prefix_mask "$prefix")
		((($(ipv4_to_int "${first%/*}") & mask) == ($(ipv4_to_int "${second%/*}") & mask)))
		return
	fi
	[[ $second == *:* ]] || return 1
	local -a first_groups second_groups
	read -r -a first_groups <<<"$(expand_ipv6_address "${first%/*}")"
	read -r -a second_groups <<<"$(expand_ipv6_address "${second%/*}")"
	local i mask
	for i in 0 1 2 3 4 5 6 7; do
		((prefix <= 0)) && return 0
		if ((prefix >= 16)); then
			((first_groups[i] == second_groups[i])) || return 1
			prefix=$((prefix - 16))
		else
			mask=$(((0xFFFF << (16 - prefix)) & 0xFFFF))
			(((first_groups[i] & mask) == (second_groups[i] & mask)))
			return
		fi
	done
}

# Succeeds when the CIDR is inside a private range: RFC 1918 for IPv4, unique
# local addresses (fc00::/7) for IPv6.
is_private_network() {
	local cidr="$1" range
	if [[ $cidr == *.* ]]; then
		for range in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
			((${cidr##*/} >= ${range##*/})) && cidrs_overlap "$cidr" "$range" && return 0
		done
		return 1
	fi
	((${cidr##*/} >= 7)) && cidrs_overlap "$cidr" fc00::/7
}

# Prints the client VPN subnets of the enabled IP versions, one per line.
vpn_networks() {
	if [[ $CLIENT_IPV4 == "y" ]]; then
		echo "$(get_ipv4_network "$SERVER_WG_IPV4")/24"
	fi
	if [[ $CLIENT_IPV6 == "y" ]]; then
		echo "$(get_ipv6_network "$SERVER_WG_IPV6")/64"
	fi
}

# Prints the local networks of one IP version (4 or 6), one per line.
local_networks_for_family() {
	local family="$1" network
	[[ -n ${LOCAL_NETWORKS:-} ]] || return 0
	for network in ${LOCAL_NETWORKS//,/ }; do
		if [[ $family == "4" && $network == *.* ]] || [[ $family == "6" && $network == *:* ]]; then
			echo "$network"
		fi
	done
}

# Prints the client DNS resolvers of one IP version as host CIDRs, one per
# line. The firewall always lets clients reach them on port 53, even in a
# blocked range. Resolvers in the VPN subnet are on the server itself, and
# resolvers in a local network are already reachable, so they are skipped.
dns_hosts_for_family() {
	local family="$1" server host network covered
	for server in ${CLIENT_DNS_1:-} ${CLIENT_DNS_2:-}; do
		if [[ $family == "4" && $server == *.* ]]; then
			host="$server/32"
		elif [[ $family == "6" && $server == *:* ]]; then
			host="$server/128"
		else
			continue
		fi
		covered=n
		while read -r network; do
			[[ -n $network ]] && cidrs_overlap "$host" "$network" && covered=y
		done < <(
			vpn_networks
			local_networks_for_family "$family"
		)
		[[ $covered == "y" ]] || echo "$host"
	done
}

# Removes spaces and duplicates from LOCAL_NETWORKS, and fails on an invalid
# network.
normalize_local_networks() {
	local network normalized=""
	for network in ${LOCAL_NETWORKS//,/ }; do
		if ! is_valid_ipv4_cidr "$network" && ! is_valid_ipv6_cidr "$network"; then
			log_fatal "Invalid local network: $network. Use a network address such as 192.168.1.0/24 or fd00:1::/64."
		fi
		[[ ",$normalized," == *",$network,"* ]] || normalized="${normalized:+$normalized,}$network"
	done
	LOCAL_NETWORKS=$normalized
}

validate_access_policy() {
	case "$ROUTE_INTERNET" in
	y | n) ;;
	*) log_fatal "Invalid ROUTE_INTERNET value: $ROUTE_INTERNET. Use y or n." ;;
	esac
	case "$CLIENT_TO_CLIENT" in
	y | n) ;;
	*) log_fatal "Invalid CLIENT_TO_CLIENT value: $CLIENT_TO_CLIENT. Use y or n." ;;
	esac
	normalize_local_networks
	local network vpn_network
	for network in ${LOCAL_NETWORKS//,/ }; do
		if [[ $network == *.* && $CLIENT_IPV4 != "y" ]]; then
			log_fatal "The IPv4 local network $network needs IPv4 for clients. Use --client-ipv4 or remove it."
		fi
		if [[ $network == *:* && $CLIENT_IPV6 != "y" ]]; then
			log_fatal "The IPv6 local network $network needs IPv6 for clients. Use --client-ipv6 or remove it."
		fi
		while read -r vpn_network; do
			if [[ -n $vpn_network ]] && cidrs_overlap "$network" "$vpn_network"; then
				log_fatal "The local network $network overlaps the VPN subnet $vpn_network."
			fi
		done < <(vpn_networks)
	done
}

# Prints the private networks directly connected to the server, separated by
# commas. The interactive install suggests them for local network access.
detect_private_local_networks() {
	local route network interface detected="" vpn_network overlaps
	while read -r route; do
		[[ -n $route && " $route " != *" via "* && $route == *" dev "* ]] || continue
		network=${route%% *}
		[[ $network == */* ]] || continue
		if [[ $network == *.* ]]; then
			if [[ $CLIENT_IPV4 != "y" ]] || ! is_valid_ipv4_cidr "$network"; then
				continue
			fi
		elif [[ $CLIENT_IPV6 != "y" ]] || ! is_valid_ipv6_cidr "$network"; then
			continue
		fi
		is_private_network "$network" || continue
		interface=${route#* dev }
		interface=${interface%% *}
		[[ $interface == "$SERVER_WG_NIC" ]] && continue
		overlaps=n
		while read -r vpn_network; do
			[[ -n $vpn_network ]] && cidrs_overlap "$network" "$vpn_network" && overlaps=y
		done < <(vpn_networks)
		[[ $overlaps == "n" ]] || continue
		[[ ",$detected," == *",$network,"* ]] || detected="${detected:+$detected,}$network"
	done < <(
		ip -4 -o route show type unicast scope link 2>/dev/null
		ip -6 -o route show type unicast 2>/dev/null
	)
	echo "$detected"
}

# Prints the default AllowedIPs for the access policy. With internet routing,
# clients send all their traffic through the VPN. Without it, they only send
# traffic for the VPN subnet, the local networks and the DNS resolvers.
policy_allowed_ips() {
	local -a networks=()
	local network
	if [[ $ROUTE_INTERNET == "y" ]]; then
		[[ $CLIENT_IPV4 == "y" ]] && networks+=("$DEFAULT_ALLOWED_IPS_IPV4")
		[[ $CLIENT_IPV6 == "y" ]] && networks+=("$DEFAULT_ALLOWED_IPS_IPV6")
	else
		while read -r network; do
			[[ -n $network ]] && networks+=("$network")
		done < <(
			vpn_networks
			local_networks_for_family 4
			dns_hosts_for_family 4
			local_networks_for_family 6
			dns_hosts_for_family 6
		)
	fi
	(
		IFS=','
		echo "${networks[*]}"
	)
}

validate_configuration() {
	validate_interface_name "$SERVER_WG_NIC"
	validate_public_interface_name "$SERVER_PUB_NIC"
	validate_port "$SERVER_PORT"

	if [[ $CLIENT_IPV4 != "y" && $CLIENT_IPV6 != "y" ]]; then
		log_fatal "At least one of CLIENT_IPV4 or CLIENT_IPV6 must be enabled."
	fi

	if [[ $CLIENT_IPV4 == "y" ]] && ! is_valid_ipv4 "$SERVER_WG_IPV4"; then
		log_fatal "Invalid server WireGuard IPv4: $SERVER_WG_IPV4"
	fi
	if [[ $CLIENT_IPV6 == "y" ]] && ! is_valid_ipv6 "$SERVER_WG_IPV6"; then
		log_fatal "Invalid server WireGuard IPv6: $SERVER_WG_IPV6"
	fi
	if [[ -z $SERVER_PUB_IP ]]; then
		log_fatal "The public endpoint address is required."
	fi
	if ! is_valid_dns "$CLIENT_DNS_1"; then
		log_fatal "Invalid primary DNS resolver: $CLIENT_DNS_1"
	fi
	if ! is_valid_dns "$CLIENT_DNS_2"; then
		log_fatal "Invalid secondary DNS resolver: $CLIENT_DNS_2"
	fi
	if [[ -z $ALLOWED_IPS ]]; then
		log_fatal "AllowedIPs cannot be empty."
	fi
	validate_access_policy
	if [[ -n ${MTU:-} ]]; then
		validate_mtu "$MTU"
	fi
}

get_ipv4_network() {
	local ip="$1"
	echo "${ip%.*}.0"
}

get_ipv6_network() {
	local ip="$1"
	if [[ $ip == *"::"* ]]; then
		echo "${ip%%::*}::"
	else
		IFS=':' read -r h1 h2 h3 h4 _ <<<"$ip"
		echo "${h1}:${h2}:${h3}:${h4}::"
	fi
}

is_private_ipv4() {
	local ip="$1"
	echo "$ip" | grep -qE '^(10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[01]\.|192\.168\.)'
}

resolvePublicIPv4() {
	local public_ip=""
	if command -v curl &>/dev/null; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -4 https://api.seeip.org 2>/dev/null || true)
		[[ -z $public_ip ]] && public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -4 https://ifconfig.me 2>/dev/null || true)
		[[ -z $public_ip ]] && public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -4 https://api.ipify.org 2>/dev/null || true)
	fi
	if [[ -z $public_ip ]] && command -v dig &>/dev/null; then
		public_ip=$(dig -4 TXT +short o-o.myaddr.l.google.com @ns1.google.com | tr -d '"')
	fi
	echo "$public_ip"
}

resolvePublicIPv6() {
	local public_ip=""
	if command -v curl &>/dev/null; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -6 https://api6.seeip.org 2>/dev/null || true)
		[[ -z $public_ip ]] && public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -6 https://ifconfig.me 2>/dev/null || true)
		[[ -z $public_ip ]] && public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -6 https://api64.ipify.org 2>/dev/null || true)
	fi
	if [[ -z $public_ip ]] && command -v dig &>/dev/null; then
		public_ip=$(dig -6 TXT +short o-o.myaddr.l.google.com @ns1.google.com | tr -d '"')
	fi
	echo "$public_ip"
}

detect_server_network() {
	if ! command -v ip &>/dev/null; then
		DETECTED_IPV4=""
		DETECTED_IPV6=""
		DETECTED_NIC=""
		return
	fi

	DETECTED_IPV4=$(ip -4 addr | sed -ne 's|^.* inet \([^/]*\)/.* scope global.*$|\1|p' | head -1)
	DETECTED_IPV6=$(ip -6 addr | sed -ne 's|^.* inet6 \([^/]*\)/.* scope global.*$|\1|p' | head -1)
	DETECTED_NIC=$(ip -4 route show default | awk '/default/ {for (i=1; i<=NF; i++) if ($i == "dev") print $(i+1)}' | head -1)
	if [[ -z $DETECTED_NIC ]]; then
		DETECTED_NIC=$(ip -6 route show default | sed -ne 's/^default .* dev \([^ ]*\) .*$/\1/p' | head -1)
	fi
}

has_ipv6_connectivity() {
	local ping_cmd
	if command -v ping6 &>/dev/null; then
		ping_cmd=(ping6 -c1 -W2 ipv6.google.com)
	else
		ping_cmd=(ping -6 -c1 -W2 ipv6.google.com)
	fi
	"${ping_cmd[@]}" >/dev/null 2>&1
}

# Prints the resolvers of a DNS provider: two IPv4 addresses, then two IPv6
# addresses.
dnsProviderServers() {
	case "$1" in
	cloudflare) echo "1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001" ;;
	quad9) echo "9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9" ;;
	quad9-unfiltered) echo "9.9.9.10 149.112.112.10 2620:fe::10 2620:fe::fe:10" ;;
	google) echo "8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844" ;;
	opendns) echo "208.67.222.222 208.67.220.220 2620:119:35::35 2620:119:53::53" ;;
	adguard) echo "94.140.14.14 94.140.15.15 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff" ;;
	*) return 1 ;;
	esac
}

# Sets CLIENT_DNS_1 and CLIENT_DNS_2 from DNS_PROVIDER. Clients get the
# provider's IPv4 resolvers, or its IPv6 resolvers when they only have IPv6.
# --dns-primary and --dns-secondary without --dns mean a custom provider.
applyDnsProvider() {
	if [[ -z ${DNS_PROVIDER:-} ]]; then
		if [[ -n ${CLIENT_DNS_1:-}${CLIENT_DNS_2:-} ]]; then
			DNS_PROVIDER=custom
		else
			DNS_PROVIDER=$DEFAULT_DNS_PROVIDER
		fi
	fi

	if [[ $DNS_PROVIDER == "custom" ]]; then
		[[ -n ${CLIENT_DNS_1:-} ]] || log_fatal "--dns custom requires --dns-primary."
		CLIENT_DNS_2=${CLIENT_DNS_2:-}
		return 0
	fi
	if [[ -n ${CLIENT_DNS_1:-}${CLIENT_DNS_2:-} ]]; then
		log_fatal "--dns-primary and --dns-secondary can't be used with --dns $DNS_PROVIDER."
	fi

	local servers ipv4_1 ipv4_2 ipv6_1 ipv6_2
	servers=$(dnsProviderServers "$DNS_PROVIDER") || log_fatal "Unknown DNS provider: $DNS_PROVIDER. Valid providers: ${DNS_PROVIDERS[*]}"
	read -r ipv4_1 ipv4_2 ipv6_1 ipv6_2 <<<"$servers"
	if [[ $CLIENT_IPV4 == "y" ]]; then
		CLIENT_DNS_1=$ipv4_1
		CLIENT_DNS_2=$ipv4_2
	else
		CLIENT_DNS_1=$ipv6_1
		CLIENT_DNS_2=$ipv6_2
	fi
}

# Without internet routing, clients keep their own DNS servers, unless
# --dns or --dns-primary sets resolvers, for example a resolver on the LAN.
applyPolicyDns() {
	if [[ $ROUTE_INTERNET == "n" && -z ${DNS_PROVIDER:-} && -z ${CLIENT_DNS_1:-}${CLIENT_DNS_2:-} ]]; then
		CLIENT_DNS_1=""
		CLIENT_DNS_2=""
		return 0
	fi
	applyDnsProvider
}

set_installation_defaults() {
	detect_server_network

	SERVER_WG_NIC="${SERVER_WG_NIC:-$DEFAULT_SERVER_WG_NIC}"
	SERVER_PUB_NIC="${SERVER_PUB_NIC:-$DETECTED_NIC}"
	SERVER_WG_IPV4="${SERVER_WG_IPV4:-$DEFAULT_SERVER_WG_IPV4}"
	SERVER_WG_IPV6="${SERVER_WG_IPV6:-$DEFAULT_SERVER_WG_IPV6}"
	CLIENT_IPV4="${CLIENT_IPV4:-y}"
	CLIENT_IPV6="${CLIENT_IPV6:-y}"
	ROUTE_INTERNET="${ROUTE_INTERNET:-y}"
	CLIENT_TO_CLIENT="${CLIENT_TO_CLIENT:-n}"
	LOCAL_NETWORKS="${LOCAL_NETWORKS:-}"
	validate_access_policy
	applyPolicyDns
	CLIENT_NAME="${CLIENT_NAME:-client}"
	NEW_CLIENT="${NEW_CLIENT:-y}"

	if [[ -z ${SERVER_PUB_IP:-} ]]; then
		if [[ -n $DETECTED_IPV4 ]]; then
			if is_private_ipv4 "$DETECTED_IPV4"; then
				SERVER_PUB_IP=$(resolvePublicIPv4)
			else
				SERVER_PUB_IP="$DETECTED_IPV4"
			fi
		elif [[ -n $DETECTED_IPV6 ]]; then
			SERVER_PUB_IP="$DETECTED_IPV6"
		fi
	fi

	if [[ -z ${SERVER_PORT:-} || ${SERVER_PORT:-} == "random" ]]; then
		SERVER_PORT=$(shuf -i 49152-65535 -n1)
		log_info "Random port: $SERVER_PORT"
	fi

	if [[ -z ${ALLOWED_IPS:-} ]]; then
		ALLOWED_IPS=$(policy_allowed_ips)
	fi
}

# Reads an answer to a prompt. When the input ends, for example because the
# SSH session closed, read fails at once, and the prompt loops would retry
# forever at 100% CPU. Stop the script instead.
read_input() {
	read -r "$@" || log_fatal "No more input to read. Run the script again in an interactive terminal, or use the install options."
}

# Asks a yes/no question and stores y or n in the variable named by $3. A
# value already set, for example by an install option, skips the question.
prompt_yes_no() {
	local prompt="$1" default="$2" answer="${!3:-}"
	until [[ $answer =~ ^[yn]$ ]]; do
		read_input -rp "$prompt [y/n]: " -e -i "$default" answer
	done
	printf -v "$3" '%s' "$answer"
}

installQuestions() {
	log_header "WireGuard Installer"
	log_prompt "The git repository is available at: https://github.com/angristan/wireguard-install"
	log_prompt "I need to ask you a few questions before starting the setup."
	log_prompt "You can leave the default options and just press enter if you are okay with them."

	detect_server_network

	log_menu ""
	log_prompt "Detected network settings:"
	[[ -n $DETECTED_IPV4 ]] && log_menu "   IPv4: $DETECTED_IPV4"
	[[ -n $DETECTED_IPV6 ]] && log_menu "   IPv6: $DETECTED_IPV6"
	[[ -n $DETECTED_NIC ]] && log_menu "   Public interface: $DETECTED_NIC"

	local default_endpoint="$DETECTED_IPV4"
	if [[ -n $DETECTED_IPV4 ]] && is_private_ipv4 "$DETECTED_IPV4"; then
		default_endpoint=$(resolvePublicIPv4)
	fi
	if [[ -z $default_endpoint && -n $DETECTED_IPV6 ]]; then
		default_endpoint="$DETECTED_IPV6"
	fi

	while true; do
		read_input -rp "IPv4 or IPv6 public address or hostname: " -e -i "${SERVER_PUB_IP:-$default_endpoint}" SERVER_PUB_IP
		if [[ -n $SERVER_PUB_IP ]]; then
			break
		fi
	done

	while true; do
		read_input -rp "Public interface: " -e -i "${SERVER_PUB_NIC:-$DETECTED_NIC}" SERVER_PUB_NIC
		if is_valid_public_interface_name "$SERVER_PUB_NIC"; then
			break
		fi
	done

	while true; do
		read_input -rp "WireGuard interface name: " -e -i "${SERVER_WG_NIC:-$DEFAULT_SERVER_WG_NIC}" SERVER_WG_NIC
		if is_valid_interface_name "$SERVER_WG_NIC"; then
			break
		fi
	done

	log_menu ""
	log_prompt "What IP versions should VPN clients use?"
	log_menu "   1) IPv4 only"
	log_menu "   2) IPv6 only"
	log_menu "   3) Dual-stack (IPv4 + IPv6)"
	local client_ip_default=1
	if has_ipv6_connectivity; then
		client_ip_default=3
	fi
	local client_ip_choice
	until [[ $client_ip_choice =~ ^[1-3]$ ]]; do
		read_input -rp "Client IP versions [1-3]: " -e -i "$client_ip_default" client_ip_choice
	done
	case "$client_ip_choice" in
	1)
		CLIENT_IPV4=y
		CLIENT_IPV6=n
		;;
	2)
		CLIENT_IPV4=n
		CLIENT_IPV6=y
		;;
	3)
		CLIENT_IPV4=y
		CLIENT_IPV6=y
		;;
	esac

	if [[ $CLIENT_IPV4 == "y" ]]; then
		while true; do
			read_input -rp "Server WireGuard IPv4: " -e -i "${SERVER_WG_IPV4:-$DEFAULT_SERVER_WG_IPV4}" SERVER_WG_IPV4
			if is_valid_ipv4 "$SERVER_WG_IPV4"; then
				break
			fi
		done
	else
		SERVER_WG_IPV4="$DEFAULT_SERVER_WG_IPV4"
	fi

	if [[ $CLIENT_IPV6 == "y" ]]; then
		while true; do
			read_input -rp "Server WireGuard IPv6: " -e -i "${SERVER_WG_IPV6:-$DEFAULT_SERVER_WG_IPV6}" SERVER_WG_IPV6
			if is_valid_ipv6 "$SERVER_WG_IPV6"; then
				break
			fi
		done
	else
		SERVER_WG_IPV6="$DEFAULT_SERVER_WG_IPV6"
	fi

	local random_port
	random_port=$(shuf -i 49152-65535 -n1)
	local port_default="${SERVER_PORT:-$random_port}"
	[[ $port_default == "random" ]] && port_default="$random_port"
	while true; do
		read_input -rp "Server WireGuard port [1-65535]: " -e -i "$port_default" SERVER_PORT
		if is_valid_port "$SERVER_PORT"; then
			break
		fi
	done

	log_menu ""
	log_prompt "Which networks should clients be able to reach through the VPN?"
	prompt_yes_no "Route client internet traffic through the VPN?" y ROUTE_INTERNET
	prompt_yes_no "Allow clients to reach each other?" n CLIENT_TO_CLIENT
	local local_network_access=""
	[[ -n ${LOCAL_NETWORKS:-} ]] && local_network_access=y
	prompt_yes_no "Allow clients to reach networks on the server's side, such as a home LAN?" n local_network_access
	if [[ $local_network_access == "y" ]]; then
		log_prompt "Enter the networks as comma-separated CIDRs. The suggestion lists the private"
		log_prompt "networks connected to this server. Remove the ones clients shouldn't reach."
		local suggested_networks
		suggested_networks=$(detect_private_local_networks)
		while true; do
			read_input -rp "Local networks: " -e -i "${LOCAL_NETWORKS:-$suggested_networks}" LOCAL_NETWORKS
			# validate_access_policy prints the problem and fails in the subshell.
			if [[ -n $LOCAL_NETWORKS ]] && (validate_access_policy); then
				break
			fi
		done
	else
		LOCAL_NETWORKS=""
	fi
	validate_access_policy

	if [[ $ROUTE_INTERNET == "y" ]]; then
		# --dns and --dns-primary preselect an answer, like the other options
		local i dns_choice default_dns_choice=1 default_dns_provider
		if [[ -n ${DNS_PROVIDER:-} ]]; then
			default_dns_provider=$DNS_PROVIDER
		elif [[ -n ${CLIENT_DNS_1:-}${CLIENT_DNS_2:-} ]]; then
			default_dns_provider=custom
		else
			default_dns_provider=$DEFAULT_DNS_PROVIDER
		fi
		log_menu ""
		log_prompt "Which DNS resolvers should the clients use?"
		for i in "${!DNS_PROVIDERS[@]}"; do
			log_menu "   $((i + 1))) ${DNS_PROVIDER_LABELS[$i]}"
			[[ ${DNS_PROVIDERS[$i]} == "$default_dns_provider" ]] && default_dns_choice=$((i + 1))
		done
		until [[ $dns_choice =~ ^[0-9]+$ ]] && ((dns_choice >= 1 && dns_choice <= ${#DNS_PROVIDERS[@]})); do
			read_input -rp "DNS [1-${#DNS_PROVIDERS[@]}]: " -e -i "$default_dns_choice" dns_choice
		done
		DNS_PROVIDER=${DNS_PROVIDERS[$((dns_choice - 1))]}
		if [[ $DNS_PROVIDER == "custom" ]]; then
			while true; do
				read_input -rp "Primary DNS resolver: " -e -i "${CLIENT_DNS_1:-}" CLIENT_DNS_1
				if is_valid_dns "$CLIENT_DNS_1" && [[ -n $CLIENT_DNS_1 ]]; then
					break
				fi
			done
			while true; do
				read_input -rp "Secondary DNS resolver (optional): " -e -i "${CLIENT_DNS_2:-}" CLIENT_DNS_2
				if is_valid_dns "$CLIENT_DNS_2"; then
					break
				fi
			done
		else
			CLIENT_DNS_1=""
			CLIENT_DNS_2=""
		fi
		applyDnsProvider
	else
		# Clients keep their own DNS servers, unless --dns or --dns-primary
		# sets resolvers.
		applyPolicyDns
	fi

	local default_allowed_ips
	default_allowed_ips=$(policy_allowed_ips)
	while true; do
		log_menu ""
		log_prompt "WireGuard uses AllowedIPs to determine what clients send through the VPN."
		log_prompt "The default follows the answers above. The server firewall applies them either way."
		read_input -rp "Allowed IPs list for generated clients: " -e -i "${ALLOWED_IPS:-$default_allowed_ips}" ALLOWED_IPS
		if [[ -n $ALLOWED_IPS ]]; then
			break
		fi
	done

	log_menu ""
	log_prompt "Do you want to customize the WireGuard MTU?"
	log_menu "   1) Default"
	log_menu "   2) Custom"
	local mtu_choice
	until [[ $mtu_choice =~ ^[1-2]$ ]]; do
		read_input -rp "MTU choice [1-2]: " -e -i 1 mtu_choice
	done
	if [[ $mtu_choice == "2" ]]; then
		while true; do
			read_input -rp "MTU [576-65535]: " -e -i "${MTU:-1420}" MTU
			if is_valid_mtu "$MTU"; then
				break
			fi
		done
	fi

	log_menu ""
	log_prompt "Okay, that was all I needed. We are ready to set up your WireGuard server now."
	log_prompt "You will be able to generate a client at the end of the installation."
	if [[ ${APPROVE_INSTALL:-n} =~ n ]]; then
		read_input -n1 -r -p "Press any key to continue..."
	fi
}

writeParams() {
	run_cmd_fatal "Creating WireGuard directory" mkdir -p "$WG_DIR"
	chmod 700 "$WG_DIR"
	{
		for param in \
			SERVER_PUB_IP \
			SERVER_PUB_NIC \
			SERVER_WG_NIC \
			SERVER_WG_IPV4 \
			SERVER_WG_IPV6 \
			SERVER_PORT \
			SERVER_PRIV_KEY \
			SERVER_PUB_KEY \
			CLIENT_IPV4 \
			CLIENT_IPV6 \
			CLIENT_DNS_1 \
			CLIENT_DNS_2 \
			ALLOWED_IPS \
			ROUTE_INTERNET \
			CLIENT_TO_CLIENT \
			LOCAL_NETWORKS \
			MTU \
			FIREWALL_BACKEND \
			FIREWALLD_PORT_ZONE; do
			printf '%s=%q\n' "$param" "${!param:-}"
		done
	} >"$PARAMS_FILE"
	chmod 600 "$PARAMS_FILE"
}

getFirewallBackend() {
	case "${FIREWALL_BACKEND_OVERRIDE:-}" in
	firewalld)
		command -v firewall-cmd &>/dev/null || {
			echo "firewalld backend was requested but firewall-cmd is not available." >&2
			return 1
		}
		echo "firewalld"
		return 0
		;;
	nftables)
		command -v nft &>/dev/null || {
			echo "nftables backend was requested but nft is not available." >&2
			return 1
		}
		echo "nftables"
		return 0
		;;
	iptables)
		command -v iptables &>/dev/null || {
			echo "iptables backend was requested but iptables is not available." >&2
			return 1
		}
		echo "iptables"
		return 0
		;;
	"") ;;
	*)
		echo "Invalid firewall backend override: ${FIREWALL_BACKEND_OVERRIDE}. Use firewalld, nftables, or iptables." >&2
		return 1
		;;
	esac

	if command -v firewall-cmd &>/dev/null && command -v systemctl &>/dev/null && systemctl is-active --quiet firewalld >/dev/null 2>&1; then
		echo "firewalld"
	elif command -v nft &>/dev/null && command -v systemctl &>/dev/null && systemctl is-active --quiet nftables >/dev/null 2>&1; then
		echo "nftables"
	else
		echo "iptables"
	fi
}

# Prints a command that adds an iptables rule only when it is missing. Rules
# can already exist at boot, when a tool such as netfilter-persistent
# restores saved rules before WireGuard starts.
# Usage: iptablesRule <command> <-I|-A> <chain> <rule...>
iptablesRule() {
	local cmd="$1" action="$2"
	shift 2
	echo "$cmd -C $* 2>/dev/null || $cmd $action $*"
}

# Prints the VPN subnet of one IP version (4 or 6).
vpn_network_for_family() {
	if [[ $1 == "4" ]]; then
		echo "$(get_ipv4_network "$SERVER_WG_IPV4")/24"
	else
		echo "$(get_ipv6_network "$SERVER_WG_IPV6")/64"
	fi
}

# Prints the protected ranges of one IP version, one per line.
protected_networks_for_family() {
	if [[ $1 == "4" ]]; then
		printf '%s\n' "${PROTECTED_IPV4_NETWORKS[@]}"
	else
		printf '%s\n' "${PROTECTED_IPV6_NETWORKS[@]}"
	fi
}

# The iptables chain that applies the access policy to traffic from clients.
iptablesPolicyChain() {
	echo "wireguard-${SERVER_WG_NIC}"
}

# Prints the iptables commands of the access policy for one IP version.
# Traffic from clients goes through a dedicated chain, which the script
# rebuilds, so running it again doesn't add rules twice.
iptablesPolicyRules() {
	local family="$1" cmd=iptables chain vpn_network network
	[[ $family == "6" ]] && cmd=ip6tables
	chain=$(iptablesPolicyChain)
	vpn_network=$(vpn_network_for_family "$family")

	echo "$cmd -N $chain 2>/dev/null || true"
	echo "$cmd -F $chain"
	while read -r network; do
		[[ -n $network ]] && echo "$cmd -A $chain -d $network -j ACCEPT"
	done < <(local_networks_for_family "$family")
	while read -r network; do
		if [[ -n $network ]]; then
			echo "$cmd -A $chain -d $network -p udp --dport 53 -j ACCEPT"
			echo "$cmd -A $chain -d $network -p tcp --dport 53 -j ACCEPT"
		fi
	done < <(dns_hosts_for_family "$family")
	if [[ $CLIENT_TO_CLIENT == "y" ]]; then
		echo "$cmd -A $chain -d $vpn_network -j ACCEPT"
	else
		echo "$cmd -A $chain -d $vpn_network -j REJECT"
	fi
	if [[ $ROUTE_INTERNET == "y" ]]; then
		while read -r network; do
			echo "$cmd -A $chain -d $network -j REJECT"
		done < <(protected_networks_for_family "$family")
		echo "$cmd -A $chain -j ACCEPT"
	else
		echo "$cmd -A $chain -j REJECT"
	fi
	iptablesRule "$cmd" -I FORWARD -i "$SERVER_WG_NIC" -j "$chain"
	# Inserted last, so replies are accepted before the policy chain.
	iptablesRule "$cmd" -I FORWARD -o "$SERVER_WG_NIC" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
	if [[ $ROUTE_INTERNET == "y" ]]; then
		iptablesRule "$cmd -t nat" -A POSTROUTING -s "$vpn_network" -o "$SERVER_PUB_NIC" -j MASQUERADE
	fi
	while read -r network; do
		[[ -n $network ]] && iptablesRule "$cmd -t nat" -A POSTROUTING -s "$vpn_network" -d "$network" -j MASQUERADE
	done < <(
		local_networks_for_family "$family"
		dns_hosts_for_family "$family"
	)
}

iptablesPolicyRemoveRules() {
	local family="$1" cmd=iptables chain vpn_network network
	[[ $family == "6" ]] && cmd=ip6tables
	chain=$(iptablesPolicyChain)
	vpn_network=$(vpn_network_for_family "$family")

	echo "$cmd -D FORWARD -i ${SERVER_WG_NIC} -j $chain 2>/dev/null || true"
	echo "$cmd -D FORWARD -o ${SERVER_WG_NIC} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true"
	echo "$cmd -F $chain 2>/dev/null || true"
	echo "$cmd -X $chain 2>/dev/null || true"
	if [[ $ROUTE_INTERNET == "y" ]]; then
		echo "$cmd -t nat -D POSTROUTING -s $vpn_network -o ${SERVER_PUB_NIC} -j MASQUERADE 2>/dev/null || true"
	fi
	while read -r network; do
		[[ -n $network ]] && echo "$cmd -t nat -D POSTROUTING -s $vpn_network -d $network -j MASQUERADE 2>/dev/null || true"
	done < <(
		local_networks_for_family "$family"
		dns_hosts_for_family "$family"
	)
}

# Prints the nft commands of the access policy for one IP version. The final
# accept or reject comes after both versions.
nftablesPolicyRules() {
	local family="$1" table="$2" match=ip vpn_network network protected
	[[ $family == "6" ]] && match=ip6
	vpn_network=$(vpn_network_for_family "$family")
	local rule="nft add rule inet ${table} forward iifname \"${SERVER_WG_NIC}\" ${match} daddr"

	while read -r network; do
		[[ -n $network ]] && echo "$rule $network accept"
	done < <(local_networks_for_family "$family")
	while read -r network; do
		[[ -n $network ]] && echo "nft 'add rule inet ${table} forward iifname \"${SERVER_WG_NIC}\" ${match} daddr $network meta l4proto { tcp, udp } th dport 53 accept'"
	done < <(dns_hosts_for_family "$family")
	if [[ $CLIENT_TO_CLIENT == "y" ]]; then
		echo "$rule $vpn_network accept"
	else
		echo "$rule $vpn_network reject"
	fi
	if [[ $ROUTE_INTERNET == "y" ]]; then
		protected=""
		while read -r network; do
			protected="${protected:+$protected, }$network"
		done < <(protected_networks_for_family "$family")
		echo "nft 'add rule inet ${table} forward iifname \"${SERVER_WG_NIC}\" ${match} daddr { ${protected} } reject'"
	fi
}

nftablesNatRules() {
	local family="$1" table="$2" match=ip vpn_network network
	[[ $family == "6" ]] && match=ip6
	vpn_network=$(vpn_network_for_family "$family")
	echo "nft add table ${match} ${table}"
	echo "nft 'add chain ${match} ${table} postrouting { type nat hook postrouting priority 100; policy accept; }'"
	if [[ $ROUTE_INTERNET == "y" ]]; then
		echo "nft add rule ${match} ${table} postrouting ${match} saddr ${vpn_network} oifname \"${SERVER_PUB_NIC}\" masquerade"
	fi
	while read -r network; do
		[[ -n $network ]] && echo "nft add rule ${match} ${table} postrouting ${match} saddr ${vpn_network} ${match} daddr ${network} masquerade"
	done < <(
		local_networks_for_family "$family"
		dns_hosts_for_family "$family"
	)
}

createFirewallScripts() {
	local add_rules="${WG_DIR}/add-${SERVER_WG_NIC}-rules.sh"
	local rm_rules="${WG_DIR}/rm-${SERVER_WG_NIC}-rules.sh"
	local ipv4_network ipv6_network table_name nat_table_name

	ipv4_network=$(get_ipv4_network "$SERVER_WG_IPV4")
	ipv6_network=$(get_ipv6_network "$SERVER_WG_IPV6")
	table_name="wireguard_${SERVER_WG_NIC}"
	nat_table_name="${table_name}_nat"

	FIREWALL_BACKEND=$(getFirewallBackend) || log_fatal "Unable to determine firewall backend."
	log_info "Configuring firewall rules with $FIREWALL_BACKEND."

	case "$FIREWALL_BACKEND" in
	firewalld)
		# firewalld keeps the rules in its permanent configuration, so they
		# survive "firewall-cmd --reload". configureFirewalld adds them.
		local script
		for script in "$add_rules" "$rm_rules"; do
			printf '%s\n' '#!/bin/sh' "# firewalld keeps the WireGuard rules in its permanent configuration (zone ${FIREWALLD_ZONE})." >"$script"
		done
		;;
	nftables)
		{
			echo "#!/bin/sh"
			echo "set -e"
			echo "nft delete table inet ${table_name} 2>/dev/null || true"
			echo "nft delete table ip ${nat_table_name} 2>/dev/null || true"
			echo "nft delete table ip6 ${nat_table_name} 2>/dev/null || true"
			echo "nft add table inet ${table_name}"
			echo "nft 'add chain inet ${table_name} input { type filter hook input priority 0; policy accept; }'"
			echo "nft 'add chain inet ${table_name} forward { type filter hook forward priority 0; policy accept; }'"
			echo "nft add rule inet ${table_name} input iifname \"${SERVER_PUB_NIC}\" udp dport ${SERVER_PORT} accept"
			if [[ $CLIENT_IPV4 == "y" ]]; then
				nftablesPolicyRules 4 "$table_name"
			fi
			if [[ $CLIENT_IPV6 == "y" ]]; then
				nftablesPolicyRules 6 "$table_name"
			fi
			if [[ $ROUTE_INTERNET == "y" ]]; then
				echo "nft add rule inet ${table_name} forward iifname \"${SERVER_WG_NIC}\" accept"
			else
				echo "nft add rule inet ${table_name} forward iifname \"${SERVER_WG_NIC}\" reject"
			fi
			echo "nft add rule inet ${table_name} forward oifname \"${SERVER_WG_NIC}\" ct state established,related accept"
			if [[ $CLIENT_IPV4 == "y" ]]; then
				nftablesNatRules 4 "$nat_table_name"
			fi
			if [[ $CLIENT_IPV6 == "y" ]]; then
				nftablesNatRules 6 "$nat_table_name"
			fi
		} >"$add_rules"
		cat >"$rm_rules" <<-EOF
			#!/bin/sh
			nft delete table inet ${table_name} 2>/dev/null || true
			nft delete table ip ${nat_table_name} 2>/dev/null || true
			nft delete table ip6 ${nat_table_name} 2>/dev/null || true
		EOF
		;;
	iptables)
		{
			echo "#!/bin/sh"
			echo "set -e"
			iptablesRule iptables -I INPUT -i "$SERVER_PUB_NIC" -p udp --dport "$SERVER_PORT" -j ACCEPT
			if [[ $CLIENT_IPV4 == "y" ]]; then
				iptablesPolicyRules 4
			fi
			if [[ $CLIENT_IPV6 == "y" ]]; then
				iptablesPolicyRules 6
			fi
		} >"$add_rules"
		{
			echo "#!/bin/sh"
			echo "iptables -D INPUT -i ${SERVER_PUB_NIC} -p udp --dport ${SERVER_PORT} -j ACCEPT 2>/dev/null || true"
			if [[ $CLIENT_IPV4 == "y" ]]; then
				iptablesPolicyRemoveRules 4
			fi
			if [[ $CLIENT_IPV6 == "y" ]]; then
				iptablesPolicyRemoveRules 6
			fi
		} >"$rm_rules"
		;;
	esac

	chmod +x "$add_rules" "$rm_rules"
}

# Adds the WireGuard rules to the permanent firewalld configuration. A
# dedicated zone holds the WireGuard interface, and a policy applies to the
# traffic that clients send through the server.
configureFirewalld() {
	local ipv4_network ipv6_network
	ipv4_network=$(get_ipv4_network "$SERVER_WG_IPV4")
	ipv6_network=$(get_ipv6_network "$SERVER_WG_IPV6")

	# Open the port in the zone of the public interface. Interfaces without a
	# zone of their own use the default zone.
	FIREWALLD_PORT_ZONE=$(firewall-cmd --get-zone-of-interface="$SERVER_PUB_NIC" 2>/dev/null || true)
	if [[ -z $FIREWALLD_PORT_ZONE || $FIREWALLD_PORT_ZONE == "no zone" ]]; then
		FIREWALLD_PORT_ZONE=$(firewall-cmd --get-default-zone)
	fi

	# Remove what a previous install left behind.
	removeFirewalldConfig
	run_cmd_fatal "Opening port ${SERVER_PORT}/udp in firewalld zone ${FIREWALLD_PORT_ZONE}" firewall-cmd --permanent --zone="$FIREWALLD_PORT_ZONE" --add-port="${SERVER_PORT}/udp"
	run_cmd_fatal "Creating firewalld zone ${FIREWALLD_ZONE}" firewall-cmd --permanent --new-zone="$FIREWALLD_ZONE"
	run_cmd_fatal "Adding ${SERVER_WG_NIC} to firewalld zone ${FIREWALLD_ZONE}" firewall-cmd --permanent --zone="$FIREWALLD_ZONE" --add-interface="$SERVER_WG_NIC"
	run_cmd_fatal "Creating firewalld policy ${FIREWALLD_POLICY}" firewall-cmd --permanent --new-policy="$FIREWALLD_POLICY"
	run_cmd_fatal "Setting firewalld policy ingress zone" firewall-cmd --permanent --policy="$FIREWALLD_POLICY" --add-ingress-zone="$FIREWALLD_ZONE"
	run_cmd_fatal "Setting firewalld policy egress zones" firewall-cmd --permanent --policy="$FIREWALLD_POLICY" --add-egress-zone=ANY
	# Traffic the rules below don't accept is rejected.
	run_cmd_fatal "Setting firewalld policy target" firewall-cmd --permanent --policy="$FIREWALLD_POLICY" --set-target=REJECT
	# Clients can reach the server itself.
	if [[ $CLIENT_IPV4 == "y" ]]; then
		run_cmd_fatal "Allowing IPv4 clients to reach the server" firewall-cmd --permanent --zone="$FIREWALLD_ZONE" --add-rich-rule="rule family=ipv4 source address=${ipv4_network}/24 accept"
		firewalldPolicyRules 4
	fi
	if [[ $CLIENT_IPV6 == "y" ]]; then
		run_cmd_fatal "Allowing IPv6 clients to reach the server" firewall-cmd --permanent --zone="$FIREWALLD_ZONE" --add-rich-rule="rule family=ipv6 source address=${ipv6_network}/64 accept"
		firewalldPolicyRules 6
	fi
	run_cmd_fatal "Reloading firewalld" firewall-cmd --reload
}

# Adds the access policy rules of one IP version to the firewalld policy.
# Rules with a lower priority apply first.
firewalldPolicyRules() {
	local family="$1" name=ipv4 vpn_network network
	[[ $family == "6" ]] && name=ipv6
	vpn_network=$(vpn_network_for_family "$family")
	local policy=(firewall-cmd --permanent --policy="$FIREWALLD_POLICY")

	while read -r network; do
		[[ -n $network ]] || continue
		run_cmd_fatal "Allowing local network $network" "${policy[@]}" --add-rich-rule="rule priority=-300 family=$name destination address=$network accept"
		if [[ $ROUTE_INTERNET != "y" ]]; then
			run_cmd_fatal "Adding NAT for local network $network" "${policy[@]}" --add-rich-rule="rule family=$name source address=$vpn_network destination address=$network masquerade"
		fi
	done < <(local_networks_for_family "$family")
	while read -r network; do
		[[ -n $network ]] || continue
		run_cmd_fatal "Allowing DNS resolver $network" "${policy[@]}" --add-rich-rule="rule priority=-300 family=$name destination address=$network port port=53 protocol=udp accept"
		run_cmd_fatal "Allowing DNS resolver $network over TCP" "${policy[@]}" --add-rich-rule="rule priority=-300 family=$name destination address=$network port port=53 protocol=tcp accept"
		if [[ $ROUTE_INTERNET != "y" ]]; then
			run_cmd_fatal "Adding NAT for DNS resolver $network" "${policy[@]}" --add-rich-rule="rule family=$name source address=$vpn_network destination address=$network masquerade"
		fi
	done < <(dns_hosts_for_family "$family")
	if [[ $CLIENT_TO_CLIENT == "y" ]]; then
		run_cmd_fatal "Allowing traffic between $name clients" "${policy[@]}" --add-rich-rule="rule priority=-300 family=$name destination address=$vpn_network accept"
	else
		run_cmd_fatal "Blocking traffic between $name clients" "${policy[@]}" --add-rich-rule="rule priority=-250 family=$name destination address=$vpn_network reject"
	fi
	if [[ $ROUTE_INTERNET == "y" ]]; then
		while read -r network; do
			run_cmd_fatal "Blocking $network" "${policy[@]}" --add-rich-rule="rule priority=-200 family=$name destination address=$network reject"
		done < <(protected_networks_for_family "$family")
		run_cmd_fatal "Allowing $name internet access" "${policy[@]}" --add-rich-rule="rule priority=-100 family=$name accept"
		# Traffic between clients isn't masqueraded, so clients see each
		# other's VPN addresses.
		run_cmd_fatal "Adding $name NAT" "${policy[@]}" --add-rich-rule="rule family=$name source address=$vpn_network destination not address=$vpn_network masquerade"
	fi
}

# Removes the permanent firewalld configuration that configureFirewalld adds.
# Installs from before it used runtime rules, which their PostDown script
# removes.
removeFirewalldConfig() {
	if [[ -n ${FIREWALLD_PORT_ZONE:-} ]]; then
		firewall-cmd --permanent --zone="$FIREWALLD_PORT_ZONE" --remove-port="${SERVER_PORT}/udp" &>/dev/null || true
	fi
	if firewall-cmd --permanent --get-policies 2>/dev/null | tr ' ' '\n' | grep -Fqx "$FIREWALLD_POLICY"; then
		run_cmd "Removing firewalld policy ${FIREWALLD_POLICY}" firewall-cmd --permanent --delete-policy="$FIREWALLD_POLICY"
	fi
	if firewall-cmd --permanent --get-zones 2>/dev/null | tr ' ' '\n' | grep -Fqx "$FIREWALLD_ZONE"; then
		run_cmd "Removing firewalld zone ${FIREWALLD_ZONE}" firewall-cmd --permanent --delete-zone="$FIREWALLD_ZONE"
	fi
}

installCurlCommand() {
	if command -v curl &>/dev/null; then
		return 0
	fi

	case "$OS" in
	ubuntu | debian)
		run_cmd_fatal "Installing curl" apt-get install -y curl ca-certificates
		;;
	fedora | centos | oracle | amzn2023)
		local package_manager
		if command -v dnf &>/dev/null; then
			package_manager=dnf
		elif command -v yum &>/dev/null; then
			package_manager=yum
		else
			log_fatal "Could not install curl: neither dnf nor yum was found."
		fi

		if ! RUN_CMD_WARN_ONLY=1 run_cmd "Installing curl-minimal" "$package_manager" install -y curl-minimal; then
			run_cmd_fatal "Installing curl" "$package_manager" install -y curl
		fi
		;;
	opensuse)
		run_cmd_fatal "Installing curl" zypper install -y curl ca-certificates
		;;
	arch)
		if ! run_cmd "Installing curl" pacman --needed --noconfirm -S curl; then
			log_fatal "Arch curl installation failed. Update the system manually with 'pacman -Syu', reboot if the kernel changes, then run this script again."
		fi
		;;
	alpine)
		run_cmd_fatal "Installing curl" apk add curl ca-certificates
		;;
	esac

	if ! command -v curl &>/dev/null; then
		log_fatal "curl installation failed. The 'curl' command was not found."
	fi
}

# Ubuntu 26.04 and Debian testing ship an AppArmor profile for wg-quick that only
# lets PostUp and PostDown run a few commands, such as ip and iptables. Allow
# the firewall rule scripts this installer writes.
readonly APPARMOR_WG_QUICK_LOCAL=/etc/apparmor.d/local/wg-quick
readonly APPARMOR_WG_QUICK_RULE="${WG_DIR}/*-rules.sh Ux,"

reloadWgQuickAppArmorProfile() {
	if isContainer || ! command -v apparmor_parser &>/dev/null || [[ ! -d /sys/kernel/security/apparmor ]]; then
		return 0
	fi
	run_cmd "Reloading the wg-quick AppArmor profile" apparmor_parser -r /etc/apparmor.d/wg-quick
}

configureWgQuickAppArmor() {
	if [[ ! -f /etc/apparmor.d/wg-quick ]]; then
		return 0
	fi
	log_info "Allowing wg-quick to run the firewall rule scripts in AppArmor..."
	run_cmd_fatal "Creating AppArmor local directory" mkdir -p /etc/apparmor.d/local
	if ! grep -Fqx "$APPARMOR_WG_QUICK_RULE" "$APPARMOR_WG_QUICK_LOCAL" 2>/dev/null; then
		echo "$APPARMOR_WG_QUICK_RULE" >>"$APPARMOR_WG_QUICK_LOCAL"
	fi
	reloadWgQuickAppArmorProfile
}

removeWgQuickAppArmor() {
	if [[ ! -f $APPARMOR_WG_QUICK_LOCAL ]] || ! grep -Fqx "$APPARMOR_WG_QUICK_RULE" "$APPARMOR_WG_QUICK_LOCAL"; then
		return 0
	fi
	local remaining
	remaining=$(grep -Fvx "$APPARMOR_WG_QUICK_RULE" "$APPARMOR_WG_QUICK_LOCAL" || true)
	if [[ -n $remaining ]]; then
		echo "$remaining" >"$APPARMOR_WG_QUICK_LOCAL"
	else
		run_cmd "Removing AppArmor override" rm -f "$APPARMOR_WG_QUICK_LOCAL"
	fi
	if [[ -f /etc/apparmor.d/wg-quick ]]; then
		reloadWgQuickAppArmorProfile
	fi
}

# With IPv6 forwarding on, Linux ignores Router Advertisements unless accept_ra
# is 2. A server whose kernel learned its IPv6 default route from a Router
# Advertisement (SLAAC) would lose its IPv6 address and route when they expire.
# Prints the sysctl settings that keep Router Advertisements on those interfaces.
ipv6RouterAdvertisementSysctl() {
	local nic conf
	for nic in $(ip -6 route show default proto ra 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | sort -u); do
		conf="/proc/sys/net/ipv6/conf/$nic"
		# accept_ra is 0 when NetworkManager or systemd-networkd handles them
		if [[ $(cat "$conf/accept_ra" 2>/dev/null) == 1 && $(cat "$conf/forwarding" 2>/dev/null) == 0 ]]; then
			# sysctl uses / instead of . in interface names such as eth0.100
			echo "net.ipv6.conf.${nic//./\/}.accept_ra = 2"
		fi
	done
}

installWireGuardPackages() {
	log_header "Installing WireGuard"

	# The iptables package of Fedora, EPEL, Amazon Linux and Tumbleweed uses the
	# legacy backend, whose kernel modules newer kernels no longer ship.
	# RHEL-compatible 8 only has the nftables backend.
	local iptables_pkg=iptables-nft
	if [[ $OS =~ ^(centos|oracle)$ && ${VERSION_ID%%.*} -eq 8 ]]; then
		iptables_pkg=iptables
	fi

	if [[ $OS == "ubuntu" || $OS == "debian" ]]; then
		run_cmd_fatal "Updating package lists" apt-get update
		run_cmd_fatal "Installing WireGuard" apt-get install -y wireguard iproute2 iptables procps qrencode curl ca-certificates
	elif [[ $OS == "fedora" ]]; then
		run_cmd_fatal "Installing WireGuard" dnf install -y wireguard-tools iproute "$iptables_pkg" procps-ng qrencode ca-certificates
	elif [[ $OS == "centos" ]]; then
		if command -v dnf &>/dev/null; then
			if [[ ${VERSION_ID%%.*} -eq 8 ]]; then
				run_cmd_fatal "Installing repositories" dnf install -y epel-release elrepo-release
				if isContainer; then
					log_info "Running in a container, skipping WireGuard kernel module package."
				else
					run_cmd_fatal "Installing WireGuard kernel module" dnf install -y kmod-wireguard
				fi
			else
				run_cmd "Installing EPEL repository" dnf install -y epel-release
			fi
			run_cmd_fatal "Installing WireGuard" dnf install -y wireguard-tools iproute "$iptables_pkg" procps-ng ca-certificates
			run_cmd_optional "Installing qrencode" dnf install -y qrencode
		else
			run_cmd_fatal "Installing repositories" yum install -y epel-release elrepo-release
			if isContainer; then
				log_info "Running in a container, skipping WireGuard kernel module package."
			else
				run_cmd_fatal "Installing WireGuard kernel module" yum install -y kmod-wireguard
			fi
			run_cmd_fatal "Installing WireGuard" yum install -y wireguard-tools iproute iptables procps-ng ca-certificates
			run_cmd_optional "Installing qrencode" yum install -y qrencode
		fi
	elif [[ $OS == "oracle" ]]; then
		if [[ ${VERSION_ID%%.*} -eq 8 ]]; then
			run_cmd_fatal "Installing Oracle developer repository" dnf install -y oraclelinux-developer-release-el8
			run_cmd "Disabling default developer repo" dnf config-manager --disable -y ol8_developer
			run_cmd "Enabling UEK repo" dnf config-manager --enable -y ol8_developer_UEKR6
			run_cmd "Restricting UEK packages" dnf config-manager --save -y --setopt=ol8_developer_UEKR6.includepkgs='wireguard-tools*'
		fi
		run_cmd_fatal "Installing WireGuard" dnf install -y wireguard-tools iproute procps-ng "$iptables_pkg" ca-certificates
		run_cmd_optional "Installing qrencode" dnf install -y qrencode
	elif [[ $OS == "amzn2023" ]]; then
		run_cmd_fatal "Installing WireGuard" dnf install -y wireguard-tools iproute "$iptables_pkg" procps-ng qrencode ca-certificates
	elif [[ $OS == "opensuse" ]]; then
		run_cmd_fatal "Installing WireGuard" zypper install -y wireguard-tools iproute2 iptables procps qrencode curl ca-certificates gawk
		# Leap already uses the nftables backend and has no such package
		run_cmd_optional "Using the nftables backend for iptables" zypper install -y iptables-backend-nft
	elif [[ $OS == "arch" ]]; then
		if ! run_cmd "Installing WireGuard" pacman --needed --noconfirm -S wireguard-tools iproute2 iptables procps-ng qrencode; then
			log_fatal "Arch package installation failed. Update the system manually with 'pacman -Syu', reboot if the kernel changes, then run this script again."
		fi
	elif [[ $OS == "alpine" ]]; then
		run_cmd_fatal "Updating package lists" apk update
		run_cmd_fatal "Installing WireGuard" apk add wireguard-tools iproute2 iptables procps libqrencode-tools curl ca-certificates
	fi

	installCurlCommand

	if ! command -v wg &>/dev/null; then
		log_fatal "WireGuard installation failed. The 'wg' command was not found."
	fi
}

buildAddressList() {
	local addresses=()
	[[ $CLIENT_IPV4 == "y" ]] && addresses+=("${SERVER_WG_IPV4}/24")
	[[ $CLIENT_IPV6 == "y" ]] && addresses+=("${SERVER_WG_IPV6}/64")
	(
		IFS=','
		echo "${addresses[*]}"
	)
}

installWireGuard() {
	if [[ ${NON_INTERACTIVE_INSTALL:-n} == "y" ]]; then
		set_installation_defaults
	else
		installQuestions
	fi

	validate_configuration
	checkArchPendingKernelUpgrade
	installWireGuardPackages

	run_cmd_fatal "Creating WireGuard directory" mkdir -p "$WG_DIR"
	chmod 700 "$WG_DIR"

	SERVER_PRIV_KEY=$(wg genkey)
	SERVER_PUB_KEY=$(echo "$SERVER_PRIV_KEY" | wg pubkey)

	createFirewallScripts
	if [[ $FIREWALL_BACKEND == "firewalld" ]]; then
		configureFirewalld
	fi
	writeParams

	log_info "Generating server configuration..."
	{
		echo "[Interface]"
		echo "Address = $(buildAddressList)"
		echo "ListenPort = $SERVER_PORT"
		echo "PrivateKey = $SERVER_PRIV_KEY"
		[[ -n ${MTU:-} ]] && echo "MTU = $MTU"
		echo "PostUp = ${WG_DIR}/add-${SERVER_WG_NIC}-rules.sh"
		echo "PostDown = ${WG_DIR}/rm-${SERVER_WG_NIC}-rules.sh"
	} >"${WG_DIR}/${SERVER_WG_NIC}.conf"
	chmod 600 "${WG_DIR}/${SERVER_WG_NIC}.conf"
	configureWgQuickAppArmor

	log_info "Enabling IP forwarding..."
	run_cmd_fatal "Creating sysctl.d directory" mkdir -p /etc/sysctl.d
	local ra_sysctl=""
	if [[ $CLIENT_IPV6 == "y" ]]; then
		ra_sysctl=$(ipv6RouterAdvertisementSysctl)
		if [[ -n $ra_sysctl ]]; then
			log_info "Keeping IPv6 Router Advertisements enabled: ${ra_sysctl//$'\n'/, }"
		fi
	fi
	{
		if [[ $CLIENT_IPV4 == "y" ]]; then
			echo "net.ipv4.ip_forward = 1"
		fi
		if [[ $CLIENT_IPV6 == "y" ]]; then
			echo "net.ipv6.conf.all.forwarding = 1"
			if [[ -n $ra_sysctl ]]; then
				echo "$ra_sysctl"
			fi
		fi
	} >/etc/sysctl.d/99-wireguard.conf

	if [[ $OS == "fedora" ]]; then
		chmod -v 700 "$WG_DIR" >/dev/null
		chmod -v 600 "${WG_DIR}"/*.conf "$PARAMS_FILE" >/dev/null
		chmod -v 700 "${WG_DIR}"/*-rules.sh >/dev/null
	fi

	if [[ $OS == "alpine" ]]; then
		run_cmd "Applying sysctl rules" sysctl -p /etc/sysctl.d/99-wireguard.conf
		if command -v rc-update &>/dev/null && command -v rc-service &>/dev/null && [[ -d /etc/init.d ]]; then
			run_cmd "Enabling sysctl service" rc-update add sysctl
			run_cmd "Creating WireGuard OpenRC service" ln -sf /etc/init.d/wg-quick "/etc/init.d/wg-quick.${SERVER_WG_NIC}"
			run_cmd "Starting WireGuard service" rc-service "wg-quick.${SERVER_WG_NIC}" start
			run_cmd "Enabling WireGuard service" rc-update add "wg-quick.${SERVER_WG_NIC}"
		else
			log_warn "OpenRC is not available. Start WireGuard manually with: wg-quick up ${SERVER_WG_NIC}"
		fi
	else
		run_cmd "Applying sysctl rules" sysctl --system
		if command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; then
			run_cmd "Starting WireGuard service" systemctl start "wg-quick@${SERVER_WG_NIC}"
			run_cmd "Enabling WireGuard service" systemctl enable "wg-quick@${SERVER_WG_NIC}"
		else
			log_warn "systemctl is not available. Start WireGuard manually with: wg-quick up ${SERVER_WG_NIC}"
		fi
	fi

	if [[ ${NEW_CLIENT:-y} == "y" ]]; then
		newClient
		log_success "If you want to add more clients, you simply need to run this script another time."
	else
		log_info "No initial client was created. Run '$SCRIPT_NAME client add <name>' to add one."
	fi

	if isWireGuardRunning; then
		log_success "WireGuard is running."
		if [[ $OS == "alpine" ]]; then
			log_success "You can check the status with: rc-service wg-quick.${SERVER_WG_NIC} status"
		else
			log_success "You can check the status with: systemctl status wg-quick@${SERVER_WG_NIC}"
		fi
		log_warn "If you do not have internet connectivity from your client, try rebooting the server."
	else
		log_warn "WireGuard does not seem to be running."
		if [[ $OS == "alpine" ]]; then
			log_warn "Check with: rc-service wg-quick.${SERVER_WG_NIC} status"
		else
			log_warn "Check with: systemctl status wg-quick@${SERVER_WG_NIC}"
		fi
		log_warn "If you see 'Cannot find device ${SERVER_WG_NIC}', reboot the server."
	fi
}

isWireGuardRunning() {
	if [[ $OS == "alpine" ]]; then
		rc-service --quiet "wg-quick.${SERVER_WG_NIC}" status >/dev/null 2>&1
	else
		systemctl is-active --quiet "wg-quick@${SERVER_WG_NIC}" >/dev/null 2>&1
	fi
}

getHomeDirForClient() {
	local client_name="$1"

	if [[ -z $client_name ]]; then
		log_fatal "getHomeDirForClient() requires a client name."
	fi

	if [[ -d "/home/${client_name}" ]]; then
		echo "/home/${client_name}"
	elif [[ -n ${SUDO_USER:-} ]]; then
		if [[ $SUDO_USER == "root" ]]; then
			echo "/root"
		else
			echo "/home/${SUDO_USER}"
		fi
	else
		echo "/root"
	fi
}

getClientOwner() {
	local client_name="$1"
	if id "$client_name" &>/dev/null && [[ -d "/home/${client_name}" ]]; then
		echo "$client_name"
	elif [[ -n ${SUDO_USER:-} && $SUDO_USER != "root" ]]; then
		echo "$SUDO_USER"
	fi
}

setClientConfigPermissions() {
	local filepath="$1"
	local owner="$2"

	chmod go-rw "$filepath"
	if [[ -n $owner ]]; then
		local owner_group
		owner_group=$(id -gn "$owner")
		chown "$owner:$owner_group" "$filepath"
	fi
}

getClientConfigPath() {
	local client_name="$1"
	if [[ -n ${CLIENT_FILEPATH:-} ]]; then
		echo "$CLIENT_FILEPATH"
	else
		local home_dir
		home_dir=$(getHomeDirForClient "$client_name")
		# The WireGuard apps and wg-quick name the tunnel after the file, and
		# interface names are limited to 15 characters, like client names.
		echo "${home_dir}/${client_name}.conf"
	fi
}

normalizeEndpoint() {
	local endpoint="$SERVER_PUB_IP"
	if [[ $endpoint == *:* && $endpoint != \[* ]]; then
		endpoint="[${endpoint}]"
	fi
	echo "${endpoint}:${SERVER_PORT}"
}

clientExists() {
	local client_name="$1"
	grep -Fqx -- "### Client ${client_name}" "${WG_DIR}/${SERVER_WG_NIC}.conf"
}

ipExists() {
	local ip="$1"
	local cidr="$2"
	grep -Fq -- "${ip}/${cidr}" "${WG_DIR}/${SERVER_WG_NIC}.conf"
}

findNextClientIndex() {
	local idx candidate4 candidate6
	for idx in {2..254}; do
		candidate4="${SERVER_WG_IPV4%.*}.${idx}"
		candidate6="$(get_ipv6_network "$SERVER_WG_IPV6")${idx}"

		if [[ $CLIENT_IPV4 == "y" ]] && ipExists "$candidate4" 32; then
			continue
		fi
		if [[ $CLIENT_IPV6 == "y" ]] && ipExists "$candidate6" 128; then
			continue
		fi
		echo "$idx"
		return 0
	done
	return 1
}

buildClientAddressList() {
	local addresses=()
	[[ $CLIENT_IPV4 == "y" ]] && addresses+=("${CLIENT_WG_IPV4}/32")
	[[ $CLIENT_IPV6 == "y" ]] && addresses+=("${CLIENT_WG_IPV6}/128")
	(
		IFS=','
		echo "${addresses[*]}"
	)
}

buildDnsList() {
	if [[ -n $CLIENT_DNS_2 ]]; then
		echo "${CLIENT_DNS_1},${CLIENT_DNS_2}"
	else
		echo "$CLIENT_DNS_1"
	fi
}

newClient() {
	log_header "Client Configuration"

	if ! is_valid_client_name "${CLIENT_NAME:-}"; then
		log_prompt "The client name must consist of alphanumeric characters, underscores, or dashes and cannot exceed $MAX_CLIENT_NAME_LENGTH characters."
		until is_valid_client_name "${CLIENT_NAME:-}"; do
			read_input -rp "Client name: " -e CLIENT_NAME
		done
	else
		validate_client_name "$CLIENT_NAME"
	fi

	while clientExists "$CLIENT_NAME"; do
		if [[ ${NON_INTERACTIVE_INSTALL:-n} == "y" ]]; then
			log_fatal "A client named '$CLIENT_NAME' already exists."
		fi
		log_warn "A client with the specified name already exists. Please choose another name."
		CLIENT_NAME=""
		until is_valid_client_name "$CLIENT_NAME"; do
			read_input -rp "Client name: " -e CLIENT_NAME
		done
	done

	local client_index
	client_index=$(findNextClientIndex) || log_fatal "The configured subnet supports only 253 clients."

	if [[ $CLIENT_IPV4 == "y" ]]; then
		if [[ -z ${CLIENT_WG_IPV4:-} ]]; then
			CLIENT_WG_IPV4="${SERVER_WG_IPV4%.*}.${client_index}"
		fi
		if ! is_valid_ipv4 "$CLIENT_WG_IPV4"; then
			log_fatal "Invalid client WireGuard IPv4: $CLIENT_WG_IPV4"
		fi
		while ipExists "$CLIENT_WG_IPV4" 32; do
			if [[ ${NON_INTERACTIVE_INSTALL:-n} == "y" ]]; then
				log_fatal "Client IPv4 $CLIENT_WG_IPV4 already exists."
			fi
			log_warn "A client with the specified IPv4 already exists. Please choose another IPv4."
			read_input -rp "Client WireGuard IPv4: " -e -i "${SERVER_WG_IPV4%.*}.${client_index}" CLIENT_WG_IPV4
		done
	fi

	if [[ $CLIENT_IPV6 == "y" ]]; then
		if [[ -z ${CLIENT_WG_IPV6:-} ]]; then
			CLIENT_WG_IPV6="$(get_ipv6_network "$SERVER_WG_IPV6")${client_index}"
		fi
		if ! is_valid_ipv6 "$CLIENT_WG_IPV6"; then
			log_fatal "Invalid client WireGuard IPv6: $CLIENT_WG_IPV6"
		fi
		while ipExists "$CLIENT_WG_IPV6" 128; do
			if [[ ${NON_INTERACTIVE_INSTALL:-n} == "y" ]]; then
				log_fatal "Client IPv6 $CLIENT_WG_IPV6 already exists."
			fi
			log_warn "A client with the specified IPv6 already exists. Please choose another IPv6."
			read_input -rp "Client WireGuard IPv6: " -e -i "$(get_ipv6_network "$SERVER_WG_IPV6")${client_index}" CLIENT_WG_IPV6
		done
	fi

	CLIENT_PRIV_KEY=$(wg genkey)
	CLIENT_PUB_KEY=$(echo "$CLIENT_PRIV_KEY" | wg pubkey)
	CLIENT_PRE_SHARED_KEY=$(wg genpsk)
	ENDPOINT=$(normalizeEndpoint)

	local client_config_path parent_dir client_owner
	client_config_path=$(getClientConfigPath "$CLIENT_NAME")
	if [[ -z ${CLIENT_FILEPATH:-} && -e $client_config_path ]]; then
		log_fatal "$client_config_path already exists. Choose another path with --output."
	fi
	parent_dir=$(dirname "$client_config_path")
	run_cmd_fatal "Creating client config directory" mkdir -p "$parent_dir"

	{
		echo "[Interface]"
		echo "PrivateKey = $CLIENT_PRIV_KEY"
		echo "Address = $(buildClientAddressList)"
		if [[ -n ${CLIENT_DNS_1:-} ]]; then
			echo "DNS = $(buildDnsList)"
		fi
		if [[ -n ${MTU:-} ]]; then
			echo "MTU = $MTU"
		else
			echo ""
			echo "# Uncomment the next line to set a custom MTU"
			echo "# This might impact performance, so use it only if you know what you are doing"
			echo "# See https://github.com/nitred/nr-wg-mtu-finder to find your optimal MTU"
			echo "# MTU = 1420"
		fi
		echo ""
		echo "[Peer]"
		echo "PublicKey = $SERVER_PUB_KEY"
		echo "PresharedKey = $CLIENT_PRE_SHARED_KEY"
		echo "Endpoint = $ENDPOINT"
		echo "AllowedIPs = $ALLOWED_IPS"
	} >"$client_config_path"

	client_owner=$(getClientOwner "$CLIENT_NAME")
	setClientConfigPermissions "$client_config_path" "$client_owner"

	{
		echo ""
		echo "### Client $CLIENT_NAME"
		echo "[Peer]"
		echo "PublicKey = $CLIENT_PUB_KEY"
		echo "PresharedKey = $CLIENT_PRE_SHARED_KEY"
		echo "AllowedIPs = $(buildClientAddressList)"
	} >>"${WG_DIR}/${SERVER_WG_NIC}.conf"

	if wg show "$SERVER_WG_NIC" &>/dev/null; then
		run_cmd "Applying WireGuard configuration" wg syncconf "$SERVER_WG_NIC" <(wg-quick strip "$SERVER_WG_NIC")
	else
		log_warn "WireGuard interface $SERVER_WG_NIC is not active; the new peer will apply when the interface starts."
	fi

	if command -v qrencode &>/dev/null && [[ $OUTPUT_FORMAT != "json" && -t 1 ]]; then
		log_success "Here is your client config file as a QR Code:"
		qrencode -t ansiutf8 -l L <"$client_config_path"
		echo ""
	fi

	log_success "Your client config file is in $client_config_path"
}

getClientNames() {
	grep -E "^### Client" "${WG_DIR}/${SERVER_WG_NIC}.conf" | cut -d ' ' -f 3
}

# Prints one line per client: name, public key and VPN addresses, separated
# by tabs.
getClientPeers() {
	awk '
		/^### Client / { name = $3; key = ""; next }
		name == "" { next }
		$1 == "PublicKey" { key = $3 }
		$1 == "AllowedIPs" {
			value = $0
			sub(/^[^=]*=[ \t]*/, "", value)
			gsub(/[ \t]/, "", value)
			print name "\t" key "\t" value
			name = ""
		}
	' "${WG_DIR}/${SERVER_WG_NIC}.conf"
}

# Prints the second tab-separated field of the line whose first field is $1.
# Usage: lookupField <key> <lines>
lookupField() {
	awk -F '\t' -v key="$1" '$1 == key { print $2; exit }' <<<"$2"
}

# Prints a JSON string, or null for an empty value.
json_string_or_null() {
	if [[ -n $1 ]]; then
		printf '"%s"' "$(json_escape "$1")"
	else
		printf 'null'
	fi
}

listClients() {
	local format="${OUTPUT_FORMAT:-table}"
	local peers=()
	local peer name public_key addresses

	while IFS= read -r peer; do
		[[ -n $peer ]] && peers+=("$peer")
	done < <(getClientPeers)

	if [[ ${#peers[@]} -eq 0 ]]; then
		if [[ $format == "json" ]]; then
			echo '{"clients":[]}'
		else
			log_warn "You have no existing clients."
		fi
		return 0
	fi

	# The last handshake is only known while the interface is up.
	local handshakes=""
	if wg show "$SERVER_WG_NIC" &>/dev/null; then
		handshakes=$(wg show "$SERVER_WG_NIC" latest-handshakes)
	fi

	if [[ $format == "json" ]]; then
		echo '{"clients":['
		local first=true handshake_json
		for peer in "${peers[@]}"; do
			IFS=$'\t' read -r name public_key addresses <<<"$peer"
			handshake_json=$(lookupField "$public_key" "$handshakes")
			handshake_json="${handshake_json:-null}"
			[[ $first == true ]] && first=false || printf ','
			printf '{"name":"%s","public_key":"%s","allowed_ips":"%s","latest_handshake":%s}\n' \
				"$(json_escape "$name")" "$(json_escape "$public_key")" "$(json_escape "$addresses")" "$handshake_json"
		done
		echo ']}'
	else
		log_header "WireGuard Clients"
		printf "   %-5s %-16s %-36s %s\n" "No." "Name" "VPN addresses" "Last handshake"
		printf "   %-5s %-16s %-36s %s\n" "---" "----" "-------------" "--------------"
		local i=1 epoch handshake
		for peer in "${peers[@]}"; do
			IFS=$'\t' read -r name public_key addresses <<<"$peer"
			epoch=$(lookupField "$public_key" "$handshakes")
			if [[ -n $epoch ]]; then
				handshake=$(formatHandshake "$epoch")
			else
				handshake="-"
			fi
			printf "   %-5s %-16s %-36s %s\n" "${i})" "$name" "${addresses//,/, }" "$handshake"
			((i++))
		done
	fi
}

selectClient() {
	local clients=()
	local client selected

	while read -r client; do
		[[ -n $client ]] && clients+=("$client")
	done < <(getClientNames)

	if [[ ${#clients[@]} -eq 0 ]]; then
		log_fatal "You have no existing clients."
	fi

	if [[ -n ${CLIENT_NAME:-} ]]; then
		for client in "${clients[@]}"; do
			if [[ $client == "$CLIENT_NAME" ]]; then
				return 0
			fi
		done
		log_fatal "Client '$CLIENT_NAME' was not found."
	fi

	log_prompt "Select the existing client you want to revoke"
	local i=1
	for client in "${clients[@]}"; do
		echo "   $i) $client"
		((i++))
	done

	until [[ $selected =~ ^[0-9]+$ ]] && ((selected >= 1 && selected <= ${#clients[@]})); do
		if [[ ${#clients[@]} -eq 1 ]]; then
			read_input -rp "Select one client [1]: " selected
		else
			read_input -rp "Select one client [1-${#clients[@]}]: " selected
		fi
	done
	CLIENT_NAME="${clients[$((selected - 1))]}"
}

# Prints the preshared key of a client, which is unique to its config file
getClientPresharedKey() {
	awk -v header="### Client $1" '
		$0 == header { found = 1; next }
		found && /^### Client / { exit }
		found && $1 == "PresharedKey" { print $3; exit }
	' "${WG_DIR}/${SERVER_WG_NIC}.conf"
}

# Removes the client config files the script wrote to home directories. Files
# named after the client alone are removed only when they contain the client's
# preshared key, so a user's unrelated file with the same name is kept.
removeClientConfigFiles() {
	local client_name="$1" psk="$2" dir legacy_file client_file
	local dirs=("$(getHomeDirForClient "$client_name")" /root)
	if [[ -d /home ]]; then
		for dir in /home/*/; do
			[[ -d $dir ]] && dirs+=("${dir%/}")
		done
	fi
	while IFS= read -r dir; do
		# Name used before client files were named after the client alone
		legacy_file="${dir}/${SERVER_WG_NIC}-client-${client_name}.conf"
		client_file="${dir}/${client_name}.conf"
		if [[ -f $legacy_file ]]; then
			run_cmd "Removing client config" rm -f "$legacy_file"
		fi
		if [[ -n $psk && -f $client_file ]] && grep -Fqx "PresharedKey = $psk" "$client_file"; then
			run_cmd "Removing client config" rm -f "$client_file"
		fi
	done < <(printf '%s\n' "${dirs[@]}" | sort -u)
}

revokeClient() {
	log_header "Revoke Client"
	selectClient

	if [[ ${REVOKE_CONFIRM:-n} != "y" ]]; then
		local confirm
		until [[ $confirm =~ ^[yn]$ ]]; do
			read_input -rp "Do you really want to revoke $CLIENT_NAME? [y/n]: " -e -i n confirm
		done
		if [[ $confirm != "y" ]]; then
			log_info "Revocation aborted."
			return 0
		fi
	fi

	local psk
	psk=$(getClientPresharedKey "$CLIENT_NAME")
	sed -i "/^### Client ${CLIENT_NAME}\$/,/^$/d" "${WG_DIR}/${SERVER_WG_NIC}.conf"
	removeClientConfigFiles "$CLIENT_NAME" "$psk"

	if wg show "$SERVER_WG_NIC" &>/dev/null; then
		run_cmd "Applying WireGuard configuration" wg syncconf "$SERVER_WG_NIC" <(wg-quick strip "$SERVER_WG_NIC")
	fi

	log_success "Client $CLIENT_NAME revoked."
}

formatBytes() {
	local bytes="$1"
	if ! [[ $bytes =~ ^[0-9]+$ ]]; then
		echo "N/A"
	elif [[ $bytes -ge 1073741824 ]]; then
		awk "BEGIN {printf \"%.1fG\", $bytes/1073741824}"
	elif [[ $bytes -ge 1048576 ]]; then
		awk "BEGIN {printf \"%.1fM\", $bytes/1048576}"
	elif [[ $bytes -ge 1024 ]]; then
		awk "BEGIN {printf \"%.1fK\", $bytes/1024}"
	else
		echo "${bytes}B"
	fi
}

formatHandshake() {
	local epoch="$1"
	if [[ $epoch == "0" ]]; then
		echo "never"
		return
	fi
	local now delta
	now=$(date +%s)
	delta=$((now - epoch))
	if [[ $delta -lt 60 ]]; then
		echo "${delta}s ago"
	elif [[ $delta -lt 3600 ]]; then
		echo "$((delta / 60))m ago"
	elif [[ $delta -lt 86400 ]]; then
		echo "$((delta / 3600))h ago"
	else
		echo "$((delta / 86400))d ago"
	fi
}

listConnectedClients() {
	local format="${OUTPUT_FORMAT:-table}"

	if ! command -v wg &>/dev/null; then
		log_fatal "The 'wg' command was not found."
	fi
	if ! wg show "$SERVER_WG_NIC" &>/dev/null; then
		if [[ $format == "json" ]]; then
			echo '{"error":"WireGuard interface is not active","peers":[]}'
		else
			log_warn "WireGuard interface $SERVER_WG_NIC is not active."
		fi
		return 0
	fi

	# Peers are named by the "### Client <name>" line above them in the
	# config. Lines are "public key<TAB>name".
	local client_names
	client_names=$(getClientPeers | awk -F '\t' '{ print $2 "\t" $1 }')

	local dump
	dump=$(wg show "$SERVER_WG_NIC" dump)
	if [[ $(echo "$dump" | wc -l) -le 1 ]]; then
		if [[ $format == "json" ]]; then
			echo '{"peers":[]}'
		else
			log_header "WireGuard Peers"
			log_info "No peers are configured."
		fi
		return 0
	fi

	if [[ $format == "json" ]]; then
		echo '{"peers":['
		local first=true
		tail -n +2 <<<"$dump" | while IFS=$'\t' read -r public_key preshared_key endpoint allowed_ips latest_handshake rx tx persistent_keepalive; do
			[[ $first == true ]] && first=false || printf ','
			printf '{"name":%s,"public_key":"%s","endpoint":"%s","allowed_ips":"%s","latest_handshake":%s,"transfer_rx":%s,"transfer_tx":%s,"persistent_keepalive":"%s"}\n' \
				"$(json_string_or_null "$(lookupField "$public_key" "$client_names")")" \
				"$(json_escape "$public_key")" "$(json_escape "$endpoint")" "$(json_escape "$allowed_ips")" \
				"${latest_handshake:-0}" "${rx:-0}" "${tx:-0}" "$(json_escape "$persistent_keepalive")"
		done
		echo ']}'
	else
		log_header "WireGuard Peers"
		printf "   %-16s %-22s %-36s %-12s %s\n" "Name" "Endpoint" "VPN addresses" "Handshake" "Transfer"
		printf "   %-16s %-22s %-36s %-12s %s\n" "----" "--------" "-------------" "---------" "--------"
		tail -n +2 <<<"$dump" | while IFS=$'\t' read -r public_key preshared_key endpoint allowed_ips latest_handshake rx tx persistent_keepalive; do
			local rx_human tx_human peer_name
			rx_human=$(formatBytes "${rx:-0}")
			tx_human=$(formatBytes "${tx:-0}")
			peer_name=$(lookupField "$public_key" "$client_names")
			# Peers added outside the script have no name
			peer_name="${peer_name:-${public_key:0:12}...}"
			printf "   %-16s %-22s %-36s %-12s rx %s / tx %s\n" \
				"$peer_name" "${endpoint:-none}" "${allowed_ips//,/, }" "$(formatHandshake "${latest_handshake:-0}")" "$rx_human" "$tx_human"
		done
	fi
}

uninstallWg() {
	log_header "Remove WireGuard"
	if [[ -z ${REMOVE:-} ]]; then
		log_warn "This will uninstall WireGuard and remove all configuration files, including client files in home directories."
		log_warn "Back up $WG_DIR first if you want to keep your configuration."
		read_input -rp "Do you really want to remove WireGuard? [y/n]: " -e -i n REMOVE
	fi

	if [[ $REMOVE != "y" ]]; then
		log_info "Removal aborted."
		return 0
	fi

	checkOS

	if [[ $OS == "alpine" ]]; then
		run_cmd "Stopping WireGuard service" rc-service "wg-quick.${SERVER_WG_NIC}" stop
		run_cmd "Disabling WireGuard service" rc-update del "wg-quick.${SERVER_WG_NIC}"
		run_cmd "Removing WireGuard service link" unlink "/etc/init.d/wg-quick.${SERVER_WG_NIC}"
		run_cmd "Disabling sysctl service" rc-update del sysctl
	else
		run_cmd "Stopping WireGuard service" systemctl stop "wg-quick@${SERVER_WG_NIC}"
		run_cmd "Disabling WireGuard service" systemctl disable "wg-quick@${SERVER_WG_NIC}"
	fi

	if [[ -x ${WG_DIR}/rm-${SERVER_WG_NIC}-rules.sh ]]; then
		run_cmd "Removing firewall rules" "${WG_DIR}/rm-${SERVER_WG_NIC}-rules.sh"
	fi
	if [[ ${FIREWALL_BACKEND:-} == "firewalld" ]] && command -v firewall-cmd &>/dev/null && firewall-cmd --state &>/dev/null; then
		removeFirewalldConfig
		run_cmd "Reloading firewalld" firewall-cmd --reload
	fi

	if [[ $OS == "ubuntu" || $OS == "debian" ]]; then
		run_cmd "Removing WireGuard" apt-get remove -y wireguard wireguard-tools qrencode
	elif [[ $OS == "fedora" ]]; then
		run_cmd "Removing WireGuard" dnf remove -y --noautoremove wireguard-tools qrencode
	elif [[ $OS == "centos" ]]; then
		if command -v dnf &>/dev/null; then
			run_cmd "Removing WireGuard" dnf remove -y --noautoremove wireguard-tools qrencode
			if [[ ${VERSION_ID%%.*} -eq 8 ]]; then
				run_cmd "Removing WireGuard kernel module" dnf remove -y --noautoremove kmod-wireguard
			fi
		else
			run_cmd "Removing WireGuard" yum remove -y --noautoremove wireguard-tools qrencode
			run_cmd "Removing WireGuard kernel module" yum remove -y --noautoremove kmod-wireguard
		fi
	elif [[ $OS == "oracle" || $OS == "amzn2023" ]]; then
		run_cmd "Removing WireGuard" dnf remove -y --noautoremove wireguard-tools qrencode
	elif [[ $OS == "opensuse" ]]; then
		run_cmd "Removing WireGuard" zypper remove -y wireguard-tools qrencode
	elif [[ $OS == "arch" ]]; then
		run_cmd "Removing WireGuard" pacman -Rs --noconfirm wireguard-tools qrencode
	elif [[ $OS == "alpine" ]]; then
		run_cmd "Removing WireGuard" apk del wireguard-tools libqrencode-tools
	fi

	local client
	while read -r client; do
		[[ -n $client ]] && removeClientConfigFiles "$client" "$(getClientPresharedKey "$client")"
	done < <(getClientNames)

	run_cmd "Removing WireGuard configuration" rm -rf "$WG_DIR"
	removeWgQuickAppArmor
	run_cmd "Removing sysctl configuration" rm -f /etc/sysctl.d/99-wireguard.conf /etc/sysctl.d/wg.conf

	if [[ $OS != "alpine" ]]; then
		run_cmd "Reloading sysctl" sysctl --system
	fi

	log_success "WireGuard uninstalled successfully."
}

manageMenu() {
	local menu_option

	log_header "WireGuard Management"
	log_prompt "The git repository is available at: https://github.com/angristan/wireguard-install"
	log_success "WireGuard is already installed."
	log_menu ""
	log_prompt "What do you want to do?"
	log_menu "   1) Add a new client"
	log_menu "   2) List all clients"
	log_menu "   3) Revoke existing client"
	log_menu "   4) Uninstall WireGuard"
	log_menu "   5) Show peer status"
	log_menu "   6) Exit"
	until [[ ${MENU_OPTION:-$menu_option} =~ ^[1-6]$ ]]; do
		read_input -rp "Select an option [1-6]: " menu_option
	done
	menu_option="${MENU_OPTION:-$menu_option}"

	case "$menu_option" in
	1)
		newClient
		;;
	2)
		listClients
		;;
	3)
		revokeClient
		;;
	4)
		uninstallWg
		;;
	5)
		listConnectedClients
		;;
	6)
		exit 0
		;;
	esac
}

cmd_install() {
	local interactive=false
	local no_client=false

	while [[ $# -gt 0 ]]; do
		case "$1" in
		-i | --interactive)
			interactive=true
			shift
			;;
		--endpoint)
			[[ -z ${2:-} ]] && log_fatal "--endpoint requires an argument"
			SERVER_PUB_IP="$2"
			shift 2
			;;
		--public-interface)
			[[ -z ${2:-} ]] && log_fatal "--public-interface requires an argument"
			SERVER_PUB_NIC="$2"
			shift 2
			;;
		--wg-interface)
			[[ -z ${2:-} ]] && log_fatal "--wg-interface requires an argument"
			SERVER_WG_NIC="$2"
			shift 2
			;;
		--server-ipv4)
			[[ -z ${2:-} ]] && log_fatal "--server-ipv4 requires an argument"
			SERVER_WG_IPV4="$2"
			shift 2
			;;
		--server-ipv6)
			[[ -z ${2:-} ]] && log_fatal "--server-ipv6 requires an argument"
			SERVER_WG_IPV6="$2"
			shift 2
			;;
		--client-ipv4)
			CLIENT_IPV4=y
			shift
			;;
		--no-client-ipv4)
			CLIENT_IPV4=n
			shift
			;;
		--client-ipv6)
			CLIENT_IPV6=y
			shift
			;;
		--no-client-ipv6)
			CLIENT_IPV6=n
			shift
			;;
		--port)
			[[ -z ${2:-} ]] && log_fatal "--port requires an argument"
			validate_port "$2"
			SERVER_PORT="$2"
			shift 2
			;;
		--port-random)
			SERVER_PORT=random
			shift
			;;
		--dns)
			[[ -z ${2:-} ]] && log_fatal "--dns requires an argument"
			if [[ $2 != "custom" ]] && ! dnsProviderServers "$2" >/dev/null; then
				log_fatal "Unknown DNS provider: $2. Valid providers: ${DNS_PROVIDERS[*]}"
			fi
			DNS_PROVIDER="$2"
			shift 2
			;;
		--dns-primary)
			[[ -z ${2:-} ]] && log_fatal "--dns-primary requires an argument"
			CLIENT_DNS_1="$2"
			shift 2
			;;
		--dns-secondary)
			[[ -z ${2:-} ]] && log_fatal "--dns-secondary requires an argument"
			CLIENT_DNS_2="$2"
			shift 2
			;;
		--route-internet)
			ROUTE_INTERNET=y
			shift
			;;
		--no-route-internet)
			ROUTE_INTERNET=n
			shift
			;;
		--client-to-client)
			CLIENT_TO_CLIENT=y
			shift
			;;
		--no-client-to-client)
			CLIENT_TO_CLIENT=n
			shift
			;;
		--local-network)
			[[ -z ${2:-} ]] && log_fatal "--local-network requires an argument"
			LOCAL_NETWORKS="${LOCAL_NETWORKS:+$LOCAL_NETWORKS,}$2"
			shift 2
			;;
		--allowed-ips)
			[[ -z ${2:-} ]] && log_fatal "--allowed-ips requires an argument"
			ALLOWED_IPS="$2"
			shift 2
			;;
		--mtu)
			[[ -z ${2:-} ]] && log_fatal "--mtu requires an argument"
			validate_mtu "$2"
			MTU="$2"
			shift 2
			;;
		--client)
			[[ -z ${2:-} ]] && log_fatal "--client requires an argument"
			validate_client_name "$2"
			CLIENT_NAME="$2"
			shift 2
			;;
		--output)
			[[ -z ${2:-} ]] && log_fatal "--output requires an argument"
			CLIENT_FILEPATH="$2"
			shift 2
			;;
		--no-client)
			no_client=true
			shift
			;;
		-h | --help)
			show_install_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME install --help' for usage."
			;;
		esac
	done

	requireNoWireGuard
	[[ $no_client == true ]] && NEW_CLIENT=n

	if [[ $interactive == true ]]; then
		NON_INTERACTIVE_INSTALL=n
		installWireGuard
	else
		NON_INTERACTIVE_INSTALL=y
		APPROVE_INSTALL=y
		installWireGuard
	fi
}

cmd_uninstall() {
	local force=false
	while [[ $# -gt 0 ]]; do
		case "$1" in
		-f | --force)
			force=true
			shift
			;;
		-h | --help)
			show_uninstall_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME uninstall --help' for usage."
			;;
		esac
	done

	loadParams
	[[ $force == true ]] && REMOVE=y
	uninstallWg
}

cmd_client_add() {
	local client_name=""

	while [[ $# -gt 0 ]]; do
		case "$1" in
		--ipv4)
			[[ -z ${2:-} ]] && log_fatal "--ipv4 requires an argument"
			CLIENT_WG_IPV4="$2"
			shift 2
			;;
		--ipv6)
			[[ -z ${2:-} ]] && log_fatal "--ipv6 requires an argument"
			CLIENT_WG_IPV6="$2"
			shift 2
			;;
		--output)
			[[ -z ${2:-} ]] && log_fatal "--output requires an argument"
			CLIENT_FILEPATH="$2"
			shift 2
			;;
		-h | --help)
			show_client_add_help
			exit 0
			;;
		-*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client add --help' for usage."
			;;
		*)
			if [[ -z $client_name ]]; then
				client_name="$1"
			else
				log_fatal "Unexpected argument: $1"
			fi
			shift
			;;
		esac
	done

	[[ -z $client_name ]] && log_fatal "Client name is required. See '$SCRIPT_NAME client add --help' for usage."
	validate_client_name "$client_name"
	loadParams
	CLIENT_NAME="$client_name"
	NON_INTERACTIVE_INSTALL=y
	newClient
}

cmd_client_list() {
	local format="table"
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--format)
			[[ -z ${2:-} ]] && log_fatal "--format requires an argument"
			case "$2" in
			table | json) format="$2" ;;
			*) log_fatal "Invalid format: $2. Use 'table' or 'json'." ;;
			esac
			shift 2
			;;
		-h | --help)
			show_client_list_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client list --help' for usage."
			;;
		esac
	done

	loadParams
	OUTPUT_FORMAT="$format"
	listClients
}

cmd_client_revoke() {
	local client_name=""
	local force=false

	while [[ $# -gt 0 ]]; do
		case "$1" in
		-f | --force)
			force=true
			shift
			;;
		-h | --help)
			show_client_revoke_help
			exit 0
			;;
		-*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client revoke --help' for usage."
			;;
		*)
			if [[ -z $client_name ]]; then
				client_name="$1"
			else
				log_fatal "Unexpected argument: $1"
			fi
			shift
			;;
		esac
	done

	[[ -z $client_name ]] && log_fatal "Client name is required. See '$SCRIPT_NAME client revoke --help' for usage."
	validate_client_name "$client_name"
	loadParams
	CLIENT_NAME="$client_name"
	[[ $force == true ]] && REVOKE_CONFIRM=y
	NON_INTERACTIVE_INSTALL=y
	revokeClient
}

cmd_client() {
	local subcmd="${1:-}"
	shift || true

	case "$subcmd" in
	"" | -h | --help)
		show_client_help
		exit 0
		;;
	add)
		cmd_client_add "$@"
		;;
	list)
		cmd_client_list "$@"
		;;
	revoke)
		cmd_client_revoke "$@"
		;;
	*)
		log_fatal "Unknown client subcommand: $subcmd. See '$SCRIPT_NAME client --help' for usage."
		;;
	esac
}

cmd_server_status() {
	local format="table"
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--format)
			[[ -z ${2:-} ]] && log_fatal "--format requires an argument"
			case "$2" in
			table | json) format="$2" ;;
			*) log_fatal "Invalid format: $2. Use 'table' or 'json'." ;;
			esac
			shift 2
			;;
		-h | --help)
			show_server_status_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME server status --help' for usage."
			;;
		esac
	done

	loadParams
	OUTPUT_FORMAT="$format"
	listConnectedClients
}

cmd_server() {
	local subcmd="${1:-}"
	shift || true

	case "$subcmd" in
	"" | -h | --help)
		show_server_help
		exit 0
		;;
	status)
		cmd_server_status "$@"
		;;
	*)
		log_fatal "Unknown server subcommand: $subcmd. See '$SCRIPT_NAME server --help' for usage."
		;;
	esac
}

cmd_interactive() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
		-h | --help)
			echo "Launch interactive menu for WireGuard management"
			echo ""
			echo "Usage: $SCRIPT_NAME interactive"
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1"
			;;
		esac
	done

	if isWireGuardInstalled; then
		loadParams
		manageMenu
	else
		installWireGuard
	fi
}

parse_args() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--verbose)
			VERBOSE=1
			shift
			;;
		--log)
			[[ -z ${2:-} ]] && log_fatal "--log requires an argument"
			LOG_FILE="$2"
			shift 2
			;;
		--no-log)
			LOG_FILE=""
			shift
			;;
		--no-color)
			COLOR_RESET=''
			COLOR_RED=''
			COLOR_GREEN=''
			COLOR_YELLOW=''
			COLOR_BLUE=''
			COLOR_CYAN=''
			COLOR_DIM=''
			COLOR_BOLD=''
			shift
			;;
		-h | --help)
			show_help
			exit 0
			;;
		-*)
			break
			;;
		*)
			break
			;;
		esac
	done

	local cmd="${1:-}"
	shift || true

	local wants_help=false
	local prev_arg=""
	for arg in "$@"; do
		if [[ $arg == "-h" || $arg == "--help" ]]; then
			wants_help=true
		fi
		if [[ $prev_arg == "--format" && $arg == "json" ]]; then
			OUTPUT_FORMAT=json
		fi
		prev_arg="$arg"
	done

	case "$cmd" in
	"")
		show_help
		exit 0
		;;
	install)
		[[ $wants_help == false ]] && initialCheck
		cmd_install "$@"
		;;
	uninstall)
		[[ $wants_help == false ]] && initialCheck
		cmd_uninstall "$@"
		;;
	client)
		[[ $wants_help == false ]] && initialCheck
		cmd_client "$@"
		;;
	server)
		[[ $wants_help == false ]] && initialCheck
		cmd_server "$@"
		;;
	interactive)
		[[ $wants_help == false ]] && initialCheck
		cmd_interactive "$@"
		;;
	*)
		log_fatal "Unknown command: $cmd. See '$SCRIPT_NAME --help' for usage."
		;;
	esac
}

main() {
	if [[ $# -gt 0 ]]; then
		parse_args "$@"
		return
	fi

	initialCheck
	if isWireGuardInstalled; then
		loadParams
		manageMenu
	else
		if [[ ${AUTO_INSTALL:-n} == "y" || ${NON_INTERACTIVE_INSTALL:-n} == "y" ]]; then
			NON_INTERACTIVE_INSTALL=y
			APPROVE_INSTALL=y
		fi
		installWireGuard
	fi
}

main "$@"
