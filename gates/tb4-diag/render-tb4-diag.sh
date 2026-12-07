#!/usr/bin/env bash
# NullG v3.2 Appendix A — Opt-In TB4/USB4 Post-Quantum Diagnostic Harness Renderer
#
# WARNING — STRICTLY OPT-IN DEV PROFILE (GATE 0A-0C ONLY):
#   This script renders local point-to-point diagnostic templates strictly for
#   Gate 0A-0C physical Apple Silicon bring-up (OpenSSH 10.x + systemd-networkd
#   + nftables). Public NullG v0.1 images MUST NEVER enable or ship this profile.
#
# Usage:
#   gates/tb4-diag/render-tb4-diag.sh \
#     --local-ip <tb4-local-ip> \
#     --peer-ip <tb4-peer-ip> \
#     --user <diag-user> \
#     --pubkey <path-to-gate0-ed25519.pub> \
#     [--prefix-len 30] \
#     [--iface thunderbolt0] \
#     [--mtu 1500] \
#     [--port 22] \
#     [--out-dir ./rendered-tb4-diag] \
#     [--validate]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="${SCRIPT_DIR}/templates"

LOCAL_IP=""
PEER_IP=""
DIAG_USER=""
PUBKEY_INPUT=""
PREFIX_LEN="30"
DIAG_IFACE="thunderbolt0"
TB4_MTU="1500"
DIAG_PORT="22"
OUT_DIR="./rendered-tb4-diag"
DO_VALIDATE=0

usage() {
    cat <<'EOF'
NullG v3.2 Appendix A — TB4/USB4 PQ Diagnostic Harness Renderer (DEV-ONLY)

WARNING: Strictly opt-in Gate 0A-0C bring-up profile. NEVER enable in public v0.1 images.

Required arguments:
  --local-ip <ipv4>       Target host P2P IPv4 address (RFC1918/RFC6598/RFC3927 only)
  --peer-ip <ipv4>        Companion host P2P IPv4 address (same subnet as --local-ip)
  --user <username>       Non-root target login username allowed over diagnostic SSH
  --pubkey <file|key>     Path to dedicated Gate 0 ssh-ed25519 .pub file (or raw key line)

Optional arguments:
  --prefix-len <24..31>   P2P subnet prefix length (default: 30)
  --iface <ifname>        Network interface name (default: thunderbolt0; e.g. USB-C Ethernet fallback)
  --mtu <68..65522>       Link MTU in bytes (default: 1500; use 62000 to match Windows USB4 P2P default)
  --port <1..65535>       TCP port for diagnostic sshd (default: 22)
  --out-dir <dir>         Output staging directory (default: ./rendered-tb4-diag)
  --validate              Run Linux `sshd -t` and `nft -c -f` checks against rendered artifacts
  -h, --help              Show this help text
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'WARN: %s\n' "$*" >&2
}

require_value() {
    local opt="$1"
    local argc="$2"
    if (( argc < 2 )); then
        die "Option ${opt} requires a value."
    fi
}

parse_ipv4_octets() {
    local ip="$1"
    local octet_re='^(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])$'
    local o1 o2 o3 o4 extra

    IFS='.' read -r o1 o2 o3 o4 extra <<< "${ip}"
    if [[ -n "${extra:-}" || -z "${o1:-}" || -z "${o2:-}" || -z "${o3:-}" || -z "${o4:-}" ]]; then
        return 1
    fi
    if [[ ! "${o1}" =~ ${octet_re} || ! "${o2}" =~ ${octet_re} || ! "${o3}" =~ ${octet_re} || ! "${o4}" =~ ${octet_re} ]]; then
        return 1
    fi
    return 0
}

ipv4_to_u32() {
    local o1 o2 o3 o4
    IFS='.' read -r o1 o2 o3 o4 <<< "$1"
    printf '%u\n' "$(( (o1 << 24) | (o2 << 16) | (o3 << 8) | o4 ))"
}

validate_p2p_ipv4() {
    local label="$1"
    local ip="$2"
    local o1 o2 o3 o4

    if [[ "${ip}" == *"/"* ]]; then
        die "${label} must be a bare IPv4 address without CIDR suffix (use --prefix-len instead): ${ip}"
    fi
    if ! parse_ipv4_octets "${ip}"; then
        die "${label} is not a valid dotted-decimal IPv4 address: ${ip}"
    fi

    IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"

    # Reject unspecified (0.x), loopback (127.x), multicast/reserved (>=224.x)
    if (( o1 == 0 )); then
        die "${label} rejects unspecified/zero network addresses (never bind wildcard): ${ip}"
    fi
    if (( o1 == 127 )); then
        die "${label} cannot be a loopback address: ${ip}"
    fi
    if (( o1 >= 224 )); then
        die "${label} cannot be a multicast, reserved, or broadcast address: ${ip}"
    fi

    # Permit strictly RFC 1918, RFC 6598 (shared address space), or RFC 3927 (link-local)
    local is_private=0
    if (( o1 == 10 )); then
        is_private=1
    elif (( o1 == 172 && o2 >= 16 && o2 <= 31 )); then
        is_private=1
    elif (( o1 == 192 && o2 == 168 )); then
        is_private=1
    elif (( o1 == 100 && o2 >= 64 && o2 <= 127 )); then
        is_private=1
    elif (( o1 == 169 && o2 == 254 )); then
        is_private=1
    fi

    if (( is_private == 0 )); then
        die "${label} must be in RFC 1918, RFC 6598, or RFC 3927 private/P2P space (public IPs are forbidden): ${ip}"
    fi
}

validate_subnet_pair() {
    local local_ip="$1"
    local peer_ip="$2"
    local prefix="$3"

    if [[ "${local_ip}" == "${peer_ip}" ]]; then
        die "--local-ip and --peer-ip must be distinct addresses on the P2P link."
    fi

    local local_u32 peer_u32 mask local_net peer_net local_bcast peer_bcast
    local_u32="$(ipv4_to_u32 "${local_ip}")"
    peer_u32="$(ipv4_to_u32 "${peer_ip}")"
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    local_net=$(( local_u32 & mask ))
    peer_net=$(( peer_u32 & mask ))
    local_bcast=$(( local_net | (~mask & 0xFFFFFFFF) ))
    peer_bcast=$(( peer_net | (~mask & 0xFFFFFFFF) ))

    if (( local_net != peer_net )); then
        die "--local-ip (${local_ip}) and --peer-ip (${peer_ip}) are not in the same /${prefix} subnet."
    fi

    if (( prefix <= 30 )); then
        if (( local_u32 == local_net || local_u32 == local_bcast )); then
            die "--local-ip (${local_ip}) cannot be the network or broadcast address of its /${prefix} subnet."
        fi
        if (( peer_u32 == peer_net || peer_u32 == peer_bcast )); then
            die "--peer-ip (${peer_ip}) cannot be the network or broadcast address of its /${prefix} subnet."
        fi
    fi
}

load_and_validate_pubkey() {
    local input="$1"
    local raw_line=""

    if [[ -f "${input}" ]]; then
        local line_count
        line_count="$(grep -cv '^[[:space:]]*$' "${input}" || true)"
        if (( line_count != 1 )); then
            die "--pubkey file must contain exactly one ssh-ed25519 public key line (found ${line_count}): ${input}"
        fi
        raw_line="$(grep -v '^[[:space:]]*$' "${input}" | tr -d '\r')"
    else
        raw_line="$(printf '%s' "${input}" | tr -d '\r')"
    fi

    if [[ "${raw_line}" == *$'\n'* ]]; then
        die "--pubkey must be a single line."
    fi
    if [[ "${raw_line}" == *"PRIVATE KEY"* ]]; then
        die "--pubkey appears to contain a PRIVATE KEY; supply only the .pub public key."
    fi

    local key_type key_blob key_comment
    read -r key_type key_blob key_comment <<< "${raw_line}"

    if [[ "${key_type:-}" != "ssh-ed25519" ]]; then
        die "--pubkey must be an ssh-ed25519 key (got '${key_type:-empty}'); RSA/ECDSA keys are rejected."
    fi
    if [[ -z "${key_blob:-}" || ! "${key_blob}" =~ ^[A-Za-z0-9+/=]+$ ]] || (( ${#key_blob} < 40 || ${#key_blob} > 256 )); then
        die "--pubkey contains an invalid base64 Ed25519 key blob."
    fi

    # Strip control characters from optional key comment
    key_comment="${key_comment:-nullg-gate0-diag}"
    key_comment="$(printf '%s' "${key_comment}" | tr -cd 'A-Za-z0-9._@+-')"
    if [[ -z "${key_comment}" ]]; then
        key_comment="nullg-gate0-diag"
    fi

    printf '%s %s %s\n' "${key_type}" "${key_blob}" "${key_comment}"
}

render_template() {
    local src="$1"
    local dst="$2"

    [[ -f "${src}" ]] || die "Missing template file: ${src}"

    sed \
        -e "s|@DIAG_IFACE@|${DIAG_IFACE}|g" \
        -e "s|@TB4_LOCAL_IP@|${LOCAL_IP}|g" \
        -e "s|@TB4_PEER_IP@|${PEER_IP}|g" \
        -e "s|@TB4_PREFIX_LEN@|${PREFIX_LEN}|g" \
        -e "s|@TB4_MTU@|${TB4_MTU}|g" \
        -e "s|@DIAG_PORT@|${DIAG_PORT}|g" \
        -e "s|@DIAG_USER@|${DIAG_USER}|g" \
        "${src}" > "${dst}"

    if grep -qE '@[A-Z0-9_]+@' "${dst}"; then
        die "Unresolved template placeholder detected in ${dst}"
    fi
}

run_linux_validation() {
    local out_root="$1"

    if [[ "$(uname -s)" != "Linux" ]]; then
        die "--validate requires a Linux host with OpenSSH 10.x (sshd) and nftables (nft); detected $(uname -s)."
    fi

    command -v sshd >/dev/null 2>&1 || die "--validate requires 'sshd' in PATH."
    command -v nft >/dev/null 2>&1 || die "--validate requires 'nft' in PATH."

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' RETURN

    # Validate sshd configuration syntax + mlkem768x25519-sha256 algorithm support
    if [[ "${out_root}" == "/" && -f "/etc/nullg-diag/ssh_host_ed25519_key" ]]; then
        sshd -t -f /etc/nullg-diag/sshd_config
    else
        command -v ssh-keygen >/dev/null 2>&1 || die "--validate requires 'ssh-keygen' to mint a temporary host key for staged validation."
        ssh-keygen -q -t ed25519 -N "" -f "${tmp_dir}/ssh_host_ed25519_key"
        cp "${out_root}/etc/nullg-diag/authorized_keys" "${tmp_dir}/authorized_keys"
        chmod 0600 "${tmp_dir}/authorized_keys"

        sed \
            -e "s|^HostKey /etc/nullg-diag/ssh_host_ed25519_key$|HostKey ${tmp_dir}/ssh_host_ed25519_key|" \
            -e "s|^AuthorizedKeysFile /etc/nullg-diag/authorized_keys$|AuthorizedKeysFile ${tmp_dir}/authorized_keys|" \
            -e "s|^PidFile /run/nullg-diag-tb4/sshd.pid$|PidFile ${tmp_dir}/sshd.pid|" \
            "${out_root}/etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf" > "${tmp_dir}/90-nullg-diag-tb4.conf"

        printf 'Include %s/90-nullg-diag-tb4.conf\n' "${tmp_dir}" > "${tmp_dir}/sshd_config"
        sshd -t -f "${tmp_dir}/sshd_config"
    fi
    printf '[OK] sshd -t passed (OpenSSH accepted mlkem768x25519-sha256 and strict bind %s:%s)\n' "${LOCAL_IP}" "${DIAG_PORT}"

    # Validate nftables drop-in syntax against kernel nf_tables
    local nft_file="${out_root}/etc/nftables.d/20-diag-tb4.nft"
    if ! nft -c -f "${nft_file}"; then
        die "nft -c -f failed on ${nft_file} (note: kernel dry-run requires root/CAP_NET_ADMIN)."
    fi
    printf '[OK] nft -c -f passed on %s\n' "${nft_file}"
}

while (( $# > 0 )); do
    case "$1" in
        --local-ip)
            require_value "$1" "$#"
            LOCAL_IP="$2"
            shift 2
            ;;
        --peer-ip)
            require_value "$1" "$#"
            PEER_IP="$2"
            shift 2
            ;;
        --user)
            require_value "$1" "$#"
            DIAG_USER="$2"
            shift 2
            ;;
        --pubkey)
            require_value "$1" "$#"
            PUBKEY_INPUT="$2"
            shift 2
            ;;
        --prefix-len)
            require_value "$1" "$#"
            PREFIX_LEN="$2"
            shift 2
            ;;
        --iface)
            require_value "$1" "$#"
            DIAG_IFACE="$2"
            shift 2
            ;;
        --mtu)
            require_value "$1" "$#"
            TB4_MTU="$2"
            shift 2
            ;;
        --port)
            require_value "$1" "$#"
            DIAG_PORT="$2"
            shift 2
            ;;
        --out-dir)
            require_value "$1" "$#"
            OUT_DIR="$2"
            shift 2
            ;;
        --validate)
            DO_VALIDATE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: $1 (use --help for usage)"
            ;;
    esac
done

# Validate required arguments
[[ -n "${LOCAL_IP}" ]] || die "Missing required argument: --local-ip"
[[ -n "${PEER_IP}" ]] || die "Missing required argument: --peer-ip"
[[ -n "${DIAG_USER}" ]] || die "Missing required argument: --user"
[[ -n "${PUBKEY_INPUT}" ]] || die "Missing required argument: --pubkey"

# Validate prefix length (24..31 for point-to-point / diagnostic subnets)
if [[ ! "${PREFIX_LEN}" =~ ^[0-9]+$ ]] || (( PREFIX_LEN < 24 || PREFIX_LEN > 31 )); then
    die "--prefix-len must be an integer between 24 and 31 (recommended: 30): ${PREFIX_LEN}"
fi

# Validate IPv4 addresses and subnet relationship
validate_p2p_ipv4 "--local-ip" "${LOCAL_IP}"
validate_p2p_ipv4 "--peer-ip" "${PEER_IP}"
validate_subnet_pair "${LOCAL_IP}" "${PEER_IP}" "${PREFIX_LEN}"

# Validate target user (non-root POSIX username)
if [[ "${DIAG_USER}" == "root" || "${DIAG_USER}" == "0" ]]; then
    die "--user cannot be root (PermitRootLogin is permanently disabled)."
fi
if [[ ! "${DIAG_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    die "--user must be a valid POSIX lowercase username: ${DIAG_USER}"
fi

# Validate interface name (Linux IFNAMSIZ <= 15, non-loopback, no wildcards)
if [[ "${DIAG_IFACE}" == "lo" ]]; then
    die "--iface cannot be loopback ('lo')."
fi
if [[ ! "${DIAG_IFACE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$ ]]; then
    die "--iface must be a valid Linux interface name (1-15 safe chars, no wildcards): ${DIAG_IFACE}"
fi

# Validate MTU (thunderbolt-net range: ETH_MIN_MTU=68 .. TBNET_MAX_MTU-ETH_HLEN=65522)
if [[ ! "${TB4_MTU}" =~ ^[0-9]+$ ]] || (( TB4_MTU < 68 || TB4_MTU > 65522 )); then
    die "--mtu must be an integer between 68 and 65522: ${TB4_MTU}"
fi

# Validate TCP port
if [[ ! "${DIAG_PORT}" =~ ^[0-9]+$ ]] || (( DIAG_PORT < 1 || DIAG_PORT > 65535 )); then
    die "--port must be an integer between 1 and 65535: ${DIAG_PORT}"
fi

# Validate Ed25519 public key
VALIDATED_PUBKEY="$(load_and_validate_pubkey "${PUBKEY_INPUT}")"

# Normalize output root
OUT_ROOT="${OUT_DIR%/}"
if [[ -z "${OUT_ROOT}" ]]; then
    OUT_ROOT="/"
fi
PREFIX_PATH=""
if [[ "${OUT_ROOT}" != "/" ]]; then
    PREFIX_PATH="${OUT_ROOT}"
fi

# Create target staging directory layout
mkdir -p \
    "${PREFIX_PATH}/etc/systemd/network" \
    "${PREFIX_PATH}/etc/nullg-diag/sshd_config.d" \
    "${PREFIX_PATH}/etc/systemd/system" \
    "${PREFIX_PATH}/etc/nftables.d"

# Render all 4 templates
render_template \
    "${TEMPLATE_DIR}/10-nullg-tb4.network.tmpl" \
    "${PREFIX_PATH}/etc/systemd/network/10-nullg-tb4.network"

render_template \
    "${TEMPLATE_DIR}/90-nullg-diag-tb4.conf.tmpl" \
    "${PREFIX_PATH}/etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf"

render_template \
    "${TEMPLATE_DIR}/nullg-diag-tb4.service.tmpl" \
    "${PREFIX_PATH}/etc/systemd/system/nullg-diag-tb4.service"

render_template \
    "${TEMPLATE_DIR}/20-diag-tb4.nft.tmpl" \
    "${PREFIX_PATH}/etc/nftables.d/20-diag-tb4.nft"

# Render isolated sshd entry config (keeps stock /etc/ssh/sshd_config untouched)
cat > "${PREFIX_PATH}/etc/nullg-diag/sshd_config" <<'EOF'
# NullG v3.2 Appendix A — Isolated Gate 0A-0C Diagnostic sshd Entry Config (DEV-ONLY)
# Stock /etc/ssh/sshd_config and sshd.service remain untouched and masked/disabled.
Include /etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf
EOF

# Render strictly peer-IP-scoped authorized_keys (no forwarding, no user-rc; PTY allowed for interactive triage)
(
    umask 077
    printf 'from="%s",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-user-rc %s\n' \
        "${PEER_IP}" "${VALIDATED_PUBKEY}" \
        > "${PREFIX_PATH}/etc/nullg-diag/authorized_keys"
)

chmod 0644 \
    "${PREFIX_PATH}/etc/systemd/network/10-nullg-tb4.network" \
    "${PREFIX_PATH}/etc/nullg-diag/sshd_config" \
    "${PREFIX_PATH}/etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf" \
    "${PREFIX_PATH}/etc/systemd/system/nullg-diag-tb4.service" \
    "${PREFIX_PATH}/etc/nftables.d/20-diag-tb4.nft"
chmod 0640 "${PREFIX_PATH}/etc/nullg-diag/authorized_keys"

printf '========================================================================\n'
printf 'NullG v3.2 Appendix A — Rendered Dev-Only Diagnostic Harness\n'
printf 'WARNING: Strictly opt-in for Gate 0A-0C. NEVER ship in public v0.1.\n'
printf '========================================================================\n'
printf 'Output root : %s\n' "${OUT_ROOT}"
printf 'Interface   : %s (MTU %s)\n' "${DIAG_IFACE}" "${TB4_MTU}"
printf 'Target IP   : %s/%s\n' "${LOCAL_IP}" "${PREFIX_LEN}"
printf 'Peer IP     : %s/%s\n' "${PEER_IP}" "${PREFIX_LEN}"
printf 'SSH Port    : %s (user: %s, KEX: mlkem768x25519-sha256)\n' "${DIAG_PORT}" "${DIAG_USER}"
printf '\nRendered files:\n'
printf '  - %s/etc/systemd/network/10-nullg-tb4.network\n' "${PREFIX_PATH}"
printf '  - %s/etc/nullg-diag/sshd_config\n' "${PREFIX_PATH}"
printf '  - %s/etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf\n' "${PREFIX_PATH}"
printf '  - %s/etc/nullg-diag/authorized_keys\n' "${PREFIX_PATH}"
printf '  - %s/etc/systemd/system/nullg-diag-tb4.service\n' "${PREFIX_PATH}"
printf '  - %s/etc/nftables.d/20-diag-tb4.nft\n' "${PREFIX_PATH}"

if (( DO_VALIDATE == 1 )); then
    printf '\nRunning Linux validation checks...\n'
    run_linux_validation "${OUT_ROOT}"
fi

if [[ "${DIAG_IFACE}" == thunderbolt* && "${TB4_MTU}" == "1500" ]]; then
    printf '\nNOTE (Windows USB4 P2P MTU Interop):\n'
    printf '  Windows usb4p2pnetadapter.sys defaults to MTU 62000 while Linux thunderbolt-net\n'
    printf '  defaults to 1500 (max 65522). Align both ends before testing ML-KEM-768 SSH:\n'
    printf '    - Option A: Re-render with --mtu 62000 to match Windows without changing Windows.\n'
    printf '    - Option B: Set the Windows USB4 P2P adapter MTU to 1500.\n'
fi

printf '\nTarget installation commands (run with interactive sudo-rs on target host):\n'
if [[ "${OUT_ROOT}" != "/" ]]; then
    cat <<EOF
  sudo install -d -o root -g root -m 0755 /etc/nullg-diag /etc/nullg-diag/sshd_config.d /etc/nftables.d
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/systemd/network/10-nullg-tb4.network" /etc/systemd/network/10-nullg-tb4.network
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/nullg-diag/sshd_config" /etc/nullg-diag/sshd_config
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf" /etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf
  sudo install -o root -g "\$(id -gn "${DIAG_USER}")" -m 0640 "${PREFIX_PATH}/etc/nullg-diag/authorized_keys" /etc/nullg-diag/authorized_keys
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/systemd/system/nullg-diag-tb4.service" /etc/systemd/system/nullg-diag-tb4.service
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/nftables.d/20-diag-tb4.nft" /etc/nftables.d/20-diag-tb4.nft
EOF
else
    cat <<EOF
  sudo chown root:"\$(id -gn "${DIAG_USER}")" /etc/nullg-diag/authorized_keys
  sudo chmod 0640 /etc/nullg-diag/authorized_keys
EOF
fi
cat <<EOF
  sudo ssh-keygen -t ed25519 -N "" -C "nullg-gate0-ephemeral-host" -f /etc/nullg-diag/ssh_host_ed25519_key
  sudo chmod 0600 /etc/nullg-diag/ssh_host_ed25519_key
  sudo sshd -t -f /etc/nullg-diag/sshd_config
  sudo nft -c -f /etc/nftables.d/20-diag-tb4.nft
  sudo systemctl daemon-reload
  sudo networkctl reload
  # Load firewall drop-in (reload /etc/nftables.conf if it includes /etc/nftables.d/*.nft;
  # otherwise load standalone during Gate 0A before net-policy-core is installed):
  sudo nft delete table inet nullg_filter 2>/dev/null || true
  sudo nft -f /etc/nftables.d/20-diag-tb4.nft
  # Start transiently for this boot (do NOT enable unless persisting across Gate 0C reboots):
  sudo systemctl start nullg-diag-tb4.service

Companion workstation SSH command (pinned strictly to PQ-hybrid ML-KEM-768 + X25519):
  ssh -vvv -p ${DIAG_PORT} \\
    -i <path-to-gate0-ed25519-key> \\
    -o IdentitiesOnly=yes \\
    -o KexAlgorithms=mlkem768x25519-sha256 \\
    -o HostKeyAlgorithms=ssh-ed25519 \\
    -o PubkeyAcceptedAlgorithms=ssh-ed25519 \\
    -o PasswordAuthentication=no \\
    -o KbdInteractiveAuthentication=no \\
    -o ForwardAgent=no \\
    -o ForwardX11=no \\
    -o ClearAllForwardings=yes \\
    -o AddressFamily=inet \\
    -o UserKnownHostsFile=<path-to-gate0-known_hosts> \\
    ${DIAG_USER}@${LOCAL_IP}
EOF
