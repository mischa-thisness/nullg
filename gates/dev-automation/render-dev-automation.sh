#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 Dev-Only Automation — USB Ethernet Initrd Unlock + Root-Only uinput Renderer
#
# WARNING — STRICTLY OPT-IN DEV PROFILE:
#   Renders:
#     1. Systemd-native initramfs TinySSH LUKS2 unlock over wired USB Ethernet
#        (PQ sntrup761x25519 + Ed25519 pubkey-only, peer-IP pinned via systemd
#        cgroup BPF, restricted unlock-only initrd shell, torn down automatically
#        at initrd-switch-root.target).
#     2. Root-only ydotoold uinput service (0700/0600 root:root) + grim verifier
#        (/usr/local/bin/nullg-dev-verify) for automated greeter/lockscreen tests.
#
#   Public NullG v0.1 images MUST NEVER enable or ship this profile.
#   Remove cleanly via: gates/dev-automation/teardown-dev-automation.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="${SCRIPT_DIR}/templates"
HELPER_DIR="${SCRIPT_DIR}/scripts"

INITRD_LOCAL_IP=""
INITRD_PEER_IP=""
INITRD_PREFIX_LEN="24"
INITRD_PORT="2222"
INITRD_MAC=""
INITRD_DRIVER="r8152"
INITRD_IFACE=""
PUBKEY_INPUT=""
UNLOCK_BIN=""
OUT_DIR="./rendered-dev-automation"
DO_VALIDATE=0

usage() {
    cat <<'EOF'
NullG v3.2 Dev-Only Automation Harness Renderer (USB Ethernet Initrd + grim/uinput)

WARNING: Strictly opt-in dev/CI profile. NEVER enable in public v0.1 images.

Required arguments:
  --initrd-local-ip <ipv4>   Target IPv4 in initramfs on USB Ethernet (private IPv4 only)
  --initrd-peer-ip <ipv4>    Companion workstation IPv4 allowed to unlock (same subnet)
  --pubkey <file|key>        Path to dedicated ssh-ed25519 .pub file (or raw bare key line)

Optional arguments:
  --prefix-len <16..31>      Subnet prefix length for USB Ethernet link (default: 24)
  --port <1..65535>          TCP port for initrd TinySSH socket (default: 2222)
  --mac <aa:bb:cc:dd:ee:ff>  Pin USB Ethernet adapter by hardware MAC (recommended)
  --driver <module>          Fallback kernel driver match when --mac omitted (default: r8152)
  --iface <ifname>           Explicit interface name match (overrides --driver when --mac omitted)
  --unlock-bin <path>        Path to compiled Rust nullg-initrd-unlock ELF binary (optional)
  --out-dir <dir>            Output staging directory (default: ./rendered-dev-automation)
  --validate                 Run Linux syntax & binary availability checks
  -h, --help                 Show this help text
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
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

validate_private_ipv4() {
    local label="$1"
    local ip="$2"
    local o1 o2 o3 o4

    if [[ "${ip}" == *"/"* ]]; then
        die "${label} must be a bare IPv4 address without CIDR suffix (use --prefix-len): ${ip}"
    fi
    if ! parse_ipv4_octets "${ip}"; then
        die "${label} is not a valid dotted-decimal IPv4 address: ${ip}"
    fi
    IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"

    if (( o1 == 0 || o1 == 127 || o1 >= 224 )); then
        die "${label} cannot be unspecified, loopback, multicast, or broadcast: ${ip}"
    fi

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
    elif (( (o1 == 192 && o2 == 0 && o3 == 2) || (o1 == 198 && o2 == 51 && o3 == 100) || (o1 == 203 && o2 == 0 && o3 == 113) )); then
        # Permit RFC 5737 TEST-NETs strictly for dry-run CI / self-tests
        is_private=1
    fi

    if (( is_private == 0 )); then
        die "${label} must be in RFC 1918, RFC 6598, RFC 3927, or RFC 5737 private/test space: ${ip}"
    fi
}

validate_subnet_pair() {
    local local_ip="$1"
    local peer_ip="$2"
    local prefix="$3"

    if [[ "${local_ip}" == "${peer_ip}" ]]; then
        die "--initrd-local-ip and --initrd-peer-ip must be distinct addresses."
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
        die "--initrd-local-ip (${local_ip}) and --initrd-peer-ip (${peer_ip}) are not in the same /${prefix} subnet."
    fi
    if (( prefix <= 30 )); then
        if (( local_u32 == local_net || local_u32 == local_bcast )); then
            die "--initrd-local-ip (${local_ip}) cannot be the network or broadcast address."
        fi
        if (( peer_u32 == peer_net || peer_u32 == peer_bcast )); then
            die "--initrd-peer-ip (${peer_ip}) cannot be the network or broadcast address."
        fi
    fi
}

load_bare_ed25519_pubkey() {
    local input="$1"
    local raw_line=""

    if [[ -f "${input}" ]]; then
        local line_count
        line_count="$(grep -cv '^[[:space:]]*$' "${input}" || true)"
        if (( line_count != 1 )); then
            die "--pubkey file must contain exactly one ssh-ed25519 line (found ${line_count}): ${input}"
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

    # TinySSH strictly requires bare `ssh-ed25519 <base64> [comment]` (no OpenSSH options prefix!)
    local key_type key_blob key_comment
    read -r key_type key_blob key_comment <<< "${raw_line}"
    if [[ "${key_type:-}" != "ssh-ed25519" ]]; then
        die "--pubkey must start with bare 'ssh-ed25519' (TinySSH rejects RSA/ECDSA and OpenSSH option prefixes): got '${key_type:-empty}'"
    fi
    if [[ -z "${key_blob:-}" || ! "${key_blob}" =~ ^[A-Za-z0-9+/=]+$ ]] || (( ${#key_blob} < 40 || ${#key_blob} > 256 )); then
        die "--pubkey contains an invalid base64 Ed25519 key blob."
    fi

    key_comment="${key_comment:-nullg-dev-initrd}"
    key_comment="$(printf '%s' "${key_comment}" | tr -cd 'A-Za-z0-9._@+-')"
    [[ -n "${key_comment}" ]] || key_comment="nullg-dev-initrd"

    printf '%s %s %s\n' "${key_type}" "${key_blob}" "${key_comment}"
}

render_template() {
    local src="$1"
    local dst="$2"
    [[ -f "${src}" ]] || die "Missing template file: ${src}"

    sed \
        -e "s|@INITRD_MATCH_LINE@|${INITRD_MATCH_LINE}|g" \
        -e "s|@INITRD_LOCAL_IP@|${INITRD_LOCAL_IP}|g" \
        -e "s|@INITRD_PEER_IP@|${INITRD_PEER_IP}|g" \
        -e "s|@INITRD_PREFIX_LEN@|${INITRD_PREFIX_LEN}|g" \
        -e "s|@INITRD_PORT@|${INITRD_PORT}|g" \
        "${src}" > "${dst}"

    if grep -qE '@[A-Z0-9_]+@' "${dst}"; then
        die "Unresolved template placeholder detected in ${dst}"
    fi
}

while (( $# > 0 )); do
    case "$1" in
        --initrd-local-ip) require_value "$1" "$#"; INITRD_LOCAL_IP="$2"; shift 2 ;;
        --initrd-peer-ip)  require_value "$1" "$#"; INITRD_PEER_IP="$2"; shift 2 ;;
        --prefix-len)      require_value "$1" "$#"; INITRD_PREFIX_LEN="$2"; shift 2 ;;
        --port)            require_value "$1" "$#"; INITRD_PORT="$2"; shift 2 ;;
        --mac)             require_value "$1" "$#"; INITRD_MAC="${2,,}"; shift 2 ;;
        --driver)          require_value "$1" "$#"; INITRD_DRIVER="$2"; shift 2 ;;
        --iface)           require_value "$1" "$#"; INITRD_IFACE="$2"; shift 2 ;;
        --pubkey)          require_value "$1" "$#"; PUBKEY_INPUT="$2"; shift 2 ;;
        --unlock-bin)      require_value "$1" "$#"; UNLOCK_BIN="$2"; shift 2 ;;
        --out-dir)         require_value "$1" "$#"; OUT_DIR="$2"; shift 2 ;;
        --validate)        DO_VALIDATE=1; shift ;;
        -h|--help)         usage; exit 0 ;;
        *)                 die "Unknown argument: $1 (use --help)" ;;
    esac
done

[[ -n "${INITRD_LOCAL_IP}" ]] || die "Missing required argument: --initrd-local-ip"
[[ -n "${INITRD_PEER_IP}" ]]  || die "Missing required argument: --initrd-peer-ip"
[[ -n "${PUBKEY_INPUT}" ]]    || die "Missing required argument: --pubkey"

if [[ ! "${INITRD_PREFIX_LEN}" =~ ^[0-9]+$ ]] || (( INITRD_PREFIX_LEN < 16 || INITRD_PREFIX_LEN > 31 )); then
    die "--prefix-len must be an integer between 16 and 31: ${INITRD_PREFIX_LEN}"
fi
if [[ ! "${INITRD_PORT}" =~ ^[0-9]+$ ]] || (( INITRD_PORT < 1 || INITRD_PORT > 65535 )); then
    die "--port must be an integer between 1 and 65535: ${INITRD_PORT}"
fi

validate_private_ipv4 "--initrd-local-ip" "${INITRD_LOCAL_IP}"
validate_private_ipv4 "--initrd-peer-ip"  "${INITRD_PEER_IP}"
validate_subnet_pair "${INITRD_LOCAL_IP}" "${INITRD_PEER_IP}" "${INITRD_PREFIX_LEN}"

if [[ -n "${INITRD_MAC}" ]]; then
    if [[ ! "${INITRD_MAC}" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]]; then
        die "--mac must be a colon-separated 6-octet MAC address (e.g. 02:00:5e:00:53:01): ${INITRD_MAC}"
    fi
    INITRD_MATCH_LINE="MACAddress=${INITRD_MAC}"
elif [[ -n "${INITRD_IFACE}" ]]; then
    if [[ "${INITRD_IFACE}" == "lo" ]] || [[ ! "${INITRD_IFACE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$ ]]; then
        die "--iface must be a valid non-loopback Linux interface name: ${INITRD_IFACE}"
    fi
    INITRD_MATCH_LINE="Name=${INITRD_IFACE}"
else
    if [[ ! "${INITRD_DRIVER}" =~ ^[a-zA-Z0-9_-]{1,32}$ ]]; then
        die "--driver must be a valid kernel driver name (e.g. r8152): ${INITRD_DRIVER}"
    fi
    INITRD_MATCH_LINE="Driver=${INITRD_DRIVER}"
fi

VALIDATED_PUBKEY="$(load_bare_ed25519_pubkey "${PUBKEY_INPUT}")"

OUT_ROOT="${OUT_DIR%/}"
[[ -n "${OUT_ROOT}" ]] || OUT_ROOT="/"
PREFIX_PATH=""
[[ "${OUT_ROOT}" != "/" ]] && PREFIX_PATH="${OUT_ROOT}"

mkdir -p \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh" \
    "${PREFIX_PATH}/etc/initcpio/install" \
    "${PREFIX_PATH}/etc/mkinitcpio.conf.d" \
    "${PREFIX_PATH}/etc/systemd/system" \
    "${PREFIX_PATH}/usr/lib/nullg/initrd" \
    "${PREFIX_PATH}/usr/local/bin"

render_template \
    "${TEMPLATE_DIR}/10-nullg-initrd-usbeth.network.tmpl" \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network"

render_template \
    "${TEMPLATE_DIR}/nullg-initrd-tinyssh.socket.tmpl" \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket"

render_template \
    "${TEMPLATE_DIR}/nullg-initrd-tinyssh@.service.tmpl" \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service"

render_template \
    "${TEMPLATE_DIR}/96-nullg-dev-initrd-ssh.conf.tmpl" \
    "${PREFIX_PATH}/etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf"

render_template \
    "${TEMPLATE_DIR}/nullg-dev-uinput.service.tmpl" \
    "${PREFIX_PATH}/etc/systemd/system/nullg-dev-uinput.service"

cp "${HELPER_DIR}/install-nullg-dev-initrd-ssh" "${PREFIX_PATH}/etc/initcpio/install/nullg-dev-initrd-ssh"
cp "${HELPER_DIR}/nullg-dev-verify.sh"          "${PREFIX_PATH}/usr/local/bin/nullg-dev-verify"

if [[ -z "${UNLOCK_BIN}" ]]; then
    REPO_CANDIDATE="$(cd "${SCRIPT_DIR}/../.." && pwd)/target/release/nullg-initrd-unlock"
    if [[ -x "${REPO_CANDIDATE}" ]]; then
        UNLOCK_BIN="${REPO_CANDIDATE}"
    elif [[ -x "/usr/lib/nullg/initrd/nullg-initrd-unlock" ]]; then
        UNLOCK_BIN="/usr/lib/nullg/initrd/nullg-initrd-unlock"
    fi
fi
if [[ -n "${UNLOCK_BIN}" ]]; then
    [[ -x "${UNLOCK_BIN}" ]] || die "--unlock-bin is not an executable file: ${UNLOCK_BIN}"
    cp "${UNLOCK_BIN}" "${PREFIX_PATH}/usr/lib/nullg/initrd/nullg-initrd-unlock"
    chmod 0755 "${PREFIX_PATH}/usr/lib/nullg/initrd/nullg-initrd-unlock"
fi

(
    umask 077
    printf '%s\n' "${VALIDATED_PUBKEY}" > "${PREFIX_PATH}/etc/nullg-initrd-ssh/authorized_keys"
)

chmod 0644 \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network" \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket" \
    "${PREFIX_PATH}/etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service" \
    "${PREFIX_PATH}/etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf" \
    "${PREFIX_PATH}/etc/systemd/system/nullg-dev-uinput.service" \
    "${PREFIX_PATH}/etc/initcpio/install/nullg-dev-initrd-ssh"
chmod 0600 "${PREFIX_PATH}/etc/nullg-initrd-ssh/authorized_keys"
chmod 0755 "${PREFIX_PATH}/usr/local/bin/nullg-dev-verify"

if (( DO_VALIDATE == 1 )); then
    bash -n "${PREFIX_PATH}/etc/initcpio/install/nullg-dev-initrd-ssh"
    bash -n "${PREFIX_PATH}/usr/local/bin/nullg-dev-verify"
    if [[ "$(uname -s)" == "Linux" ]]; then
        for bin in tinysshd tinysshd-makekey grim ydotool ydotoold; do
            if command -v "${bin}" >/dev/null 2>&1; then
                printf '[OK] found binary: %s\n' "$(command -v "${bin}")"
            else
                printf '[WARN] missing binary on target: %s (install: pacman -S tinyssh grim ydotool)\n' "${bin}" >&2
            fi
        done
    fi
fi

cat <<EOF
========================================================================
NullG v3.2 Dev-Only Automation Harness Rendered
WARNING: Strictly opt-in dev/CI profile. NEVER ship in public v0.1.
========================================================================
Output root       : ${OUT_ROOT}
Initrd USB Match  : ${INITRD_MATCH_LINE}
Initrd Unlock IP  : ${INITRD_LOCAL_IP}/${INITRD_PREFIX_LEN} (port ${INITRD_PORT})
Allowed Peer IP   : ${INITRD_PEER_IP}/32 (systemd cgroup BPF + Ed25519 pubkey)

Target installation (wrap with \`nullg-dev-guard\` on physical j516s):
  sudo systemd-run --wait --pipe --collect pacman -S --needed tinyssh grim ydotool
  sudo install -d -o root -g root -m 0700 /etc/nullg-initrd-ssh
  sudo install -d -o root -g root -m 0755 /etc/initcpio/install /usr/lib/nullg/initrd
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network" /etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket" /etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service" /etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service
  sudo install -o root -g root -m 0600 "${PREFIX_PATH}/etc/nullg-initrd-ssh/authorized_keys" /etc/nullg-initrd-ssh/authorized_keys
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/initcpio/install/nullg-dev-initrd-ssh" /etc/initcpio/install/nullg-dev-initrd-ssh
  sudo install -o root -g root -m 0755 "${PREFIX_PATH}/usr/lib/nullg/initrd/nullg-initrd-unlock" /usr/lib/nullg/initrd/nullg-initrd-unlock
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf" /etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf
  sudo install -o root -g root -m 0644 "${PREFIX_PATH}/etc/systemd/system/nullg-dev-uinput.service" /etc/systemd/system/nullg-dev-uinput.service
  sudo install -o root -g root -m 0755 "${PREFIX_PATH}/usr/local/bin/nullg-dev-verify" /usr/local/bin/nullg-dev-verify
  sudo tinysshd-makekey /etc/nullg-initrd-ssh/sshkeydir
  sudo tinysshd-printkey /etc/nullg-initrd-ssh/sshkeydir
  sudo systemd-run --wait --pipe --collect mkinitcpio -P
  sudo lsinitcpio /boot/initramfs-linux-aurora.img | grep -E 'tinysshd|nullg-initrd|r8152'
  sudo systemctl daemon-reload
  sudo systemctl enable --now nullg-dev-uinput.service
  # Sync updated initramfs into a staged NullG generation (preserves >=30% ESP headroom):
  sudo systemd-run --wait --pipe --collect nullg-update --skip-pacman
EOF
