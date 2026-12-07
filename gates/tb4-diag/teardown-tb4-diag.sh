#!/usr/bin/env bash
# NullG v3.2 Appendix A — TB4/USB4 Post-Quantum Diagnostic Harness Teardown
#
# WARNING — STRICTLY OPT-IN DEV PROFILE CLEANUP (POST-GATE 0A-0C):
#   Stops and disables nullg-diag-tb4.service, removes the diagnostic nftables
#   and systemd-networkd drop-ins, deletes /etc/nullg-diag (including ephemeral
#   host keys and authorized_keys), and verifies via `ss -tlnp` that ZERO SSH
#   listeners remain before returning to the default-deny NullG v0.1 baseline.
#
# Usage:
#   sudo gates/tb4-diag/teardown-tb4-diag.sh [--iface <ifname>] [--port <port>] [--dry-run]

set -euo pipefail

DRY_RUN=0
DIAG_IFACE=""
DIAG_PORT=""

UNIT_FILE="/etc/systemd/system/nullg-diag-tb4.service"
NETWORK_FILE="/etc/systemd/network/10-nullg-tb4.network"
NFT_DROPIN="/etc/nftables.d/20-diag-tb4.nft"
DIAG_DIR="/etc/nullg-diag"
RUN_DIR="/run/nullg-diag-tb4"
BASE_NFT_CONF="/etc/nftables.conf"

usage() {
    cat <<'EOF'
NullG v3.2 Appendix A — TB4/USB4 PQ Diagnostic Harness Teardown (DEV-ONLY)

Stops/disables nullg-diag-tb4.service, removes diagnostic nftables/networkd
drop-ins and /etc/nullg-diag/, reloads network/firewall state, and verifies
via `ss -tlnp` that zero SSH listeners remain.

Options:
  --iface <ifname>    Override diagnostic interface name (auto-detected from 10-nullg-tb4.network)
  --port <1..65535>   Override diagnostic SSH port (auto-detected from 90-nullg-diag-tb4.conf)
  --dry-run           Print planned actions without mutating system state
  -h, --help          Show this help text
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '[INFO] %s\n' "$*"
}

warn() {
    printf '[WARN] %s\n' "$*" >&2
}

run_cmd() {
    if (( DRY_RUN == 1 )); then
        printf '[DRY-RUN] %s\n' "$*"
    else
        "$@"
    fi
}

require_value() {
    local opt="$1"
    local argc="$2"
    if (( argc < 2 )); then
        die "Option ${opt} requires a value."
    fi
}

while (( $# > 0 )); do
    case "$1" in
        --iface)
            require_value "$1" "$#"
            DIAG_IFACE="$2"
            shift 2
            ;;
        --port)
            require_value "$1" "$#"
            DIAG_PORT="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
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

if (( DRY_RUN == 0 )) && [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    die "Must run as root (invoke via interactive sudo-rs, or pass --dry-run to preview)."
fi

# Auto-detect interface and port from installed configs before deleting them
if [[ -z "${DIAG_IFACE}" && -f "${NETWORK_FILE}" ]]; then
    DIAG_IFACE="$(awk -F= '/^Name=/{print $2; exit}' "${NETWORK_FILE}" | tr -d '[:space:]')"
fi
DIAG_IFACE="${DIAG_IFACE:-thunderbolt0}"

if [[ -z "${DIAG_PORT}" && -f "${DIAG_DIR}/sshd_config.d/90-nullg-diag-tb4.conf" ]]; then
    DIAG_PORT="$(awk '/^Port[[:space:]]+/{print $2; exit}' "${DIAG_DIR}/sshd_config.d/90-nullg-diag-tb4.conf" | tr -d '[:space:]')"
fi
DIAG_PORT="${DIAG_PORT:-22}"

if [[ ! "${DIAG_IFACE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$ ]]; then
    die "Invalid diagnostic interface name: ${DIAG_IFACE}"
fi
if [[ ! "${DIAG_PORT}" =~ ^[0-9]+$ ]] || (( DIAG_PORT < 1 || DIAG_PORT > 65535 )); then
    die "Invalid diagnostic port: ${DIAG_PORT}"
fi

info "Tearing down NullG Appendix A diagnostic profile (iface=${DIAG_IFACE}, port=${DIAG_PORT}, dry_run=${DRY_RUN})"

# 1. Stop, disable, and remove nullg-diag-tb4.service
if command -v systemctl >/dev/null 2>&1; then
    info "Stopping and disabling nullg-diag-tb4.service..."
    run_cmd systemctl stop nullg-diag-tb4.service || true
    run_cmd systemctl disable nullg-diag-tb4.service || true
fi

if [[ -e "${UNIT_FILE}" ]]; then
    info "Removing ${UNIT_FILE}..."
    run_cmd rm -f "${UNIT_FILE}"
fi

if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl daemon-reload || true
    run_cmd systemctl reset-failed nullg-diag-tb4.service || true
fi

# 2. Remove diagnostic nftables drop-in and purge any active DiagTb4 rule
if [[ -e "${NFT_DROPIN}" ]]; then
    info "Removing ${NFT_DROPIN}..."
    run_cmd rm -f "${NFT_DROPIN}"
fi

if command -v nft >/dev/null 2>&1; then
    if [[ -f "${BASE_NFT_CONF}" ]]; then
        if nft -c -f "${BASE_NFT_CONF}" >/dev/null 2>&1; then
            info "Reloading base ${BASE_NFT_CONF}..."
            run_cmd nft -f "${BASE_NFT_CONF}"
        else
            warn "Base ${BASE_NFT_CONF} did not pass 'nft -c -f'; purging only DiagTb4 rule handles from live table."
        fi
    fi

    # Explicitly delete any remaining live rule tagged with nullg-diag-tb4 while preserving input policy drop
    if nft list table inet nullg_filter >/dev/null 2>&1; then
        mapfile -t diag_handles < <(
            nft -a list chain inet nullg_filter input 2>/dev/null \
                | awk '/nullg-diag-tb4/ { for (i = 1; i <= NF; i++) if ($i == "handle") print $(i + 1) }'
        )
        for handle in "${diag_handles[@]}"; do
            if [[ "${handle}" =~ ^[0-9]+$ ]]; then
                info "Deleting live nftables rule handle ${handle} from inet nullg_filter input..."
                run_cmd nft delete rule inet nullg_filter input handle "${handle}"
            fi
        done
    fi
fi

# 3. Remove systemd-networkd drop-in and flush lingering static address on diagnostic link
if [[ -e "${NETWORK_FILE}" ]]; then
    info "Removing ${NETWORK_FILE}..."
    run_cmd rm -f "${NETWORK_FILE}"
fi

if command -v networkctl >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd.service; then
        info "Reloading systemd-networkd..."
        run_cmd networkctl reload || true
    fi
fi

if command -v ip >/dev/null 2>&1; then
    if ip link show dev "${DIAG_IFACE}" >/dev/null 2>&1; then
        info "Flushing diagnostic addresses on ${DIAG_IFACE}..."
        run_cmd ip addr flush dev "${DIAG_IFACE}" || true
    fi
fi

# 4. Delete /etc/nullg-diag (ephemeral host key, authorized_keys, sshd_config) and runtime dir
if [[ -e "${DIAG_DIR}" ]]; then
    info "Removing ${DIAG_DIR} (including ephemeral host key and authorized_keys)..."
    run_cmd rm -rf "${DIAG_DIR}"
fi
if [[ -e "${RUN_DIR}" ]]; then
    info "Removing ${RUN_DIR}..."
    run_cmd rm -rf "${RUN_DIR}"
fi

if (( DRY_RUN == 1 )); then
    info "Dry-run complete. Re-run without --dry-run via interactive sudo-rs to execute teardown."
    exit 0
fi

# 5. Strict Post-Teardown Verification Gate
info "Running post-teardown verification checks..."
FAILURES=0

for leftover in "${UNIT_FILE}" "${NETWORK_FILE}" "${NFT_DROPIN}" "${DIAG_DIR}"; do
    if [[ -e "${leftover}" ]]; then
        printf '[FAIL] Residual diagnostic artifact still present: %s\n' "${leftover}" >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] Removed: %s\n' "${leftover}"
    fi
done

if command -v systemctl >/dev/null 2>&1; then
    for svc in nullg-diag-tb4.service sshd.service sshd.socket; do
        if systemctl is-active --quiet "${svc}" 2>/dev/null; then
            printf '[FAIL] Service is still active: %s\n' "${svc}" >&2
            FAILURES=$(( FAILURES + 1 ))
        else
            printf '[PASS] Service inactive: %s\n' "${svc}"
        fi
    done
fi

if command -v ss >/dev/null 2>&1; then
    ss_output="$(ss -tlnp 2>&1 || true)"
    printf '\n--- Live TCP listeners (ss -tlnp) ---\n%s\n-------------------------------------\n' "${ss_output}"

    if printf '%s\n' "${ss_output}" | grep -qE '"sshd"|"sshd-session"|sshd'; then
        printf '[FAIL] An sshd listener is still running in ss -tlnp!\n' >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] Zero sshd processes listening in ss -tlnp\n'
    fi

    if printf '%s\n' "${ss_output}" | grep -qE ":${DIAG_PORT}[[:space:]]"; then
        printf '[FAIL] A TCP listener is still bound to port %s in ss -tlnp!\n' "${DIAG_PORT}" >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] Zero TCP listeners bound to diagnostic port %s\n' "${DIAG_PORT}"
    fi
else
    printf '[FAIL] Required verification tool `ss` (iproute2) not found in PATH.\n' >&2
    FAILURES=$(( FAILURES + 1 ))
fi

if command -v nft >/dev/null 2>&1; then
    nft_out="$(nft list ruleset 2>/dev/null || true)"
    if printf '%s\n' "${nft_out}" | grep -q 'nullg-diag-tb4'; then
        printf '[FAIL] Residual nullg-diag-tb4 rule found in live nftables ruleset!\n' >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] Zero nullg-diag-tb4 rules remain in live nftables ruleset\n'
    fi
fi

if (( FAILURES > 0 )); then
    die "Teardown verification failed with ${FAILURES} error(s). Inspect output above before proceeding."
fi

cat <<'EOF'

[OK] Target-side teardown and listener verification PASSED (zero residual SSH listeners).

Manual companion-workstation cleanup reminder:
  1. Remove the ephemeral Gate 0 key from ssh-agent (if loaded):
       ssh-add -d <path-to-gate0-ed25519-key>
  2. Delete the ephemeral Gate 0 Ed25519 keypair and temporary known_hosts:
       rm -f <path-to-gate0-ed25519-key> <path-to-gate0-ed25519-key>.pub <path-to-gate0-known_hosts>
  3. Optionally revert any temporary static IP/MTU configuration on the companion USB4 P2P adapter.
EOF
