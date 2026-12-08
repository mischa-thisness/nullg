#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 Dev-Only Automation Harness Teardown
#
# Completely removes:
#   1. Root-only ydotoold uinput automation service (/etc/systemd/system/nullg-dev-uinput.service)
#   2. Target verifier helper (/usr/local/bin/nullg-dev-verify)
#   3. Initramfs TinySSH hook, drop-in, unlock script, and ephemeral host keys
#   4. Rebuilds initramfs cleanly (`mkinitcpio -P`) and verifies via `lsinitcpio`
#      that ZERO tinysshd / initrd-ssh artifacts remain.
#
# Usage:
#   sudo gates/dev-automation/teardown-dev-automation.sh [--skip-mkinitcpio] [--dry-run]

set -euo pipefail

DRY_RUN=0
SKIP_MKINITCPIO=0

UINPUT_UNIT="/etc/systemd/system/nullg-dev-uinput.service"
UINPUT_RUN="/run/nullg-dev-uinput"
VERIFY_BIN="/usr/local/bin/nullg-dev-verify"
MKINIT_DROPIN="/etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf"
MKINIT_HOOK="/etc/initcpio/install/nullg-dev-initrd-ssh"
UNLOCK_BIN="/usr/lib/nullg/initrd/nullg-initrd-unlock"
INITRD_CFG_DIR="/etc/nullg-initrd-ssh"
INITRD_IMG="/boot/initramfs-linux-aurora.img"

usage() {
    cat <<'EOF'
NullG v3.2 Dev-Only Automation Harness Teardown

Removes initramfs TinySSH unlock hook + ephemeral host keys, root-only ydotoold
service, and /usr/local/bin/nullg-dev-verify, then rebuilds initramfs and
verifies zero residual initrd SSH or uinput artifacts remain.

Options:
  --skip-mkinitcpio   Remove files without running mkinitcpio -P (testing only)
  --dry-run           Print planned actions without mutating system state
  -h, --help          Show this help text
EOF
}

die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf '[INFO] %s\n' "$*"; }

run_cmd() {
    if (( DRY_RUN == 1 )); then
        printf '[DRY-RUN] %s\n' "$*"
    else
        "$@"
    fi
}

while (( $# > 0 )); do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --skip-mkinitcpio) SKIP_MKINITCPIO=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown argument: $1" ;;
    esac
done

if (( DRY_RUN == 0 )) && [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    die "Must run as root (invoke via interactive sudo-rs, or pass --dry-run)."
fi

info "Tearing down NullG Dev-Only Automation Harness (dry_run=${DRY_RUN})"

# 1. Stop, disable, and remove root-only uinput daemon
if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl stop nullg-dev-uinput.service || true
    run_cmd systemctl disable nullg-dev-uinput.service || true
fi
for p in "${UINPUT_UNIT}" "${VERIFY_BIN}" "${MKINIT_DROPIN}" "${MKINIT_HOOK}" "${UNLOCK_BIN}"; do
    if [[ -e "${p}" ]]; then
        info "Removing ${p}..."
        run_cmd rm -f "${p}"
    fi
done
for d in "${INITRD_CFG_DIR}" "${UINPUT_RUN}"; do
    if [[ -e "${d}" ]]; then
        info "Removing directory ${d}..."
        run_cmd rm -rf "${d}"
    fi
done

if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl daemon-reload || true
    run_cmd systemctl reset-failed nullg-dev-uinput.service || true
fi

# 2. Rebuild initramfs so TinySSH is completely purged from /boot/initramfs-linux-aurora.img
if (( SKIP_MKINITCPIO == 0 )) && command -v mkinitcpio >/dev/null 2>&1; then
    info "Rebuilding initramfs cleanly (mkinitcpio -P)..."
    run_cmd mkinitcpio -P
fi

if (( DRY_RUN == 1 )); then
    info "Dry-run complete."
    exit 0
fi

# 3. Strict post-teardown verification gate
FAILURES=0
for leftover in "${UINPUT_UNIT}" "${UINPUT_RUN}" "${VERIFY_BIN}" "${MKINIT_DROPIN}" "${MKINIT_HOOK}" "${UNLOCK_BIN}" "${INITRD_CFG_DIR}"; do
    if [[ -e "${leftover}" ]]; then
        printf '[FAIL] Residual dev-automation artifact present: %s\n' "${leftover}" >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] Removed: %s\n' "${leftover}"
    fi
done

if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet nullg-dev-uinput.service 2>/dev/null; then
        printf '[FAIL] nullg-dev-uinput.service is still active!\n' >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] nullg-dev-uinput.service inactive\n'
    fi
fi

if (( SKIP_MKINITCPIO == 0 )) && [[ -f "${INITRD_IMG}" ]] && command -v lsinitcpio >/dev/null 2>&1; then
    if lsinitcpio "${INITRD_IMG}" 2>/dev/null | grep -qE 'tinysshd|nullg-initrd|10-nullg-initrd-usbeth'; then
        printf '[FAIL] Residual initrd SSH artifact still found in %s!\n' "${INITRD_IMG}" >&2
        FAILURES=$(( FAILURES + 1 ))
    else
        printf '[PASS] Zero initrd SSH artifacts remain in %s\n' "${INITRD_IMG}"
    fi
fi

if (( FAILURES > 0 )); then
    die "Teardown verification failed with ${FAILURES} error(s)."
fi

printf '\n[OK] Dev-only automation harness completely removed and verified clean.\n'
printf 'NOTE: If you synced the dev initramfs into an ESP generation via nullg-update,\n'
printf '      stage and confirm a clean generation via `sudo nullg-update --skip-pacman`.\n'
