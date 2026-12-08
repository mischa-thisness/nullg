#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 — Read-Only Daily Burn-In Telemetry Collector for Physical j516s
# Collects daily row metrics for docs/burnin/BURNIN_LOG.md without mutating state.
#
# Usage:
#   bash scripts/burnin_snapshot.sh                # Production default (strict --full Gate 0B)
#   bash scripts/burnin_snapshot.sh --sandbox-only # Run all 7 inside-sandbox escape probes only
#   bash scripts/burnin_snapshot.sh --dev-host     # Alias for --sandbox-only during local dev bring-up

set -uo pipefail

PROBE_MODE="full"
while (( $# > 0 )); do
  case "$1" in
    --sandbox-only|--dev-host) PROBE_MODE="sandbox-only"; shift ;;
    --full) PROBE_MODE="full"; shift ;;
    -h|--help)
      echo "Usage: $0 [--full | --sandbox-only | --dev-host]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

echo "=== NullG Burn-In Daily Snapshot ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
echo "Kernel:    $(uname -r)"
echo "Mesa:      $(pacman -Q mesa-aurora 2>/dev/null || echo unknown)"
echo "Root mode: $(grep '^mode=' /run/nullg-overlayfs/state 2>/dev/null || findmnt -no FSTYPE,OPTIONS / | head -n1)"
echo "Target:    $(systemctl get-default 2>/dev/null || echo unknown)"
echo "Failed:    $(systemctl --failed --no-legend 2>/dev/null | wc -l) failed system unit(s)"
echo "zram:      $(swapon --show --noheadings 2>/dev/null | tr '\n' '; ' || echo none)"
echo "oomd:      $(systemctl is-active systemd-oomd 2>/dev/null || echo inactive)"
echo "opbroker:  socket=$(systemctl is-active nullg-opbroker.socket 2>/dev/null || echo inactive) service=$(systemctl is-active nullg-opbroker.service 2>/dev/null || echo inactive)"
echo "boot-conf: $(systemctl is-enabled nullg-boot-confirm.service 2>/dev/null || echo disabled)"

if command -v journalctl >/dev/null 2>&1; then
  # Match actual GPU/DART/DCP faults/hangs/panics/wedges while excluding benign RTKit telemetry
  # (e.g., `brightness_changed`, `Using default table`, `clearing M3 reset`).
  gpu_faults="$(journalctl -k -b --no-pager 2>/dev/null \
    | grep -iE '\b(asahi|agx|aurora-g16|borealis|apple-dcp|apple-dart)\b.*\b(fault|hang|hung|wedge|wedged|panic|timeout|crash)\b' \
    | grep -ivE 'brightness_changed|Using default|LACS_ERROR|clearing M3 reset|mapped firmware crash storage' \
    | wc -l || true)"
  oom_kills="$(journalctl -b -u systemd-oomd --no-pager 2>/dev/null | grep -ic 'killed' || true)"
  echo "GPU faults (this boot): ${gpu_faults}"
  echo "oomd kills (this boot): ${oom_kills}"
fi

if command -v nullg-gate0b-probe.sh >/dev/null 2>&1 && [[ -x /usr/bin/nullg-confinement ]]; then
  tmp_json="$(mktemp /tmp/.nullg-burnin-probe.XXXXXX.json)"
  if nullg-gate0b-probe.sh "--${PROBE_MODE}" --wrapper /usr/bin/nullg-confinement --format json >"${tmp_json}" 2>/dev/null; then
    echo "Gate 0B probe (--${PROBE_MODE}): PASS ($(grep -o '"summary": {[^}]*}' "${tmp_json}" || echo ok))"
  else
    echo "Gate 0B probe (--${PROBE_MODE}): FAIL ($(grep -o '"summary": {[^}]*}' "${tmp_json}" || echo check))"
  fi
  rm -f "${tmp_json}"
fi

echo "Run \`sudo nullg-bootctl status\` and \`sudo nft list ruleset\` for ESP & firewall verification."
