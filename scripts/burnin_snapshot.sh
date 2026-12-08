#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 — Read-Only Daily Burn-In Telemetry Collector for Physical j516s
# Collects daily row metrics for docs/burnin/BURNIN_LOG.md without mutating state.

set -uo pipefail

echo "=== NullG Burn-In Daily Snapshot ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
echo "Kernel:    $(uname -r)"
echo "Mesa:      $(pacman -Q mesa-aurora 2>/dev/null || echo unknown)"
echo "Root mode: $(grep '^mode=' /run/nullg-overlayfs/state 2>/dev/null || findmnt -no FSTYPE,OPTIONS / | head -n1)"
echo "Target:    $(systemctl get-default 2>/dev/null || echo unknown)"
echo "Failed:    $(systemctl --failed --no-legend 2>/dev/null | wc -l) failed system unit(s)"
echo "zram:      $(swapon --show --noheadings 2>/dev/null | tr '\n' '; ' || echo none)"
echo "oomd:      $(systemctl is-active systemd-oomd 2>/dev/null || echo inactive)"
echo "opbroker:  socket=$(systemctl is-active nullg-opbroker.socket 2>/dev/null || echo inactive) service=$(systemctl is-active nullg-opbroker.service 2>/dev/null || echo inactive)"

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
  if nullg-gate0b-probe.sh --full --wrapper /usr/bin/nullg-confinement --format json >/tmp/.nullg-burnin-probe.json 2>/dev/null; then
    echo "Gate 0B probe: PASS ($(grep -o '"summary":{[^}]*}' /tmp/.nullg-burnin-probe.json || echo ok))"
  else
    echo "Gate 0B probe: CHECK /tmp/.nullg-burnin-probe.json"
  fi
  rm -f /tmp/.nullg-burnin-probe.json
fi

echo "Run \`sudo nullg-bootctl status\` and \`sudo nft list ruleset\` for ESP & firewall verification."
