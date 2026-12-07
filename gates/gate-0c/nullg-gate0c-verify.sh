#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 Gate 0C — Automated LUKS2 + btrfs-overlayfs Rollback Verifier
#
# Verifies on physical Apple Silicon (j516s) or test images:
#   1. Active root mount (Btrfs + subvol=root on normal boot OR overlay over
#      read-only Btrfs Snapper snapshot on rollback boot + aurora-btrfs-v1 layout)
#   2. Kernel/modules lockstep match (/usr/lib/modules/$(uname -r), Limine entry,
#      zero dtb_path directives, manifest SHA-256 verification when present)
#   3. ESP generation count <= 3 and ESP free space >= 30%
#   4. Stage 2 m1n1/boot.bin (+ boot.bin.old) preservation & read-only fsck.vfat -n
#   5. Snapper read-only snapshot integrity (btrfs property ro=true)
#   6. Confirmation state & aurora-ubootvar / LoaderEntryOneShot / LoaderEntrySelected
#   7. mkinitcpio btrfs-overlayfs hook & initramfs overlay.ko packing
#
# Strictly read-only (never modifies ESP, ubootefi.var, Snapper, or fstab).
# Emits human Markdown and optional machine JSON; exits non-zero if ANY check fails.
#
# Governing policy: docs/gates/GATE_0C_ROLLBACK.md (CNL-20261207-A518)

set -uo pipefail

PROG="${0##*/}"
EXPECT_MODE="auto"
ESP_DIR="/boot/efi"
MAX_GENERATIONS=3
MIN_ESP_FREE_PCT=30
REQUIRE_BOOT_OLD=0
JSON_OUT=""
MD_OUT=""
FORMAT="markdown"

declare -a RES_ID=()
declare -a RES_STATUS=()
declare -a RES_DETAIL=()

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

usage() {
  cat <<EOF
Usage: $PROG [OPTIONS]

Options:
  --expect-mode MODE      Expected boot mode: auto (default) | normal | rollback
  --esp DIR               ESP mountpoint (default: /boot/efi)
  --max-generations N     Max allowed ESP generations (default: 3)
  --min-esp-free-pct N    Min required free ESP percentage (default: 30)
  --require-boot-old      Treat missing m1n1/boot.bin.old as FAIL (default: WARN)
  --json-out FILE         Write machine-readable JSON report to FILE
  --md-out FILE           Write human-readable Markdown report to FILE
  --format FMT            Stdout format: markdown (default) | json
  -h, --help              Show this help text
EOF
}

record() {
  local id="$1" status="$2" detail="$3"
  RES_ID+=("$id")
  RES_STATUS+=("$status")
  RES_DETAIL+=("$detail")
  case "$status" in
    PASS) (( PASS_COUNT += 1 )) ;;
    FAIL) (( FAIL_COUNT += 1 )) ;;
    WARN) (( WARN_COUNT += 1 )) ;;
  esac
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

read_efivar_utf16() {
  local var_path="$1"
  [[ -r "$var_path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$var_path" <<'PY' 2>/dev/null
import sys
raw = open(sys.argv[1], "rb").read()
if len(raw) <= 4:
    sys.exit(1)
# First 4 bytes of efivarfs files are EFI variable attributes.
print(raw[4:].decode("utf-16le", "replace").rstrip("\x00"))
PY
    return $?
  fi
  return 1
}

# ==============================================================================
# 1. ACTIVE ROOT MOUNT & AURORA-BTRFS-V1 LAYOUT
# ==============================================================================
check_root_mount() {
  local fstype opts subvol detected_mode="unknown"
  fstype="$(findmnt -n -o FSTYPE / 2>/dev/null | tail -n 1 || echo unknown)"
  opts="$(findmnt -n -o OPTIONS / 2>/dev/null | tail -n 1 || true)"
  subvol="$(printf '%s' "$opts" | tr ',' '\n' | sed -n -E 's#^subvol=/*(.+)$#\1#p' | tail -n 1)"

  local state_file="/run/nullg-overlayfs/state"
  local state_mode="" state_subvol="" state_ro=""
  if [[ -r "$state_file" ]]; then
    state_mode="$(sed -n 's/^mode=//p' "$state_file" | tail -n 1)"
    state_subvol="$(sed -n 's/^lower_subvol=//p' "$state_file" | tail -n 1)"
    state_ro="$(sed -n 's/^lower_ro=//p' "$state_file" | tail -n 1)"
  fi

  if [[ "$fstype" == "overlay" ]]; then
    detected_mode="rollback"
  elif [[ "$fstype" == "btrfs" ]]; then
    detected_mode="normal"
  fi

  if [[ "$EXPECT_MODE" != "auto" && "$detected_mode" != "$EXPECT_MODE" ]]; then
    record "G0C-ROOT-MOUNT" "FAIL" "Expected mode='$EXPECT_MODE' but detected '$detected_mode' (fstype=$fstype, subvol=${subvol:-none}, state=$state_mode)"
    return
  fi

  if [[ "$detected_mode" == "normal" ]]; then
    if [[ "$subvol" == "root" ]] && [[ ",$opts," == *,rw,* ]]; then
      record "G0C-ROOT-MOUNT" "PASS" "Normal RW boot: fstype=btrfs, subvol=root, rw (state=${state_mode:-absent})"
    else
      record "G0C-ROOT-MOUNT" "FAIL" "Normal boot mismatch: fstype=$fstype, subvol='${subvol:-none}' (expected 'root'), opts=$opts"
    fi
  elif [[ "$detected_mode" == "rollback" ]]; then
    local lower_ok=0
    if [[ "$state_mode" == "rollback-overlay" && ( "$state_ro" == "true" || "$state_ro" == "forced" ) ]]; then
      lower_ok=1
    elif grep -q ' / btrfs ' /proc/self/mountinfo 2>/dev/null; then
      lower_ok=1
    fi
    # Confirm ephemeral overlay root is writable (using /tmp or /run is separate; check /var/tmp or root)
    local rw_ok=0
    [[ ",$opts," == *,rw,* ]] && rw_ok=1
    if (( lower_ok == 1 && rw_ok == 1 )); then
      record "G0C-ROOT-MOUNT" "PASS" "Rollback overlay boot: fstype=overlay (rw) over RO Btrfs subvol='${state_subvol:-mountinfo}' (state=$state_mode)"
    else
      record "G0C-ROOT-MOUNT" "FAIL" "Rollback overlay incomplete: lower_ok=$lower_ok rw_ok=$rw_ok state_mode='$state_mode' opts=$opts"
    fi
  else
    record "G0C-ROOT-MOUNT" "FAIL" "Unexpected root fstype='$fstype' (expected btrfs or overlay)"
  fi

  # Verify aurora-btrfs-v1 image-layout contract is preserved (root_subvolume=root)
  if [[ -r /etc/aurora/image-layout ]]; then
    local layout_subvol
    layout_subvol="$(sed -n 's/^root_subvolume=//p' /etc/aurora/image-layout | tail -n 1)"
    if [[ "$layout_subvol" == "root" ]]; then
      record "G0C-AURORA-LAYOUT" "PASS" "/etc/aurora/image-layout preserves root_subvolume=root"
    else
      record "G0C-AURORA-LAYOUT" "FAIL" "/etc/aurora/image-layout has root_subvolume='$layout_subvol' (expected 'root')"
    fi
  else
    record "G0C-AURORA-LAYOUT" "WARN" "/etc/aurora/image-layout absent (non-image or custom install)"
  fi

  # In rollback mode, check systemd-remount-fs.service did not fail on overlay root
  if [[ "$detected_mode" == "rollback" ]] && command -v systemctl >/dev/null 2>&1; then
    local remount_state
    remount_state="$(systemctl is-failed systemd-remount-fs.service 2>/dev/null || true)"
    if [[ "$remount_state" == "failed" ]]; then
      record "G0C-SYSTEMD-REMOUNT" "FAIL" "systemd-remount-fs.service failed under overlayfs (check ephemeral fstab sanitization)"
    else
      record "G0C-SYSTEMD-REMOUNT" "PASS" "systemd-remount-fs.service healthy under rollback overlayfs"
    fi
  fi
}

# ==============================================================================
# 2. KERNEL / MODULES LOCKSTEP & LIMINE CONFIG HYGIENE
# ==============================================================================
check_kernel_and_limine() {
  local krel
  krel="$(uname -r)"
  local moddir="/usr/lib/modules/$krel"

  if [[ -d "$moddir" && -f "$moddir/modules.dep" ]]; then
    local pkgbase="unknown"
    [[ -r "$moddir/pkgbase" ]] && pkgbase="$(< "$moddir/pkgbase")"
    record "G0C-KERNEL-LOCKSTEP" "PASS" "Running kernel '$krel' (pkgbase=$pkgbase) matches installed $moddir/modules.dep"
  else
    record "G0C-KERNEL-LOCKSTEP" "FAIL" "Kernel/modules mismatch: $moddir or modules.dep missing for uname -r='$krel'"
  fi

  # Check ESP/limine.conf exists, has ZERO dtb_path entries, and check manifests if present
  local limine_conf="$ESP_DIR/limine.conf"
  if [[ -r "$limine_conf" ]]; then
    if grep -Eqi '^[[:space:]]*dtb_path[[:space:]]*:' "$limine_conf"; then
      record "G0C-LIMINE-NO-DTB" "FAIL" "$limine_conf contains forbidden dtb_path directive (breaks Aura/U-Boot runtime devicetree fixups)"
    else
      record "G0C-LIMINE-NO-DTB" "PASS" "$limine_conf present with zero dtb_path directives"
    fi
  else
    record "G0C-LIMINE-NO-DTB" "FAIL" "$limine_conf not found or unreadable"
  fi

  # Optional SHA-256 verification of NullG generation manifests on ESP
  local manifest_count=0 manifest_bad=0 mf
  for mf in "$ESP_DIR"/NullG/gen-*/manifest.json; do
    [[ -r "$mf" ]] || continue
    (( manifest_count += 1 ))
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 - "$ESP_DIR" "$mf" <<'PY' >/dev/null 2>&1
import hashlib, json, os, sys
esp, mf = sys.argv[1], sys.argv[2]
m = json.load(open(mf, "r", encoding="utf-8"))
for pk, sk in (("esp_image_path", "esp_image_sha256"), ("esp_initramfs_path", "esp_initramfs_sha256"), ("esp_uki_path", "esp_uki_sha256")):
    p, expected = m.get(pk), m.get(sk)
    if not p:
        continue
    full = os.path.join(esp, p.lstrip("/"))
    if not os.path.isfile(full):
        sys.exit(1)
    if expected and len(expected) == 64:
        h = hashlib.sha256(open(full, "rb").read()).hexdigest()
        if h != expected.lower():
            sys.exit(1)
PY
      then
        (( manifest_bad += 1 ))
      fi
    fi
  done
  if (( manifest_count > 0 )); then
    if (( manifest_bad == 0 )); then
      record "G0C-MANIFEST-INTEGRITY" "PASS" "All $manifest_count ESP generation manifest(s) verified (files present & SHA-256 matched)"
    else
      record "G0C-MANIFEST-INTEGRITY" "FAIL" "$manifest_bad of $manifest_count ESP generation manifest(s) failed file/SHA-256 verification"
    fi
  else
    record "G0C-MANIFEST-INTEGRITY" "WARN" "No ESP/NullG/gen-*/manifest.json files staged yet"
  fi
}

# ==============================================================================
# 3. ESP GENERATION COUNT (<= 3) & FREE SPACE (>= 30%)
# ==============================================================================
check_esp_quota() {
  if ! mountpoint -q "$ESP_DIR" 2>/dev/null; then
    record "G0C-ESP-HEADROOM" "FAIL" "ESP is not mounted at $ESP_DIR"
    record "G0C-ESP-GENERATIONS" "FAIL" "Cannot count generations: $ESP_DIR not mounted"
    return
  fi

  local df_line total_b used_b avail_b free_pct total_mib avail_mib
  df_line="$(df -B1 --output=size,used,avail "$ESP_DIR" 2>/dev/null | tail -n 1)"
  read -r total_b used_b avail_b <<< "$df_line"
  if [[ "$total_b" =~ ^[0-9]+$ && "$avail_b" =~ ^[0-9]+$ && "$total_b" -gt 0 ]]; then
    free_pct=$(( avail_b * 100 / total_b ))
    total_mib=$(( total_b / 1048576 ))
    avail_mib=$(( avail_b / 1048576 ))
    if (( free_pct >= MIN_ESP_FREE_PCT )); then
      record "G0C-ESP-HEADROOM" "PASS" "ESP free: ${avail_mib} MiB / ${total_mib} MiB (${free_pct}% >= ${MIN_ESP_FREE_PCT}%)"
    else
      record "G0C-ESP-HEADROOM" "FAIL" "ESP free headroom too low: ${avail_mib} MiB / ${total_mib} MiB (${free_pct}% < ${MIN_ESP_FREE_PCT}%)"
    fi
  else
    record "G0C-ESP-HEADROOM" "FAIL" "Could not parse df byte counts for $ESP_DIR"
  fi

  # Count NullG generation slots plus any active Aurora/limine/<pkgbase> slots holding kernels
  local gens=() d
  for d in "$ESP_DIR"/NullG/gen-*; do
    [[ -d "$d" ]] && gens+=("NullG/$(basename "$d")")
  done
  for d in "$ESP_DIR"/Aurora/limine/*; do
    [[ -d "$d" ]] || continue
    if [[ -f "$d/Image" || -f "$d/linux.efi" ]]; then
      gens+=("Aurora/$(basename "$d")")
    fi
  done

  local gen_count="${#gens[@]}"
  if (( gen_count == 0 )); then
    record "G0C-ESP-GENERATIONS" "FAIL" "Zero kernel generations found under $ESP_DIR/NullG/ or $ESP_DIR/Aurora/limine/"
  elif (( gen_count <= MAX_GENERATIONS )); then
    record "G0C-ESP-GENERATIONS" "PASS" "Active ESP generations: $gen_count <= $MAX_GENERATIONS (${gens[*]})"
  else
    record "G0C-ESP-GENERATIONS" "FAIL" "Active ESP generations exceeded quota: $gen_count > $MAX_GENERATIONS (${gens[*]})"
  fi
}

# ==============================================================================
# 4. STAGE 2 BACKUP (m1n1/boot.bin.old) & READ-ONLY fsck.vfat -n
# ==============================================================================
check_stage2_and_vfat() {
  local stage2_active="" stage2_old=""
  if [[ -f "$ESP_DIR/m1n1/boot-ctxr.bin" ]]; then
    stage2_active="$ESP_DIR/m1n1/boot-ctxr.bin"
    stage2_old="$ESP_DIR/m1n1/boot-ctxr.bin.old"
  elif [[ -f "$ESP_DIR/m1n1/boot.bin" ]]; then
    stage2_active="$ESP_DIR/m1n1/boot.bin"
    stage2_old="$ESP_DIR/m1n1/boot.bin.old"
  fi

  if [[ -z "$stage2_active" ]]; then
    record "G0C-STAGE2-BACKUP" "FAIL" "Missing Stage 2 binary ($ESP_DIR/m1n1/boot.bin or boot-ctxr.bin)"
  elif [[ -s "$stage2_old" ]]; then
    record "G0C-STAGE2-BACKUP" "PASS" "Active Stage 2 ($(basename "$stage2_active")) and fallback backup ($(basename "$stage2_old")) preserved"
  elif (( REQUIRE_BOOT_OLD )); then
    record "G0C-STAGE2-BACKUP" "FAIL" "Fallback Stage 2 backup missing: $stage2_old"
  else
    record "G0C-STAGE2-BACKUP" "WARN" "Active Stage 2 present ($(basename "$stage2_active")), but $stage2_old not yet created (created on first Stage 2 update)"
  fi

  # Strictly read-only fsck.vfat -n check
  if mountpoint -q "$ESP_DIR" 2>/dev/null; then
    local esp_dev
    esp_dev="$(findmnt -no SOURCE "$ESP_DIR" 2>/dev/null || true)"
    if [[ -b "$esp_dev" ]] && command -v fsck.vfat >/dev/null 2>&1; then
      local fsck_out="" fsck_rc=0
      fsck_out="$(fsck.vfat -n "$esp_dev" 2>&1)" || fsck_rc=$?
      if (( fsck_rc == 0 )); then
        record "G0C-ESP-FSCK-RO" "PASS" "fsck.vfat -n $esp_dev clean (exit 0)"
      elif printf '%s' "$fsck_out" | grep -qi 'Dirty bit is set'; then
        # Linux vfat sets the dirty bit while mounted RW; distinguish from structural FAT corruption
        if printf '%s' "$fsck_out" | grep -Eqi 'cluster|orphan|truncated|corrupt|free cluster summary wrong'; then
          record "G0C-ESP-FSCK-RO" "FAIL" "fsck.vfat -n $esp_dev found FAT errors beyond dirty bit (rc=$fsck_rc)"
        else
          record "G0C-ESP-FSCK-RO" "WARN" "fsck.vfat -n $esp_dev reports live RW mount dirty bit only (clear via umount && fsck.vfat -a before reboot)"
        fi
      else
        record "G0C-ESP-FSCK-RO" "FAIL" "fsck.vfat -n $esp_dev failed (rc=$fsck_rc): $(printf '%s' "$fsck_out" | tr '\n' ' ' | cut -c1-160)"
      fi
    else
      record "G0C-ESP-FSCK-RO" "WARN" "fsck.vfat unavailable or ESP device '$esp_dev' unreadable (run as root)"
    fi
  fi
}

# ==============================================================================
# 5. SNAPPER READ-ONLY SNAPSHOT INTEGRITY
# ==============================================================================
check_snapper_snapshots() {
  local ro_count=0 rw_leak=0 snap prop
  for snap in /.snapshots/*/snapshot; do
    [[ -d "$snap" ]] || continue
    if command -v btrfs >/dev/null 2>&1; then
      prop="$(btrfs property get -ts "$snap" ro 2>/dev/null || true)"
      if [[ "$prop" == *"ro=true"* ]]; then
        (( ro_count += 1 ))
      elif [[ "$prop" == *"ro=false"* ]]; then
        (( rw_leak += 1 ))
      fi
    fi
  done

  if (( ro_count > 0 )); then
    if (( rw_leak > 0 )); then
      record "G0C-SNAPPER-RO" "WARN" "Found $ro_count read-only snapshot(s) under /.snapshots, plus $rw_leak writable snapshot(s)"
    else
      record "G0C-SNAPPER-RO" "PASS" "Verified $ro_count immutable read-only Btrfs snapshot(s) under /.snapshots (ro=true)"
    fi
  else
    record "G0C-SNAPPER-RO" "FAIL" "No read-only Btrfs snapshots found under /.snapshots/*/snapshot"
  fi
}

# ==============================================================================
# 6. CONFIRMATION STATE & AURORA-UBOOTVAR / LIMINE EFIVARS
# ==============================================================================
check_confirmation_and_ubootvar() {
  local ubootvar_bin="/usr/lib/aurora/aurora-ubootvar"
  local var_store="$ESP_DIR/ubootefi.var"

  if [[ -r "$var_store" ]]; then
    if [[ -x "$ubootvar_bin" ]]; then
      local show_out="" show_rc=0
      show_out="$("$ubootvar_bin" --store "$var_store" show 2>&1)" || show_rc=$?
      if (( show_rc == 0 )); then
        local oneshot
        oneshot="$("$ubootvar_bin" --store "$var_store" oneshot get 2>/dev/null || true)"
        if [[ -z "$oneshot" ]]; then
          record "G0C-UBOOTVAR-STATE" "PASS" "$var_store CRC32 valid; LoaderEntryOneShot is cleanly cleared"
        else
          record "G0C-UBOOTVAR-STATE" "WARN" "$var_store CRC32 valid, but LoaderEntryOneShot is still armed ('$oneshot')"
        fi
      else
        record "G0C-UBOOTVAR-STATE" "FAIL" "aurora-ubootvar failed to parse $var_store (CRC32/format error)"
      fi
    else
      record "G0C-UBOOTVAR-STATE" "WARN" "$var_store exists, but $ubootvar_bin is not installed"
    fi
  else
    record "G0C-UBOOTVAR-STATE" "WARN" "$var_store absent (pure /boot/efi atomic-rename fallback mode or pre-U-Boot store)"
  fi

  # Check Limine volatile LoaderEntrySelected efivar (reads work even though writes return EFI_UNSUPPORTED)
  local selected_var="/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
  local selected_val=""
  if selected_val="$(read_efivar_utf16 "$selected_var")"; then
    record "G0C-LIMINE-SELECTED" "PASS" "Booted via Limine (LoaderEntrySelected='$selected_val')"
  else
    record "G0C-LIMINE-SELECTED" "WARN" "LoaderEntrySelected efivar unreadable (non-Limine boot or efivarfs unmounted)"
  fi

  # Check confirmation state file
  if [[ -r "$ESP_DIR/NullG/state.json" ]]; then
    record "G0C-CONFIRM-STATE" "PASS" "NullG confirmation state file present: $ESP_DIR/NullG/state.json"
  elif [[ -r "$ESP_DIR/Aurora/limine/state" ]]; then
    local astate
    astate="$(tr -d '\r\n' < "$ESP_DIR/Aurora/limine/state")"
    record "G0C-CONFIRM-STATE" "PASS" "Upstream Aurora Limine state file present: $ESP_DIR/Aurora/limine/state ($astate)"
  else
    record "G0C-CONFIRM-STATE" "FAIL" "No confirmation state file found ($ESP_DIR/NullG/state.json or $ESP_DIR/Aurora/limine/state)"
  fi
}

# ==============================================================================
# 7. MKINITCPIO btrfs-overlayfs HOOK & INITRAMFS PACKING
# ==============================================================================
check_initramfs_hook() {
  local hook_enabled=0
  if grep -Eq 'btrfs-overlayfs' /etc/mkinitcpio.conf /etc/mkinitcpio.conf.d/*.conf 2>/dev/null; then
    hook_enabled=1
  fi

  local img="/boot/initramfs-linux-aurora.img"
  if (( hook_enabled == 0 )); then
    record "G0C-INITRAMFS-HOOK" "FAIL" "btrfs-overlayfs is not enabled in /etc/mkinitcpio.conf or /etc/mkinitcpio.conf.d/*"
    return
  fi

  if [[ -r "$img" ]] && command -v lsinitcpio >/dev/null 2>&1; then
    local listing has_mod=0 has_unit=0
    listing="$(lsinitcpio "$img" 2>/dev/null || true)"
    printf '%s\n' "$listing" | grep -Eq 'overlay\.ko' && has_mod=1
    printf '%s\n' "$listing" | grep -Eq 'nullg-btrfs-overlayfs\.service|hooks/btrfs-overlayfs' && has_unit=1
    if (( has_mod == 1 && has_unit == 1 )); then
      record "G0C-INITRAMFS-HOOK" "PASS" "$img contains overlay.ko* and nullg-btrfs-overlayfs initrd hook"
    else
      record "G0C-INITRAMFS-HOOK" "FAIL" "$img missing overlay packing (has_overlay_ko=$has_mod, has_hook_unit=$has_unit) — run mkinitcpio -P"
    fi
  else
    record "G0C-INITRAMFS-HOOK" "WARN" "btrfs-overlayfs configured, but could not inspect $img via lsinitcpio"
  fi
}

# ==============================================================================
# REPORT EMISSION
# ==============================================================================
emit_json() {
  local overall="PASS"
  (( FAIL_COUNT > 0 )) && overall="FAIL"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"

  printf '{\n'
  printf '  "gate": "0C",\n'
  printf '  "expect_mode": "%s",\n' "$(json_escape "$EXPECT_MODE")"
  printf '  "esp_dir": "%s",\n' "$(json_escape "$ESP_DIR")"
  printf '  "kernel_release": "%s",\n' "$(json_escape "$(uname -r)")"
  printf '  "timestamp_utc": "%s",\n' "$(json_escape "$ts")"
  printf '  "overall": "%s",\n' "$overall"
  printf '  "summary": { "pass": %d, "fail": %d, "warn": %d },\n' "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
  printf '  "checks": [\n'
  local i comma
  for (( i = 0; i < ${#RES_ID[@]}; i++ )); do
    comma=","
    (( i == ${#RES_ID[@]} - 1 )) && comma=""
    printf '    {"id": "%s", "status": "%s", "detail": "%s"}%s\n' \
      "$(json_escape "${RES_ID[$i]}")" \
      "$(json_escape "${RES_STATUS[$i]}")" \
      "$(json_escape "${RES_DETAIL[$i]}")" \
      "$comma"
  done
  printf '  ]\n'
  printf '}\n'
}

emit_markdown() {
  local overall="PASS"
  (( FAIL_COUNT > 0 )) && overall="FAIL"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"

  printf '# NullG Gate 0C Rollback Verification Report\n\n'
  printf -- '- **Expected Mode:** `%s`\n' "$EXPECT_MODE"
  printf -- '- **Kernel Release:** `%s`\n' "$(uname -r)"
  printf -- '- **ESP Mountpoint:** `%s`\n' "$ESP_DIR"
  printf -- '- **Timestamp (UTC):** `%s`\n' "$ts"
  printf -- '- **Overall Verdict:** **%s** (`%d` PASS, `%d` FAIL, `%d` WARN)\n\n' \
    "$overall" "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
  printf '| Check ID | Status | Detail |\n'
  printf '| :--- | :---: | :--- |\n'
  local i
  for (( i = 0; i < ${#RES_ID[@]}; i++ )); do
    printf '| `%s` | **%s** | %s |\n' "${RES_ID[$i]}" "${RES_STATUS[$i]}" "${RES_DETAIL[$i]}"
  done
}

# ==============================================================================
# ARGUMENT PARSING & MAIN
# ==============================================================================
while (( $# > 0 )); do
  case "$1" in
    --expect-mode)
      (( $# >= 2 )) || { printf '%s: --expect-mode requires auto|normal|rollback\n' "$PROG" >&2; exit 2; }
      EXPECT_MODE="$2"; shift 2 ;;
    --esp)
      (( $# >= 2 )) || { printf '%s: --esp requires a directory\n' "$PROG" >&2; exit 2; }
      ESP_DIR="$2"; shift 2 ;;
    --max-generations)
      (( $# >= 2 )) || { printf '%s: --max-generations requires an integer\n' "$PROG" >&2; exit 2; }
      MAX_GENERATIONS="$2"; shift 2 ;;
    --min-esp-free-pct)
      (( $# >= 2 )) || { printf '%s: --min-esp-free-pct requires an integer\n' "$PROG" >&2; exit 2; }
      MIN_ESP_FREE_PCT="$2"; shift 2 ;;
    --require-boot-old)
      REQUIRE_BOOT_OLD=1; shift ;;
    --json-out)
      (( $# >= 2 )) || { printf '%s: --json-out requires a file path\n' "$PROG" >&2; exit 2; }
      JSON_OUT="$2"; shift 2 ;;
    --md-out)
      (( $# >= 2 )) || { printf '%s: --md-out requires a file path\n' "$PROG" >&2; exit 2; }
      MD_OUT="$2"; shift 2 ;;
    --format)
      (( $# >= 2 )) || { printf '%s: --format requires markdown|json\n' "$PROG" >&2; exit 2; }
      FORMAT="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      printf '%s: unknown argument: %s\n' "$PROG" "$1" >&2; exit 2 ;;
  esac
done

case "$EXPECT_MODE" in
  auto|normal|rollback) ;;
  *) printf '%s: invalid --expect-mode "%s" (expected auto|normal|rollback)\n' "$PROG" "$EXPECT_MODE" >&2; exit 2 ;;
esac

check_root_mount
check_kernel_and_limine
check_esp_quota
check_stage2_and_vfat
check_snapper_snapshots
check_confirmation_and_ubootvar
check_initramfs_hook

if [[ -n "$JSON_OUT" ]]; then
  emit_json > "$JSON_OUT"
fi
if [[ -n "$MD_OUT" ]]; then
  emit_markdown > "$MD_OUT"
fi

if [[ "$FORMAT" == "json" ]]; then
  emit_json
else
  emit_markdown
fi

(( FAIL_COUNT == 0 ))
