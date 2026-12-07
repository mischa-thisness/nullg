#!/usr/bin/env bash
# NullG Aurora v3.2 — Gate 0A Automated Smoke-Test & Telemetry Capture Script
# Target hardware: Mac15,7 (j516s, 16" MacBook Pro M3 Pro, G15S, 18 GB RAM, Linux aarch64)
# Governance: Executive Council Decision Record CNL-20261207-A518 (Gate 0A 48h Positive Control)
#
# Dry/non-destructive by default: does NOT suspend the machine unless --run-s2idle is passed,
# and does NOT spawn Wayland trace windows unless --capture-wayland is passed.

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
TIMESTAMP_UTC="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="./gate0a-report-${TIMESTAMP_UTC}"

RUN_S2IDLE=0
S2IDLE_CYCLES=5
S2IDLE_SECS=15
S2IDLE_METHOD="rtcwake"

CAPTURE_WAYLAND=0
WAYLAND_SECS=12

SECRET_TEST_MODE="check" # check | write | verify
EXPECTED_RES="3456x2234"
EXPECTED_SCALE="2"
EXPECTED_HZ_MIN="119"
EXPECTED_HZ_MAX="121"

GPU_FAULT_REGEX='((apple-drm|appledrm|apple[_-]dcp|asahi|agx|borealis|drm|gpu|iommu|dart).*(fault|error|hang|hung|wedged|timeout|timed out|crash|panic|oops|bug:|failed|reset|dead)|(fault|error|hang|wedged|timeout|crash|panic).*(apple-drm|appledrm|apple[_-]dcp|asahi|agx|borealis|drm|gpu|dart))'

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Automated Gate 0A physical j516s positive-control smoke test & telemetry collector.
Writes a timestamped report bundle (summary.md, summary.json, and raw diagnostic logs).

Options:
  --out-dir <path>             Output report bundle directory
                               (default: ./gate0a-report-<UTC>)
  --run-s2idle                 Opt-in: run automated s2idle sleep/wake cycles and
                               audit dmesg for 0 AGX3/Borealis/DRM/DCP/DART faults
                               (requires root/sudo for rtcwake and dmesg)
  --s2idle-cycles <N>          Number of s2idle cycles (default: 5)
  --s2idle-secs <N>            Seconds per rtcwake freeze cycle (default: 15)
  --s2idle-method <method>     Sleep trigger: rtcwake (default) | systemd-suspend
  --capture-wayland            Opt-in: capture WAYLAND_DEBUG=1 traces for Alacritty,
                               Chromium, and Antigravity and emit deduplicated
                               wayland-globals.json + wayland-globals.md
  --wayland-secs <N>           Capture window in seconds per app (default: 12)
  --secret-test-write          Store a non-secret persistence marker in oo7-daemon
                               (run before reboot to test pam_oo7 reboot persistence)
  --secret-test-verify         Verify the pre-reboot persistence marker from oo7-daemon
                               (run after reboot)
  -h, --help                   Show this help message

Examples:
  # Standard non-destructive Gate 0A smoke test inside niri:
  ${SCRIPT_NAME} --out-dir ~/gate0a-run1

  # Pre-reboot / post-reboot Secret Service (oo7-daemon) persistence proof:
  ${SCRIPT_NAME} --secret-test-write --out-dir ~/gate0a-secret-pre
  # ... reboot and log in via greetd ...
  ${SCRIPT_NAME} --secret-test-verify --out-dir ~/gate0a-secret-post

  # Capture Phase 1 empirical WAYLAND_DEBUG=1 bound protocol floor:
  ${SCRIPT_NAME} --capture-wayland --wayland-secs 12 --out-dir ~/gate0a-wayland

  # Opt-in 5-cycle s2idle sleep/wake GPU fault harness:
  sudo -E ${SCRIPT_NAME} --run-s2idle --s2idle-cycles 5 --s2idle-secs 15 --out-dir ~/gate0a-s2idle
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      [[ $# -ge 2 ]] || { echo "Error: --out-dir requires an argument" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --run-s2idle)
      RUN_S2IDLE=1
      shift
      ;;
    --s2idle-cycles)
      [[ $# -ge 2 ]] || { echo "Error: --s2idle-cycles requires an integer" >&2; exit 2; }
      S2IDLE_CYCLES="$2"
      shift 2
      ;;
    --s2idle-secs)
      [[ $# -ge 2 ]] || { echo "Error: --s2idle-secs requires an integer" >&2; exit 2; }
      S2IDLE_SECS="$2"
      shift 2
      ;;
    --s2idle-method)
      [[ $# -ge 2 ]] || { echo "Error: --s2idle-method requires rtcwake or systemd-suspend" >&2; exit 2; }
      S2IDLE_METHOD="$2"
      shift 2
      ;;
    --capture-wayland)
      CAPTURE_WAYLAND=1
      shift
      ;;
    --wayland-secs)
      [[ $# -ge 2 ]] || { echo "Error: --wayland-secs requires an integer" >&2; exit 2; }
      WAYLAND_SECS="$2"
      shift 2
      ;;
    --secret-test-write)
      SECRET_TEST_MODE="write"
      shift
      ;;
    --secret-test-verify)
      SECRET_TEST_MODE="verify"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "$S2IDLE_CYCLES" =~ ^[0-9]+$ ]] || [[ "$S2IDLE_CYCLES" -lt 1 ]]; then
  echo "Error: --s2idle-cycles must be a positive integer" >&2
  exit 2
fi
if ! [[ "$S2IDLE_SECS" =~ ^[0-9]+$ ]] || [[ "$S2IDLE_SECS" -lt 5 ]]; then
  echo "Error: --s2idle-secs must be an integer >= 5" >&2
  exit 2
fi
if ! [[ "$WAYLAND_SECS" =~ ^[0-9]+$ ]] || [[ "$WAYLAND_SECS" -lt 3 ]]; then
  echo "Error: --wayland-secs must be an integer >= 3" >&2
  exit 2
fi
if [[ "$S2IDLE_METHOD" != "rtcwake" && "$S2IDLE_METHOD" != "systemd-suspend" ]]; then
  echo "Error: --s2idle-method must be 'rtcwake' or 'systemd-suspend'" >&2
  exit 2
fi

# Resolve desktop user context cleanly even when invoked via `sudo -E`
DESKTOP_USER="${SUDO_USER:-$(id -un)}"
DESKTOP_UID="$(id -u "$DESKTOP_USER")"
DESKTOP_HOME="$(getent passwd "$DESKTOP_USER" | cut -d: -f6 || echo "${HOME}")"
DESKTOP_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/${DESKTOP_UID}}"
DESKTOP_DBUS_ADDR="${DBUS_SESSION_BUS_ADDRESS:-unix:path=${DESKTOP_RUNTIME_DIR}/bus}"

run_as_desktop_user() {
  if [[ "$(id -u)" -eq 0 && "$DESKTOP_USER" != "root" ]]; then
    sudo -u "$DESKTOP_USER" \
      env \
      HOME="$DESKTOP_HOME" \
      XDG_RUNTIME_DIR="$DESKTOP_RUNTIME_DIR" \
      DBUS_SESSION_BUS_ADDRESS="$DESKTOP_DBUS_ADDR" \
      WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
      NIRI_SOCKET="${NIRI_SOCKET:-}" \
      "$@"
  else
    env \
      HOME="$DESKTOP_HOME" \
      XDG_RUNTIME_DIR="$DESKTOP_RUNTIME_DIR" \
      DBUS_SESSION_BUS_ADDRESS="$DESKTOP_DBUS_ADDR" \
      "$@"
  fi
}

mkdir -p "$OUT_DIR/raw" "$OUT_DIR/wayland"
RESULTS_TSV="$OUT_DIR/raw/results.tsv"
: > "$RESULTS_TSV"

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
SKIP_COUNT=0

sanitize_tsv() {
  printf '%s' "$1" | tr '\t\r\n' '   ' | sed 's/  */ /g'
}

record_result() {
  local check_id="$1"
  local status="$2"
  local detail="$3"
  local clean_detail
  clean_detail="$(sanitize_tsv "$detail")"

  printf '%s\t%s\t%s\n' "$check_id" "$status" "$clean_detail" >> "$RESULTS_TSV"
  printf '[%-4s] %-34s %s\n' "$status" "$check_id" "$clean_detail"

  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
  esac
}

have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

read_dmesg() {
  if dmesg -T >/dev/null 2>&1; then
    dmesg -T
  elif dmesg >/dev/null 2>&1; then
    dmesg
  elif have_cmd journalctl; then
    journalctl -k -b --no-pager 2>/dev/null || true
  else
    return 1
  fi
}

# ---------------------------------------------------------------------------
# 1. Architecture & Native 16K Page Size (Zero userpages 4k Wrapping)
# ---------------------------------------------------------------------------
check_arch_and_pagesize() {
  local arch pagesize
  arch="$(uname -m)"
  pagesize="$(getconf PAGESIZE 2>/dev/null || echo unknown)"

  if [[ "$arch" == "aarch64" ]]; then
    record_result "arch.aarch64" "PASS" "uname -m = aarch64"
  else
    record_result "arch.aarch64" "FAIL" "Expected aarch64, got ${arch}"
  fi

  if [[ "$pagesize" == "16384" ]]; then
    record_result "pagesize.native_16k" "PASS" "getconf PAGESIZE = 16384 bytes (native 16K)"
  else
    record_result "pagesize.native_16k" "FAIL" "Expected 16384, got ${pagesize} (native 16K required)"
  fi

  if have_cmd userpages; then
    local up_status
    up_status="$(userpages --status 2>&1 || true)"
    printf '%s\n' "$up_status" > "$OUT_DIR/raw/userpages-status.txt"
    if grep -qiE '16384|16\s*Ki?B' <<< "$up_status" && ! grep -qiE 'active.*4k|current.*4096' <<< "$up_status"; then
      record_result "pagesize.userpages_status" "PASS" "userpages --status confirms 16K default (${up_status//$'\n'/; })"
    else
      record_result "pagesize.userpages_status" "WARN" "Inspect raw/userpages-status.txt: ${up_status//$'\n'/; }"
    fi
  else
    record_result "pagesize.userpages_status" "PASS" "aurora-userpages wrapper not active in shell (native 16K)"
  fi

  # Scan live processes for any `userpages 4k` wrapping on GUI apps
  local wrapped_procs=""
  local pid cmdline
  for pid in /proc/[0-9]*; do
    [[ -r "$pid/cmdline" ]] || continue
    cmdline="$(tr '\0' ' ' < "$pid/cmdline" 2>/dev/null || true)"
    if grep -qE 'userpages[[:space:]]+4k.*(antigravity|electron|chromium|alacritty|niri)' <<< "$cmdline"; then
      wrapped_procs+="${pid##*/}: ${cmdline}; "
    fi
  done

  if [[ -z "$wrapped_procs" ]]; then
    record_result "pagesize.no_userpages_4k_wrap" "PASS" "Zero userpages 4k wrappers detected on Antigravity/Chromium/Alacritty/niri"
  else
    record_result "pagesize.no_userpages_4k_wrap" "FAIL" "Detected forbidden userpages 4k wrapping: ${wrapped_procs}"
  fi
}

# ---------------------------------------------------------------------------
# 2. Kernel (linux-aurora), Limine, Mesa (AGX3 GLES + Borealis Vulkan), speakerguardd
# ---------------------------------------------------------------------------
check_kernel_gpu_and_hardware() {
  local krel cmdline
  krel="$(uname -r)"
  cmdline="$(cat /proc/cmdline 2>/dev/null || echo unavailable)"
  printf 'kernel=%s\ncmdline=%s\n' "$krel" "$cmdline" > "$OUT_DIR/raw/kernel.txt"

  local aurora_pkg=""
  aurora_pkg="$(pacman -Q linux-aurora 2>/dev/null || true)"
  if [[ "$krel" == *aurora* ]] || [[ -n "$aurora_pkg" && "$krel" == 7.3.* ]]; then
    record_result "kernel.linux_aurora" "PASS" "Running ${krel} (${aurora_pkg:-kernel})"
  else
    record_result "kernel.linux_aurora" "FAIL" "Expected linux-aurora kernel, got ${krel}"
  fi

  # Aurora Limine active & zero dtb_path check
  local limine_state="unknown"
  if have_cmd aurora-limine-migrate; then
    limine_state="$(aurora-limine-migrate --status 2>/dev/null || echo unknown)"
  fi
  local loader_var_found=0
  if compgen -G "/sys/firmware/efi/efivars/LoaderEntrySelected-*" >/dev/null 2>&1; then
    loader_var_found=1
  fi

  if [[ "$limine_state" == "switched" || "$limine_state" == "native" || "$loader_var_found" -eq 1 ]]; then
    record_result "boot.aurora_limine_active" "PASS" "Limine active (migrate_status=${limine_state}, LoaderEntrySelected=${loader_var_found})"
  else
    record_result "boot.aurora_limine_active" "WARN" "Limine not confirmed active (migrate_status=${limine_state}, LoaderEntrySelected=${loader_var_found})"
  fi

  if [[ -r /boot/efi/limine.conf ]]; then
    cp /boot/efi/limine.conf "$OUT_DIR/raw/limine.conf" 2>/dev/null || true
    if grep -qiE '^[[:space:]]*dtb_path:' /boot/efi/limine.conf; then
      record_result "boot.limine_no_dtb_path" "FAIL" "Forbidden dtb_path found in /boot/efi/limine.conf (must use Aura/U-Boot DT)"
    else
      record_result "boot.limine_no_dtb_path" "PASS" "/boot/efi/limine.conf omits dtb_path cleanly"
    fi
  else
    record_result "boot.limine_no_dtb_path" "SKIP" "/boot/efi/limine.conf not readable without root"
  fi

  # mesa-aurora package & global Zink override check
  if have_cmd pacman; then
    local mesa_pkg
    mesa_pkg="$(pacman -Q mesa-aurora 2>/dev/null || echo missing)"
    printf '%s\n' "$mesa_pkg" > "$OUT_DIR/raw/mesa-pkg.txt"
    if [[ "$mesa_pkg" == mesa-aurora* ]]; then
      record_result "gpu.mesa_aurora_pkg" "PASS" "Installed ${mesa_pkg}"
    else
      record_result "gpu.mesa_aurora_pkg" "FAIL" "mesa-aurora package not installed (${mesa_pkg})"
    fi
  else
    record_result "gpu.mesa_aurora_pkg" "SKIP" "pacman not available"
  fi

  if [[ "${GALLIUM_DRIVER:-}" == "zink" || "${MESA_LOADER_DRIVER_OVERRIDE:-}" == "zink" ]]; then
    record_result "gpu.native_agx3_no_zink_env" "FAIL" "Zink env override active (GALLIUM_DRIVER=${GALLIUM_DRIVER:-}, MESA_LOADER_DRIVER_OVERRIDE=${MESA_LOADER_DRIVER_OVERRIDE:-})"
  else
    record_result "gpu.native_agx3_no_zink_env" "PASS" "No global Zink override in environment"
  fi

  # Borealis Vulkan 1.4 verification
  if have_cmd vulkaninfo; then
    local vk_out
    vk_out="$(run_as_desktop_user vulkaninfo --summary 2>&1 || true)"
    printf '%s\n' "$vk_out" > "$OUT_DIR/raw/vulkaninfo-summary.txt"
    if grep -qiE 'apple|g15|agx|borealis|asahi|hk' <<< "$vk_out" && ! grep -qiE 'llvmpipe only' <<< "$vk_out"; then
      local dev_line api_line
      dev_line="$(grep -m1 -iE 'deviceName' <<< "$vk_out" | xargs || echo "Apple GPU")"
      api_line="$(grep -m1 -iE 'apiVersion' <<< "$vk_out" | xargs || echo "")"
      record_result "gpu.borealis_vulkan" "PASS" "Vulkan active (${dev_line}; ${api_line})"
    else
      record_result "gpu.borealis_vulkan" "FAIL" "No Apple/Borealis Vulkan device detected (see raw/vulkaninfo-summary.txt)"
    fi
  else
    record_result "gpu.borealis_vulkan" "WARN" "vulkaninfo not installed (install vulkan-tools)"
  fi

  # AGX3 GL/GLES verification (eglinfo preferred on pure Wayland; glxinfo optional fallback)
  if have_cmd eglinfo; then
    local egl_out
    egl_out="$(run_as_desktop_user eglinfo -B 2>&1 || true)"
    printf '%s\n' "$egl_out" > "$OUT_DIR/raw/eglinfo.txt"
    local rend_line
    rend_line="$(awk '/^(Wayland|GBM) platform:/{in_hw=1; next} /^(X11|Device|Surfaceless)/{in_hw=0} in_hw && /OpenGL.*renderer:/{print; exit}' <<< "$egl_out" | xargs || true)"
    if [[ -n "$rend_line" ]] && grep -qiE 'apple|agx|asahi|g15' <<< "$rend_line" && ! grep -qiE 'llvmpipe|softpipe|zink' <<< "$rend_line"; then
      record_result "gpu.agx3_gles" "PASS" "Native AGX3 EGL/GLES active (${rend_line})"
    elif grep -qiE 'OpenGL.*renderer:.*zink' <<< "$egl_out"; then
      record_result "gpu.agx3_gles" "WARN" "EGL reports Zink instead of native AGX3 Gallium (see raw/eglinfo.txt)"
    else
      record_result "gpu.agx3_gles" "WARN" "Could not confirm native AGX3 renderer in raw/eglinfo.txt"
    fi
  elif have_cmd glxinfo; then
    local glx_out
    glx_out="$(run_as_desktop_user glxinfo -B 2>&1 || true)"
    printf '%s\n' "$glx_out" > "$OUT_DIR/raw/glxinfo.txt"
    record_result "gpu.agx3_gles" "WARN" "eglinfo absent; captured glxinfo -B (pure Wayland expects eglinfo)"
  else
    record_result "gpu.agx3_gles" "WARN" "Neither eglinfo nor glxinfo installed (install mesa-utils)"
  fi

  # speakerguardd / speakerguardd-v2 / kernel speaker floor protection
  if systemctl is-active --quiet speakerguardd 2>/dev/null; then
    record_result "hw.speakerguardd" "PASS" "speakerguardd.service is active"
  elif systemctl is-active --quiet speakerguardd-v2 2>/dev/null; then
    record_result "hw.speakerguardd" "PASS" "speakerguardd-v2.service is active"
  elif systemctl is-active --quiet speakerguardd-v2-seat.path 2>/dev/null; then
    record_result "hw.speakerguardd" "PASS" "speakerguardd-v2-seat.path active (speakers held safely at kernel floor until aurora-speaker-upgrade run)"
  else
    local sg_match
    sg_match="$(systemctl list-units --type=service,path --state=active 'speakerguard*' --no-legend 2>/dev/null || true)"
    if [[ -n "$sg_match" ]]; then
      record_result "hw.speakerguardd" "PASS" "Active unit: ${sg_match}"
    else
      record_result "hw.speakerguardd" "FAIL" "speakerguardd is NOT active (speaker hardware protection required)"
    fi
  fi

  # NVRAM backlight-nits protection (systemd-backlight@backlight:apple-panel-bl masked/disabled)
  local bl_state
  bl_state="$(systemctl is-enabled 'systemd-backlight@backlight:apple-panel-bl.service' 2>/dev/null || true)"
  if [[ "$bl_state" == "masked" || "$bl_state" == "disabled" || "$bl_state" == "masked-runtime" ]]; then
    record_result "hw.apple_panel_backlight_guard" "PASS" "systemd-backlight@backlight:apple-panel-bl.service is ${bl_state}"
  else
    record_result "hw.apple_panel_backlight_guard" "WARN" "systemd-backlight@backlight:apple-panel-bl.service state='${bl_state:-static}' (mask to protect NVRAM backlight-nits)"
  fi
}

# ---------------------------------------------------------------------------
# 3. Stock niri Output (3456x2234@120Hz, scale=2), Zero XWayland, Zero Ambient Data-Control
# ---------------------------------------------------------------------------
check_niri_and_wayland() {
  # Detect NIRI_SOCKET if not already exported in environment
  if [[ -z "${NIRI_SOCKET:-}" ]]; then
    local found_sock
    found_sock="$(find "$DESKTOP_RUNTIME_DIR" -maxdepth 1 -type s -name 'niri.*.sock' 2>/dev/null | head -n1 || true)"
    if [[ -n "$found_sock" ]]; then
      export NIRI_SOCKET="$found_sock"
    fi
  fi

  if have_cmd niri && [[ -n "${NIRI_SOCKET:-}" ]]; then
    local outputs_json
    outputs_json="$(run_as_desktop_user niri msg -j outputs 2>&1 || true)"
    printf '%s\n' "$outputs_json" > "$OUT_DIR/raw/niri-outputs.json"

    if have_cmd python3 && grep -q '^{' <<< "$outputs_json"; then
      local parsed
      parsed="$(python3 - "$OUT_DIR/raw/niri-outputs.json" "$EXPECTED_RES" "$EXPECTED_SCALE" "$EXPECTED_HZ_MIN" "$EXPECTED_HZ_MAX" <<'PY'
import json, sys
path, exp_res, exp_scale, hz_min, hz_max = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
data = json.load(open(path))
ew, eh = (int(x) for x in exp_res.split("x"))
edp = data.get("eDP-1")
if edp is None:
    for k, v in data.items():
        if k.lower().startswith("edp"):
            edp = v
            break
if not edp:
    print("FAIL|No eDP output found in niri msg -j outputs")
    sys.exit(0)
cur_idx = edp.get("current_mode")
modes = edp.get("modes") or []
logical = edp.get("logical") or {}
scale = logical.get("scale")
if cur_idx is None or not (0 <= cur_idx < len(modes)):
    print(f"FAIL|eDP current_mode invalid ({cur_idx}); scale={scale}")
    sys.exit(0)
m = modes[cur_idx]
w, h = m.get("width"), m.get("height")
# niri reports refresh_rate in millihertz (e.g. 120000)
rr_mhz = m.get("refresh_rate", 0)
hz = rr_mhz / 1000.0 if rr_mhz > 1000 else float(rr_mhz)
ok_res = (w == ew and h == eh)
ok_hz = (hz_min <= hz <= hz_max)
ok_scale = (scale is not None and abs(float(scale) - exp_scale) < 1e-6)
status = "PASS" if (ok_res and ok_hz and ok_scale) else "FAIL"
print(f"{status}|eDP mode={w}x{h}@{hz:.3f}Hz scale={scale} (expected {exp_res}@120Hz scale={int(exp_scale)})")
PY
)"
      local st det
      st="${parsed%%|*}"
      det="${parsed#*|}"
      record_result "wayland.niri_edp_120hz_scale2" "$st" "$det"
    else
      local outputs_txt
      outputs_txt="$(run_as_desktop_user niri msg outputs 2>&1 || true)"
      printf '%s\n' "$outputs_txt" > "$OUT_DIR/raw/niri-outputs.txt"
      if grep -q "$EXPECTED_RES" <<< "$outputs_txt" && grep -qE '120\.' <<< "$outputs_txt" && grep -qE 'Scale: 2(\.0)?$' <<< "$outputs_txt"; then
        record_result "wayland.niri_edp_120hz_scale2" "PASS" "niri msg outputs matches ${EXPECTED_RES}@120Hz scale=2"
      else
        record_result "wayland.niri_edp_120hz_scale2" "FAIL" "Could not verify ${EXPECTED_RES}@120Hz scale=2 (see raw/niri-outputs.txt)"
      fi
    fi
  else
    record_result "wayland.niri_edp_120hz_scale2" "FAIL" "niri not running or NIRI_SOCKET unavailable in ${DESKTOP_RUNTIME_DIR}"
  fi

  # Zero XWayland / xwayland-satellite processes & DISPLAY unset
  local xw_procs
  xw_procs="$(pgrep -a -x 'Xwayland|xwayland-satellite' 2>/dev/null || true)"
  if [[ -z "$xw_procs" ]]; then
    if [[ -z "${DISPLAY:-}" ]]; then
      record_result "wayland.zero_xwayland" "PASS" "0 Xwayland/xwayland-satellite processes and DISPLAY is unset"
    else
      record_result "wayland.zero_xwayland" "WARN" "0 Xwayland processes, but DISPLAY=${DISPLAY} is set in shell"
    fi
  else
    record_result "wayland.zero_xwayland" "FAIL" "Forbidden XWayland process running: ${xw_procs//$'\n'/; }"
  fi

  # Zero ambient ext_data_control / wlr_data_control advertised globals
  if have_cmd wayland-info; then
    local wi_out
    wi_out="$(run_as_desktop_user wayland-info 2>&1 || true)"
    printf '%s\n' "$wi_out" > "$OUT_DIR/raw/wayland-info.txt"
    local dc_hits
    dc_hits="$(grep -E 'interface:.*(ext_data_control|wlr_data_control)' <<< "$wi_out" || true)"
    if [[ -z "$dc_hits" ]]; then
      record_result "wayland.no_ambient_data_control" "PASS" "Zero ext_data_control / wlr_data_control globals advertised"
    else
      record_result "wayland.no_ambient_data_control" "WARN" "Compositor advertises data_control (must be banned in Phase 1 nullg-wm): ${dc_hits//$'\n'/; }"
    fi
  else
    record_result "wayland.no_ambient_data_control" "SKIP" "wayland-info not installed (install wayland-utils)"
  fi
}

# ---------------------------------------------------------------------------
# 4. Antigravity v2.38.0, Chromium, agy, op, oo7-daemon, antigravity:// URI Handler
# ---------------------------------------------------------------------------
check_apps_secrets_and_oauth() {
  # Binary & version inventory
  local ag_bin ag_ver ch_ver agy_ver op_ver
  ag_bin="$(command -v antigravity 2>/dev/null || ([[ -x /opt/Antigravity/antigravity ]] && echo /opt/Antigravity/antigravity) || true)"
  if [[ -n "$ag_bin" ]]; then
    if [[ -r /opt/Antigravity/resources/app/package.json ]] && have_cmd python3; then
      ag_ver="$(python3 -c 'import json; d=json.load(open("/opt/Antigravity/resources/app/package.json")); print(d.get("version","unknown"))' 2>/dev/null || echo unknown)"
    else
      ag_ver="installed (${ag_bin})"
    fi
    record_result "apps.antigravity_present" "PASS" "Antigravity binary=${ag_bin}, version=${ag_ver}"
  else
    record_result "apps.antigravity_present" "FAIL" "Antigravity binary not found (/opt/Antigravity/antigravity or PATH)"
  fi

  # Verify chrome-sandbox permissions if present
  if [[ -f /opt/Antigravity/chrome-sandbox ]]; then
    local sb_stat
    sb_stat="$(stat -c '%u:%g %a' /opt/Antigravity/chrome-sandbox 2>/dev/null || echo unknown)"
    if [[ "$sb_stat" == "0:0 4755" ]]; then
      record_result "apps.antigravity_sandbox_perm" "PASS" "/opt/Antigravity/chrome-sandbox permissions = ${sb_stat}"
    else
      record_result "apps.antigravity_sandbox_perm" "WARN" "/opt/Antigravity/chrome-sandbox permissions = ${sb_stat} (expected 0:0 4755 unless userns-only)"
    fi
  fi

  if have_cmd chromium; then
    ch_ver="$(chromium --version 2>/dev/null | head -n1 || echo installed)"
    record_result "apps.chromium_present" "PASS" "${ch_ver}"
  else
    record_result "apps.chromium_present" "FAIL" "chromium not installed"
  fi

  if have_cmd alacritty; then
    record_result "apps.alacritty_present" "PASS" "$(alacritty --version 2>/dev/null | head -n1 || echo installed)"
  else
    record_result "apps.alacritty_present" "FAIL" "alacritty not installed"
  fi

  local agy_bin
  agy_bin="$(command -v agy 2>/dev/null || ([[ -x "${DESKTOP_HOME}/.local/bin/agy" ]] && echo "${DESKTOP_HOME}/.local/bin/agy") || true)"
  if [[ -n "$agy_bin" ]]; then
    agy_ver="$("$agy_bin" --version 2>/dev/null | head -n1 || echo installed)"
    record_result "apps.agy_cli_present" "PASS" "${agy_bin} (${agy_ver})"
  else
    record_result "apps.agy_cli_present" "WARN" "agy CLI not found in PATH or ~/.local/bin/agy"
  fi

  if have_cmd op; then
    op_ver="$(op --version 2>/dev/null | head -n1 || echo installed)"
    record_result "apps.op_cli_present" "PASS" "1Password CLI op v${op_ver}"
  else
    record_result "apps.op_cli_present" "WARN" "headless 1password-cli (op) not found in PATH"
  fi

  # Inspect live Antigravity & Chromium processes + flags files for Wayland Ozone & ZERO --no-sandbox
  local no_sandbox_hits=""
  local ag_live_ok=0 ch_live_ok=0 ag_live_seen=0 ch_live_seen=0
  local pid cmdline
  : > "$OUT_DIR/raw/gui-cmdlines.txt"
  for pid in /proc/[0-9]*; do
    [[ -r "$pid/cmdline" ]] || continue
    cmdline="$(tr '\0' ' ' < "$pid/cmdline" 2>/dev/null || true)"
    if grep -qiE '(^|/)antigravity([[:space:]]|$)' <<< "$cmdline"; then
      if grep -q -- '--no-sandbox' <<< "$cmdline"; then
        no_sandbox_hits+="antigravity(${pid##*/}) "
      fi
      if ! grep -q -- '--type=' <<< "$cmdline"; then
        ag_live_seen=1
        printf 'PID %s (antigravity): %s\n' "${pid##*/}" "$cmdline" >> "$OUT_DIR/raw/gui-cmdlines.txt"
        if grep -q -- '--ozone-platform=wayland' <<< "$cmdline" && grep -q -- '--password-store=gnome-libsecret' <<< "$cmdline"; then
          ag_live_ok=1
        fi
      fi
    elif grep -qiE '(^|/)chromium([[:space:]]|$)' <<< "$cmdline"; then
      if grep -q -- '--no-sandbox' <<< "$cmdline"; then
        no_sandbox_hits+="chromium(${pid##*/}) "
      fi
      if ! grep -q -- '--type=' <<< "$cmdline"; then
        ch_live_seen=1
        printf 'PID %s (chromium): %s\n' "${pid##*/}" "$cmdline" >> "$OUT_DIR/raw/gui-cmdlines.txt"
        if grep -q -- '--ozone-platform=wayland' <<< "$cmdline" && grep -q -- '--password-store=gnome-libsecret' <<< "$cmdline"; then
          ch_live_ok=1
        fi
      fi
    fi
  done

  # Also audit Chromium flags file
  local ch_flags="${DESKTOP_HOME}/.config/chromium-flags.conf"
  if [[ -r "$ch_flags" ]]; then
    cp "$ch_flags" "$OUT_DIR/raw/chromium-flags.conf" 2>/dev/null || true
    if grep -q -- '--no-sandbox' "$ch_flags"; then
      no_sandbox_hits+="chromium-flags.conf "
    fi
  fi

  if [[ -n "$no_sandbox_hits" ]]; then
    record_result "apps.zero_no_sandbox" "FAIL" "FORBIDDEN --no-sandbox detected in: ${no_sandbox_hits}"
  else
    record_result "apps.zero_no_sandbox" "PASS" "Zero --no-sandbox flags in live processes or chromium-flags.conf"
  fi

  if [[ "$ag_live_seen" -eq 1 ]]; then
    if [[ "$ag_live_ok" -eq 1 ]]; then
      record_result "apps.antigravity_wayland_flags" "PASS" "Live Antigravity process carries --ozone-platform=wayland & --password-store=gnome-libsecret"
    else
      record_result "apps.antigravity_wayland_flags" "FAIL" "Live Antigravity missing required Wayland/libsecret flags (see raw/gui-cmdlines.txt)"
    fi
  else
    record_result "apps.antigravity_wayland_flags" "WARN" "Antigravity not currently running; launch before final Gate 0A sign-off"
  fi

  if [[ "$ch_live_seen" -eq 1 ]]; then
    if [[ "$ch_live_ok" -eq 1 ]]; then
      record_result "apps.chromium_wayland_flags" "PASS" "Live Chromium browser process carries --ozone-platform=wayland & --password-store=gnome-libsecret"
    else
      record_result "apps.chromium_wayland_flags" "FAIL" "Live Chromium missing required Wayland/libsecret flags (see raw/gui-cmdlines.txt)"
    fi
  elif [[ -r "$ch_flags" ]] && grep -q -- '--ozone-platform=wayland' "$ch_flags" && grep -q -- '--password-store=gnome-libsecret' "$ch_flags"; then
    record_result "apps.chromium_wayland_flags" "PASS" "chromium-flags.conf configures --ozone-platform=wayland & --password-store=gnome-libsecret"
  else
    record_result "apps.chromium_wayland_flags" "WARN" "Chromium not running and ~/.config/chromium-flags.conf missing required flags"
  fi

  # antigravity:// URI handler & desktop entry check
  if have_cmd xdg-mime; then
    local handler
    handler="$(run_as_desktop_user xdg-mime query default x-scheme-handler/antigravity 2>/dev/null || true)"
    if [[ "$handler" == "antigravity.desktop" ]]; then
      local desktop_file=""
      for d in "${DESKTOP_HOME}/.local/share/applications/antigravity.desktop" \
               "/usr/local/share/applications/antigravity.desktop" \
               "/usr/share/applications/antigravity.desktop"; do
        if [[ -r "$d" ]]; then
          desktop_file="$d"
          break
        fi
      done
      if [[ -n "$desktop_file" ]]; then
        cp "$desktop_file" "$OUT_DIR/raw/antigravity.desktop" 2>/dev/null || true
        if grep -q -- '--no-sandbox' "$desktop_file"; then
          record_result "oauth.antigravity_uri_handler" "FAIL" "${desktop_file} contains forbidden --no-sandbox"
        elif grep -q -- '--ozone-platform=wayland' "$desktop_file" && grep -q -- '--password-store=gnome-libsecret' "$desktop_file"; then
          record_result "oauth.antigravity_uri_handler" "PASS" "x-scheme-handler/antigravity -> ${handler} (${desktop_file} verified)"
        else
          record_result "oauth.antigravity_uri_handler" "WARN" "Handler registered (${desktop_file}), but missing Wayland/libsecret flags in Exec="
        fi
      else
        record_result "oauth.antigravity_uri_handler" "WARN" "xdg-mime reports ${handler}, but .desktop file not found in standard paths"
      fi
    else
      record_result "oauth.antigravity_uri_handler" "FAIL" "Expected antigravity.desktop for x-scheme-handler/antigravity, got '${handler:-none}'"
    fi
  else
    record_result "oauth.antigravity_uri_handler" "FAIL" "xdg-mime not installed (install xdg-utils)"
  fi

  # xdg-desktop-portal active
  if run_as_desktop_user systemctl --user is-active --quiet xdg-desktop-portal.service 2>/dev/null; then
    record_result "oauth.xdg_desktop_portal" "PASS" "xdg-desktop-portal.service is active"
  else
    record_result "oauth.xdg_desktop_portal" "FAIL" "xdg-desktop-portal.service is NOT active"
  fi

  # oo7-daemon Secret Service (org.freedesktop.secrets) active + persistence marker test
  local oo7_unit_active=0 dbus_owner=""
  if run_as_desktop_user systemctl --user is-active --quiet oo7-daemon.service 2>/dev/null; then
    oo7_unit_active=1
  fi
  if have_cmd busctl; then
    dbus_owner="$(run_as_desktop_user busctl --user list --no-legend 2>/dev/null | awk '$1 == "org.freedesktop.secrets" && $2 != "-" { print $3 " (pid=" $2 ")"; exit }' || true)"
  fi

  if [[ "$oo7_unit_active" -eq 1 && -n "$dbus_owner" ]]; then
    record_result "secrets.oo7_daemon_active" "PASS" "oo7-daemon.service active; org.freedesktop.secrets owner=${dbus_owner}"
  elif [[ -n "$dbus_owner" ]]; then
    record_result "secrets.oo7_daemon_active" "WARN" "org.freedesktop.secrets owned (${dbus_owner}), but oo7-daemon.service unit not active"
  else
    record_result "secrets.oo7_daemon_active" "FAIL" "oo7-daemon / org.freedesktop.secrets is NOT active"
  fi

  # Reboot-persistence Secret Service marker test
  local state_dir="${DESKTOP_HOME}/.local/state/nullg-gate0a"
  local marker_file="${state_dir}/secret-marker.txt"
  local probe_attr_key="nullg_gate0a_probe"
  local probe_attr_val="reboot_persistence_v1"

  if have_cmd secret-tool; then
    case "$SECRET_TEST_MODE" in
      write)
        run_as_desktop_user mkdir -p "$state_dir"
        local token="nullg-gate0a-marker-${TIMESTAMP_UTC}-$$"
        if printf '%s' "$token" | run_as_desktop_user secret-tool store --label="NullG Gate 0A Persistence Probe" "$probe_attr_key" "$probe_attr_val" 2>/dev/null; then
          printf '%s\n' "$token" | run_as_desktop_user tee "$marker_file" >/dev/null
          record_result "secrets.persistence_marker" "PASS" "Stored non-secret persistence marker in oo7-daemon; reboot and run --secret-test-verify"
        else
          record_result "secrets.persistence_marker" "FAIL" "Failed to write persistence marker via secret-tool into org.freedesktop.secrets"
        fi
        ;;
      verify)
        if [[ ! -r "$marker_file" ]]; then
          record_result "secrets.persistence_marker" "FAIL" "Missing ${marker_file}; run --secret-test-write before reboot first"
        else
          local expected_tok actual_tok
          expected_tok="$(tr -d '\r\n' < "$marker_file")"
          actual_tok="$(run_as_desktop_user secret-tool lookup "$probe_attr_key" "$probe_attr_val" 2>/dev/null | tr -d '\r\n' || true)"
          if [[ -n "$expected_tok" && "$actual_tok" == "$expected_tok" ]]; then
            record_result "secrets.persistence_marker" "PASS" "Post-reboot Secret Service marker matched cleanly across reboot"
          else
            record_result "secrets.persistence_marker" "FAIL" "Post-reboot Secret Service lookup mismatch (keyring locked or did not persist)"
          fi
        fi
        ;;
      check)
        local probe_tok="nullg-gate0a-live-${TIMESTAMP_UTC}"
        if printf '%s' "$probe_tok" | run_as_desktop_user secret-tool store --label="NullG Gate 0A Live Check" "nullg_gate0a_live" "check" 2>/dev/null; then
          local readback
          readback="$(run_as_desktop_user secret-tool lookup "nullg_gate0a_live" "check" 2>/dev/null | tr -d '\r\n' || true)"
          run_as_desktop_user secret-tool clear "nullg_gate0a_live" "check" 2>/dev/null || true
          if [[ "$readback" == "$probe_tok" ]]; then
            record_result "secrets.persistence_marker" "PASS" "Live oo7-daemon store/lookup round-trip succeeded (use --secret-test-write + reboot + --secret-test-verify for reboot proof)"
          else
            record_result "secrets.persistence_marker" "FAIL" "Live oo7-daemon round-trip readback mismatch"
          fi
        else
          record_result "secrets.persistence_marker" "FAIL" "secret-tool store failed against org.freedesktop.secrets (keyring may be locked)"
        fi
        ;;
    esac
  else
    record_result "secrets.persistence_marker" "WARN" "secret-tool not installed (install libsecret for automated oo7 persistence probe)"
  fi
}

# ---------------------------------------------------------------------------
# 5. 18 GB Unified RAM Hygiene: zram + systemd-oomd + OOMScoreAdjust=-900
# ---------------------------------------------------------------------------
check_memory_and_oom() {
  local swapon_out
  swapon_out="$(swapon --show --noheadings 2>/dev/null || true)"
  printf '%s\n' "$swapon_out" > "$OUT_DIR/raw/swapon.txt"

  if grep -q '/dev/zram' <<< "$swapon_out"; then
    local algo="unknown"
    if [[ -r /sys/block/zram0/comp_algorithm ]]; then
      algo="$(cat /sys/block/zram0/comp_algorithm 2>/dev/null || echo unknown)"
    fi
    if grep -q '\[zstd\]' <<< "$algo"; then
      record_result "mem.zram_active" "PASS" "zram swap active with zstd (${swapon_out//$'\n'/; })"
    else
      record_result "mem.zram_active" "WARN" "zram swap active, but compression is not [zstd] (${algo})"
    fi
  else
    record_result "mem.zram_active" "FAIL" "No active /dev/zram swap device found"
  fi

  if systemctl is-active --quiet systemd-oomd.service 2>/dev/null; then
    record_result "mem.systemd_oomd_active" "PASS" "systemd-oomd.service is active"
  else
    record_result "mem.systemd_oomd_active" "FAIL" "systemd-oomd.service is NOT active"
  fi

  # Check compositor OOMScoreAdjust=-900 & ManagedOOMPreference=omit
  local niri_pid oom_adj oom_pref greetd_oom
  niri_pid="$(pgrep -u "$DESKTOP_UID" -x niri 2>/dev/null | head -n1 || true)"
  oom_pref="$(run_as_desktop_user systemctl --user show -p ManagedOOMPreference --value niri.service 2>/dev/null || echo unknown)"
  greetd_oom="$(systemctl show -p OOMScoreAdjust --value greetd.service 2>/dev/null || echo unknown)"

  if [[ -n "$niri_pid" && -r "/proc/${niri_pid}/oom_score_adj" ]]; then
    oom_adj="$(cat "/proc/${niri_pid}/oom_score_adj" 2>/dev/null || echo unknown)"
    if [[ "$oom_adj" =~ ^-?[0-9]+$ && "$oom_adj" -le -900 ]]; then
      record_result "mem.compositor_oom_protect" "PASS" "niri(pid=${niri_pid}) oom_score_adj=${oom_adj}, ManagedOOMPreference=${oom_pref}, greetd.OOMScoreAdjust=${greetd_oom}"
    elif [[ "$oom_pref" == "omit" ]]; then
      record_result "mem.compositor_oom_protect" "WARN" "niri ManagedOOMPreference=omit (oomd protected), but kernel oom_score_adj=${oom_adj} (expected -900; see niri-oomd.conf); greetd=${greetd_oom}"
    else
      record_result "mem.compositor_oom_protect" "FAIL" "niri(pid=${niri_pid}) oom_score_adj=${oom_adj} and ManagedOOMPreference=${oom_pref} (expected -900 / omit)"
    fi
  else
    record_result "mem.compositor_oom_protect" "WARN" "niri PID not readable; unit ManagedOOMPreference=${oom_pref}, greetd.OOMScoreAdjust=${greetd_oom}"
  fi
}

# ---------------------------------------------------------------------------
# 6. Opt-In 5-Cycle s2idle Sleep/Wake GPU Fault Harness (--run-s2idle)
# ---------------------------------------------------------------------------
run_s2idle_harness() {
  if [[ "$RUN_S2IDLE" -ne 1 ]]; then
    record_result "power.s2idle_cycles" "SKIP" "Dry-run default (pass --run-s2idle to run ${S2IDLE_CYCLES} automated s2idle cycles)"
    return 0
  fi

  if [[ "$(id -u)" -ne 0 ]]; then
    record_result "power.s2idle_cycles" "FAIL" "--run-s2idle requires root privileges (re-run with sudo -E)"
    return 0
  fi

  if [[ "$S2IDLE_METHOD" == "rtcwake" ]] && ! have_cmd rtcwake; then
    record_result "power.s2idle_cycles" "FAIL" "rtcwake not found (install util-linux or use --s2idle-method systemd-suspend)"
    return 0
  fi

  local mem_sleep_state
  mem_sleep_state="$(cat /sys/power/mem_sleep 2>/dev/null || echo unknown)"
  printf 'mem_sleep=%s\nmethod=%s\ncycles=%s\nsecs=%s\n' \
    "$mem_sleep_state" "$S2IDLE_METHOD" "$S2IDLE_CYCLES" "$S2IDLE_SECS" > "$OUT_DIR/raw/s2idle-meta.txt"

  local dmesg_before="$OUT_DIR/raw/dmesg-pre-s2idle.txt"
  local dmesg_after="$OUT_DIR/raw/dmesg-post-s2idle.txt"
  local s2idle_log="$OUT_DIR/raw/s2idle-cycles.log"
  : > "$s2idle_log"

  read_dmesg > "$dmesg_before" || true
  local base_faults
  base_faults="$(grep -iEc "$GPU_FAULT_REGEX" "$dmesg_before" || true)"

  local total_new_faults=0
  local vk_failures=0
  local i prev_lines cur_lines cycle_new_faults

  prev_lines="$(wc -l < "$dmesg_before")"

  for ((i = 1; i <= S2IDLE_CYCLES; i++)); do
    local t_start t_end
    t_start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '=== Cycle %d/%d start %s ===\n' "$i" "$S2IDLE_CYCLES" "$t_start" | tee -a "$s2idle_log"

    if [[ "$S2IDLE_METHOD" == "rtcwake" ]]; then
      # Explicitly triggers s2idle regardless of whether /sys/power/mem_sleep defaults to [deep]
      rtcwake -m freeze -s "$S2IDLE_SECS" >> "$s2idle_log" 2>&1
    else
      # systemd-suspend fallback: temporarily force s2idle if needed
      local saved_sleep=""
      if [[ -w /sys/power/mem_sleep ]] && ! grep -q '\[s2idle\]' /sys/power/mem_sleep; then
        saved_sleep="deep"
        echo s2idle > /sys/power/mem_sleep
      fi
      # Arm RTC wakealarm if available so systemd-suspend wakes automatically
      if [[ -w /sys/class/rtc/rtc0/wakealarm ]]; then
        echo 0 > /sys/class/rtc/rtc0/wakealarm
        echo "+${S2IDLE_SECS}" > /sys/class/rtc/rtc0/wakealarm
      fi
      systemctl suspend
      if [[ -n "$saved_sleep" && -w /sys/power/mem_sleep ]]; then
        echo "$saved_sleep" > /sys/power/mem_sleep || true
      fi
    fi

    sleep 3
    t_end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    local cycle_dmesg="$OUT_DIR/raw/dmesg-cycle-${i}.txt"
    read_dmesg > "$cycle_dmesg" || true
    cur_lines="$(wc -l < "$cycle_dmesg")"

    local delta_file="$OUT_DIR/raw/dmesg-delta-cycle-${i}.txt"
    if [[ "$cur_lines" -gt "$prev_lines" ]]; then
      tail -n +"$((prev_lines + 1))" "$cycle_dmesg" > "$delta_file"
    else
      : > "$delta_file"
    fi
    prev_lines="$cur_lines"

    cycle_new_faults="$(grep -iEc "$GPU_FAULT_REGEX" "$delta_file" || true)"
    total_new_faults=$((total_new_faults + cycle_new_faults))

    local vk_rc=0
    if have_cmd vulkaninfo; then
      if ! run_as_desktop_user vulkaninfo --summary > "$OUT_DIR/raw/vulkan-post-cycle-${i}.txt" 2>&1; then
        vk_rc=1
        vk_failures=$((vk_failures + 1))
      fi
    fi

    printf 'Cycle %d/%d end %s | new_gpu_faults=%d | vulkan_rc=%d\n' \
      "$i" "$S2IDLE_CYCLES" "$t_end" "$cycle_new_faults" "$vk_rc" | tee -a "$s2idle_log"
  done

  read_dmesg > "$dmesg_after" || true

  if [[ "$total_new_faults" -eq 0 && "$vk_failures" -eq 0 ]]; then
    record_result "power.s2idle_cycles" "PASS" "${S2IDLE_CYCLES}/${S2IDLE_CYCLES} s2idle cycles clean: 0 new AGX3/Borealis/DRM/DCP/DART faults (baseline=${base_faults}), 0 Vulkan probe errors"
  else
    record_result "power.s2idle_cycles" "FAIL" "Detected ${total_new_faults} new GPU/DRM faults and ${vk_failures} Vulkan probe failures across ${S2IDLE_CYCLES} s2idle cycles (see raw/dmesg-delta-cycle-*.txt)"
  fi
}

# ---------------------------------------------------------------------------
# 7. Opt-In WAYLAND_DEBUG=1 Protocol Floor Capture (--capture-wayland)
# ---------------------------------------------------------------------------
capture_wayland_traces() {
  if [[ "$CAPTURE_WAYLAND" -ne 1 ]]; then
    record_result "wayland.debug_protocol_trace" "SKIP" "Opt-in trace not requested (pass --capture-wayland to generate Phase 1 protocol floor JSON/MD)"
    return 0
  fi

  if [[ -z "${WAYLAND_DISPLAY:-}" ]]; then
    local found_wl
    found_wl="$(find "$DESKTOP_RUNTIME_DIR" -maxdepth 1 -type s -name 'wayland-*' ! -name '*.lock' -printf '%f\n' 2>/dev/null | head -n1 || true)"
    if [[ -n "$found_wl" ]]; then
      export WAYLAND_DISPLAY="$found_wl"
    fi
  fi

  if [[ -z "${WAYLAND_DISPLAY:-}" ]]; then
    record_result "wayland.debug_protocol_trace" "FAIL" "WAYLAND_DISPLAY unavailable in ${DESKTOP_RUNTIME_DIR}; run inside active niri session"
    return 0
  fi

  local captured_any=0

  local trace_tmp
  trace_tmp="$(mktemp -d /tmp/nullg-wl-trace.XXXXXX)"
  chmod 0777 "$trace_tmp"

  # Helper to run one bounded WAYLAND_DEBUG=client trace safely
  trace_one_app() {
    local app_name="$1"
    shift
    local log_file="$OUT_DIR/wayland/${app_name}.wayland.log"
    printf 'Capturing WAYLAND_DEBUG=client trace for %s (%ss)...\n' "$app_name" "$WAYLAND_SECS"
    # timeout returns 124 when cleanly terminating an interactive GUI app after capture window
    run_as_desktop_user env WAYLAND_DEBUG=client timeout -s INT "${WAYLAND_SECS}s" "$@" > /dev/null 2> "$log_file" || true
    if [[ -s "$log_file" ]]; then
      captured_any=1
    fi
  }

  if have_cmd alacritty; then
    trace_one_app "alacritty" alacritty
  fi
  if have_cmd chromium; then
    trace_one_app "chromium" chromium \
      "--user-data-dir=${trace_tmp}/chromium" \
      --ozone-platform=wayland \
      --enable-features=UseOzonePlatform,WaylandWindowDecorations \
      --password-store=gnome-libsecret \
      --new-window about:blank
  fi
  local ag_bin
  ag_bin="$(command -v antigravity 2>/dev/null || ([[ -x /opt/Antigravity/antigravity ]] && echo /opt/Antigravity/antigravity) || true)"
  if [[ -n "$ag_bin" ]]; then
    trace_one_app "antigravity" "$ag_bin" \
      "--user-data-dir=${trace_tmp}/antigravity" \
      --ozone-platform=wayland \
      --enable-features=UseOzonePlatform,WaylandWindowDecorations \
      --password-store=gnome-libsecret
  fi
  rm -rf "$trace_tmp"

  if [[ "$captured_any" -eq 0 ]]; then
    record_result "wayland.debug_protocol_trace" "FAIL" "No WAYLAND_DEBUG=1 trace output captured for Alacritty/Chromium/Antigravity"
    return 0
  fi

  if have_cmd python3; then
    python3 - "$OUT_DIR/wayland" "$OUT_DIR/wayland-globals.json" "$OUT_DIR/wayland-globals.md" <<'PY'
import glob, json, os, re, sys

wl_dir, json_out, md_out = sys.argv[1], sys.argv[2], sys.argv[3]
bind_re = re.compile(r'wl_registry[@#]\d+\.bind\(\s*\d+,\s*"([^"]+)",\s*(\d+)')
global_re = re.compile(r'wl_registry[@#]\d+\.global\(\s*\d+,\s*"([^"]+)",\s*(\d+)\s*\)')

v32_floor = {
    "wl_compositor", "wl_shm", "zwp_linux_dmabuf_v1", "wl_output", "wl_subcompositor",
    "wp_viewporter", "zxdg_output_manager_v1", "xdg_wm_base", "zxdg_decoration_manager_v1",
    "wl_seat", "wl_data_device_manager", "zwp_primary_selection_device_manager_v1",
    "xdg_activation_v1", "wp_linux_drm_syncobj_manager_v1", "zwp_text_input_manager_v3",
    "wp_cursor_shape_manager_v1", "zwp_pointer_gestures_v1",
}
v32_banned_or_removed = {
    "wp_fractional_scale_manager_v1",
    "ext_data_control_manager_v1",
    "zwlr_data_control_manager_v1",
}

apps = {}
union_bound = {}
union_advertised = {}

for log_path in sorted(glob.glob(os.path.join(wl_dir, "*.wayland.log"))):
    app = os.path.basename(log_path).replace(".wayland.log", "")
    bound = {}
    advertised = {}
    with open(log_path, "r", errors="replace") as fh:
        for line in fh:
            m = bind_re.search(line)
            if m:
                iface, ver = m.group(1), int(m.group(2))
                bound[iface] = max(bound.get(iface, 0), ver)
                union_bound[iface] = max(union_bound.get(iface, 0), ver)
            g = global_re.search(line)
            if g:
                iface, ver = g.group(1), int(g.group(2))
                advertised[iface] = max(advertised.get(iface, 0), ver)
                union_advertised[iface] = max(union_advertised.get(iface, 0), ver)
    apps[app] = {
        "bound_interfaces": dict(sorted(bound.items())),
        "advertised_count": len(advertised),
    }

unexpected_extra = sorted(set(union_bound.keys()) - v32_floor)
banned_bound = sorted(set(union_bound.keys()) & v32_banned_or_removed)

report = {
    "schema": "nullg-gate0a-wayland-globals-v1",
    "apps": apps,
    "union_bound_interfaces": dict(sorted(union_bound.items())),
    "union_advertised_interfaces": dict(sorted(union_advertised.items())),
    "phase1_audit": {
        "bound_not_in_v32_floor": unexpected_extra,
        "banned_or_removed_bound": banned_bound,
    },
}

with open(json_out, "w") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")

app_names = sorted(apps.keys())
lines = [
    "# Gate 0A Empirical `WAYLAND_DEBUG=1` Bound Protocol Floor",
    "",
    "Deduplicated `wl_registry.bind` interfaces captured for Phase 1 `nullg-wm` reference.",
    "",
    "| Wayland Interface | Max Bound Version | " + " | ".join(app_names) + " | v3.2 Status |",
    "| :--- | :---: | " + " | ".join([":---:"] * len(app_names)) + " | :--- |",
]

for iface, max_ver in sorted(union_bound.items()):
    cells = [str(apps[a]["bound_interfaces"].get(iface, "—")) for a in app_names]
    if iface in v32_banned_or_removed:
        tag = "BANNED/REMOVED in Phase 1"
    elif iface in v32_floor:
        tag = "In v3.2 Floor"
    else:
        tag = "Observed Extra (review for Phase 1)"
    lines.append(f"| `{iface}` | `{max_ver}` | " + " | ".join(cells) + f" | {tag} |")

lines += [
    "",
    f"- **Total unique bound interfaces:** `{len(union_bound)}`",
    f"- **Banned/removed interfaces bound:** `{', '.join(banned_bound) if banned_bound else 'none'}`",
    f"- **Extra interfaces beyond v3.2 floor:** `{', '.join(unexpected_extra) if unexpected_extra else 'none'}`",
    "",
]

with open(md_out, "w") as fh:
    fh.write("\n".join(lines))
PY
    local bound_n
    bound_n="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["union_bound_interfaces"]))' "$OUT_DIR/wayland-globals.json" 2>/dev/null || echo 0)"
    if [[ "$bound_n" -gt 0 ]]; then
      record_result "wayland.debug_protocol_trace" "PASS" "Captured ${bound_n} unique bound Wayland interfaces -> wayland-globals.json & wayland-globals.md"
    else
      record_result "wayland.debug_protocol_trace" "WARN" "Traces captured, but 0 wl_registry.bind events parsed (inspect wayland/*.wayland.log)"
    fi
  else
    # awk fallback if python3 is unavailable
    grep -hoE 'wl_registry[@#][0-9]+\.bind\([0-9]+, "[^"]+", [0-9]+\)' "$OUT_DIR/wayland"/*.wayland.log 2>/dev/null \
      | sed -E 's/.*"([^"]+)", ([0-9]+)\)/\1 v\2/' | sort -u > "$OUT_DIR/wayland-globals.md" || true
    record_result "wayland.debug_protocol_trace" "WARN" "python3 absent; emitted basic deduplicated interface list to wayland-globals.md"
  fi
}

# ---------------------------------------------------------------------------
# Optional aurora-diag Snapshot (Read-Only Telemetry Attachment)
# ---------------------------------------------------------------------------
collect_optional_aurora_diag() {
  if have_cmd aurora-diag; then
    aurora-diag snapshot > "$OUT_DIR/raw/aurora-diag-snapshot.txt" 2>&1 || true
  fi
}

# ---------------------------------------------------------------------------
# Report Bundle Generation (summary.md + summary.json)
# ---------------------------------------------------------------------------
write_reports() {
  local overall="PASS"
  if [[ "$FAIL_COUNT" -gt 0 ]]; then
    overall="FAIL"
  fi

  local summary_md="$OUT_DIR/summary.md"
  local summary_json="$OUT_DIR/summary.json"

  {
    printf '# NullG v3.2 Gate 0A Smoke-Test Report\n\n'
    printf -- '- **Timestamp (UTC):** `%s`\n' "$TIMESTAMP_UTC"
    printf -- '- **Overall Verdict:** **%s**\n' "$overall"
    printf -- '- **Totals:** `%d PASS`, `%d FAIL`, `%d WARN`, `%d SKIP`\n' "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT" "$SKIP_COUNT"
    printf -- '- **Kernel:** `%s` (`%s`)\n' "$(uname -r)" "$(uname -m)"
    printf -- '- **Page Size:** `%s` bytes\n\n' "$(getconf PAGESIZE 2>/dev/null || echo unknown)"
    printf '| Check ID | Status | Detail |\n'
    printf '| :--- | :---: | :--- |\n'
    while IFS=$'\t' read -r cid cst cdet; do
      printf '| `%s` | **%s** | %s |\n' "$cid" "$cst" "${cdet//|/\\|}"
    done < "$RESULTS_TSV"
    printf '\n## Bundle Artifacts\n\n'
    printf -- '- `summary.md` & `summary.json`\n'
    printf -- '- `raw/` (kernel, `vulkaninfo`, `eglinfo`, `niri-outputs`, `swapon`, `gui-cmdlines`, `s2idle` dmesg deltas)\n'
    if [[ -f "$OUT_DIR/wayland-globals.md" ]]; then
      printf -- '- `wayland-globals.md` & `wayland-globals.json` (Phase 1 `nullg-wm` protocol floor)\n'
    fi
  } > "$summary_md"

  if have_cmd python3; then
    python3 - "$RESULTS_TSV" "$summary_json" "$TIMESTAMP_UTC" "$overall" \
      "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT" "$SKIP_COUNT" "$(uname -r)" "$(uname -m)" "$(getconf PAGESIZE 2>/dev/null || echo 0)" <<'PY'
import json, sys
tsv, out_path, ts, overall, p, f, w, s, krel, arch, pgsz = sys.argv[1:]
checks = []
with open(tsv, "r") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t", 2)
        checks.append({
            "id": parts[0],
            "status": parts[1],
            "detail": parts[2] if len(parts) > 2 else "",
        })
doc = {
    "schema": "nullg-gate0a-smoke-v1",
    "timestamp_utc": ts,
    "overall": overall,
    "counts": {"pass": int(p), "fail": int(f), "warn": int(w), "skip": int(s)},
    "system": {"kernel": krel, "arch": arch, "pagesize": int(pgsz) if pgsz.isdigit() else pgsz},
    "checks": checks,
}
with open(out_path, "w") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
  else
    # Minimal JSON fallback if python3 is absent
    {
      printf '{\n  "schema": "nullg-gate0a-smoke-v1",\n  "timestamp_utc": "%s",\n  "overall": "%s",\n' "$TIMESTAMP_UTC" "$overall"
      printf '  "counts": {"pass": %d, "fail": %d, "warn": %d, "skip": %d}\n}\n' "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT" "$SKIP_COUNT"
    } > "$summary_json"
  fi

  printf '\n=== Gate 0A Summary: %s (%d PASS, %d FAIL, %d WARN, %d SKIP) ===\n' \
    "$overall" "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT" "$SKIP_COUNT"
  printf 'Report bundle written to: %s\n' "$OUT_DIR"
}

main() {
  printf 'NullG v3.2 Gate 0A Smoke-Test Harness (%s)\n' "$TIMESTAMP_UTC"
  printf 'Output bundle: %s\n\n' "$OUT_DIR"

  check_arch_and_pagesize
  check_kernel_gpu_and_hardware
  check_niri_and_wayland
  check_apps_secrets_and_oauth
  check_memory_and_oom
  run_s2idle_harness
  capture_wayland_traces
  collect_optional_aurora_diag
  write_reports

  if [[ "$FAIL_COUNT" -gt 0 ]]; then
    exit 1
  fi
  exit 0
}

main "$@"
