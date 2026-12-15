#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 — Accelerated Monkey-Wrench Hardware Chaos Soak Suite (`nullg-chaos-soak`)
#
# Governing roadmap: Issue #6 ([Session 1.1 · Chaos Soak]) & CNL-20261207-A518
# Target hardware:   Physical Mac15,7 (apple,j516s, 16" MacBook Pro M3 Pro, 18 GB RAM)
#
# Replaces 11 passive burn-in wait days with a deterministic, high-intensity
# 5-pillar stress battery:
#   1. s2idle                   — 20x locked rtcwake -m freeze cycles under ext_session_lock_v1
#                                 with live Antigravity & Chromium windows (0 GPU faults, 0 FD/SHM leaks)
#   2. oom                      — 18 GB unified RAM -> zram0 pressure spike + targeted systemd-oomd
#                                 kill of disposable allocator while niri + nullg-lock (-900) stay live
#   3. ui-monkey                — 10x lock/unlock cycles mixing bad passwords, CapsLock, Ctrl+U,
#                                 Ctrl+Backspace, rapid workspace switching, and window resize/focus storms
#   4. rollback-stage-broken /  — Stage trial gen with panic=3 -> corrupt ONLY trial initramfs.img ->
#      rollback-verify-and-recover / hands-off automatic RO Snapper btrfs-overlayfs fallback ->
#      rollback-verify-normal   — nullg-bootctl rollback -> normal RW reboot + fsck.vfat -n clean
#   5. security                 — Gate 0B confinement probe (7/7), 64-client _opbroker flood +
#                                 drip-feed slowloris, nullg-apply-firewall --check-only, 0 leaks
#
# Security contract:
#   - Passwords are ONLY read from stdin (never CLI argv, never written to disk,
#     never logged, and scrubbed immediately in trap/cleanup).
#   - Uses root-only /run/nullg-dev-uinput/ydotool.sock (0600 root:root); never
#     grants /dev/uinput access to desktop users.
#   - Never modifies the confirmed boot generation; corrupt-initramfs injection
#     targets strictly the freshly staged pending_trial slot.

set -euo pipefail

PROG="${0##*/}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

YDOTOOL_SOCK="/run/nullg-dev-uinput/ydotool.sock"
OPBROKER_SOCK="/run/nullg-opbroker/broker.sock"

# Linux evdev keycodes (input-event-codes.h)
KEY_BACKSPACE=14
KEY_U=22
KEY_ENTER=28
KEY_LEFTCTRL=29
KEY_CAPSLOCK=58

# Defaults
SUBCMD=""
DESKTOP_USER=""
OUT_DIR="/var/tmp/nullg-chaos-soak"
REPO_DIR="${REPO_ROOT}"
DRY_RUN=0

S2IDLE_CYCLES=20
S2IDLE_WAKE_SECS=6
S2IDLE_SETTLE_SECS=3
ENSURE_APPS=0
REQUIRE_APPS=1
LOCK_BEFORE_S2IDLE=1

OOM_RAMP_MAX_MIB=14336
OOM_HOG_TIMEOUT_SECS=55
LOCK_DURING_OOM=1

UI_CYCLES=10
LOCK_TIMEOUT_SECS=25

GATE0B_MODE="auto"   # auto | full | sandbox-only
OP_FLOOD_CLIENTS=64
OP_SLOWLORIS_CLIENTS=4
OP_CHECK_REF=""

TRIAL_SNAPPER_ID=""
PREV_CONFIRMED_GEN=""
BROKEN_TRIAL_GEN=""
ESP_DIR="/boot/efi"

PASS_SECRET=""

cleanup_secrets() {
    PASS_SECRET=""
    unset PASS_SECRET || true
}
trap cleanup_secrets EXIT

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '[CHAOS] %s\n' "$*" >&2
}

require_root() {
    if (( DRY_RUN == 1 )); then
        return 0
    fi
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "${PROG} must run as root (via sudo systemd-run --wait --pipe --collect)."
    fi
}

require_value() {
    local opt="$1"
    local argc="$2"
    if (( argc < 2 )); then
        die "Option ${opt} requires a value."
    fi
}

require_uint() {
    local opt="$1"
    local val="$2"
    if [[ ! "${val}" =~ ^[0-9]+$ ]]; then
        die "Option ${opt} requires a non-negative integer (got '${val}')."
    fi
}

detect_desktop_user() {
    local requested="${1:-}"
    if [[ -n "${requested}" ]]; then
        if ! id -u "${requested}" >/dev/null 2>&1; then
            die "Unknown user: ${requested}"
        fi
        printf '%s\n' "${requested}"
        return 0
    fi

    local niri_user=""
    niri_user="$(ps -eo user=,comm= 2>/dev/null | awk '$2 == "niri" {print $1; exit}' || true)"
    if [[ -n "${niri_user}" && "${niri_user}" != "root" && "${niri_user}" != "greeter" ]]; then
        printf '%s\n' "${niri_user}"
        return 0
    fi

    local d uid uname
    for d in /run/user/*; do
        [[ -d "$d" ]] || continue
        uid="${d##*/}"
        if [[ "${uid}" =~ ^[0-9]+$ ]] && (( uid >= 1000 && uid < 60000 )); then
            uname="$(id -nu "${uid}" 2>/dev/null || true)"
            if [[ -n "${uname}" ]]; then
                printf '%s\n' "${uname}"
                return 0
            fi
        fi
    done

    die "Could not auto-detect desktop user; pass --user <username>."
}

discover_wayland_env() {
    local user="$1"
    local uid runtime_dir wl_sock niri_sock
    uid="$(id -u "${user}")"
    runtime_dir="/run/user/${uid}"

    wl_sock=""
    local f base
    for f in "${runtime_dir}"/wayland-*; do
        [[ -S "$f" ]] || continue
        base="${f##*/}"
        [[ "${base}" == *.lock ]] && continue
        wl_sock="${base}"
        break
    done

    niri_sock=""
    for f in "${runtime_dir}"/niri.*.sock; do
        [[ -S "$f" ]] || continue
        niri_sock="$f"
        break
    done

    printf '%s\t%s\t%s\t%s\n' "${uid}" "${runtime_dir}" "${wl_sock}" "${niri_sock}"
}

run_as_desktop_user() {
    local user="$1"
    shift
    local env_info uid runtime_dir wl_sock niri_sock
    env_info="$(discover_wayland_env "${user}")"
    IFS=$'\t' read -r uid runtime_dir wl_sock niri_sock <<< "${env_info}"

    local env_args=(
        "XDG_RUNTIME_DIR=${runtime_dir}"
        "DBUS_SESSION_BUS_ADDRESS=unix:path=${runtime_dir}/bus"
    )
    if [[ -n "${wl_sock}" ]]; then
        env_args+=("WAYLAND_DISPLAY=${wl_sock}")
    fi
    if [[ -n "${niri_sock}" ]]; then
        env_args+=("NIRI_SOCKET=${niri_sock}")
    fi

    runuser -u "${user}" -- env "${env_args[@]}" "$@"
}

ensure_uinput_ready() {
    if [[ ! -S "${YDOTOOL_SOCK}" ]]; then
        if command -v systemctl >/dev/null 2>&1; then
            systemctl start nullg-dev-uinput.service >/dev/null 2>&1 || true
        fi
    fi
    local waited=0
    while (( waited < 20 )); do
        if [[ -S "${YDOTOOL_SOCK}" ]]; then
            return 0
        fi
        sleep 0.1
        waited=$(( waited + 1 ))
    done
    die "Root-only ydotoold socket not found at ${YDOTOOL_SOCK}."
}

read_password_stdin() {
    local raw=""
    if ! IFS= read -r raw; then
        if [[ -z "${raw}" ]]; then
            die "Expected desktop unlock password on stdin."
        fi
    fi
    raw="${raw%$'\r'}"
    [[ -n "${raw}" ]] || die "Empty unlock password on stdin."
    PASS_SECRET="${raw}"
    raw=""
}

count_gpu_faults_boot() {
    if ! command -v journalctl >/dev/null 2>&1; then
        printf '0\n'
        return 0
    fi
    journalctl -k -b --no-pager 2>/dev/null \
        | grep -iE '\b(asahi|agx|aurora-g16|borealis|apple-dcp|apple-dart)\b.*\b(fault|hang|hung|wedge|wedged|panic|timeout|crash)\b' \
        | grep -ivE 'brightness_changed|Using default|LACS_ERROR|clearing M3 reset|mapped firmware crash storage' \
        | wc -l | tr -d '[:space:]' || printf '0\n'
}

count_fd_for_pid() {
    local pid="${1:-}"
    if [[ -n "${pid}" && -d "/proc/${pid}/fd" ]]; then
        ls -1 "/proc/${pid}/fd" 2>/dev/null | wc -l | tr -d '[:space:]'
    else
        printf '0\n'
    fi
}

rss_kib_for_pid() {
    local pid="${1:-}"
    if [[ -n "${pid}" && -r "/proc/${pid}/status" ]]; then
        awk '/^VmRSS:/ {print $2; exit}' "/proc/${pid}/status" 2>/dev/null || printf '0\n'
    else
        printf '0\n'
    fi
}

oom_adj_for_pid() {
    local pid="${1:-}"
    if [[ -n "${pid}" && -r "/proc/${pid}/oom_score_adj" ]]; then
        cat "/proc/${pid}/oom_score_adj" 2>/dev/null || printf '0\n'
    else
        printf '9999\n'
    fi
}

shm_file_count() {
    if [[ -d /dev/shm ]]; then
        find /dev/shm -maxdepth 2 -type f 2>/dev/null | wc -l | tr -d '[:space:]'
    else
        printf '0\n'
    fi
}

zram_orig_and_compr_bytes() {
    if [[ -r /sys/block/zram0/mm_stat ]]; then
        awk '{print $1, $2, $3}' /sys/block/zram0/mm_stat 2>/dev/null || printf '0 0 0\n'
    else
        printf '0 0 0\n'
    fi
}

suspend_stats_pair() {
    local succ=0 fail=0
    [[ -r /sys/power/suspend_stats/success ]] && succ="$(tr -d '[:space:]' < /sys/power/suspend_stats/success)"
    [[ -r /sys/power/suspend_stats/fail ]] && fail="$(tr -d '[:space:]' < /sys/power/suspend_stats/fail)"
    printf '%s %s\n' "${succ:-0}" "${fail:-0}"
}

check_grim_blocked() {
    local user="$1"
    local tmp_shot="${OUT_DIR}/locked-grim-probe.png"
    rm -f "${tmp_shot}"
    if run_as_desktop_user "${user}" grim "${tmp_shot}" >/dev/null 2>&1; then
        rm -f "${tmp_shot}"
        printf '0\n'
    else
        rm -f "${tmp_shot}"
        printf '1\n'
    fi
}

capture_grim_ok() {
    local user="$1"
    local dst="$2"
    local tmp_png
    tmp_png="$(mktemp /tmp/nullg-chaos-shot.XXXXXX.png)"
    chown "${user}:$(id -gn "${user}")" "${tmp_png}"
    chmod 0600 "${tmp_png}"
    if ! run_as_desktop_user "${user}" grim "${tmp_png}" >/dev/null 2>&1; then
        rm -f "${tmp_png}"
        return 1
    fi
    mkdir -p "$(dirname "${dst}")"
    mv -f "${tmp_png}" "${dst}"
    chmod 0644 "${dst}"
    return 0
}

ensure_lock_engaged() {
    local user="$1"
    local lpid
    lpid="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
    if [[ -z "${lpid}" ]]; then
        run_as_desktop_user "${user}" systemctl --user start nullg-lock.service
        lpid="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
    fi
    [[ -n "${lpid}" ]] || die "Failed to engage nullg-lock.service (no 'nullg-login lock' process)."
    local loom
    loom="$(oom_adj_for_pid "${lpid}")"
    if (( loom > -900 )); then
        die "nullg-login lock (pid=${lpid}) has oom_score_adj=${loom} (expected <= -900)."
    fi
    printf '%s\n' "${lpid}"
}

unlock_active_lock_with_secret() {
    local user="$1"
    local timeout_s="${2:-25}"
    local lpid
    lpid="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
    if [[ -z "${lpid}" ]]; then
        return 0
    fi
    ensure_uinput_ready
    sleep 0.2
    printf '%s' "${PASS_SECRET}" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 10 --file -
    sleep 0.08
    YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_ENTER}:1" "${KEY_ENTER}:0"

    local waited=0
    while (( waited < timeout_s * 4 )); do
        if ! kill -0 "${lpid}" 2>/dev/null; then
            break
        fi
        sleep 0.25
        waited=$(( waited + 1 ))
    done
    if kill -0 "${lpid}" 2>/dev/null; then
        die "nullg-login lock (pid=${lpid}) failed to unlock within ${timeout_s}s."
    fi
    local res
    res="$(run_as_desktop_user "${user}" systemctl --user show -p Result --value nullg-lock.service 2>/dev/null || echo unknown)"
    [[ "${res}" == "success" ]] || die "nullg-lock.service ended with Result=${res} (expected success)."
}

ensure_desktop_apps() {
    local user="$1"
    local need_launch=0
    local windows_txt=""
    windows_txt="$(run_as_desktop_user "${user}" niri msg windows 2>/dev/null || true)"

    if ! printf '%s\n' "${windows_txt}" | grep -qi 'antigravity'; then
        if command -v antigravity >/dev/null 2>&1; then
            info "Launching Antigravity (native Wayland Ozone + gnome-libsecret)..."
            run_as_desktop_user "${user}" systemd-run --user --unit="nullg-chaos-antigravity-$$" --collect \
                antigravity --ozone-platform=wayland \
                --enable-features=UseOzonePlatform,WaylandWindowDecorations \
                --password-store=gnome-libsecret >/dev/null 2>&1 || true
            need_launch=1
        fi
    fi

    if ! printf '%s\n' "${windows_txt}" | grep -qi 'chromium'; then
        if command -v chromium >/dev/null 2>&1; then
            info "Launching Chromium (native Wayland Ozone + gnome-libsecret)..."
            run_as_desktop_user "${user}" systemd-run --user --unit="nullg-chaos-chromium-$$" --collect \
                chromium --ozone-platform=wayland \
                --enable-features=UseOzonePlatform,WaylandWindowDecorations \
                --password-store=gnome-libsecret about:blank >/dev/null 2>&1 || true
            need_launch=1
        fi
    fi

    if (( need_launch == 1 )); then
        local w=0
        while (( w < 30 )); do
            windows_txt="$(run_as_desktop_user "${user}" niri msg windows 2>/dev/null || true)"
            if printf '%s\n' "${windows_txt}" | grep -qi 'antigravity' && \
               printf '%s\n' "${windows_txt}" | grep -qi 'chromium'; then
                break
            fi
            sleep 0.5
            w=$(( w + 1 ))
        done
        sleep 1.5
    fi
}

# ==============================================================================
# SUBCOMMAND: preflight
# ==============================================================================
cmd_preflight() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "preflight", "dry_run": true}\n'
        return 0
    fi

    local user
    user="$(detect_desktop_user "${DESKTOP_USER}")"
    mkdir -p "${OUT_DIR}"

    if (( ENSURE_APPS == 1 )); then
        ensure_desktop_apps "${user}"
    fi

    local niri_pid bar_pid guard_pid oo7_pid
    niri_pid="$(pgrep -x niri | head -n1 || true)"
    bar_pid="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_pid="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_pid="$(pgrep -x oo7-daemon | head -n1 || true)"

    local windows_txt outputs_txt boot_json kernel mesa failed_cnt gpu_faults xwayland_pid
    windows_txt="$(run_as_desktop_user "${user}" niri msg windows 2>/dev/null || true)"
    outputs_txt="$(run_as_desktop_user "${user}" niri msg outputs 2>/dev/null || true)"
    boot_json="$(nullg-bootctl --esp "${ESP_DIR}" status --json 2>/dev/null || echo '{}')"
    kernel="$(uname -r)"
    mesa="$(pacman -Q mesa-aurora 2>/dev/null || echo unknown)"
    failed_cnt="$(systemctl --failed --no-legend 2>/dev/null | wc -l | tr -d '[:space:]')"
    gpu_faults="$(count_gpu_faults_boot)"
    xwayland_pid="$(pgrep -x Xwayland | head -n1 || true)"

    local has_ag=0 has_ch=0
    printf '%s\n' "${windows_txt}" | grep -qi 'antigravity' && has_ag=1
    printf '%s\n' "${windows_txt}" | grep -qi 'chromium' && has_ch=1

    local susp_succ susp_fail
    read -r susp_succ susp_fail <<< "$(suspend_stats_pair)"

    python3 - \
        "${OUT_DIR}/preflight.json" "${user}" "${kernel}" "${mesa}" \
        "${niri_pid:-0}" "$(oom_adj_for_pid "${niri_pid}")" "$(count_fd_for_pid "${niri_pid}")" "$(rss_kib_for_pid "${niri_pid}")" \
        "${bar_pid:-0}" "$(oom_adj_for_pid "${bar_pid}")" "$(count_fd_for_pid "${bar_pid}")" "$(rss_kib_for_pid "${bar_pid}")" \
        "${guard_pid:-0}" "$(oom_adj_for_pid "${guard_pid}")" \
        "${oo7_pid:-0}" "${has_ag}" "${has_ch}" "${xwayland_pid:-0}" \
        "${failed_cnt}" "${gpu_faults}" "${susp_succ}" "${susp_fail}" "$(shm_file_count)" \
        "${boot_json}" "${outputs_txt}" <<'PY'
import json, sys, time
(
    out_path, user, kernel, mesa,
    n_pid, n_oom, n_fd, n_rss,
    b_pid, b_oom, b_fd, b_rss,
    g_pid, g_oom,
    oo7_pid, has_ag, has_ch, xw_pid,
    failed_cnt, gpu_faults, susp_succ, susp_fail, shm_cnt,
    boot_raw, outputs_txt
) = sys.argv[1:26]
try:
    boot = json.loads(boot_raw)
except Exception:
    boot = {"raw": boot_raw}

n_pid_i, n_oom_i = int(n_pid), int(n_oom)
b_pid_i, b_oom_i = int(b_pid), int(b_oom)
g_pid_i, g_oom_i = int(g_pid), int(g_oom)
failed_i, gpu_i, xw_i = int(failed_cnt), int(gpu_faults), int(xw_pid)

edp_120 = ("3456x2234" in outputs_txt) and ("120" in outputs_txt)
ok = (
    n_pid_i > 0 and n_oom_i <= -900
    and xw_i == 0
    and failed_i == 0
    and gpu_i == 0
    and edp_120
    and bool(boot.get("state_well_formed", False))
    and bool(boot.get("esp_headroom_ok", False))
    and bool(boot.get("stage2_boot_old_preserved", False))
)
payload = {
    "ok": ok,
    "stage": "preflight",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "desktop_user": user,
    "kernel": kernel,
    "mesa": mesa,
    "edp1_3456x2234_120hz": edp_120,
    "xwayland_pid": xw_i,
    "failed_units": failed_i,
    "gpu_faults_baseline": gpu_i,
    "suspend_stats_baseline": {"success": int(susp_succ), "fail": int(susp_fail)},
    "shm_files_baseline": int(shm_cnt),
    "apps": {"antigravity_window": has_ag == "1", "chromium_window": has_ch == "1"},
    "processes": {
        "niri": {"pid": n_pid_i, "oom_score_adj": n_oom_i, "fd_count": int(n_fd), "rss_kib": int(n_rss)},
        "nullg_bar": {"pid": b_pid_i, "oom_score_adj": b_oom_i, "fd_count": int(b_fd), "rss_kib": int(b_rss)},
        "nullg_sleep_guard": {"pid": g_pid_i, "oom_score_adj": g_oom_i},
        "oo7_daemon": {"pid": int(oo7_pid)},
    },
    "bootctl": boot,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: s2idle (20x Locked s2idle Sleep/Wake Hammer)
# ==============================================================================
cmd_s2idle() {
    require_root
    if (( DRY_RUN == 1 )); then
        local ea_bool="false"
        (( ENSURE_APPS == 1 )) && ea_bool="true"
        printf '{"ok": true, "stage": "s2idle", "dry_run": true, "cycles": %s, "wake_secs": %s, "settle_secs": %s, "ensure_apps": %s}\n' \
            "${S2IDLE_CYCLES}" "${S2IDLE_WAKE_SECS}" "${S2IDLE_SETTLE_SECS}" "${ea_bool}"
        return 0
    fi

    command -v rtcwake >/dev/null 2>&1 || die "Missing 'rtcwake' binary."
    local user
    user="$(detect_desktop_user "${DESKTOP_USER}")"
    mkdir -p "${OUT_DIR}"

    if (( ENSURE_APPS == 1 )); then
        ensure_desktop_apps "${user}"
    fi

    local windows_txt has_ag=0 has_ch=0
    windows_txt="$(run_as_desktop_user "${user}" niri msg windows 2>/dev/null || true)"
    printf '%s\n' "${windows_txt}" | grep -qi 'antigravity' && has_ag=1
    printf '%s\n' "${windows_txt}" | grep -qi 'chromium' && has_ch=1
    if (( REQUIRE_APPS == 1 && (has_ag == 0 || has_ch == 0) )); then
        die "Required live windows missing before s2idle (antigravity=${has_ag}, chromium=${has_ch}); pass --ensure-apps or --no-require-apps."
    fi

    local niri_pid_before bar_pid_before guard_pid_before oo7_pid_before
    niri_pid_before="$(pgrep -x niri | head -n1 || true)"
    bar_pid_before="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_pid_before="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_pid_before="$(pgrep -x oo7-daemon | head -n1 || true)"
    [[ -n "${niri_pid_before}" ]] || die "niri compositor is not running."

    local lock_pid_before=""
    if (( LOCK_BEFORE_S2IDLE == 1 )); then
        lock_pid_before="$(ensure_lock_engaged "${user}")"
    else
        lock_pid_before="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
        [[ -n "${lock_pid_before}" ]] || die "nullg-login lock is not running and --no-lock-before-s2idle was specified."
    fi

    local grim_blocked_before
    grim_blocked_before="$(check_grim_blocked "${user}")"

    local niri_fd_before lock_fd_before bar_fd_before shm_before
    local niri_rss_before lock_rss_before bar_rss_before
    niri_fd_before="$(count_fd_for_pid "${niri_pid_before}")"
    lock_fd_before="$(count_fd_for_pid "${lock_pid_before}")"
    bar_fd_before="$(count_fd_for_pid "${bar_pid_before}")"
    niri_rss_before="$(rss_kib_for_pid "${niri_pid_before}")"
    lock_rss_before="$(rss_kib_for_pid "${lock_pid_before}")"
    bar_rss_before="$(rss_kib_for_pid "${bar_pid_before}")"
    shm_before="$(shm_file_count)"

    local succ_before fail_before gpu_before
    read -r succ_before fail_before <<< "$(suspend_stats_pair)"
    gpu_before="$(count_gpu_faults_boot)"

    local cycle_log="${OUT_DIR}/s2idle-cycles.jsonl"
    : > "${cycle_log}"

    local i=1 completed=0 rtc_failures=0 pid_drifts=0
    local t_start
    t_start="$(date +%s)"

    while (( i <= S2IDLE_CYCLES )); do
        info "s2idle cycle ${i}/${S2IDLE_CYCLES} (rtcwake -m freeze -s ${S2IDLE_WAKE_SECS})..."
        local c_rc=0 c_t0 c_t1
        c_t0="$(date +%s)"
        if ! rtcwake -m freeze -s "${S2IDLE_WAKE_SECS}" >/dev/null 2>&1; then
            c_rc=$?
            rtc_failures=$(( rtc_failures + 1 ))
        fi
        c_t1="$(date +%s)"
        sleep "${S2IDLE_SETTLE_SECS}"

        local cur_niri cur_lock cur_bar cur_succ cur_fail cur_gpu
        cur_niri="$(pgrep -x niri | head -n1 || true)"
        cur_lock="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
        cur_bar="$(pgrep -x nullg-bar | head -n1 || true)"
        read -r cur_succ cur_fail <<< "$(suspend_stats_pair)"
        cur_gpu="$(count_gpu_faults_boot)"

        if [[ "${cur_niri}" != "${niri_pid_before}" || "${cur_lock}" != "${lock_pid_before}" ]]; then
            pid_drifts=$(( pid_drifts + 1 ))
        fi
        if (( c_rc == 0 )); then
            completed=$(( completed + 1 ))
        fi

        printf '{"cycle":%d,"rc":%d,"wall_s":%d,"suspend_success":%s,"suspend_fail":%s,"gpu_faults":%s,"niri_fd":%s,"lock_fd":%s,"shm_files":%s}\n' \
            "${i}" "${c_rc}" "$(( c_t1 - c_t0 ))" "${cur_succ}" "${cur_fail}" "${cur_gpu}" \
            "$(count_fd_for_pid "${cur_niri}")" "$(count_fd_for_pid "${cur_lock}")" "$(shm_file_count)" \
            >> "${cycle_log}"

        # Abort early on catastrophic compositor/lock loss or GPU fault
        if (( pid_drifts > 0 )) || (( cur_gpu > gpu_before )); then
            info "Early abort on cycle ${i}: pid_drifts=${pid_drifts} gpu_faults_delta=$(( cur_gpu - gpu_before ))"
            break
        fi
        i=$(( i + 1 ))
    done

    local t_end
    t_end="$(date +%s)"

    local grim_blocked_after
    grim_blocked_after="$(check_grim_blocked "${user}")"

    local niri_pid_after lock_pid_after bar_pid_after guard_pid_after oo7_pid_after
    niri_pid_after="$(pgrep -x niri | head -n1 || true)"
    lock_pid_after="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
    bar_pid_after="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_pid_after="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_pid_after="$(pgrep -x oo7-daemon | head -n1 || true)"

    local niri_fd_after lock_fd_after bar_fd_after shm_after
    local niri_rss_after lock_rss_after bar_rss_after
    niri_fd_after="$(count_fd_for_pid "${niri_pid_after}")"
    lock_fd_after="$(count_fd_for_pid "${lock_pid_after}")"
    bar_fd_after="$(count_fd_for_pid "${bar_pid_after}")"
    niri_rss_after="$(rss_kib_for_pid "${niri_pid_after}")"
    lock_rss_after="$(rss_kib_for_pid "${lock_pid_after}")"
    bar_rss_after="$(rss_kib_for_pid "${bar_pid_after}")"
    shm_after="$(shm_file_count)"

    local succ_after fail_after gpu_after
    read -r succ_after fail_after <<< "$(suspend_stats_pair)"
    gpu_after="$(count_gpu_faults_boot)"

    python3 - \
        "${OUT_DIR}/s2idle.json" "${S2IDLE_CYCLES}" "${completed}" "${rtc_failures}" "$(( t_end - t_start ))" \
        "${succ_before}" "${succ_after}" "${fail_before}" "${fail_after}" "${gpu_before}" "${gpu_after}" \
        "${grim_blocked_before}" "${grim_blocked_after}" "${has_ag}" "${has_ch}" \
        "${niri_pid_before}" "${niri_pid_after}" "${niri_fd_before}" "${niri_fd_after}" "${niri_rss_before}" "${niri_rss_after}" \
        "${lock_pid_before}" "${lock_pid_after}" "${lock_fd_before}" "${lock_fd_after}" "${lock_rss_before}" "${lock_rss_after}" \
        "${bar_pid_before:-0}" "${bar_pid_after:-0}" "${bar_fd_before}" "${bar_fd_after}" "${bar_rss_before}" "${bar_rss_after}" \
        "${guard_pid_before:-0}" "${guard_pid_after:-0}" "${oo7_pid_before:-0}" "${oo7_pid_after:-0}" \
        "${shm_before}" "${shm_after}" <<'PY'
import json, sys, time
(
    out_path, target_c, done_c, rtc_fail, wall_s,
    s_bef, s_aft, f_bef, f_aft, g_bef, g_aft,
    gb_bef, gb_aft, has_ag, has_ch,
    np_b, np_a, nfd_b, nfd_a, nrss_b, nrss_a,
    lp_b, lp_a, lfd_b, lfd_a, lrss_b, lrss_a,
    bp_b, bp_a, bfd_b, bfd_a, brss_b, brss_a,
    gp_b, gp_a, op_b, op_a,
    shm_b, shm_a
) = sys.argv[1:40]

target_i, done_i, rtc_fail_i = int(target_c), int(done_c), int(rtc_fail)
succ_delta = int(s_aft) - int(s_bef)
fail_delta = int(f_aft) - int(f_bef)
gpu_delta = int(g_aft) - int(g_bef)

niri_fd_delta = int(nfd_a) - int(nfd_b)
lock_fd_delta = int(lfd_a) - int(lfd_b)
bar_fd_delta = int(bfd_a) - int(bfd_b)
shm_delta = int(shm_a) - int(shm_b)

pids_intact = (
    np_b == np_a and lp_b == lp_a
    and (bp_b == "0" or bp_b == bp_a)
    and (gp_b == "0" or gp_b == gp_a)
    and (op_b == "0" or op_b == op_a)
)
no_fd_shm_leak = (
    niri_fd_delta <= 16
    and lock_fd_delta <= 8
    and bar_fd_delta <= 8
    and shm_delta <= 8
)

ok = (
    done_i == target_i
    and rtc_fail_i == 0
    and succ_delta >= target_i
    and fail_delta == 0
    and gpu_delta == 0
    and gb_bef == "1"
    and gb_aft == "1"
    and pids_intact
    and no_fd_shm_leak
)

payload = {
    "ok": ok,
    "stage": "s2idle",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "target_cycles": target_i,
    "completed_cycles": done_i,
    "rtcwake_failures": rtc_fail_i,
    "wall_seconds": int(wall_s),
    "suspend_stats": {
        "success_before": int(s_bef),
        "success_after": int(s_aft),
        "success_delta": succ_delta,
        "fail_before": int(f_bef),
        "fail_after": int(f_aft),
        "fail_delta": fail_delta,
    },
    "gpu_faults_delta": gpu_delta,
    "locked_grim_blocked_before": gb_bef == "1",
    "locked_grim_blocked_after": gb_aft == "1",
    "apps_live": {"antigravity": has_ag == "1", "chromium": has_ch == "1"},
    "pids_intact": pids_intact,
    "no_fd_shm_leak": no_fd_shm_leak,
    "leak_telemetry": {
        "niri_fd_before": int(nfd_b), "niri_fd_after": int(nfd_a), "niri_fd_delta": niri_fd_delta,
        "niri_rss_kib_before": int(nrss_b), "niri_rss_kib_after": int(nrss_a),
        "lock_fd_before": int(lfd_b), "lock_fd_after": int(lfd_a), "lock_fd_delta": lock_fd_delta,
        "lock_rss_kib_before": int(lrss_b), "lock_rss_kib_after": int(lrss_a),
        "bar_fd_before": int(bfd_b), "bar_fd_after": int(bfd_a), "bar_fd_delta": bar_fd_delta,
        "bar_rss_kib_before": int(brss_b), "bar_rss_kib_after": int(brss_a),
        "shm_files_before": int(shm_b), "shm_files_after": int(shm_a), "shm_files_delta": shm_delta,
    },
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: unlock-lock (Stdin-only unlock + post-wake eDP-1 verification)
# ==============================================================================
cmd_unlock_lock() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "unlock-lock", "dry_run": true}\n'
        return 0
    fi
    local user
    user="$(detect_desktop_user "${DESKTOP_USER}")"
    mkdir -p "${OUT_DIR}"
    read_password_stdin

    unlock_active_lock_with_secret "${user}" "${LOCK_TIMEOUT_SECS}"
    cleanup_secrets

    sleep 0.5
    local shot_ok=0
    if capture_grim_ok "${user}" "${OUT_DIR}/post-unlock.png"; then
        shot_ok=1
    fi
    local outputs_txt
    outputs_txt="$(run_as_desktop_user "${user}" niri msg outputs 2>/dev/null || true)"

    python3 - "${shot_ok}" "${outputs_txt}" <<'PY'
import json, sys
shot_ok = sys.argv[1] == "1"
outputs = sys.argv[2]
edp_ok = ("3456x2234" in outputs) and ("120" in outputs)
ok = shot_ok and edp_ok
print(json.dumps({
    "ok": ok,
    "stage": "unlock-lock",
    "post_unlock_grim_ok": shot_ok,
    "edp1_3456x2234_120hz": edp_ok,
}, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: oom (18 GB Unified RAM + zram0 + systemd-oomd Pressure Hammer)
# ==============================================================================
cmd_oom() {
    require_root
    if (( DRY_RUN == 1 )); then
        local lock_bool="false"
        (( LOCK_DURING_OOM == 1 )) && lock_bool="true"
        printf '{"ok": true, "stage": "oom", "dry_run": true, "ramp_max_mib": %s, "hog_timeout_secs": %s, "lock_during_oom": %s}\n' \
            "${OOM_RAMP_MAX_MIB}" "${OOM_HOG_TIMEOUT_SECS}" "${lock_bool}"
        return 0
    fi

    local user
    user="$(detect_desktop_user "${DESKTOP_USER}")"
    mkdir -p "${OUT_DIR}"

    if (( LOCK_DURING_OOM == 1 )); then
        read_password_stdin
    fi

    local niri_pid bar_pid guard_pid oo7_pid lock_pid=""
    niri_pid="$(pgrep -x niri | head -n1 || true)"
    bar_pid="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_pid="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_pid="$(pgrep -x oo7-daemon | head -n1 || true)"
    [[ -n "${niri_pid}" ]] || die "niri compositor is not running."

    local locked_for_oom=0
    if (( LOCK_DURING_OOM == 1 )); then
        if [[ -z "$(pgrep -f 'nullg-login lock' | head -n1 || true)" ]]; then
            locked_for_oom=1
        fi
        lock_pid="$(ensure_lock_engaged "${user}")"
    else
        lock_pid="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
    fi

    local niri_oom lock_oom bar_oom
    niri_oom="$(oom_adj_for_pid "${niri_pid}")"
    lock_oom="$(oom_adj_for_pid "${lock_pid}")"
    bar_oom="$(oom_adj_for_pid "${bar_pid}")"

    local oomd_active
    oomd_active="$(systemctl is-active systemd-oomd 2>/dev/null || echo inactive)"
    local t_since
    t_since="$(date '+%Y-%m-%d %H:%M:%S')"
    local gpu_before
    gpu_before="$(count_gpu_faults_boot)"

    local z_orig_before z_compr_before z_tot_before
    read -r z_orig_before z_compr_before z_tot_before <<< "$(zram_orig_and_compr_bytes)"

    # Phase A: Disposable app.slice allocator driving real swap pressure into /dev/zram0
    local mem_avail_kib target_ramp_mib
    mem_avail_kib="$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 8388608)"
    target_ramp_mib=$(( (mem_avail_kib / 1024) + 1536 ))
    if (( target_ramp_mib > OOM_RAMP_MAX_MIB )); then
        target_ramp_mib="${OOM_RAMP_MAX_MIB}"
    fi
    if (( target_ramp_mib < 2048 )); then
        target_ramp_mib=2048
    fi

    local ramp_unit="nullg-chaos-zram-ramp"
    run_as_desktop_user "${user}" systemctl --user stop "${ramp_unit}.service" >/dev/null 2>&1 || true
    run_as_desktop_user "${user}" systemctl --user reset-failed "${ramp_unit}.service" >/dev/null 2>&1 || true

    info "OOM Phase A: pushing ${target_ramp_mib} MiB dirty pages into zram0 via disposable ${ramp_unit}.service..."
    run_as_desktop_user "${user}" systemd-run --user \
        --unit="${ramp_unit}" \
        --slice=app.slice \
        --property=OOMScoreAdjust=950 \
        --property=ManagedOOMSwap=kill \
        --property=ManagedOOMMemoryPressure=kill \
        python3 -c '
import os, sys, time
target_mib = int(sys.argv[1])
page_sz = os.sysconf("SC_PAGE_SIZE")
# Semi-compressible 16K-aware page payload: ~50% random bytes + ~50% zero padding per page
# so every physical page is dirtied and swaps measurably into zram0 without stalling CPU.
half_pg = max(2048, page_sz // 2)
seed = os.urandom(half_pg)
chunks = []
step_mib = 128
allocated = 0
while allocated < target_mib:
    buf = bytearray(step_mib * 1024 * 1024)
    for off in range(0, len(buf), page_sz):
        buf[off:off+half_pg] = seed
        buf[off] = (allocated + (off // page_sz)) & 0xFF
    chunks.append(buf)
    allocated += step_mib
    time.sleep(0.05)
time.sleep(4.0)
' "${target_ramp_mib}" >/dev/null 2>&1 || true

    local peak_orig="${z_orig_before}" peak_compr="${z_compr_before}"
    local w=0
    while (( w < 40 )); do
        local z_o z_c z_t
        read -r z_o z_c z_t <<< "$(zram_orig_and_compr_bytes)"
        if (( z_o > peak_orig )); then peak_orig="${z_o}"; fi
        if (( z_c > peak_compr )); then peak_compr="${z_c}"; fi
        local st
        st="$(run_as_desktop_user "${user}" systemctl --user is-active "${ramp_unit}.service" 2>/dev/null || echo inactive)"
        [[ "${st}" == "active" || "${st}" == "activating" ]] || break
        sleep 0.5
        w=$(( w + 1 ))
    done
    run_as_desktop_user "${user}" systemctl --user stop "${ramp_unit}.service" >/dev/null 2>&1 || true
    local ramp_result
    ramp_result="$(run_as_desktop_user "${user}" systemctl --user show -p Result --value "${ramp_unit}.service" 2>/dev/null || echo unknown)"
    run_as_desktop_user "${user}" systemctl --user reset-failed "${ramp_unit}.service" >/dev/null 2>&1 || true

    # Phase B: Targeted disposable cgroup thrash proving systemd-oomd kills ONLY nullg-chaos-oom-hog
    local hog_unit="nullg-chaos-oom-hog"
    run_as_desktop_user "${user}" systemctl --user stop "${hog_unit}.service" >/dev/null 2>&1 || true
    run_as_desktop_user "${user}" systemctl --user reset-failed "${hog_unit}.service" >/dev/null 2>&1 || true

    info "OOM Phase B: launching disposable ${hog_unit}.service to trigger real systemd-oomd kill..."
    run_as_desktop_user "${user}" systemd-run --user \
        --unit="${hog_unit}" \
        --slice=app.slice \
        --property=OOMScoreAdjust=1000 \
        --property=ManagedOOMMemoryPressure=kill \
        --property=ManagedOOMMemoryPressureLimit=40% \
        --property=ManagedOOMSwap=kill \
        --property=MemoryHigh=64M \
        --property=MemorySwapMax=192M \
        --property=MemoryMax=256M \
        python3 -c '
import os, time
# Continuously touch anonymous pages above MemoryHigh to generate sustained >80% cgroup memory PSI
bufs = [bytearray(os.urandom(1024 * 1024)) for _ in range(180)]
t_end = time.monotonic() + 60.0
idx = 0
while time.monotonic() < t_end:
    b = bufs[idx % len(bufs)]
    for off in range(0, len(b), 4096):
        b[off] = (b[off] + 1) & 0xFF
    idx += 1
' >/dev/null 2>&1 || true

    local hw=0 hog_killed=0
    while (( hw < OOM_HOG_TIMEOUT_SECS * 2 )); do
        local z_o z_c z_t
        read -r z_o z_c z_t <<< "$(zram_orig_and_compr_bytes)"
        if (( z_o > peak_orig )); then peak_orig="${z_o}"; fi
        if (( z_c > peak_compr )); then peak_compr="${z_c}"; fi

        local hst hres
        hst="$(run_as_desktop_user "${user}" systemctl --user is-active "${hog_unit}.service" 2>/dev/null || echo inactive)"
        if [[ "${hst}" != "active" && "${hst}" != "activating" ]]; then
            hres="$(run_as_desktop_user "${user}" systemctl --user show -p Result --value "${hog_unit}.service" 2>/dev/null || echo unknown)"
            if [[ "${hres}" == "oom-kill" || "${hres}" == "signal" ]]; then
                hog_killed=1
            fi
            break
        fi
        sleep 0.5
        hw=$(( hw + 1 ))
    done
    local hog_result
    hog_result="$(run_as_desktop_user "${user}" systemctl --user show -p Result --value "${hog_unit}.service" 2>/dev/null || echo unknown)"
    run_as_desktop_user "${user}" systemctl --user stop "${hog_unit}.service" >/dev/null 2>&1 || true
    run_as_desktop_user "${user}" systemctl --user reset-failed "${hog_unit}.service" >/dev/null 2>&1 || true

    # Verify all critical processes survived with exact same PID BEFORE unlocking
    local niri_after bar_after guard_after oo7_after lock_after
    niri_after="$(pgrep -x niri | head -n1 || true)"
    bar_after="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_after="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_after="$(pgrep -x oo7-daemon | head -n1 || true)"
    lock_after="$(pgrep -f 'nullg-login lock' | head -n1 || true)"

    if (( locked_for_oom == 1 )) && [[ -n "${lock_after}" ]]; then
        unlock_active_lock_with_secret "${user}" "${LOCK_TIMEOUT_SECS}"
    fi
    cleanup_secrets

    local oomd_lines kernel_oom_lines gpu_after
    oomd_lines="$(journalctl -u systemd-oomd --since "${t_since}" --no-pager 2>/dev/null | grep -i 'killed' || true)"
    kernel_oom_lines="$(journalctl -k --since "${t_since}" --no-pager 2>/dev/null | grep -iE 'Out of memory: Killed process|oom-kill' || true)"
    gpu_after="$(count_gpu_faults_boot)"

    python3 - \
        "${OUT_DIR}/oom.json" "${oomd_active}" "${target_ramp_mib}" "${ramp_result}" \
        "${hog_result}" "${hog_killed}" \
        "${z_orig_before}" "${peak_orig}" "${z_compr_before}" "${peak_compr}" \
        "${niri_pid}" "${niri_after:-0}" "${niri_oom}" \
        "${lock_pid:-0}" "${lock_after:-0}" "${lock_oom}" \
        "${bar_pid:-0}" "${bar_after:-0}" "${bar_oom}" \
        "${guard_pid:-0}" "${guard_after:-0}" "${oo7_pid:-0}" "${oo7_after:-0}" \
        "$(( gpu_after - gpu_before ))" "${oomd_lines}" "${kernel_oom_lines}" <<'PY'
import json, sys, time
(
    out_path, oomd_active, ramp_mib, ramp_res,
    hog_res, hog_killed,
    z_orig_b, z_orig_p, z_compr_b, z_compr_p,
    np_b, np_a, n_oom,
    lp_b, lp_a, l_oom,
    bp_b, bp_a, b_oom,
    gp_b, gp_a, op_b, op_a,
    gpu_delta, oomd_lines, kern_lines
) = sys.argv[1:27]

oomd_kill_list = [ln.strip() for ln in oomd_lines.splitlines() if ln.strip()]
kern_kill_list = [ln.strip() for ln in kern_lines.splitlines() if ln.strip()]

# Check whether any non-disposable (non-chaos) unit or critical process was killed
protected_tokens = ("niri", "nullg-login", "nullg-lock", "nullg-bar", "nullg-sleep-guard", "greetd", "oo7-daemon", "antigravity", "chromium")
protected_kills = [
    ln for ln in (oomd_kill_list + kern_kill_list)
    if any(tok in ln.lower() for tok in protected_tokens)
]
non_chaos_oomd_kills = [
    ln for ln in oomd_kill_list
    if "nullg-chaos-" not in ln.lower()
]

pids_intact = (
    np_b == np_a
    and (lp_b == "0" or lp_b == lp_a)
    and (bp_b == "0" or bp_b == bp_a)
    and (gp_b == "0" or gp_b == gp_a)
    and (op_b == "0" or op_b == op_a)
)
zram_delta_bytes = int(z_orig_p) - int(z_orig_b)
disposable_killed = (
    hog_killed == "1"
    or hog_res in ("oom-kill", "signal")
    or any("nullg-chaos-" in ln.lower() for ln in (oomd_kill_list + kern_kill_list))
)

ok = (
    oomd_active == "active"
    and pids_intact
    and int(n_oom) <= -900
    and (lp_b == "0" or int(l_oom) <= -900)
    and len(protected_kills) == 0
    and len(non_chaos_oomd_kills) == 0
    and disposable_killed
    and zram_delta_bytes > 0
    and int(gpu_delta) == 0
)

payload = {
    "ok": ok,
    "stage": "oom",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "systemd_oomd_active": oomd_active == "active",
    "ramp_target_mib": int(ramp_mib),
    "ramp_unit_result": ramp_res,
    "hog_unit_result": hog_res,
    "disposable_allocator_killed": disposable_killed,
    "zram_orig_bytes_before": int(z_orig_b),
    "zram_orig_bytes_peak": int(z_orig_p),
    "zram_orig_mib_peak": round(int(z_orig_p) / (1024 * 1024), 2),
    "zram_compr_mib_peak": round(int(z_compr_p) / (1024 * 1024), 2),
    "zram_orig_delta_bytes": zram_delta_bytes,
    "pids_intact": pids_intact,
    "oom_score_adj": {
        "niri": int(n_oom),
        "nullg_lock": int(l_oom) if lp_b != "0" else None,
        "nullg_bar": int(b_oom) if bp_b != "0" else None,
    },
    "oomd_kills": oomd_kill_list,
    "kernel_oom_kills": kern_kill_list,
    "protected_kills": protected_kills,
    "non_chaos_oomd_kills": non_chaos_oomd_kills,
    "gpu_faults_delta": int(gpu_delta),
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: ui-monkey (10x Lock/Unlock + Bad Pass + CapsLock + Ctrl+U + niri Storm)
# ==============================================================================
cmd_ui_monkey() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "ui-monkey", "dry_run": true, "cycles": %s, "lock_timeout_secs": %s}\n' \
            "${UI_CYCLES}" "${LOCK_TIMEOUT_SECS}"
        return 0
    fi

    local user
    user="$(detect_desktop_user "${DESKTOP_USER}")"
    mkdir -p "${OUT_DIR}"
    read_password_stdin
    ensure_uinput_ready

    local niri_pid_before bar_pid_before guard_pid_before oo7_pid_before
    niri_pid_before="$(pgrep -x niri | head -n1 || true)"
    bar_pid_before="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_pid_before="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_pid_before="$(pgrep -x oo7-daemon | head -n1 || true)"
    [[ -n "${niri_pid_before}" ]] || die "niri compositor is not running."

    local gpu_before
    gpu_before="$(count_gpu_faults_boot)"
    local cycle_log="${OUT_DIR}/ui-monkey-cycles.jsonl"
    : > "${cycle_log}"

    local i=1 passed=0 grim_blocked_count=0 bad_pass_rejected=0 capslock_ctrlu_cycles=0
    local t_start
    t_start="$(date +%s)"

    while (( i <= UI_CYCLES )); do
        info "UI-monkey cycle ${i}/${UI_CYCLES}: compositor storm -> ext_session_lock_v1 -> adversarial input -> unlock..."

        # 1. Rapid workspace switching & window resize/focus storm while unlocked
        local ws
        for ws in 2 3 4 1 2 1; do
            run_as_desktop_user "${user}" niri msg action focus-workspace "${ws}" >/dev/null 2>&1 || true
            sleep 0.06
        done
        run_as_desktop_user "${user}" niri msg action switch-preset-column-width >/dev/null 2>&1 || true
        sleep 0.06
        run_as_desktop_user "${user}" niri msg action focus-column-right >/dev/null 2>&1 || true
        sleep 0.05
        run_as_desktop_user "${user}" niri msg action focus-column-left >/dev/null 2>&1 || true
        sleep 0.05
        run_as_desktop_user "${user}" niri msg action maximize-window-to-edges >/dev/null 2>&1 || true
        sleep 0.08
        run_as_desktop_user "${user}" niri msg action maximize-window-to-edges >/dev/null 2>&1 || true
        sleep 0.1

        # 2. Engage real nullg-lock.service (ext_session_lock_v1)
        local lpid
        lpid="$(ensure_lock_engaged "${user}")"

        # 3. Verify grim is blocked while locked (MUST hold on every cycle)
        local g_blk
        g_blk="$(check_grim_blocked "${user}")"
        if [[ "${g_blk}" == "1" ]]; then
            grim_blocked_count=$(( grim_blocked_count + 1 ))
        fi

        # 4. Adversarial input mix
        local mode="bad_password"
        local stayed_locked=1
        if (( i % 2 == 1 )); then
            # Odd cycle: 1 bad password attempt (stays under pam_faillock deny=3; next good unlock resets tally)
            mode="bad_password"
            sleep 0.2
            printf '%s' "WrongChaosPass!${i}" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 8 --file -
            sleep 0.08
            YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_ENTER}:1" "${KEY_ENTER}:0"
            sleep 0.8
            if kill -0 "${lpid}" 2>/dev/null; then
                bad_pass_rejected=$(( bad_pass_rejected + 1 ))
            else
                stayed_locked=0
            fi
        else
            # Even cycle: CapsLock ON -> junk -> Ctrl+U clear -> CapsLock OFF -> junk -> Ctrl+Backspace clear
            mode="capslock_ctrl_u"
            sleep 0.2
            YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_CAPSLOCK}:1" "${KEY_CAPSLOCK}:0"
            sleep 0.08
            printf '%s' "junkcaps" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 8 --file -
            sleep 0.08
            YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_LEFTCTRL}:1" "${KEY_U}:1" "${KEY_U}:0" "${KEY_LEFTCTRL}:0"
            sleep 0.08
            YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_CAPSLOCK}:1" "${KEY_CAPSLOCK}:0"
            sleep 0.08
            printf '%s' "xy" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 8 --file -
            sleep 0.08
            YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_LEFTCTRL}:1" "${KEY_BACKSPACE}:1" "${KEY_BACKSPACE}:0" "${KEY_LEFTCTRL}:0"
            sleep 0.08
            if kill -0 "${lpid}" 2>/dev/null; then
                capslock_ctrlu_cycles=$(( capslock_ctrlu_cycles + 1 ))
            else
                stayed_locked=0
            fi
        fi

        # 5. Unlock cleanly with valid password
        local unlocked_ok=0 post_shot_ok=0
        if (( stayed_locked == 1 )); then
            unlock_active_lock_with_secret "${user}" "${LOCK_TIMEOUT_SECS}"
            unlocked_ok=1
            sleep 0.3
            if capture_grim_ok "${user}" "${OUT_DIR}/ui-monkey-cycle-${i}.png"; then
                post_shot_ok=1
            fi
        fi

        local cur_niri cur_bar
        cur_niri="$(pgrep -x niri | head -n1 || true)"
        cur_bar="$(pgrep -x nullg-bar | head -n1 || true)"
        local cycle_ok=0
        if [[ "${g_blk}" == "1" && "${stayed_locked}" == "1" && "${unlocked_ok}" == "1" && "${post_shot_ok}" == "1" && "${cur_niri}" == "${niri_pid_before}" ]]; then
            cycle_ok=1
            passed=$(( passed + 1 ))
        fi

        printf '{"cycle":%d,"mode":"%s","locked_grim_blocked":%s,"stayed_locked_on_adversarial":%s,"unlocked_ok":%s,"post_shot_ok":%s,"niri_alive":%s,"ok":%s}\n' \
            "${i}" "${mode}" \
            "$([[ "${g_blk}" == "1" ]] && echo true || echo false)" \
            "$([[ "${stayed_locked}" == "1" ]] && echo true || echo false)" \
            "$([[ "${unlocked_ok}" == "1" ]] && echo true || echo false)" \
            "$([[ "${post_shot_ok}" == "1" ]] && echo true || echo false)" \
            "$([[ "${cur_niri}" == "${niri_pid_before}" ]] && echo true || echo false)" \
            "$([[ "${cycle_ok}" == "1" ]] && echo true || echo false)" \
            >> "${cycle_log}"

        if (( cycle_ok == 0 )); then
            info "UI-monkey cycle ${i} FAILED; stopping early."
            break
        fi
        i=$(( i + 1 ))
    done

    cleanup_secrets
    local t_end
    t_end="$(date +%s)"

    local niri_pid_after bar_pid_after guard_pid_after oo7_pid_after gpu_after outputs_txt
    niri_pid_after="$(pgrep -x niri | head -n1 || true)"
    bar_pid_after="$(pgrep -x nullg-bar | head -n1 || true)"
    guard_pid_after="$(pgrep -f 'nullg-login sleep-guard' | head -n1 || true)"
    oo7_pid_after="$(pgrep -x oo7-daemon | head -n1 || true)"
    gpu_after="$(count_gpu_faults_boot)"
    outputs_txt="$(run_as_desktop_user "${user}" niri msg outputs 2>/dev/null || true)"

    python3 - \
        "${OUT_DIR}/ui-monkey.json" "${UI_CYCLES}" "${passed}" "${grim_blocked_count}" \
        "${bad_pass_rejected}" "${capslock_ctrlu_cycles}" "$(( t_end - t_start ))" \
        "${niri_pid_before}" "${niri_pid_after:-0}" \
        "${bar_pid_before:-0}" "${bar_pid_after:-0}" \
        "${guard_pid_before:-0}" "${guard_pid_after:-0}" \
        "${oo7_pid_before:-0}" "${oo7_pid_after:-0}" \
        "$(( gpu_after - gpu_before ))" "${outputs_txt}" <<'PY'
import json, sys, time
(
    out_path, target_c, passed_c, grim_blk,
    bad_rej, caps_c, wall_s,
    np_b, np_a, bp_b, bp_a, gp_b, gp_a, op_b, op_a,
    gpu_delta, outputs_txt
) = sys.argv[1:18]

target_i, passed_i, grim_i = int(target_c), int(passed_c), int(grim_blk)
pids_intact = (
    np_b == np_a
    and (bp_b == "0" or bp_b == bp_a)
    and (gp_b == "0" or gp_b == gp_a)
    and (op_b == "0" or op_b == op_a)
)
edp_ok = ("3456x2234" in outputs_txt) and ("120" in outputs_txt)
ok = (
    passed_i == target_i
    and grim_i == target_i
    and pids_intact
    and edp_ok
    and int(gpu_delta) == 0
)
payload = {
    "ok": ok,
    "stage": "ui-monkey",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "target_cycles": target_i,
    "passed_cycles": passed_i,
    "locked_grim_blocked_cycles": grim_i,
    "bad_password_rejections": int(bad_rej),
    "capslock_ctrl_u_cycles": int(caps_c),
    "wall_seconds": int(wall_s),
    "pids_intact": pids_intact,
    "edp1_3456x2234_120hz": edp_ok,
    "gpu_faults_delta": int(gpu_delta),
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: rollback-stage-broken
# Stages a pending trial generation with panic=3, corrupts ONLY the trial
# initramfs.img (4 KiB non-CPIO payload), pins default_entry -> 2 (Confirmed
# RO Snapper Rollback), clears FAT dirty bit, and verifies oneshot is armed.
# ==============================================================================
cmd_rollback_stage_broken() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "rollback-stage-broken", "dry_run": true}\n'
        return 0
    fi

    mkdir -p "${OUT_DIR}"
    command -v nullg-bootctl >/dev/null 2>&1 || die "Missing nullg-bootctl."
    command -v snapper >/dev/null 2>&1 || die "Missing snapper."
    command -v aurora-limine-oneshot >/dev/null 2>&1 || die "Missing aurora-limine-oneshot."

    local pre_json
    pre_json="$(nullg-bootctl --esp "${ESP_DIR}" status --json)"

    local pre_check
    pre_check="$(python3 - "${pre_json}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
if not st.get("state_well_formed"):
    sys.exit("Pre-flight failed: nullg-bootctl state_well_formed is false.")
if st.get("pending_trial_generation") is not None:
    sys.exit(f"Pre-flight failed: pending_trial_generation already set ({st['pending_trial_generation']}).")
if not st.get("esp_headroom_ok"):
    sys.exit(f"Pre-flight failed: ESP headroom below 30% ({st.get('esp_free_percent')}%).")
if not st.get("stage2_boot_old_preserved"):
    sys.exit("Pre-flight failed: m1n1/boot.bin.old missing.")
active = st["active_confirmed_generation"]
conf = next((g for g in st.get("generations", []) if g["generation_id"] == active), None)
if not conf or int(conf.get("snapper_id", 0)) <= 0:
    sys.exit("Pre-flight failed: active confirmed generation has no RO snapper_id.")
print(f"{active}\t{conf['snapper_id']}\t{conf['kernel_release']}")
PY
)"
    local prev_confirmed confirmed_snapper krel
    IFS=$'\t' read -r prev_confirmed confirmed_snapper krel <<< "${pre_check}"

    # Verify confirmed RO Snapper snapshot is genuinely ro=true before staging fault
    local ro_prop
    ro_prop="$(btrfs property get -ts "/.snapshots/${confirmed_snapper}/snapshot" ro 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "${ro_prop}" == "ro=true" ]] || die "Confirmed snapshot #${confirmed_snapper} is not ro=true (got '${ro_prop}')."

    if [[ -x /usr/local/bin/nullg-dev-guard ]]; then
        /usr/local/bin/nullg-dev-guard pre "chaos-rollback-$(date +%s)" || true
    fi

    local root_uuid
    root_uuid="$(findmnt -no UUID / 2>/dev/null | head -n1 || true)"
    [[ -n "${root_uuid}" ]] || die "Could not determine Btrfs root UUID."

    local trial_snapper
    trial_snapper="$(snapper -c root create --type single --read-only --print-number --description "nullg-chaos-soak-broken-trial")"
    [[ "${trial_snapper}" =~ ^[0-9]+$ ]] || die "Failed to create RO Snapper snapshot for chaos trial."

    info "Staging trial generation with panic=3 (snapper=${trial_snapper}, kernel=${krel})..."
    nullg-bootctl --esp "${ESP_DIR}" stage \
        --kernel "/boot/vmlinuz-linux-aurora" \
        --initramfs "/boot/initramfs-linux-aurora.img" \
        --kernel-release "${krel}" \
        --pkgbase "linux-aurora" \
        --root-uuid "${root_uuid}" \
        --snapper-id "${trial_snapper}" \
        --extra-cmdline "panic=3"

    local post_stage_json
    post_stage_json="$(nullg-bootctl --esp "${ESP_DIR}" status --json)"
    local staged_meta
    staged_meta="$(python3 - "${post_stage_json}" "${prev_confirmed}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
prev = int(sys.argv[2])
trial = st.get("pending_trial_generation")
if not trial or int(trial) == prev:
    sys.exit(f"Stage did not produce a distinct pending_trial_generation (got {trial}).")
if not st.get("esp_headroom_ok"):
    sys.exit(f"Post-stage ESP headroom below 30% ({st.get('esp_free_percent')}%).")
if len(st.get("generations", [])) > 3:
    sys.exit(f"Post-stage generation count > 3 ({len(st.get('generations', []))}).")
oneshot = st.get("oneshot_armed") or ""
if not oneshot:
    sys.exit("LoaderEntryOneShot was not armed by nullg-bootctl stage.")
print(f"{trial}\t{oneshot}\t{st['esp_free_percent']}\t{len(st['generations'])}")
PY
)"
    local trial_gen oneshot_id esp_free_pct gen_count
    IFS=$'\t' read -r trial_gen oneshot_id esp_free_pct gen_count <<< "${staged_meta}"

    local trial_dir
    trial_dir="$(printf '%s/NullG/gen-%04d' "${ESP_DIR}" "${trial_gen}")"
    local trial_initrd="${trial_dir}/initramfs.img"
    [[ -f "${trial_initrd}" ]] || die "Expected staged trial initramfs at ${trial_initrd}."

    # Inject 4 KiB corrupt initramfs ONLY into the staged pending_trial slot
    info "Injecting 4 KiB corrupt initramfs payload into ONLY ${trial_initrd}..."
    dd if=/dev/urandom of="${trial_initrd}" bs=4096 count=1 status=none
    sync

    # Flip default_entry: 1 -> 2 in ESP/limine.conf ONLY after verifying Entry 2 is
    # the confirmed generation's immutable RO Snapper Rollback entry.
    python3 - "${ESP_DIR}/limine.conf" "${confirmed_snapper}" "${oneshot_id}" <<'PY'
import pathlib, re, sys

limine_path = pathlib.Path(sys.argv[1])
snap_id = sys.argv[2]
txt = limine_path.read_text(encoding="utf-8")

entries = re.split(r"(?m)^/", txt)[1:]
if len(entries) < 3:
    sys.exit(f"Expected >= 3 Limine entries (RW, RO Rollback, Pending Trial), found {len(entries)}.")
entry2 = entries[1]
expected_subvol = f"ro rootflags=subvol=snapshots/{snap_id}/snapshot"
if expected_subvol not in entry2:
    sys.exit(f"Entry 2 in limine.conf is NOT confirmed RO Rollback ({expected_subvol}):\n{entry2}")
if "dtb_path" in txt:
    sys.exit("Forbidden dtb_path detected in limine.conf.")
if not re.search(r"(?m)^default_entry:\s*1\s*$", txt):
    sys.exit("Expected default_entry: 1 before chaos fault flip.")

updated = re.sub(r"(?m)^default_entry:\s*1\s*$", "default_entry: 2", txt, count=1)
tmp = limine_path.with_suffix(".conf.chaos.tmp")
tmp.write_text(updated, encoding="utf-8")
tmp.replace(limine_path)
PY

    # Clear FAT dirty bit cleanly before rebooting
    local esp_dev
    esp_dev="$(findmnt -no SOURCE "${ESP_DIR}")"
    sync
    umount "${ESP_DIR}"
    fsck.vfat -a "${esp_dev}" >/dev/null 2>&1 || true
    local fsck_ro_rc=0
    fsck.vfat -n "${esp_dev}" >/dev/null 2>&1 || fsck_ro_rc=$?
    mount "${ESP_DIR}"
    (( fsck_ro_rc == 0 )) || die "fsck.vfat -n failed after staging broken trial (rc=${fsck_ro_rc})."

    local oneshot_check
    oneshot_check="$(aurora-limine-oneshot get 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "${oneshot_check}" == "${oneshot_id}" ]] || die "LoaderEntryOneShot mismatch (${oneshot_check} != ${oneshot_id})."

    python3 - \
        "${OUT_DIR}/rollback-staged.json" "${prev_confirmed}" "${confirmed_snapper}" \
        "${trial_gen}" "${trial_snapper}" "${oneshot_id}" "${esp_free_pct}" "${gen_count}" <<'PY'
import json, sys, time
out_path, prev_c, conf_s, trial_g, trial_s, oneshot, esp_pct, g_cnt = sys.argv[1:9]
payload = {
    "ok": True,
    "stage": "rollback-stage-broken",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "prev_confirmed_gen": int(prev_c),
    "confirmed_snapper_id": int(conf_s),
    "broken_trial_gen": int(trial_g),
    "trial_snapper_id": int(trial_s),
    "oneshot_armed": oneshot,
    "default_entry_pinned_to": 2,
    "esp_free_percent": int(esp_pct),
    "generation_count": int(g_cnt),
    "fsck_vfat_n_clean": True,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
PY
}

# ==============================================================================
# SUBCOMMAND: rollback-verify-and-recover
# Runs AFTER hands-off automatic fallback into RO Snapper Rollback (overlay).
# Verifies Gate 0C rollback state, executes `nullg-bootctl rollback`, verifies
# fsck.vfat -n / ESP headroom / boot.bin.old, and cleans up the chaos snapshot.
# ==============================================================================
cmd_rollback_verify_and_recover() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "rollback-verify-and-recover", "dry_run": true}\n'
        return 0
    fi

    mkdir -p "${OUT_DIR}"
    local g0c_script="${REPO_DIR}/gates/gate-0c/nullg-gate0c-verify.sh"
    [[ -f "${g0c_script}" ]] || die "Gate 0C verifier not found at ${g0c_script}."

    # Check failed units BEFORE rollback: only nullg-boot-confirm.service is expected
    # to have refused promoting the corrupted trial; zero other units may fail.
    local failed_units_raw
    failed_units_raw="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' || true)"

    local pre_rb_status
    pre_rb_status="$(nullg-bootctl --esp "${ESP_DIR}" status --json)"

    info "Executing nullg-bootctl rollback to prune corrupted trial and restore default_entry=1..."
    local rb_out="" rb_rc=0
    rb_out="$(nullg-bootctl --esp "${ESP_DIR}" rollback 2>&1)" || rb_rc=$?

    local post_rb_status
    post_rb_status="$(nullg-bootctl --esp "${ESP_DIR}" status --json)"

    # Clean up temporary chaos Snapper snapshot if provided
    if [[ -n "${TRIAL_SNAPPER_ID}" && "${TRIAL_SNAPPER_ID}" =~ ^[0-9]+$ ]]; then
        snapper -c root delete "${TRIAL_SNAPPER_ID}" >/dev/null 2>&1 || true
    fi

    # Verify Gate 0C rollback state (overlay over RO snapshot + clean confirmed ESP manifests + boot.bin.old)
    local g0c_rc=0 g0c_json=""
    g0c_json="$(bash "${g0c_script}" --expect-mode rollback --esp "${ESP_DIR}" --require-boot-old --format json 2>/dev/null)" || g0c_rc=$?

    # Read-only fsck.vfat -n hygiene check on ESP
    local esp_dev fsck_n_rc=0
    esp_dev="$(findmnt -no SOURCE "${ESP_DIR}")"
    sync
    fsck.vfat -n "${esp_dev}" >/dev/null 2>&1 || fsck_n_rc=$?

    local gpu_faults
    gpu_faults="$(count_gpu_faults_boot)"

    python3 - \
        "${OUT_DIR}/rollback-recover.json" "${g0c_rc}" "${g0c_json}" \
        "${failed_units_raw}" "${pre_rb_status}" "${rb_rc}" "${rb_out}" \
        "${post_rb_status}" "${fsck_n_rc}" "${gpu_faults}" \
        "${PREV_CONFIRMED_GEN:-0}" "${BROKEN_TRIAL_GEN:-0}" <<'PY'
import json, sys, time
(
    out_path, g0c_rc, g0c_raw,
    failed_raw, pre_raw, rb_rc, rb_out,
    post_raw, fsck_rc, gpu_faults,
    exp_conf, exp_trial
) = sys.argv[1:13]

try:
    g0c = json.loads(g0c_raw)
except Exception:
    g0c = {"raw": g0c_raw}
pre_st = json.loads(pre_raw)
post_st = json.loads(post_raw)

failed_units = [u.strip() for u in failed_raw.splitlines() if u.strip()]
unexpected_failed = [u for u in failed_units if u != "nullg-boot-confirm.service"]

exp_conf_i, exp_trial_i = int(exp_conf), int(exp_trial)
broken_not_promoted = (
    (exp_conf_i == 0 or pre_st.get("active_confirmed_generation") == exp_conf_i)
    and (exp_trial_i == 0 or pre_st.get("pending_trial_generation") == exp_trial_i)
)
post_clean = (
    post_st.get("pending_trial_generation") is None
    and bool(post_st.get("state_well_formed"))
    and bool(post_st.get("esp_headroom_ok"))
    and int(post_st.get("esp_free_percent", 0)) >= 30
    and len(post_st.get("generations", [])) <= 3
    and bool(post_st.get("stage2_boot_bin_present"))
    and bool(post_st.get("stage2_boot_old_preserved"))
    and not post_st.get("oneshot_armed")
)
ok = (
    int(g0c_rc) == 0
    and len(unexpected_failed) == 0
    and broken_not_promoted
    and int(rb_rc) == 0
    and post_clean
    and int(fsck_rc) == 0
    and int(gpu_faults) == 0
)
payload = {
    "ok": ok,
    "stage": "rollback-verify-and-recover",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "gate0c_rollback_rc": int(g0c_rc),
    "gate0c_rollback": g0c,
    "failed_units_in_ro_fallback": failed_units,
    "unexpected_failed_units": unexpected_failed,
    "broken_trial_refused_promotion": broken_not_promoted,
    "rollback_rc": int(rb_rc),
    "rollback_output": rb_out.strip(),
    "post_rollback_bootctl": post_st,
    "fsck_vfat_n_rc": int(fsck_rc),
    "gpu_faults": int(gpu_faults),
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: rollback-verify-normal
# Runs AFTER rebooting back into restored Normal RW (subvol=root).
# ==============================================================================
cmd_rollback_verify_normal() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "rollback-verify-normal", "dry_run": true}\n'
        return 0
    fi

    mkdir -p "${OUT_DIR}"
    local g0c_script="${REPO_DIR}/gates/gate-0c/nullg-gate0c-verify.sh"
    [[ -f "${g0c_script}" ]] || die "Gate 0C verifier not found at ${g0c_script}."

    local g0c_rc=0 g0c_json=""
    g0c_json="$(bash "${g0c_script}" --expect-mode normal --esp "${ESP_DIR}" --require-boot-old --format json 2>/dev/null)" || g0c_rc=$?

    local boot_status failed_raw esp_dev fsck_n_rc=0 gpu_faults
    boot_status="$(nullg-bootctl --esp "${ESP_DIR}" status --json)"
    failed_raw="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' || true)"
    esp_dev="$(findmnt -no SOURCE "${ESP_DIR}")"
    fsck.vfat -n "${esp_dev}" >/dev/null 2>&1 || fsck_n_rc=$?
    gpu_faults="$(count_gpu_faults_boot)"

    python3 - \
        "${OUT_DIR}/rollback-normal.json" "${g0c_rc}" "${g0c_json}" \
        "${boot_status}" "${failed_raw}" "${fsck_n_rc}" "${gpu_faults}" <<'PY'
import json, sys, time
out_path, g0c_rc, g0c_raw, boot_raw, failed_raw, fsck_rc, gpu_faults = sys.argv[1:8]
try:
    g0c = json.loads(g0c_raw)
except Exception:
    g0c = {"raw": g0c_raw}
boot_st = json.loads(boot_raw)
failed_units = [u.strip() for u in failed_raw.splitlines() if u.strip()]
ok = (
    int(g0c_rc) == 0
    and len(failed_units) == 0
    and bool(boot_st.get("state_well_formed"))
    and boot_st.get("pending_trial_generation") is None
    and int(boot_st.get("esp_free_percent", 0)) >= 30
    and len(boot_st.get("generations", [])) <= 3
    and bool(boot_st.get("stage2_boot_old_preserved"))
    and int(fsck_rc) == 0
    and int(gpu_faults) == 0
)
payload = {
    "ok": ok,
    "stage": "rollback-verify-normal",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "gate0c_normal_rc": int(g0c_rc),
    "gate0c_normal": g0c,
    "failed_units": failed_units,
    "bootctl": boot_st,
    "fsck_vfat_n_rc": int(fsck_rc),
    "gpu_faults": int(gpu_faults),
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

# ==============================================================================
# SUBCOMMAND: security (Gate 0B 7/7 + 64-client _opbroker Flood/Slowloris + Firewall)
# ==============================================================================
cmd_security() {
    require_root
    if (( DRY_RUN == 1 )); then
        printf '{"ok": true, "stage": "security", "dry_run": true, "gate0b_mode": "%s", "op_flood_clients": %s, "op_slowloris_clients": %s}\n' \
            "${GATE0B_MODE}" "${OP_FLOOD_CLIENTS}" "${OP_SLOWLORIS_CLIENTS}"
        return 0
    fi

    local user
    user="$(detect_desktop_user "${DESKTOP_USER}")"
    mkdir -p "${OUT_DIR}"

    # 1. Gate 0B Confinement Probe (7/7 sandbox-only hard gate + host-audit transparency)
    local probe_bin=""
    if [[ -x "${REPO_DIR}/gates/gate-0b/nullg-gate0b-probe.sh" ]]; then
        probe_bin="${REPO_DIR}/gates/gate-0b/nullg-gate0b-probe.sh"
    elif command -v nullg-gate0b-probe.sh >/dev/null 2>&1; then
        probe_bin="$(command -v nullg-gate0b-probe.sh)"
    else
        die "nullg-gate0b-probe.sh not found."
    fi

    local sb_rc=0 sb_json=""
    sb_json="$(run_as_desktop_user "${user}" bash "${probe_bin}" --sandbox-only --wrapper /usr/bin/nullg-confinement --format json 2>/dev/null)" || sb_rc=$?

    local host_rc=0 host_json=""
    host_json="$(run_as_desktop_user "${user}" bash "${probe_bin}" --host-audit --format json 2>/dev/null)" || host_rc=$?

    # 2. 64-client concurrent _opbroker flood + 4-client drip-feed slowloris + post-flood liveness
    local broker_json=""
    broker_json="$(python3 - "${OPBROKER_SOCK}" "${OP_FLOOD_CLIENTS}" "${OP_SLOWLORIS_CLIENTS}" <<'PY'
import concurrent.futures, json, socket, sys, time

sock_path = sys.argv[1]
flood_n = int(sys.argv[2])
slow_n = int(sys.argv[3])

def flood_one(idx: int) -> dict:
    t0 = time.monotonic()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(8.0)
    try:
        s.connect(sock_path)
        s.sendall(f"READ op://ChaosFlood/Item{idx}/field\n".encode("utf-8"))
        chunks = []
        while True:
            data = s.recv(512)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        reply = b"".join(chunks).decode("utf-8", errors="replace").strip()
        return {
            "ok": reply.startswith("ERR "),
            "leaked_ok": reply.startswith("OK "),
            "reply": reply,
            "ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        return {"ok": False, "leaked_ok": False, "error": repr(exc), "ms": round((time.monotonic() - t0) * 1000.0, 2)}
    finally:
        s.close()

def slowloris_one(idx: int) -> dict:
    t0 = time.monotonic()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(9.5)
    payload = b"READ op://ChaosSlow/Item/field"
    try:
        s.connect(sock_path)
        # Drip 1 byte every 1.1s so per-read SO_RCVTIMEO would reset, testing DeadlineStream (5s wall cap)
        closed_early = False
        reply = b""
        for b in payload[:9]:
            try:
                s.sendall(bytes([b]))
            except (BrokenPipeError, ConnectionResetError, OSError):
                closed_early = True
                break
            time.sleep(1.1)
            # Check if server already sent ERR and closed
            s.setblocking(False)
            try:
                peek = s.recv(512)
                if peek:
                    reply += peek
                    closed_early = True
                    break
                if peek == b"":
                    closed_early = True
                    break
            except BlockingIOError:
                pass
            except (ConnectionResetError, OSError):
                closed_early = True
                break
            finally:
                s.setblocking(True)
                s.settimeout(9.5)

        if not closed_early:
            try:
                more = s.recv(512)
                reply += more
                closed_early = True
            except Exception:
                pass

        elapsed = round(time.monotonic() - t0, 2)
        rep_txt = reply.decode("utf-8", errors="replace").strip()
        # DeadlineStream must reject/close within <= 9.0s without leaking OK
        return {
            "ok": closed_early and (elapsed <= 9.0) and (not rep_txt.startswith("OK ")),
            "elapsed_s": elapsed,
            "reply": rep_txt,
        }
    except Exception as exc:
        elapsed = round(time.monotonic() - t0, 2)
        return {"ok": False, "elapsed_s": elapsed, "error": repr(exc)}
    finally:
        s.close()

t_flood0 = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(max_workers=flood_n) as ex:
    flood_res = list(ex.map(flood_one, range(flood_n)))
t_flood_ms = round((time.monotonic() - t_flood0) * 1000.0, 1)

with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, slow_n)) as ex:
    slow_res = list(ex.map(slowloris_one, range(slow_n)))

flood_ok = sum(1 for r in flood_res if r["ok"])
flood_leaks = sum(1 for r in flood_res if r.get("leaked_ok"))
flood_errs = [r for r in flood_res if not r["ok"]]
latencies = sorted(r["ms"] for r in flood_res)
p50_ms = latencies[len(latencies) // 2] if latencies else 0.0
p99_ms = latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))] if latencies else 0.0

slow_ok = sum(1 for r in slow_res if r["ok"])
slow_max_s = max((r["elapsed_s"] for r in slow_res), default=0.0)

print(json.dumps({
    "ok": (flood_ok == flood_n) and (flood_leaks == 0) and (slow_ok == slow_n),
    "flood_clients": flood_n,
    "flood_clean_denies": flood_ok,
    "flood_secret_leaks": flood_leaks,
    "flood_wall_ms": t_flood_ms,
    "flood_p50_ms": p50_ms,
    "flood_p99_ms": p99_ms,
    "flood_sample_failures": flood_errs[:3],
    "slowloris_clients": slow_n,
    "slowloris_enforced": slow_ok,
    "slowloris_max_s": slow_max_s,
    "slowloris_results": slow_res,
}))
PY
)"

    local broker_active broker_pid broker_rss
    broker_active="$(systemctl is-active nullg-opbroker.service 2>/dev/null || echo inactive)"
    broker_pid="$(pgrep -x nullg-opbroker | head -n1 || true)"
    broker_rss="$(rss_kib_for_pid "${broker_pid}")"

    # Unallowlisted client check via real SGID /usr/bin/nullg-op-read as desktop user
    local op_unallow_out="" op_unallow_rc=0
    op_unallow_out="$(run_as_desktop_user "${user}" /usr/bin/nullg-op-read "op://ChaosUnallowlisted/NonExistent/field" 2>&1)" || op_unallow_rc=$?

    local op_check_rc=-1 op_check_out=""
    if [[ -n "${OP_CHECK_REF}" ]]; then
        op_check_rc=0
        op_check_out="$(run_as_desktop_user "${user}" /usr/bin/nullg-op-read --check "${OP_CHECK_REF}" 2>&1)" || op_check_rc=$?
    fi

    # 3. Firewall verification (nullg-apply-firewall --check-only + live nft drop policies)
    local fw_rc=0 fw_out=""
    fw_out="$(/usr/bin/nullg-apply-firewall --check-only 2>&1)" || fw_rc=$?

    local nft_table="" nft_input_drop=0 nft_forward_drop=0
    nft_table="$(nft list table inet nullg_filter 2>/dev/null || true)"
    printf '%s\n' "${nft_table}" | grep -Eq 'hook input.*policy drop' && nft_input_drop=1
    printf '%s\n' "${nft_table}" | grep -Eq 'hook forward.*policy drop' && nft_forward_drop=1

    # 4. System health & zero-secret-leak journal audit
    local failed_raw gpu_faults secret_leaks
    failed_raw="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' || true)"
    gpu_faults="$(count_gpu_faults_boot)"
    secret_leaks="$(journalctl -b --no-pager 2>/dev/null | grep -Ec 'ops_eyJ[A-Za-z0-9_-]{20,}|OP_SERVICE_ACCOUNT_TOKEN=[^[:space:]]+' || true)"

    python3 - \
        "${OUT_DIR}/security.json" "${GATE0B_MODE}" \
        "${sb_rc}" "${sb_json}" "${host_rc}" "${host_json}" \
        "${broker_json}" "${broker_active}" "${broker_pid:-0}" "${broker_rss}" \
        "${op_unallow_rc}" "${op_unallow_out}" "${op_check_rc}" "${op_check_out}" \
        "${fw_rc}" "${fw_out}" "${nft_input_drop}" "${nft_forward_drop}" \
        "${failed_raw}" "${gpu_faults}" "${secret_leaks}" <<'PY'
import json, sys, time
(
    out_path, g0b_mode,
    sb_rc, sb_raw, host_rc, host_raw,
    broker_raw, broker_active, broker_pid, broker_rss,
    op_unallow_rc, op_unallow_out, op_check_rc, op_check_out,
    fw_rc, fw_out, nft_in_drop, nft_fwd_drop,
    failed_raw, gpu_faults, secret_leaks
) = sys.argv[1:22]

sb = json.loads(sb_raw) if sb_raw.strip() else {"raw": sb_raw}
host = json.loads(host_raw) if host_raw.strip() else {"raw": host_raw}
broker = json.loads(broker_raw)

sb_fails = int(sb.get("summary", {}).get("fail", 1))
sb_passes = int(sb.get("summary", {}).get("pass", 0))
host_results = host.get("results", [])
host_non_sudo_fails = [
    r for r in host_results
    if r.get("status") == "FAIL" and r.get("id") != "H-SUDOERS-ZERO-NOPASSWD"
]
host_sudo_fail = any(
    r.get("status") == "FAIL" and r.get("id") == "H-SUDOERS-ZERO-NOPASSWD"
    for r in host_results
)

if g0b_mode == "full":
    gate0b_ok = (int(sb_rc) == 0 and sb_fails == 0 and sb_passes >= 7 and int(host_rc) == 0)
elif g0b_mode == "sandbox-only":
    gate0b_ok = (int(sb_rc) == 0 and sb_fails == 0 and sb_passes >= 7)
else:
    # auto: 7/7 sandbox probes + all non-dev-sudoers host checks MUST pass; surface dev sudoers transparently
    gate0b_ok = (int(sb_rc) == 0 and sb_fails == 0 and sb_passes >= 7 and len(host_non_sudo_fails) == 0)

op_unallow_ok = (int(op_unallow_rc) != 0) and (
    "not_allowlisted" in op_unallow_out.lower()
    or "denied" in op_unallow_out.lower()
    or "rate_limited" in op_unallow_out.lower()
)
op_check_ok = (int(op_check_rc) == -1) or (int(op_check_rc) == 0)
broker_ok = (
    bool(broker.get("ok"))
    and broker_active == "active"
    and int(broker_pid) > 0
    and int(broker_rss) < 65536
    and op_unallow_ok
    and op_check_ok
)
fw_ok = (int(fw_rc) == 0) and (nft_in_drop == "1") and (nft_fwd_drop == "1")
failed_units = [u.strip() for u in failed_raw.splitlines() if u.strip()]

ok = (
    gate0b_ok
    and broker_ok
    and fw_ok
    and len(failed_units) == 0
    and int(gpu_faults) == 0
    and int(secret_leaks) == 0
)

payload = {
    "ok": ok,
    "stage": "security",
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "gate0b_mode": g0b_mode,
    "gate0b_ok": gate0b_ok,
    "gate0b_sandbox": {
        "rc": int(sb_rc),
        "pass": sb_passes,
        "fail": sb_fails,
    },
    "gate0b_host": {
        "rc": int(host_rc),
        "dev_bringup_sudoers_present": host_sudo_fail,
        "non_sudoers_host_failures": host_non_sudo_fails,
    },
    "opbroker": {
        "ok": broker_ok,
        "service_active": broker_active == "active",
        "pid": int(broker_pid),
        "rss_kib": int(broker_rss),
        "stress": broker,
        "unallowlisted_probe_denied": op_unallow_ok,
        "unallowlisted_probe_output": op_unallow_out.strip(),
        "live_check_rc": int(op_check_rc),
        "live_check_output": op_check_out.strip() if int(op_check_rc) >= 0 else "skipped",
    },
    "firewall": {
        "ok": fw_ok,
        "check_only_rc": int(fw_rc),
        "check_only_output": fw_out.strip(),
        "nft_input_policy_drop": nft_in_drop == "1",
        "nft_forward_policy_drop": nft_fwd_drop == "1",
    },
    "failed_units": failed_units,
    "gpu_faults": int(gpu_faults),
    "journal_secret_leaks": int(secret_leaks),
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
print(json.dumps(payload, indent=2))
sys.exit(0 if ok else 1)
PY
}

usage() {
    cat <<EOF
NullG v3.2 Accelerated Hardware Chaos Soak Suite (${PROG})

Usage:
  ${PROG} <subcommand> [options]

Subcommands:
  preflight                    Capture baseline hardware/compositor/ESP telemetry
  s2idle                       20x locked rtcwake -m freeze hammer (0 GPU faults, 0 FD/SHM leaks)
  unlock-lock                  Unlock active ext_session_lock_v1 (password on stdin) & verify eDP-1
  oom                          18 GB RAM -> zram0 spike + targeted systemd-oomd disposable kill
  ui-monkey                    10x lock/unlock + bad-password + CapsLock + Ctrl+U + niri storm (password on stdin)
  rollback-stage-broken        Stage panic=3 trial -> corrupt ONLY trial initramfs -> pin RO fallback
  rollback-verify-and-recover  Verify RO Snapper overlay fallback -> run nullg-bootctl rollback -> fsck.vfat -n
  rollback-verify-normal       Verify restored normal RW boot, 0 failed units & ESP hygiene
  security                     Gate 0B 7/7 + 64-client _opbroker flood/slowloris + firewall check

Common Options:
  --user <name>                Desktop username (auto-detected from niri if omitted)
  --out-dir <dir>              Receipt/artifact directory (default: /var/tmp/nullg-chaos-soak)
  --repo-dir <dir>             Path to nullg checkout on target (default: script parent)
  --esp <dir>                  ESP mountpoint (default: /boot/efi)
  --dry-run                    Validate arguments and emit dry-run plan JSON without mutating host

Stage Options:
  --s2idle-cycles <N>          Number of s2idle freeze cycles (default: 20)
  --wake-secs <S>              rtcwake sleep duration per cycle in seconds (default: 6)
  --settle-secs <S>            Post-wake settle delay in seconds (default: 3)
  --ensure-apps                Auto-launch missing Antigravity/Chromium Wayland windows
  --no-require-apps            Do not fail s2idle if Antigravity/Chromium are not open
  --no-lock-before-s2idle      Assume screen is already locked before s2idle
  --oom-ramp-max-mib <M>       Max disposable zram ramp MiB (default: 14336)
  --oom-hog-timeout <S>        Seconds to wait for systemd-oomd hog kill (default: 55)
  --no-lock-during-oom         Do not lock screen during OOM hammer (skips stdin password read)
  --ui-cycles <N>              Number of UI/lock monkey cycles (default: 10)
  --lock-timeout <S>           Lockscreen unlock wait timeout (default: 25)
  --gate0b-mode <M>            auto (default) | full | sandbox-only
  --op-flood-clients <N>       Concurrent _opbroker flood clients (default: 64)
  --op-slowloris-clients <N>   Concurrent _opbroker slowloris clients (default: 4)
  --op-check-ref <op://...>    Optional allowlisted op:// ref for post-flood --check
  --trial-snapper-id <N>       Temporary Snapper ID to delete during rollback recovery
  --prev-confirmed-gen <N>     Expected confirmed generation ID during rollback recovery
  --broken-trial-gen <N>       Expected broken trial generation ID during rollback recovery
  -h, --help                   Show this help text
EOF
}

if (( $# == 0 )); then
    usage
    exit 2
fi

if [[ "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
fi

SUBCMD="$1"
shift

while (( $# > 0 )); do
    case "$1" in
        --user) require_value "$1" "$#"; DESKTOP_USER="$2"; shift 2 ;;
        --out-dir) require_value "$1" "$#"; OUT_DIR="$2"; shift 2 ;;
        --repo-dir) require_value "$1" "$#"; REPO_DIR="$2"; shift 2 ;;
        --esp) require_value "$1" "$#"; ESP_DIR="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --s2idle-cycles) require_value "$1" "$#"; require_uint "$1" "$2"; S2IDLE_CYCLES="$2"; shift 2 ;;
        --wake-secs) require_value "$1" "$#"; require_uint "$1" "$2"; S2IDLE_WAKE_SECS="$2"; shift 2 ;;
        --settle-secs) require_value "$1" "$#"; require_uint "$1" "$2"; S2IDLE_SETTLE_SECS="$2"; shift 2 ;;
        --ensure-apps) ENSURE_APPS=1; shift ;;
        --no-require-apps) REQUIRE_APPS=0; shift ;;
        --no-lock-before-s2idle) LOCK_BEFORE_S2IDLE=0; shift ;;
        --oom-ramp-max-mib) require_value "$1" "$#"; require_uint "$1" "$2"; OOM_RAMP_MAX_MIB="$2"; shift 2 ;;
        --oom-hog-timeout) require_value "$1" "$#"; require_uint "$1" "$2"; OOM_HOG_TIMEOUT_SECS="$2"; shift 2 ;;
        --no-lock-during-oom) LOCK_DURING_OOM=0; shift ;;
        --ui-cycles) require_value "$1" "$#"; require_uint "$1" "$2"; UI_CYCLES="$2"; shift 2 ;;
        --lock-timeout) require_value "$1" "$#"; require_uint "$1" "$2"; LOCK_TIMEOUT_SECS="$2"; shift 2 ;;
        --gate0b-mode)
            require_value "$1" "$#"
            case "$2" in
                auto|full|sandbox-only) GATE0B_MODE="$2" ;;
                *) die "Invalid --gate0b-mode: $2 (expected auto|full|sandbox-only)" ;;
            esac
            shift 2
            ;;
        --op-flood-clients) require_value "$1" "$#"; require_uint "$1" "$2"; OP_FLOOD_CLIENTS="$2"; shift 2 ;;
        --op-slowloris-clients) require_value "$1" "$#"; require_uint "$1" "$2"; OP_SLOWLORIS_CLIENTS="$2"; shift 2 ;;
        --op-check-ref)
            require_value "$1" "$#"
            [[ "$2" == op://* ]] || die "--op-check-ref must start with op://"
            OP_CHECK_REF="$2"
            shift 2
            ;;
        --trial-snapper-id) require_value "$1" "$#"; require_uint "$1" "$2"; TRIAL_SNAPPER_ID="$2"; shift 2 ;;
        --prev-confirmed-gen) require_value "$1" "$#"; require_uint "$1" "$2"; PREV_CONFIRMED_GEN="$2"; shift 2 ;;
        --broken-trial-gen) require_value "$1" "$#"; require_uint "$1" "$2"; BROKEN_TRIAL_GEN="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

case "${SUBCMD}" in
    preflight) cmd_preflight ;;
    s2idle) cmd_s2idle ;;
    unlock-lock) cmd_unlock_lock ;;
    oom) cmd_oom ;;
    ui-monkey) cmd_ui_monkey ;;
    rollback-stage-broken) cmd_rollback_stage_broken ;;
    rollback-verify-and-recover) cmd_rollback_verify_and_recover ;;
    rollback-verify-normal) cmd_rollback_verify_normal ;;
    security) cmd_security ;;
    *) die "Unknown subcommand: ${SUBCMD}" ;;
esac
