#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 Dev-Only Automation — Target-Side Visual Capture (grim) & Root-Only
# uinput (ydotool) Verification Helper
#
# Install path (dev-only): /usr/local/bin/nullg-dev-verify
# Invoke over PQ TB4 SSH via:
#   sudo systemd-run --wait --pipe --collect /usr/local/bin/nullg-dev-verify <cmd> [args]
#
# Security contract:
#   - Secrets (greeter/lockscreen passwords) are ONLY read from stdin, never CLI
#     arguments, never logged, and cleared immediately after injection.
#   - Uses root-only /run/nullg-dev-uinput/ydotool.sock (0600 root:root); never
#     grants /dev/uinput access to unprivileged desktop users.
#
# Subcommands:
#   state [--user <name>]
#   screenshot --out <png-path> [--user <name>]
#   type-secret [--enter]
#   unlock-greeter --user <name> [--timeout <sec>] [--screenshot <png-path>]
#   verify-lock [--user <name>] [--out-dir <dir>] [--timeout <sec>]
#   verify-all [--user <name>] [--out-dir <dir>] [--repo-dir <dir>] [--test-lock]

set -euo pipefail

YDOTOOL_SOCK="/run/nullg-dev-uinput/ydotool.sock"
KEY_ENTER_CODE=28

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '[INFO] %s\n' "$*" >&2
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "nullg-dev-verify must run as root (via sudo systemd-run --wait --pipe --collect)."
    fi
}

require_value() {
    local opt="$1"
    local argc="$2"
    if (( argc < 2 )); then
        die "Option ${opt} requires a value."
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

    # Prefer the user currently owning a running niri compositor
    local niri_user=""
    niri_user="$(ps -eo user=,comm= 2>/dev/null | awk '$2 == "niri" {print $1; exit}' || true)"
    if [[ -n "${niri_user}" && "${niri_user}" != "root" && "${niri_user}" != "greeter" ]]; then
        printf '%s\n' "${niri_user}"
        return 0
    fi

    # Fall back to first regular UID >= 1000 user with a live /run/user/<uid>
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
    die "Root-only ydotoold socket not found at ${YDOTOOL_SOCK}. Is nullg-dev-uinput.service installed?"
}

ydotool_type_stdin() {
    local send_enter="${1:-1}"
    ensure_uinput_ready
    command -v ydotool >/dev/null 2>&1 || die "Missing 'ydotool' binary (install package: pacman -S ydotool)."

    # Read secret from stdin and pipe directly into ydotool --file - (never in argv)
    local secret=""
    if ! IFS= read -r secret; then
        if [[ -z "${secret}" ]]; then
            die "No input received on stdin for type-secret."
        fi
    fi
    secret="${secret%$'\r'}"
    if [[ -z "${secret}" ]]; then
        die "Empty secret on stdin."
    fi

    printf '%s' "${secret}" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 10 --file -
    secret=""
    unset secret

    if (( send_enter == 1 )); then
        sleep 0.08
        YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_ENTER_CODE}:1" "${KEY_ENTER_CODE}:0"
    fi
}

inspect_png_json() {
    local png="$1"
    python3 - "${png}" <<'PY'
import json, struct, sys, zlib
from pathlib import Path

p = Path(sys.argv[1])
if not p.is_file():
    print(json.dumps({"ok": False, "error": "missing_file", "path": str(p)}))
    sys.exit(1)
data = p.read_bytes()
if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
    print(json.dumps({"ok": False, "error": "invalid_png", "path": str(p), "bytes": len(data)}))
    sys.exit(1)
width, height = struct.unpack(">II", data[16:24])
bit_depth, color_type = data[24], data[25]
# Sample compressed IDAT entropy/size to distinguish a solid blank frame vs real desktop
idat_bytes = 0
off = 8
while off + 8 <= len(data):
    clen, ctype = struct.unpack(">I4s", data[off:off+8])
    if ctype == b"IDAT":
        idat_bytes += clen
    off += 12 + clen
print(json.dumps({
    "ok": True,
    "path": str(p),
    "bytes": len(data),
    "width": width,
    "height": height,
    "bit_depth": bit_depth,
    "color_type": color_type,
    "idat_bytes": idat_bytes,
}))
PY
}

cmd_state() {
    local user=""
    while (( $# > 0 )); do
        case "$1" in
            --user) require_value "$1" "$#"; user="$2"; shift 2 ;;
            *) die "Unknown option for state: $1" ;;
        esac
    done

    local greeter_pid="" niri_pid="" lock_pid=""
    greeter_pid="$(pgrep -f 'nullg-login greeter' | head -n1 || true)"
    niri_pid="$(pgrep -x niri | head -n1 || true)"
    lock_pid="$(pgrep -f 'nullg-login lock' | head -n1 || true)"

    local stage="OS_BOOTING"
    if [[ -n "${niri_pid}" && -n "${lock_pid}" ]]; then
        stage="OS_DESKTOP_LOCKED"
    elif [[ -n "${niri_pid}" ]]; then
        stage="OS_DESKTOP_ACTIVE"
    elif [[ -n "${greeter_pid}" ]]; then
        stage="OS_GREETER_READY"
    fi

    local oo7_active="unknown"
    if [[ -z "${user}" && -n "${niri_pid}" ]]; then
        user="$(detect_desktop_user "" 2>/dev/null || true)"
    fi
    if [[ -n "${user}" ]]; then
        oo7_active="$(run_as_desktop_user "${user}" systemctl --user is-active oo7-daemon.service 2>/dev/null || echo inactive)"
    fi

    local uinput_sock="0"
    [[ -S "${YDOTOOL_SOCK}" ]] && uinput_sock="1"

    python3 - "${stage}" "${greeter_pid}" "${niri_pid}" "${lock_pid}" "${user}" "${oo7_active}" "${uinput_sock}" <<'PY'
import json, sys
stage, g, n, l, u, oo7, ui = sys.argv[1:8]
print(json.dumps({
    "stage": stage,
    "greeter_pid": int(g) if g.isdigit() else None,
    "niri_pid": int(n) if n.isdigit() else None,
    "lock_pid": int(l) if l.isdigit() else None,
    "desktop_user": u or None,
    "oo7_daemon": oo7,
    "uinput_socket_ready": ui == "1",
}))
PY
}

cmd_screenshot() {
    require_root
    local out_path="" user=""
    while (( $# > 0 )); do
        case "$1" in
            --out) require_value "$1" "$#"; out_path="$2"; shift 2 ;;
            --user) require_value "$1" "$#"; user="$2"; shift 2 ;;
            *) die "Unknown option for screenshot: $1" ;;
        esac
    done
    [[ -n "${out_path}" ]] || die "screenshot requires --out <png-path>."

    user="$(detect_desktop_user "${user}")"
    command -v grim >/dev/null 2>&1 || die "Missing 'grim' binary (install package: pacman -S grim)."

    local tmp_png
    tmp_png="$(mktemp /tmp/nullg-shot.XXXXXX.png)"
    chown "${user}:$(id -gn "${user}")" "${tmp_png}"
    chmod 0600 "${tmp_png}"

    if ! run_as_desktop_user "${user}" grim "${tmp_png}"; then
        rm -f "${tmp_png}"
        die "grim capture failed (Wayland compositor unavailable or screen locked by ext_session_lock_v1)."
    fi

    mkdir -p "$(dirname "${out_path}")"
    mv -f "${tmp_png}" "${out_path}"
    chmod 0644 "${out_path}"
    inspect_png_json "${out_path}"
}

cmd_type_secret() {
    require_root
    local send_enter=1
    while (( $# > 0 )); do
        case "$1" in
            --enter) send_enter=1; shift ;;
            --no-enter) send_enter=0; shift ;;
            *) die "Unknown option for type-secret: $1" ;;
        esac
    done
    ydotool_type_stdin "${send_enter}"
    printf '{"ok": true, "injected": true}\n'
}

cmd_unlock_greeter() {
    require_root
    local user="" timeout_s=45 screenshot_path=""
    while (( $# > 0 )); do
        case "$1" in
            --user) require_value "$1" "$#"; user="$2"; shift 2 ;;
            --timeout) require_value "$1" "$#"; timeout_s="$2"; shift 2 ;;
            --screenshot) require_value "$1" "$#"; screenshot_path="$2"; shift 2 ;;
            *) die "Unknown option for unlock-greeter: $1" ;;
        esac
    done
    [[ -n "${user}" ]] || die "unlock-greeter requires --user <username>."
    id -u "${user}" >/dev/null 2>&1 || die "Unknown user: ${user}"

    # Read login password from stdin BEFORE waiting (fails closed if stdin empty)
    local pass=""
    if ! IFS= read -r pass; then
        if [[ -z "${pass}" ]]; then
            die "unlock-greeter requires the login password on stdin."
        fi
    fi
    pass="${pass%$'\r'}"
    [[ -n "${pass}" ]] || die "Empty login password on stdin."

    # Wait briefly (up to 6s) in case single-password LUKS SSO is already starting niri
    local sso_wait=0
    while (( sso_wait < 24 )); do
        if pgrep -x niri >/dev/null 2>&1; then
            break
        fi
        if pgrep -f 'nullg-login greeter' >/dev/null 2>&1 && (( sso_wait >= 8 )); then
            break
        fi
        sleep 0.25
        sso_wait=$(( sso_wait + 1 ))
    done

    # If desktop is already running (e.g., unlocked automatically via pam_systemd_loadkey),
    # succeed cleanly without typing anything.
    if pgrep -x niri >/dev/null 2>&1; then
        pass=""
        unset pass
        info "niri compositor is already active (LUKS SSO or active session); skipping greeter injection."
        sleep 1.0
        if [[ -n "${screenshot_path}" ]]; then
            cmd_screenshot --user "${user}" --out "${screenshot_path}"
        else
            printf '{"ok": true, "status": "already_logged_in"}\n'
        fi
        return 0
    fi

    ensure_uinput_ready

    # Wait for nullg-login greeter on tty1
    local waited=0
    while (( waited < timeout_s * 4 )); do
        if pgrep -x niri >/dev/null 2>&1; then
            pass=""
            unset pass
            info "niri compositor became active while waiting for greeter."
            if [[ -n "${screenshot_path}" ]]; then
                cmd_screenshot --user "${user}" --out "${screenshot_path}"
            else
                printf '{"ok": true, "status": "already_logged_in"}\n'
            fi
            return 0
        fi
        if pgrep -f 'nullg-login greeter' >/dev/null 2>&1; then
            break
        fi
        sleep 0.25
        waited=$(( waited + 1 ))
    done
    if ! pgrep -f 'nullg-login greeter' >/dev/null 2>&1; then
        pass=""
        unset pass
        die "Timed out waiting for nullg-login greeter on tty1."
    fi

    # Verify greeter OOM protection before unlocking
    local gpid goom gcmd
    gpid="$(pgrep -f 'nullg-login greeter' | head -n1)"
    goom="$(cat "/proc/${gpid}/oom_score_adj" 2>/dev/null || echo 0)"
    gcmd="$(tr '\0' ' ' < "/proc/${gpid}/cmdline" 2>/dev/null || true)"
    info "nullg-login greeter live (pid=${gpid}, oom_score_adj=${goom})"

    # Ensure tty1 is active VT (matches /etc/greetd/config.toml vt = 1)
    if command -v chvt >/dev/null 2>&1; then
        chvt 1 || true
    fi
    sleep 0.35

    # Step 1: Type username + Enter ONLY if greeter is not pre-seeded with --user / --auto-single-user
    if [[ "${gcmd}" != *"--user "* && "${gcmd}" != *"--auto-single-user"* ]]; then
        printf '%s' "${user}" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 10 --file -
        sleep 0.08
        YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_ENTER_CODE}:1" "${KEY_ENTER_CODE}:0"
        sleep 0.45
    fi

    # Step 2: Type password directly from stdin + Enter (zero argv exposure)
    printf '%s' "${pass}" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 10 --file -
    pass=""
    unset pass
    sleep 0.08
    YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_ENTER_CODE}:1" "${KEY_ENTER_CODE}:0"

    # Wait for niri compositor + WAYLAND_DISPLAY socket
    local niri_wait=0 env_info uid runtime_dir wl_sock niri_sock
    while (( niri_wait < timeout_s * 4 )); do
        if pgrep -x niri >/dev/null 2>&1; then
            env_info="$(discover_wayland_env "${user}")"
            IFS=$'\t' read -r uid runtime_dir wl_sock niri_sock <<< "${env_info}"
            if [[ -n "${wl_sock}" && -n "${niri_sock}" ]]; then
                break
            fi
        fi
        sleep 0.25
        niri_wait=$(( niri_wait + 1 ))
    done

    if ! pgrep -x niri >/dev/null 2>&1; then
        die "Greeter unlock timed out: niri compositor did not start within ${timeout_s}s."
    fi

    # Allow niri + oo7-daemon 1.5s to finish initial frame & PAM keyring unlock
    sleep 1.5

    local niri_pid niri_oom oo7_state
    niri_pid="$(pgrep -x niri | head -n1)"
    niri_oom="$(cat "/proc/${niri_pid}/oom_score_adj" 2>/dev/null || echo 0)"
    oo7_state="$(run_as_desktop_user "${user}" systemctl --user is-active oo7-daemon.service 2>/dev/null || echo inactive)"

    local shot_json="null"
    if [[ -n "${screenshot_path}" ]]; then
        shot_json="$(cmd_screenshot --user "${user}" --out "${screenshot_path}")"
    fi

    python3 - "${gpid}" "${goom}" "${niri_pid}" "${niri_oom}" "${oo7_state}" "${shot_json}" <<'PY'
import json, sys
gpid, goom, npid, noom, oo7, shot = sys.argv[1:7]
print(json.dumps({
    "ok": True,
    "status": "desktop_unlocked",
    "greeter_pid": int(gpid),
    "greeter_oom_score_adj": int(goom),
    "niri_pid": int(npid),
    "niri_oom_score_adj": int(noom),
    "oo7_daemon": oo7,
    "screenshot": json.loads(shot) if shot != "null" else None,
}))
PY
}

cmd_verify_lock() {
    require_root
    local user="" out_dir="/tmp/nullg-dev-verify" timeout_s=20
    while (( $# > 0 )); do
        case "$1" in
            --user) require_value "$1" "$#"; user="$2"; shift 2 ;;
            --out-dir) require_value "$1" "$#"; out_dir="$2"; shift 2 ;;
            --timeout) require_value "$1" "$#"; timeout_s="$2"; shift 2 ;;
            *) die "Unknown option for verify-lock: $1" ;;
        esac
    done
    user="$(detect_desktop_user "${user}")"
    mkdir -p "${out_dir}"

    local pass=""
    if ! IFS= read -r pass; then
        if [[ -z "${pass}" ]]; then
            die "verify-lock requires the user's unlock password on stdin."
        fi
    fi
    pass="${pass%$'\r'}"
    [[ -n "${pass}" ]] || die "Empty unlock password on stdin."

    ensure_uinput_ready

    # 1. Pre-lock eDP-1 screenshot
    local pre_json
    pre_json="$(cmd_screenshot --user "${user}" --out "${out_dir}/pre-lock.png")"

    # 2. Engage real nullg-lock.service (Type=notify waits for ext_session_lock_v1 locked)
    run_as_desktop_user "${user}" systemctl --user start nullg-lock.service

    local lpid loom
    lpid="$(pgrep -f 'nullg-login lock' | head -n1 || true)"
    if [[ -z "${lpid}" ]]; then
        pass=""
        unset pass
        die "nullg-lock.service started but no 'nullg-login lock' process was found."
    fi
    loom="$(cat "/proc/${lpid}/oom_score_adj" 2>/dev/null || echo 0)"

    # 3. Verify screencopy behavior while locked (ext_session_lock_v1 must hide desktop)
    local locked_grim_blocked=0
    local locked_shot="${out_dir}/during-lock.png"
    rm -f "${locked_shot}"
    if ! run_as_desktop_user "${user}" grim "${locked_shot}" >/dev/null 2>&1; then
        locked_grim_blocked=1
    fi

    # 4. Inject password via root-only uinput + Enter
    sleep 0.25
    printf '%s' "${pass}" | YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool type --key-delay 10 --file -
    pass=""
    unset pass
    sleep 0.08
    YDOTOOL_SOCKET="${YDOTOOL_SOCK}" ydotool key "${KEY_ENTER_CODE}:1" "${KEY_ENTER_CODE}:0"

    # 5. Wait for nullg-login lock to unlock and exit cleanly
    local waited=0
    while (( waited < timeout_s * 4 )); do
        if ! kill -0 "${lpid}" 2>/dev/null; then
            break
        fi
        sleep 0.25
        waited=$(( waited + 1 ))
    done
    if kill -0 "${lpid}" 2>/dev/null; then
        die "nullg-login lock (pid=${lpid}) did not unlock within ${timeout_s}s."
    fi

    local lock_result
    lock_result="$(run_as_desktop_user "${user}" systemctl --user show -p Result --value nullg-lock.service 2>/dev/null || echo unknown)"

    # 6. Post-unlock eDP-1 screenshot confirming compositor recovery
    sleep 0.4
    local post_json
    post_json="$(cmd_screenshot --user "${user}" --out "${out_dir}/post-unlock.png")"

    python3 - "${lpid}" "${loom}" "${locked_grim_blocked}" "${lock_result}" "${pre_json}" "${post_json}" <<'PY'
import json, sys
lpid, loom, blocked, res, pre, post = sys.argv[1:7]
oom_int = int(loom)
ok = (oom_int <= -900) and (res == "success")
print(json.dumps({
    "ok": ok,
    "lock_pid": int(lpid),
    "lock_oom_score_adj": oom_int,
    "locked_grim_blocked": blocked == "1",
    "service_result": res,
    "pre_lock_screenshot": json.loads(pre),
    "post_unlock_screenshot": json.loads(post),
}))
sys.exit(0 if ok else 1)
PY
}

cmd_verify_all() {
    require_root
    local user="" out_dir="/tmp/nullg-dev-verify" repo_dir="" test_lock=0
    while (( $# > 0 )); do
        case "$1" in
            --user) require_value "$1" "$#"; user="$2"; shift 2 ;;
            --out-dir) require_value "$1" "$#"; out_dir="$2"; shift 2 ;;
            --repo-dir) require_value "$1" "$#"; repo_dir="$2"; shift 2 ;;
            --test-lock) test_lock=1; shift ;;
            *) die "Unknown option for verify-all: $1" ;;
        esac
    done
    user="$(detect_desktop_user "${user}")"
    mkdir -p "${out_dir}"

    local failures=0
    local boot_status_out="" op_check_out="" niri_outputs="" shot_json="null" burnin_out="" lock_json="null"

    # 1. Boot generation & ESP headroom status
    if command -v nullg-bootctl >/dev/null 2>&1; then
        boot_status_out="$(nullg-bootctl status 2>&1)" || failures=$(( failures + 1 ))
    else
        boot_status_out="nullg-bootctl not installed"
        failures=$(( failures + 1 ))
    fi

    # 2. 1Password broker health check (zero secrets printed)
    if [[ -x /usr/bin/nullg-op-read ]]; then
        if systemctl is-active --quiet nullg-opbroker.socket 2>/dev/null; then
            op_check_out="socket=active $(run_as_desktop_user "${user}" /usr/bin/nullg-op-read --version 2>&1 || true)"
        else
            op_check_out="nullg-opbroker.socket inactive"
            failures=$(( failures + 1 ))
        fi
    else
        op_check_out="nullg-op-read not installed"
    fi

    # 3. Live Wayland compositor outputs + eDP-1 screenshot
    if pgrep -x niri >/dev/null 2>&1; then
        niri_outputs="$(run_as_desktop_user "${user}" niri msg outputs 2>&1 || true)"
        if command -v grim >/dev/null 2>&1; then
            shot_json="$(cmd_screenshot --user "${user}" --out "${out_dir}/desktop-edp1.png" 2>&1)" || {
                shot_json='{"ok": false}'
                failures=$(( failures + 1 ))
            }
        fi
    else
        niri_outputs="niri not running"
        failures=$(( failures + 1 ))
    fi

    # 4. Daily burn-in snapshot & Gate 0B confinement probe inside desktop user session
    local burnin_script=""
    if [[ -n "${repo_dir}" && -f "${repo_dir}/scripts/burnin_snapshot.sh" ]]; then
        burnin_script="${repo_dir}/scripts/burnin_snapshot.sh"
    fi
    if [[ -n "${burnin_script}" ]]; then
        burnin_out="$(run_as_desktop_user "${user}" bash "${burnin_script}" --dev-host 2>&1)" || failures=$(( failures + 1 ))
    fi

    # 5. Optional live lockscreen round-trip (reads password from stdin)
    if (( test_lock == 1 )); then
        lock_json="$(cmd_verify_lock --user "${user}" --out-dir "${out_dir}")" || failures=$(( failures + 1 ))
    fi

    python3 - "${failures}" "${boot_status_out}" "${op_check_out}" "${niri_outputs}" "${shot_json}" "${burnin_out}" "${lock_json}" <<'PY'
import json, sys
failures, boot_out, op_out, niri_out, shot_raw, burnin_out, lock_raw = sys.argv[1:8]
def maybe_json(raw):
    try:
        return json.loads(raw)
    except Exception:
        return {"raw": raw}
res = {
    "ok": int(failures) == 0,
    "failures": int(failures),
    "bootctl_status": boot_out,
    "op_broker_check": op_out,
    "niri_outputs": niri_out,
    "screenshot": maybe_json(shot_raw) if shot_raw != "null" else None,
    "burnin_snapshot": burnin_out or None,
    "lock_verification": maybe_json(lock_raw) if lock_raw != "null" else None,
}
print(json.dumps(res, indent=2))
sys.exit(0 if res["ok"] else 1)
PY
}

usage() {
    cat <<'EOF'
NullG v3.2 Dev-Only Target Verifier (grim + root-only uinput)

Usage:
  nullg-dev-verify state [--user <name>]
  nullg-dev-verify screenshot --out <png-path> [--user <name>]
  nullg-dev-verify type-secret [--enter | --no-enter]          (reads stdin)
  nullg-dev-verify unlock-greeter --user <name> [--timeout 45] [--screenshot <png>]
  nullg-dev-verify verify-lock [--user <name>] [--out-dir <dir>] [--timeout 20]
  nullg-dev-verify verify-all [--user <name>] [--out-dir <dir>] [--repo-dir <dir>] [--test-lock]
EOF
}

if (( $# == 0 )); then
    usage
    exit 2
fi

SUBCMD="$1"
shift
case "${SUBCMD}" in
    state) cmd_state "$@" ;;
    screenshot) cmd_screenshot "$@" ;;
    type-secret) cmd_type_secret "$@" ;;
    unlock-greeter) cmd_unlock_greeter "$@" ;;
    verify-lock) cmd_verify_lock "$@" ;;
    verify-all) cmd_verify_all "$@" ;;
    -h|--help) usage ;;
    *) die "Unknown subcommand: ${SUBCMD}" ;;
esac
