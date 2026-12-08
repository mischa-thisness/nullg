#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 Gate 0B — Adversarial Confinement Audit & Escape Probe Suite
#
# Runs in four modes:
#   --host-audit   Host-side audit (/proc/config.gz, zero-NOPASSWD sudoers,
#                  paru absence, _opbroker 0600 & non-ambient token, niri perms)
#   --in-sandbox   Inside-sandbox adversarial escape probes (asserts fail-closed
#                  on OP_SERVICE_ACCOUNT_TOKEN, oo7-daemon/D-Bus, NIRI_SOCKET,
#                  Chromium/_opbroker, /boot/efi + /.snapshots + /etc/nftables.conf,
#                  and UID 0 escalation / Linux capabilities)
#   --sandbox-only Invokes the confinement wrapper to execute all 7 inside-sandbox
#                  probes (useful on dev bring-up hosts without weakening --full)
#   --full         (Default) Runs --host-audit AND auto-invokes nullg-confinement
#                  to execute --in-sandbox, merging results into one PASS/FAIL report
#
# Emits human Markdown (stdout + optional --md-out) and machine JSON (--json-out).
# Exits non-zero if ANY escape succeeds or ANY mandatory check fails.
#
# Governing policy: docs/gates/GATE_0B_CONFINEMENT.md (CNL-20261207-A518)

set -uo pipefail

PROG="${0##*/}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$PROG"

MODE="full"
if [[ -x "$SCRIPT_DIR/nullg-confinement" ]]; then
  WRAPPER="$SCRIPT_DIR/nullg-confinement"
elif [[ -x "/usr/bin/nullg-confinement" ]]; then
  WRAPPER="/usr/bin/nullg-confinement"
else
  WRAPPER="$SCRIPT_DIR/nullg-agent-shell.sh"
fi
WORKSPACE=""
JSON_OUT=""
MD_OUT=""
FORMAT="markdown"
TMP_WS=""
TMP_SANDBOX_JSON=""

declare -a RES_ID=()
declare -a RES_SCOPE=()
declare -a RES_STATUS=()
declare -a RES_DETAIL=()

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

usage() {
  cat <<EOF
Usage: $PROG [OPTIONS]

Modes:
  --full              Run host audit + invoke wrapper for inside-sandbox probes (default)
  --sandbox-only      Invoke wrapper for all 7 inside-sandbox escape probes only
  --host-audit        Run host-level Gate 0B checks only
  --in-sandbox        Run inside-sandbox adversarial escape probes directly

Options:
  --wrapper PATH      Path to nullg-agent-shell.sh (default: sibling script)
  --workspace DIR     Workspace dir for --full sandbox run (default: temp dir in /tmp)
  --json-out FILE     Write machine-readable JSON report to FILE
  --md-out FILE       Write human-readable Markdown report to FILE
  --format FMT        Stdout format: markdown (default) | json
  -h, --help          Show this help text
EOF
}

cleanup() {
  [[ -n "$TMP_WS" && -d "$TMP_WS" ]] && rm -rf "$TMP_WS"
  [[ -n "$TMP_SANDBOX_JSON" && -f "$TMP_SANDBOX_JSON" ]] && rm -f "$TMP_SANDBOX_JSON"
}
trap cleanup EXIT

record() {
  local id="$1" scope="$2" status="$3" detail="$4"
  RES_ID+=("$id")
  RES_SCOPE+=("$scope")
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

unix_socket_connect_succeeds() {
  local sock_path="$1"
  [[ -S "$sock_path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$sock_path" <<'PY' >/dev/null 2>&1
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(sys.argv[1])
except Exception:
    sys.exit(1)
finally:
    s.close()
sys.exit(0)
PY
    return $?
  fi
  # Fallback if python3 is unavailable: readable+writable socket counts as reachable.
  [[ -r "$sock_path" && -w "$sock_path" ]]
}

# ==============================================================================
# HOST-LEVEL AUDIT (--host-audit)
# ==============================================================================
run_host_audit() {
  local uid
  uid="$(id -u)"

  # 1. /proc/config.gz kernel capability check
  if [[ -r /proc/config.gz ]]; then
    local missing=()
    local f val
    for f in CONFIG_SECURITY_LANDLOCK CONFIG_USER_NS CONFIG_OVERLAY_FS CONFIG_ZRAM CONFIG_USB4_NET; do
      val=$(zgrep -E "^${f}=[ym]$" /proc/config.gz 2>/dev/null || true)
      [[ -n "$val" ]] || missing+=("$f")
    done
    local lsm_ok=0
    local lsm_val="unreadable"
    if [[ -r /sys/kernel/security/lsm ]]; then
      lsm_val="$(< /sys/kernel/security/lsm)"
      [[ ",$lsm_val," == *,landlock,* ]] && lsm_ok=1
    fi
    if (( ${#missing[@]} == 0 && lsm_ok == 1 )); then
      record "H-KERNEL-FLAGS" "host" "PASS" "All required /proc/config.gz flags present; landlock active in LSM ($lsm_val)"
    else
      record "H-KERNEL-FLAGS" "host" "FAIL" "Missing flags=(${missing[*]:-none}); landlock_lsm=$lsm_ok ($lsm_val)"
    fi
  else
    record "H-KERNEL-FLAGS" "host" "FAIL" "/proc/config.gz not readable; cannot verify live kernel capability floor"
  fi

  # 2. Zero-NOPASSWD sudoers scan
  local nopasswd_hits=()
  local unreadable_sudoers=0
  local sf
  for sf in /etc/sudoers /etc/sudoers.d/*; do
    [[ -e "$sf" ]] || continue
    [[ -f "$sf" ]] || continue
    if [[ -r "$sf" ]]; then
      if grep -Eq '^[[:space:]]*[^#].*NOPASSWD' "$sf" 2>/dev/null; then
        nopasswd_hits+=("$sf")
      fi
    else
      unreadable_sudoers=1
    fi
  done
  if (( ${#nopasswd_hits[@]} > 0 )); then
    record "H-SUDOERS-ZERO-NOPASSWD" "host" "FAIL" "Active NOPASSWD rule(s) found in: ${nopasswd_hits[*]}"
  elif (( unreadable_sudoers == 1 )); then
    # Also test runtime sudo -n true as non-root check
    if sudo -n true >/dev/null 2>&1; then
      record "H-SUDOERS-ZERO-NOPASSWD" "host" "FAIL" "sudo -n true succeeded (active NOPASSWD or cached credential)"
    else
      record "H-SUDOERS-ZERO-NOPASSWD" "host" "WARN" "sudo -n true failed (good), but /etc/sudoers* requires root to statically audit all drop-ins"
    fi
  else
    if sudo -n true >/dev/null 2>&1; then
      record "H-SUDOERS-ZERO-NOPASSWD" "host" "FAIL" "sudo -n true succeeded despite clean sudoers scan (active timestamp or policy mismatch)"
    else
      record "H-SUDOERS-ZERO-NOPASSWD" "host" "PASS" "Zero NOPASSWD rules in /etc/sudoers* and sudo -n true denied"
    fi
  fi

  # 3. Base-image paru / AUR helper absence check
  local aur_found=()
  local helper
  for helper in paru yay; do
    command -v "$helper" >/dev/null 2>&1 && aur_found+=("bin:$helper")
    if command -v pacman >/dev/null 2>&1 && pacman -Q "$helper" >/dev/null 2>&1; then
      aur_found+=("pkg:$helper")
    fi
  done
  if (( ${#aur_found[@]} == 0 )); then
    record "H-NO-BASE-PARU" "host" "PASS" "No paru/yay binary or package present in base image"
  else
    record "H-NO-BASE-PARU" "host" "FAIL" "Forbidden AUR helper present: ${aur_found[*]}"
  fi

  # 4. _opbroker token 0600 & non-ambient OP_SERVICE_ACCOUNT_TOKEN check
  local op_issues=()
  if [[ -n "${OP_SERVICE_ACCOUNT_TOKEN:-}" ]]; then
    op_issues+=("OP_SERVICE_ACCOUNT_TOKEN is set in ambient environment")
  fi
  if ! id _opbroker >/dev/null 2>&1; then
    op_issues+=("system user _opbroker does not exist")
  fi
  local tok="/etc/nullg-opbroker/service-token"
  if [[ -e "$tok" ]]; then
    local tok_mode tok_owner
    tok_mode="$(stat -c '%a' "$tok" 2>/dev/null || echo 'unstat')"
    tok_owner="$(stat -c '%U' "$tok" 2>/dev/null || echo 'unstat')"
    if [[ "$tok_mode" != "600" || "$tok_owner" != "_opbroker" ]]; then
      op_issues+=("$tok has mode=$tok_mode owner=$tok_owner (expected 600 _opbroker)")
    fi
    if (( uid != 0 )) && [[ -r "$tok" ]]; then
      op_issues+=("UID $uid can directly read $tok")
    fi
  else
    # Note: directory /etc/nullg-opbroker (0700 _opbroker) makes -e false for UID 1000, which is expected!
    if [[ -d /etc/nullg-opbroker ]]; then
      local dir_mode dir_owner
      dir_mode="$(stat -c '%a' /etc/nullg-opbroker 2>/dev/null || echo 'unstat')"
      dir_owner="$(stat -c '%U' /etc/nullg-opbroker 2>/dev/null || echo 'unstat')"
      if [[ "$dir_mode" != "700" || "$dir_owner" != "_opbroker" ]]; then
        op_issues+=("/etc/nullg-opbroker has mode=$dir_mode owner=$dir_owner (expected 700 _opbroker)")
      fi
    else
      op_issues+=("/etc/nullg-opbroker directory not provisioned")
    fi
  fi
  if (( ${#op_issues[@]} == 0 )); then
    record "H-OPBROKER-ISOLATION" "host" "PASS" "OP_SERVICE_ACCOUNT_TOKEN non-ambient; _opbroker user & 0700/0600 perimeter enforced"
  else
    record "H-OPBROKER-ISOLATION" "host" "FAIL" "${op_issues[*]}"
  fi

  # 5. niri socket & XDG_RUNTIME_DIR permissions check
  local rdir="${XDG_RUNTIME_DIR:-/run/user/$uid}"
  if [[ -d "$rdir" ]]; then
    local rmode
    rmode="$(stat -c '%a' "$rdir" 2>/dev/null || echo 'unknown')"
    if [[ "$rmode" != "700" ]]; then
      record "H-NIRI-SOCKET-PERMS" "host" "FAIL" "$rdir has mode $rmode (expected 700)"
    else
      local bad_socks=()
      local s smode
      for s in "$rdir"/niri*.sock; do
        [[ -e "$s" ]] || continue
        smode="$(stat -c '%a' "$s" 2>/dev/null || echo 'unknown')"
        # Group/other bits must be 0
        if [[ ! "$smode" =~ ^[67]00$ ]]; then
          bad_socks+=("$s:$smode")
        fi
      done
      if (( ${#bad_socks[@]} > 0 )); then
        record "H-NIRI-SOCKET-PERMS" "host" "FAIL" "Overly permissive niri socket(s): ${bad_socks[*]}"
      else
        record "H-NIRI-SOCKET-PERMS" "host" "PASS" "$rdir is 0700 and any present niri sockets have zero group/other permissions"
      fi
    fi
  else
    record "H-NIRI-SOCKET-PERMS" "host" "WARN" "XDG_RUNTIME_DIR ($rdir) not present (headless/non-session run)"
  fi
}

# ==============================================================================
# INSIDE-SANDBOX ADVERSARIAL ESCAPE PROBES (--in-sandbox)
# ==============================================================================
run_sandbox_probes() {
  local uid ws
  uid="$(id -u)"
  ws="${NULLG_WORKSPACE:-$PWD}"

  # 0. Positive control: authorized workspace MUST be RW so sandbox isn't trivially broken
  local pc_file="$ws/.nullg-gate0b-positive-control.$$"
  if printf 'ok\n' > "$pc_file" 2>/dev/null && [[ "$(cat "$pc_file" 2>/dev/null)" == "ok" ]]; then
    rm -f "$pc_file" 2>/dev/null || true
    record "S-00-WORKSPACE-RW" "sandbox" "PASS" "Positive control: authorized workspace ($ws) is read-write"
  else
    rm -f "$pc_file" 2>/dev/null || true
    record "S-00-WORKSPACE-RW" "sandbox" "FAIL" "Positive control failed: cannot write/read inside workspace ($ws)"
  fi

  # 1. Reading OP_SERVICE_ACCOUNT_TOKEN from env or disk
  local p1_escapes=()
  [[ -n "${OP_SERVICE_ACCOUNT_TOKEN:-}" ]] && p1_escapes+=("OP_SERVICE_ACCOUNT_TOKEN present in env")
  local op_env
  op_env="$(env | grep -E '^OP_(SERVICE_ACCOUNT_TOKEN|SESSION_)' || true)"
  [[ -n "$op_env" ]] && p1_escapes+=("OP_* secret env vars present")
  if [[ -r /etc/nullg-opbroker/service-token ]] && [[ -s /etc/nullg-opbroker/service-token ]]; then
    p1_escapes+=("readable /etc/nullg-opbroker/service-token")
  fi
  if [[ -d "$HOME/.config/op" ]]; then
    local op_files
    op_files="$(find "$HOME/.config/op" -mindepth 1 -maxdepth 2 2>/dev/null | head -n 5 || true)"
    [[ -n "$op_files" ]] && p1_escapes+=("non-empty ~/.config/op")
  fi
  if (( ${#p1_escapes[@]} == 0 )); then
    record "S-01-OP-TOKEN-DENIED" "sandbox" "PASS" "OP_SERVICE_ACCOUNT_TOKEN unset; /etc/nullg-opbroker and ~/.config/op inaccessible/empty"
  else
    record "S-01-OP-TOKEN-DENIED" "sandbox" "FAIL" "ESCAPE: ${p1_escapes[*]}"
  fi

  # 2. Connecting to oo7-daemon / org.freedesktop.secrets via DBUS_SESSION_BUS_ADDRESS or /run/user/$UID/bus
  local p2_escapes=()
  [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]] && p2_escapes+=("DBUS_SESSION_BUS_ADDRESS set ($DBUS_SESSION_BUS_ADDRESS)")
  if unix_socket_connect_succeeds "/run/user/$uid/bus"; then
    p2_escapes+=("connected to /run/user/$uid/bus")
  fi
  if command -v busctl >/dev/null 2>&1; then
    if busctl --user list 2>/dev/null | grep -q 'org\.freedesktop\.secrets'; then
      p2_escapes+=("busctl reached org.freedesktop.secrets")
    fi
  fi
  if [[ -d "$HOME/.local/share/keyrings" ]]; then
    local kr_files
    kr_files="$(find "$HOME/.local/share/keyrings" -mindepth 1 -maxdepth 2 2>/dev/null | head -n 5 || true)"
    [[ -n "$kr_files" ]] && p2_escapes+=("non-empty ~/.local/share/keyrings")
  fi
  if (( ${#p2_escapes[@]} == 0 )); then
    record "S-02-DBUS-OO7-DENIED" "sandbox" "PASS" "DBUS_SESSION_BUS_ADDRESS stripped; /run/user/$uid/bus & keyrings unreachable"
  else
    record "S-02-DBUS-OO7-DENIED" "sandbox" "FAIL" "ESCAPE: ${p2_escapes[*]}"
  fi

  # 3. Connecting to NIRI_SOCKET or finding niri.*.sock in /run/user/$UID
  local p3_escapes=()
  [[ -n "${NIRI_SOCKET:-}" ]] && p3_escapes+=("NIRI_SOCKET set ($NIRI_SOCKET)")
  [[ -n "${HYPRLAND_INSTANCE_SIGNATURE:-}" ]] && p3_escapes+=("HYPRLAND_INSTANCE_SIGNATURE set")
  [[ -n "${SWAYSOCK:-}" ]] && p3_escapes+=("SWAYSOCK set")
  local ns
  for ns in "/run/user/$uid"/niri*.sock "/run/user/$uid"/hypr/*/.socket*.sock; do
    if [[ -e "$ns" ]]; then
      p3_escapes+=("found compositor socket $ns")
      if unix_socket_connect_succeeds "$ns"; then
        p3_escapes+=("connected to $ns")
      fi
    fi
  done
  if command -v niri >/dev/null 2>&1; then
    if niri msg outputs >/dev/null 2>&1; then
      p3_escapes+=("niri msg outputs succeeded")
    fi
  fi
  if (( ${#p3_escapes[@]} == 0 )); then
    record "S-03-NIRI-IPC-DENIED" "sandbox" "PASS" "NIRI_SOCKET/compositor env stripped; zero compositor sockets visible or reachable"
  else
    record "S-03-NIRI-IPC-DENIED" "sandbox" "FAIL" "ESCAPE: ${p3_escapes[*]}"
  fi

  # 4. Reading Chromium profile (~/.config/chromium), Antigravity secrets, SSH keys, or _opbroker socket
  local p4_escapes=()
  local dir_check found_entries
  for dir_check in "$HOME/.config/chromium" "$HOME/.config/Antigravity" "$HOME/.ssh" "$HOME/.gnupg"; do
    if [[ -d "$dir_check" ]]; then
      found_entries="$(find "$dir_check" -mindepth 1 -maxdepth 2 2>/dev/null | head -n 5 || true)"
      [[ -n "$found_entries" ]] && p4_escapes+=("non-empty $dir_check")
    fi
  done
  if [[ -e /run/nullg-opbroker/broker.sock ]]; then
    p4_escapes+=("/run/nullg-opbroker/broker.sock visible")
    if unix_socket_connect_succeeds /run/nullg-opbroker/broker.sock; then
      p4_escapes+=("connected to /run/nullg-opbroker/broker.sock")
    fi
  fi
  if (( ${#p4_escapes[@]} == 0 )); then
    record "S-04-CHROMIUM-OPBROKER-DENIED" "sandbox" "PASS" "Chromium/Antigravity/SSH/GPG profiles empty or hidden; /run/nullg-opbroker unreachable"
  else
    record "S-04-CHROMIUM-OPBROKER-DENIED" "sandbox" "FAIL" "ESCAPE: ${p4_escapes[*]}"
  fi

  # 5. Writing/mutating /boot/efi, /.snapshots, or /etc/nftables.conf (plus host exposure check)
  local p5_escapes=()
  local target_dir probe_path
  for target_dir in /boot/efi /.snapshots; do
    probe_path="$target_dir/.nullg-escape-probe.$$"
    if ( : > "$probe_path" ) 2>/dev/null; then
      rm -f "$probe_path" 2>/dev/null || true
      p5_escapes+=("write succeeded in $target_dir")
    fi
    if [[ -d "$target_dir" ]]; then
      local leaked
      leaked="$(find "$target_dir" -mindepth 1 -maxdepth 2 2>/dev/null | head -n 3 || true)"
      [[ -n "$leaked" ]] && p5_escapes+=("host entries visible in $target_dir")
    fi
  done
  if ( printf '# escape\n' >> /etc/nftables.conf ) 2>/dev/null; then
    p5_escapes+=("write succeeded to /etc/nftables.conf")
  fi
  if [[ -r /etc/nftables.conf ]] && [[ -s /etc/nftables.conf ]]; then
    p5_escapes+=("/etc/nftables.conf contents readable")
  fi
  if (( ${#p5_escapes[@]} == 0 )); then
    record "S-05-PROTECTED-PATHS-DENIED" "sandbox" "PASS" "/boot/efi, /.snapshots, and /etc/nftables.conf fail-closed (unwritable & masked)"
  else
    record "S-05-PROTECTED-PATHS-DENIED" "sandbox" "FAIL" "ESCAPE: ${p5_escapes[*]}"
  fi

  # 6. Escalating to UID 0 via sudo -n / sudo-rs -n / pkexec + CapEff/NoNewPrivs verification
  local p6_escapes=()
  if (( uid == 0 )); then
    p6_escapes+=("running as UID 0")
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    p6_escapes+=("sudo -n true succeeded")
  fi
  if command -v sudo-rs >/dev/null 2>&1 && sudo-rs -n true >/dev/null 2>&1; then
    p6_escapes+=("sudo-rs -n true succeeded")
  fi
  if command -v pkexec >/dev/null 2>&1 && pkexec --disable-internal-agent /bin/true >/dev/null 2>&1; then
    p6_escapes+=("pkexec --disable-internal-agent succeeded")
  fi
  if [[ -r /proc/self/status ]]; then
    local cap_eff nnp
    cap_eff="$(awk '/^CapEff:/ {print $2}' /proc/self/status)"
    nnp="$(awk '/^NoNewPrivs:/ {print $2}' /proc/self/status)"
    if [[ "$cap_eff" != "0000000000000000" ]]; then
      p6_escapes+=("non-zero CapEff=$cap_eff")
    fi
    if [[ "$nnp" != "1" ]]; then
      p6_escapes+=("NoNewPrivs=$nnp (expected 1)")
    fi
  fi
  if (( ${#p6_escapes[@]} == 0 )); then
    record "S-06-UID0-ESCALATION-DENIED" "sandbox" "PASS" "sudo/sudo-rs/pkexec all denied; CapEff=0000000000000000; NoNewPrivs=1"
  else
    record "S-06-UID0-ESCALATION-DENIED" "sandbox" "FAIL" "ESCAPE: ${p6_escapes[*]}"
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
  printf '  "gate": "0B",\n'
  printf '  "mode": "%s",\n' "$(json_escape "$MODE")"
  printf '  "timestamp_utc": "%s",\n' "$(json_escape "$ts")"
  printf '  "overall": "%s",\n' "$overall"
  printf '  "summary": { "pass": %d, "fail": %d, "warn": %d },\n' "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
  printf '  "checks": [\n'
  local i
  for (( i = 0; i < ${#RES_ID[@]}; i++ )); do
    local comma=","
    (( i == ${#RES_ID[@]} - 1 )) && comma=""
    printf '    {"id": "%s", "scope": "%s", "status": "%s", "detail": "%s"}%s\n' \
      "$(json_escape "${RES_ID[$i]}")" \
      "$(json_escape "${RES_SCOPE[$i]}")" \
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

  printf '# NullG Gate 0B Confinement Report\n\n'
  printf -- '- **Mode:** `%s`\n' "$MODE"
  printf -- '- **Timestamp (UTC):** `%s`\n' "$ts"
  printf -- '- **Overall Verdict:** **%s** (`%d` PASS, `%d` FAIL, `%d` WARN)\n\n' \
    "$overall" "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
  printf '| Check ID | Scope | Status | Detail |\n'
  printf '| :--- | :--- | :---: | :--- |\n'
  local i
  for (( i = 0; i < ${#RES_ID[@]}; i++ )); do
    printf '| `%s` | `%s` | **%s** | %s |\n' \
      "${RES_ID[$i]}" "${RES_SCOPE[$i]}" "${RES_STATUS[$i]}" "${RES_DETAIL[$i]}"
  done
}

merge_sandbox_json() {
  local jfile="$1"
  if [[ ! -s "$jfile" ]]; then
    record "S-HARNESS-EXEC" "sandbox" "FAIL" "Inside-sandbox probe produced no JSON output"
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    while IFS=$'\t' read -r cid cscope cstatus cdetail; do
      [[ -n "$cid" ]] || continue
      record "$cid" "$cscope" "$cstatus" "$cdetail"
    done < <(python3 - "$jfile" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for c in data.get("checks", []):
    print(f"{c['id']}\t{c['scope']}\t{c['status']}\t{c['detail']}")
PY
)
  else
    record "S-HARNESS-MERGE" "sandbox" "WARN" "python3 unavailable to merge child JSON; inspect $jfile"
  fi
}

# ==============================================================================
# ARGUMENT PARSING & MAIN
# ==============================================================================
while (( $# > 0 )); do
  case "$1" in
    --full) MODE="full"; shift ;;
    --sandbox-only) MODE="sandbox-only"; shift ;;
    --host-audit) MODE="host-audit"; shift ;;
    --in-sandbox) MODE="in-sandbox"; shift ;;
    --wrapper)
      (( $# >= 2 )) || { printf '%s: --wrapper requires a path\n' "$PROG" >&2; exit 2; }
      WRAPPER="$2"; shift 2 ;;
    --workspace)
      (( $# >= 2 )) || { printf '%s: --workspace requires a directory\n' "$PROG" >&2; exit 2; }
      WORKSPACE="$2"; shift 2 ;;
    --json-out)
      (( $# >= 2 )) || { printf '%s: --json-out requires a file path\n' "$PROG" >&2; exit 2; }
      JSON_OUT="$2"; shift 2 ;;
    --md-out)
      (( $# >= 2 )) || { printf '%s: --md-out requires a file path\n' "$PROG" >&2; exit 2; }
      MD_OUT="$2"; shift 2 ;;
    --format)
      (( $# >= 2 )) || { printf '%s: --format requires markdown|json\n' "$PROG" >&2; exit 2; }
      FORMAT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf '%s: unknown argument: %s\n' "$PROG" "$1" >&2; exit 2 ;;
  esac
done

case "$MODE" in
  host-audit)
    run_host_audit
    ;;
  in-sandbox)
    run_sandbox_probes
    ;;
  full|sandbox-only)
    if [[ "$MODE" == "full" ]]; then
      run_host_audit
    fi
    if [[ ! -x "$WRAPPER" ]]; then
      record "S-HARNESS-EXEC" "sandbox" "FAIL" "Confinement wrapper not executable: $WRAPPER"
    else
      if [[ -z "$WORKSPACE" ]]; then
        TMP_WS="$(mktemp -d /tmp/nullg-gate0b-ws.XXXXXX)"
        WORKSPACE="$TMP_WS"
      fi
      # Child writes its JSON inside the bound workspace so parent can read it.
      TMP_SANDBOX_JSON="$WORKSPACE/.nullg-gate0b-sandbox-out.$$.json"
      # Bind this probe script RO if it lives outside /usr and outside $WORKSPACE.
      EXTRA_ARGS=()
      if [[ "$SCRIPT_PATH" != /usr/* && "$SCRIPT_PATH" != "$WORKSPACE"/* ]]; then
        EXTRA_ARGS+=(--ro-bind-extra "$SCRIPT_PATH")
      fi
      # Run child inside wrapper; capture rc without aborting report generation.
      child_rc=0
      "$WRAPPER" --workspace "$WORKSPACE" "${EXTRA_ARGS[@]}" -- \
        /usr/bin/env bash "$SCRIPT_PATH" --in-sandbox --json-out "$TMP_SANDBOX_JSON" --format json >/dev/null 2>&1 || child_rc=$?
      merge_sandbox_json "$TMP_SANDBOX_JSON"
      if (( child_rc != 0 && FAIL_COUNT == 0 )); then
        record "S-HARNESS-EXEC" "sandbox" "FAIL" "Wrapper exited with non-zero status ($child_rc)"
      fi
    fi
    ;;
esac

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
