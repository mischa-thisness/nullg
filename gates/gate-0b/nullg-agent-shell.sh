#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# NullG v3.2 Gate 0B — Landlock/bwrap Agent-Subshell Confinement Wrapper
#
# Wraps Antigravity agent terminal / tool-execution subshells inside an
# unprivileged bubblewrap (bwrap) namespace that:
#   - Strips DBUS_SESSION_BUS_ADDRESS, NIRI_SOCKET, HYPRLAND_INSTANCE_SIGNATURE,
#     SWAYSOCK, WAYLAND_DISPLAY, OP_SERVICE_ACCOUNT_TOKEN, OP_SESSION_*,
#     SSH_AUTH_SOCK, and GPG_AGENT_INFO via --clearenv
#   - Replaces /run and /run/user/$UID with a fresh empty tmpfs so host D-Bus
#     (oo7-daemon), niri IPC sockets, and /run/nullg-opbroker vanish (ENOENT)
#   - Mounts empty read-only tmpfs masks over /boot, /boot/efi, /.snapshots,
#     /run/nullg-opbroker, /etc/nullg-opbroker, /etc/sudoers.d,
#     ~/.config/chromium, ~/.config/Antigravity, ~/.config/op,
#     ~/.local/share/keyrings, ~/.ssh, and ~/.gnupg
#   - Masks /etc/nftables.conf and /etc/sudoers with /dev/null on an RO /etc
#   - Drops all capabilities (--cap-drop ALL), isolates PID/IPC/UTS/user
#     namespaces, enables --new-session and --die-with-parent (NoNewPrivs=1)
#   - Binds ONLY the explicitly authorized --workspace directory read-write
#
# Governing policy: docs/gates/GATE_0B_CONFINEMENT.md (CNL-20261207-A518)

set -euo pipefail

PROG="${0##*/}"
WORKSPACE="${PWD}"
HOME_MODE="minimal"
OFFLINE=0
ALLOW_WAYLAND=0
DRY_RUN=0
CHECK_PREREQS=0
EXTRA_RO_BINDS=()

usage() {
  cat <<EOF
Usage: $PROG [OPTIONS] [-- COMMAND [ARGS...]]

Options:
  --workspace DIR         Authorized workspace directory to bind RW (default: \$PWD)
  --home-mode MODE        \$HOME isolation mode: minimal (default) | masked
  --offline               Also unshare network namespace (--unshare-net)
  --allow-wayland         Opt-in: bind ONLY \$WAYLAND_DISPLAY socket (default: stripped)
  --ro-bind-extra PATH    Bind an extra non-sensitive file/dir read-only (repeatable)
  --check-prereqs         Verify bwrap, Landlock, and unprivileged UserNS readiness
  --dry-run               Print the exact bwrap command without executing it
  -h, --help              Show this help text

If COMMAND is omitted, launches /usr/bin/bash (or /bin/sh) inside the sandbox.
EOF
}

die() {
  printf '%s: error: %s\n' "$PROG" "$*" >&2
  exit 1
}

check_prereqs() {
  local rc=0
  local cfg_found=0
  printf '=== NullG Gate 0B Confinement Prerequisite Check ===\n'

  if command -v bwrap >/dev/null 2>&1; then
    printf '[PASS] bwrap: %s (%s)\n' "$(command -v bwrap)" "$(bwrap --version 2>/dev/null || echo unknown)"
  else
    printf '[FAIL] bwrap is not installed (install bubblewrap)\n'
    rc=1
  fi

  if [[ -r /proc/config.gz ]]; then
    cfg_found=1
    local flag val
    for flag in CONFIG_SECURITY_LANDLOCK CONFIG_USER_NS CONFIG_OVERLAY_FS CONFIG_ZRAM CONFIG_USB4_NET; do
      val=$(zgrep -E "^${flag}=" /proc/config.gz 2>/dev/null || true)
      if [[ -n "$val" ]]; then
        printf '[PASS] /proc/config.gz: %s\n' "$val"
      else
        printf '[FAIL] /proc/config.gz: %s is NOT enabled\n' "$flag"
        rc=1
      fi
    done
  else
    printf '[WARN] /proc/config.gz not readable on this host\n'
  fi

  if [[ -r /sys/kernel/security/lsm ]]; then
    local lsms
    lsms=$(< /sys/kernel/security/lsm)
    if [[ ",$lsms," == *,landlock,* ]]; then
      printf '[PASS] Landlock active in /sys/kernel/security/lsm (%s)\n' "$lsms"
    else
      printf '[FAIL] Landlock NOT active in /sys/kernel/security/lsm (%s)\n' "$lsms"
      rc=1
    fi
  elif (( cfg_found == 0 )); then
    printf '[WARN] /sys/kernel/security/lsm not readable\n'
  fi

  if command -v bwrap >/dev/null 2>&1; then
    if bwrap --unshare-user --unshare-pid --cap-drop ALL --ro-bind / / -- /bin/true 2>/dev/null; then
      printf '[PASS] Unprivileged bwrap user+pid namespace smoke test succeeded\n'
    else
      printf '[FAIL] Unprivileged bwrap user+pid namespace smoke test failed\n'
      rc=1
    fi
  fi

  return "$rc"
}

is_forbidden_path() {
  local p="$1"
  local home_real="$2"
  case "$p" in
    ""|"/"|"/boot"|"/boot/"*|"/etc"|"/etc/"*|"/run"|"/run/"*|"/var"|"/var/"*|"/root"|"/root/"*|"/.snapshots"|"/.snapshots/"*|"/proc"|"/proc/"*|"/sys"|"/sys/"*|"/dev"|"/dev/"*)
      return 0
      ;;
  esac
  if [[ "$p" == "$home_real" ]]; then
    return 0
  fi
  local bad_rel
  for bad_rel in \
    ".config" \
    ".config/chromium" \
    ".config/Antigravity" \
    ".config/op" \
    ".local" \
    ".local/share" \
    ".local/share/keyrings" \
    ".ssh" \
    ".gnupg" \
    ".aws" \
    ".gemini"; do
    if [[ "$p" == "$home_real/$bad_rel" || "$p" == "$home_real/$bad_rel/"* ]]; then
      return 0
    fi
  done
  return 1
}

CMD=()
while (( $# > 0 )); do
  case "$1" in
    --workspace)
      (( $# >= 2 )) || die "--workspace requires a directory argument"
      WORKSPACE="$2"
      shift 2
      ;;
    --home-mode)
      (( $# >= 2 )) || die "--home-mode requires 'minimal' or 'masked'"
      HOME_MODE="$2"
      shift 2
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    --allow-wayland)
      ALLOW_WAYLAND=1
      shift
      ;;
    --ro-bind-extra)
      (( $# >= 2 )) || die "--ro-bind-extra requires a path argument"
      EXTRA_RO_BINDS+=("$2")
      shift 2
      ;;
    --check-prereqs)
      CHECK_PREREQS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      CMD=("$@")
      break
      ;;
    -*)
      die "unknown option: $1 (use --help)"
      ;;
    *)
      CMD=("$@")
      break
      ;;
  esac
done

if (( CHECK_PREREQS )); then
  check_prereqs
  exit $?
fi

# Never run confined agent subshells as UID 0.
CURRENT_UID="$(id -u)"
if (( CURRENT_UID == 0 )); then
  die "refusing to launch confined agent subshell as root (UID 0)"
fi

if (( ! DRY_RUN )); then
  command -v bwrap >/dev/null 2>&1 || die "bubblewrap (bwrap) not found in PATH; refusing unconfined execution"
fi

case "$HOME_MODE" in
  minimal|masked) ;;
  *) die "invalid --home-mode '$HOME_MODE' (expected 'minimal' or 'masked')" ;;
esac

[[ -n "${HOME:-}" && -d "$HOME" ]] || die "HOME is unset or does not exist"
HOME_REAL="$(realpath -m "$HOME")"
WORKSPACE_REAL="$(realpath -m "$WORKSPACE")"

[[ -d "$WORKSPACE_REAL" ]] || die "workspace directory does not exist: $WORKSPACE_REAL"
if is_forbidden_path "$WORKSPACE_REAL" "$HOME_REAL"; then
  die "refusing to bind sensitive or top-level path as RW workspace: $WORKSPACE_REAL"
fi

# Default shell inside sandbox if no command was passed.
if (( ${#CMD[@]} == 0 )); then
  if [[ -x /usr/bin/bash ]]; then
    CMD=(/usr/bin/bash --noprofile --norc)
  else
    CMD=(/bin/sh)
  fi
fi

# Build bubblewrap invocation with fail-closed defaults.
BWRAP_ARGS=(
  --unshare-user
  --unshare-pid
  --unshare-ipc
  --unshare-uts
  --cap-drop ALL
  --new-session
  --die-with-parent
  --hostname nullg-sandbox
)

if (( OFFLINE )); then
  BWRAP_ARGS+=(--unshare-net)
fi

# Scrub the entire host environment so DBUS_SESSION_BUS_ADDRESS, NIRI_SOCKET,
# HYPRLAND_INSTANCE_SIGNATURE, OP_SERVICE_ACCOUNT_TOKEN, OP_SESSION_*,
# SSH_AUTH_SOCK, GPG_AGENT_INFO, and WAYLAND_DISPLAY never leak inward.
SANDBOX_PATH="/usr/local/bin:/usr/bin:/bin"
[[ -d "$HOME_REAL/.cargo/bin" ]] && SANDBOX_PATH="$HOME_REAL/.cargo/bin:$SANDBOX_PATH"
[[ -d "$HOME_REAL/.elan/bin" ]] && SANDBOX_PATH="$HOME_REAL/.elan/bin:$SANDBOX_PATH"

BWRAP_ARGS+=(
  --clearenv
  --setenv PATH "$SANDBOX_PATH"
  --setenv HOME "$HOME_REAL"
  --setenv USER "${USER:-$(id -un)}"
  --setenv LOGNAME "${LOGNAME:-$(id -un)}"
  --setenv TERM "${TERM:-xterm-256color}"
  --setenv LANG "${LANG:-C.UTF-8}"
  --setenv LC_ALL "${LC_ALL:-C.UTF-8}"
  --setenv XDG_RUNTIME_DIR "/run/user/$CURRENT_UID"
  --setenv XDG_CONFIG_HOME "$HOME_REAL/.config"
  --setenv XDG_CACHE_HOME "$HOME_REAL/.cache"
  --setenv XDG_DATA_HOME "$HOME_REAL/.local/share"
  --setenv CARGO_HOME "/tmp/nullg-cargo"
  --setenv TMPDIR "/tmp"
  --setenv NULLG_CONFINED "1"
  --setenv NULLG_HOME_MODE "$HOME_MODE"
  --setenv NULLG_WORKSPACE "$WORKSPACE_REAL"
)

# Read-only base OS trees (Arch Linux ARM usr-merge layout + generic fallback).
BWRAP_ARGS+=(--ro-bind /usr /usr)
for link_dir in bin sbin lib lib64; do
  if [[ -L "/$link_dir" ]]; then
    BWRAP_ARGS+=(--symlink "$(readlink "/$link_dir")" "/$link_dir")
  elif [[ -d "/$link_dir" ]]; then
    BWRAP_ARGS+=(--ro-bind "/$link_dir" "/$link_dir")
  fi
done

# Read-only /etc with sensitive policy/secret files explicitly masked.
# Guard directory masks with -d so --ro-bind /etc never fails trying to mkdir
# a non-existent path on a read-only mount.
BWRAP_ARGS+=(--ro-bind /etc /etc)
[[ -d /etc/nullg-opbroker ]] && BWRAP_ARGS+=(--tmpfs /etc/nullg-opbroker --remount-ro /etc/nullg-opbroker)
[[ -d /etc/sudoers.d ]] && BWRAP_ARGS+=(--tmpfs /etc/sudoers.d --remount-ro /etc/sudoers.d)
[[ -e /etc/nftables.conf ]] && BWRAP_ARGS+=(--ro-bind /dev/null /etc/nftables.conf)
[[ -e /etc/sudoers ]] && BWRAP_ARGS+=(--ro-bind /dev/null /etc/sudoers)

# Private virtual filesystems and isolated /run (erases host D-Bus, niri IPC,
# oo7-daemon, and /run/nullg-opbroker completely from the mount namespace).
BWRAP_ARGS+=(
  --proc /proc
  --dev /dev
  --tmpfs /tmp
  --tmpfs /var
  --dir /var/tmp
  --chmod 1777 /var/tmp
  --tmpfs /run
  --dir "/run/user/$CURRENT_UID"
  --chmod 0700 "/run/user/$CURRENT_UID"
  --tmpfs /run/nullg-opbroker
  --remount-ro /run/nullg-opbroker
)

# When online, preserve systemd-resolved's /etc/resolv.conf symlink target
# (e.g., /run/systemd/resolve/stub-resolv.conf) as a read-only regular file
# so DNS works inside bwrap without exposing any host /run sockets.
if (( ! OFFLINE )) && [[ -L /etc/resolv.conf ]]; then
  resolv_real="$(realpath -e /etc/resolv.conf 2>/dev/null || true)"
  if [[ -n "$resolv_real" && -f "$resolv_real" && "$resolv_real" == /run/* ]]; then
    BWRAP_ARGS+=(--ro-bind "$resolv_real" "$resolv_real")
  fi
fi

# Optional opt-in Wayland socket forwarding ONLY when explicitly requested.
if (( ALLOW_WAYLAND )) && [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
  host_xdg="${XDG_RUNTIME_DIR:-/run/user/$CURRENT_UID}"
  wl_sock="$host_xdg/$WAYLAND_DISPLAY"
  if [[ -S "$wl_sock" ]]; then
    BWRAP_ARGS+=(
      --ro-bind "$wl_sock" "/run/user/$CURRENT_UID/$WAYLAND_DISPLAY"
      --setenv WAYLAND_DISPLAY "$WAYLAND_DISPLAY"
    )
  fi
fi

# Empty read-only masks over ESP, /boot, and Snapper snapshots.
BWRAP_ARGS+=(
  --tmpfs /boot
  --tmpfs /boot/efi
  --remount-ro /boot/efi
  --remount-ro /boot
  --tmpfs /.snapshots
  --remount-ro /.snapshots
)

# $HOME isolation:
#   - minimal (default): fresh empty tmpfs $HOME + safe RO git/toolchain binds
#   - masked: RO $HOME with explicit empty RO tmpfs masks over all secret paths
if [[ "$HOME_MODE" == "minimal" ]]; then
  BWRAP_ARGS+=(--tmpfs "$HOME_REAL")
  # Bind non-secret dev dotfiles and read-only toolchains if present.
  [[ -f "$HOME_REAL/.gitconfig" ]] && BWRAP_ARGS+=(--ro-bind "$HOME_REAL/.gitconfig" "$HOME_REAL/.gitconfig")
  [[ -d "$HOME_REAL/.config/git" ]] && BWRAP_ARGS+=(--ro-bind "$HOME_REAL/.config/git" "$HOME_REAL/.config/git")
  [[ -d "$HOME_REAL/.rustup" ]] && BWRAP_ARGS+=(--ro-bind "$HOME_REAL/.rustup" "$HOME_REAL/.rustup")
  [[ -d "$HOME_REAL/.elan" ]] && BWRAP_ARGS+=(--ro-bind "$HOME_REAL/.elan" "$HOME_REAL/.elan")
  [[ -d "$HOME_REAL/.cargo/bin" ]] && BWRAP_ARGS+=(--ro-bind "$HOME_REAL/.cargo/bin" "$HOME_REAL/.cargo/bin")
else
  BWRAP_ARGS+=(--ro-bind "$HOME_REAL" "$HOME_REAL")
fi

# Explicitly mask sensitive $HOME paths with empty read-only tmpfs in BOTH modes.
SENSITIVE_HOME_DIRS=(
  ".config/chromium"
  ".config/Antigravity"
  ".config/op"
  ".local/share/keyrings"
  ".ssh"
  ".gnupg"
  ".aws"
  ".gemini"
)
for rel in "${SENSITIVE_HOME_DIRS[@]}"; do
  target="$HOME_REAL/$rel"
  if [[ "$HOME_MODE" == "minimal" || -d "$target" ]]; then
    BWRAP_ARGS+=(--tmpfs "$target" --remount-ro "$target")
  elif [[ -f "$target" ]]; then
    BWRAP_ARGS+=(--ro-bind /dev/null "$target")
  fi
done

# Optional extra read-only binds (e.g., probe binary outside /usr and workspace).
for extra in "${EXTRA_RO_BINDS[@]}"; do
  extra_real="$(realpath -m "$extra")"
  [[ -e "$extra_real" ]] || die "--ro-bind-extra path does not exist: $extra_real"
  if is_forbidden_path "$extra_real" "$HOME_REAL"; then
    die "refusing sensitive --ro-bind-extra path: $extra_real"
  fi
  BWRAP_ARGS+=(--ro-bind "$extra_real" "$extra_real")
done

# Bind ONLY the explicitly authorized workspace RW (applied last so workspaces
# under $HOME mount cleanly over the tmpfs/RO $HOME layer).
BWRAP_ARGS+=(
  --bind "$WORKSPACE_REAL" "$WORKSPACE_REAL"
  --chdir "$WORKSPACE_REAL"
)

if (( DRY_RUN )); then
  printf 'bwrap'
  for arg in "${BWRAP_ARGS[@]}" -- "${CMD[@]}"; do
    printf ' %q' "$arg"
  done
  printf '\n'
  exit 0
fi

exec bwrap "${BWRAP_ARGS[@]}" -- "${CMD[@]}"
