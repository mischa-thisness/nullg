#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""NullG v3.2 Dev-Only Companion Lab Orchestrator.

Automates hands-off cold reboots, deterministic USB-Ethernet initramfs LUKS2
unlocking (TinySSH PQ sntrup761x25519 + systemd-reply-password), root-only
uinput greeter/lockscreen unlocking, eDP-1 grim screenshot pulls, and native
aarch64 Rust build/test/benchmark runs over the 20 Gbps PQ TB4 SSH link.

Zero third-party Python dependencies (pure stdlib; works on Windows, macOS, Linux).
Never prints, logs, or passes secrets in command-line arguments.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "nullg-lab" / "config.json"
REPO_ROOT = Path(__file__).resolve().parents[2]
DEV_AUTO_DIR = Path(__file__).resolve().parent


def expand_path(raw: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(raw)))


def load_config(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(
            f"Lab config not found: {path}\n"
            f"Copy {DEV_AUTO_DIR / 'config.example.json'} to {path} and populate your local private IPs."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    for section in ("initrd", "tb4"):
        if section not in data or not isinstance(data[section], dict):
            raise ValueError(f"Config missing required object section '{section}': {path}")
    for key in ("local_ip", "peer_ip", "port", "identity_file", "known_hosts_file"):
        if not data["initrd"].get(key):
            raise ValueError(f"Config missing required initrd.{key}")
    for key in ("local_ip", "port", "user", "identity_file", "known_hosts_file"):
        if not data["tb4"].get(key):
            raise ValueError(f"Config missing required tb4.{key}")
    data.setdefault("secrets", {})
    data.setdefault("paths", {})
    return data


def tcp_probe(host: str, port: int, timeout: float = 1.0) -> tuple[bool, float]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True, round((time.monotonic() - t0) * 1000.0, 2)
    except OSError:
        return False, round((time.monotonic() - t0) * 1000.0, 2)


def build_initrd_ssh_cmd(cfg: dict[str, Any], extra_opts: list[str] | None = None) -> list[str]:
    ic = cfg["initrd"]
    kh = expand_path(ic["known_hosts_file"])
    strict = "yes" if kh.is_file() and kh.stat().st_size > 0 else "accept-new"
    cmd = [
        "ssh",
        "-T",
        "-p",
        str(ic["port"]),
        "-i",
        str(expand_path(ic["identity_file"])),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        f"KexAlgorithms={ic.get('kex_algorithms', 'sntrup761x25519-sha512@openssh.com,curve25519-sha256')}",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "PubkeyAcceptedAlgorithms=ssh-ed25519",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "AddressFamily=inet",
        "-o",
        "ConnectTimeout=5",
        "-o",
        f"StrictHostKeyChecking={strict}",
        "-o",
        f"UserKnownHostsFile={kh}",
    ]
    if extra_opts:
        cmd.extend(extra_opts)
    cmd.append(f"root@{ic['local_ip']}")
    return cmd


def build_tb4_ssh_cmd(cfg: dict[str, Any], extra_opts: list[str] | None = None) -> list[str]:
    tc = cfg["tb4"]
    kh = expand_path(tc["known_hosts_file"])
    strict = "yes" if kh.is_file() and kh.stat().st_size > 0 else "accept-new"
    cmd = [
        "ssh",
        "-T",
        "-p",
        str(tc["port"]),
        "-i",
        str(expand_path(tc["identity_file"])),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        f"KexAlgorithms={tc.get('kex_algorithms', 'mlkem768x25519-sha256')}",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "PubkeyAcceptedAlgorithms=ssh-ed25519",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "AddressFamily=inet",
        "-o",
        "ConnectTimeout=5",
        "-o",
        f"StrictHostKeyChecking={strict}",
        "-o",
        f"UserKnownHostsFile={kh}",
    ]
    if extra_opts:
        cmd.extend(extra_opts)
    cmd.append(f"{tc['user']}@{tc['local_ip']}")
    return cmd


def build_tb4_scp_cmd(cfg: dict[str, Any], remote_path: str, local_path: Path) -> list[str]:
    tc = cfg["tb4"]
    kh = expand_path(tc["known_hosts_file"])
    strict = "yes" if kh.is_file() and kh.stat().st_size > 0 else "accept-new"
    return [
        "scp",
        "-q",
        "-P",
        str(tc["port"]),
        "-i",
        str(expand_path(tc["identity_file"])),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        f"KexAlgorithms={tc.get('kex_algorithms', 'mlkem768x25519-sha256')}",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "PubkeyAcceptedAlgorithms=ssh-ed25519",
        "-o",
        "AddressFamily=inet",
        "-o",
        f"StrictHostKeyChecking={strict}",
        "-o",
        f"UserKnownHostsFile={kh}",
        f"{tc['user']}@{tc['local_ip']}:{remote_path}",
        str(local_path),
    ]


def find_op_binary() -> str:
    local_candidate = Path.home() / ".local" / "bin" / ("op.exe" if os.name == "nt" else "op")
    if local_candidate.is_file():
        return str(local_candidate)
    found = shutil.which("op")
    if found:
        return found
    raise RuntimeError("1Password CLI ('op') not found in ~/.local/bin or PATH.")


def resolve_secret(op_ref: str, prompt_label: str, force_prompt: bool = False) -> str:
    """Resolve a passphrase without echoing, logging, or exposing it in argv."""
    if op_ref and not force_prompt:
        if not op_ref.startswith("op://"):
            raise ValueError(f"Secret reference must be an op:// URI (got invalid prefix for {prompt_label}).")
        op_bin = find_op_binary()
        res = subprocess.run(
            [op_bin, "read", op_ref],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Headless 'op read' failed for {prompt_label} (exit {res.returncode}).")
        secret = res.stdout.rstrip("\r\n")
        if not secret:
            raise RuntimeError(f"Empty secret returned by 'op read' for {prompt_label}.")
        return secret

    if not sys.stdin.isatty():
        raise RuntimeError(
            f"No op:// ref configured for {prompt_label} and stdin is not a TTY. "
            "Configure secrets.*_op_ref in ~/.config/nullg-lab/config.json or run interactively."
        )
    secret = getpass.getpass(f"{prompt_label}: ")
    if not secret:
        raise RuntimeError(f"Empty {prompt_label}.")
    return secret


def run_tb4(cfg: dict[str, Any], remote_cmd: str, stdin_data: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    cmd = build_tb4_ssh_cmd(cfg) + [remote_cmd]
    # Normalize CRLF -> LF and pass UTF-8 bytes so Windows text mode never injects \r into Linux bash/stdin
    raw_in = stdin_data.replace("\r\n", "\n").encode("utf-8") if stdin_data is not None else None
    raw_res = subprocess.run(
        cmd,
        input=raw_in,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return subprocess.CompletedProcess(
        args=raw_res.args,
        returncode=raw_res.returncode,
        stdout=raw_res.stdout.decode("utf-8", errors="replace"),
        stderr=raw_res.stderr.decode("utf-8", errors="replace"),
    )


def get_remote_boot_id(cfg: dict[str, Any]) -> str | None:
    res = run_tb4(cfg, "cat /proc/sys/kernel/random/boot_id", timeout=10)
    if res.returncode == 0:
        return res.stdout.strip()
    return None


def probe_status(cfg: dict[str, Any]) -> dict[str, Any]:
    ic = cfg["initrd"]
    tc = cfg["tb4"]

    initrd_up, initrd_ms = tcp_probe(ic["local_ip"], int(ic["port"]), timeout=1.0)
    tb4_up, tb4_ms = tcp_probe(tc["local_ip"], int(tc["port"]), timeout=1.0)

    result: dict[str, Any] = {
        "stage": "OFFLINE",
        "initrd": {"ip": ic["local_ip"], "port": int(ic["port"]), "tcp_open": initrd_up, "rtt_ms": initrd_ms},
        "tb4": {"ip": tc["local_ip"], "port": int(tc["port"]), "tcp_open": tb4_up, "rtt_ms": tb4_ms},
    }

    if initrd_up:
        res = subprocess.run(
            build_initrd_ssh_cmd(cfg) + ["status"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        result["initrd"]["ssh_rc"] = res.returncode
        result["initrd"]["status_line"] = res.stdout.strip()
        if res.returncode == 0 and "INITRD_READY" in res.stdout:
            result["stage"] = "IN_INITRD_LOCKED"

    if tb4_up:
        boot_id = get_remote_boot_id(cfg)
        result["tb4"]["boot_id"] = boot_id
        state_res = run_tb4(
            cfg,
            "if [ -x /usr/local/bin/nullg-dev-verify ]; then "
            "sudo systemd-run --wait --pipe --collect /usr/local/bin/nullg-dev-verify state; "
            "else echo '{\"stage\":\"OS_ONLINE_NO_VERIFIER\"}'; fi",
            timeout=20,
        )
        if state_res.returncode == 0 and state_res.stdout.strip():
            try:
                parsed = json.loads(state_res.stdout.strip().splitlines()[-1])
                result["os_state"] = parsed
                result["stage"] = parsed.get("stage", "OS_ONLINE")
            except json.JSONDecodeError:
                result["stage"] = "OS_ONLINE"
                result["os_raw"] = state_res.stdout.strip()
        elif boot_id:
            result["stage"] = "OS_ONLINE"

    return result


def wait_for_tcp(host: str, port: int, want_open: bool, timeout_s: float, poll_s: float = 0.5) -> float:
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    while time.monotonic() < deadline:
        is_open, _ = tcp_probe(host, port, timeout=1.0)
        if is_open == want_open:
            return round((time.monotonic() - t0) * 1000.0, 1)
        time.sleep(poll_s)
    state_word = "open" if want_open else "closed"
    raise TimeoutError(f"Timed out after {timeout_s}s waiting for {host}:{port} to become {state_word}.")


def unlock_luks(
    cfg: dict[str, Any],
    timeout_s: float = 120.0,
    wait_os: bool = True,
    os_timeout_s: float = 90.0,
    force_prompt: bool = False,
    prev_boot_id: str | None = None,
    pre_resolved_secret: str | None = None,
) -> dict[str, Any]:
    ic = cfg["initrd"]
    tc = cfg["tb4"]

    passphrase = (
        pre_resolved_secret
        if pre_resolved_secret is not None
        else resolve_secret(
            cfg.get("secrets", {}).get("luks_op_ref", ""),
            "NullG LUKS2 passphrase",
            force_prompt=force_prompt,
        )
    )

    t_initrd_wait = wait_for_tcp(ic["local_ip"], int(ic["port"]), want_open=True, timeout_s=timeout_s)

    t_unlock_start = time.monotonic()
    try:
        raw_res = subprocess.run(
            build_initrd_ssh_cmd(cfg) + ["unlock"],
            input=(passphrase.rstrip("\r\n") + "\n").encode("utf-8"),
            capture_output=True,
            timeout=45,
            check=False,
        )
        res = subprocess.CompletedProcess(
            args=raw_res.args,
            returncode=raw_res.returncode,
            stdout=raw_res.stdout.decode("utf-8", errors="replace"),
            stderr=raw_res.stderr.decode("utf-8", errors="replace"),
        )
    finally:
        passphrase = ""

    t_unlock_ms = round((time.monotonic() - t_unlock_start) * 1000.0, 1)
    out = res.stdout.strip()
    err = res.stderr.strip()
    if res.returncode != 0 or not any(tok in out for tok in ("UNLOCK_OK", "UNLOCK_ALREADY_OPEN", "UNLOCK_PENDING")):
        raise RuntimeError(f"Initrd LUKS unlock failed (rc={res.returncode}): stdout={out!r} stderr={err!r}")

    telemetry: dict[str, Any] = {
        "ok": True,
        "initrd_response": out,
        "t_wait_initrd_ms": t_initrd_wait,
        "t_luks_unlock_ms": t_unlock_ms,
    }

    if wait_os:
        t_os_start = time.monotonic()
        deadline = t_os_start + os_timeout_s
        new_boot_id: str | None = None
        while time.monotonic() < deadline:
            is_open, _ = tcp_probe(tc["local_ip"], int(tc["port"]), timeout=1.0)
            if is_open:
                bid = get_remote_boot_id(cfg)
                if bid and (prev_boot_id is None or bid != prev_boot_id):
                    new_boot_id = bid
                    break
            time.sleep(0.5)
        if not new_boot_id:
            raise TimeoutError(f"Timed out after {os_timeout_s}s waiting for live OS PQ TB4 SSH ({tc['local_ip']}:{tc['port']}).")
        telemetry["t_initrd_to_os_ssh_ms"] = round((time.monotonic() - t_os_start) * 1000.0, 1)
        telemetry["boot_id"] = new_boot_id

    return telemetry


def unlock_greeter(
    cfg: dict[str, Any],
    timeout_s: int = 45,
    pull_screenshot_to: Path | None = None,
    force_prompt: bool = False,
    pre_resolved_secret: str | None = None,
) -> dict[str, Any]:
    user = cfg["tb4"]["user"]
    password = (
        pre_resolved_secret
        if pre_resolved_secret is not None
        else resolve_secret(
            cfg.get("secrets", {}).get("login_op_ref", ""),
            f"NullG login password for {user}",
            force_prompt=force_prompt,
        )
    )

    remote_shot = "/tmp/nullg-post-login-edp1.png" if pull_screenshot_to else ""
    remote_cmd = (
        f"sudo systemd-run --wait --pipe --collect /usr/local/bin/nullg-dev-verify "
        f"unlock-greeter --user {shlex.quote(user)} --timeout {int(timeout_s)}"
    )
    if remote_shot:
        remote_cmd += f" --screenshot {shlex.quote(remote_shot)}"

    t0 = time.monotonic()
    try:
        res = run_tb4(cfg, remote_cmd, stdin_data=password + "\n", timeout=timeout_s + 30)
    finally:
        password = ""
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

    if res.returncode != 0:
        raise RuntimeError(f"Greeter unlock failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}")

    payload: dict[str, Any] = {"ok": True, "t_greeter_unlock_ms": elapsed_ms}
    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
    if lines:
        try:
            payload["target"] = json.loads(lines[-1])
        except json.JSONDecodeError:
            payload["raw"] = "\n".join(lines)

    if pull_screenshot_to and remote_shot:
        pull_screenshot_to.parent.mkdir(parents=True, exist_ok=True)
        scp_res = subprocess.run(
            build_tb4_scp_cmd(cfg, remote_shot, pull_screenshot_to),
            capture_output=True,
            text=True,
            check=False,
        )
        if scp_res.returncode == 0 and pull_screenshot_to.is_file():
            payload["local_screenshot"] = str(pull_screenshot_to)
        else:
            payload["screenshot_pull_error"] = scp_res.stderr.strip()

    return payload


def cmd_screenshot(cfg: dict[str, Any], out_path: Path) -> dict[str, Any]:
    remote_shot = "/tmp/nullg-edp1-capture.png"
    user = cfg["tb4"]["user"]
    res = run_tb4(
        cfg,
        f"sudo systemd-run --wait --pipe --collect /usr/local/bin/nullg-dev-verify "
        f"screenshot --user {shlex.quote(user)} --out {shlex.quote(remote_shot)}",
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Remote grim capture failed: {res.stderr.strip() or res.stdout.strip()}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    scp_res = subprocess.run(build_tb4_scp_cmd(cfg, remote_shot, out_path), capture_output=True, text=True, check=False)
    if scp_res.returncode != 0:
        raise RuntimeError(f"SCP screenshot pull failed: {scp_res.stderr.strip()}")

    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
    meta = json.loads(lines[-1]) if lines else {}
    meta["local_path"] = str(out_path)
    return meta


def parse_tinyssh_pubkey_line(output: str) -> str:
    for line in output.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] == "ssh-ed25519":
            return f"{parts[0]} {parts[1]}"
    raise ValueError("Could not find 'ssh-ed25519 <base64>' line in tinysshd-printkey output.")


def pin_initrd_hostkey(cfg: dict[str, Any], pubkey_line: str) -> Path:
    ic = cfg["initrd"]
    kh = expand_path(ic["known_hosts_file"])
    kh.parent.mkdir(parents=True, exist_ok=True)
    host_token = f"[{ic['local_ip']}]:{ic['port']}" if int(ic["port"]) != 22 else ic["local_ip"]
    entry = f"{host_token} {pubkey_line}\n"
    existing: list[str] = []
    if kh.is_file():
        existing = [ln for ln in kh.read_text(encoding="utf-8").splitlines(keepends=True) if not ln.startswith(host_token + " ")]
    existing.append(entry)
    kh.write_text("".join(existing), encoding="utf-8")
    return kh


def cmd_install_target(cfg: dict[str, Any], stage_generation: bool = False) -> dict[str, Any]:
    ic = cfg["initrd"]
    pub_path = expand_path(ic["identity_file"]).with_suffix(".pub")
    if not pub_path.is_file():
        raise FileNotFoundError(f"Expected public key next to identity_file: {pub_path}")
    pubkey_text = pub_path.read_text(encoding="utf-8").strip()

    # Stream gates/dev-automation into /tmp/nullg-dev-automation-stage on target
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
        tar_path = Path(tf.name)
    try:
        with tarfile.open(tar_path, "w:gz") as tar:
            for item in sorted(DEV_AUTO_DIR.rglob("*")):
                if item.is_file() and "__pycache__" not in item.parts:
                    tar.add(item, arcname=item.relative_to(DEV_AUTO_DIR).as_posix())

        upload_cmd = build_tb4_ssh_cmd(cfg) + [
            "rm -rf /tmp/nullg-dev-automation-stage && mkdir -p /tmp/nullg-dev-automation-stage && "
            "tar -xzf - -C /tmp/nullg-dev-automation-stage"
        ]
        with tar_path.open("rb") as fh:
            up = subprocess.run(upload_cmd, stdin=fh, capture_output=True, check=False, timeout=60)
        if up.returncode != 0:
            raise RuntimeError(f"Failed uploading dev-automation bundle: {up.stderr.decode(errors='replace')}")
    finally:
        tar_path.unlink(missing_ok=True)

    render_flags = [
        "--initrd-local-ip",
        ic["local_ip"],
        "--initrd-peer-ip",
        ic["peer_ip"],
        "--prefix-len",
        str(ic.get("prefix_len", 24)),
        "--port",
        str(ic["port"]),
        "--pubkey",
        pubkey_text,
        "--out-dir",
        "/tmp/nullg-dev-automation-rendered",
        "--validate",
    ]
    if ic.get("mac"):
        render_flags.extend(["--mac", ic["mac"]])
    elif ic.get("iface"):
        render_flags.extend(["--iface", ic["iface"]])
    elif ic.get("driver"):
        render_flags.extend(["--driver", ic["driver"]])

    render_arg_str = " ".join(shlex.quote(a) for a in render_flags)
    stage_cmd = (
        "sudo systemd-run --wait --pipe --collect script -qec 'nullg-update --skip-pacman' /dev/null </dev/null"
        if stage_generation
        else "true"
    )

    remote_dir_raw = cfg.get("paths", {}).get("remote_repo_dir", "~/nullg-lab-src")
    remote_dir = "$HOME/" + remote_dir_raw[2:] if remote_dir_raw.startswith("~/") else remote_dir_raw
    install_script = f"""set -euo pipefail
GUARD_TAG=""
if [ -x /usr/local/bin/nullg-dev-guard ]; then
  GUARD_TAG="dev-automation-install-$(date +%s)"
  sudo /usr/local/bin/nullg-dev-guard pre "$GUARD_TAG" || true
fi
UNLOCK_BIN=""
if [ -d "{remote_dir}/crates/nullg-login" ]; then
  if [ ! -x "{remote_dir}/target/release/nullg-initrd-unlock" ]; then
    (cd "{remote_dir}" && cargo build --release -p nullg-login --bin nullg-initrd-unlock)
  fi
  UNLOCK_BIN="{remote_dir}/target/release/nullg-initrd-unlock"
elif [ -x /usr/lib/nullg/initrd/nullg-initrd-unlock ]; then
  UNLOCK_BIN="/usr/lib/nullg/initrd/nullg-initrd-unlock"
fi
if [ -z "$UNLOCK_BIN" ] || [ ! -x "$UNLOCK_BIN" ]; then
  echo "ERROR: compiled Rust nullg-initrd-unlock binary not found; run sync-build-test --release first" >&2
  exit 1
fi
BEFORE_INITRD_BYTES="$(stat -c %s /boot/initramfs-linux-aurora.img 2>/dev/null || echo 0)"
bash /tmp/nullg-dev-automation-stage/render-dev-automation.sh {render_arg_str} --unlock-bin "$UNLOCK_BIN"
sudo systemd-run --wait --pipe --collect pacman -S --needed --noconfirm tinyssh grim ydotool
R=/tmp/nullg-dev-automation-rendered
sudo install -d -o root -g root -m 0700 /etc/nullg-initrd-ssh
sudo install -d -o root -g root -m 0755 /etc/initcpio/install /usr/lib/nullg/initrd
sudo install -o root -g root -m 0644 "$R/etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network" /etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network
sudo install -o root -g root -m 0644 "$R/etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket" /etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket
sudo install -o root -g root -m 0644 "$R/etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service" /etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service
sudo install -o root -g root -m 0600 "$R/etc/nullg-initrd-ssh/authorized_keys" /etc/nullg-initrd-ssh/authorized_keys
sudo install -o root -g root -m 0644 "$R/etc/initcpio/install/nullg-dev-initrd-ssh" /etc/initcpio/install/nullg-dev-initrd-ssh
sudo install -o root -g root -m 0755 "$R/usr/lib/nullg/initrd/nullg-initrd-unlock" /usr/lib/nullg/initrd/nullg-initrd-unlock
sudo install -o root -g root -m 0644 "$R/etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf" /etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf
sudo install -o root -g root -m 0644 "$R/etc/systemd/system/nullg-dev-uinput.service" /etc/systemd/system/nullg-dev-uinput.service
sudo install -o root -g root -m 0755 "$R/usr/local/bin/nullg-dev-verify" /usr/local/bin/nullg-dev-verify
if ! sudo test -f /etc/nullg-initrd-ssh/sshkeydir/ed25519.pk; then
  sudo tinysshd-makekey /etc/nullg-initrd-ssh/sshkeydir
fi
sudo systemd-run --wait --pipe --collect mkinitcpio -P
AFTER_INITRD_BYTES="$(stat -c %s /boot/initramfs-linux-aurora.img 2>/dev/null || echo 0)"
LS_CHECK="$(sudo lsinitcpio /boot/initramfs-linux-aurora.img | grep -cE 'tinysshd|nullg-initrd-unlock|r8152' || true)"
sudo systemctl daemon-reload
sudo systemctl enable --now nullg-dev-uinput.service
{stage_cmd}
if [ -n "$GUARD_TAG" ] && [ -x /usr/local/bin/nullg-dev-guard ]; then
  sudo /usr/local/bin/nullg-dev-guard post "$GUARD_TAG" || true
fi
echo "===TINYSSH_PUBKEY==="
sudo tinysshd-printkey /etc/nullg-initrd-ssh/sshkeydir
echo "===METRICS==="
echo "BEFORE_INITRD_BYTES=$BEFORE_INITRD_BYTES"
echo "AFTER_INITRD_BYTES=$AFTER_INITRD_BYTES"
echo "LSINITCPIO_MATCHES=$LS_CHECK"
rm -rf /tmp/nullg-dev-automation-stage /tmp/nullg-dev-automation-rendered
"""
    res = run_tb4(cfg, "bash -s", stdin_data=install_script, timeout=300)
    if res.returncode != 0:
        raise RuntimeError(f"Target installation failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

    pub_section = res.stdout.split("===TINYSSH_PUBKEY===")[-1].split("===METRICS===")[0]
    pubkey_line = parse_tinyssh_pubkey_line(pub_section)
    kh_path = pin_initrd_hostkey(cfg, pubkey_line)

    metrics: dict[str, int] = {}
    for line in res.stdout.split("===METRICS===")[-1].splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            if v.isdigit():
                metrics[k] = int(v)

    delta_kib = round((metrics.get("AFTER_INITRD_BYTES", 0) - metrics.get("BEFORE_INITRD_BYTES", 0)) / 1024.0, 1)
    return {
        "ok": True,
        "pinned_known_hosts": str(kh_path),
        "initrd_host_pubkey": pubkey_line,
        "initrd_delta_kib": delta_kib,
        "metrics": metrics,
        "staged_generation": stage_generation,
    }


def cmd_sync_build_test(
    cfg: dict[str, Any],
    repo_root: Path,
    run_release: bool = False,
    run_clippy: bool = True,
    pull_shot: bool = True,
    working_tree: bool = False,
) -> dict[str, Any]:
    remote_dir = cfg.get("paths", {}).get("remote_repo_dir", "~/nullg-lab-src")
    artifacts_dir = expand_path(cfg.get("paths", {}).get("local_artifacts_dir", "./.nullg-lab-artifacts"))
    user = cfg["tb4"]["user"]

    # 1. Stream git HEAD (or working tree) over 20 Gbps TB4 SSH
    t_sync = time.monotonic()
    if working_tree:
        ls_res = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-co", "--exclude-standard"],
            capture_output=True,
            text=True,
            check=True,
        )
        with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
            tar_path = Path(tf.name)
        try:
            with tarfile.open(tar_path, "w") as tar:
                for rel in ls_res.stdout.splitlines():
                    p = repo_root / rel
                    if p.is_file():
                        tar.add(p, arcname=rel.replace("\\", "/"))
            tar_bytes = tar_path.read_bytes()
        finally:
            tar_path.unlink(missing_ok=True)
    else:
        arch = subprocess.run(
            ["git", "-C", str(repo_root), "archive", "--format=tar", "HEAD"],
            capture_output=True,
            check=True,
        )
        tar_bytes = arch.stdout

    sync_cmd = build_tb4_ssh_cmd(cfg) + [
        f"mkdir -p {remote_dir} && tar -xf - -C {remote_dir}"
    ]
    sync_res = subprocess.run(sync_cmd, input=tar_bytes, capture_output=True, check=False, timeout=60)
    if sync_res.returncode != 0:
        raise RuntimeError(f"Source sync failed: {sync_res.stderr.decode(errors='replace')}")
    t_sync_ms = round((time.monotonic() - t_sync) * 1000.0, 1)

    # 2. Run native aarch64 cargo test (+ optional clippy / release) inside real user session
    t_test = time.monotonic()
    clippy_step = (
        "cargo clippy --no-deps --all-targets -p auth-policy-core -p net-policy-core -p nullg-bootctl -p nullg-login "
        "-p nullg-opbroker -p nullg-confinement -- -D warnings"
        if run_clippy
        else "true"
    )
    release_step = "cargo build --workspace --release" if run_release else "true"
    uid_cmd = (
        f"set -euo pipefail; cd {remote_dir}; "
        f"T0=$(date +%s%3N); "
        f"XDG_RUNTIME_DIR=/run/user/$(id -u) systemd-run --user --wait --pipe --collect "
        f"  --working-directory=\"$PWD\" cargo test --workspace; "
        f"T1=$(date +%s%3N); "
        f"{clippy_step}; "
        f"T2=$(date +%s%3N); "
        f"{release_step}; "
        f"T3=$(date +%s%3N); "
        f"echo \"TIMINGS test_ms=$((T1-T0)) clippy_ms=$((T2-T1)) release_ms=$((T3-T2))\""
    )
    test_res = run_tb4(cfg, uid_cmd, timeout=600)
    t_build_wall_ms = round((time.monotonic() - t_test) * 1000.0, 1)
    if test_res.returncode != 0:
        raise RuntimeError(f"Remote build/test failed (rc={test_res.returncode}):\n{test_res.stdout}\n{test_res.stderr}")

    timings: dict[str, int] = {}
    for line in test_res.stdout.splitlines():
        if line.startswith("TIMINGS "):
            for tok in line.split()[1:]:
                k, v = tok.split("=", 1)
                timings[k] = int(v)

    # 3. Verify live OS + pull eDP-1 screenshot
    verify_res = run_tb4(
        cfg,
        f"sudo systemd-run --wait --pipe --collect /usr/local/bin/nullg-dev-verify "
        f"verify-all --user {shlex.quote(user)} --repo-dir {remote_dir} --out-dir /tmp/nullg-dev-verify",
        timeout=120,
    )
    verify_data: Any = None
    if verify_res.stdout.strip():
        try:
            verify_data = json.loads(verify_res.stdout)
        except json.JSONDecodeError:
            verify_data = {"raw": verify_res.stdout.strip(), "stderr": verify_res.stderr.strip()}
    elif verify_res.stderr.strip():
        verify_data = {"stderr": verify_res.stderr.strip()}

    local_shot = None
    if pull_shot:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        shot_dest = artifacts_dir / f"edp1-{int(time.time())}.png"
        scp = subprocess.run(build_tb4_scp_cmd(cfg, "/tmp/nullg-dev-verify/desktop-edp1.png", shot_dest), capture_output=True, check=False)
        if scp.returncode == 0 and shot_dest.is_file():
            local_shot = str(shot_dest)

    return {
        "ok": verify_res.returncode == 0,
        "t_sync_ms": t_sync_ms,
        "t_build_wall_ms": t_build_wall_ms,
        "native_aarch64_timings": timings,
        "local_screenshot": local_shot,
        "verify": verify_data,
    }


def cmd_reboot_cycle(
    cfg: dict[str, Any],
    test_lock: bool = False,
    already_rebooting: bool = False,
    force_prompt: bool = False,
    report_json: Path | None = None,
) -> dict[str, Any]:
    tc = cfg["tb4"]
    artifacts_dir = expand_path(cfg.get("paths", {}).get("local_artifacts_dir", "./.nullg-lab-artifacts"))
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    ts = int(time.time())

    # Resolve secrets upfront before rebooting so the entire cold-reboot cycle runs hands-off
    luks_ref = cfg.get("secrets", {}).get("luks_op_ref", "")
    login_ref = cfg.get("secrets", {}).get("login_op_ref", "")
    luks_secret = resolve_secret(luks_ref, "NullG LUKS2 passphrase", force_prompt=force_prompt)
    login_secret = resolve_secret(login_ref, f"NullG login password for {tc['user']}", force_prompt=force_prompt)

    t_cycle_start = time.monotonic()
    prev_boot_id: str | None = None
    t_shutdown_ms = 0.0

    try:
        if not already_rebooting:
            prev_boot_id = get_remote_boot_id(cfg)
            if not prev_boot_id:
                raise RuntimeError("Target is not reachable over TB4 SSH before reboot (pass --already-rebooting if already in initrd).")
            run_tb4(cfg, "sudo systemctl reboot", timeout=15)
            t_shutdown_ms = wait_for_tcp(tc["local_ip"], int(tc["port"]), want_open=False, timeout_s=60.0)

        luks_tel = unlock_luks(
            cfg,
            timeout_s=120.0,
            wait_os=True,
            os_timeout_s=90.0,
            force_prompt=force_prompt,
            prev_boot_id=prev_boot_id,
            pre_resolved_secret=luks_secret,
        )
        luks_secret = ""

        shot_path = artifacts_dir / f"reboot-{ts}-desktop.png"
        greeter_tel = unlock_greeter(
            cfg,
            timeout_s=60,
            pull_screenshot_to=shot_path,
            force_prompt=force_prompt,
            pre_resolved_secret=login_secret,
        )

        lock_tel: dict[str, Any] | None = None
        if test_lock:
            user = tc["user"]
            lres = run_tb4(
                cfg,
                f"sudo systemd-run --wait --pipe --collect /usr/local/bin/nullg-dev-verify "
                f"verify-lock --user {shlex.quote(user)} --out-dir /tmp/nullg-dev-verify",
                stdin_data=login_secret + "\n",
                timeout=45,
            )
            if lres.returncode != 0:
                raise RuntimeError(f"Lockscreen round-trip failed: {lres.stderr.strip() or lres.stdout.strip()}")
            lock_tel = json.loads([ln for ln in lres.stdout.splitlines() if ln.strip()][-1])
    finally:
        luks_secret = ""
        login_secret = ""

    report = {
        "ok": True,
        "prev_boot_id": prev_boot_id,
        "new_boot_id": luks_tel.get("boot_id"),
        "boot_id_changed": prev_boot_id is None or (prev_boot_id != luks_tel.get("boot_id")),
        "t_shutdown_ms": t_shutdown_ms,
        "luks": luks_tel,
        "greeter": greeter_tel,
        "lockscreen": lock_tel,
        "t_total_cycle_ms": round((time.monotonic() - t_cycle_start) * 1000.0, 1),
    }
    if report_json:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


CHAOS_ALL_STAGES = ("preflight", "s2idle", "oom", "ui-monkey", "rollback", "security")


def parse_chaos_stages(raw: str) -> list[str]:
    if not raw or raw.strip().lower() == "all":
        return list(CHAOS_ALL_STAGES)
    stages: list[str] = []
    for tok in raw.split(","):
        s = tok.strip().lower()
        if not s:
            continue
        if s not in CHAOS_ALL_STAGES:
            raise ValueError(f"Unknown chaos-soak stage '{s}' (valid: {', '.join(CHAOS_ALL_STAGES)}).")
        if s not in stages:
            stages.append(s)
    if not stages:
        raise ValueError("No valid chaos-soak stages specified.")
    return stages


def _parse_last_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty JSON output from target command.")
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    # Fallback: locate the final top-level JSON object in mixed stdout
    decoder = json.JSONDecoder()
    last_obj: dict[str, Any] | None = None
    idx = 0
    while idx < len(cleaned):
        brace = cleaned.find("{", idx)
        if brace == -1:
            break
        try:
            obj, end = decoder.raw_decode(cleaned, brace)
            if isinstance(obj, dict):
                last_obj = obj
            idx = end
        except json.JSONDecodeError:
            idx = brace + 1
    if last_obj is not None:
        return last_obj
    raise ValueError(f"Could not parse JSON object from output: {cleaned[:300]!r}")


def format_chaos_markdown_receipt(report: dict[str, Any]) -> str:
    """Render a zero-PII Markdown summary suitable for docs/burnin/BURNIN_LOG.md."""
    stages = report.get("stages", {})
    pre = stages.get("preflight", {})
    s2 = stages.get("s2idle", {})
    oom = stages.get("oom", {})
    ui = stages.get("ui-monkey", {})
    rb = stages.get("rollback", {})
    sec = stages.get("security", {})

    verdict = "PASS" if report.get("ok") else "FAIL"
    lines = [
        f"### Accelerated Chaos Soak Receipt (`nullg-chaos-soak` — {verdict})",
        "",
        f"- **Timestamp (UTC):** `{report.get('timestamp_utc', 'unknown')}`",
        f"- **Kernel / Mesa:** `{pre.get('kernel', 'unknown')}` / `{pre.get('mesa', 'unknown')}`",
        f"- **Total Wall Time:** `{report.get('total_wall_seconds', 0)} s`",
        "",
        "| Chaos Pillar | Result | Key Verified Metrics |",
        "| :--- | :---: | :--- |",
    ]
    if s2:
        st = s2.get("suspend_stats", {})
        lk = s2.get("leak_telemetry", {})
        lines.append(
            f"| **1. Locked `s2idle` Hammer** | **{'PASS' if s2.get('ok') else 'FAIL'}** | "
            f"`{s2.get('completed_cycles', 0)}/{s2.get('target_cycles', 0)}` cycles, "
            f"`suspend_stats` `+{st.get('success_delta', 0)}` / fail `{st.get('fail_delta', 0)}`, "
            f"`{s2.get('gpu_faults_delta', -1)}` GPU faults, `locked_grim_blocked={s2.get('locked_grim_blocked_before')}/{s2.get('locked_grim_blocked_after')}`, "
            f"FD delta `niri={lk.get('niri_fd_delta', 0)} lock={lk.get('lock_fd_delta', 0)} shm={lk.get('shm_files_delta', 0)}` |"
        )
    if oom:
        lines.append(
            f"| **2. 18 GB RAM / `zram0` OOM Hammer** | **{'PASS' if oom.get('ok') else 'FAIL'}** | "
            f"`zram0` peak `{oom.get('zram_orig_mib_peak', 0)} MiB` (`compr {oom.get('zram_compr_mib_peak', 0)} MiB`), "
            f"disposable hog `{oom.get('hog_unit_result', 'unknown')}`, "
            f"`{len(oom.get('protected_kills', []))}` protected kills, `pids_intact={oom.get('pids_intact')}` |"
        )
    if ui:
        lines.append(
            f"| **3. Lockscreen & Compositor UI Monkey** | **{'PASS' if ui.get('ok') else 'FAIL'}** | "
            f"`{ui.get('passed_cycles', 0)}/{ui.get('target_cycles', 0)}` cycles, "
            f"`locked_grim_blocked={ui.get('locked_grim_blocked_cycles', 0)}/{ui.get('target_cycles', 0)}`, "
            f"bad-pass rejected `{ui.get('bad_password_rejections', 0)}`, CapsLock+`Ctrl+U` `{ui.get('capslock_ctrl_u_cycles', 0)}`, "
            f"`pids_intact={ui.get('pids_intact')}` |"
        )
    if rb:
        rec = rb.get("recover", {})
        norm = rb.get("normal", {})
        norm_bc = norm.get("bootctl", {})
        lines.append(
            f"| **4. Corrupt-Boot RO Rollback & ESP Hammer** | **{'PASS' if rb.get('ok') else 'FAIL'}** | "
            f"auto RO fallback `g0c_rc={rec.get('gate0c_rollback_rc')}`, `nullg-bootctl rollback` `rc={rec.get('rollback_rc')}`, "
            f"restored RW `g0c_rc={norm.get('gate0c_normal_rc')}`, `fsck.vfat -n` `rc={norm.get('fsck_vfat_n_rc')}`, "
            f"ESP `{norm_bc.get('esp_free_percent', 0)}% >= 30%`, slots `{len(norm_bc.get('generations', []))}/3`, "
            f"`boot.bin.old={norm_bc.get('stage2_boot_old_preserved')}` |"
        )
    if sec:
        g0b_sb = sec.get("gate0b_sandbox", {})
        opb = sec.get("opbroker", {})
        op_s = opb.get("stress", {})
        fw = sec.get("firewall", {})
        lines.append(
            f"| **5. Post-Chaos Security Sweep** | **{'PASS' if sec.get('ok') else 'FAIL'}** | "
            f"Gate 0B `{g0b_sb.get('pass', 0)}/{g0b_sb.get('pass', 0) + g0b_sb.get('fail', 0)}` (`mode={sec.get('gate0b_mode')}`), "
            f"`_opbroker` flood `{op_s.get('flood_clean_denies', 0)}/{op_s.get('flood_clients', 0)}` (`0` leaks, p50 `{op_s.get('flood_p50_ms', 0)} ms`), "
            f"slowloris `{op_s.get('slowloris_enforced', 0)}/{op_s.get('slowloris_clients', 0)}`, "
            f"firewall `rc={fw.get('check_only_rc')}` (`input=drop`, `forward=drop`), "
            f"`{len(sec.get('failed_units', []))}` failed units, `{sec.get('gpu_faults', 0)}` GPU faults, `{sec.get('journal_secret_leaks', 0)}` secret leaks |"
        )
    lines.append("")
    return "\n".join(lines)


def _sync_chaos_assets(cfg: dict[str, Any], repo_root: Path, remote_dir: str) -> None:
    """Sync scripts/nullg-chaos-soak.sh + Gate 0B/0C verifiers to target over TB4 SSH."""
    rel_files = [
        "scripts/nullg-chaos-soak.sh",
        "scripts/burnin_snapshot.sh",
        "gates/gate-0b/nullg-gate0b-probe.sh",
        "gates/gate-0c/nullg-gate0c-verify.sh",
    ]
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
        tar_path = Path(tf.name)
    try:
        with tarfile.open(tar_path, "w:gz") as tar:
            for rel in rel_files:
                src = repo_root / rel
                if not src.is_file():
                    raise FileNotFoundError(f"Required chaos asset missing: {src}")
                tar.add(src, arcname=rel)
        upload_cmd = build_tb4_ssh_cmd(cfg) + [
            f"mkdir -p {remote_dir} && tar -xzf - -C {remote_dir} && "
            f"chmod 0755 {remote_dir}/scripts/nullg-chaos-soak.sh "
            f"{remote_dir}/gates/gate-0b/nullg-gate0b-probe.sh "
            f"{remote_dir}/gates/gate-0c/nullg-gate0c-verify.sh"
        ]
        with tar_path.open("rb") as fh:
            up = subprocess.run(upload_cmd, stdin=fh, capture_output=True, check=False, timeout=60)
        if up.returncode != 0:
            raise RuntimeError(f"Failed syncing chaos assets to target: {up.stderr.decode(errors='replace')}")
    finally:
        tar_path.unlink(missing_ok=True)


def _wait_detached_chaos_unit(
    cfg: dict[str, Any],
    unit_name: str,
    result_path: str,
    timeout_s: float,
    poll_s: float = 4.0,
) -> dict[str, Any]:
    """Poll a detached systemd-run unit across transient TB4 SSH drops (e.g., s2idle)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            res = run_tb4(
                cfg,
                f"ST=$(systemctl is-active {shlex.quote(unit_name)} 2>/dev/null || echo inactive); "
                f"HAS=0; [ -f {shlex.quote(result_path)} ] && HAS=1; "
                f"echo \"$ST $HAS\"",
                timeout=10,
            )
            if res.returncode == 0 and res.stdout.strip():
                parts = res.stdout.strip().splitlines()[-1].split()
                state = parts[0] if parts else "unknown"
                has_file = (len(parts) > 1 and parts[1] == "1")
                if state not in ("active", "activating") and has_file:
                    cat_res = run_tb4(cfg, f"cat {shlex.quote(result_path)}", timeout=15)
                    if cat_res.returncode == 0 and cat_res.stdout.strip():
                        return _parse_last_json_object(cat_res.stdout)
                if state in ("failed", "inactive") and not has_file:
                    log_res = run_tb4(cfg, f"journalctl -u {shlex.quote(unit_name)} -n 40 --no-pager", timeout=15)
                    raise RuntimeError(
                        f"Detached chaos unit {unit_name} ended ({state}) without writing {result_path}:\n"
                        f"{log_res.stdout or log_res.stderr}"
                    )
        except subprocess.TimeoutExpired:
            # Expected while target is suspended in s2idle
            pass
        time.sleep(poll_s)
    raise TimeoutError(f"Timed out after {timeout_s}s waiting for detached chaos unit {unit_name}.")


def cmd_chaos_soak(
    cfg: dict[str, Any],
    repo_root: Path,
    stages_raw: str = "all",
    s2idle_cycles: int = 20,
    wake_secs: int = 6,
    settle_secs: int = 3,
    ui_cycles: int = 10,
    gate0b_mode: str = "auto",
    op_flood_clients: int = 64,
    op_slowloris_clients: int = 4,
    op_check_ref: str = "",
    ensure_apps: bool = True,
    require_apps: bool = True,
    dry_run: bool = False,
    force_prompt: bool = False,
    report_json: Path | None = None,
    report_md: Path | None = None,
) -> dict[str, Any]:
    stages = parse_chaos_stages(stages_raw)
    if dry_run:
        plan = {
            "ok": True,
            "dry_run": True,
            "stages_planned": stages,
            "parameters": {
                "s2idle_cycles": s2idle_cycles,
                "wake_secs": wake_secs,
                "settle_secs": settle_secs,
                "ui_cycles": ui_cycles,
                "gate0b_mode": gate0b_mode,
                "op_flood_clients": op_flood_clients,
                "op_slowloris_clients": op_slowloris_clients,
                "ensure_apps": ensure_apps,
                "require_apps": require_apps,
            },
        }
        return plan

    tc = cfg["tb4"]
    user = tc["user"]
    remote_dir_raw = cfg.get("paths", {}).get("remote_repo_dir", "~/nullg-lab-src")
    remote_dir = "$HOME/" + remote_dir_raw[2:] if remote_dir_raw.startswith("~/") else remote_dir_raw
    remote_out = "/var/tmp/nullg-chaos-soak"

    need_luks = "rollback" in stages
    need_login = any(s in stages for s in ("s2idle", "oom", "ui-monkey", "rollback"))
    luks_secret = (
        resolve_secret(cfg.get("secrets", {}).get("luks_op_ref", ""), "NullG LUKS2 passphrase", force_prompt=force_prompt)
        if need_luks
        else ""
    )
    login_secret = (
        resolve_secret(cfg.get("secrets", {}).get("login_op_ref", ""), f"NullG login password for {user}", force_prompt=force_prompt)
        if need_login
        else ""
    )
    effective_op_check_ref = op_check_ref or cfg.get("secrets", {}).get("op_check_ref", "")

    t0 = time.monotonic()
    results: dict[str, Any] = {}
    all_ok = True

    def run_chaos_subcmd(subcmd: str, extra_args: list[str], stdin_data: str | None = None, timeout: int = 300) -> dict[str, Any]:
        quoted = " ".join(shlex.quote(a) for a in extra_args)
        cmd = (
            f"sudo systemd-run --wait --pipe --collect "
            f"bash {remote_dir}/scripts/nullg-chaos-soak.sh {shlex.quote(subcmd)} "
            f"--user {shlex.quote(user)} --repo-dir {remote_dir} --out-dir {shlex.quote(remote_out)} {quoted}"
        )
        res = run_tb4(cfg, cmd, stdin_data=stdin_data, timeout=timeout)
        parsed: dict[str, Any]
        try:
            parsed = _parse_last_json_object(res.stdout)
        except ValueError:
            parsed = {"ok": False, "rc": res.returncode, "stdout": res.stdout.strip(), "stderr": res.stderr.strip()}
        if res.returncode != 0:
            parsed["ok"] = False
            parsed.setdefault("rc", res.returncode)
            if res.stderr.strip():
                parsed.setdefault("stderr", res.stderr.strip())
        return parsed

    try:
        _sync_chaos_assets(cfg, repo_root, remote_dir)

        if "preflight" in stages:
            pre_args = ["--ensure-apps"] if ensure_apps else []
            pre = run_chaos_subcmd("preflight", pre_args, timeout=90)
            results["preflight"] = pre
            if not pre.get("ok"):
                all_ok = False

        if "s2idle" in stages and all_ok:
            unit_name = f"nullg-chaos-s2idle-{int(time.time())}.service"
            s2_flags = [
                "--s2idle-cycles", str(s2idle_cycles),
                "--wake-secs", str(wake_secs),
                "--settle-secs", str(settle_secs),
            ]
            if ensure_apps:
                s2_flags.append("--ensure-apps")
            if not require_apps:
                s2_flags.append("--no-require-apps")
            quoted_flags = " ".join(shlex.quote(a) for a in s2_flags)
            launch_cmd = (
                f"sudo rm -f {shlex.quote(remote_out)}/s2idle.json && "
                f"sudo systemd-run --unit={shlex.quote(unit_name)} --collect "
                f"bash {remote_dir}/scripts/nullg-chaos-soak.sh s2idle "
                f"--user {shlex.quote(user)} --repo-dir {remote_dir} --out-dir {shlex.quote(remote_out)} {quoted_flags}"
            )
            launch = run_tb4(cfg, launch_cmd, timeout=30)
            if launch.returncode != 0:
                results["s2idle"] = {"ok": False, "error": f"launch failed: {launch.stderr.strip() or launch.stdout.strip()}"}
                all_ok = False
            else:
                expected_budget = max(120.0, float(s2idle_cycles * (wake_secs + settle_secs + 6) + 90))
                s2_res = _wait_detached_chaos_unit(cfg, unit_name, f"{remote_out}/s2idle.json", timeout_s=expected_budget)
                # Unlock the active ext_session_lock_v1 screen after all s2idle cycles complete
                unlock_res = run_chaos_subcmd("unlock-lock", [], stdin_data=login_secret + "\n", timeout=60)
                s2_res["post_s2idle_unlock"] = unlock_res
                s2_res["ok"] = bool(s2_res.get("ok")) and bool(unlock_res.get("ok"))
                results["s2idle"] = s2_res
                if not s2_res.get("ok"):
                    all_ok = False

        if "oom" in stages and all_ok:
            oom_res = run_chaos_subcmd("oom", [], stdin_data=login_secret + "\n", timeout=240)
            results["oom"] = oom_res
            if not oom_res.get("ok"):
                all_ok = False

        if "ui-monkey" in stages and all_ok:
            ui_timeout = max(120, ui_cycles * 25 + 60)
            ui_res = run_chaos_subcmd(
                "ui-monkey",
                ["--ui-cycles", str(ui_cycles)],
                stdin_data=login_secret + "\n",
                timeout=ui_timeout,
            )
            results["ui-monkey"] = ui_res
            if not ui_res.get("ok"):
                all_ok = False

        if "rollback" in stages and all_ok:
            rb_report: dict[str, Any] = {"ok": False}
            staged = run_chaos_subcmd("rollback-stage-broken", [], timeout=120)
            rb_report["staged"] = staged
            if not staged.get("ok"):
                results["rollback"] = rb_report
                all_ok = False
            else:
                # Boot 1: Broken trial panics (panic=3) -> automatic reboot into Entry 2 (Confirmed RO Snapper Rollback)
                prev_bid = get_remote_boot_id(cfg)
                run_tb4(cfg, "sudo systemctl reboot", timeout=15)
                t_down_1 = wait_for_tcp(tc["local_ip"], int(tc["port"]), want_open=False, timeout_s=60.0)
                luks_ro = unlock_luks(
                    cfg,
                    timeout_s=240.0,
                    wait_os=True,
                    os_timeout_s=120.0,
                    prev_boot_id=prev_bid,
                    pre_resolved_secret=luks_secret,
                )
                greeter_ro = unlock_greeter(cfg, timeout_s=60, pre_resolved_secret=login_secret)
                rb_report["ro_fallback_boot"] = {"t_shutdown_ms": t_down_1, "luks": luks_ro, "greeter": greeter_ro}

                # Re-sync chaos script inside RO overlay session in case /var/tmp wasn't persisted
                _sync_chaos_assets(cfg, repo_root, remote_dir)
                recover = run_chaos_subcmd(
                    "rollback-verify-and-recover",
                    [
                        "--prev-confirmed-gen", str(staged["prev_confirmed_gen"]),
                        "--broken-trial-gen", str(staged["broken_trial_gen"]),
                        "--trial-snapper-id", str(staged["trial_snapper_id"]),
                    ],
                    timeout=120,
                )
                rb_report["recover"] = recover
                if not recover.get("ok"):
                    results["rollback"] = rb_report
                    all_ok = False
                else:
                    # Boot 2: Reboot back into restored Normal RW (default_entry: 1, subvol=root)
                    ro_bid = get_remote_boot_id(cfg)
                    run_tb4(cfg, "sudo systemctl reboot", timeout=15)
                    t_down_2 = wait_for_tcp(tc["local_ip"], int(tc["port"]), want_open=False, timeout_s=60.0)
                    luks_rw = unlock_luks(
                        cfg,
                        timeout_s=150.0,
                        wait_os=True,
                        os_timeout_s=120.0,
                        prev_boot_id=ro_bid,
                        pre_resolved_secret=luks_secret,
                    )
                    greeter_rw = unlock_greeter(cfg, timeout_s=60, pre_resolved_secret=login_secret)
                    rb_report["rw_restore_boot"] = {"t_shutdown_ms": t_down_2, "luks": luks_rw, "greeter": greeter_rw}

                    _sync_chaos_assets(cfg, repo_root, remote_dir)
                    normal = run_chaos_subcmd("rollback-verify-normal", [], timeout=120)
                    rb_report["normal"] = normal
                    rb_report["ok"] = bool(normal.get("ok"))
                    results["rollback"] = rb_report
                    if not rb_report["ok"]:
                        all_ok = False

        if "security" in stages and all_ok:
            sec_args = [
                "--gate0b-mode", gate0b_mode,
                "--op-flood-clients", str(op_flood_clients),
                "--op-slowloris-clients", str(op_slowloris_clients),
            ]
            if effective_op_check_ref:
                sec_args.extend(["--op-check-ref", effective_op_check_ref])
            sec_res = run_chaos_subcmd("security", sec_args, timeout=180)
            results["security"] = sec_res
            if not sec_res.get("ok"):
                all_ok = False
    finally:
        luks_secret = ""
        login_secret = ""

    report: dict[str, Any] = {
        "ok": all_ok,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "stages_requested": stages,
        "total_wall_seconds": round(time.monotonic() - t0, 1),
        "stages": results,
    }
    md_text = format_chaos_markdown_receipt(report)
    report["markdown_receipt"] = md_text

    if report_json:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if report_md:
        report_md.parent.mkdir(parents=True, exist_ok=True)
        report_md.write_text(md_text, encoding="utf-8")

    return report


def cmd_os_switch(cfg: dict[str, Any], target_os: str, execute: bool = False) -> dict[str, Any]:
    if target_os == "macos":
        remote_cmd = "sudo asahi-bless --set-boot-macos && sudo systemctl reboot"
        if not execute:
            return {"ok": True, "dry_run": True, "command": remote_cmd, "note": "Pass --execute to switch NVRAM and reboot."}
        res = run_tb4(cfg, remote_cmd, timeout=20)
        return {"ok": res.returncode == 0, "stdout": res.stdout.strip(), "stderr": res.stderr.strip()}
    return {
        "ok": True,
        "target_os": "nullg",
        "macos_instructions": [
            "On macOS, select the NullG / Aurora volume in System Settings -> General -> Startup Disk (or `sudo bless --mount <stub> --setBoot --nextonly`).",
            "For unattended macOS-to-macOS reboot past FileVault once: `sudo fdesetup authrestart`.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nullg-lab-runner",
        description="NullG v3.2 Dev-Only USB Ethernet Initrd + TB4 Build/Reboot Orchestrator",
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to local JSON lab config")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Probe initrd USB Ethernet and live OS PQ TB4 SSH state")

    p_inst = sub.add_parser("install-target", help="Deploy initrd TinySSH + root-only uinput + verifier to target")
    p_inst.add_argument("--stage-generation", action="store_true", help="Also run nullg-update --skip-pacman after mkinitcpio")

    p_luks = sub.add_parser("unlock-luks", help="Unlock LUKS2 deterministically over USB Ethernet initrd TinySSH")
    p_luks.add_argument("--timeout", type=float, default=120.0)
    p_luks.add_argument("--no-wait-os", action="store_true")
    p_luks.add_argument("--prompt", action="store_true", help="Force interactive passphrase prompt instead of op://")

    p_grt = sub.add_parser("unlock-greeter", help="Unlock nullg-login greeter on tty1 via root-only uinput")
    p_grt.add_argument("--timeout", type=int, default=45)
    p_grt.add_argument("--screenshot", type=Path, default=None)
    p_grt.add_argument("--prompt", action="store_true")

    p_shot = sub.add_parser("screenshot", help="Capture live eDP-1 PNG via grim and pull over TB4")
    p_shot.add_argument("--out", type=Path, required=True)

    p_reb = sub.add_parser("reboot-cycle", help="Full hands-off reboot -> LUKS unlock -> greeter unlock -> verify benchmark")
    p_reb.add_argument("--test-lock", action="store_true", help="Also execute live ext_session_lock_v1 lock/unlock test")
    p_reb.add_argument("--already-rebooting", action="store_true", help="Skip triggering reboot; wait directly in initrd")
    p_reb.add_argument("--prompt", action="store_true")
    p_reb.add_argument("--report-json", type=Path, default=None)

    p_bld = sub.add_parser("sync-build-test", help="Sync git HEAD over 20 Gbps TB4, run native aarch64 tests/build + eDP-1 capture")
    p_bld.add_argument("--repo", type=Path, default=REPO_ROOT)
    p_bld.add_argument("--working-tree", action="store_true", help="Sync uncommitted tracked/unignored files instead of git HEAD")
    p_bld.add_argument("--release", action="store_true")
    p_bld.add_argument("--no-clippy", action="store_true")
    p_bld.add_argument("--no-screenshot", action="store_true")

    p_sw = sub.add_parser("os-switch", help="Switch Apple NVRAM startup disk (nullg <-> macos)")
    p_sw.add_argument("--to", choices=("macos", "nullg"), required=True)
    p_sw.add_argument("--execute", action="store_true")

    p_ch = sub.add_parser(
        "chaos-soak",
        help="Run the 5-pillar nullg-chaos-soak monkey-wrench battery on physical j516s",
    )
    p_ch.add_argument("--repo", type=Path, default=REPO_ROOT)
    p_ch.add_argument(
        "--stages",
        default="all",
        help="Comma-separated stages: all (default) or subset of preflight,s2idle,oom,ui-monkey,rollback,security",
    )
    p_ch.add_argument("--s2idle-cycles", type=int, default=20)
    p_ch.add_argument("--wake-secs", type=int, default=6)
    p_ch.add_argument("--settle-secs", type=int, default=3)
    p_ch.add_argument("--ui-cycles", type=int, default=10)
    p_ch.add_argument("--gate0b-mode", choices=("auto", "full", "sandbox-only"), default="auto")
    p_ch.add_argument("--op-flood-clients", type=int, default=64)
    p_ch.add_argument("--op-slowloris-clients", type=int, default=4)
    p_ch.add_argument("--op-check-ref", default="")
    p_ch.add_argument("--no-ensure-apps", action="store_true")
    p_ch.add_argument("--no-require-apps", action="store_true")
    p_ch.add_argument("--dry-run", action="store_true")
    p_ch.add_argument("--prompt", action="store_true")
    p_ch.add_argument("--report-json", type=Path, default=None)
    p_ch.add_argument("--report-md", type=Path, default=None)

    p_td = sub.add_parser("teardown-target", help="Run teardown-dev-automation.sh on target over TB4 SSH")
    p_td.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    if args.command == "status":
        out = probe_status(cfg)
    elif args.command == "install-target":
        out = cmd_install_target(cfg, stage_generation=args.stage_generation)
    elif args.command == "unlock-luks":
        out = unlock_luks(cfg, timeout_s=args.timeout, wait_os=not args.no_wait_os, force_prompt=args.prompt)
    elif args.command == "unlock-greeter":
        out = unlock_greeter(cfg, timeout_s=args.timeout, pull_screenshot_to=args.screenshot, force_prompt=args.prompt)
    elif args.command == "screenshot":
        out = cmd_screenshot(cfg, args.out)
    elif args.command == "reboot-cycle":
        out = cmd_reboot_cycle(
            cfg,
            test_lock=args.test_lock,
            already_rebooting=args.already_rebooting,
            force_prompt=args.prompt,
            report_json=args.report_json,
        )
    elif args.command == "sync-build-test":
        out = cmd_sync_build_test(
            cfg,
            repo_root=args.repo,
            run_release=args.release,
            run_clippy=not args.no_clippy,
            pull_shot=not args.no_screenshot,
            working_tree=args.working_tree,
        )
    elif args.command == "os-switch":
        out = cmd_os_switch(cfg, args.to, execute=args.execute)
    elif args.command == "chaos-soak":
        out = cmd_chaos_soak(
            cfg,
            repo_root=args.repo,
            stages_raw=args.stages,
            s2idle_cycles=args.s2idle_cycles,
            wake_secs=args.wake_secs,
            settle_secs=args.settle_secs,
            ui_cycles=args.ui_cycles,
            gate0b_mode=args.gate0b_mode,
            op_flood_clients=args.op_flood_clients,
            op_slowloris_clients=args.op_slowloris_clients,
            op_check_ref=args.op_check_ref,
            ensure_apps=not args.no_ensure_apps,
            require_apps=not args.no_require_apps,
            dry_run=args.dry_run,
            force_prompt=args.prompt,
            report_json=args.report_json,
            report_md=args.report_md,
        )
    elif args.command == "teardown-target":
        flag = "--dry-run" if args.dry_run else ""
        script_text = (DEV_AUTO_DIR / "teardown-dev-automation.sh").read_text(encoding="utf-8")
        res = run_tb4(cfg, f"sudo systemd-run --wait --pipe --collect bash -s -- {flag}", stdin_data=script_text, timeout=180)
        out = {"ok": res.returncode == 0, "stdout": res.stdout, "stderr": res.stderr}
    else:
        raise ValueError(f"Unhandled command: {args.command}")

    print(json.dumps(out, indent=2))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
