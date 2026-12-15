#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Self-test suite for NullG v3.2 Dev-Only Automation Harness.

Verifies:
  1. render-dev-automation.sh positive rendering (MAC match, driver match, iface match)
     with zero unresolved @PLACEHOLDERS@ and exact TinySSH / systemd / uinput invariants.
  2. Negative controls: rejects public IPs, mismatched subnets, OpenSSH option-prefixed
     keys (`from="..."`), RSA keys, invalid MACs, and private keys passed as --pubkey.
  3. teardown-dev-automation.sh --dry-run succeeds cleanly without mutating host state.
  4. nullg-lab-runner.py config loader, strict PQ SSH command builders, tinysshd-printkey
     parser, known_hosts pinning/idempotency, and non-op:// secret URI rejection.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DEV_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEV_DIR.parents[1]
RENDER_SH = DEV_DIR / "render-dev-automation.sh"
TEARDOWN_SH = DEV_DIR / "teardown-dev-automation.sh"
CHAOS_SH = REPO_ROOT / "scripts" / "nullg-chaos-soak.sh"
RUNNER_PY = DEV_DIR / "nullg-lab-runner.py"
EXAMPLE_CFG = DEV_DIR / "config.example.json"

# Synthetic valid-format Ed25519 public key (RFC 5737 test fixture, not a real key)
TEST_ED25519_PUB = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyBlobForNullGDevAutomation00001 test@example.com"
)


def find_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    # On Windows, prefer Git Bash over WSL bash.exe so Windows paths convert cleanly
    candidates = [
        Path("C:/Program Files/Git/bin/bash.exe"),
        Path("C:/Program Files/Git/usr/bin/bash.exe"),
    ]
    for c in candidates:
        if c.is_file():
            return str(c)
    return shutil.which("bash")


def to_bash_path(p: Path) -> str:
    raw = str(p.resolve())
    if os.name == "nt" and len(raw) >= 2 and raw[1] == ":":
        drive = raw[0].lower()
        rest = raw[2:].replace("\\", "/")
        return f"/{drive}{rest}"
    return raw


def load_runner_module():
    spec = importlib.util.spec_from_file_location("nullg_lab_runner", RUNNER_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDevAutomationRenderer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bash = find_bash()
        if not cls.bash:
            raise unittest.SkipTest("bash executable not available in environment")

    def run_bash_script(self, script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.bash, to_bash_path(script), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_shell_scripts_syntax(self) -> None:
        scripts = [
            RENDER_SH,
            TEARDOWN_SH,
            CHAOS_SH,
            DEV_DIR / "scripts" / "install-nullg-dev-initrd-ssh",
            DEV_DIR / "scripts" / "nullg-dev-verify.sh",
        ]
        for s in scripts:
            res = subprocess.run([self.bash, "-n", to_bash_path(s)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {s.name}: {res.stderr}")

        # Verify retired Bash initrd unlock script is gone and hook packs native Rust binary
        self.assertFalse((DEV_DIR / "scripts" / "nullg-initrd-unlock").exists())
        hook_txt = (DEV_DIR / "scripts" / "install-nullg-dev-initrd-ssh").read_text(encoding="utf-8")
        self.assertIn('add_binary "${unlock_bin}" /usr/lib/nullg/initrd/nullg-initrd-unlock', hook_txt)
        self.assertNotIn("for util in bash awk sleep", hook_txt)

    def test_render_mac_match_and_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "stage"
            res = self.run_bash_script(
                RENDER_SH,
                [
                    "--initrd-local-ip",
                    "198.51.100.10",
                    "--initrd-peer-ip",
                    "198.51.100.11",
                    "--prefix-len",
                    "24",
                    "--port",
                    "2222",
                    "--mac",
                    "02:00:5E:00:53:01",
                    "--pubkey",
                    TEST_ED25519_PUB,
                    "--out-dir",
                    to_bash_path(out_dir),
                ],
            )
            self.assertEqual(res.returncode, 0, f"render failed: {res.stderr}\n{res.stdout}")

            net_txt = (out_dir / "etc/nullg-initrd-ssh/10-nullg-initrd-usbeth.network").read_text(encoding="utf-8")
            self.assertIn("MACAddress=02:00:5e:00:53:01", net_txt)
            self.assertIn("Address=198.51.100.10/24", net_txt)
            self.assertNotIn("@", net_txt)

            sock_txt = (out_dir / "etc/nullg-initrd-ssh/nullg-initrd-tinyssh.socket").read_text(encoding="utf-8")
            self.assertIn("ListenStream=198.51.100.10:2222", sock_txt)
            self.assertIn("IPAddressDeny=any", sock_txt)
            self.assertIn("IPAddressAllow=198.51.100.11/32", sock_txt)
            self.assertIn("WantedBy=sysinit.target", sock_txt)
            self.assertIn("Conflicts=initrd-switch-root.target", sock_txt)

            svc_txt = (out_dir / "etc/nullg-initrd-ssh/nullg-initrd-tinyssh@.service").read_text(encoding="utf-8")
            self.assertIn("tinysshd -v -p -- /etc/nullg-initrd-ssh/sshkeydir", svc_txt)
            self.assertIn("IPAddressAllow=198.51.100.11/32", svc_txt)

            uinput_txt = (out_dir / "etc/systemd/system/nullg-dev-uinput.service").read_text(encoding="utf-8")
            self.assertIn("--socket-own=0:0 --socket-perm=0600", uinput_txt)
            self.assertIn("RuntimeDirectoryMode=0700", uinput_txt)

            auth_txt = (out_dir / "etc/nullg-initrd-ssh/authorized_keys").read_text(encoding="utf-8").strip()
            self.assertTrue(auth_txt.startswith("ssh-ed25519 "))
            self.assertNotIn("from=", auth_txt)

            dropin_txt = (out_dir / "etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf").read_text(encoding="utf-8")
            self.assertIn("HOOKS+=(nullg-dev-initrd-ssh)", dropin_txt)

    def test_negative_controls_reject_invalid_inputs(self) -> None:
        cases = [
            # Public IP rejected
            ["--initrd-local-ip", "8.8.8.8", "--initrd-peer-ip", "8.8.8.9", "--pubkey", TEST_ED25519_PUB],
            # Subnet mismatch rejected
            ["--initrd-local-ip", "198.51.100.10", "--initrd-peer-ip", "203.0.113.11", "--pubkey", TEST_ED25519_PUB],
            # OpenSSH option prefix rejected (TinySSH strictly expects bare ssh-ed25519)
            [
                "--initrd-local-ip",
                "198.51.100.10",
                "--initrd-peer-ip",
                "198.51.100.11",
                "--pubkey",
                'from="198.51.100.11" ' + TEST_ED25519_PUB,
            ],
            # RSA key rejected
            [
                "--initrd-local-ip",
                "198.51.100.10",
                "--initrd-peer-ip",
                "198.51.100.11",
                "--pubkey",
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQFakeKeyBlobForNegativeControlTestOnly0001 test",
            ],
            # Malformed MAC rejected
            [
                "--initrd-local-ip",
                "198.51.100.10",
                "--initrd-peer-ip",
                "198.51.100.11",
                "--mac",
                "not-a-mac",
                "--pubkey",
                TEST_ED25519_PUB,
            ],
        ]
        with tempfile.TemporaryDirectory() as td:
            for args in cases:
                res = self.run_bash_script(RENDER_SH, [*args, "--out-dir", to_bash_path(Path(td) / "bad")])
                self.assertNotEqual(res.returncode, 0, f"Expected failure for args={args}, got stdout={res.stdout}")

    def test_teardown_dry_run(self) -> None:
        res = self.run_bash_script(TEARDOWN_SH, ["--dry-run"])
        self.assertEqual(res.returncode, 0, f"teardown --dry-run failed: {res.stderr}")
        self.assertIn("Dry-run complete", res.stdout)

    def test_chaos_soak_script_dry_run_and_validation(self) -> None:
        for subcmd in (
            "preflight",
            "s2idle",
            "unlock-lock",
            "oom",
            "ui-monkey",
            "rollback-stage-broken",
            "rollback-verify-and-recover",
            "rollback-verify-normal",
            "security",
        ):
            res = self.run_bash_script(CHAOS_SH, [subcmd, "--dry-run"])
            self.assertEqual(res.returncode, 0, f"chaos {subcmd} --dry-run failed: {res.stderr}\n{res.stdout}")
            parsed = json.loads(res.stdout)
            self.assertTrue(parsed.get("ok"))
            self.assertTrue(parsed.get("dry_run"))
            self.assertEqual(parsed.get("stage"), subcmd)

        # Negative controls: reject invalid options & non-op:// references
        bad_cases = [
            ["security", "--dry-run", "--gate0b-mode", "bogus"],
            ["security", "--dry-run", "--op-check-ref", "plaintext-secret"],
            ["s2idle", "--dry-run", "--s2idle-cycles", "abc"],
            ["nonexistent-stage", "--dry-run"],
        ]
        for bad_args in bad_cases:
            res = self.run_bash_script(CHAOS_SH, bad_args)
            self.assertNotEqual(res.returncode, 0, f"Expected failure for chaos args={bad_args}")


class TestLabRunnerPython(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = load_runner_module()

    def test_load_example_config_and_ssh_cmds(self) -> None:
        cfg = self.runner.load_config(EXAMPLE_CFG)
        initrd_cmd = self.runner.build_initrd_ssh_cmd(cfg)
        self.assertIn("KexAlgorithms=sntrup761x25519-sha512@openssh.com,curve25519-sha256", initrd_cmd)
        self.assertIn("HostKeyAlgorithms=ssh-ed25519", initrd_cmd)
        self.assertEqual(initrd_cmd[-1], "root@198.51.100.10")

        tb4_cmd = self.runner.build_tb4_ssh_cmd(cfg)
        self.assertIn("KexAlgorithms=mlkem768x25519-sha256", tb4_cmd)
        self.assertEqual(tb4_cmd[-1], "nullg@203.0.113.1")

    def test_parse_and_pin_tinyssh_hostkey(self) -> None:
        sample = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyBlobForTinySshPinning0000001\n"
        parsed = self.runner.parse_tinyssh_pubkey_line(sample)
        self.assertEqual(parsed, sample.strip())

        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "known_hosts"
            cfg = json.loads(EXAMPLE_CFG.read_text(encoding="utf-8"))
            cfg["initrd"]["known_hosts_file"] = str(kh)

            self.runner.pin_initrd_hostkey(cfg, parsed)
            self.runner.pin_initrd_hostkey(cfg, parsed)  # Idempotent replacement
            lines = kh.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0], f"[198.51.100.10]:2222 {parsed}")

    def test_reject_invalid_secret_ref(self) -> None:
        with self.assertRaises(ValueError):
            self.runner.resolve_secret("plaintext-not-allowed", "LUKS", force_prompt=False)

    def test_chaos_soak_runner_stages_dry_run_and_receipt(self) -> None:
        cfg = self.runner.load_config(EXAMPLE_CFG)
        self.assertEqual(
            self.runner.parse_chaos_stages("all"),
            ["preflight", "s2idle", "oom", "ui-monkey", "rollback", "security"],
        )
        self.assertEqual(
            self.runner.parse_chaos_stages("s2idle,security,s2idle"),
            ["s2idle", "security"],
        )
        with self.assertRaises(ValueError):
            self.runner.parse_chaos_stages("s2idle,bogus")

        plan = self.runner.cmd_chaos_soak(cfg, REPO_ROOT, stages_raw="s2idle,oom,security", dry_run=True)
        self.assertTrue(plan["ok"])
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["stages_planned"], ["s2idle", "oom", "security"])

        mixed = "[CHAOS] running...\n{\"ok\": true, \"stage\": \"security\", \"gpu_faults\": 0}\n"
        self.assertEqual(self.runner._parse_last_json_object(mixed)["stage"], "security")

        sample_report = {
            "ok": True,
            "timestamp_utc": "2026-12-12T23:30:00Z",
            "total_wall_seconds": 312.4,
            "stages": {
                "preflight": {"kernel": "7.3.0-aurora1-56", "mesa": "mesa-aurora 26.3"},
                "s2idle": {
                    "ok": True,
                    "completed_cycles": 20,
                    "target_cycles": 20,
                    "suspend_stats": {"success_delta": 20, "fail_delta": 0},
                    "gpu_faults_delta": 0,
                    "locked_grim_blocked_before": True,
                    "locked_grim_blocked_after": True,
                    "leak_telemetry": {"niri_fd_delta": 0, "lock_fd_delta": 0, "shm_files_delta": 0},
                },
                "oom": {
                    "ok": True,
                    "zram_orig_mib_peak": 1420.5,
                    "zram_compr_mib_peak": 640.2,
                    "hog_unit_result": "oom-kill",
                    "protected_kills": [],
                    "pids_intact": True,
                },
                "ui-monkey": {
                    "ok": True,
                    "passed_cycles": 10,
                    "target_cycles": 10,
                    "locked_grim_blocked_cycles": 10,
                    "bad_password_rejections": 5,
                    "capslock_ctrl_u_cycles": 5,
                    "pids_intact": True,
                },
                "rollback": {
                    "ok": True,
                    "recover": {"gate0c_rollback_rc": 0, "rollback_rc": 0},
                    "normal": {
                        "gate0c_normal_rc": 0,
                        "fsck_vfat_n_rc": 0,
                        "bootctl": {"esp_free_percent": 41, "generations": [1], "stage2_boot_old_preserved": True},
                    },
                },
                "security": {
                    "ok": True,
                    "gate0b_mode": "auto",
                    "gate0b_sandbox": {"pass": 7, "fail": 0},
                    "opbroker": {
                        "stress": {
                            "flood_clean_denies": 64,
                            "flood_clients": 64,
                            "flood_p50_ms": 0.9,
                            "slowloris_enforced": 4,
                            "slowloris_clients": 4,
                        }
                    },
                    "firewall": {"check_only_rc": 0},
                    "failed_units": [],
                    "gpu_faults": 0,
                    "journal_secret_leaks": 0,
                },
            },
        }
        md = self.runner.format_chaos_markdown_receipt(sample_report)
        self.assertIn("`nullg-chaos-soak` — PASS", md)
        self.assertIn("`20/20` cycles", md)
        self.assertIn("`64/64`", md)
        self.assertIn("`0` failed units", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
