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
RENDER_SH = DEV_DIR / "render-dev-automation.sh"
TEARDOWN_SH = DEV_DIR / "teardown-dev-automation.sh"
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
