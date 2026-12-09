#!/usr/bin/env python3
"""NullG v3.2 Guard-Mutation Negative Control Suite (Anneal-Inspired Anti-Vacuity Gate).

Automatically synthesizes ephemeral, out-of-tree adversarial mutations and verifies
that NullG's verification gates FAIL CLOSED on every seeded attack (catching dead,
bypassed, or vacuous security checks before they can silently rot):

  1. Seeded `sorry` theorem -> rejected by `check_axioms_and_leanchecker.py` (`sorryAx`)
  2. Seeded `native_decide` theorem -> rejected (`Lean.ofReduceBool` / `Lean.trustCompiler`)
  3. Seeded custom `axiom` -> rejected (disallowed axiom)
  4. Seeded `@[implemented_by]` compiler override -> rejected (forbidden override)
  5. Seeded unauthorized statement-origin import -> rejected (statement-origin separation)
  6. Seeded receipt regressions (dropped theorem, dropped `con_ron`, `linux_bwrap`->`none`,
     missing `nanoda_bin` exclusion) -> rejected by `--diff-receipt --no-regressions`
  7. Seeded `spec-pins.sha256` byte tamper -> rejected by `spec_pins.py --verify`
  8. Seeded `nullg-verify` config tampers (`NOPASSWD` sudoers & `xwayland-satellite { on }`)
     -> rejected by `lake exe nullg-verify` (when binary is built)
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from check_axioms_and_leanchecker import (
    RECEIPT_SCHEMA_VERSION,
    resolve_lean_toolchain_env,
    tool_binary,
)


def run_checked(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def compile_ephemeral_lean(
    lean_bin: str,
    base_env: dict[str, str],
    tmp_dir: Path,
    mod_name: str,
    source: str,
) -> None:
    lean_file = tmp_dir / f"{mod_name}.lean"
    olean_file = tmp_dir / f"{mod_name}.olean"
    lean_file.write_text(source, encoding="utf-8", newline="\n")
    env = base_env.copy()
    existing = env.get("LEAN_PATH", "")
    env["LEAN_PATH"] = os.pathsep.join([str(tmp_dir)] + ([existing] if existing else []))
    proc = run_checked([lean_bin, "-o", str(olean_file), str(lean_file)], tmp_dir, env=env)
    if proc.returncode != 0:
        raise RuntimeError(
            f"failed to compile ephemeral fixture {mod_name}.lean:\n{proc.stdout}\n{proc.stderr}"
        )


def make_clean_receipt() -> dict:
    return {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "tool": "nullg-check-axioms-and-leanchecker",
        "timestamp_utc": "2026-12-09T00:00:00Z",
        "host": {"os": "linux", "machine": "x86_64"},
        "toolchain": {
            "lean_toolchain": "leanprover/lean4:v4.36.0",
            "sources_lock_sha256": "0" * 64,
            "spec_pins_sha256": "1" * 64,
        },
        "sandbox": {
            "requested": "bwrap",
            "backend": "linux_bwrap",
            "tainted": False,
            "taint_reasons": [],
        },
        "checkers": {
            "leanchecker": {"status": "pass", "modules": 11, "elapsed_s": 10.0},
            "leanchecker_paranoid": {"status": "pass", "modules": 11, "elapsed_s": 12.0},
            "con_ron": {"status": "pass", "mode": "verified", "modules": 6, "accepted_decls": 12000, "elapsed_s": 8.0},
            "con_leche": {"status": "pass", "mode": "verified", "modules": 6, "accepted_decls": 12000, "elapsed_s": 8.0},
            "excluded": [{"name": "nanoda_bin", "reason": "CNL-20261209-893E"}],
        },
        "audit": {
            "modules": ["Generated.AuthPolicyCore", "Proofs.AuthPolicyProofs"],
            "theorems": 200,
            "defs": 300,
            "total_declarations": 500,
            "per_module": {
                "Generated.AuthPolicyCore": {"total": 200, "theorems": 60, "defs": 140, "generated_bound_theorems": 60},
                "Proofs.AuthPolicyProofs": {"total": 300, "theorems": 140, "defs": 160, "generated_bound_theorems": 140},
            },
            "axioms_observed": ["Classical.choice", "Quot.sound", "propext"],
            "forbidden_axioms_count": 0,
            "compiler_overrides_count": 0,
            "statement_origin": {
                "status": "pass",
                "violations": [],
                "generated_bound_theorems": {"Proofs.AuthPolicyProofs": 140},
                "observed_origin_modules": {"Proofs.AuthPolicyProofs": ["Generated.AuthPolicyCore", "Init.Prelude"]},
            },
        },
        "status": "verified",
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Run NullG guard-mutation negative controls against Lean, receipt, spec-pin, and nullg-verify gates."
    )
    parser.add_argument(
        "--lean-dir",
        type=Path,
        default=repo_root / "lean",
        help="Path to the Lake project directory (default: <repo>/lean)",
    )
    parser.add_argument(
        "--sandbox",
        choices=("auto", "bwrap", "none"),
        default="auto",
        help="ExecSeal sandbox mode passed to check_axioms_and_leanchecker.py",
    )
    parser.add_argument(
        "--require-sandbox",
        action="store_true",
        help="Require Linux bwrap ExecSeal inside Lean guard-mutation probes",
    )
    args = parser.parse_args()

    lean_dir = args.lean_dir.resolve()
    audit_script = Path(__file__).resolve().parent / "check_axioms_and_leanchecker.py"
    spec_pins_script = Path(__file__).resolve().parent / "spec_pins.py"

    lean_sysroot, lean_env = resolve_lean_toolchain_env(lean_dir)
    lean_bin = tool_binary(lean_sysroot, "lean")

    passed = 0
    failed = 0

    def assert_killed(name: str, proc: subprocess.CompletedProcess[str], needle: str) -> None:
        nonlocal passed, failed
        combined = f"{proc.stdout}\n{proc.stderr}"
        if proc.returncode != 0 and needle in combined:
            print(f"  [PASS] {name} -> killed (rc={proc.returncode}, matched '{needle}')")
            passed += 1
        else:
            print(
                f"  [FAIL] {name} -> NOT killed as expected (rc={proc.returncode}, needle={needle!r})\n"
                f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}",
                file=sys.stderr,
            )
            failed += 1

    def run_audit_probe(tmp_dir: Path, mod: str) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(audit_script),
            "--lean-dir",
            str(lean_dir),
            "--skip-build",
            "--no-paranoid",
            "--sandbox",
            args.sandbox,
            "--extra-lean-path",
            str(tmp_dir),
            "--modules",
            mod,
        ]
        if args.require_sandbox:
            cmd.append("--require-sandbox")
        return run_checked(cmd, repo_root)

    print("[Guard-Mutation Suite] Running 8 adversarial mutation probes...")

    with tempfile.TemporaryDirectory(prefix="nullg_guard_mut_") as tmp:
        tmp_dir = Path(tmp).resolve()

        # 1. Seeded `sorry`
        compile_ephemeral_lean(
            lean_bin,
            lean_env,
            tmp_dir,
            "MutSorry",
            "theorem seeded_sorry : 1 = 2 := by sorry\n",
        )
        assert_killed("1. seeded `sorry` theorem", run_audit_probe(tmp_dir, "MutSorry"), "sorryAx")

        # 2. Seeded `native_decide`
        compile_ephemeral_lean(
            lean_bin,
            lean_env,
            tmp_dir,
            "MutNativeDecide",
            "theorem seeded_native : 1 + 1 = 2 := by native_decide\n",
        )
        assert_killed(
            "2. seeded `native_decide` (disallowed native axiom)",
            run_audit_probe(tmp_dir, "MutNativeDecide"),
            "native_decide",
        )

        # 3. Seeded custom `axiom`
        compile_ephemeral_lean(
            lean_bin,
            lean_env,
            tmp_dir,
            "MutCustomAxiom",
            "axiom seeded_fake_axiom : False\ntheorem seeded_uses_axiom : False := seeded_fake_axiom\n",
        )
        assert_killed(
            "3. seeded custom `axiom`",
            run_audit_probe(tmp_dir, "MutCustomAxiom"),
            "seeded_fake_axiom",
        )

        # 4. Seeded `@[implemented_by]` override
        compile_ephemeral_lean(
            lean_bin,
            lean_env,
            tmp_dir,
            "MutImplBy",
            "def seeded_impl : Nat := 1\n@[implemented_by seeded_impl] def seeded_spec : Nat := 0\n",
        )
        assert_killed(
            "4. seeded `@[implemented_by]` compiler override",
            run_audit_probe(tmp_dir, "MutImplBy"),
            "implemented_by",
        )

        # 5. Seeded unauthorized statement-origin helper import
        compile_ephemeral_lean(
            lean_bin,
            lean_env,
            tmp_dir,
            "UntrustedHelper",
            "def untrustedPred : Prop := True\n",
        )
        compile_ephemeral_lean(
            lean_bin,
            lean_env,
            tmp_dir,
            "MutOriginLeak",
            "import UntrustedHelper\ntheorem seeded_origin_leak : untrustedPred := trivial\n",
        )
        assert_killed(
            "5. seeded unauthorized statement-origin module",
            run_audit_probe(tmp_dir, "MutOriginLeak"),
            "disallowed origin module 'UntrustedHelper'",
        )

        # 6. Receipt diff regression tests (clean parity + 4 seeded downgrades)
        base_r = make_clean_receipt()
        base_file = tmp_dir / "base.json"
        base_file.write_text(json.dumps(base_r), encoding="utf-8")

        ok_proc = run_checked(
            [
                sys.executable,
                str(audit_script),
                "--diff-receipt",
                str(base_file),
                str(base_file),
                "--no-regressions",
            ],
            repo_root,
        )
        if ok_proc.returncode == 0:
            print("  [PASS] 6a. clean receipt diff parity -> PASS (rc=0)")
            passed += 1
        else:
            print(f"  [FAIL] 6a. clean receipt parity failed: {ok_proc.stderr}", file=sys.stderr)
            failed += 1

        receipt_mutations = [
            ("6b. receipt dropped theorem count", lambda r: r["audit"].__setitem__("theorems", 199), "theorem count regressed"),
            ("6c. receipt disabled con_ron", lambda r: r["checkers"]["con_ron"].__setitem__("status", "skipped"), "checker 'con_ron' regressed"),
            ("6d. receipt sandbox downgrade", lambda r: r["sandbox"].__setitem__("backend", "none"), "sandbox backend regressed"),
            ("6e. receipt removed nanoda_bin exclusion", lambda r: r["checkers"].__setitem__("excluded", []), "nanoda_bin exclusion"),
        ]
        for label, mutator, needle in receipt_mutations:
            mut = copy.deepcopy(base_r)
            mutator(mut)
            mut_file = tmp_dir / f"{label[:2]}.json"
            mut_file.write_text(json.dumps(mut), encoding="utf-8")
            proc = run_checked(
                [
                    sys.executable,
                    str(audit_script),
                    "--diff-receipt",
                    str(base_file),
                    str(mut_file),
                    "--no-regressions",
                ],
                repo_root,
            )
            assert_killed(label, proc, needle)

        # 7. Seeded `spec-pins.sha256` tamper
        pins_orig = (repo_root / "spec-pins.sha256").read_text(encoding="utf-8")
        lines = pins_orig.splitlines()
        for i, line in enumerate(lines):
            if line and not line.startswith("#"):
                flipped = ("0" if line[0] != "0" else "1") + line[1:]
                lines[i] = flipped
                break
        bad_pins = tmp_dir / "bad-spec-pins.sha256"
        bad_pins.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        pins_proc = run_checked(
            [sys.executable, str(spec_pins_script), "--verify", "--pins", str(bad_pins)],
            repo_root,
        )
        assert_killed("7. seeded `spec-pins.sha256` digest tamper", pins_proc, "SHA-256 mismatch")

        # 8. Seeded `nullg-verify` config tampers (sudoers NOPASSWD + niri xwayland on)
        nv_ext = ".exe" if os.name == "nt" else ""
        nv_bin = lean_dir / ".lake" / "build" / "bin" / f"nullg-verify{nv_ext}"
        if nv_bin.is_file():
            bad_sudo = tmp_dir / "bad-sudoers"
            bad_sudo.write_text("%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n", encoding="utf-8")
            assert_killed(
                "8a. seeded `NOPASSWD` sudoers tamper",
                run_checked([str(nv_bin), "--check-sudoers", str(bad_sudo)], lean_dir),
                "FAIL",
            )
            bad_niri = tmp_dir / "bad-niri.kdl"
            bad_niri.write_text("xwayland-satellite { on }\n", encoding="utf-8")
            assert_killed(
                "8b. seeded `xwayland-satellite { on }` tamper",
                run_checked([str(nv_bin), "--check-niri-config", str(bad_niri)], lean_dir),
                "FAIL",
            )
        else:
            print(f"  [INFO] skipping nullg-verify binary tamper probes ({nv_bin} not built)")

    if failed > 0:
        print(f"FAIL: guard-mutation suite had {failed} failure(s) ({passed} passed)", file=sys.stderr)
        return 1

    print(f"PASS: all {passed}/{passed} guard-mutation negative controls killed seeded attacks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
