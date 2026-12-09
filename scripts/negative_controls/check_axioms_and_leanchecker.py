#!/usr/bin/env python3
"""NullG v3.2 Independent Lean 4 Kernel Replay (`leanchecker`) & Axiom Audit.

Runs:
  1. `lake env leanchecker <module>` on every target module (independent Lean 4
     kernel verification of compiled `.olean` files).
  2. Exhaustive `Lean.collectAxioms` + `#print axioms` audit across every
     declaration in every target module, strictly asserting:
       - 0 `sorryAx`
       - 0 `Lean.ofReduceBool`
       - 0 `Lean.trustCompiler`
       - All proof/audit axioms strictly subset of `{propext, Classical.choice, Quot.sound}`
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_MODULES = [
    "Generated.AuthPolicyCore",
    "Generated.BootPolicyCore",
    "Generated.NetPolicyCore",
    "Generated.ShellPolicyCore",
    "Proofs.AuthPolicyProofs",
    "Proofs.BootPolicyProofs",
    "Proofs.NetPolicyProofs",
    "Proofs.ShellPolicyProofs",
    "NullgVerify.PolicyAudit",
]

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
FORBIDDEN_AXIOMS = {"sorryAx", "Lean.ofReduceBool", "Lean.trustCompiler"}

AUDIT_LEAN_TEMPLATE = r"""
import Lean
{imports}

open Lean

def auditModules (targetModules : List Name) : MetaM Unit := do
  let env ← getEnv
  let mut checked : Nat := 0
  let mut failed : Nat := 0
  for modName in targetModules do
    match env.getModuleIdx? modName with
    | none =>
      IO.eprintln s!"AUDIT_ERROR: module '{{modName}}' not found in environment"
      failed := failed + 1
    | some modIdx =>
      let modData := env.header.moduleData[modIdx.toNat]!
      let mut modCount : Nat := 0
      for constName in modData.constNames do
        if constName.isInternal then
          continue
        match env.find? constName with
        | some (.thmInfo _) =>
          let axioms ← collectAxioms constName
          let axList := axioms.toList.map toString
          IO.println s!"AXIOM_RECORD|thm|{{modName}}|{{constName}}|{{String.intercalate "," axList}}"
          checked := checked + 1
          modCount := modCount + 1
        | some (.defnInfo _) =>
          let axioms ← collectAxioms constName
          let axList := axioms.toList.map toString
          IO.println s!"AXIOM_RECORD|def|{{modName}}|{{constName}}|{{String.intercalate "," axList}}"
          checked := checked + 1
          modCount := modCount + 1
        | _ => pure ()
      IO.println s!"MODULE_SUMMARY|{{modName}}|{{modCount}}"
  IO.println s!"TOTAL_CHECKED|{{checked}}|{{failed}}"
  if failed > 0 then
    throwError "one or more target modules could not be loaded"

#eval auditModules [{mod_list}]
"""


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Run lake env leanchecker and exhaustive Lean 4 axiom audit."
    )
    parser.add_argument(
        "--lean-dir",
        type=Path,
        default=repo_root / "lean",
        help="Path to the Lake project directory (default: <repo>/lean)",
    )
    parser.add_argument(
        "--modules",
        nargs="+",
        default=DEFAULT_MODULES,
        help="Lean modules to kernel-check and audit",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip running `lake build <modules>` before leanchecker",
    )
    args = parser.parse_args()

    lean_dir: Path = args.lean_dir.resolve()
    modules: list[str] = args.modules

    if not lean_dir.is_dir():
        print(f"FAIL: Lean directory does not exist: {lean_dir}", file=sys.stderr)
        return 1

    if not args.skip_build:
        print(f"[1/3] Running `lake build {' '.join(modules)}`...")
        proc = run_cmd(["lake", "build", *modules], lean_dir)
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
            print("FAIL: `lake build` failed", file=sys.stderr)
            return proc.returncode
        print("  [PASS] lake build succeeded")
    else:
        print("[1/3] Skipping `lake build` (--skip-build)")

    print("[2/3] Running independent kernel replay (`lake env leanchecker`)...")
    for mod in modules:
        proc = run_cmd(["lake", "env", "leanchecker", mod], lean_dir)
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
            print(f"FAIL: `lake env leanchecker {mod}` exited {proc.returncode}", file=sys.stderr)
            return proc.returncode
        print(f"  [PASS] leanchecker verified {mod}")

    print("[3/3] Running exhaustive axiom audit (0 sorryAx, 0 Lean.ofReduceBool, standard axioms only)...")
    imports = "\n".join(f"import {m}" for m in modules)
    mod_list = ", ".join(f"`{m}" for m in modules)
    audit_src = AUDIT_LEAN_TEMPLATE.format(imports=imports, mod_list=mod_list)

    with tempfile.TemporaryDirectory(prefix="nullg_axiom_audit_") as tmp:
        probe_file = Path(tmp) / "AuditAxioms.lean"
        probe_file.write_text(audit_src, encoding="utf-8", newline="\n")
        proc = run_cmd(["lake", "env", "lean", str(probe_file)], lean_dir)

    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        print("FAIL: Lean axiom audit script failed", file=sys.stderr)
        return proc.returncode

    all_axioms: set[str] = set()
    violations: list[str] = []
    thm_count = 0
    def_count = 0
    module_counts: dict[str, int] = {}

    for line in proc.stdout.splitlines():
        if line.startswith("AXIOM_RECORD|"):
            _, kind, mod, decl, ax_str = line.split("|", 4)
            axioms = [a for a in ax_str.split(",") if a]
            if kind == "thm":
                thm_count += 1
            else:
                def_count += 1
            for ax in axioms:
                all_axioms.add(ax)
                if ax in FORBIDDEN_AXIOMS or ax not in ALLOWED_AXIOMS:
                    violations.append(f"{mod}::{decl} uses disallowed axiom '{ax}'")
        elif line.startswith("MODULE_SUMMARY|"):
            _, mod, cnt = line.split("|", 2)
            module_counts[mod] = int(cnt)

    for mod in modules:
        cnt = module_counts.get(mod, 0)
        print(f"  [INFO] {mod}: audited {cnt} declarations")
        if cnt == 0:
            violations.append(f"{mod}: zero declarations audited (empty/stub module)")

    if violations:
        print("FAIL: axiom audit violations detected:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    sorted_axioms = sorted(all_axioms)
    print(
        f"PASS: leanchecker + axiom audit succeeded across {len(modules)} module(s) "
        f"({thm_count} theorems, {def_count} defs); "
        f"0 sorryAx, 0 Lean.ofReduceBool, axioms = {sorted_axioms}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
