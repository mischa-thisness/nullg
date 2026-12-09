#!/usr/bin/env python3
"""NullG v3.2 Independent Multi-Kernel Lean 4 Verification, ExecSeal & Receipt Gate.

Implements CNL-20261209-893E (NC-2) plus Anneal-inspired TCB-hardening controls:
  1. Optional ExecSeal Linux `bwrap` containment (`--unshare-net`, read-only repo &
     Lean sysroot mounts, isolated per-step scratch tmpdir) for Lean build, kernel
     replay, and audit elaboration (`--sandbox auto|bwrap|none`, `--require-sandbox`).
  2. Independent Lean kernel replay:
       - `lake env leanchecker` across all target modules
       - `lake env leanchecker-paranoid` across all target modules (`--paranoid`, default ON)
  3. Exhaustive Lean environment audit across every declaration in every target module:
       - 0 `sorryAx`, 0 `Lean.ofReduceBool`, 0 `Lean.trustCompiler`
       - Axioms strictly subset of `{propext, Classical.choice, Quot.sound}`
       - 0 user `@[implemented_by]`, `@[extern]`, `@[csimp]` compiler overrides
         (exempting only Lean's built-in inductive `<T>.ctorIdx -> <T>.ctorIdx._impl`)
       - Statement-origin separation: every theorem statement constant must originate
         from an explicitly allowed module (`Init.*`, `Std.*`, `Aeneas.*` where allowed,
         matching `Generated.*` core, or the module itself), and every `Proofs.*` module
         must bind theorems directly to its `Generated.*` Rust extraction.
  4. Multi-kernel independent NDJSON replay (`--multi-kernel`):
       - Declaration-targeted `lake env leanexport <mod> -- <theorems...>`
       - Verified replay through BOTH bundled `con-ron --verified` (Rust) AND
         `con-leche --verified` (independent Lean-verified kernel).
       - Explicitly excludes `nanoda_bin` per CNL-20261209-893E (upstream #94-#96).
  5. Canonical Receipt Schema v1 (`--receipt-out`) + offline regression gate
     (`--diff-receipt BASE HEAD --no-regressions`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_MODULES = [
    "Generated.AuthPolicyCore",
    "Generated.BootPolicyCore",
    "Generated.NetPolicyCore",
    "Generated.ShellPolicyCore",
    "Generated.WmPolicyCore",
    "Proofs.AuthPolicyProofs",
    "Proofs.BootPolicyProofs",
    "Proofs.NetPolicyProofs",
    "Proofs.ShellPolicyProofs",
    "Proofs.WmPolicyProofs",
    "NullgVerify.PolicyAudit",
]

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
FORBIDDEN_AXIOMS = {"sorryAx", "Lean.ofReduceBool", "Lean.trustCompiler"}

EXCLUDED_CHECKERS = [
    {
        "name": "nanoda_bin",
        "reason": "Excluded per CNL-20261209-893E (upstream soundness/axiom-spoofing issues #94-#96)",
    }
]

RECEIPT_SCHEMA_VERSION = 1

# Exact output line from `con-ron` / `con-leche`:
#   con-ron: accepted 2272 declarations (--verified)
ACCEPTED_DECLS_RE = re.compile(r"accepted\s+(\d+)\s+declarations\s+\(--verified\)")

AUDIT_LEAN_TEMPLATE = r"""
import Lean
{imports}

open Lean

private def isBuiltinCtorIdxImpl (env : Environment) (c : Name) (target : Name) : Bool :=
  match c with
  | .str pref "ctorIdx" =>
    let isInd := match env.find? pref with
      | some (.inductInfo _) => true
      | _ => false
    isInd && target == Name.str c "_impl"
  | _ => false

def auditModules (targetModules : List Name) : MetaM Unit := do
  let env ← getEnv
  let csimpMap := (Compiler.CSimp.ext.getState env).map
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
        match Compiler.getImplementedBy? env constName with
        | some target =>
          if !isBuiltinCtorIdxImpl env constName target then
            IO.println s!"OVERRIDE_RECORD|implemented_by|{{modName}}|{{constName}}|{{target}}"
        | none => pure ()
        if isExtern env constName then
          IO.println s!"OVERRIDE_RECORD|extern|{{modName}}|{{constName}}|extern"
        if csimpMap.contains constName then
          IO.println s!"OVERRIDE_RECORD|csimp|{{modName}}|{{constName}}|csimp"
        match env.find? constName with
        | some (.thmInfo ci) =>
          let axioms ← collectAxioms constName
          let axList := axioms.toList.map toString
          IO.println s!"AXIOM_RECORD|thm|{{modName}}|{{constName}}|{{String.intercalate "," axList}}"
          let mut originMods : Std.HashSet String := {{}}
          for u in ci.type.getUsedConstants do
            match env.getModuleIdxFor? u with
            | some uIdx =>
              let um := env.header.moduleNames[uIdx.toNat]!
              originMods := originMods.insert um.toString
            | none =>
              originMods := originMods.insert modName.toString
          let originsStr := String.intercalate "," (originMods.toList.mergeSort (· < ·))
          IO.println s!"ORIGIN_RECORD|{{modName}}|{{constName}}|{{originsStr}}"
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


def sha256_file_if_exists(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def detect_elan_root() -> Path | None:
    env_home = os.environ.get("ELAN_HOME")
    if env_home and Path(env_home).is_dir():
        return Path(env_home).resolve()
    default = Path.home() / ".elan"
    if default.is_dir():
        return default.resolve()
    return None


def resolve_lean_toolchain_env(lean_dir: Path) -> tuple[Path, dict[str, str]]:
    """Resolve Lean sysroot and `LEAN_PATH` / `LEAN_SRC_PATH` once via `lake env`.

    Invoking `<sysroot>/bin/{lean,leanchecker,leanchecker-paranoid,leanexport,con-ron,con-leche}`
    directly avoids `lake` touching `.lake/` during strictly read-only ExecSeal replay.
    """
    probe = (
        "import json, os, subprocess, sys; "
        "pref = subprocess.check_output(['lean', '--print-prefix'], text=True).strip(); "
        "print(json.dumps({'prefix': pref, "
        "'LEAN_PATH': os.environ.get('LEAN_PATH', ''), "
        "'LEAN_SRC_PATH': os.environ.get('LEAN_SRC_PATH', ''), "
        "'PATH': os.environ.get('PATH', '')}))"
    )
    proc = subprocess.run(
        ["lake", "env", sys.executable, "-c", probe],
        cwd=str(lean_dir),
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"failed to resolve Lean environment via `lake env`: "
            f"{(proc.stderr or proc.stdout).strip()}"
        )
    # Parse last JSON line in case Lake printed info lines before stdout.
    json_line = ""
    for line in reversed(proc.stdout.splitlines()):
        line_s = line.strip()
        if line_s.startswith("{") and line_s.endswith("}"):
            json_line = line_s
            break
    if not json_line:
        raise RuntimeError(f"unexpected `lake env` probe output: {proc.stdout!r}")
    data = json.loads(json_line)
    sysroot = Path(data["prefix"]).resolve()
    env = os.environ.copy()
    if data.get("LEAN_PATH"):
        env["LEAN_PATH"] = data["LEAN_PATH"]
    if data.get("LEAN_SRC_PATH"):
        env["LEAN_SRC_PATH"] = data["LEAN_SRC_PATH"]
    if data.get("PATH"):
        env["PATH"] = data["PATH"]
    return sysroot, env


def tool_binary(sysroot: Path, name: str) -> str:
    ext = ".exe" if os.name == "nt" else ""
    cand = sysroot / "bin" / f"{name}{ext}"
    if cand.is_file():
        return str(cand)
    alt = sysroot / "bin" / name
    if alt.is_file():
        return str(alt)
    raise FileNotFoundError(f"required Lean toolchain binary `{name}` not found under {sysroot / 'bin'}")


def build_bwrap_cmd(
    cmd: list[str],
    cwd: Path,
    repo_root: Path,
    ro_binds: list[Path],
    rw_binds: list[Path],
) -> list[str]:
    """Wrap `cmd` in a networkless, read-only-root ExecSeal `bwrap` sandbox."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise RuntimeError("`bwrap` binary not found in PATH")

    args: list[str] = [
        bwrap,
        "--unshare-user",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--setenv",
        "TMPDIR",
        "/tmp",
    ]

    # Mirror top-level system directories/symlinks read-only.
    for sys_entry in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"):
        p = Path(sys_entry)
        if os.path.islink(sys_entry):
            args.extend(["--symlink", os.readlink(sys_entry), sys_entry])
        elif p.exists():
            args.extend(["--ro-bind", sys_entry, sys_entry])

    # Bind toolchain & repository roots read-only first, then mount explicit rw slices.
    seen_ro: set[str] = set()
    for p in ro_binds:
        rp = str(p.resolve())
        if rp not in seen_ro and p.exists():
            seen_ro.add(rp)
            args.extend(["--ro-bind", rp, rp])

    repo_str = str(repo_root.resolve())
    if repo_str not in seen_ro and repo_root.exists():
        seen_ro.add(repo_str)
        args.extend(["--ro-bind", repo_str, repo_str])

    seen_rw: set[str] = set()
    for p in rw_binds:
        rp = str(p.resolve())
        if rp not in seen_rw and p.exists():
            seen_rw.add(rp)
            args.extend(["--bind", rp, rp])

    args.extend(["--chdir", str(cwd.resolve()), "--"])
    args.extend(cmd)
    return args


def probe_bwrap_execseal(repo_root: Path, ro_binds: list[Path]) -> tuple[bool, str]:
    """Live-probe whether Linux `bwrap` ExecSeal can execute on this host."""
    if not is_linux():
        return False, f"non-Linux host ({sys.platform})"
    if not shutil.which("bwrap"):
        return False, "`bwrap` not installed"
    true_bin = shutil.which("true") or "/usr/bin/true"
    try:
        wrapped = build_bwrap_cmd([true_bin], repo_root, repo_root, ro_binds, [])
        proc = subprocess.run(
            wrapped,
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if proc.returncode == 0:
            return True, "ok"
        detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        return False, f"bwrap probe failed: {detail}"
    except Exception as exc:  # noqa: BLE001
        return False, f"bwrap probe error: {exc}"


def resolve_sandbox_mode(
    requested: str,
    require_sandbox: bool,
    repo_root: Path,
    ro_binds: list[Path],
) -> tuple[str, list[str], str]:
    """Return `(active_backend, taint_reasons, detail_msg)` or raise RuntimeError."""
    if requested == "none":
        if require_sandbox:
            raise RuntimeError("--require-sandbox conflicts with --sandbox none")
        return "none", ["unsandboxed_elaboration"], "disabled by --sandbox none"

    ok, detail = probe_bwrap_execseal(repo_root, ro_binds)
    if ok:
        return "linux_bwrap", [], "ExecSeal linux_bwrap (--unshare-user --unshare-net, RO repo/sysroot)"

    if requested == "bwrap" or require_sandbox:
        raise RuntimeError(f"ExecSeal sandbox required but unavailable: {detail}")

    return "none", ["unsandboxed_elaboration"], f"fallback to unsandboxed ({detail})"


def run_cmd(
    cmd: list[str],
    cwd: Path,
    *,
    env: dict[str, str] | None = None,
    sandbox_backend: str = "none",
    repo_root: Path | None = None,
    ro_binds: list[Path] | None = None,
    rw_binds: list[Path] | None = None,
    stdout_path: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    actual_cmd = cmd
    if sandbox_backend == "linux_bwrap":
        assert repo_root is not None
        actual_cmd = build_bwrap_cmd(
            cmd,
            cwd,
            repo_root,
            ro_binds or [],
            rw_binds or [],
        )

    if stdout_path is not None:
        with stdout_path.open("wb") as out_f:
            proc_bin = subprocess.run(
                actual_cmd,
                cwd=str(cwd),
                env=env,
                stdout=out_f,
                stderr=subprocess.PIPE,
            )
        return subprocess.CompletedProcess(
            args=actual_cmd,
            returncode=proc_bin.returncode,
            stdout="",
            stderr=proc_bin.stderr.decode("utf-8", errors="replace"),
        )

    return subprocess.run(
        actual_cmd,
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def expected_generated_core_for_proof(proof_mod: str) -> str | None:
    """Map `Proofs.<Name>PolicyProofs` -> `Generated.<Name>PolicyCore`."""
    if proof_mod.startswith("Proofs.") and proof_mod.endswith("PolicyProofs"):
        stem = proof_mod[len("Proofs.") : -len("PolicyProofs")]
        if stem:
            return f"Generated.{stem}PolicyCore"
    return None


def is_allowed_statement_origin(
    target_mod: str,
    origin_mod: str,
    extra_origins: set[str],
) -> bool:
    """Enforce Anneal-inspired statement-origin separation for theorem types."""
    if origin_mod == target_mod or origin_mod in extra_origins:
        return True
    if origin_mod == "Init" or origin_mod.startswith("Init."):
        return True
    if origin_mod == "Std" or origin_mod.startswith("Std."):
        return True

    if target_mod == "NullgVerify.PolicyAudit":
        # Frozen static gatekeeper must remain strictly zero-Aeneas, zero-Mathlib.
        return False

    if target_mod.startswith("Generated."):
        return origin_mod == "Aeneas" or origin_mod.startswith("Aeneas.")

    if target_mod.startswith("Proofs."):
        if origin_mod == "Aeneas" or origin_mod.startswith("Aeneas."):
            return True
        expected_core = expected_generated_core_for_proof(target_mod)
        if expected_core is not None:
            return origin_mod == expected_core
        return origin_mod.startswith("Generated.")

    # Custom/external module under test: allow only Lean foundation, Aeneas, or Generated.
    return origin_mod == "Aeneas" or origin_mod.startswith("Aeneas.") or origin_mod.startswith("Generated.")


def select_multi_kernel_modules(modules: list[str]) -> list[str]:
    """Select top-level proof/audit modules for declaration-targeted NDJSON export.

    Exporting all theorems in `Proofs.*` and `NullgVerify.PolicyAudit` transitively
    exports and replays every `Generated.*` Rust function and definition those
    theorems depend on, while avoiding multi-hundred-MB unused boilerplate exports.
    If only `Generated.*` or custom modules are passed, export all of them.
    """
    top = [m for m in modules if m.startswith("Proofs.") or m.startswith("NullgVerify.")]
    return top if top else list(modules)


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp_path, path)


def diff_receipts(base_path: Path, head_path: Path, no_regressions: bool) -> int:
    """Compare two Verification Receipt Schema v1 JSON files offline."""
    try:
        base = json.loads(base_path.read_text(encoding="utf-8"))
        head = json.loads(head_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: could not parse receipt JSON: {exc}", file=sys.stderr)
        return 2

    regressions: list[str] = []

    for label, doc in (("base", base), ("head", head)):
        if doc.get("schema_version") != RECEIPT_SCHEMA_VERSION:
            regressions.append(f"{label}: unsupported schema_version {doc.get('schema_version')!r}")

    if head.get("status") == "failed":
        regressions.append("head receipt has status='failed'")

    head_audit = head.get("audit", {})
    base_audit = base.get("audit", {})

    if head_audit.get("forbidden_axioms_count", 1) != 0:
        regressions.append(f"head has forbidden_axioms_count={head_audit.get('forbidden_axioms_count')}")
    if head_audit.get("compiler_overrides_count", 1) != 0:
        regressions.append(f"head has compiler_overrides_count={head_audit.get('compiler_overrides_count')}")
    if head_audit.get("statement_origin", {}).get("status") != "pass":
        regressions.append("head statement_origin audit is not 'pass'")

    head_axioms = set(head_audit.get("axioms_observed", []))
    disallowed = head_axioms - ALLOWED_AXIOMS
    if disallowed:
        regressions.append(f"head observed disallowed axioms: {sorted(disallowed)}")

    base_mods = set(base_audit.get("modules", []))
    head_mods = set(head_audit.get("modules", []))
    dropped_mods = sorted(base_mods - head_mods)
    if dropped_mods:
        regressions.append(f"head dropped verified modules: {dropped_mods}")

    base_thms = int(base_audit.get("theorems", 0))
    head_thms = int(head_audit.get("theorems", 0))
    if head_thms < base_thms:
        regressions.append(f"theorem count regressed: {base_thms} -> {head_thms}")

    base_per_mod = base_audit.get("per_module", {})
    head_per_mod = head_audit.get("per_module", {})
    for mod, binfo in base_per_mod.items():
        if mod in head_per_mod:
            bt = int(binfo.get("theorems", 0))
            ht = int(head_per_mod[mod].get("theorems", 0))
            if ht < bt:
                regressions.append(f"module {mod} theorem count regressed: {bt} -> {ht}")

    base_chk = base.get("checkers", {})
    head_chk = head.get("checkers", {})
    for chk_name in ("leanchecker", "leanchecker_paranoid", "con_ron", "con_leche"):
        if base_chk.get(chk_name, {}).get("status") == "pass":
            if head_chk.get(chk_name, {}).get("status") != "pass":
                regressions.append(
                    f"checker '{chk_name}' regressed from 'pass' to {head_chk.get(chk_name, {}).get('status')!r}"
                )

    excluded_names = {e.get("name") for e in head_chk.get("excluded", [])}
    if "nanoda_bin" not in excluded_names:
        regressions.append("head receipt does not record mandatory nanoda_bin exclusion")

    base_sb = base.get("sandbox", {})
    head_sb = head.get("sandbox", {})
    if base_sb.get("backend") == "linux_bwrap" and head_sb.get("backend") != "linux_bwrap":
        regressions.append(
            f"sandbox backend regressed: {base_sb.get('backend')!r} -> {head_sb.get('backend')!r}"
        )
    new_taints = sorted(set(head_sb.get("taint_reasons", [])) - set(base_sb.get("taint_reasons", [])))
    if new_taints:
        regressions.append(f"head introduced new taint_reasons: {new_taints}")

    print(
        f"RECEIPT DIFF: base({base_thms} thms, {len(base_mods)} mods, sb={base_sb.get('backend')}) "
        f"-> head({head_thms} thms, {len(head_mods)} mods, sb={head_sb.get('backend')})"
    )
    if regressions:
        for r in regressions:
            print(f"  [REGRESSION] {r}", file=sys.stderr)
        return 1 if no_regressions else 0

    print("PASS: receipt diff verified with zero regressions")
    return 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Run NullG multi-kernel Lean 4 replay, ExecSeal containment, axiom/origin audit, and receipt emission."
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
        help="Skip running `lake build <modules>` before kernel replay",
    )
    parser.add_argument(
        "--paranoid",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Run bundled `leanchecker-paranoid` in addition to `leanchecker` (default: enabled)",
    )
    parser.add_argument(
        "--multi-kernel",
        action="store_true",
        help="Export theorem closures via `leanexport` and replay through BOTH `con-ron --verified` (Rust) and `con-leche --verified` (excludes `nanoda_bin`)",
    )
    parser.add_argument(
        "--multi-kernel-jobs",
        type=int,
        default=2,
        help="Worker count passed to `con-ron --jobs` / `con-leche --jobs` (default: 2)",
    )
    parser.add_argument(
        "--sandbox",
        choices=("auto", "bwrap", "none"),
        default="auto",
        help="ExecSeal containment mode for Lean execution (default: auto = linux_bwrap on Linux, none elsewhere)",
    )
    parser.add_argument(
        "--require-sandbox",
        action="store_true",
        help="Fail closed (exit 2) if ExecSeal `linux_bwrap` containment cannot be engaged",
    )
    parser.add_argument(
        "--allow-extra-origin",
        action="append",
        default=[],
        help="Additional trusted module name allowed in theorem statements (repeatable)",
    )
    parser.add_argument(
        "--extra-lean-path",
        action="append",
        type=Path,
        default=[],
        help="Additional directory prepended to LEAN_PATH (used by ephemeral guard-mutation tests)",
    )
    parser.add_argument(
        "--receipt-out",
        type=Path,
        default=None,
        help="Write canonical Verification Receipt Schema v1 JSON atomically to this path",
    )
    parser.add_argument(
        "--diff-receipt",
        nargs=2,
        metavar=("BASE", "HEAD"),
        type=Path,
        default=None,
        help="Compare two Verification Receipt JSON files offline and exit",
    )
    parser.add_argument(
        "--no-regressions",
        action="store_true",
        help="Exit non-zero if `--diff-receipt` detects any assurance regression",
    )
    args = parser.parse_args()

    if args.diff_receipt is not None:
        return diff_receipts(args.diff_receipt[0], args.diff_receipt[1], args.no_regressions)

    lean_dir: Path = args.lean_dir.resolve()
    modules: list[str] = args.modules
    extra_origins: set[str] = set(args.allow_extra_origin)

    if not lean_dir.is_dir():
        print(f"FAIL: Lean directory does not exist: {lean_dir}", file=sys.stderr)
        return 1
    if args.multi_kernel_jobs < 1:
        print("FAIL: --multi-kernel-jobs must be >= 1", file=sys.stderr)
        return 2

    # Resolve Lean sysroot + LEAN_PATH once before entering read-only ExecSeal stages.
    # If building first, resolve after `lake build` as well so newly generated paths exist.
    ro_binds: list[Path] = []
    elan_root = detect_elan_root()
    if elan_root is not None:
        ro_binds.append(elan_root)
    if lean_dir != repo_root and repo_root not in lean_dir.parents:
        ro_binds.append(lean_dir)

    try:
        lean_sysroot, lean_env = resolve_lean_toolchain_env(lean_dir)
    except RuntimeError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if elan_root is None or elan_root not in lean_sysroot.parents:
        ro_binds.append(lean_sysroot)
    if args.extra_lean_path:
        extra_dirs = [str(p.resolve()) for p in args.extra_lean_path]
        for p in args.extra_lean_path:
            ro_binds.append(p.resolve())
        existing_lp = lean_env.get("LEAN_PATH", "")
        lean_env["LEAN_PATH"] = os.pathsep.join(extra_dirs + ([existing_lp] if existing_lp else []))

    try:
        sandbox_backend, taint_reasons, sandbox_detail = resolve_sandbox_mode(
            args.sandbox,
            args.require_sandbox,
            repo_root,
            ro_binds,
        )
    except RuntimeError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    print(f"[ExecSeal] sandbox={sandbox_backend} ({sandbox_detail})")
    if taint_reasons:
        print(f"  [TAINT] receipt taint_reasons={taint_reasons}")

    lean_toolchain_path = lean_dir / "lean-toolchain"
    lean_toolchain = (
        lean_toolchain_path.read_text(encoding="utf-8").strip()
        if lean_toolchain_path.is_file()
        else "unknown"
    )

    receipt: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "tool": "nullg-check-axioms-and-leanchecker",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "os": sys.platform,
            "machine": platform.machine().lower(),
        },
        "toolchain": {
            "lean_toolchain": lean_toolchain,
            "sources_lock_sha256": sha256_file_if_exists(repo_root / "sources.lock.json"),
            "spec_pins_sha256": sha256_file_if_exists(repo_root / "spec-pins.sha256"),
        },
        "sandbox": {
            "requested": args.sandbox,
            "backend": sandbox_backend,
            "tainted": bool(taint_reasons),
            "taint_reasons": sorted(taint_reasons),
        },
        "checkers": {
            "leanchecker": {"status": "pending", "modules": 0, "elapsed_s": 0.0},
            "leanchecker_paranoid": {
                "status": "pending" if args.paranoid else "skipped",
                "modules": 0,
                "elapsed_s": 0.0,
            },
            "con_ron": {
                "status": "pending" if args.multi_kernel else "skipped",
                "mode": "verified",
                "modules": 0,
                "accepted_decls": 0,
                "elapsed_s": 0.0,
            },
            "con_leche": {
                "status": "pending" if args.multi_kernel else "skipped",
                "mode": "verified",
                "modules": 0,
                "accepted_decls": 0,
                "elapsed_s": 0.0,
            },
            "excluded": EXCLUDED_CHECKERS,
        },
        "audit": {
            "modules": modules,
            "theorems": 0,
            "defs": 0,
            "total_declarations": 0,
            "per_module": {},
            "axioms_observed": [],
            "forbidden_axioms_count": 0,
            "compiler_overrides_count": 0,
            "statement_origin": {
                "status": "pending",
                "violations": [],
                "generated_bound_theorems": {},
                "observed_origin_modules": {},
            },
        },
        "status": "failed",
    }

    def finalize(exit_code: int) -> int:
        if exit_code == 0:
            receipt["status"] = "tainted_verified" if taint_reasons else "verified"
        else:
            receipt["status"] = "failed"
        if args.receipt_out is not None:
            atomic_write_json(args.receipt_out.resolve(), receipt)
            print(f"[Receipt] wrote {args.receipt_out} (status={receipt['status']})")
        return exit_code

    total_stages = 4 if args.multi_kernel else 3

    # Stage 1: Optional `lake build` (writable strictly to lean/.lake under ExecSeal)
    if not args.skip_build:
        print(f"[1/{total_stages}] Running `lake build {' '.join(modules)}`...")
        lake_dir = lean_dir / ".lake"
        lake_dir.mkdir(parents=True, exist_ok=True)
        proc = run_cmd(
            ["lake", "build", *modules],
            lean_dir,
            sandbox_backend=sandbox_backend,
            repo_root=repo_root,
            ro_binds=ro_binds,
            rw_binds=[lake_dir],
        )
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
            print("FAIL: `lake build` failed", file=sys.stderr)
            return finalize(proc.returncode)
        print("  [PASS] lake build succeeded")
        lean_sysroot, lean_env = resolve_lean_toolchain_env(lean_dir)
        if args.extra_lean_path:
            extra_dirs = [str(p.resolve()) for p in args.extra_lean_path]
            existing_lp = lean_env.get("LEAN_PATH", "")
            lean_env["LEAN_PATH"] = os.pathsep.join(extra_dirs + ([existing_lp] if existing_lp else []))
    else:
        print(f"[1/{total_stages}] Skipping `lake build` (--skip-build)")

    try:
        lean_bin = tool_binary(lean_sysroot, "lean")
        leanchecker_bin = tool_binary(lean_sysroot, "leanchecker")
        paranoid_bin = tool_binary(lean_sysroot, "leanchecker-paranoid") if args.paranoid else ""
        leanexport_bin = tool_binary(lean_sysroot, "leanexport") if args.multi_kernel else ""
        con_ron_bin = tool_binary(lean_sysroot, "con-ron") if args.multi_kernel else ""
        con_leche_bin = tool_binary(lean_sysroot, "con-leche") if args.multi_kernel else ""
    except FileNotFoundError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return finalize(2)

    # Stage 2: Independent Lean kernel replay (`leanchecker` + optional `leanchecker-paranoid`)
    print(f"[2/{total_stages}] Running independent kernel replay (`leanchecker`{' + `leanchecker-paranoid`' if args.paranoid else ''})...")
    t0 = time.monotonic()
    for mod in modules:
        proc = run_cmd(
            [leanchecker_bin, mod],
            lean_dir,
            env=lean_env,
            sandbox_backend=sandbox_backend,
            repo_root=repo_root,
            ro_binds=ro_binds,
        )
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
            print(f"FAIL: `leanchecker {mod}` exited {proc.returncode}", file=sys.stderr)
            receipt["checkers"]["leanchecker"]["status"] = "failed"
            return finalize(proc.returncode)
        print(f"  [PASS] leanchecker verified {mod}")
    receipt["checkers"]["leanchecker"] = {
        "status": "pass",
        "modules": len(modules),
        "elapsed_s": round(time.monotonic() - t0, 2),
    }

    if args.paranoid:
        t1 = time.monotonic()
        for mod in modules:
            proc = run_cmd(
                [paranoid_bin, mod],
                lean_dir,
                env=lean_env,
                sandbox_backend=sandbox_backend,
                repo_root=repo_root,
                ro_binds=ro_binds,
            )
            if proc.returncode != 0:
                print(proc.stdout)
                print(proc.stderr, file=sys.stderr)
                print(
                    f"FAIL: `leanchecker-paranoid {mod}` exited {proc.returncode}",
                    file=sys.stderr,
                )
                receipt["checkers"]["leanchecker_paranoid"]["status"] = "failed"
                return finalize(proc.returncode)
            print(f"  [PASS] leanchecker-paranoid verified {mod}")
        receipt["checkers"]["leanchecker_paranoid"] = {
            "status": "pass",
            "modules": len(modules),
            "elapsed_s": round(time.monotonic() - t1, 2),
        }

    # Stage 3: Exhaustive axiom, compiler-override, and statement-origin separation audit
    print(
        f"[3/{total_stages}] Running exhaustive axiom, compiler-override & statement-origin audit..."
    )
    imports = "\n".join(f"import {m}" for m in modules)
    mod_list = ", ".join(f"`{m}" for m in modules)
    audit_src = AUDIT_LEAN_TEMPLATE.format(imports=imports, mod_list=mod_list)

    with tempfile.TemporaryDirectory(prefix="nullg_axiom_audit_") as tmp:
        tmp_path = Path(tmp).resolve()
        probe_file = tmp_path / "AuditAxioms.lean"
        probe_file.write_text(audit_src, encoding="utf-8", newline="\n")
        proc = run_cmd(
            [lean_bin, str(probe_file)],
            lean_dir,
            env=lean_env,
            sandbox_backend=sandbox_backend,
            repo_root=repo_root,
            ro_binds=ro_binds + [tmp_path],
        )

    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        print("FAIL: Lean axiom/origin audit script failed", file=sys.stderr)
        return finalize(proc.returncode)

    all_axioms: set[str] = set()
    axiom_violations: list[str] = []
    override_violations: list[str] = []
    origin_violations: list[str] = []

    thm_count = 0
    def_count = 0
    module_counts: dict[str, int] = {}
    module_thms: dict[str, list[str]] = {m: [] for m in modules}
    module_defs: dict[str, int] = {m: 0 for m in modules}
    observed_origins: dict[str, set[str]] = {m: set() for m in modules}
    gen_bound_counts: dict[str, int] = {m: 0 for m in modules}

    for line in proc.stdout.splitlines():
        if line.startswith("AXIOM_RECORD|"):
            _, kind, mod, decl, ax_str = line.split("|", 4)
            axioms = [a for a in ax_str.split(",") if a]
            if kind == "thm":
                thm_count += 1
                module_thms.setdefault(mod, []).append(decl)
            else:
                def_count += 1
                module_defs[mod] = module_defs.get(mod, 0) + 1
            for ax in axioms:
                all_axioms.add(ax)
                if ax in FORBIDDEN_AXIOMS or ax not in ALLOWED_AXIOMS:
                    axiom_violations.append(f"{mod}::{decl} uses disallowed axiom '{ax}'")
        elif line.startswith("OVERRIDE_RECORD|"):
            _, ov_kind, mod, decl, target = line.split("|", 4)
            override_violations.append(f"{mod}::{decl} has forbidden {ov_kind} override ({target})")
        elif line.startswith("ORIGIN_RECORD|"):
            _, mod, decl, origins_str = line.split("|", 3)
            origins = [o for o in origins_str.split(",") if o]
            touches_gen = False
            for o in origins:
                observed_origins.setdefault(mod, set()).add(o)
                if o.startswith("Generated."):
                    touches_gen = True
                if not is_allowed_statement_origin(mod, o, extra_origins):
                    origin_violations.append(
                        f"{mod}::{decl} statement references disallowed origin module '{o}'"
                    )
            if touches_gen:
                gen_bound_counts[mod] = gen_bound_counts.get(mod, 0) + 1
        elif line.startswith("MODULE_SUMMARY|"):
            _, mod, cnt = line.split("|", 2)
            module_counts[mod] = int(cnt)

    for mod in modules:
        cnt = module_counts.get(mod, 0)
        thms_n = len(module_thms.get(mod, []))
        defs_n = module_defs.get(mod, 0)
        gb = gen_bound_counts.get(mod, 0)
        print(f"  [INFO] {mod}: audited {cnt} decls ({thms_n} thms, {defs_n} defs, {gb} Generated-bound)")
        if cnt == 0:
            axiom_violations.append(f"{mod}: zero declarations audited (empty/stub module)")
        if expected_generated_core_for_proof(mod) is not None and gb == 0:
            origin_violations.append(
                f"{mod}: 0 theorems reference extracted `{expected_generated_core_for_proof(mod)}` symbols (vacuous proof module)"
            )

    per_module_summary = {
        m: {
            "total": module_counts.get(m, 0),
            "theorems": len(module_thms.get(m, [])),
            "defs": module_defs.get(m, 0),
            "generated_bound_theorems": gen_bound_counts.get(m, 0),
        }
        for m in modules
    }
    receipt["audit"] = {
        "modules": modules,
        "theorems": thm_count,
        "defs": def_count,
        "total_declarations": thm_count + def_count,
        "per_module": per_module_summary,
        "axioms_observed": sorted(all_axioms),
        "forbidden_axioms_count": len(axiom_violations),
        "compiler_overrides_count": len(override_violations),
        "statement_origin": {
            "status": "pass" if not origin_violations else "failed",
            "violations": origin_violations,
            "generated_bound_theorems": gen_bound_counts,
            "observed_origin_modules": {m: sorted(observed_origins.get(m, set())) for m in modules},
        },
    }

    if axiom_violations or override_violations or origin_violations:
        if axiom_violations:
            print("FAIL: axiom audit violations detected:", file=sys.stderr)
            for v in axiom_violations:
                print(f"  - {v}", file=sys.stderr)
        if override_violations:
            print("FAIL: forbidden compiler-override attributes detected:", file=sys.stderr)
            for v in override_violations:
                print(f"  - {v}", file=sys.stderr)
        if origin_violations:
            print("FAIL: statement-origin separation violations detected:", file=sys.stderr)
            for v in origin_violations:
                print(f"  - {v}", file=sys.stderr)
        return finalize(1)

    print(
        f"  [PASS] 0 forbidden axioms, 0 compiler overrides, 0 statement-origin violations "
        f"({thm_count} theorems, {def_count} defs, axioms={sorted(all_axioms)})"
    )

    # Stage 4: Optional independent multi-kernel replay (`leanexport` -> `con-ron` + `con-leche`)
    if args.multi_kernel:
        mk_mods = select_multi_kernel_modules(modules)
        print(
            f"[4/{total_stages}] Running declaration-targeted `leanexport` -> `con-ron --verified` "
            f"+ `con-leche --verified` across {len(mk_mods)} proof/audit module(s) (nanoda_bin excluded)..."
        )
        ron_elapsed = 0.0
        leche_elapsed = 0.0
        ron_decls = 0
        leche_decls = 0

        with tempfile.TemporaryDirectory(prefix="nullg_multikernel_") as tmp:
            tmp_path = Path(tmp).resolve()
            for mod in mk_mods:
                targets = module_thms.get(mod, [])
                if not targets:
                    print(f"FAIL: no theorems to export in {mod}", file=sys.stderr)
                    receipt["checkers"]["con_ron"]["status"] = "failed"
                    receipt["checkers"]["con_leche"]["status"] = "failed"
                    return finalize(1)

                ndjson_path = tmp_path / f"{mod.replace('.', '_')}.ndjson"
                t_exp = time.monotonic()
                exp_proc = run_cmd(
                    [leanexport_bin, mod, "--", *targets],
                    lean_dir,
                    env=lean_env,
                    sandbox_backend=sandbox_backend,
                    repo_root=repo_root,
                    ro_binds=ro_binds,
                    stdout_path=ndjson_path,
                )
                exp_s = time.monotonic() - t_exp
                if exp_proc.returncode != 0 or not ndjson_path.is_file() or ndjson_path.stat().st_size == 0:
                    print(exp_proc.stderr, file=sys.stderr)
                    print(f"FAIL: `leanexport {mod}` exited {exp_proc.returncode}", file=sys.stderr)
                    receipt["checkers"]["con_ron"]["status"] = "failed"
                    receipt["checkers"]["con_leche"]["status"] = "failed"
                    return finalize(exp_proc.returncode or 1)
                if "PANIC" in exp_proc.stderr:
                    print(exp_proc.stderr, file=sys.stderr)
                    print(f"FAIL: `leanexport {mod}` reported PANIC on stderr", file=sys.stderr)
                    receipt["checkers"]["con_ron"]["status"] = "failed"
                    receipt["checkers"]["con_leche"]["status"] = "failed"
                    return finalize(1)
                size_mib = ndjson_path.stat().st_size / (1024 * 1024)
                print(
                    f"  [EXPORT] {mod}: {len(targets)} target thms -> {size_mib:.2f} MiB in {exp_s:.2f}s"
                )

                for checker_key, checker_label, checker_path in (
                    ("con_ron", "con-ron", con_ron_bin),
                    ("con_leche", "con-leche", con_leche_bin),
                ):
                    t_chk = time.monotonic()
                    chk_proc = run_cmd(
                        [
                            checker_path,
                            "--verified",
                            f"--jobs={args.multi_kernel_jobs}",
                            str(ndjson_path),
                        ],
                        lean_dir,
                        env=lean_env,
                        sandbox_backend=sandbox_backend,
                        repo_root=repo_root,
                        ro_binds=ro_binds + [tmp_path],
                    )
                    dt_s = time.monotonic() - t_chk
                    if chk_proc.returncode != 0:
                        print(chk_proc.stdout)
                        print(chk_proc.stderr, file=sys.stderr)
                        print(
                            f"FAIL: `{checker_label} --verified` rejected/declined {mod} (exit {chk_proc.returncode})",
                            file=sys.stderr,
                        )
                        receipt["checkers"][checker_key]["status"] = "failed"
                        return finalize(chk_proc.returncode)
                    m = ACCEPTED_DECLS_RE.search(chk_proc.stdout)
                    accepted = int(m.group(1)) if m else 0
                    if accepted == 0:
                        print(chk_proc.stdout)
                        print(
                            f"FAIL: `{checker_label} --verified` did not report accepted declaration count for {mod}",
                            file=sys.stderr,
                        )
                        receipt["checkers"][checker_key]["status"] = "failed"
                        return finalize(1)
                    if checker_key == "con_ron":
                        ron_elapsed += dt_s
                        ron_decls += accepted
                    else:
                        leche_elapsed += dt_s
                        leche_decls += accepted
                    print(
                        f"  [PASS] {checker_label} --verified accepted {accepted} decls for {mod} ({dt_s:.2f}s)"
                    )

                # Release large NDJSON immediately to keep disk/tmpfs lean.
                ndjson_path.unlink(missing_ok=True)

        receipt["checkers"]["con_ron"] = {
            "status": "pass",
            "mode": "verified",
            "modules": len(mk_mods),
            "accepted_decls": ron_decls,
            "elapsed_s": round(ron_elapsed, 2),
        }
        receipt["checkers"]["con_leche"] = {
            "status": "pass",
            "mode": "verified",
            "modules": len(mk_mods),
            "accepted_decls": leche_decls,
            "elapsed_s": round(leche_elapsed, 2),
        }

    sorted_axioms = sorted(all_axioms)
    mk_msg = (
        f"; multi-kernel con-ron ({receipt['checkers']['con_ron']['accepted_decls']} decls) "
        f"& con-leche ({receipt['checkers']['con_leche']['accepted_decls']} decls) PASS"
        if args.multi_kernel
        else ""
    )
    print(
        f"PASS: verification succeeded across {len(modules)} module(s) "
        f"({thm_count} theorems, {def_count} defs, sandbox={sandbox_backend}); "
        f"0 sorryAx, 0 Lean.ofReduceBool, 0 compiler overrides, 0 origin violations, "
        f"axioms = {sorted_axioms}{mk_msg}"
    )
    return finalize(0)


if __name__ == "__main__":
    raise SystemExit(main())
