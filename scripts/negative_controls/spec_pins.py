#!/usr/bin/env python3
"""NullG v3.2 Deterministic SHA-256 Spec-Pin Generator & Verifier (`spec-pins.sha256`).

Covers the frozen specification and formal verification closure:
  - `sources.lock.json`
  - `crates/auth-policy-core/src/lib.rs`
  - `crates/boot-policy-core/src/lib.rs`
  - `crates/net-policy-core/src/lib.rs`
  - `lean/lean-toolchain`
  - `lean/lakefile.toml`
  - `lean/Generated/*.lean`
  - `lean/Proofs/*.lean`
  - `lean/NullgVerify/*.lean`

Output format is standard GNU `sha256sum` (`<64-hex>  <posix-rel-path>`),
directly verifiable by both `sha256sum -c` and `nullg-verify --check-spec-pins`.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

FIXED_FILES = [
    "sources.lock.json",
    "crates/auth-policy-core/src/lib.rs",
    "crates/boot-policy-core/src/lib.rs",
    "crates/net-policy-core/src/lib.rs",
    "crates/shell-policy-core/src/lib.rs",
    "crates/wm-policy-core/src/lib.rs",
    "lean/lean-toolchain",
    "lean/lakefile.toml",
    "catalogs/supported-models.json",
    "catalogs/nullg-v0.1.schema5.json",
    "overlay/etc/pacman.conf",
    "overlay/etc/nftables.conf",
    "overlay/etc/sudoers.d/10-nullg-sudoers",
    "overlay/etc/aurora/image-layout",
    "overlay/etc/nullg/systemd-units.list",
    "overlay/etc/nullg/wayland-globals.list",
    "overlay/etc/pam.d/greetd",
    "overlay/etc/greetd/config.toml",
    "overlay/usr/lib/systemd/system/greetd.service.d/10-nullg.conf",
    "overlay/usr/lib/systemd/user/niri.service.d/10-nullg-oomd.conf",
    "overlay/usr/lib/systemd/user/nullg-lock.service",
    "overlay/usr/lib/systemd/user/nullg-sleep-guard.service",
    "overlay/usr/lib/systemd/user/nullg-bar.service",
    "overlay/usr/share/nullg/niri-config.kdl",
]

GLOB_PATTERNS = [
    "lean/Generated/*.lean",
    "lean/Proofs/*.lean",
    "lean/NullgVerify/*.lean",
]

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_closure_paths(root: Path) -> tuple[list[str], list[str]]:
    """Return `(sorted_relative_posix_paths, missing_fixed_files)`."""
    rel_paths: set[str] = set()
    missing: list[str] = []

    for rel in FIXED_FILES:
        p = root / rel
        if not p.is_file():
            missing.append(rel)
        else:
            rel_paths.add(rel)

    for pattern in GLOB_PATTERNS:
        for p in sorted(root.glob(pattern)):
            if p.is_file():
                rel_paths.add(p.relative_to(root).as_posix())

    return sorted(rel_paths), missing


def is_safe_rel_path(rel: str) -> bool:
    if not rel or rel.startswith("/") or rel.startswith("\\") or ":" in rel or "\\" in rel:
        return False
    parts = rel.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def parse_pins_file(pins_path: Path) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for lineno, raw in enumerate(pins_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"{pins_path}:{lineno}: malformed pin line: {raw!r}")
        digest = parts[0].lower()
        rel = parts[1].strip()
        if rel.startswith("*"):
            rel = rel[1:].strip()
        if not HEX64_RE.match(digest):
            raise ValueError(f"{pins_path}:{lineno}: invalid SHA-256 hex '{digest}'")
        if not is_safe_rel_path(rel):
            raise ValueError(f"{pins_path}:{lineno}: unsafe relative path '{rel}'")
        entries.append((digest, rel))
    if not entries:
        raise ValueError(f"{pins_path}: contains zero pinned entries")
    return entries


def cmd_generate(root: Path, output: Path) -> int:
    rel_paths, missing = collect_closure_paths(root)
    if missing:
        print(f"FAIL: missing required closure file(s): {missing}", file=sys.stderr)
        return 1

    lines = [
        "# NullG v3.2 SHA-256 Specification & Verifier Closure Pins",
        "# Generated deterministically by scripts/negative_controls/spec_pins.py --generate",
    ]
    for rel in rel_paths:
        digest = sha256_file(root / rel)
        lines.append(f"{digest}  {rel}")

    output.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"PASS: wrote {len(rel_paths)} SHA-256 pins to {output}")
    return 0


def cmd_verify(root: Path, pins_path: Path) -> int:
    if not pins_path.is_file():
        print(f"FAIL: spec-pins file not found: {pins_path}", file=sys.stderr)
        return 1

    try:
        entries = parse_pins_file(pins_path)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    expected_closure, missing_fixed = collect_closure_paths(root)
    failures: list[str] = []

    if missing_fixed:
        for rel in missing_fixed:
            failures.append(f"missing required closure file: {rel}")

    seen_paths: set[str] = set()
    for expected_hex, rel in entries:
        if rel in seen_paths:
            failures.append(f"duplicate pin entry: {rel}")
            continue
        seen_paths.add(rel)
        target = root / rel
        if not target.is_file():
            failures.append(f"pinned file missing on disk: {rel}")
            continue
        actual_hex = sha256_file(target)
        if actual_hex != expected_hex:
            failures.append(
                f"SHA-256 mismatch for {rel}: expected {expected_hex}, got {actual_hex}"
            )

    unpinned = sorted(set(expected_closure) - seen_paths)
    for rel in unpinned:
        failures.append(f"unpinned file in closure (regenerate spec-pins.sha256): {rel}")

    if failures:
        print(f"FAIL: {len(failures)} spec-pin verification failure(s):", file=sys.stderr)
        for msg in failures:
            print(f"  - {msg}", file=sys.stderr)
        return 1

    print(f"PASS: verified {len(entries)} SHA-256 spec pins in {pins_path}")
    return 0


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Generate or verify NullG spec-pins.sha256 closure."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Generate spec-pins.sha256")
    mode.add_argument("--verify", action="store_true", help="Verify spec-pins.sha256")
    parser.add_argument(
        "--root",
        type=Path,
        default=repo_root,
        help="Repository root directory (default: auto-detected nullg-core root)",
    )
    parser.add_argument(
        "--pins",
        "--output",
        dest="pins",
        type=Path,
        default=None,
        help="Path to spec-pins.sha256 (default: <root>/spec-pins.sha256)",
    )
    args = parser.parse_args()

    root = args.root.resolve()
    pins_path = args.pins.resolve() if args.pins is not None else (root / "spec-pins.sha256")

    if args.generate:
        return cmd_generate(root, pins_path)
    return cmd_verify(root, pins_path)


if __name__ == "__main__":
    raise SystemExit(main())
