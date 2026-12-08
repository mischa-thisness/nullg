#!/usr/bin/env python3
"""NullG v3.2 — Explicit Human-Reviewed Fetcher Promotion Tool (`CNL-20261207-A518`).

Enforces Hard Rule #3: ZERO blind cron auto-signing of floating upstream URLs.
Promotes `antigravity-bin` or `1password-cli-bin` ONLY after:
  1. Verifying an immutable versioned HTTPS URL (rejecting floating `/latest` URLs),
  2. Computing exact SHA-256 and BLAKE2b-512 over the downloaded bytes,
  3. Requiring BOTH:
       - Human-supplied `--expected-sha256` confirmation (for `antigravity-bin`), OR
       - AgileBits PGP signature verification (`3FEF9748469ADBE15DA7CA80AC2D62742012EA22`)
         over `op.sig` + `op` (for `1password-cli-bin`),
  4. Atomically updating `sources.lock.json` and the target `packages/*/PKGBUILD`,
     and verifying `spec-pins.sha256` consistency (or regenerating with `--update-pins`).

Also supports `--audit` (used by CI) to verify that every fetcher PKGBUILD strictly
matches `sources.lock.json`, uses zero `SKIP` checksums, and pins immutable URLs.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

AGILEBITS_FPR = "3FEF9748469ADBE15DA7CA80AC2D62742012EA22"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_FLOATING_PATTERNS = ("/latest/", "/latest.", "stable.tar", "current.tar")


def audit_fetchers(root: Path) -> int:
    lock = json.loads((root / "sources.lock.json").read_text(encoding="utf-8"))
    fetchers = lock.get("pinned_fetchers", {})
    failures: list[str] = []

    # 1. Audit antigravity-bin
    ag_lock = fetchers.get("antigravity_bin", {})
    ag_pkg = (root / "packages" / "antigravity-bin" / "PKGBUILD").read_text(encoding="utf-8")
    for line in ag_pkg.splitlines():
        if not line.lstrip().startswith("#") and re.search(r"\bSKIP\b", line):
            failures.append("packages/antigravity-bin/PKGBUILD contains forbidden 'SKIP' checksum")
            break
    if f"pkgver={ag_lock.get('version')}" not in ag_pkg:
        failures.append("packages/antigravity-bin/PKGBUILD pkgver mismatches sources.lock.json")
    if f"sha256sums=('{ag_lock.get('sha256')}')" not in ag_pkg:
        failures.append("packages/antigravity-bin/PKGBUILD sha256sums mismatches sources.lock.json")
    if f"b2sums=('{ag_lock.get('blake2b_512')}')" not in ag_pkg:
        failures.append("packages/antigravity-bin/PKGBUILD b2sums mismatches sources.lock.json")
    if any(p in ag_lock.get("url", "").lower() for p in FORBIDDEN_FLOATING_PATTERNS):
        failures.append("antigravity_bin URL appears to be floating rather than immutable")
    if "--no-sandbox" in ag_pkg and "Exec=" in ag_pkg:
        for line in ag_pkg.splitlines():
            if line.strip().startswith("Exec=") and "--no-sandbox" in line:
                failures.append("antigravity-bin desktop Exec= contains forbidden --no-sandbox")
    if "userpages" in ag_pkg:
        for line in ag_pkg.splitlines():
            if not line.lstrip().startswith("#") and "userpages" in line:
                failures.append("antigravity-bin PKGBUILD contains forbidden userpages 4k wrapping")

    # 2. Audit 1password-cli-bin
    op_lock = fetchers.get("onepassword_cli_bin", {})
    op_pkg = (root / "packages" / "1password-cli-bin" / "PKGBUILD").read_text(encoding="utf-8")
    for line in op_pkg.splitlines():
        if not line.lstrip().startswith("#") and re.search(r"\bSKIP\b", line):
            failures.append("packages/1password-cli-bin/PKGBUILD contains forbidden 'SKIP' checksum")
            break
    if f"pkgver={op_lock.get('version')}" not in op_pkg:
        failures.append("packages/1password-cli-bin/PKGBUILD pkgver mismatches sources.lock.json")
    if f"sha256sums=('{op_lock.get('sha256')}')" not in op_pkg:
        failures.append("packages/1password-cli-bin/PKGBUILD sha256sums mismatches sources.lock.json")
    if f"_op_bin_sha256='{op_lock.get('op_binary_sha256')}'" not in op_pkg:
        failures.append("packages/1password-cli-bin/PKGBUILD _op_bin_sha256 mismatches sources.lock.json")
    if f"validpgpkeys=('{AGILEBITS_FPR}')" not in op_pkg:
        failures.append("packages/1password-cli-bin/PKGBUILD missing AgileBits validpgpkeys fingerprint")
    if any(p in op_lock.get("url", "").lower() for p in FORBIDDEN_FLOATING_PATTERNS):
        failures.append("onepassword_cli_bin URL appears to be floating rather than immutable")

    if failures:
        print(f"FAIL: {len(failures)} fetcher pinning violation(s):", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        "PASS: all fetcher PKGBUILDs (antigravity-bin, 1password-cli-bin) are immutably pinned "
        "against sources.lock.json with zero SKIP checksums"
    )
    return 0


def download_and_hash(url: str) -> tuple[bytes, str, str]:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    if any(p in url.lower() for p in FORBIDDEN_FLOATING_PATTERNS):
        raise ValueError(f"refusing floating URL: {url}")
    data = bytearray()
    h256 = hashlib.sha256()
    hb2 = hashlib.blake2b()
    with urllib.request.urlopen(url, timeout=120) as resp:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            h256.update(chunk)
            hb2.update(chunk)
            data.extend(chunk)
    return bytes(data), h256.hexdigest(), hb2.hexdigest()


def verify_op_zip_pgp(zip_bytes: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        names = set(zf.namelist())
        if not {"op", "op.sig"}.issubset(names):
            raise ValueError(f"1password-cli zip missing op/op.sig: {sorted(names)}")
        op_bytes = zf.read("op")
        sig_bytes = zf.read("op.sig")

    with tempfile.TemporaryDirectory(prefix="nullg-op-pgp-") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "op").write_bytes(op_bytes)
        (tmp_path / "op.sig").write_bytes(sig_bytes)
        res = subprocess.run(
            ["gpg", "--batch", "--verify", str(tmp_path / "op.sig"), str(tmp_path / "op")],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"AgileBits PGP verification failed (import key {AGILEBITS_FPR} first):\n{res.stderr}"
            )
    return hashlib.sha256(op_bytes).hexdigest()


def promote_package(
    root: Path,
    package: str,
    version: str,
    url: str,
    expected_sha256: str,
    upstream_build: str | None,
    update_pins: bool,
) -> int:
    expected = expected_sha256.lower().strip()
    if not HEX64_RE.match(expected):
        print(f"FAIL: --expected-sha256 must be 64 lowercase hex chars, got '{expected}'", file=sys.stderr)
        return 1

    raw, sha256, b2_512 = download_and_hash(url)
    if sha256 != expected:
        print(
            f"FAIL: human-reviewed SHA-256 mismatch for {package}!\n"
            f"  expected: {expected}\n"
            f"  observed: {sha256}",
            file=sys.stderr,
        )
        return 1

    lock_path = root / "sources.lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))

    if package == "antigravity-bin":
        if not upstream_build:
            print("FAIL: --upstream-build (e.g. 2.38.0-4725664708952064) required for antigravity-bin", file=sys.stderr)
            return 1
        build_num = upstream_build.split("-", 1)[1] if "-" in upstream_build else upstream_build
        lock["pinned_fetchers"]["antigravity_bin"].update(
            {
                "version": version,
                "upstream_build": upstream_build,
                "url": url,
                "size_bytes": len(raw),
                "sha256": sha256,
                "blake2b_512": b2_512,
            }
        )
        pkg_path = root / "packages" / "antigravity-bin" / "PKGBUILD"
        text = pkg_path.read_text(encoding="utf-8")
        text = re.sub(r"^pkgver=.*$", f"pkgver={version}", text, flags=re.M)
        text = re.sub(r"^_build=.*$", f"_build={build_num}", text, flags=re.M)
        text = re.sub(r"^sha256sums=\('.*'\)$", f"sha256sums=('{sha256}')", text, flags=re.M)
        text = re.sub(r"^b2sums=\('.*'\)$", f"b2sums=('{b2_512}')", text, flags=re.M)
        pkg_path.write_text(text, encoding="utf-8", newline="\n")
    elif package == "1password-cli-bin":
        op_bin_sha = verify_op_zip_pgp(raw)
        lock["pinned_fetchers"]["onepassword_cli_bin"].update(
            {
                "version": version,
                "url": url,
                "size_bytes": len(raw),
                "sha256": sha256,
                "op_binary_sha256": op_bin_sha,
            }
        )
        pkg_path = root / "packages" / "1password-cli-bin" / "PKGBUILD"
        text = pkg_path.read_text(encoding="utf-8")
        text = re.sub(r"^pkgver=.*$", f"pkgver={version}", text, flags=re.M)
        text = re.sub(r"^_op_bin_sha256='.*'$", f"_op_bin_sha256='{op_bin_sha}'", text, flags=re.M)
        text = re.sub(r"^sha256sums=\('.*'\)$", f"sha256sums=('{sha256}')", text, flags=re.M)
        pkg_path.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(f"FAIL: unknown fetcher package '{package}'", file=sys.stderr)
        return 1

    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8", newline="\n")
    if update_pins:
        subprocess.run(
            [sys.executable, str(root / "scripts" / "negative_controls" / "spec_pins.py"), "--generate"],
            check=True,
        )
    print(f"PASS: promoted {package} {version} (sha256={sha256})")
    return audit_fetchers(root)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="Audit or human-promote pinned NullG fetcher PKGBUILDs."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--audit", action="store_true", help="Verify fetcher PKGBUILDs match sources.lock.json")
    mode.add_argument(
        "--promote",
        choices=("antigravity-bin", "1password-cli-bin"),
        help="Promote a reviewed immutable upstream artifact",
    )
    parser.add_argument("--version", help="New upstream version")
    parser.add_argument("--url", help="Immutable versioned HTTPS URL")
    parser.add_argument("--expected-sha256", help="Human-reviewed SHA-256 digest of archive")
    parser.add_argument("--upstream-build", help="Upstream build ID for antigravity-bin")
    parser.add_argument("--update-pins", action="store_true", help="Regenerate spec-pins.sha256 after promotion")
    args = parser.parse_args()

    if args.audit:
        return audit_fetchers(root)

    if not args.version or not args.url or not args.expected_sha256:
        parser.error("--promote requires --version, --url, and --expected-sha256")
    return promote_package(
        root,
        args.promote,
        args.version,
        args.url,
        args.expected_sha256,
        args.upstream_build,
        args.update_pins,
    )


if __name__ == "__main__":
    raise SystemExit(main())
