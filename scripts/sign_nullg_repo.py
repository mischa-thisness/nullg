#!/usr/bin/env python3
"""Offline / Network-Isolated `[nullg]` Pacman Repository Signer.

Builds a GPG-signed Arch Linux ARM (`aarch64`) pacman repository (`nullg.db`,
`nullg.files`, per-package `.sig`, and signed `manifest.json`) from verified
`.pkg.tar.zst` archives.

Security invariants (CNL-20261207-A518):
  - Designed to execute inside a `--network none` container.
  - Verifies that the secret signing key's fingerprint matches the committed
    public key fingerprint file before signing a single byte (unless running
    explicit `--ephemeral-dry-run` for CI pipeline verification).
  - Verifies every generated `.sig` immediately with `gpg --verify`.
  - Records exact `sources.lock.json` SHA-256 and optional `soak_tag` in the
    signed `manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PKG_RE = re.compile(r"^[A-Za-z0-9_.+:~-]+\.pkg\.tar\.(zst|xz|gz)$")
FPR_RE = re.compile(r"^[0-9A-F]{40}$")


def run(*cmd: str, input_bytes: bytes | None = None, capture: bool = False) -> str:
    res = subprocess.run(
        list(cmd),
        input=input_bytes,
        capture_output=capture,
        check=True,
    )
    if capture:
        return res.stdout.decode("utf-8")
    return ""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def extract_pkgname(pkg: Path) -> str:
    metadata = run("bsdtar", "-xOf", str(pkg), ".PKGINFO", capture=True)
    for line in metadata.splitlines():
        if line.startswith("pkgname = "):
            return line.removeprefix("pkgname = ").strip()
    raise ValueError(f"package missing pkgname in .PKGINFO: {pkg}")


def create_ephemeral_key(home: Path, passfile: Path) -> tuple[str, Path]:
    passfile.write_text("ephemeral-dry-run-passphrase\n", encoding="utf-8")
    passfile.chmod(0o600)
    batch = (
        "Key-Type: eddsa\n"
        "Key-Curve: ed25519\n"
        "Key-Usage: cert\n"
        "Subkey-Type: eddsa\n"
        "Subkey-Curve: ed25519\n"
        "Subkey-Usage: sign\n"
        "Name-Real: NullG Ephemeral Dry-Run Signer\n"
        "Name-Email: 360525990+mischa-thisness@users.noreply.github.com\n"
        "Expire-Date: 1d\n"
        "%no-protection\n"
        "%commit\n"
    ).encode("utf-8")
    gpg = ["gpg", "--no-options", "--homedir", str(home), "--batch"]
    run(*gpg, "--gen-key", input_bytes=batch)
    listing = run(*gpg, "--with-colons", "--list-secret-keys", capture=True)
    fpr = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
    )
    pub_path = home / "ephemeral-dry-run.asc"
    pub_bytes = run(*gpg, "--armor", "--export", fpr, capture=True).encode("utf-8")
    pub_path.write_bytes(pub_bytes)
    return fpr, pub_path


def parse_gpg_fingerprints(colon_listing: str) -> list[str]:
    return [line.split(":")[9] for line in colon_listing.splitlines() if line.startswith("fpr:")]


def has_active_signing_secret_key(colon_listing: str) -> bool:
    """Return True if at least one non-stub (`sec` or `ssb`, not `sec#`/`ssb#`) key has 's' capability."""
    for line in colon_listing.splitlines():
        fields = line.split(":")
        if not fields:
            continue
        rec_type = fields[0]
        if rec_type in ("sec", "ssb") and len(fields) > 14:
            # Field 14 (0-indexed) is '#' when the secret key material is an offline stub.
            if "#" in fields[14]:
                continue
            caps = fields[11]
            if "s" in caps:
                return True
    return False


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", choices=("testing", "stable"), required=True)
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, default=None)
    parser.add_argument("--fingerprint-file", type=Path, default=None)
    parser.add_argument("--soak-tag", default=None)
    parser.add_argument("--credentials-stdin", action="store_true")
    parser.add_argument("--ephemeral-dry-run", action="store_true")
    args = parser.parse_args()

    if args.channel == "stable" and not args.ephemeral_dry_run and not args.soak_tag:
        parser.error("stable channel signing requires --soak-tag proving soak completion")

    packages = sorted(p for p in args.packages.glob("*.pkg.tar.*") if not p.name.endswith(".sig"))
    if not packages:
        parser.error(f"no package archives found in {args.packages}")
    for pkg in packages:
        if pkg.is_symlink() or not PKG_RE.fullmatch(pkg.name):
            parser.error(f"unsafe or invalid package archive name: {pkg}")

    lock_path = root / "sources.lock.json"
    lock_sha256 = sha256_file(lock_path)

    if args.output.exists():
        shutil.rmtree(args.output)
    args.output.mkdir(parents=True)

    manifest_pkgs: list[dict] = []
    seen_names: set[str] = set()

    with (
        tempfile.TemporaryDirectory(prefix="nullg-sign-") as tmp,
        tempfile.TemporaryDirectory(prefix="nullg-verify-") as vtmp,
    ):
        home = Path(tmp)
        home.chmod(0o700)
        verify_home = Path(vtmp)
        verify_home.chmod(0o700)
        passfile = home / "passphrase"

        if args.ephemeral_dry_run:
            fingerprint, public_key_path = create_ephemeral_key(home, passfile)
            gpg = ["gpg", "--no-options", "--homedir", str(home), "--batch"]
        else:
            if not args.public_key or not args.public_key.is_file():
                raise SystemExit("FAIL: committed --public-key file is required for non-dry-run signing")
            if not args.fingerprint_file or not args.fingerprint_file.is_file():
                raise SystemExit("FAIL: committed --fingerprint-file is required for non-dry-run signing")
            fingerprint = args.fingerprint_file.read_text(encoding="utf-8").strip().upper()
            if not FPR_RE.fullmatch(fingerprint):
                raise SystemExit(f"FAIL: invalid 40-hex GPG fingerprint: {fingerprint!r}")
            public_key_path = args.public_key

            creds = (
                json.load(sys.stdin)
                if args.credentials_stdin
                else {
                    "key": os.environ["NULLG_SIGNING_KEY"],
                    "passphrase": os.environ["NULLG_SIGNING_PASSPHRASE"],
                }
            )
            passfile.write_text(creds["passphrase"], encoding="utf-8")
            passfile.chmod(0o600)
            gpg = [
                "gpg",
                "--no-options",
                "--homedir",
                str(home),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase-file",
                str(passfile),
            ]
            run(*gpg, "--import", input_bytes=creds["key"].encode("utf-8"))
            listing = run(*gpg, "--with-colons", "--list-secret-keys", capture=True)
            secret_fprs = parse_gpg_fingerprints(listing)
            if fingerprint not in secret_fprs:
                raise SystemExit(
                    f"FAIL: imported signing key does not match committed fingerprint {fingerprint}"
                )
            if not has_active_signing_secret_key(listing):
                raise SystemExit(
                    f"FAIL: imported key {fingerprint} has no active signing secret key/subkey"
                )

        # Import ONLY the committed public key into an isolated verify-only keyring
        # and assert its fingerprint matches before signing a single byte.
        gpg_verify = ["gpg", "--no-options", "--homedir", str(verify_home), "--batch"]
        run(*gpg_verify, "--import", str(public_key_path))
        pub_listing = run(*gpg_verify, "--with-colons", "--list-keys", capture=True)
        pub_fprs = parse_gpg_fingerprints(pub_listing)
        if fingerprint not in pub_fprs:
            raise SystemExit(
                f"FAIL: committed public key {public_key_path} does not match fingerprint {fingerprint}"
            )

        sign_flags = ["--digest-algo", "SHA512", "--local-user", fingerprint]

        for pkg in packages:
            name = extract_pkgname(pkg)
            if name in seen_names:
                raise SystemExit(f"FAIL: duplicate candidate package '{name}'")
            seen_names.add(name)

            target = args.output / pkg.name.replace(":", "_")
            shutil.copyfile(pkg, target)
            sig = Path(f"{target}.sig")
            run(*gpg, *sign_flags, "--detach-sign", "--output", str(sig), str(target))
            run(*gpg_verify, "--verify", str(sig), str(target))
            manifest_pkgs.append(
                {
                    "name": name,
                    "filename": target.name,
                    "bytes": target.stat().st_size,
                    "sha256": sha256_file(target),
                }
            )

        pkg_targets = sorted(
            str(p) for p in args.output.glob("*.pkg.tar.*") if not p.name.endswith(".sig")
        )
        run("repo-add", "--include-sigs", str(args.output / "nullg.db.tar.gz"), *pkg_targets)

        for db_name in ("nullg.db.tar.gz", "nullg.files.tar.gz"):
            target = args.output / db_name
            sig = Path(f"{target}.sig")
            run(*gpg, *sign_flags, "--detach-sign", "--output", str(sig), str(target))
            run(*gpg_verify, "--verify", str(sig), str(target))
            alias = args.output / db_name.removesuffix(".tar.gz")
            alias.unlink(missing_ok=True)
            shutil.copyfile(target, alias)
            shutil.copyfile(sig, Path(f"{alias}.sig"))

        manifest_doc = {
            "schema": 1,
            "repository": "nullg",
            "architecture": "aarch64",
            "channel": args.channel,
            "soak_tag": args.soak_tag,
            "signing_key": fingerprint,
            "dry_run": bool(args.ephemeral_dry_run),
            "sources_lock_sha256": lock_sha256,
            "packages": manifest_pkgs,
        }
        manifest_path = args.output / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8", newline="\n")
        manifest_sig = args.output / "manifest.json.sig"
        run(
            *gpg,
            *sign_flags,
            "--detach-sign",
            "--output",
            str(manifest_sig),
            str(manifest_path),
        )
        run(*gpg_verify, "--verify", str(manifest_sig), str(manifest_path))

        shutil.copyfile(public_key_path, args.output / "nullg.asc")
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], check=False)
        subprocess.run(["gpgconf", "--homedir", str(verify_home), "--kill", "gpg-agent"], check=False)

    print(
        f"PASS: prepared and verified {len(manifest_pkgs)} signed [nullg] "
        f"{args.channel} packages (fingerprint={fingerprint}, dry_run={args.ephemeral_dry_run})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
