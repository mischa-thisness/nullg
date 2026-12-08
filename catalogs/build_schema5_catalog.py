#!/usr/bin/env python3
"""Deterministic NullG v3.2 Upstream aurora-installer Schema-5 OS Catalog Builder & Validator.

Reads immutable upstream pins from `sources.lock.json` and the hard pre-partition
SoC allowlist/refusal policy from `catalogs/supported-models.json` to generate or
verify `catalogs/nullg-v0.1.schema5.json`.

Security invariants enforced (CNL-20261207-A518):
  - `schemaVersion` is strictly `5` (native aurora-installer engine).
  - M3 Max `T6031` (`apple,j514c`, `apple,j516c`) and `T6034` (`apple,j514m`,
    `apple,j516m`) are unconditionally emitted with `"status": "disabled"` and
    NEVER admitted in `supported`.
  - Upstream `aurora-silicon/alarm-aurora` snapshot commit, manifest SHA-256,
    package database SHA-256, and signing key fingerprint match `sources.lock.json`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MANDATORY_BLOCKED_M3_MAX = {
    "apple,j514c",
    "apple,j516c",
    "apple,j514m",
    "apple,j516m",
}

MANDATORY_PRIMARY_QUALIFIED = "apple,j516s"
SCHEMA_VERSION = 5
DEFAULT_SEQUENCE = 2026120701
DEFAULT_ISSUED_AT = "2026-12-07T23:55:00Z"


def build_catalog(root: Path) -> dict:
    lock = json.loads((root / "sources.lock.json").read_text(encoding="utf-8"))
    models_policy = json.loads(
        (root / "catalogs" / "supported-models.json").read_text(encoding="utf-8")
    )

    supported = models_policy["supported"]
    refused = models_policy["refused"]

    if not isinstance(supported, list) or not supported:
        raise ValueError("supported-models.json 'supported' must be a non-empty list")
    if len(set(supported)) != len(supported):
        raise ValueError("supported-models.json 'supported' contains duplicates")
    if MANDATORY_PRIMARY_QUALIFIED not in supported:
        raise ValueError(f"primary qualified board {MANDATORY_PRIMARY_QUALIFIED} missing")

    overlap = set(supported) & set(refused)
    if overlap:
        raise ValueError(f"boards appear in both supported and refused: {sorted(overlap)}")

    missing_blocked = MANDATORY_BLOCKED_M3_MAX - set(refused)
    if missing_blocked:
        raise ValueError(
            f"mandatory M3 Max T6031/T6034 boards missing from refused: {sorted(missing_blocked)}"
        )
    if MANDATORY_BLOCKED_M3_MAX & set(supported):
        raise ValueError("CRITICAL: M3 Max T6031/T6034 board found in supported allowlist")

    alarm = lock["upstream_aurora"]["alarm_aurora"]
    installer = lock["upstream_aurora"]["aurora_installer"]
    if installer.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("sources.lock.json aurora_installer.schema_version must be 5")

    snapshot = alarm["snapshot"]
    commit = alarm["commit"]
    evidence_rev = f"nullg-v0.1-{snapshot}"

    models: list[dict] = []
    for dev in supported:
        models.append(
            {
                "deviceIdentifier": dev,
                "status": "enabled",
                "operation": "install",
                "installationProfile": "arch-minimal",
                "asahiInstallerTag": "v0.9.2",
                "downstreamRevision": commit,
                "evidenceRevision": evidence_rev,
                "upstreamAlarmSnapshot": snapshot,
                "upstreamManifestDigest": f"sha256:{alarm['manifest_sha256']}",
                "upstreamDatabaseDigest": f"sha256:{alarm['package_database_sha256']}",
                "nullgOverlayPolicy": "CNL-20261207-A518",
            }
        )

    for dev in sorted(refused):
        models.append(
            {
                "deviceIdentifier": dev,
                "status": "disabled",
                "operation": "refused-pre-partition",
                "refusalReason": refused[dev],
            }
        )

    return {
        "schemaVersion": SCHEMA_VERSION,
        "channel": "testing",
        "sequence": DEFAULT_SEQUENCE,
        "issuedAt": DEFAULT_ISSUED_AT,
        "councilDecision": lock["council_decision"],
        "installer": {
            "minimumVersion": installer["minimum_version"],
            "latestVersion": installer["minimum_version"],
            "downloadURL": "https://github.com/aurora-silicon/aurora-installer/releases",
        },
        "upstreamPins": {
            "alarmAuroraRepository": alarm["upstream"],
            "alarmAuroraSnapshot": snapshot,
            "alarmAuroraCommit": commit,
            "alarmAuroraManifestSha256": alarm["manifest_sha256"],
            "alarmAuroraDatabaseSha256": alarm["package_database_sha256"],
            "alarmAuroraSigningKeySha256": alarm["signing_key_sha256"],
            "alarmAuroraSigningFingerprint": alarm["signing_fingerprint"],
            "auroraInstallerCommit": installer["commit"],
        },
        "models": models,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="Build or validate NullG v0.1 Schema-5 aurora-installer catalog."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Write catalogs/nullg-v0.1.schema5.json")
    mode.add_argument("--check", action="store_true", help="Verify catalogs/nullg-v0.1.schema5.json matches sources.lock.json")
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "catalogs" / "nullg-v0.1.schema5.json",
        help="Target catalog path",
    )
    args = parser.parse_args()

    catalog = build_catalog(repo_root)
    rendered = json.dumps(catalog, indent=2) + "\n"

    if args.generate:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        enabled_cnt = sum(1 for m in catalog["models"] if m["status"] == "enabled")
        disabled_cnt = sum(1 for m in catalog["models"] if m["status"] == "disabled")
        print(
            f"PASS: wrote Schema-5 catalog {args.output} "
            f"({enabled_cnt} enabled, {disabled_cnt} hard-blocked M3 Max)"
        )
        return 0

    if not args.output.is_file():
        print(f"FAIL: catalog file missing: {args.output}", file=sys.stderr)
        return 1

    actual = args.output.read_text(encoding="utf-8")
    if actual != rendered:
        print(
            f"FAIL: {args.output} drifted from sources.lock.json + catalogs/supported-models.json "
            "(run `python3 catalogs/build_schema5_catalog.py --generate`)",
            file=sys.stderr,
        )
        return 1

    enabled_ids = {m["deviceIdentifier"] for m in catalog["models"] if m["status"] == "enabled"}
    disabled_ids = {m["deviceIdentifier"] for m in catalog["models"] if m["status"] == "disabled"}
    if MANDATORY_BLOCKED_M3_MAX & enabled_ids:
        print("FAIL: M3 Max T6031/T6034 board is enabled in Schema-5 catalog!", file=sys.stderr)
        return 1
    if not MANDATORY_BLOCKED_M3_MAX.issubset(disabled_ids):
        print("FAIL: M3 Max T6031/T6034 boards must be explicitly disabled in catalog!", file=sys.stderr)
        return 1

    print(
        f"PASS: verified Schema-5 catalog {args.output} "
        f"({len(enabled_ids)} qualified enabled, {len(disabled_ids)} M3 Max T6031/T6034 hard-blocked)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
