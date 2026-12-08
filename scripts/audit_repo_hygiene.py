#!/usr/bin/env python3
"""NullG v3.2 Repository Hygiene & Governance Scanner (`CNL-20261207-A518`).

Enforces public repository hygiene across tracked text files:
  1. Zero personal email addresses (only GitHub noreply and upstream org emails),
  2. Zero hardcoded private/RFC1918/Tailscale IPs (allows RFC 5737 TEST-NETs and 127.0.0.1),
  3. Zero local workstation paths (`C:\\Users\\...`, `/Users/...`),
  4. Zero banned marketing buzzwords,
  5. Zero committed secrets or private key blocks,
  6. Zero Phase 1/2 scope creep (`crates/nullg-wm`, `crates/nullg-uki-boot` absent pre-revisit).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

# Assembled cleanly without triggering self-matches
BUZZWORD_RE = re.compile(
    r"\b(" + "sover" + "eign|" + "zero-" + "cloud|" + "local-" + "first)\b",
    re.IGNORECASE,
)
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY"
)
TOKEN_RE = re.compile(
    r"\b(?:ops_eyJ[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
ALLOWED_EMAIL_DOMAINS = (
    "users.noreply.github.com",
    "aurorasilicon.org",
    "openssh.com",
    "example.com",
    "example.org",
)
SYSTEMD_UNIT_SUFFIXES = (
    ".service",
    ".service.tmpl",
    ".timer",
    ".timer.tmpl",
    ".socket",
    ".socket.tmpl",
    ".path",
    ".target",
    ".mount",
    ".scope",
    ".slice",
)
LOCAL_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/[A-Za-z0-9._-]+/)")
IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")

SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".ico", ".svg", ".wasm", ".olean", ".pdf", ".zst", ".gz"}
SKIP_PREFIXES = (".git/", "target/", "lean/.lake/")


def is_forbidden_ipv4(match: re.Match[str]) -> bool:
    a, b, c, d = (int(match.group(i)) for i in range(1, 5))
    if any(x > 255 for x in (a, b, c, d)):
        return False
    # Allow loopback, unspecified, RFC 5737 TEST-NET-1/2/3
    if (a, b, c, d) in {(0, 0, 0, 0), (127, 0, 0, 1)}:
        return False
    if (a, b, c) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}:
        return False
    # Flag RFC 1918 & CGNAT/Tailscale 100.64.0.0/10
    if a == 10:
        return True
    if a == 192 and b == 168:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    return False


def iter_repo_files(root: Path) -> list[Path]:
    res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-co", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    )
    paths: list[Path] = []
    for rel in res.stdout.splitlines():
        rel_posix = rel.replace("\\", "/")
        if any(rel_posix.startswith(p) for p in SKIP_PREFIXES):
            continue
        p = root / rel_posix
        if not p.is_file() or p.suffix.lower() in SKIP_SUFFIXES:
            continue
        paths.append(p)
    return sorted(paths)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    findings: list[str] = []

    # 1. Hard Rule #1: NO Phase 1/2 scope creep before 2026-12-20 revisit
    for forbidden_crate in ("crates/nullg-wm", "crates/nullg-uki-boot"):
        if (root / forbidden_crate).exists():
            findings.append(f"{forbidden_crate}: forbidden Phase 1/2 crate exists before 2026-12-20 Council revisit")

    # 2. Scan all tracked/unignored text files
    for path in iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        for lineno, line in enumerate(text.splitlines(), start=1):
            if PRIVATE_KEY_RE.search(line):
                findings.append(f"{rel}:{lineno}: private key block detected")
            if TOKEN_RE.search(line):
                findings.append(f"{rel}:{lineno}: secret token pattern detected")
            if rel != "scripts/audit_repo_hygiene.py":
                if BUZZWORD_RE.search(line):
                    findings.append(f"{rel}:{lineno}: forbidden marketing buzzword detected")
                if LOCAL_PATH_RE.search(line):
                    findings.append(f"{rel}:{lineno}: hardcoded local workstation path detected")
                for m in EMAIL_RE.finditer(line):
                    email = m.group(0)
                    domain = email.split("@", 1)[1].lower()
                    if domain.endswith(SYSTEMD_UNIT_SUFFIXES):
                        continue
                    if not any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
                        findings.append(f"{rel}:{lineno}: non-allowlisted email '{email}'")
                for m in IPV4_RE.finditer(line):
                    if is_forbidden_ipv4(m):
                        findings.append(f"{rel}:{lineno}: hardcoded private/tailnet IP '{m.group(0)}'")

    if findings:
        print(f"FAIL: {len(findings)} repo hygiene violation(s):", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("PASS: repo hygiene audit clean (0 private IPs, 0 personal emails, 0 secrets, 0 buzzwords, 0 Phase 1/2 scope creep)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
