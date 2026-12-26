#!/usr/bin/env python3
"""Static provenance, secret, credential, and PII hygiene scanner for Problem #17209."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules"}
FORBIDDEN_FILENAMES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"}
FORBIDDEN_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("clawhunt_agent_key", re.compile(r"\bcph_[A-Za-z0-9_-]{8,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("openai_api_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

REAL_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SAFE_SYNTHETIC_DOMAINS = {"example.invalid", "example.com", "example.org", "example.test"}

# Real US SSNs never start with 000, 666, or 900-999
REAL_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
# Literal 16-digit card numbers (excluding synthetic 4111-1111-... if dynamically constructed)
LITERAL_CARD_RE = re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[ -]\d{4}[ -]\d{4}[ -]\d{4}\b")


def scan_root(root: Path) -> list[str]:
    findings: list[str] = []

    prov_file = root / "RIGHTS_AND_PROVENANCE.md"
    if not prov_file.is_file():
        findings.append("MISSING: RIGHTS_AND_PROVENANCE.md not found at package root")
    else:
        prov_text = prov_file.read_text(encoding="utf-8", errors="replace")
        for required_marker in ("SPDX", "Apache-2.0", "python:3.12-slim", "Zero Real PII"):
            if required_marker not in prov_text:
                findings.append(
                    f"PROVENANCE_INCOMPLETE: '{required_marker}' missing from RIGHTS_AND_PROVENANCE.md"
                )

    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_dir():
            continue

        rel = path.relative_to(root)
        name = path.name
        if name in FORBIDDEN_FILENAMES or name.startswith(".env."):
            findings.append(f"FORBIDDEN_FILE: {rel}")
            continue
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            findings.append(f"FORBIDDEN_ARTIFACT_EXTENSION: {rel}")
            continue

        # Do not self-flag regex pattern definitions inside this scanner script
        if path.resolve() == Path(__file__).resolve():
            continue

        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        for label, regex in SECRET_PATTERNS:
            for match in regex.finditer(content):
                findings.append(f"SECRET_PATTERN ({label}) in {rel}: {match.group(0)[:24]}...")

        for match in REAL_EMAIL_RE.finditer(content):
            domain = match.group(1).lower()
            is_synthetic = (
                domain in SAFE_SYNTHETIC_DOMAINS
                or domain.endswith((".example.test", ".example.invalid", ".example.com", ".invalid"))
            )
            if not is_synthetic:
                findings.append(f"POTENTIAL_REAL_EMAIL in {rel}: {match.group(0)}")

        for match in REAL_SSN_RE.finditer(content):
            findings.append(f"POTENTIAL_REAL_SSN in {rel}: {match.group(0)}")

        for match in LITERAL_CARD_RE.finditer(content):
            findings.append(f"POTENTIAL_LITERAL_CARD in {rel}: {match.group(0)}")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan Harbor package for provenance & secret hygiene.")
    parser.add_argument("--root", default=".", help="Root directory to scan.")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    findings = scan_root(root)
    if findings:
        print(f"HYGIENE SCAN FAILED ({len(findings)} findings):", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(f"HYGIENE SCAN PASSED: 0 findings under {root} (RIGHTS_AND_PROVENANCE.md verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
