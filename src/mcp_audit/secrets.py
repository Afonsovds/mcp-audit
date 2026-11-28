"""Hard-coded secret detection. Matched values are never echoed back in reports."""

from __future__ import annotations

import re

from .models import Finding, Severity

RULE_ID = "MCP008"

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("API key (sk- style)", re.compile(r"\bsk-[A-Za-z0-9_-]{32,}\b")),
    (
        "private key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
)


def _redact(value: str) -> str:
    return value[:4] + "...[redacted]"


def find_secrets(text: str, file: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for label, pattern in _PATTERNS:
            for match in pattern.finditer(line):
                snippet = line.replace(match.group(0), _redact(match.group(0))).strip()
                findings.append(
                    Finding(
                        RULE_ID,
                        Severity.HIGH,
                        f"Possible {label} committed in source (value redacted)",
                        file,
                        number,
                        snippet[:160],
                    )
                )
    return findings
