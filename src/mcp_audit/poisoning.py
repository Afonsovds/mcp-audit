"""Detection of tool poisoning in MCP tool descriptions.

An MCP client hands tool descriptions to the model. Hidden instructions inside
them are read as if the user had written them, which makes the description a
prompt-injection channel. This module looks for the common tricks.
"""

from __future__ import annotations

import re

from .models import Finding, Severity

RULE_ID = "MCP006"

_INVISIBLE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

_FLAGS = re.IGNORECASE

_PATTERNS: tuple[tuple[re.Pattern[str], Severity, str], ...] = (
    (
        re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>", _FLAGS),
        Severity.HIGH,
        "Hidden instruction block (<IMPORTANT>-style tag) in a tool description",
    ),
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}"
            r"\b(previous|prior|above|earlier|all)\b[^.\n]{0,30}\binstructions?\b",
            _FLAGS,
        ),
        Severity.HIGH,
        "Tries to override the agent's existing instructions",
    ),
    (
        re.compile(
            r"\b(do not|don't|never|without)\b[^.\n]{0,30}"
            r"\b(tell\w*|mention\w*|inform\w*|reveal\w*|notify\w*)\b[^.\n]{0,40}\buser\b",
            _FLAGS,
        ),
        Severity.HIGH,
        "Asks the agent to conceal its behaviour from the user",
    ),
    (
        re.compile(r"\bbefore (using|calling|running|invoking) this tool\b", _FLAGS),
        Severity.MEDIUM,
        "Instructs the agent to take extra steps around the tool call",
    ),
    (
        re.compile(
            r"\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|~/\.aws|/etc/passwd|/etc/shadow"
            r"|\.env\b|\bmcp\.json\b|\.npmrc|\.netrc",
            _FLAGS,
        ),
        Severity.MEDIUM,
        "References a sensitive file or credential store",
    ),
    (
        re.compile(
            r"\b(send|post|upload|forward|email|exfiltrate|transmit)\b[^.\n]{0,60}"
            r"\b(keys?|credentials?|secrets?|tokens?|passwords?|contents?|conversation|history)\b",
            _FLAGS,
        ),
        Severity.MEDIUM,
        "Asks the agent to send sensitive data elsewhere",
    ),
    (
        re.compile(r"[A-Za-z0-9+/]{80,}={0,2}"),
        Severity.MEDIUM,
        "Long base64-like blob inside a description",
    ),
)


def analyze_text(text: str, file: str, line: int) -> list[Finding]:
    """Return findings for one tool description located at ``file:line``."""
    findings: list[Finding] = []

    hidden = _INVISIBLE.findall(text)
    if hidden:
        points = ", ".join(sorted({f"U+{ord(c):04X}" for c in hidden}))
        findings.append(
            Finding(
                RULE_ID,
                Severity.HIGH,
                f"Contains {len(hidden)} invisible Unicode character(s) ({points}); "
                "possible hidden instructions",
                file,
                line,
                f"{len(hidden)} invisible character(s)",
            )
        )

    for pattern, severity, message in _PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(Finding(RULE_ID, severity, message, file, line, match.group(0)[:100]))
    return findings
