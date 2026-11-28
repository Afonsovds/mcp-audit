"""Heuristic analysis of JavaScript/TypeScript MCP servers.

This is pattern based (no parser), so it favours obvious, high-signal cases
such as shell commands or SQL built with template literals.
"""

from __future__ import annotations

import re

from . import poisoning
from .models import Finding, Severity

_CMD = re.compile(
    r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_][\w.]*\s*\+)"
)
_SQL_TEMPLATE = re.compile(
    r"`[^`\n]*\b(?:select|insert|update|delete|drop|alter)\b[^`\n]*\$\{[^`\n]*`", re.IGNORECASE
)
_SQL_CONCAT = re.compile(
    r"\.(?:query|execute|run|all|get|exec)\s*\(\s*[\"'][^\"']*\b(?:select|insert|update|delete)\b"
    r"[^\"']*[\"']\s*\+",
    re.IGNORECASE,
)
_FS = re.compile(
    r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
    r"createWriteStream|unlink|unlinkSync|rm|rmSync|readdir|readdirSync)\s*\([^)]*"
    r"\b(?:args|params|input|arguments)\b"
)
_EVAL = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")
_LISTEN = re.compile(r"\.listen\s*\([^)]*[\"']0\.0\.0\.0[\"']|host\s*:\s*[\"']0\.0\.0\.0[\"']")
_DESCRIPTION = re.compile(
    r"(?:\b(?:description|instructions)\s*:|\.describe\()\s*"
    r"(`[^`]*`|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')",
    re.DOTALL,
)


def _validates_paths(source: str) -> bool:
    resolves = "path.resolve(" in source or "realpath" in source
    return resolves and ("startsWith(" in source or "path.relative(" in source)


def analyze_js(source: str, filename: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()
    validated = _validates_paths(source)

    def add(rule: str, severity: Severity, message: str, number: int) -> None:
        findings.append(Finding(rule, severity, message, filename, number, lines[number - 1].strip()[:160]))

    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        if _CMD.search(line):
            add("MCP001", Severity.CRITICAL, "Shell command is built from dynamic text", number)
        if _SQL_TEMPLATE.search(line) or _SQL_CONCAT.search(line):
            add("MCP002", Severity.HIGH, "SQL statement is built from dynamic text", number)
        if not validated and _FS.search(line):
            add("MCP003", Severity.HIGH,
                "Tool arguments are used as a file path without validation (heuristic)", number)
        if _EVAL.search(line):
            add("MCP005", Severity.HIGH, "Dynamic code execution (eval / new Function)", number)
        if _LISTEN.search(line):
            add("MCP007", Severity.MEDIUM, "Server is configured to listen on all network interfaces", number)

    for match in _DESCRIPTION.finditer(source):
        number = source.count("\n", 0, match.start()) + 1
        findings.extend(poisoning.analyze_text(match.group(1)[1:-1], filename, number))

    return sorted(set(findings), key=Finding.sort_key)
