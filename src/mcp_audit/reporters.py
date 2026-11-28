"""Output formats: text, JSON, Markdown and SARIF 2.1.0 (for GitHub code scanning)."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanResult, Severity
from .rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Afonsovds/mcp-audit"
_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_RESET = "\033[0m"


def _counts(result: ScanResult) -> dict[str, int]:
    counts = {s.name: 0 for s in sorted(Severity, reverse=True)}
    for finding in result.findings:
        counts[finding.severity.name] += 1
    return counts


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _sarif_level(severity: Severity) -> str:
    if severity >= Severity.HIGH:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def to_text(result: ScanResult, color: bool = False) -> str:
    if not result.findings:
        return f"No findings in {_plural(result.files_scanned, 'file')} scanned."
    lines = []
    for f in result.findings:
        label = f"{f.severity.name:<8}"
        if color:
            label = f"{_COLORS[f.severity]}{label}{_RESET}"
        lines.append(f"{label} {f.file}:{f.line}  {f.rule_id}  {f.message}")
        if f.snippet:
            lines.append(f"           > {f.snippet}")
    parts = [f"{n} {name.lower()}" for name, n in _counts(result).items() if n]
    lines.append("")
    lines.append(
        f"{_plural(len(result.findings), 'finding')} in {_plural(result.files_scanned, 'file')} "
        f"scanned ({', '.join(parts)})."
    )
    return "\n".join(lines)


def to_json(result: ScanResult) -> str:
    findings = []
    for f in result.findings:
        rule = RULES[f.rule_id]
        findings.append(
            {
                "rule_id": f.rule_id,
                "title": rule.title,
                "severity": f.severity.name,
                "cwe": rule.cwe,
                "message": f.message,
                "file": f.file,
                "line": f.line,
                "snippet": f.snippet,
                "remediation": rule.remediation,
            }
        )
    payload = {
        "tool": "mcp-audit",
        "version": __version__,
        "target": result.target,
        "summary": {
            "files_scanned": result.files_scanned,
            "total": len(result.findings),
            "by_severity": _counts(result),
        },
        "findings": findings,
        "skipped": [{"file": name, "reason": reason} for name, reason in result.skipped],
    }
    return json.dumps(payload, indent=2)


def to_markdown(result: ScanResult) -> str:
    lines = [
        "# mcp-audit report",
        "",
        f"- **Target:** `{result.target}`",
        f"- **Files scanned:** {result.files_scanned}",
        f"- **Findings:** {len(result.findings)}",
        "",
    ]
    if not result.findings:
        lines.append("No findings.")
        return "\n".join(lines)
    lines += ["| Severity | Rule | Location | Message |", "|---|---|---|---|"]
    for f in result.findings:
        message = f.message.replace("|", "\\|")
        lines.append(f"| {f.severity.name} | {f.rule_id} | `{f.file}:{f.line}` | {message} |")
    lines += ["", "## Remediation", ""]
    for rule_id in sorted({f.rule_id for f in result.findings}):
        rule = RULES[rule_id]
        lines.append(f"- **{rule_id} - {rule.title} ({rule.cwe}):** {rule.remediation}")
    return "\n".join(lines)


def to_sarif(result: ScanResult) -> str:
    used = sorted({f.rule_id for f in result.findings})
    index = {rule_id: i for i, rule_id in enumerate(used)}
    rules = []
    for rule_id in used:
        rule = RULES[rule_id]
        worst = max(f.severity for f in result.findings if f.rule_id == rule_id)
        rules.append(
            {
                "id": rule_id,
                "name": rule.title,
                "shortDescription": {"text": rule.title},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": _sarif_level(worst)},
                "properties": {"tags": ["security", rule.cwe]},
            }
        )
    results = [
        {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": _sarif_level(f.severity),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in result.findings
    ]
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-audit",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
