"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .models import ScanResult, Severity
from .reporters import to_json, to_markdown, to_sarif, to_text
from .rules import RULES
from .scanner import scan_path

FORMATS = ("text", "json", "markdown", "sarif")


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Static security auditor for Model Context Protocol (MCP) servers. "
        "Only scan code you own or are authorised to review.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a file or directory")
    scan.add_argument("path", help="file or directory to scan")
    scan.add_argument("-f", "--format", choices=FORMATS, default="text", help="report format")
    scan.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    scan.add_argument("--fail-on", type=_severity, metavar="LEVEL",
                      help="exit with status 1 if a finding at or above LEVEL exists "
                           "(info, low, medium, high, critical)")
    scan.add_argument("--min-severity", type=_severity, default=Severity.INFO, metavar="LEVEL",
                      help="hide findings below LEVEL")
    scan.add_argument("--all-functions", action="store_true",
                      help="treat the parameters of every Python function as untrusted, "
                           "not only those of MCP tools")

    sub.add_parser("rules", help="list the rules")
    return parser


def _render(result: ScanResult, fmt: str, color: bool) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "markdown":
        return to_markdown(result)
    if fmt == "sarif":
        return to_sarif(result)
    return to_text(result, color=color)


def _print_rules() -> None:
    for rule in RULES.values():
        print(f"{rule.id}  {rule.cwe:<9} {rule.title}")
        print(f"          fix: {rule.remediation}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "rules":
        _print_rules()
        return 0

    try:
        result = scan_path(args.path, all_functions=args.all_functions)
    except FileNotFoundError:
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2

    result.findings = [f for f in result.findings if f.severity >= args.min_severity]
    report = _render(result, args.format, color=sys.stdout.isatty() and not args.output)

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report + "\n", encoding="utf-8")
        print(f"Report written to {out}", file=sys.stderr)
    else:
        print(report)

    for name, reason in result.skipped:
        print(f"warning: skipped {name} ({reason})", file=sys.stderr)

    if args.fail_on is not None and any(f.severity >= args.fail_on for f in result.findings):
        return 1
    return 0


def run() -> int:
    """Console entry point: like main(), but quiet when the reader closes the pipe."""
    try:
        return main()
    except BrokenPipeError:
        # e.g. `mcp-audit scan . | head`; stop Python flushing into the dead pipe at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
