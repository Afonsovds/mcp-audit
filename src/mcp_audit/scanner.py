"""Walks a path, runs the right analyzers on each file and collects the findings."""

from __future__ import annotations

import json
from pathlib import Path

from . import poisoning
from .js_analyzer import analyze_js
from .models import Finding, ScanResult
from .py_analyzer import analyze_python
from .secrets import find_secrets

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", ".tox", "dist", "build",
    ".mypy_cache", ".pytest_cache", "site-packages", ".idea", ".vscode",
}
PY_EXT = {".py"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
CONFIG_EXT = {".yml", ".yaml", ".toml", ".ini", ".cfg"}
MANIFEST_HINTS = ("mcp", "manifest", "server", "tools", "claude_desktop_config")
IGNORED_JSON = {"package.json", "package-lock.json", "tsconfig.json"}
MAX_BYTES = 2_000_000
DESCRIPTION_KEYS = {"description", "instructions"}


def _kind(path: Path) -> str | None:
    name = path.name.lower()
    if path.suffix.lower() in PY_EXT:
        return "python"
    if path.suffix.lower() in JS_EXT:
        return "js"
    if path.suffix.lower() == ".json":
        if name not in IGNORED_JSON and any(hint in name for hint in MANIFEST_HINTS):
            return "manifest"
        return None
    if name == ".env" or name.startswith(".env.") or path.suffix.lower() in CONFIG_EXT:
        return "config"
    return None


def _line_of(source: str, value: str) -> int:
    for needle in (value[:40], json.dumps(value[:40])[1:-1]):
        index = source.find(needle)
        if index >= 0:
            return source.count("\n", 0, index) + 1
    return 1


def _walk_json(node: object, source: str, file: str, out: list[Finding]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in DESCRIPTION_KEYS and isinstance(value, str):
                out.extend(poisoning.analyze_text(value, file, _line_of(source, value)))
            else:
                _walk_json(value, source, file, out)
    elif isinstance(node, list):
        for item in node:
            _walk_json(item, source, file, out)


def _analyze_file(path: Path, rel: str, kind: str, all_functions: bool) -> list[Finding]:
    source = path.read_text(encoding="utf-8", errors="replace")
    findings: list[Finding] = []
    if kind == "python":
        findings += analyze_python(source, rel, all_functions=all_functions)
    elif kind == "js":
        findings += analyze_js(source, rel)
    elif kind == "manifest":
        _walk_json(json.loads(source), source, rel, findings)
    findings += find_secrets(source, rel)
    return findings


def _candidates(target: Path):
    if target.is_file():
        yield target, target.name
        return
    for path in sorted(target.rglob("*")):
        relative = path.relative_to(target)
        if any(part in SKIP_DIRS for part in relative.parts[:-1]) or not path.is_file():
            continue
        yield path, relative.as_posix()


def scan_path(target: str | Path, all_functions: bool = False) -> ScanResult:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"path not found: {root}")

    result = ScanResult(target=str(root))
    seen: set[Finding] = set()
    for path, rel in _candidates(root):
        kind = _kind(path)
        if kind is None:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                result.skipped.append((rel, "file too large"))
                continue
            found = _analyze_file(path, rel, kind, all_functions)
        except json.JSONDecodeError:
            result.skipped.append((rel, "invalid JSON"))
            continue
        except OSError as exc:
            result.skipped.append((rel, f"unreadable: {exc.strerror or exc}"))
            continue
        result.files_scanned += 1
        seen.update(found)

    result.findings = sorted(seen, key=Finding.sort_key)
    return result
