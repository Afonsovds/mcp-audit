"""Static analysis of Python MCP servers.

The analyzer finds functions registered as MCP tools, treats their parameters as
attacker-controlled ("tainted"), follows that taint through assignments and then
reports when it reaches a dangerous operation (a shell, a SQL engine, the file
system, an outbound HTTP request or dynamic code execution).

It is a deliberately small, readable taint tracker: it works inside one function
at a time and is a triage aid, not a proof. Every finding should be confirmed by
hand before it is reported to anyone.
"""

from __future__ import annotations

import ast

from . import poisoning
from .models import Finding, Severity

TOOL_DECORATORS = {"tool", "call_tool"}
IGNORED_PARAMS = {"self", "cls", "ctx", "context"}
# Calls whose result is considered clean even when their input is tainted.
SAFE_CALLS = {"int", "float", "bool", "len", "quote", "basename", "escape"}

COMMAND_FUNCS = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw"}
SQL_FUNCS = {"text", "sa.text", "sqlalchemy.text"}
FILE_FUNCS = {
    "open", "io.open", "codecs.open", "os.remove", "os.unlink", "os.rmdir", "os.removedirs",
    "os.listdir", "os.scandir", "os.makedirs", "os.mkdir", "os.rename", "os.replace", "os.walk",
    "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move",
}
PATH_METHODS = {
    "read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "iterdir",
    "rmdir", "mkdir", "rename", "touch",
}
HTTP_PREFIXES = ("requests.", "httpx.", "urllib.request.", "aiohttp.", "session.", "client.",
                 "self.session.", "self.client.")
HTTP_METHODS = {"get", "post", "put", "delete", "head", "patch", "request", "urlopen"}
CODE_EXEC_FUNCS = {"eval", "exec", "pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads",
                   "dill.loads"}
ALL_INTERFACES = {"0.0.0.0", "::"}


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value) or '?'}.{node.attr}"
    return "?"


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _sources(node: ast.AST, taint: dict[str, set[str]]) -> set[str]:
    """Original tool parameters whose data can reach ``node``."""
    if isinstance(node, ast.Name):
        return set(taint.get(node.id, ()))
    if isinstance(node, ast.Call) and _last(_dotted(node.func)) in SAFE_CALLS:
        return set()
    found: set[str] = set()
    for child in ast.iter_child_nodes(node):
        found |= _sources(child, taint)
    return found


def _target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for elt in target.elts for n in _target_names(elt)]
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _propagate(fn: ast.AST, taint: dict[str, set[str]]) -> None:
    """Spread taint through assignments until nothing changes."""
    changed = True
    while changed:
        changed = False
        for node in ast.walk(fn):
            pairs: list[tuple[list[str], ast.AST | None]] = []
            if isinstance(node, ast.Assign):
                pairs = [([n for t in node.targets for n in _target_names(t)], node.value)]
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
                pairs = [(_target_names(node.target), node.value)]
            elif isinstance(node, ast.NamedExpr):
                pairs = [(_target_names(node.target), node.value)]
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                pairs = [(_target_names(node.target), node.iter)]
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                pairs = [
                    (_target_names(item.optional_vars), item.context_expr)
                    for item in node.items
                    if item.optional_vars is not None
                ]
            for names, value in pairs:
                if value is None:
                    continue
                origin = _sources(value, taint)
                if not origin:
                    continue
                for name in names:
                    known = taint.setdefault(name, set())
                    if not origin <= known:
                        known |= origin
                        changed = True


def _call_names(fn: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            names.add(_last(_dotted(node.func)))
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def _validates_path(fn: ast.AST) -> bool:
    names = _call_names(fn)
    if names & {"is_relative_to", "relative_to", "commonpath", "commonprefix"}:
        return True
    return bool(names & {"resolve", "realpath"}) and "startswith" in names


def _validates_url(fn: ast.AST) -> bool:
    names = _call_names(fn)
    return bool(names & {"urlparse", "urlsplit"}) and bool(names & {"hostname", "netloc"})


def _is_tool(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for deco in fn.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        if _last(_dotted(target)) in TOOL_DECORATORS:
            return True
    return False


def _parameters(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    args = fn.args
    every = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg:
        every.append(args.vararg)
    if args.kwarg:
        every.append(args.kwarg)
    names = set()
    for arg in every:
        annotated = _dotted(arg.annotation) if arg.annotation is not None else ""
        if arg.arg in IGNORED_PARAMS or _last(annotated) == "Context":
            continue
        names.add(arg.arg)
    return names


class _Collector:
    def __init__(self, filename: str, lines: list[str]) -> None:
        self.filename = filename
        self.lines = lines
        self.findings: dict[tuple, Finding] = {}

    def add(self, rule: str, severity: Severity, message: str, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        snippet = self.lines[line - 1].strip()[:160] if 0 < line <= len(self.lines) else ""
        key = (rule, line, message)
        self.findings.setdefault(key, Finding(rule, severity, message, self.filename, line, snippet))

    def add_all(self, findings: list[Finding]) -> None:
        for f in findings:
            self.findings.setdefault((f.rule_id, f.line, f.message), f)


def _describe(origin: set[str]) -> str:
    return ", ".join(sorted(origin))


def _check_call(node: ast.Call, taint: dict, fn: ast.AST, out: _Collector) -> None:
    name = _dotted(node.func)
    last = _last(name)
    first = node.args[0] if node.args else None
    first_src = _sources(first, taint) if first is not None else set()
    any_src: set[str] = set()
    for arg in node.args:
        any_src |= _sources(arg, taint)

    # MCP001 command injection
    shell_true = any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    )
    if first_src and (
        name in COMMAND_FUNCS
        or (name.startswith("subprocess.") and last in SUBPROCESS_FUNCS and shell_true)
    ):
        out.add("MCP001", Severity.CRITICAL,
                f"Tool input ({_describe(first_src)}) reaches a shell command", node)

    # MCP002 SQL injection
    if first_src and ("." in name and last in SQL_METHODS or name in SQL_FUNCS):
        out.add("MCP002", Severity.HIGH,
                f"Tool input ({_describe(first_src)}) is used to build a SQL statement", node)

    # MCP003 path traversal
    if not _validates_path(fn):
        if name in FILE_FUNCS and any_src:
            out.add("MCP003", Severity.HIGH,
                    f"Tool input ({_describe(any_src)}) is used as a file path without validation", node)
        elif isinstance(node.func, ast.Attribute) and last in PATH_METHODS:
            receiver = _sources(node.func.value, taint)
            if receiver:
                out.add("MCP003", Severity.HIGH,
                        f"Tool input ({_describe(receiver)}) is used as a file path without validation",
                        node)

    # MCP004 SSRF
    if (name.startswith(HTTP_PREFIXES) and last in HTTP_METHODS) or last == "urlopen":
        url = node.args[1] if last == "request" and len(node.args) > 1 else first
        url_src = _sources(url, taint) if url is not None else set()
        if url_src and not _validates_url(fn):
            out.add("MCP004", Severity.MEDIUM,
                    f"Tool input ({_describe(url_src)}) controls the URL of an outbound request", node)

    # MCP005 dynamic code execution / unsafe deserialisation
    if name in CODE_EXEC_FUNCS and any_src:
        out.add("MCP005", Severity.CRITICAL,
                f"Tool input ({_describe(any_src)}) is evaluated or deserialised unsafely", node)


def _string(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _check_descriptions(fn: ast.FunctionDef | ast.AsyncFunctionDef, out: _Collector) -> None:
    body = fn.body
    if body and isinstance(body[0], ast.Expr):
        text = _string(body[0].value)
        if text is not None:
            out.add_all(poisoning.analyze_text(text, out.filename, body[0].value.lineno))
    for deco in fn.decorator_list:
        if isinstance(deco, ast.Call):
            for kw in deco.keywords:
                text = _string(kw.value)
                if kw.arg in {"description", "instructions"} and text is not None:
                    out.add_all(poisoning.analyze_text(text, out.filename, kw.value.lineno))
    for node in ast.walk(fn.args):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                text = _string(kw.value)
                if kw.arg == "description" and text is not None:
                    out.add_all(poisoning.analyze_text(text, out.filename, kw.value.lineno))


def _check_module_level(tree: ast.AST, out: _Collector) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                text = _string(kw.value)
                if kw.arg in {"host", "hostname"} and text in ALL_INTERFACES:
                    out.add("MCP007", Severity.MEDIUM,
                            "Server is configured to listen on all network interfaces", kw.value)
                if _last(_dotted(node.func)) == "Tool" and kw.arg == "description" and text is not None:
                    out.add_all(poisoning.analyze_text(text, out.filename, kw.value.lineno))
        elif isinstance(node, ast.Assign) and _string(node.value) in ALL_INTERFACES:
            if any(isinstance(t, ast.Attribute) and t.attr in {"host", "hostname"} for t in node.targets):
                out.add("MCP007", Severity.MEDIUM,
                        "Server is configured to listen on all network interfaces", node.value)


def analyze_python(source: str, filename: str, all_functions: bool = False) -> list[Finding]:
    """Analyse one Python file. Returns an empty list if it cannot be parsed."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []

    out = _Collector(filename, source.splitlines())
    _check_module_level(tree, out)

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tool = _is_tool(fn)
        if tool:
            _check_descriptions(fn, out)
        if not (tool or all_functions):
            continue
        taint = {name: {name} for name in _parameters(fn)}
        if not taint:
            continue
        _propagate(fn, taint)
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                _check_call(node, taint, fn, out)

    return sorted(out.findings.values(), key=Finding.sort_key)
