import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from mcp_audit.cli import main

VULNERABLE = '@mcp.tool()\ndef ping(host: str):\n    return os.system(f"ping {host}")\n'


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def project(self, content):
        (self.root / "server.py").write_text(content, encoding="utf-8")
        return str(self.root)

    def test_exit_code_is_one_when_findings_reach_threshold(self):
        code, out, _ = run_cli("scan", self.project(VULNERABLE), "--fail-on", "high")
        self.assertEqual(code, 1)
        self.assertIn("MCP001", out)

    def test_exit_code_is_zero_when_findings_are_below_threshold(self):
        (self.root / "run.py").write_text("uvicorn.run(app, host='0.0.0.0')\n", encoding="utf-8")
        code, _, _ = run_cli("scan", str(self.root), "--fail-on", "high")
        self.assertEqual(code, 0)

    def test_default_never_fails_the_build(self):
        code, _, _ = run_cli("scan", self.project(VULNERABLE))
        self.assertEqual(code, 0)

    def test_clean_project_exits_zero(self):
        code, out, _ = run_cli("scan", self.project("x = 1\n"), "--fail-on", "low")
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_missing_path_exits_two(self):
        code, _, err = run_cli("scan", str(self.root / "nope"))
        self.assertEqual(code, 2)
        self.assertIn("not found", err.lower())

    def test_writes_sarif_to_file(self):
        target = self.root / "out" / "report.sarif"
        code, _, _ = run_cli("scan", self.project(VULNERABLE), "--format", "sarif", "-o", str(target))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_min_severity_filters_output(self):
        (self.root / "run.py").write_text("uvicorn.run(app, host='0.0.0.0')\n", encoding="utf-8")
        _, out, _ = run_cli("scan", str(self.root), "--min-severity", "high")
        self.assertIn("No findings", out)

    def test_rules_command_lists_the_catalogue(self):
        code, out, _ = run_cli("rules")
        self.assertEqual(code, 0)
        for rule_id in ("MCP001", "MCP006", "MCP008"):
            self.assertIn(rule_id, out)


if __name__ == "__main__":
    unittest.main()


class PipeTests(unittest.TestCase):
    def test_closed_stdout_pipe_does_not_print_a_traceback(self):
        import os
        import subprocess
        import sys

        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, PYTHONPATH=str(root / "src"))
        proc = subprocess.Popen(
            [sys.executable, "-m", "mcp_audit", "scan", str(root / "examples" / "vulnerable_server.py")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True,
        )
        proc.stdout.close()  # like `mcp-audit ... | head -0`
        stderr = proc.stderr.read()
        proc.wait()
        proc.stderr.close()
        self.assertNotIn("Traceback", stderr)
