import json
import unittest

from mcp_audit.models import Finding, ScanResult, Severity
from mcp_audit.reporters import to_json, to_markdown, to_sarif, to_text


def sample():
    return ScanResult(
        target="demo",
        files_scanned=2,
        findings=[
            Finding("MCP001", Severity.CRITICAL, "User input reaches a shell.", "pkg/server.py", 3, "os.system(cmd)"),
            Finding("MCP007", Severity.MEDIUM, "Binds to all interfaces.", "pkg/run.py", 9),
        ],
    )


class ReporterTests(unittest.TestCase):
    def test_json_contains_summary_and_findings(self):
        data = json.loads(to_json(sample()))
        self.assertEqual(data["tool"], "mcp-audit")
        self.assertEqual(data["summary"]["total"], 2)
        self.assertEqual(data["summary"]["by_severity"]["CRITICAL"], 1)
        self.assertEqual(data["findings"][0]["rule_id"], "MCP001")
        self.assertEqual(data["findings"][0]["severity"], "CRITICAL")
        self.assertEqual(data["findings"][0]["cwe"], "CWE-78")

    def test_sarif_is_valid_shape(self):
        sarif = json.loads(to_sarif(sample()))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "mcp-audit")
        self.assertEqual({r["id"] for r in run["tool"]["driver"]["rules"]}, {"MCP001", "MCP007"})
        first, second = run["results"]
        self.assertEqual(first["level"], "error")
        self.assertEqual(second["level"], "warning")
        location = first["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "pkg/server.py")
        self.assertEqual(location["region"]["startLine"], 3)

    def test_markdown_has_table_and_locations(self):
        text = to_markdown(sample())
        self.assertIn("| Severity |", text)
        self.assertIn("MCP001", text)
        self.assertIn("pkg/server.py:3", text)

    def test_text_report_lists_findings_and_summary(self):
        text = to_text(sample())
        self.assertIn("pkg/server.py:3", text)
        self.assertIn("MCP001", text)
        self.assertIn("2 findings", text)

    def test_text_report_when_clean(self):
        self.assertIn("No findings", to_text(ScanResult(target="demo", files_scanned=1)))


if __name__ == "__main__":
    unittest.main()
