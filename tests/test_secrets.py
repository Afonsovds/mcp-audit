import unittest

from mcp_audit.models import Severity
from mcp_audit.secrets import find_secrets

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GH_TOKEN = "ghp_" + "a" * 36
PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"


class SecretTests(unittest.TestCase):
    def test_detects_aws_access_key_and_never_echoes_it(self):
        found = find_secrets(f'API_KEY = "{AWS_KEY}"\n', "config.py")
        self.assertEqual([(f.rule_id, f.line, f.severity) for f in found], [("MCP008", 1, Severity.HIGH)])
        self.assertNotIn(AWS_KEY, found[0].snippet)
        self.assertNotIn(AWS_KEY, found[0].message)

    def test_detects_github_token(self):
        found = find_secrets(f"token = '{GH_TOKEN}'\n", "config.py")
        self.assertEqual(len(found), 1)

    def test_detects_private_key_header(self):
        found = find_secrets(f"{PEM_HEADER}\nabc\n", "id_rsa")
        self.assertEqual(len(found), 1)

    def test_ordinary_text_is_clean(self):
        self.assertEqual(find_secrets("name = 'demo'\nport = 8000\n", "config.py"), [])


if __name__ == "__main__":
    unittest.main()
