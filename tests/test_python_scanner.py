import unittest
from pathlib import Path

from sast_lens.scanners.python_ast import scan_python

FIXTURES = Path(__file__).parent / "fixtures"


class PythonScannerTests(unittest.TestCase):
    def test_vulnerable_fixture_triggers_all_python_rules(self):
        source = (FIXTURES / "vulnerable" / "app.py").read_text(encoding="utf-8")
        findings = scan_python(source, "app.py")
        ids = {finding.rule_id for finding in findings}
        expected = {f"SL-PY-{index:03d}" for index in range(1, 11)}
        self.assertEqual(ids, expected)
        self.assertEqual(len(findings), 11)  # SL-PY-002 appears twice
        for finding in findings:
            self.assertGreater(finding.line, 0)
            self.assertGreater(finding.column, 0)
            self.assertTrue(finding.snippet)
            self.assertTrue(finding.cwe.startswith("CWE-"))

    def test_secret_finding_is_redacted(self):
        source = (FIXTURES / "vulnerable" / "app.py").read_text(encoding="utf-8")
        secrets = [f for f in scan_python(source, "app.py") if f.rule_id == "SL-PY-006"]
        self.assertEqual(len(secrets), 1)
        self.assertNotIn("s3cr3t-prod-password-2026", secrets[0].snippet)
        self.assertIn("***", secrets[0].snippet)
        self.assertIn("DB_PASSWORD", secrets[0].message)

    def test_clean_fixture_has_no_findings(self):
        source = (FIXTURES / "clean" / "app.py").read_text(encoding="utf-8")
        self.assertEqual(scan_python(source, "app.py"), [])

    def test_sql_building_variants(self):
        source = """
def a(cursor, user):
    cursor.execute("SELECT * FROM t WHERE id = %s" % user)

def b(cursor, user):
    cursor.execute("SELECT * FROM t WHERE id = {}".format(user))

def c(cursor, user):
    cursor.execute("SELECT * FROM t WHERE id = '" + user + "'")

def d(cursor, user):
    cursor.execute("SELECT * FROM t WHERE id = %s", (user,))
"""
        findings = [f for f in scan_python(source, "x.py") if f.rule_id == "SL-PY-005"]
        self.assertEqual(len(findings), 3)
        joined = " ".join(f.message for f in findings)
        self.assertIn("% formatting", joined)
        self.assertIn(".format()", joined)
        self.assertIn("string concatenation", joined)

    def test_safe_yaml_loader_is_not_flagged(self):
        source = (
            "import yaml\n"
            "def load(raw):\n"
            "    return yaml.load(raw, Loader=yaml.SafeLoader)\n"
        )
        self.assertEqual(scan_python(source, "x.py"), [])

    def test_inline_and_previous_line_suppression(self):
        source = (
            "def f(user):\n"
            "    eval(user)  # sast-lens: ignore\n"
            "    eval(user)  # sast-lens: ignore[SL-PY-001]\n"
            "    eval(user)  # sast-lens: ignore[SL-PY-002]\n"
            "    # sast-lens: ignore\n"
            "    os.system(user)\n"
        )
        findings = scan_python(source, "x.py")
        self.assertEqual([(f.rule_id, f.line) for f in findings], [("SL-PY-001", 4)])

    def test_chmod_permissions(self):
        source = (
            "import os\n"
            "os.chmod('a', 0o755)\n"
            "os.chmod('b', 0o666)\n"
        )
        findings = scan_python(source, "x.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SL-PY-010")
        self.assertEqual(findings[0].line, 3)

    def test_syntax_error_raises(self):
        with self.assertRaises(SyntaxError):
            scan_python("def broken(:\n", "broken.py")


if __name__ == "__main__":
    unittest.main()
