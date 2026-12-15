import unittest
from pathlib import Path

from sast_lens.scanners.regex_scanner import scan_regex

FIXTURES = Path(__file__).parent / "fixtures"
VULNERABLE = FIXTURES / "vulnerable"
CLEAN = FIXTURES / "clean"


def scan_fixture(directory: Path, name: str):
    return scan_regex((directory / name).read_text(encoding="utf-8"), name)


class RegexScannerTests(unittest.TestCase):
    def test_javascript_fixture(self):
        findings = scan_fixture(VULNERABLE, "web.js")
        self.assertEqual(
            {f.rule_id for f in findings},
            {"SL-JS-001", "SL-JS-002", "SL-JS-003"},
        )

    def test_go_fixture(self):
        findings = scan_fixture(VULNERABLE, "main.go")
        self.assertEqual(
            {f.rule_id for f in findings},
            {"SL-GO-001", "SL-GO-002", "SL-GO-003"},
        )

    def test_php_fixture(self):
        findings = scan_fixture(VULNERABLE, "legacy.php")
        self.assertEqual(
            {f.rule_id for f in findings},
            {f"SL-PHP-{index:03d}" for index in range(1, 6)},
        )

    def test_secret_fixture(self):
        findings = scan_fixture(VULNERABLE, "secrets.env")
        self.assertEqual(
            {f.rule_id for f in findings},
            {f"SL-SEC-{index:03d}" for index in range(1, 6)},
        )

    def test_secret_values_are_redacted(self):
        findings = scan_fixture(VULNERABLE, "secrets.env")
        raw_text = (VULNERABLE / "secrets.env").read_text(encoding="utf-8")
        # Built by concatenation so this test file does not itself look like
        # leaked credentials when the repository is self-scanned.
        secrets = [
            "AKIA" + "7Q2X9LM4R8TZ3W5V",
            "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
            "xoxb-" + "123456789012-abcdefghijkl",
            "a8f5f167" + "f44f4964e6c998dee827110c",
        ]
        self.assertTrue(all(secret in raw_text for secret in secrets))
        for finding in findings:
            for secret in secrets:
                self.assertNotIn(secret, finding.snippet)
                self.assertNotIn(secret, finding.message)
            self.assertIn("***", finding.snippet)

    def test_clean_fixtures_have_no_findings(self):
        for name in ("web.js", "main.go", "legacy.php", "app.py"):
            with self.subTest(name=name):
                self.assertEqual(scan_fixture(CLEAN, name), [])

    def test_child_process_context_is_required(self):
        source = "const match = /abc/.exec(text);\nconst out = 'x'.replace(/a/, 'b');\n"
        self.assertEqual(scan_regex(source, "util.js"), [])

    def test_comments_are_ignored(self):
        source = "// eval(user_input)\n/* innerHTML = data */\n"
        self.assertEqual(scan_regex(source, "comments.js"), [])

    def test_placeholders_are_ignored(self):
        source = (
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
            'password = "example-password-1234567890"\n'
            "api_key = 'your_api_key_placeholder_value'\n"
        )
        self.assertEqual(scan_regex(source, "config.env"), [])

    def test_inline_suppression(self):
        source = (
            "eval(userInput);  // sast-lens: ignore[SL-JS-002]\n"
            "innerHTML = userInput;  // sast-lens: ignore\n"
            "eval(other);\n"
        )
        findings = scan_regex(source, "x.js")
        self.assertEqual([(f.rule_id, f.line) for f in findings], [("SL-JS-002", 3)])

    def test_extensions_limit_rules(self):
        # The Go shell pattern must not fire inside a .js file.
        source = 'exec.Command("sh", "-c", cmd)\n'
        self.assertEqual(scan_regex(source, "x.js"), [])


if __name__ == "__main__":
    unittest.main()
