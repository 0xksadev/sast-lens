import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from sast_lens.cli import main
from sast_lens.config import ScanConfig, load_config
from sast_lens.engine import scan_path
from sast_lens.models import Finding
from sast_lens.rules import all_rules

FIXTURES = Path(__file__).parent / "fixtures"
VULNERABLE = FIXTURES / "vulnerable"
CLEAN = FIXTURES / "clean"


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        exit_code = main(argv)
    return exit_code, stdout.getvalue(), stderr.getvalue()


class EngineTests(unittest.TestCase):
    def test_scan_vulnerable_fixtures(self):
        result = scan_path(VULNERABLE)
        self.assertEqual(result.files_scanned, 5)
        self.assertEqual(len(result.findings), 27)
        self.assertEqual(result.parse_errors, [])
        rule_ids = {finding.rule_id for finding in result.findings}
        self.assertTrue({f"SL-PY-{i:03d}" for i in range(1, 11)} <= rule_ids)
        self.assertTrue({f"SL-SEC-{i:03d}" for i in range(1, 6)} <= rule_ids)
        self.assertEqual(len(rule_ids), 26)

    def test_clean_fixtures_have_no_findings(self):
        result = scan_path(CLEAN)
        self.assertEqual(result.files_scanned, 4)
        self.assertEqual(result.findings, [])

    def test_exclude_glob(self):
        result = scan_path(FIXTURES, ScanConfig(exclude_globs=("vulnerable/**",)))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.files_scanned, 4)

    def test_disable_and_min_severity(self):
        config = ScanConfig(
            disabled_rules=frozenset({"SL-PY-001"}),
            min_severity="high",
        )
        result = scan_path(VULNERABLE, config)
        ids = {finding.rule_id for finding in result.findings}
        self.assertNotIn("SL-PY-001", ids)
        self.assertTrue(all(f.severity in ("high", "critical") for f in result.findings))

    def test_syntax_errors_and_binary_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "broken.py").write_text("def broken(:\n", encoding="utf-8")
            (root / "binary.py").write_bytes(b"\x00\x01\x02binary")
            (root / "ok.py").write_text("print('ok')\n", encoding="utf-8")
            result = scan_path(root)
            self.assertEqual(result.files_scanned, 2)
            self.assertEqual(len(result.parse_errors), 1)
            self.assertEqual(result.parse_errors[0]["path"], "broken.py")
            self.assertEqual(result.findings, [])

    def test_finding_fingerprint_is_stable_across_lines(self):
        first = Finding("SL-X", "t", "high", "high", "a.py", 1, 1, "eval(x)", "m", "CWE-95", "o", "r")
        second = Finding("SL-X", "t", "high", "high", "a.py", 9, 1, "eval(x)", "m", "CWE-95", "o", "r")
        self.assertEqual(first.fingerprint, second.fingerprint)

    def test_rule_catalog_metadata_is_complete(self):
        rules = all_rules()
        self.assertEqual(len(rules), 26)
        for rule in rules:
            self.assertRegex(rule.id, r"^SL-[A-Z]{2,3}-\d{3}$")
            self.assertIn(rule.severity, ("low", "medium", "high", "critical"))
            self.assertRegex(rule.cwe, r"^CWE-\d+$")
            self.assertTrue(rule.owasp)
            self.assertTrue(rule.remediation)


class CliTests(unittest.TestCase):
    def test_json_output_and_exit_code(self):
        code, out, err = run_cli(["scan", str(VULNERABLE), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["tool"], "sast-lens")
        self.assertEqual(data["summary"]["total"], 27)
        self.assertEqual(data["summary"]["files_scanned"], 5)
        self.assertEqual(len(data["findings"]), 27)
        self.assertEqual(err, "")

    def test_fail_on_none_and_critical(self):
        code, _, _ = run_cli(["scan", str(VULNERABLE), "--fail-on", "none"])
        self.assertEqual(code, 0)
        code, _, _ = run_cli(["scan", str(VULNERABLE), "--fail-on", "critical"])
        self.assertEqual(code, 1)
        code, _, _ = run_cli(["scan", str(CLEAN), "--format", "json"])
        self.assertEqual(code, 0)

    def test_min_severity_and_disable(self):
        code, out, _ = run_cli(
            [
                "scan", str(VULNERABLE),
                "--format", "json",
                "--min-severity", "high",
                "--disable", "SL-PY-001",
                "--disable", "SL-PY-002",
                "--fail-on", "none",
            ]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        ids = {f["rule_id"] for f in data["findings"]}
        self.assertNotIn("SL-PY-001", ids)
        self.assertNotIn("SL-PY-002", ids)
        self.assertTrue(all(f["severity"] in ("high", "critical") for f in data["findings"]))

    def test_sarif_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.sarif"
            code, out, err = run_cli(
                ["scan", str(VULNERABLE), "--format", "sarif", "-o", str(output)]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("wrote", err)
            sarif = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "sast-lens")
            rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            self.assertEqual(len(rules), 26)
            results = sarif["runs"][0]["results"]
            self.assertEqual(len(results), 27)
            for result in results:
                self.assertIn(result["level"], ("error", "warning", "note"))
                self.assertLess(result["ruleIndex"], len(rules))
                region = result["locations"][0]["physicalLocation"]["region"]
                self.assertGreaterEqual(region["startLine"], 1)
                self.assertIn("primaryLocationLineHash", result["partialFingerprints"])

    def test_markdown_and_text_output(self):
        code, out, _ = run_cli(["scan", str(VULNERABLE), "--format", "markdown", "--fail-on", "none"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("# sast-lens report"))
        self.assertIn("| HIGH |", out)
        self.assertIn("SL-PY-001", out)
        code, text, _ = run_cli(["scan", str(VULNERABLE), "--fail-on", "none", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("SL-PY-001 Code injection", text)
        self.assertIn("27 finding(s)", text)

    def test_baseline_suppresses_existing_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            code, out, _ = run_cli(["scan", str(VULNERABLE), "--format", "json", "--fail-on", "none"])
            self.assertEqual(code, 0)
            baseline.write_text(out, encoding="utf-8")
            code, out2, _ = run_cli(
                [
                    "scan", str(VULNERABLE),
                    "--format", "json",
                    "--baseline", str(baseline),
                ]
            )
            self.assertEqual(code, 0)
            data = json.loads(out2)
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["summary"]["baseline_suppressed"], 27)

    def test_config_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "sast-lens.toml"
            config_path.write_text(
                '[scan]\nmin_severity = "critical"\nfail_on = "none"\nexclude = ["nothing/**"]\n',
                encoding="utf-8",
            )
            config = load_config(config_path)
            self.assertEqual(config.min_severity, "critical")
            self.assertEqual(config.fail_on, "none")
            code, out, _ = run_cli(
                ["scan", str(VULNERABLE), "--config", str(config_path), "--format", "json"]
            )
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertTrue(data["findings"])
            self.assertTrue(all(f["severity"] == "critical" for f in data["findings"]))

    def test_bad_config_and_arguments_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.toml"
            bad.write_text("[scan\n", encoding="utf-8")
            code, _, err = run_cli(["scan", str(VULNERABLE), "--config", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("invalid TOML", err)
        code, _, err = run_cli(["scan", str(CLEAN), "--disable", "SL-NOPE-001"])
        self.assertEqual(code, 2)
        self.assertIn("unknown rule", err)
        code, _, err = run_cli(["scan", "/definitely/not/a/path"])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_rules_command(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("SL-PY-001", out)
        self.assertIn("SL-PHP-005", out)
        code, out_json, _ = run_cli(["rules", "--format", "json"])
        self.assertEqual(code, 0)
        rules = json.loads(out_json)
        self.assertEqual(len(rules), 26)
        self.assertEqual(rules[0]["id"], "SL-GO-001")


if __name__ == "__main__":
    unittest.main()
