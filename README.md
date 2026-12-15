# sast-lens

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Rules](https://img.shields.io/badge/rules-26-blue)
![Tests](https://img.shields.io/badge/tests-35%20passing-brightgreen)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

A lightweight, dependency-free **SAST scanner** for small teams and CI pipelines. It combines AST-based analysis for Python with multi-language regex rules for JavaScript/TypeScript, Go, PHP and leaked secrets, and emits human-readable, JSON, Markdown and **SARIF 2.1.0** reports.

## Highlights

- **26 rules** mapped to CWE and OWASP Top 10 (2021) — see the [rule catalog](docs/RULES.md).
- **Python AST scanner** — detects `eval`, command injection, unsafe deserialization, dynamic SQL, TLS verification bypass, hardcoded secrets, debug mode, weak hashes and world-writable permissions by inspecting the syntax tree rather than text.
- **Secrets scanning** across every text file with **redaction** — matched credential values are replaced with `***` before they appear in any report.
- **JS/TS, Go and PHP rules** for DOM XSS, `eval`, shell execution, SQL injection, `InsecureSkipVerify` and PHP superglobal sinks.
- **CI-native** — exit code thresholds (`--fail-on`), inline suppression, baselines for existing findings, SARIF upload to GitHub code scanning and a reusable composite action.
- **Zero dependencies** — Python 3.11+ standard library only.

## Quick start

```bash
# list rules
python3 -m sast_lens rules

# scan the bundled deliberately vulnerable fixtures (text output)
python3 -m sast_lens scan tests/fixtures/vulnerable --fail-on high

# JSON report + exit code control
python3 -m sast_lens scan tests/fixtures/vulnerable --format json --fail-on none

# SARIF 2.1.0 for GitHub code scanning / other SARIF consumers
python3 -m sast_lens scan tests/fixtures/vulnerable --format sarif -o report.sarif

# Markdown report for PR comments
python3 -m sast_lens scan tests/fixtures/vulnerable --format markdown -o report.md

# hardened fixtures contain no findings
python3 -m sast_lens scan tests/fixtures/clean --fail-on high
```

Run the complete scripted PoC (vulnerable scan, clean scan, baseline round-trip, self-scan):

```bash
bash scripts/poc.sh
```

### Sample output

```text
app.py:12:1 [HIGH] SL-PY-006 Hardcoded secret in Python source (CWE-798, A07:2021 - Identification and Authentication Failures, confidence: medium)
    DB_PASSWORD = "***"
    message: Hardcoded value assigned to 'DB_PASSWORD'.
    fix: Load secrets from environment variables or a secret manager; rotate any exposed credential.
app.py:17:12 [CRITICAL] SL-PY-001 Code injection via eval()/exec() (CWE-95, A03:2021 - Injection, confidence: high)
    return eval(user_input)
    message: eval() or exec() executes a string as Python code; untrusted input becomes arbitrary code execution.
    fix: Replace eval()/exec() with explicit parsing (ast.literal_eval for data, argparse/enum mapping for dispatch).
...
27 finding(s) (critical 4, high 18, medium 4, low 1) in 5 file(s)
```

## Usage

```text
python3 -m sast_lens scan [TARGET] [options]

  --format text|json|sarif|markdown   output format (default: text)
  -o, --output PATH                   write report to a file
  --config PATH                       sast-lens.toml configuration
  --exclude GLOB                      extra exclude glob (repeatable)
  --disable RULE_ID                   disable a rule (repeatable)
  --min-severity LEVEL                low | medium | high | critical (default: low)
  --fail-on LEVEL                     low | medium | high | critical | none (default: high)
  --baseline REPORT.json              suppress findings present in an earlier JSON report
  --no-color                          disable ANSI colors in text output
```

Exit codes: `0` = no findings at or above `--fail-on`; `1` = findings at or above the threshold; `2` = usage, configuration or I/O error.

### Configuration (`sast-lens.toml`)

```toml
[scan]
exclude = ["tests/fixtures/**"]
disabled_rules = ["SL-PY-009"]
min_severity = "low"
fail_on = "high"
```

CLI flags override configuration values; `--exclude` and `--disable` are additive. Default exclusions cover `.git/`, `node_modules/`, `vendor/`, `dist/`, `build/`, virtualenvs and lockfiles. An example lives in [`examples/sast-lens.toml`](examples/sast-lens.toml).

### Inline suppression

```python
eval(user_input)  # sast-lens: ignore[SL-PY-001]
```
```javascript
element.innerHTML = data;  // sast-lens: ignore
```

Same-line directives apply to that line; a directive on a standalone comment line also applies to the next statement. See [docs/RULES.md](docs/RULES.md#suppression).

### Baselines

Save today's report and suppress known findings later without losing visibility:

```bash
python3 -m sast_lens scan . --format json --fail-on none -o baseline.json
python3 -m sast_lens scan . --fail-on high --baseline baseline.json
```

Fingerprints are based on rule ID, path and normalized snippet, so they survive line-number shifts. The JSON summary reports `baseline_suppressed`.

### SARIF and GitHub Code Scanning

`--format sarif` produces SARIF 2.1.0 with rule metadata (`security-severity`, CWE/OWASP tags), locations, snippets and partial fingerprints. A ready-to-use workflow is in [`examples/github-code-scanning.yml`](examples/github-code-scanning.yml), and the repository ships a composite action in [`action.yml`](action.yml):

```yaml
- uses: 0xksadev/sast-lens@main
  with:
    path: .
    format: sarif
    output: sast-lens.sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: sast-lens.sarif
```

## Project layout

```text
sast-lens/
├── sast_lens/
│   ├── cli.py            # scan + rules commands, exit codes, baseline handling
│   ├── engine.py         # file walk, exclusion, dedupe, dispatch to scanners
│   ├── scanners/
│   │   ├── python_ast.py # AST visitor for the 10 Python rules
│   │   └── regex_scanner.py # line-oriented secret + JS/Go/PHP rules
│   ├── rules.py          # rule metadata + compiled regex catalog
│   ├── models.py         # Finding, fingerprints, severity helpers
│   ├── config.py         # sast-lens.toml loader/validator
│   ├── formatters.py     # text / JSON / SARIF / Markdown
│   └── suppression.py    # inline ignore directives
├── tests/
│   ├── fixtures/vulnerable/ # one fixture per language + secrets.env
│   ├── fixtures/clean/      # hardened counterparts (zero findings)
│   └── test_*.py            # 35 unittest cases
├── examples/             # config + GitHub Code Scanning workflow
├── scripts/poc.sh        # end-to-end demonstration
├── action.yml            # reusable composite GitHub Action
├── ci/ci.yml             # workflow template (copy to .github/workflows/ci.yml)
└── docs/
    ├── RULES.md          # catalog with vulnerable PoC + secure fix per rule
    ├── ARCHITECTURE.md   # pipeline, data model, extension guide
    └── POC.md            # walkthrough with exact commands and outputs
```

## Testing

```bash
python3 -m unittest discover -s tests -t . -v
```

The tests cover AST detections, regex rules, context requirements, suppression, placeholder filtering, secret redaction, config loading, baselines, SARIF shape and CLI exit codes — offline and with no third-party packages.

## Documentation

- [Rule catalog — 26 rules with PoCs and fixes](docs/RULES.md)
- [Architecture & extension guide](docs/ARCHITECTURE.md)
- [Proof-of-concept walkthrough](docs/POC.md)

## Limitations

- Analysis is **intraprocedural / local**: no cross-function taint tracking or interprocedural data flow. Findings indicate risky constructs and require human triage.
- Regex rules are line-oriented and intentionally conservative (medium confidence where context is limited).
- Secret detection is signature/heuristic-based; a clean scan does not prove the absence of secrets. Pair with history scanning and secret rotation.
- No auto-fix is applied; every finding includes a remediation hint.

## License

MIT — see [LICENSE](LICENSE).
