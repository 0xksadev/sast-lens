# Proof of Concept walkthrough

All commands run offline against the bundled fixtures. The `tests/fixtures/vulnerable/` directory contains deliberately vulnerable code — **never copy it into real projects**. `tests/fixtures/clean/` contains hardened counterparts.

## Fixture overview

| File | Language | Rules triggered |
| --- | --- | --- |
| `vulnerable/app.py` | Python | SL-PY-001 … SL-PY-010 (11 findings; SL-PY-002 twice) |
| `vulnerable/web.js` | JavaScript | SL-JS-001, SL-JS-002, SL-JS-003 |
| `vulnerable/main.go` | Go | SL-GO-001, SL-GO-002, SL-GO-003 |
| `vulnerable/legacy.php` | PHP | SL-PHP-001 … SL-PHP-005 |
| `vulnerable/secrets.env` | env/config | SL-SEC-001 … SL-SEC-005 |
| `clean/*` | all four languages | none |

Total on vulnerable fixtures: **27 findings** (4 critical, 18 high, 4 medium, 1 low) across 5 files.

## PoC 1 — scan vulnerable fixtures (text + exit code)

```bash
$ python3 -m sast_lens scan tests/fixtures/vulnerable --fail-on high --no-color
app.py:12:1 [HIGH] SL-PY-006 Hardcoded secret in Python source (CWE-798, A07:2021 - Identification and Authentication Failures, confidence: medium)
    DB_PASSWORD = "***"
    message: Hardcoded value assigned to 'DB_PASSWORD'.
    fix: Load secrets from environment variables or a secret manager; rotate any exposed credential.
app.py:17:12 [CRITICAL] SL-PY-001 Code injection via eval()/exec() (CWE-95, A03:2021 - Injection, confidence: high)
    return eval(user_input)
    message: eval() or exec() executes a string as Python code; untrusted input becomes arbitrary code execution.
    fix: Replace eval()/exec() with explicit parsing (ast.literal_eval for data, argparse/enum mapping for dispatch).
...
app.py:50:5 [MEDIUM] SL-PY-008 Debug mode enabled (CWE-489, A05:2021 - Security Misconfiguration, confidence: medium)
    app.run(debug=True)
...
27 finding(s) (critical 4, high 18, medium 4, low 1) in 5 file(s)
$ echo $?
1
```

Exit code `1` means findings met the `--fail-on high` threshold (four critical + eighteen high). The secret literal is replaced with `***` in the snippet.

### Why each Python fixture line is flagged

| Finding | Fixture line | Root cause | Secure counterpart in `clean/app.py` |
| --- | --- | --- | --- |
| SL-PY-001 | `eval(user_input)` | arbitrary expression evaluation | dispatch dict of handlers |
| SL-PY-002 | `os.system(... + cmd)` and `subprocess.run(cmd, shell=True)` | shell metacharacters in input | `subprocess.run([...], shell=False)` |
| SL-PY-003 | `pickle.loads(blob)` | `__reduce__` code execution on untrusted data | `json.loads(blob)` |
| SL-PY-004 | `yaml.load(raw)` | unsafe object construction | `yaml.safe_load(raw)` / `Loader=yaml.SafeLoader` |
| SL-PY-005 | `cursor.execute(f"SELECT …")` | SQL interpolation | parameterized `%s` + tuple |
| SL-PY-006 | `DB_PASSWORD = "…"` | secret in source | `os.environ["DB_PASSWORD"]` |
| SL-PY-007 | `requests.get(url, verify=False)` | MITM possible | default verification + timeout |
| SL-PY-008 | `app.run(debug=True)` | interactive debugger / verbose errors | config-controlled debug |
| SL-PY-009 | `hashlib.md5(...)` | broken hash | `hashlib.sha256` |
| SL-PY-010 | `os.chmod(path, 0o777)` | world-writable file | `0o600` |

## PoC 2 — hardened fixtures produce zero findings

```bash
$ python3 -m sast_lens scan tests/fixtures/clean --fail-on high --no-color
0 finding(s) (critical 0, high 0, medium 0, low 0) in 4 file(s)
$ echo $?
0
```

## PoC 3 — secret findings are redacted

```bash
$ python3 -m sast_lens scan tests/fixtures/vulnerable/secrets.env --format json --fail-on none > secrets-report.json
$ python3 -m sast_lens scan tests/fixtures/vulnerable/secrets.env --format json --fail-on none | python3 -c '
import json, sys
data = json.load(sys.stdin)
for f in data["findings"]:
    print(f["rule_id"], "|", f["snippet"])
'
SL-SEC-002 | AWS_ACCESS_KEY_ID=***
SL-SEC-003 | GITHUB_TOKEN=***
SL-SEC-004 | SLACK_TOKEN=***
SL-SEC-005 | ***
SL-SEC-001 | PRIVATE_KEY="***"
```

The fixture file contains fake but realistic-looking tokens; none of their raw values appear in the report, only `***`.

## PoC 4 — SARIF 2.1.0 output for code scanning

```bash
$ python3 -m sast_lens scan tests/fixtures/vulnerable --format sarif --fail-on none -o report.sarif
$ python3 -c '
import json
s = json.load(open("report.sarif"))
run = s["runs"][0]
print("schema version:", s["version"])
print("tool:", run["tool"]["driver"]["name"], run["tool"]["driver"]["version"])
print("rules:", len(run["tool"]["driver"]["rules"]))
print("results:", len(run["results"]))
first = run["results"][0]
print("first:", first["ruleId"], first["level"], first["locations"][0]["physicalLocation"]["region"]["startLine"])
'
schema version: 2.1.0
tool: sast-lens 1.0.0
rules: 26
results: 27
first: SL-PY-006 error 12
```

Upload it to GitHub Code Scanning with the workflow in [`examples/github-code-scanning.yml`](../examples/github-code-scanning.yml) or use the composite action:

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

## PoC 5 — inline suppression

Create a temporary file:

```bash
$ cat > /tmp/suppress_demo.py <<'EOF'
def a(user):
    return eval(user)  # sast-lens: ignore[SL-PY-001]

def b(user):
    # sast-lens: ignore
    return eval(user)

def c(user):
    return eval(user)
EOF
$ python3 -m sast_lens scan /tmp/suppress_demo.py --no-color --fail-on none
suppress_demo.py:9:12 [CRITICAL] SL-PY-001 Code injection via eval()/exec() (CWE-95, A03:2021 - Injection, confidence: high)
    return eval(user)
    message: eval() or exec() executes a string as Python code; untrusted input becomes arbitrary code execution.
    fix: Replace eval()/exec() with explicit parsing (ast.literal_eval for data, argparse/enum mapping for dispatch).
1 finding(s) (critical 1, high 0, medium 0, low 0) in 1 file(s)
```

The same-line targeted ignore suppresses `a()`, the standalone comment suppresses the next line in `b()`, and only `c()` remains. A directive with the wrong rule ID (`ignore[SL-PY-002]` on an SL-PY-001 finding) does **not** suppress.

## PoC 6 — baseline for existing findings

```bash
$ python3 -m sast_lens scan tests/fixtures/vulnerable --format json --fail-on none -o baseline.json
$ python3 -m sast_lens scan tests/fixtures/vulnerable --format json --fail-on high --baseline baseline.json -o after.json
$ echo $?
0
$ python3 -c '
import json
d = json.load(open("after.json"))
print("findings:", len(d["findings"]))
print("baseline_suppressed:", d["summary"]["baseline_suppressed"])
'
findings: 0
baseline_suppressed: 27
```

With the baseline, the pipeline passes (`exit 0`) while newly introduced findings still fail it. Fingerprints exclude line numbers, so shifting code does not resurrect known findings.

## PoC 7 — threshold and config control

```bash
$ python3 -m sast_lens scan tests/fixtures/vulnerable --min-severity critical --fail-on critical --format json | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(d["summary"])
print(sorted({f["rule_id"] for f in d["findings"]}))
'
# exit code: 1
{'total': 4, 'critical': 4, 'high': 0, 'medium': 0, 'low': 0, 'files_scanned': 5, 'baseline_suppressed': 0, 'fail_on': 'critical'}
['SL-JS-002', 'SL-PHP-001', 'SL-PY-001', 'SL-SEC-001']
```

Using a config file (`examples/sast-lens.toml` excludes `tests/fixtures/**`) performs a clean self-scan of the repository:

```bash
$ python3 -m sast_lens scan . --config examples/sast-lens.toml --fail-on high --no-color
0 finding(s) (critical 0, high 0, medium 0, low 0) in <N> file(s)
$ echo $?
0
```

## PoC 8 — rule catalog

```bash
$ python3 -m sast_lens rules | head -5
SL-GO-001   high      CWE-78     Shell command execution via exec.Command [go]
SL-GO-002   high      CWE-89     SQL injection (formatted query string) [go]
SL-GO-003   high      CWE-295    TLS certificate verification disabled [go]
SL-JS-001   high      CWE-79     DOM XSS sink [javascript, typescript]
SL-JS-002   critical  CWE-95     Dynamic code execution (eval/new Function) [javascript, typescript]
```

## PoC 9 — end-to-end script

```bash
bash scripts/poc.sh
```

The script scans vulnerable and clean fixtures, writes text/JSON/SARIF/Markdown reports to `reports/`, verifies the baseline round-trip, and finishes with a zero-finding self-scan of the repository.
