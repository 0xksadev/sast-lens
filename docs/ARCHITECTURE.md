# Architecture

sast-lens is a single-process, standard-library-only static analyzer. The design goal is a small, auditable pipeline that produces deterministic findings and CI-friendly exit codes.

## Pipeline

```mermaid
flowchart LR
    CLI["cli.py<br/>argparse, exit codes, baselines"] --> CFG["config.py<br/>sast-lens.toml"]
    CLI --> ENG["engine.py<br/>file walk, exclusions, dedupe"]
    ENG --> PY["scanners/python_ast.py<br/>AST visitor"]
    ENG --> RX["scanners/regex_scanner.py<br/>line rules + secrets"]
    PY --> RULES[("rules.py<br/>26 rule definitions")]
    RX --> RULES
    PY --> SUP["suppression.py<br/>sast-lens: ignore"]
    RX --> SUP
    PY --> MODEL["models.py<br/>Finding + fingerprint"]
    RX --> MODEL
    ENG --> FMT["formatters.py<br/>text / JSON / SARIF / Markdown"]
    CLI --> FMT
```

## Stages

| Stage | Module | Responsibility |
| --- | --- | --- |
| 1. CLI parsing | `cli.py` | Parse `scan` / `rules`, load config, validate disabled rule IDs, exit codes |
| 2. Config resolution | `config.py` | Load `sast-lens.toml`; merge CLI overrides (flags win, list options append) |
| 3. File discovery | `engine.py` | Walk target, skip default excluded dirs, lockfiles, minified files and user globs; skip binaries (NUL byte in first 8 KiB) |
| 4. Python analysis | `scanners/python_ast.py` | `ast.parse` + `NodeVisitor`; matches call targets, keywords and expression structure |
| 5. Text analysis | `scanners/regex_scanner.py` | Per-line regex rules selected by file extension; optional file-level `context_pattern` |
| 6. Normalization | `engine.py` | Filter disabled rules / `min_severity`, dedupe `(rule, path, line, column)`, sort by path/line/column/rule |
| 7. Baseline | `cli.py` | Drop findings whose fingerprint exists in a previous JSON report |
| 8. Rendering | `formatters.py` | Text (optional ANSI), JSON envelope, SARIF 2.1.0, Markdown |

## Finding model

```python
@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str          # low | medium | high | critical
    confidence: str        # low | medium | high
    path: str              # relative to the scan target, POSIX separators
    line: int
    column: int            # 1-based
    snippet: str
    message: str
    cwe: str
    owasp: str
    remediation: str
    fingerprint: str       # sha256(rule_id|path|normalized snippet)[:16]
```

**Fingerprint:** computed from the rule ID, path and whitespace-normalized snippet (not the line number), so a baseline keeps suppressing a known finding when code moves up or down. `partialFingerprints.primaryLocationLineHash` in SARIF carries the same value for alert deduplication.

**Secret redaction:** for secret rules (`SL-PY-006` and `SL-SEC-*`), the matched literal is replaced with `***` in the snippet before the `Finding` is created. Reports, SARIF files and Markdown output therefore never contain the credential value.

## Detection strategies

### Python AST (`python_ast.py`)

A single `NodeVisitor` inspects:

- **Calls** — resolves the target to `(bare_name, dotted_name)` (e.g. `subprocess.run`, `cursor.execute`) and inspects positional arguments and keywords:
  - `_sql_arg_kind()` classifies the first SQL argument as f-string (`ast.JoinedStr`), `%` formatting (`ast.BinOp`/`ast.Mod`), `.format()` (attribute call) or concatenation that includes a non-constant operand.
  - `yaml.load` is suppressed only when `Loader` resolves to a safe loader (`SafeLoader`, `CSafeLoader`, `BaseLoader`).
  - `os.chmod` checks the integer literal's world-writable bit (`0o002`).
- **Assignments** — `Assign` and `AnnAssign` check secret-like target names against a literal value (length ≥ 8, not a placeholder) and detect `*.debug = True`.
- **Attributes** — `ssl.CERT_NONE` and `*.debug` occurrences.

Syntax errors are caught per file by the engine and recorded in `parse_errors` (reported in JSON/SARIF, warned in text) without aborting the scan.

### Regex scanner (`regex_scanner.py`)

Rules are `RegexRule` objects with:

- `pattern` — compiled line regex.
- `extensions` — allowed file suffixes; `None` means every scanned text file (used by secret rules).
- `context_pattern` — optional file-level regex that must match before line rules apply (e.g. JS exec rules require a `child_process` import, avoiding false positives on `RegExp.exec`).

Lines that are blank or start with `//`, `/*`, `*` or `#` are skipped. Secret matches are filtered through `is_placeholder()`. Each finding computes its line/column from `match.start()`.

### Suppression (`suppression.py`)

`sast-lens: ignore` or `sast-lens: ignore[SL-PY-001,SL-SEC-002]`:

- Applies on the same line for regex rules and AST nodes.
- Applies across a multi-line AST node's full line range.
- A standalone comment line with a directive applies to the next statement (`include_previous=True` for AST). Inline comments trailing code never leak to the following line.
- Specific rule lists suppress only listed IDs; a bare `ignore` suppresses everything.

## Exit codes and baselines

```
0  no findings at or above --fail-on (or --fail-on none)
1  at least one finding meets/exceeds --fail-on
2  usage error, invalid config, unknown rule ID, missing target, bad baseline
```

`--baseline previous.json` loads the `findings[].fingerprint` set and removes matching findings before threshold evaluation and rendering. The number removed is reported as `summary.baseline_suppressed`.

## SARIF mapping

| sast-lens | SARIF 2.1.0 |
| --- | --- |
| rule | `runs[0].tool.driver.rules[]` (`id`, descriptions, remediation help, `helpUri`, `properties.tags`) |
| severity | `level`: critical/high → `error`, medium → `warning`, low → `note`; `properties.security-severity` 9.5 / 8.0 / 5.5 / 3.0 |
| location | `locations[0].physicalLocation` with relative `artifactLocation.uri` and `region` |
| fingerprint | `partialFingerprints.primaryLocationLineHash` |
| parse errors | `invocations[0].toolExecutionNotifications[]` |

## Security properties of the scanner itself

- Scanned code is **never executed** — Python files are only parsed with `ast.parse`; other files are treated as text.
- Secret values are redacted before findings leave the scanner.
- Binary files are skipped by a NUL-byte check on the first 8 KiB.
- The scanner only reads files inside the chosen target; exclusions are matched against relative paths.
- No network access, no telemetry, no dynamic code loading.

## Extension guide

**Add a Python rule**
1. Add a `Rule` entry to `PY_RULES` in `rules.py` with ID, severity, confidence, CWE, OWASP, description and remediation.
2. Add the detection branch in `_PythonVisitor.visit_Call`, `_check_assignment` or `visit_Attribute` calling `self._add("SL-PY-XXX", node, message=...)`.
3. Add a failing fixture to `tests/fixtures/vulnerable/app.py` and a clean counterpart, update tests, and document the rule in `docs/RULES.md`.

**Add a regex rule**
1. Create a `Rule` with a 3-letter language segment (e.g. `SL-RB-001`) and wrap it in a `RegexRule` in `REGEX_RULES` with the right `extensions` (and `context_pattern` if the sink needs an import).
2. Add fixture files, tests (vulnerable + clean + placeholder/suppression cases), and a `docs/RULES.md` entry.

**Add a formatter**
Implement a function in `formatters.py` returning a string or dict and wire it into `cli.py`'s format dispatch. Formatters receive the normalized `ScanResult` so all outputs stay consistent.

## Limitations

- No interprocedural taint analysis; findings are construct-based, not proof of exploitability.
- Python taint sources (e.g. Flask `request.args`) are not tracked into SQL arguments; any dynamically formatted SQL argument is flagged.
- Regex rules are line-oriented and do not parse JS/Go/PHP ASTs.
- Files are read fully into memory; extremely large generated files should be excluded via config.
