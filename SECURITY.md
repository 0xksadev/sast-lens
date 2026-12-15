# Security policy

## Intended use

sast-lens is a static analysis tool for reviewing source code you are authorized to analyze. The bundled `tests/fixtures/vulnerable/` files are intentionally insecure examples for tests and documentation; do not deploy or copy them into real applications.

## Handling of findings and secrets

- Scanned code is never executed; Python files are only parsed with `ast.parse`.
- Secret values matched by `SL-PY-006` and `SL-SEC-001`…`SL-SEC-005` are replaced with `***` in snippets before any report is written (text, JSON, SARIF, Markdown).
- The scanner makes no network calls and collects no telemetry.
- Reports may still contain surrounding source-code context. Treat SARIF/JSON reports of private repositories with the same care as the source code itself.

## False negatives and triage

sast-lens uses local AST checks and line-oriented regex rules. It has no interprocedural taint analysis and is not a replacement for manual review or full data-flow SAST. A clean result does not prove the absence of vulnerabilities.

## Reporting a vulnerability in sast-lens

If you discover a security issue in the scanner itself (for example, a rule that leaks secret material into output or a crash triggered by crafted input), please report it privately via GitHub Security Advisories on this repository (`Security` → `Report a vulnerability`). Include a minimal reproducer and the scanner version.
