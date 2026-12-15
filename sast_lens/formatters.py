"""Text, JSON, SARIF 2.1.0 and Markdown output formatters."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .models import Finding, SEVERITY_RANK
from .rules import all_rules

TOOL_NAME = "sast-lens"
TOOL_URI = "https://github.com/0xksadev/sast-lens"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

ANSI = {
    "critical": "\033[1;35m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[36m",
    "reset": "\033[0m",
    "dim": "\033[2m",
}

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def summary_counts(findings: list[Finding]) -> dict:
    counts = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def report_dict(
    result,
    *,
    version: str,
    target: str,
    fail_on: str,
    baseline_suppressed: int = 0,
) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": version,
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            **summary_counts(result.findings),
            "files_scanned": result.files_scanned,
            "baseline_suppressed": baseline_suppressed,
            "fail_on": fail_on,
        },
        "parse_errors": result.parse_errors,
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result, **kwargs) -> str:
    return json.dumps(report_dict(result, **kwargs), indent=2)


def format_text(result, *, color: bool = False, baseline_suppressed: int = 0) -> str:
    lines: list[str] = []
    for finding in result.findings:
        sev = finding.severity
        label = sev.upper()
        if color:
            label = f"{ANSI.get(sev, '')}{label}{ANSI['reset']}"
        lines.append(
            f"{finding.path}:{finding.line}:{finding.column} [{label}] "
            f"{finding.rule_id} {finding.title} "
            f"({finding.cwe}, {finding.owasp}, confidence: {finding.confidence})"
        )
        lines.append(f"    {finding.snippet}")
        lines.append(f"    message: {finding.message}")
        lines.append(f"    fix: {finding.remediation}")
    counts = summary_counts(result.findings)
    summary = (
        f"{counts['total']} finding(s) "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']}) "
        f"in {result.files_scanned} file(s)"
    )
    if baseline_suppressed:
        summary += f" | baseline suppressed {baseline_suppressed}"
    if result.parse_errors:
        summary += f" | parse errors {len(result.parse_errors)}"
    lines.append(summary)
    for error in result.parse_errors:
        lines.append(f"warning: {error['path']}: {error['error']}")
    return "\n".join(lines)


def format_markdown(result, *, target: str, baseline_suppressed: int = 0) -> str:
    counts = summary_counts(result.findings)
    lines = [
        "# sast-lens report",
        "",
        f"- **Target:** `{target}`",
        f"- **Files scanned:** {result.files_scanned}",
        (
            f"- **Findings:** {counts['total']} "
            f"(critical: {counts['critical']}, high: {counts['high']}, "
            f"medium: {counts['medium']}, low: {counts['low']})"
        ),
    ]
    if baseline_suppressed:
        lines.append(f"- **Suppressed by baseline:** {baseline_suppressed}")
    lines.append("")

    if not result.findings:
        lines.append("No findings. ✅")
        return "\n".join(lines)

    lines += [
        "| Severity | Rule | Location | Title |",
        "| --- | --- | --- | --- |",
    ]
    for finding in result.findings:
        lines.append(
            f"| {finding.severity.upper()} | `{finding.rule_id}` | "
            f"`{finding.path}:{finding.line}:{finding.column}` | {finding.title} |"
        )
    lines += ["", "## Details", ""]
    for finding in result.findings:
        lines += [
            f"### [{finding.severity.upper()}] {finding.rule_id} — {finding.title}",
            "",
            f"- **Location:** `{finding.path}:{finding.line}:{finding.column}`",
            f"- **CWE:** {finding.cwe} · **OWASP:** {finding.owasp} · **Confidence:** {finding.confidence}",
            f"- **Message:** {finding.message}",
            "- **Snippet:**",
            "",
            "```text",
            finding.snippet,
            "```",
            "",
            f"- **Remediation:** {finding.remediation}",
            "",
        ]
    return "\n".join(lines)


def format_sarif(findings: list[Finding], *, result, version: str) -> dict:
    rules = all_rules()
    rule_index = {rule.id: index for index, rule in enumerate(rules)}
    driver_rules = [
        {
            "id": rule.id,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {
                "text": rule.remediation,
                "markdown": f"**Remediation:** {rule.remediation}",
            },
            "helpUri": f"{TOOL_URI}/blob/main/docs/RULES.md",
            "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
            "properties": {
                "tags": ["security", rule.cwe, rule.owasp],
                "security-severity": SECURITY_SEVERITY.get(rule.severity, "5.0"),
                "severity": rule.severity,
                "confidence": rule.confidence,
                "languages": list(rule.languages),
            },
        }
        for rule in rules
    ]
    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index.get(finding.rule_id, 0),
                "level": SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": f"{finding.title}: {finding.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                "properties": {
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "cwe": finding.cwe,
                    "owasp": finding.owasp,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": version,
                        "informationUri": TOOL_URI,
                        "rules": driver_rules,
                    }
                },
                "automationDetails": {"id": "sast-lens/scan"},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {
                                "level": "warning",
                                "message": {"text": f"{error['path']}: {error['error']}"},
                            }
                            for error in result.parse_errors
                        ],
                    }
                ],
            }
        ],
    }


def format_rules_text() -> str:
    rules = all_rules()
    id_width = max(len(rule.id) for rule in rules)
    sev_width = max(len(rule.severity) for rule in rules)
    lines = []
    for rule in rules:
        lines.append(
            f"{rule.id:<{id_width}}  {rule.severity:<{sev_width}}  "
            f"{rule.cwe:<9}  {rule.title} [{', '.join(rule.languages)}]"
        )
    return "\n".join(lines)


def format_rules_json() -> str:
    payload = [
        {
            "id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "languages": list(rule.languages),
            "cwe": rule.cwe,
            "owasp": rule.owasp,
            "description": rule.description,
            "remediation": rule.remediation,
        }
        for rule in all_rules()
    ]
    return json.dumps(payload, indent=2)


def severity_sort_key(finding: Finding) -> int:
    return -SEVERITY_RANK.get(finding.severity, 0)
