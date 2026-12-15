"""Line-oriented regex scanner used for secrets and JS/TS/Go/PHP patterns."""

from __future__ import annotations

from pathlib import Path

from ..models import Finding
from ..rules import REGEX_RULES, SECRET_RULE_IDS, is_placeholder
from ..suppression import is_suppressed

COMMENT_PREFIXES = ("//", "/*", "*", "#")


def scan_regex(source: str, path: str) -> list[Finding]:
    """Scan *source* with every regex rule applicable to its extension."""
    suffix = Path(path).suffix.lower()
    lines = source.splitlines()
    findings: list[Finding] = []

    for regex_rule in REGEX_RULES:
        rule = regex_rule.rule
        if regex_rule.extensions is not None and suffix not in regex_rule.extensions:
            continue
        if regex_rule.context_pattern is not None and not regex_rule.context_pattern.search(source):
            continue
        for index, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if not stripped or stripped.startswith(COMMENT_PREFIXES):
                continue
            for match in regex_rule.pattern.finditer(line):
                matched = match.group(0)
                is_secret = rule.id in SECRET_RULE_IDS
                if is_secret and is_placeholder(matched):
                    continue
                if is_suppressed(lines, rule.id, index):
                    continue
                if is_secret:
                    # Never copy a credential into a report.
                    display_line = line[: match.start()] + "***" + line[match.end() :]
                else:
                    display_line = line
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        path=path,
                        line=index,
                        column=match.start() + 1,
                        snippet=display_line.strip()[:240],
                        message=rule.description,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        remediation=rule.remediation,
                    )
                )
    return findings
