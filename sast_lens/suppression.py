"""Inline suppression handling: `sast-lens: ignore` / `sast-lens: ignore[RULE-ID]`."""

from __future__ import annotations

import re

DIRECTIVE_RE = re.compile(r"sast-lens:\s*ignore(?:\s*\[([^\]]*)\])?")


def is_suppressed(
    source_lines: list[str],
    rule_id: str,
    start_line: int,
    end_line: int | None = None,
    *,
    include_previous: bool = False,
) -> bool:
    """Check whether a directive suppresses *rule_id* for the given 1-based lines."""
    if end_line is None:
        end_line = start_line
    candidate_numbers = set(range(start_line, end_line + 1))
    if include_previous and start_line > 1:
        candidate_numbers.add(start_line - 1)

    for number in sorted(candidate_numbers):
        if not 1 <= number <= len(source_lines):
            continue
        line = source_lines[number - 1]
        # A directive on the previous line suppresses the statement below only
        # when it is a standalone comment, never when it is an inline comment
        # trailing the previous statement.
        if number < start_line and not line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for match in DIRECTIVE_RE.finditer(line):
            listed = match.group(1)
            if listed is None:
                return True
            rule_ids = {item.strip().upper() for item in listed.split(",") if item.strip()}
            if rule_id.upper() in rule_ids:
                return True
    return False
