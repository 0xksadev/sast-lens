"""File discovery and scanning pipeline."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from .config import DEFAULT_EXCLUDE_GLOBS, DEFAULT_EXCLUDED_DIRS, ScanConfig
from .models import Finding, severity_rank
from .scanners.python_ast import scan_python
from .scanners.regex_scanner import scan_regex


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    parse_errors: list[dict] = field(default_factory=list)


def _is_excluded(rel_path: str, config: ScanConfig) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    globs = (*DEFAULT_EXCLUDE_GLOBS, *config.exclude_globs)
    return any(
        fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(name, pattern)
        for pattern in globs
    )


def _iter_files(root: Path) -> Iterator[tuple[Path, str]]:
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in DEFAULT_EXCLUDED_DIRS)
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            yield full, full.relative_to(root).as_posix()


def scan_path(root_path: str | Path, config: ScanConfig | None = None) -> ScanResult:
    """Scan a file or directory tree and return deduplicated, sorted findings."""
    config = config or ScanConfig()
    root = Path(root_path)
    if not root.exists():
        raise FileNotFoundError(f"scan target does not exist: {root}")
    if root.is_dir():
        root = root.resolve()

    result = ScanResult(root=str(root_path))

    for full_path, rel_path in _iter_files(root):
        if _is_excluded(rel_path, config):
            continue
        try:
            raw = full_path.read_bytes()
        except OSError as exc:
            result.parse_errors.append({"path": rel_path, "error": f"read error: {exc}"})
            continue
        if b"\x00" in raw[:8192]:
            continue  # binary file
        source = raw.decode("utf-8", "replace")
        result.files_scanned += 1

        if full_path.suffix.lower() in (".py", ".pyw"):
            try:
                result.findings.extend(scan_python(source, rel_path))
            except SyntaxError as exc:
                result.parse_errors.append(
                    {
                        "path": rel_path,
                        "line": exc.lineno or 0,
                        "error": f"SyntaxError: {exc.msg}",
                    }
                )
        result.findings.extend(scan_regex(source, rel_path))

    filtered: list[Finding] = []
    seen: set[tuple[str, str, int, int]] = set()
    for finding in sorted(
        result.findings, key=lambda item: (item.path, item.line, item.column, item.rule_id)
    ):
        if finding.rule_id in config.disabled_rules:
            continue
        if severity_rank(finding.severity) < severity_rank(config.min_severity):
            continue
        key = (finding.rule_id, finding.path, finding.line, finding.column)
        if key in seen:
            continue
        seen.add(key)
        filtered.append(finding)
    result.findings = filtered
    return result
