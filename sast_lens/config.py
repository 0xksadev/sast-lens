"""Scan configuration loaded from `sast-lens.toml`."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .models import SEVERITY_LEVELS

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "dist",
        "build",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".idea",
        ".vscode",
        "coverage",
        ".sast-lens",
    }
)

DEFAULT_EXCLUDE_GLOBS: tuple[str, ...] = (
    "*.min.js",
    "*.map",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "go.sum",
)

VALID_FAIL_ON = (*SEVERITY_LEVELS, "none")


@dataclass(frozen=True)
class ScanConfig:
    exclude_globs: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    min_severity: str = "low"
    fail_on: str = "high"


def _string_list(value, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"[scan].{field_name} must be a list of strings")
    return tuple(value)


def load_config(path: str | Path) -> ScanConfig:
    """Load and validate a TOML config file.

    Example:
        [scan]
        exclude = ["tests/fixtures/**"]
        disabled_rules = ["SL-PY-009"]
        min_severity = "low"
        fail_on = "high"
    """
    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read config {file_path}: {exc}") from exc
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid TOML in {file_path}: {exc}") from exc

    scan = data.get("scan", {})
    if not isinstance(scan, dict):
        raise ValueError("[scan] must be a table")

    exclude = _string_list(scan.get("exclude"), "exclude")
    disabled = _string_list(scan.get("disabled_rules"), "disabled_rules")
    min_severity = scan.get("min_severity", "low")
    fail_on = scan.get("fail_on", "high")

    if not isinstance(min_severity, str) or min_severity not in SEVERITY_LEVELS:
        raise ValueError(f"[scan].min_severity must be one of {', '.join(SEVERITY_LEVELS)}")
    if not isinstance(fail_on, str) or fail_on not in VALID_FAIL_ON:
        raise ValueError(f"[scan].fail_on must be one of {', '.join(VALID_FAIL_ON)}")

    return ScanConfig(
        exclude_globs=exclude,
        disabled_rules=frozenset(disabled),
        min_severity=min_severity,
        fail_on=fail_on,
    )
