"""Core data models for findings and severity ordering."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Finding:
    """A single detected issue tied to a source location."""

    rule_id: str
    title: str
    severity: str
    confidence: str
    path: str
    line: int
    column: int
    snippet: str
    message: str
    cwe: str
    owasp: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            normalized = " ".join(self.snippet.strip().split())
            raw = f"{self.rule_id}|{self.path}|{normalized}".encode("utf-8")
            object.__setattr__(self, "fingerprint", hashlib.sha256(raw).hexdigest()[:16])

    def to_dict(self) -> dict:
        return asdict(self)


def severity_rank(value: str | None) -> int:
    return SEVERITY_RANK.get((value or "").lower(), 0)


def meets_threshold(severity: str, threshold: str) -> bool:
    """Return True when *severity* is at or above *threshold*."""
    if threshold == "none":
        return False
    return severity_rank(severity) >= severity_rank(threshold)
