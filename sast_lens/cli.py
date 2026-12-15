"""Command line interface for sast-lens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import VALID_FAIL_ON, ScanConfig, load_config
from .engine import scan_path
from .formatters import (
    format_json,
    format_markdown,
    format_rules_json,
    format_rules_text,
    format_sarif,
    format_text,
)
from .models import SEVERITY_LEVELS, meets_threshold
from .rules import rule_by_id


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sast-lens",
        description="Lightweight multi-language SAST scanner with SARIF output.",
    )
    parser.add_argument("--version", action="version", version=f"sast-lens {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a file or directory")
    scan.add_argument("target", nargs="?", default=".", help="file or directory to scan (default: .)")
    scan.add_argument("--format", choices=("text", "json", "sarif", "markdown"), default="text")
    scan.add_argument("-o", "--output", help="write output to a file instead of stdout")
    scan.add_argument("--config", help="path to sast-lens.toml")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="additional exclude glob")
    scan.add_argument("--disable", action="append", default=[], metavar="RULE_ID", help="disable a rule")
    scan.add_argument("--min-severity", choices=SEVERITY_LEVELS, default=None)
    scan.add_argument("--fail-on", choices=VALID_FAIL_ON, default=None, help="exit 1 at/above this severity (default: high)")
    scan.add_argument("--baseline", metavar="REPORT.json", help="suppress findings already present in a previous JSON report")
    scan.add_argument("--no-color", action="store_true")

    rules_cmd = sub.add_parser("rules", help="list available rules")
    rules_cmd.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _load_baseline(path: str) -> set[str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read baseline {path}: {exc}") from exc
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError(f"baseline {path} has no 'findings' list")
    fingerprints: set[str] = set()
    for item in findings:
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str):
            fingerprints.add(item["fingerprint"])
    return fingerprints


def _run_scan(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config) if args.config else ScanConfig()
    except ValueError as exc:
        print(f"sast-lens: {exc}", file=sys.stderr)
        return 2

    known_rules = rule_by_id()
    disabled = set(config.disabled_rules) | set(args.disable)
    unknown = sorted(rule_id for rule_id in disabled if rule_id not in known_rules)
    if unknown:
        print(f"sast-lens: unknown rule id(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    effective = ScanConfig(
        exclude_globs=config.exclude_globs + tuple(args.exclude),
        disabled_rules=frozenset(disabled),
        min_severity=args.min_severity or config.min_severity,
        fail_on=args.fail_on or config.fail_on,
    )

    try:
        result = scan_path(args.target, effective)
    except (FileNotFoundError, OSError) as exc:
        print(f"sast-lens: {exc}", file=sys.stderr)
        return 2

    baseline_suppressed = 0
    if args.baseline:
        try:
            baseline = _load_baseline(args.baseline)
        except ValueError as exc:
            print(f"sast-lens: {exc}", file=sys.stderr)
            return 2
        kept = [finding for finding in result.findings if finding.fingerprint not in baseline]
        baseline_suppressed = len(result.findings) - len(kept)
        result.findings = kept

    if args.format == "json":
        rendered = format_json(
            result,
            version=__version__,
            target=args.target,
            fail_on=effective.fail_on,
            baseline_suppressed=baseline_suppressed,
        )
    elif args.format == "sarif":
        rendered = json.dumps(
            format_sarif(result.findings, result=result, version=__version__), indent=2
        )
    elif args.format == "markdown":
        rendered = format_markdown(result, target=args.target, baseline_suppressed=baseline_suppressed)
    else:
        use_color = (
            not args.no_color
            and args.output is None
            and hasattr(sys.stdout, "isatty")
            and sys.stdout.isatty()
        )
        rendered = format_text(result, color=use_color, baseline_suppressed=baseline_suppressed)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"sast-lens: cannot write output: {exc}", file=sys.stderr)
            return 2
        print(
            f"sast-lens: wrote {args.output} ({len(result.findings)} finding(s))",
            file=sys.stderr,
        )
    else:
        print(rendered)

    if effective.fail_on != "none" and any(
        meets_threshold(finding.severity, effective.fail_on) for finding in result.findings
    ):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        print(format_rules_json() if args.format == "json" else format_rules_text())
        return 0
    return _run_scan(args)
