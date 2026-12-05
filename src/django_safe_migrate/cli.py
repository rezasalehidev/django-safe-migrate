"""Command-line interface for django-safe-migrate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .formatters import format_json_report, format_pretty_report, format_sarif_report
from .rules import RULE_DEFINITIONS
from .scanner import exceeds_fail_threshold, load_config, scan_migrations
from .types import FailThreshold, OutputFormat, ScanOptions


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="django-migrate-doctor",
        description="AST-powered zero-downtime migration linter for Django.",
    )
    parser.add_argument("dir", nargs="?", default=".", help="Django project root directory")
    parser.add_argument(
        "--format",
        choices=("pretty", "json", "sarif"),
        default="pretty",
        help="Output format (default: pretty)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default=None,
        help="Exit 1 when findings >= severity threshold (default: high)",
    )
    parser.add_argument("--ignore", default="", help="Comma-separated rule IDs to skip")
    parser.add_argument("--only", default="", help="Comma-separated rule IDs to run")
    parser.add_argument("--config", default=None, help="Path to JSON config file")
    parser.add_argument("--rules", action="store_true", help="List all built-in rules")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    return parser


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _print_rules() -> None:
    print("\nBuilt-in Django Migration Safety Rules:\n")
    for rule in RULE_DEFINITIONS:
        print(f"  {rule.id:<8} [{rule.severity.upper():<8}] {rule.title}")
        print(f"           {rule.description}")
    print()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit status code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.rules:
        _print_rules()
        return 0

    root = Path(args.dir).resolve()
    cfg = load_config(root, args.config)
    threshold: FailThreshold = args.fail_on or cfg.get("fail_on") or "high"  # type: ignore[assignment]

    report = scan_migrations(
        ScanOptions(
            root_dir=str(root),
            ignore_rules=_split_csv(args.ignore),
            only_rules=_split_csv(args.only),
            config_path=args.config,
        )
    )

    fmt: OutputFormat = args.format
    if fmt == "json":
        print(format_json_report(report))
    elif fmt == "sarif":
        print(format_sarif_report(report))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_pretty_report(report, use_color=use_color))

    return 1 if exceeds_fail_threshold(report.findings, threshold) else 0


if __name__ == "__main__":
    raise SystemExit(main())
