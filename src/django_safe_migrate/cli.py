"""Command-line interface for django-safe-migrate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ._version import __version__
from .baseline import save_baseline
from .formatters import (
    format_github_report,
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
from .rules import RULE_DEFINITIONS
from .scanner import exceeds_fail_threshold, load_config, scan_migrations
from .types import FailThreshold, OutputFormat, PresetName, ScanOptions


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="django-migrate-doctor",
        description="AST-powered zero-downtime migration linter for Django.",
    )
    parser.add_argument(
        "dir",
        nargs="?",
        default=".",
        help="Django project root directory or migration file path",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--format",
        choices=("pretty", "json", "sarif", "markdown", "github"),
        default="pretty",
        help="Output format (default: pretty)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default=None,
        help="Exit 1 when findings >= severity threshold (default: high)",
    )
    parser.add_argument(
        "--preset",
        choices=("strict", "zero-downtime", "locking", "rollback"),
        default=None,
        help="Named rule preset (strict, zero-downtime, locking, rollback)",
    )
    parser.add_argument("--ignore", default="", help="Comma-separated rule IDs to skip")
    parser.add_argument("--only", default="", help="Comma-separated rule IDs to run")
    parser.add_argument(
        "--ignore-path",
        action="append",
        default=[],
        help="Path substring to exclude (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--include-path",
        action="append",
        default=[],
        help="Path substring to include (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="Scan only migration files changed/added since this git ref (plus untracked)",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Scan only uncommitted/untracked migration files in git",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to JSON baseline file of accepted legacy findings",
    )
    parser.add_argument(
        "--write-baseline",
        default=None,
        help="Write current findings to a JSON baseline file and exit 0",
    )
    parser.add_argument("--config", default=None, help="Path to JSON/TOML config file")
    parser.add_argument("--rules", action="store_true", help="List all built-in rules")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    return parser


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _flatten_csv_list(values: list[str]) -> tuple[str, ...]:
    items: list[str] = []
    for raw in values:
        items.extend(_split_csv(raw))
    return tuple(items)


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

    raw_target = Path(args.dir).resolve()
    cfg_root = (
        raw_target.parent.parent.parent
        if raw_target.is_file() and raw_target.parent.name == "migrations"
        else (raw_target.parent if raw_target.is_file() else raw_target)
    )
    cfg = load_config(cfg_root, args.config)
    threshold: FailThreshold = args.fail_on or cfg.get("fail_on") or "high"  # type: ignore[assignment]
    preset: PresetName | None = args.preset

    baseline_arg = None if args.write_baseline else args.baseline

    try:
        report = scan_migrations(
            ScanOptions(
                root_dir=str(raw_target),
                ignore_rules=_split_csv(args.ignore),
                only_rules=_split_csv(args.only),
                ignore_paths=_flatten_csv_list(args.ignore_path),
                config_path=args.config,
                include_paths=_flatten_csv_list(args.include_path),
                baseline_path=baseline_arg,
                since=args.since,
                changed_only=args.changed_only,
                preset=preset,
            )
        )
    except (ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        out_path = Path(args.write_baseline)
        if not out_path.is_absolute():
            out_path = (Path(report.root_dir) / args.write_baseline).resolve()
        entries = save_baseline(out_path, report.findings)
        print(
            f"Wrote {len(report.findings)} finding(s) ({entries} unique entries) to {out_path}"
        )
        return 0

    fmt: OutputFormat = args.format
    if fmt == "json":
        print(format_json_report(report))
    elif fmt == "sarif":
        print(format_sarif_report(report))
    elif fmt == "markdown":
        print(format_markdown_report(report))
    elif fmt == "github":
        rendered = format_github_report(report)
        if rendered:
            print(rendered)
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_pretty_report(report, use_color=use_color))

    return 1 if exceeds_fail_threshold(report.findings, threshold) else 0


if __name__ == "__main__":
    raise SystemExit(main())
