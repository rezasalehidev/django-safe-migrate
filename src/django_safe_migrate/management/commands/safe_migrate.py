"""Optional Django management command: `python manage.py safe_migrate`."""

from __future__ import annotations

try:
    from django.conf import settings
    from django.core.management.base import BaseCommand, CommandError
except ImportError as exc:  # pragma: no cover - only triggered if Django isn't installed
    raise ImportError(
        "django-safe-migrate management command requires Django. Install with: pip install 'django-migrate-doctor[django]'"
    ) from exc

from ...formatters import (
    format_github_report,
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
from ...scanner import exceeds_fail_threshold, scan_migrations
from ...types import ScanOptions


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


class Command(BaseCommand):
    """Audit Django migration files for zero-downtime deployment safety."""

    help = "Lint Django migration files for table locks, destructive drops, and conflicts."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--format",
            choices=("pretty", "json", "sarif", "markdown", "github"),
            default="pretty",
        )
        parser.add_argument(
            "--fail-on",
            choices=("critical", "high", "medium", "low", "none"),
            default="high",
        )
        parser.add_argument(
            "--preset",
            choices=("strict", "zero-downtime", "locking", "rollback"),
            default=None,
        )
        parser.add_argument("--ignore", default="")
        parser.add_argument("--only", default="")
        parser.add_argument("--baseline", default=None)
        parser.add_argument("--since", default=None)
        parser.add_argument("--changed-only", action="store_true")

    def handle(self, *args, **options) -> None:
        root_dir = str(getattr(settings, "BASE_DIR", "."))
        try:
            report = scan_migrations(
                ScanOptions(
                    root_dir=root_dir,
                    ignore_rules=_split_csv(options["ignore"]),
                    only_rules=_split_csv(options["only"]),
                    baseline_path=options["baseline"],
                    since=options["since"],
                    changed_only=options["changed_only"],
                    preset=options["preset"],
                )
            )
        except (ValueError, TypeError) as exc:
            raise CommandError(str(exc)) from exc

        fmt = options["format"]
        if fmt == "json":
            self.stdout.write(format_json_report(report))
        elif fmt == "sarif":
            self.stdout.write(format_sarif_report(report))
        elif fmt == "markdown":
            self.stdout.write(format_markdown_report(report))
        elif fmt == "github":
            rendered = format_github_report(report)
            if rendered:
                self.stdout.write(rendered)
        else:
            self.stdout.write(format_pretty_report(report, use_color=self.stdout.isatty()))

        if exceeds_fail_threshold(report.findings, options["fail_on"]):
            raise CommandError("Migration safety check failed threshold.")
