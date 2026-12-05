"""Optional Django management command: `python manage.py safe_migrate`."""

from __future__ import annotations

try:
    from django.conf import settings
    from django.core.management.base import BaseCommand, CommandError
except ImportError as exc:  # pragma: no cover - only triggered if Django isn't installed
    raise ImportError(
        "django-safe-migrate management command requires Django. Install with: pip install 'django-safe-migrate[django]'"
    ) from exc

from ...formatters import format_json_report, format_pretty_report, format_sarif_report
from ...scanner import exceeds_fail_threshold, scan_migrations
from ...types import ScanOptions


class Command(BaseCommand):
    """Audit Django migration files for zero-downtime deployment safety."""

    help = "Lint Django migration files for table locks, destructive drops, and conflicts."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--format", choices=("pretty", "json", "sarif"), default="pretty")
        parser.add_argument(
            "--fail-on",
            choices=("critical", "high", "medium", "low", "none"),
            default="high",
        )
        parser.add_argument("--ignore", default="")

    def handle(self, *args, **options) -> None:
        root_dir = str(getattr(settings, "BASE_DIR", "."))
        ignore = tuple(i.strip() for i in options["ignore"].split(",") if i.strip())
        report = scan_migrations(ScanOptions(root_dir=root_dir, ignore_rules=ignore))

        fmt = options["format"]
        if fmt == "json":
            self.stdout.write(format_json_report(report))
        elif fmt == "sarif":
            self.stdout.write(format_sarif_report(report))
        else:
            self.stdout.write(format_pretty_report(report, use_color=self.stdout.isatty()))

        if exceeds_fail_threshold(report.findings, options["fail_on"]):
            raise CommandError("Migration safety check failed threshold.")
