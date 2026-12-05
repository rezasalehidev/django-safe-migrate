"""Integration tests for scanner, duplicate prefix detection, SARIF, and CLI."""

import json
from pathlib import Path

from django_safe_migrate.cli import main
from django_safe_migrate.formatters import format_json_report, format_sarif_report
from django_safe_migrate.scanner import exceeds_fail_threshold, scan_migrations
from django_safe_migrate.types import ScanOptions


def test_detects_duplicate_prefixes_and_formats_reports(tmp_path: Path) -> None:
    mig_dir = tmp_path / "billing" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "__init__.py").write_text("", encoding="utf-8")
    (mig_dir / "0001_initial.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.CreateModel(name="Invoice", fields=[("id", models.AutoField(primary_key=True))]),
    ]
""",
        encoding="utf-8",
    )
    (mig_dir / "0002_a.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="invoice", name="note", field=models.TextField(default="")),
    ]
""",
        encoding="utf-8",
    )
    (mig_dir / "0002_b.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="invoice", name="code", field=models.CharField(max_length=10, null=True)),
    ]
""",
        encoding="utf-8",
    )

    report = scan_migrations(ScanOptions(root_dir=str(tmp_path)))
    assert report.summary is not None
    assert report.summary.files_scanned == 3
    ids = {f.rule_id for f in report.findings}
    assert "DSM001" in ids
    assert "DSM011" in ids
    assert exceeds_fail_threshold(report.findings, "high") is True

    sarif = json.loads(format_sarif_report(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)

    parsed_json = json.loads(format_json_report(report))
    assert parsed_json["summary"]["total"] == len(report.findings)

    exit_code = main([str(tmp_path), "--format", "json", "--fail-on", "high"])
    assert exit_code == 1
