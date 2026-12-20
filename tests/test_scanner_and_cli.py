"""Integration tests for scanner, duplicate prefix detection, formatters, and CLI."""

import json
from pathlib import Path

from django_safe_migrate import __version__
from django_safe_migrate.cli import main
from django_safe_migrate.formatters import (
    format_github_report,
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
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
    assert sarif["runs"][0]["tool"]["driver"]["version"] == __version__
    assert len(sarif["runs"][0]["results"]) == len(report.findings)

    parsed_json = json.loads(format_json_report(report))
    assert parsed_json["summary"]["total"] == len(report.findings)

    md = format_markdown_report(report)
    assert "## django-migrate-doctor Report" in md
    assert "DSM001" in md
    assert "```python" in md

    gh = format_github_report(report)
    assert "::error file=billing/migrations/0002_a.py" in gh

    pretty = format_pretty_report(report, use_color=False)
    assert "Safety Score:" in pretty

    exit_code = main([str(tmp_path), "--format", "json", "--fail-on", "high"])
    assert exit_code == 1


def test_cli_markdown_github_and_include_ignore_paths(tmp_path: Path, capsys) -> None:
    app_a = tmp_path / "app_a" / "migrations"
    app_b = tmp_path / "app_b" / "migrations"
    app_a.mkdir(parents=True)
    app_b.mkdir(parents=True)
    (app_a / "__init__.py").write_text("", encoding="utf-8")
    (app_b / "__init__.py").write_text("", encoding="utf-8")

    bad_mig = """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="item", name="title", field=models.CharField(max_length=50)),
    ]
"""
    (app_a / "0001_bad.py").write_text(bad_mig, encoding="utf-8")
    (app_b / "0001_bad.py").write_text(bad_mig, encoding="utf-8")

    code = main(
        [
            str(tmp_path),
            "--include-path",
            "app_a/migrations",
            "--format",
            "markdown",
            "--fail-on",
            "none",
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "app_a/migrations/0001_bad.py" in captured.out
    assert "app_b/migrations/0001_bad.py" not in captured.out

    code_gh = main(
        [
            str(tmp_path),
            "--ignore-path",
            "app_a/migrations",
            "--format",
            "github",
            "--fail-on",
            "high",
        ]
    )
    assert code_gh == 1
    captured_gh = capsys.readouterr()
    assert "app_b/migrations/0001_bad.py" in captured_gh.out
    assert "app_a/migrations/0001_bad.py" not in captured_gh.out


def test_cli_version_rules_and_toml_config(tmp_path: Path, capsys) -> None:
    import pytest

    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    assert main(["--rules"]) == 0
    rules_out = capsys.readouterr().out
    assert "DSM013" in rules_out
    assert "DSM016" in rules_out

    mig_dir = tmp_path / "shop" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "__init__.py").write_text("", encoding="utf-8")
    (mig_dir / "0001_add.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="item", name="title", field=models.CharField(max_length=50)),
    ]
""",
        encoding="utf-8",
    )
    cfg = tmp_path / "custom.toml"
    cfg.write_text('ignore_rules = ["DSM001"]\nfail_on = "high"\n', encoding="utf-8")
    assert main([str(tmp_path), "--config", str(cfg)]) == 0

