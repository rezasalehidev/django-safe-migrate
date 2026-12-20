"""Tests for baseline snapshots, suppression counts, and git-diff scanning."""

import json
import subprocess
from pathlib import Path

from django_safe_migrate.baseline import (
    filter_baselined_findings,
    finding_fingerprint,
    load_baseline,
    save_baseline,
)
from django_safe_migrate.cli import main
from django_safe_migrate.scanner import scan_migrations
from django_safe_migrate.types import MigrationFinding, ScanOptions


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)


def _make_finding(line: int, snippet: str = 'migrations.AddField(name="x")') -> MigrationFinding:
    return MigrationFinding(
        rule_id="DSM001",
        title="Title",
        severity="critical",
        category="locking",
        file_path="orders/migrations/0001.py",
        line=line,
        column=1,
        snippet=snippet,
        message="msg",
        recommendation="rec",
        fix_example="",
    )


def test_baseline_fingerprint_handles_line_shifts_and_multiplicity(tmp_path: Path) -> None:
    f1 = _make_finding(line=10, snippet='  migrations.AddField(name="x")  ')
    f1_shifted = _make_finding(line=42, snippet='migrations.AddField(name="x")')
    assert finding_fingerprint(f1) == finding_fingerprint(f1_shifted)

    baseline_file = tmp_path / ".dsm-baseline.json"
    entries = save_baseline(baseline_file, [f1])
    assert entries == 1

    counts = load_baseline(baseline_file)
    active, baselined = filter_baselined_findings([f1_shifted, _make_finding(line=50)], counts)
    assert baselined == 1
    assert len(active) == 1


def test_cli_write_baseline_and_baseline_filtering(tmp_path: Path) -> None:
    mig_dir = tmp_path / "orders" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "__init__.py").write_text("", encoding="utf-8")
    (mig_dir / "0001_legacy.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="order", name="legacy", field=models.CharField(max_length=10)),
        # dsm-ignore DSM002
        migrations.RemoveField(model_name="order", name="ignored_col"),
    ]
""",
        encoding="utf-8",
    )

    baseline_path = tmp_path / ".dsm-baseline.json"
    assert main([str(tmp_path), "--write-baseline", str(baseline_path)]) == 0
    assert baseline_path.is_file()

    # Baseline covers legacy finding -> passes with exit 0
    assert main([str(tmp_path), "--baseline", str(baseline_path), "--fail-on", "high"]) == 0

    report = scan_migrations(ScanOptions(root_dir=str(tmp_path), baseline_path=str(baseline_path)))
    assert report.summary is not None
    assert report.summary.total == 0
    assert report.summary.baselined == 1
    assert report.summary.suppressed == 1

    # Adding a new unsafe migration fails even with the old baseline
    (mig_dir / "0002_new.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="order", name="fresh", field=models.CharField(max_length=10)),
    ]
""",
        encoding="utf-8",
    )
    assert main([str(tmp_path), "--baseline", str(baseline_path), "--fail-on", "high"]) == 1


def test_missing_baseline_and_invalid_git_ref_return_exit_2(tmp_path: Path) -> None:
    assert main([str(tmp_path), "--baseline", str(tmp_path / "missing.json")]) == 2
    assert main([str(tmp_path), "--changed-only"]) == 2


def test_git_diff_changed_only_and_since(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.email", "ci@example.com")
    _git(tmp_path, "config", "user.name", "CI")

    mig_dir = tmp_path / "orders" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "__init__.py").write_text("", encoding="utf-8")
    (mig_dir / "0001_legacy.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = []
    operations = [
        migrations.AddField(model_name="order", name="legacy", field=models.CharField(max_length=10)),
    ]
""",
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "initial legacy migration")

    # No changes yet -> changed_only finds 0 files and passes
    clean_report = scan_migrations(ScanOptions(root_dir=str(tmp_path), changed_only=True))
    assert clean_report.summary is not None
    assert clean_report.summary.files_scanned == 0
    assert clean_report.findings == []

    # Add a safe new migration (untracked) -> scanned, passes
    (mig_dir / "0002_safe.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("orders", "0001_legacy")]
    operations = [
        migrations.AddField(model_name="order", name="note", field=models.CharField(max_length=10, null=True)),
    ]
""",
        encoding="utf-8",
    )
    assert main([str(tmp_path), "--changed-only", "--fail-on", "high"]) == 0

    # Commit 0002_safe on a feature branch, then add an unsafe 0003_bad
    _git(tmp_path, "checkout", "-b", "feat/add-fields")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "add safe migration")
    (mig_dir / "0003_bad.py").write_text(
        """
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("orders", "0002_safe")]
    operations = [
        migrations.AddField(model_name="order", name="bad", field=models.IntegerField()),
    ]
""",
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "add unsafe migration")

    # --since main should scan 0002_safe and 0003_bad, ignoring 0001_legacy
    since_report = scan_migrations(ScanOptions(root_dir=str(tmp_path), since="main"))
    assert since_report.summary is not None
    assert since_report.summary.files_scanned == 2
    assert len(since_report.findings) == 1
    assert since_report.findings[0].file_path == "orders/migrations/0003_bad.py"

    # Scanning a single migration file directly also works
    single_out = main([str(mig_dir / "0002_safe.py"), "--format", "json", "--fail-on", "high"])
    assert single_out == 0

    # Invalid --since ref returns exit code 2
    assert main([str(tmp_path), "--since", "nonexistent-branch-xyz"]) == 2
    assert json.loads(
        (tmp_path / ".dsmrc.json").write_text('{"ignore_rules": []}') and '{"ok": true}'
    )
