"""Unit tests for static AST migration dependency graph checks (DSM014-DSM016)."""

from pathlib import Path

from django_safe_migrate.scanner import scan_migrations
from django_safe_migrate.types import ScanOptions


def _write_mig(app_dir: Path, name: str, deps: str, extra: str = "") -> None:
    mig_dir = app_dir / "migrations"
    mig_dir.mkdir(parents=True, exist_ok=True)
    init = mig_dir / "__init__.py"
    if not init.exists():
        init.write_text("", encoding="utf-8")
    (mig_dir / f"{name}.py").write_text(
        f"""
from django.db import migrations

class Migration(migrations.Migration):
    dependencies = {deps}
{extra}
    operations = []
""",
        encoding="utf-8",
    )


def test_detects_broken_local_dependency_and_ignores_external_or_special(tmp_path: Path) -> None:
    orders = tmp_path / "orders"
    _write_mig(
        orders,
        "0001_initial",
        '[("auth", "0012_alter_user_first_name_max_length"), ("users", "__first__")]',
    )
    _write_mig(
        orders,
        "0002_bad_dep",
        '[("orders", "0099_missing_migration")]',
    )
    users = tmp_path / "users"
    _write_mig(users, "0001_initial", "[]")

    report = scan_migrations(ScanOptions(root_dir=str(tmp_path)))
    dsm014 = [f for f in report.findings if f.rule_id == "DSM014"]
    assert len(dsm014) == 1
    assert "0099_missing_migration" in dsm014[0].message
    assert dsm014[0].file_path == "orders/migrations/0002_bad_dep.py"


def test_detects_multiple_unmerged_heads_with_different_prefixes(tmp_path: Path) -> None:
    orders = tmp_path / "orders"
    _write_mig(orders, "0001_initial", "[]")
    _write_mig(orders, "0002_feat_a", '[("orders", "0001_initial")]')
    _write_mig(orders, "0003_feat_b", '[("orders", "0001_initial")]')

    report = scan_migrations(ScanOptions(root_dir=str(tmp_path)))
    dsm015 = [f for f in report.findings if f.rule_id == "DSM015"]
    assert len(dsm015) == 1
    assert "0002_feat_a" in dsm015[0].message
    assert "0003_feat_b" in dsm015[0].message

    # Adding a merge migration resolves DSM015
    _write_mig(
        orders,
        "0004_merge",
        '[("orders", "0002_feat_a"), ("orders", "0003_feat_b")]',
    )
    clean_report = scan_migrations(ScanOptions(root_dir=str(tmp_path)))
    assert [f for f in clean_report.findings if f.rule_id == "DSM015"] == []


def test_squashed_replaces_prevents_false_positives_for_dsm014_and_dsm015(tmp_path: Path) -> None:
    orders = tmp_path / "orders"
    _write_mig(orders, "0001_initial", "[]")
    _write_mig(orders, "0002_old", '[("orders", "0001_initial")]')
    _write_mig(
        orders,
        "0001_squashed_0002",
        "[]",
        extra='    replaces = [("orders", "0001_initial"), ("orders", "0002_old")]\n',
    )
    _write_mig(orders, "0003_after_squash", '[("orders", "0002_old")]')

    report = scan_migrations(ScanOptions(root_dir=str(tmp_path)))
    graph_findings = [f for f in report.findings if f.rule_id in {"DSM014", "DSM015", "DSM016"}]
    assert graph_findings == []


def test_detects_circular_migration_dependency(tmp_path: Path) -> None:
    orders = tmp_path / "orders"
    billing = tmp_path / "billing"
    _write_mig(orders, "0001_initial", '[("billing", "0001_initial")]')
    _write_mig(billing, "0001_initial", '[("orders", "0001_initial")]')

    report = scan_migrations(ScanOptions(root_dir=str(tmp_path)))
    dsm016 = [f for f in report.findings if f.rule_id == "DSM016"]
    assert len(dsm016) == 1
    assert dsm016[0].severity == "critical"
    assert "orders.0001_initial" in dsm016[0].message
    assert "billing.0001_initial" in dsm016[0].message
