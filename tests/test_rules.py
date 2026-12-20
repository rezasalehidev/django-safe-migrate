"""Unit tests for AST migration rules and suppressions."""

import pytest

from django_safe_migrate.rules import RULE_PRESETS, scan_migration_ast
from django_safe_migrate.scanner import scan_migrations
from django_safe_migrate.suppressions import is_finding_suppressed
from django_safe_migrate.types import ScanOptions


def test_flags_non_nullable_add_field_blocking_index_and_evaluated_default() -> None:
    code = """
from django.db import migrations, models
from django.utils import timezone

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(
            model_name="order",
            name="status",
            field=models.CharField(max_length=20, default="pending", db_index=True),
        ),
        migrations.AddField(
            model_name="order",
            name="created_at",
            field=models.DateTimeField(null=True, default=timezone.now()),
        ),
    ]
"""
    findings = scan_migration_ast("orders/migrations/0002_status.py", code)
    ids = [f.rule_id for f in findings]
    assert "DSM001" in ids
    assert "DSM004" in ids
    assert "DSM012" in ids


def test_allows_safe_expand_and_concurrent_index_with_atomic_false() -> None:
    code = """
from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models

class Migration(migrations.Migration):
    atomic = False
    operations = [
        migrations.AddField(
            model_name="order",
            name="status",
            field=models.CharField(max_length=20, null=True),
        ),
        AddIndexConcurrently(
            model_name="order",
            index=models.Index(fields=["status"], name="order_status_idx"),
        ),
    ]
"""
    findings = scan_migration_ast("orders/migrations/0002_safe.py", code)
    assert findings == []


def test_flags_destructive_ops_direct_imports_and_missing_reverse_code() -> None:
    code = """
from django.db import migrations
from accounts.models import User

def forward(apps, schema_editor):
    pass

class Migration(migrations.Migration):
    operations = [
        migrations.RemoveField(model_name="user", name="legacy"),
        migrations.RenameField(model_name="user", old_name="a", new_name="b"),
        migrations.RunPython(forward),
        migrations.RunSQL("DROP TABLE legacy_logs;"),
    ]
"""
    findings = scan_migration_ast("accounts/migrations/0003_cleanup.py", code)
    ids = {f.rule_id for f in findings}
    assert {"DSM008", "DSM002", "DSM003", "DSM007", "DSM009"} <= ids


def test_allows_separate_database_and_state_for_state_removal() -> None:
    code = """
from django.db import migrations

class Migration(migrations.Migration):
    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.RemoveField(model_name="user", name="legacy"),
            ],
            database_operations=[],
        ),
    ]
"""
    findings = scan_migration_ast("accounts/migrations/0004_state_only.py", code)
    assert findings == []


def test_inline_dsm_ignore_suppression() -> None:
    lines = [
        "# dsm-ignore DSM002",
        "migrations.RemoveField(model_name='user', name='old'),",
    ]
    assert is_finding_suppressed(lines, 2, "DSM002") is True
    assert is_finding_suppressed(lines, 2, "DSM003") is False


def test_flags_foreign_key_and_onetoone_without_db_constraint_false() -> None:
    code = """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(
            model_name="order",
            name="customer",
            field=models.ForeignKey(to="accounts.Customer", on_delete=models.CASCADE, null=True),
        ),
        migrations.AddField(
            model_name="order",
            name="profile",
            field=models.OneToOneField(to="accounts.Profile", on_delete=models.CASCADE, null=True),
        ),
        migrations.AddField(
            model_name="order",
            name="safe_ref",
            field=models.ForeignKey(
                to="accounts.Ref",
                on_delete=models.CASCADE,
                null=True,
                db_constraint=False,
            ),
        ),
    ]
"""
    findings = scan_migration_ast("orders/migrations/0005_fk.py", code)
    dsm013 = [f for f in findings if f.rule_id == "DSM013"]
    assert len(dsm013) == 2
    assert all(f.severity == "high" for f in dsm013)


def test_alter_field_flags_blocking_index_and_null_false() -> None:
    code = """
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AlterField(
            model_name="order",
            name="code",
            field=models.CharField(max_length=20, null=False, unique=True),
        ),
    ]
"""
    findings = scan_migration_ast("orders/migrations/0006_alter.py", code)
    ids = {f.rule_id for f in findings}
    assert {"DSM006", "DSM004"} <= ids


def test_run_sql_concurrent_requires_atomic_false_and_flags_non_concurrent_drop_index() -> None:
    unsafe_code = """
from django.db import migrations

class Migration(migrations.Migration):
    operations = [
        migrations.RunSQL(
            "CREATE INDEX CONCURRENTLY idx_orders_status ON orders_order (status);",
            reverse_sql="DROP INDEX idx_orders_status;",
        ),
    ]
"""
    unsafe_findings = scan_migration_ast("orders/migrations/0007_sql.py", unsafe_code)
    assert any(f.rule_id == "DSM010" for f in unsafe_findings)
    assert any(f.rule_id == "DSM009" and f.severity == "critical" for f in unsafe_findings)

    safe_code = """
from django.db import migrations

class Migration(migrations.Migration):
    atomic = False
    operations = [
        migrations.RunSQL(
            "CREATE INDEX CONCURRENTLY idx_orders_status ON orders_order (status);",
            reverse_sql="DROP INDEX CONCURRENTLY idx_orders_status;",
        ),
    ]
"""
    assert scan_migration_ast("orders/migrations/0007_sql_safe.py", safe_code) == []


def test_rule_presets_filter_and_validate(tmp_path) -> None:
    mig_dir = tmp_path / "orders" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "__init__.py").write_text("", encoding="utf-8")
    (mig_dir / "0001_mixed.py").write_text(
        """
from django.db import migrations, models

def fw(apps, schema_editor):
    pass

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="order", name="x", field=models.IntegerField()),
        migrations.RunPython(fw),
    ]
""",
        encoding="utf-8",
    )

    locking_report = scan_migrations(ScanOptions(root_dir=str(tmp_path), preset="locking"))
    assert {f.rule_id for f in locking_report.findings} == {"DSM001"}

    rollback_report = scan_migrations(ScanOptions(root_dir=str(tmp_path), preset="rollback"))
    assert {f.rule_id for f in rollback_report.findings} == {"DSM007"}
    assert "DSM016" in RULE_PRESETS["strict"]

    with pytest.raises(ValueError, match="Unknown preset"):
        scan_migrations(ScanOptions(root_dir=str(tmp_path), preset="unknown"))  # type: ignore[arg-type]
