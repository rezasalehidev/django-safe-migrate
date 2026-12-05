"""Unit tests for AST migration rules and suppressions."""

from django_safe_migrate.rules import scan_migration_ast
from django_safe_migrate.suppressions import is_finding_suppressed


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
