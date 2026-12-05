# django-migrate-doctor

[![PyPI version](https://img.shields.io/pypi/v/django-migrate-doctor.svg)](https://pypi.org/project/django-migrate-doctor/)
[![Python versions](https://img.shields.io/pypi/pyversions/django-migrate-doctor.svg)](https://pypi.org/project/django-migrate-doctor/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Zero-downtime & AST-powered migration doctor for Django 4.2 / 5.x+.**  
Catch table-locking `AddField`/`AlterField` operations, blocking indexes, destructive `RemoveField`/`RenameField` drops, direct model imports, missing `reverse_code`, and merge-conflict migration prefixes **without connecting to a live database**.

> Zero runtime dependencies. Works both as a standalone CLI (`django-migrate-doctor` / `dmd`) in CI and as an optional Django management command (`python manage.py safe_migrate`).

---

## Table of Contents

- [Why django-migrate-doctor?](#why-django-migrate-doctor)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Sample Output](#sample-output)
- [Built-in Rules](#built-in-rules)
- [Django Management Command](#django-management-command)
- [Suppressions & Configuration](#suppressions--configuration)
- [GitHub Actions (SARIF)](#github-actions-sarif)
- [Development & Publishing](#development--publishing)
- [License](#license)

---

## Why django-migrate-doctor?

Migrations that pass locally on an empty SQLite/Postgres table can cause production outages on live traffic:
- **PostgreSQL / MySQL Table Locks**: Non-nullable `AddField`, `AlterField(..., null=False)`, or non-concurrent `AddIndex` locks table writes.
- **Rolling Deploy Crashes**: `RemoveField`, `DeleteModel`, or `RenameField` breaks already-running application containers before the rollout finishes.
- **Broken History & Rollbacks**: Direct `from app.models import ...` imports and `RunPython` missing `reverse_code` fail later in the project lifecycle.

`django-migrate-doctor` parses every migration file with Python's `ast` module in milliseconds and gives you concrete Expand/Contract fixes.

---

## Installation

```bash
# uv (recommended)
uv add --dev django-migrate-doctor

# pip
pip install django-migrate-doctor

# With optional Django management command support
pip install "django-migrate-doctor[django]"
```

Run on demand without installing:

```bash
uvx django-migrate-doctor
```

---

## Quick Start

```bash
django-migrate-doctor
# Short alias:
dmd
```

Scan a specific project directory with a CI failure gate:

```bash
django-migrate-doctor . --fail-on high
```

---

## Sample Output

```text
django-migrate-doctor  (Zero-Downtime Migration Auditor)
----------------------------------------------------------------
Scanned 14 migration file(s) in 12ms
Safety Score: 70/100 (Grade C)
Findings: 2 total (1 critical, 1 high, 0 medium, 0 low)

  1. [CRITICAL] DSM001 Non-Nullable AddField Risks Table Lock
     Location: orders/migrations/0004_status.py:8:9
     Code:     migrations.AddField(model_name="order", name="status", field=models.CharField(max_length=20, default="pending"))
     Issue:    AddField without `null=True` risks table locks/rewrites or missing-column errors during deploy.
     Fix:      Step 1: Add field with `null=True`. Step 2: Backfill rows. Step 3: Enforce NOT NULL safely.
```

---

## Built-in Rules

| Rule ID | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `DSM001` | `critical` | Locking | `AddField` without `null=True` (table rewrite/lock or deploy crash). |
| `DSM002` | `high` | Zero-Downtime | `RemoveField` / `DeleteModel` outside `SeparateDatabaseAndState(state_operations=...)`. |
| `DSM003` | `critical` | Zero-Downtime | `RenameField` / `RenameModel` breaking live application pods. |
| `DSM004` | `high` | Locking | `AddIndex`, `RemoveIndex`, `db_index=True`, or `unique=True` without concurrent index operations. |
| `DSM005` | `high` | Locking | `AddConstraint`, `AlterUniqueTogether`, `AlterIndexTogether` validating under a table lock. |
| `DSM006` | `high` | Locking | `AlterField` setting `null=False` directly. |
| `DSM007` | `medium` | Rollback | `RunPython` missing `reverse_code`. |
| `DSM008` | `high` | Integrity | Direct `from app.models import ...` instead of `apps.get_model()`. |
| `DSM009` | `medium`/`critical` | Rollback | `RunSQL` missing `reverse_sql` or executing `DROP` / `TRUNCATE`. |
| `DSM010` | `high` | Correctness | `AddIndexConcurrently` / `RemoveIndexConcurrently` missing `atomic = False`. |
| `DSM011` | `high` | Conflict | Multiple migration files sharing the same numeric prefix (`0004_*`) in an app. |
| `DSM012` | `medium` | Correctness | Evaluated call (`default=timezone.now()`, `default=uuid.uuid4()`) baked into migration. |

List all rules anytime:

```bash
dmd --rules
```

---

## Django Management Command

Add `"django_safe_migrate"` to `INSTALLED_APPS`:

```python
INSTALLED_APPS = [
    ...,
    "django_safe_migrate",
]
```

Then run:

```bash
python manage.py safe_migrate --fail-on high
```

---

## Suppressions & Configuration

Suppress intentional lines in a migration file:

```python
# dsm-ignore DSM002
migrations.RemoveField(model_name="order", name="legacy_note"),
```

Configure via `pyproject.toml` or `.dsmrc.json`:

```toml
[tool.django-migrate-doctor]
ignore_rules = ["DSM007"]
ignore_paths = ["legacy_app/migrations"]
fail_on = "high"
```

---

## GitHub Actions (SARIF)

```yaml
name: Django Migration Safety
on: [push, pull_request]

jobs:
  migrate-doctor:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v4
      - run: uvx django-migrate-doctor . --format sarif --fail-on none > dmd.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dmd.sarif
```

---

## Development & Publishing

```bash
uv sync
uv run pytest
uv run ruff check src tests
uv build
```

---

## License

[MIT](./LICENSE) © rezasalehidev
