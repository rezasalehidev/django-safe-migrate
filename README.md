# django-migrate-doctor

[![PyPI version](https://img.shields.io/pypi/v/django-migrate-doctor.svg)](https://pypi.org/project/django-migrate-doctor/)
[![Python versions](https://img.shields.io/pypi/pyversions/django-migrate-doctor.svg)](https://pypi.org/project/django-migrate-doctor/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Zero-downtime & AST-powered migration doctor for Django 4.2 / 5.x+.**  
Catch table-locking `AddField`/`AlterField`/`ForeignKey` operations, blocking indexes, destructive `RemoveField`/`RenameField` drops, direct model imports, missing `reverse_code`, broken/circular dependency graphs, and merge-conflict heads **without connecting to a live database**.

> Zero runtime dependencies. Works both as a standalone CLI (`django-migrate-doctor` / `dmd`) in CI and as an optional Django management command (`python manage.py safe_migrate`).

---

## Table of Contents

- [Why django-migrate-doctor?](#why-django-migrate-doctor)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Sample Output](#sample-output)
- [Built-in Rules & Presets](#built-in-rules--presets)
- [Git-Diff Incremental Scanning](#git-diff-incremental-scanning)
- [Baseline Snapshots](#baseline-snapshots)
- [Output Formats (Pretty, JSON, SARIF, Markdown, GitHub)](#output-formats-pretty-json-sarif-markdown-github)
- [Django Management Command](#django-management-command)
- [Suppressions & Configuration](#suppressions--configuration)
- [GitHub Actions (SARIF & Annotations)](#github-actions-sarif--annotations)
- [Development & Publishing](#development--publishing)
- [License](#license)

---

## Why django-migrate-doctor?

Migrations that pass locally on an empty SQLite/Postgres table can cause production outages on live traffic:
- **PostgreSQL / MySQL Table Locks**: Non-nullable `AddField`, `AlterField(..., null=False)`, `ForeignKey`/`OneToOneField` constraints, or non-concurrent `AddIndex` locks table writes.
- **Rolling Deploy Crashes**: `RemoveField`, `DeleteModel`, or `RenameField` breaks already-running application containers before the rollout finishes.
- **Broken History & Dependency Graphs**: Direct `from app.models import ...` imports, `RunPython` missing `reverse_code`, broken dependencies, circular graphs, and multiple unmerged migration heads break deployments and rollbacks.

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

Scan a specific project directory or single migration file with a CI failure gate:

```bash
django-migrate-doctor . --fail-on high
dmd orders/migrations/0004_status.py
```

Check version:

```bash
dmd --version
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

## Built-in Rules & Presets

| Rule ID | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `DSM001` | `critical` | Locking | `AddField` without `null=True` (table rewrite/lock or deploy crash). |
| `DSM002` | `high` | Zero-Downtime | `RemoveField` / `DeleteModel` outside `SeparateDatabaseAndState(state_operations=...)`. |
| `DSM003` | `critical` | Zero-Downtime | `RenameField` / `RenameModel` breaking live application pods. |
| `DSM004` | `high` | Locking | `AddIndex`, `RemoveIndex`, `db_index=True`, or `unique=True` (on `AddField`/`AlterField`) without concurrent index operations. |
| `DSM005` | `high` | Locking | `AddConstraint`, `AlterUniqueTogether`, `AlterIndexTogether` validating under a table lock. |
| `DSM006` | `high` | Locking | `AlterField` setting `null=False` directly. |
| `DSM007` | `medium` | Rollback | `RunPython` missing `reverse_code`. |
| `DSM008` | `high` | Integrity | Direct `from app.models import ...` instead of `apps.get_model()`. |
| `DSM009` | `medium`/`critical` | Rollback | `RunSQL` missing `reverse_sql` or executing `DROP` / `TRUNCATE` / `RENAME` / non-concurrent `DROP INDEX`. |
| `DSM010` | `high` | Correctness | `AddIndexConcurrently`, `RemoveIndexConcurrently`, or `RunSQL(... CONCURRENTLY ...)` missing `atomic = False`. |
| `DSM011` | `high` | Conflict | Multiple migration files sharing the same numeric prefix (`0004_*`) in an app. |
| `DSM012` | `medium` | Correctness | Evaluated call (`default=timezone.now()`, `default=uuid.uuid4()`) baked into migration. |
| `DSM013` | `high` | Locking | `AddField` with `ForeignKey` or `OneToOneField` and `db_constraint=True` (default), locking both tables. |
| `DSM014` | `high` | Conflict | Broken local migration dependency referencing a non-existent migration in a local app. |
| `DSM015` | `high` | Conflict | Multiple unmerged leaf migrations (heads) in an app's dependency graph, even with differing prefixes. |
| `DSM016` | `critical` | Conflict | Circular migration dependency cycle across or within apps. |

List all rules anytime:

```bash
dmd --rules
```

### Rule Presets

Use `--preset` (or `preset` in config) to target a focused rule group:

- `strict`: All rules (`DSM001`–`DSM016`, default).
- `zero-downtime`: Locking, destructive schema changes, and graph conflicts (`DSM001`–`DSM006`, `DSM010`, `DSM011`, `DSM013`–`DSM016`).
- `locking`: Table-locking and concurrent index rules (`DSM001`, `DSM004`, `DSM005`, `DSM006`, `DSM010`, `DSM013`).
- `rollback`: Rollback and historical integrity rules (`DSM007`, `DSM008`, `DSM009`, `DSM012`).

```bash
dmd --preset locking --fail-on high
```

---

## Git-Diff Incremental Scanning

In mature Django repositories with hundreds of historical migrations, gate pull requests only on newly added or edited migrations while still checking graph conflicts (`DSM011`, `DSM014`–`DSM016`) involving those files:

```bash
# Scan migrations changed or added since origin/main (including untracked files)
dmd --since origin/main

# Scan only uncommitted / untracked working-tree migrations
dmd --changed-only

# Target or exclude specific path substrings
dmd --include-path orders/migrations --ignore-path legacy_app/migrations
```

---

## Baseline Snapshots

Adopt `django-migrate-doctor` in an existing codebase without fixing every legacy migration up front:

```bash
# 1. Snapshot existing findings to a baseline file
dmd --write-baseline .dsm-baseline.json

# 2. Enforce zero-downtime checks only on new/unbaselined findings in CI
dmd --baseline .dsm-baseline.json --fail-on high
```

Findings are matched via line-independent fingerprints (`rule_id`, `file_path`, normalized code snippet) with multiplicity counting, so shifting line numbers elsewhere in a file won't invalidate your baseline.

---

## Output Formats (Pretty, JSON, SARIF, Markdown, GitHub)

```bash
dmd --format pretty     # Colorized terminal report (default)
dmd --format json       # Machine-readable JSON with summary & findings
dmd --format sarif      # SARIF v2.1.0 for GitHub Code Scanning
dmd --format markdown   # PR-ready Markdown summary table + fix examples
dmd --format github     # GitHub Actions workflow annotations (::error / ::warning)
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
python manage.py safe_migrate --since origin/main --format markdown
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
preset = "strict"
ignore_rules = ["DSM007"]
ignore_paths = ["legacy_app/migrations"]
baseline = ".dsm-baseline.json"
fail_on = "high"
```

---

## GitHub Actions (SARIF & Annotations)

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
        with:
          fetch-depth: 0
      - uses: astral-sh/setup-uv@v4
      - run: uvx django-migrate-doctor . --since origin/main --format github --fail-on high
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
