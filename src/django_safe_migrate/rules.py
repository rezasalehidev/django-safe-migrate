"""AST-based Django migration safety rules."""

from __future__ import annotations

import ast
import re

from .types import MigrationFinding, PresetName, RuleDefinition

RULE_DEFINITIONS: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        id="DSM001",
        title="Non-Nullable AddField Risks Table Lock",
        severity="critical",
        category="locking",
        description="Adding a non-nullable field directly can lock/rewrite existing tables; use Expand/Contract with null=True first.",
    ),
    RuleDefinition(
        id="DSM002",
        title="Destructive RemoveField or DeleteModel",
        severity="high",
        category="zero-downtime",
        description="Dropping columns or tables while older application instances still query them causes runtime ProgrammingError.",
    ),
    RuleDefinition(
        id="DSM003",
        title="Breaking RenameField or RenameModel",
        severity="critical",
        category="zero-downtime",
        description="Renaming columns or tables breaks running application pods during rolling deployments.",
    ),
    RuleDefinition(
        id="DSM004",
        title="Blocking Index Creation or Removal Without Concurrent",
        severity="high",
        category="locking",
        description="Standard AddIndex/RemoveIndex/db_index locks table writes; use AddIndexConcurrently with atomic = False on PostgreSQL.",
    ),
    RuleDefinition(
        id="DSM005",
        title="Blocking Constraint Addition (UniqueConstraint / CheckConstraint)",
        severity="high",
        category="locking",
        description="Adding constraints or alter_unique_together scans and locks the table during validation.",
    ),
    RuleDefinition(
        id="DSM006",
        title="Unsafe AlterField Tightening (null=False or max_length)",
        severity="high",
        category="locking",
        description="Altering a column to null=False or modifying column types triggers full table validation locks.",
    ),
    RuleDefinition(
        id="DSM007",
        title="RunPython Missing reverse_code",
        severity="medium",
        category="rollback",
        description="RunPython without reverse_code prevents Django from rolling back the migration safely.",
    ),
    RuleDefinition(
        id="DSM008",
        title="Direct Model Import in Migration File",
        severity="high",
        category="integrity",
        description="Importing live models directly instead of apps.get_model() breaks historical migrations after future model edits.",
    ),
    RuleDefinition(
        id="DSM009",
        title="RunSQL Missing reverse_sql or Destructive Raw DDL",
        severity="medium",
        category="rollback",
        description="RunSQL without reverse_sql cannot be reversed, and raw DROP/TRUNCATE/RENAME statements risk data loss or downtime.",
    ),
    RuleDefinition(
        id="DSM010",
        title="Concurrent Operation Missing atomic = False",
        severity="high",
        category="correctness",
        description="PostgreSQL concurrent index operations fail inside a transaction block unless Migration.atomic = False.",
    ),
    RuleDefinition(
        id="DSM011",
        title="Duplicate Migration Prefix Number in App",
        severity="high",
        category="conflict",
        description="Multiple migration files share the same numeric prefix (e.g. 0004_*), indicating an unmerged migration branch conflict.",
    ),
    RuleDefinition(
        id="DSM012",
        title="Evaluated Function Call Used as Field Default",
        severity="medium",
        category="correctness",
        description="Calling datetime.now() or timezone.now() with () bakes a single static timestamp into the migration instead of passing the callable.",
    ),
    RuleDefinition(
        id="DSM013",
        title="ForeignKey or OneToOneField Addition Locks Referenced Table",
        severity="high",
        category="locking",
        description="Adding a ForeignKey or OneToOneField with db_constraint=True (default) locks both the target and referenced tables during validation.",
    ),
    RuleDefinition(
        id="DSM014",
        title="Broken Local Migration Dependency",
        severity="high",
        category="conflict",
        description="A migration declares a dependency on another migration in a local app that does not exist (and is not replaced by a squashed migration).",
    ),
    RuleDefinition(
        id="DSM015",
        title="Multiple Unmerged Migration Heads in App",
        severity="high",
        category="conflict",
        description="An app has multiple leaf migrations with different names/prefixes, indicating an unmerged branch conflict in the dependency graph.",
    ),
    RuleDefinition(
        id="DSM016",
        title="Circular Migration Dependency",
        severity="critical",
        category="conflict",
        description="A cycle exists in the migration dependency graph, preventing Django from resolving a valid migration order.",
    ),
)

RULE_MAP: dict[str, RuleDefinition] = {rule.id: rule for rule in RULE_DEFINITIONS}

RULE_PRESETS: dict[PresetName, tuple[str, ...]] = {
    "strict": tuple(rule.id for rule in RULE_DEFINITIONS),
    "zero-downtime": (
        "DSM001",
        "DSM002",
        "DSM003",
        "DSM004",
        "DSM005",
        "DSM006",
        "DSM010",
        "DSM011",
        "DSM013",
        "DSM014",
        "DSM015",
        "DSM016",
    ),
    "locking": ("DSM001", "DSM004", "DSM005", "DSM006", "DSM010", "DSM013"),
    "rollback": ("DSM007", "DSM008", "DSM009", "DSM012"),
}

_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:DROP\s+(?:TABLE|COLUMN|SCHEMA|DATABASE)|TRUNCATE\s+(?:TABLE\s+)?)\b"
    r"|\bDROP\s+INDEX\b(?!\s+CONCURRENTLY\b)"
    r"|\bALTER\s+TABLE\b[^;]*\bRENAME\b",
    re.IGNORECASE,
)

_CONCURRENT_SQL_RE = re.compile(
    r"\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|REINDEX(?:\s+\w+)?)\s+CONCURRENTLY\b",
    re.IGNORECASE,
)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _get_kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_bool_literal(node: ast.AST | None, expected: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is expected


def _line_snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _make_finding(
    *,
    rule_id: str,
    file_path: str,
    node: ast.AST,
    lines: list[str],
    message: str,
    recommendation: str,
    fix_example: str,
    severity_override: str | None = None,
) -> MigrationFinding:
    rule = RULE_MAP[rule_id]
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0) + 1
    severity = severity_override or rule.severity
    return MigrationFinding(
        rule_id=rule.id,
        title=rule.title,
        severity=severity,  # type: ignore[arg-type]
        category=rule.category,
        file_path=file_path,
        line=line,
        column=col,
        snippet=_line_snippet(lines, line),
        message=message,
        recommendation=recommendation,
        fix_example=fix_example,
    )


def _check_direct_model_imports(
    tree: ast.Module, file_path: str, lines: list[str]
) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "models" or module.endswith(".models"):
                findings.append(
                    _make_finding(
                        rule_id="DSM008",
                        file_path=file_path,
                        node=node,
                        lines=lines,
                        message=f"Direct import from '{module}' inside migration freezes current model state inconsistently.",
                        recommendation="Use `apps.get_model('app_label', 'ModelName')` inside RunPython functions.",
                        fix_example="def backfill(apps, schema_editor):\n    User = apps.get_model('accounts', 'User')",
                    )
                )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.endswith(".models"):
                    findings.append(
                        _make_finding(
                            rule_id="DSM008",
                            file_path=file_path,
                            node=node,
                            lines=lines,
                            message=f"Direct import of '{alias.name}' inside migration.",
                            recommendation="Replace direct model imports with `apps.get_model('app_label', 'ModelName')`.",
                            fix_example="User = apps.get_model('accounts', 'User')",
                        )
                    )
    return findings


def _has_atomic_false(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "Migration":
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id == "atomic":
                            return _is_bool_literal(stmt.value, False)
    return False


def _is_inside_state_operations_only(call: ast.Call, parents: dict[ast.AST, ast.AST]) -> bool:
    curr: ast.AST | None = call
    while curr is not None:
        parent = parents.get(curr)
        if isinstance(parent, ast.keyword) and parent.arg == "state_operations":
            grand = parents.get(parent)
            if isinstance(grand, ast.Call) and _dotted_name(grand.func).endswith(
                "SeparateDatabaseAndState"
            ):
                return True
        curr = parent
    return False


def _extract_field_call(call: ast.Call) -> ast.Call | None:
    field_node = _get_kwarg(call, "field")
    if field_node is None and len(call.args) >= 3:
        field_node = call.args[2]
    return field_node if isinstance(field_node, ast.Call) else None


def _check_blocking_index_kwargs(
    field_node: ast.Call,
    call: ast.Call,
    file_path: str,
    lines: list[str],
    op_label: str,
) -> list[MigrationFinding]:
    db_index_arg = _get_kwarg(field_node, "db_index")
    unique_arg = _get_kwarg(field_node, "unique")
    if _is_bool_literal(db_index_arg, True) or _is_bool_literal(unique_arg, True):
        return [
            _make_finding(
                rule_id="DSM004",
                file_path=file_path,
                node=call,
                lines=lines,
                message=f"{op_label} with `db_index=True` or `unique=True` creates a blocking index.",
                recommendation="Keep the field unindexed first, then add an index via AddIndexConcurrently with `atomic = False`.",
                fix_example="AddIndexConcurrently('Order', models.Index(fields=['status'], name='order_status_idx'))",
            )
        ]
    return []


def _check_add_field(
    call: ast.Call, file_path: str, lines: list[str]
) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    field_node = _extract_field_call(call)
    if field_node is None:
        return findings

    null_arg = _get_kwarg(field_node, "null")
    default_arg = _get_kwarg(field_node, "default")
    field_class = _dotted_name(field_node.func).split(".")[-1]

    if not _is_bool_literal(null_arg, True):
        findings.append(
            _make_finding(
                rule_id="DSM001",
                file_path=file_path,
                node=call,
                lines=lines,
                message="AddField without `null=True` risks table locks/rewrites or missing-column errors during deploy.",
                recommendation="Step 1: Add field with `null=True`. Step 2: Backfill rows. Step 3: Enforce NOT NULL safely.",
                fix_example="migrations.AddField(\n    model_name='order',\n    name='status',\n    field=models.CharField(max_length=32, null=True),\n)",
            )
        )

    findings.extend(_check_blocking_index_kwargs(field_node, call, file_path, lines, "AddField"))

    if field_class in {"ForeignKey", "OneToOneField"}:
        db_constraint_arg = _get_kwarg(field_node, "db_constraint")
        if not _is_bool_literal(db_constraint_arg, False):
            findings.append(
                _make_finding(
                    rule_id="DSM013",
                    file_path=file_path,
                    node=call,
                    lines=lines,
                    message=f"AddField with `{field_class}` and `db_constraint=True` (default) locks both the target and referenced tables.",
                    recommendation="Set `db_constraint=False` (and `db_index=False` + AddIndexConcurrently if needed), or validate the FK constraint separately with NOT VALID.",
                    fix_example="migrations.AddField(\n    model_name='order',\n    name='customer',\n    field=models.ForeignKey(to='accounts.Customer', on_delete=models.CASCADE, null=True, db_constraint=False),\n)",
                )
            )

    if isinstance(default_arg, ast.Call):
        fn_name = _dotted_name(default_arg.func)
        if fn_name.endswith(("now", "today", "uuid4", "uuid1")):
            findings.append(
                _make_finding(
                    rule_id="DSM012",
                    file_path=file_path,
                    node=default_arg,
                    lines=lines,
                    message=f"`default={fn_name}()` evaluates once at migration creation instead of per row.",
                    recommendation="Pass the callable without parentheses (e.g. `default=timezone.now` or `default=uuid.uuid4`).",
                    fix_example=f"default={fn_name}",
                )
            )

    return findings


def _check_alter_field(
    call: ast.Call, file_path: str, lines: list[str]
) -> list[MigrationFinding]:
    field_node = _extract_field_call(call)
    if field_node is None:
        return []

    findings: list[MigrationFinding] = []
    null_arg = _get_kwarg(field_node, "null")
    if _is_bool_literal(null_arg, False):
        findings.append(
            _make_finding(
                rule_id="DSM006",
                file_path=file_path,
                node=call,
                lines=lines,
                message="AlterField sets `null=False`, which validates all rows under an exclusive table lock.",
                recommendation="Add an unvalidated CheckConstraint (`NOT VALID` on Postgres) first, validate concurrently, then enforce NOT NULL.",
                fix_example="# Prefer validated CheckConstraint(check=Q(col__isnull=False)) before AlterField",
            )
        )

    findings.extend(_check_blocking_index_kwargs(field_node, call, file_path, lines, "AlterField"))
    return findings


def _check_run_python_and_sql(
    call: ast.Call,
    op_name: str,
    file_path: str,
    lines: list[str],
    *,
    atomic_false: bool = False,
) -> list[MigrationFinding]:
    if op_name == "RunPython":
        has_reverse = _get_kwarg(call, "reverse_code") is not None or len(call.args) >= 2
        if not has_reverse:
            return [
                _make_finding(
                    rule_id="DSM007",
                    file_path=file_path,
                    node=call,
                    lines=lines,
                    message="RunPython lacks `reverse_code`, making rollback impossible.",
                    recommendation="Provide `reverse_code=migrations.RunPython.noop` or an explicit reverse function.",
                    fix_example="migrations.RunPython(backfill_data, reverse_code=migrations.RunPython.noop)",
                )
            ]
        return []

    findings: list[MigrationFinding] = []
    has_reverse_sql = _get_kwarg(call, "reverse_sql") is not None or len(call.args) >= 2
    if not has_reverse_sql:
        findings.append(
            _make_finding(
                rule_id="DSM009",
                file_path=file_path,
                node=call,
                lines=lines,
                message="RunSQL is missing `reverse_sql`.",
                recommendation="Add `reverse_sql=migrations.RunSQL.noop` or the inverse SQL statement.",
                fix_example="migrations.RunSQL('...', reverse_sql=migrations.RunSQL.noop)",
            )
        )

    sql_arg = _get_kwarg(call, "sql") or (call.args[0] if call.args else None)
    reverse_sql_arg = _get_kwarg(call, "reverse_sql") or (
        call.args[1] if len(call.args) >= 2 else None
    )
    sql_texts = [
        arg.value
        for arg in (sql_arg, reverse_sql_arg)
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
    ]

    if any(_DESTRUCTIVE_SQL_RE.search(text) for text in sql_texts):
        findings.append(
            _make_finding(
                rule_id="DSM009",
                file_path=file_path,
                node=call,
                lines=lines,
                severity_override="critical",
                message="RunSQL executes destructive or table-locking DDL (DROP/TRUNCATE/RENAME).",
                recommendation="Ensure destructive SQL runs only after code no longer references the target object, and use DROP INDEX CONCURRENTLY.",
                fix_example="# Move destructive DDL to a follow-up cleanup migration after deploy",
            )
        )
    if any(_CONCURRENT_SQL_RE.search(text) for text in sql_texts) and not atomic_false:
        findings.append(
            _make_finding(
                rule_id="DSM010",
                file_path=file_path,
                node=call,
                lines=lines,
                message="RunSQL executes a CONCURRENTLY operation without `atomic = False` on `class Migration`.",
                recommendation="Set `atomic = False` inside `class Migration(migrations.Migration)`.",
                fix_example="class Migration(migrations.Migration):\n    atomic = False",
            )
        )
    return findings


def scan_migration_ast(
    file_path: str, content: str
) -> list[MigrationFinding]:
    """Parse a Django migration file via AST and return all safety findings."""
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return []

    lines = content.splitlines()
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    findings: list[MigrationFinding] = _check_direct_model_imports(tree, file_path, lines)
    atomic_false = _has_atomic_false(tree)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if _is_inside_state_operations_only(node, parents):
            continue

        dotted = _dotted_name(node.func)
        op_name = dotted.split(".")[-1] if dotted else ""

        if op_name == "AddField":
            findings.extend(_check_add_field(node, file_path, lines))
        elif op_name in {"RemoveField", "DeleteModel"}:
            findings.append(
                _make_finding(
                    rule_id="DSM002",
                    file_path=file_path,
                    node=node,
                    lines=lines,
                    message=f"`{op_name}` drops schema objects while live pods may still query them.",
                    recommendation="Wrap state removal in `SeparateDatabaseAndState` first, then drop the DB column/table in a later release.",
                    fix_example="migrations.SeparateDatabaseAndState(\n    state_operations=[migrations.RemoveField('user', 'legacy_col')],\n    database_operations=[],\n)",
                )
            )
        elif op_name in {"RenameField", "RenameModel"}:
            findings.append(
                _make_finding(
                    rule_id="DSM003",
                    file_path=file_path,
                    node=node,
                    lines=lines,
                    message=f"`{op_name}` immediately breaks running code during rolling deployments.",
                    recommendation="Create the new field/table, dual-write & backfill, switch reads, then drop the old field later.",
                    fix_example="# Avoid in-place renames; expand -> backfill -> switch -> contract",
                )
            )
        elif op_name in {"AddIndex", "RemoveIndex"}:
            findings.append(
                _make_finding(
                    rule_id="DSM004",
                    file_path=file_path,
                    node=node,
                    lines=lines,
                    message=f"`{op_name}` locks writes on PostgreSQL unless executed concurrently.",
                    recommendation="Use `AddIndexConcurrently` / `RemoveIndexConcurrently` from `django.contrib.postgres.operations` with `atomic = False`.",
                    fix_example="atomic = False\noperations = [AddIndexConcurrently(model_name='order', index=...)]",
                )
            )
        elif op_name in {"AddIndexConcurrently", "RemoveIndexConcurrently"} and not atomic_false:
            findings.append(
                _make_finding(
                    rule_id="DSM010",
                    file_path=file_path,
                    node=node,
                    lines=lines,
                    message=f"`{op_name}` requires `atomic = False` on `class Migration`.",
                    recommendation="Set `atomic = False` inside `class Migration(migrations.Migration)`.",
                    fix_example="class Migration(migrations.Migration):\n    atomic = False",
                )
            )
        elif op_name in {"AddConstraint", "AlterUniqueTogether", "AlterIndexTogether"}:
            findings.append(
                _make_finding(
                    rule_id="DSM005",
                    file_path=file_path,
                    node=node,
                    lines=lines,
                    message=f"`{op_name}` validates existing rows under a table lock.",
                    recommendation="For unique constraints on large tables, build a unique index concurrently first and attach via `ADD CONSTRAINT ... USING INDEX`.",
                    fix_example="# Build concurrent unique index first before enforcing constraint",
                )
            )
        elif op_name == "AlterField":
            findings.extend(_check_alter_field(node, file_path, lines))
        elif op_name in {"RunPython", "RunSQL"}:
            findings.extend(
                _check_run_python_and_sql(
                    node, op_name, file_path, lines, atomic_false=atomic_false
                )
            )

    return findings
