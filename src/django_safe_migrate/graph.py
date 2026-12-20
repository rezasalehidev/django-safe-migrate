"""Static AST-based Django migration dependency graph analyzer."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from .rules import RULE_MAP
from .types import MigrationFinding

MigrationRef = tuple[str, str]


@dataclass(frozen=True)
class _DependencyEntry:
    app: str
    name: str
    line: int
    column: int


@dataclass
class _MigrationNode:
    app: str
    name: str
    file_path: str
    lines: list[str]
    has_dependencies_attr: bool
    dependencies: list[_DependencyEntry]
    replaces: list[MigrationRef]
    dependencies_line: int


def _extract_ref_tuples(
    value: ast.AST,
) -> list[_DependencyEntry]:
    if not isinstance(value, (ast.List, ast.Tuple)):
        return []
    entries: list[_DependencyEntry] = []
    for elt in value.elts:
        if (
            isinstance(elt, (ast.List, ast.Tuple))
            and len(elt.elts) == 2
            and isinstance(elt.elts[0], ast.Constant)
            and isinstance(elt.elts[1], ast.Constant)
            and isinstance(elt.elts[0].value, str)
            and isinstance(elt.elts[1].value, str)
        ):
            entries.append(
                _DependencyEntry(
                    app=elt.elts[0].value,
                    name=elt.elts[1].value,
                    line=getattr(elt, "lineno", 1),
                    column=getattr(elt, "col_offset", 0) + 1,
                )
            )
    return entries


def _parse_migration_node(
    file_path: Path, root: Path, content: str
) -> _MigrationNode | None:
    try:
        tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
        return None

    app_label = file_path.parent.parent.name
    mig_name = file_path.stem
    rel_path = file_path.relative_to(root).as_posix()
    lines = content.splitlines()

    has_dependencies_attr = False
    dependencies: list[_DependencyEntry] = []
    replaces: list[MigrationRef] = []
    dependencies_line = 1

    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or node.name != "Migration":
            continue
        for stmt in node.body:
            if not isinstance(stmt, ast.Assign):
                continue
            for target in stmt.targets:
                if not isinstance(target, ast.Name):
                    continue
                if target.id == "dependencies":
                    has_dependencies_attr = True
                    dependencies_line = getattr(stmt, "lineno", 1)
                    dependencies = _extract_ref_tuples(stmt.value)
                elif target.id == "replaces":
                    replaces = [(e.app, e.name) for e in _extract_ref_tuples(stmt.value)]

    return _MigrationNode(
        app=app_label,
        name=mig_name,
        file_path=rel_path,
        lines=lines,
        has_dependencies_attr=has_dependencies_attr,
        dependencies=dependencies,
        replaces=replaces,
        dependencies_line=dependencies_line,
    )


def _snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _resolve_target(
    ref: MigrationRef, replaced_map: dict[MigrationRef, MigrationRef]
) -> MigrationRef:
    curr = ref
    seen: set[MigrationRef] = set()
    while curr in replaced_map and curr not in seen:
        seen.add(curr)
        curr = replaced_map[curr]
    return curr


def _check_broken_dependencies(
    nodes: dict[MigrationRef, _MigrationNode],
    known_apps: set[str],
    replaced_map: dict[MigrationRef, MigrationRef],
) -> list[MigrationFinding]:
    rule = RULE_MAP["DSM014"]
    findings: list[MigrationFinding] = []
    for node in nodes.values():
        for dep in node.dependencies:
            if dep.app not in known_apps or dep.name in {"__first__", "__latest__"}:
                continue
            target = (dep.app, dep.name)
            if target not in nodes and target not in replaced_map:
                findings.append(
                    MigrationFinding(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        file_path=node.file_path,
                        line=dep.line,
                        column=dep.column,
                        snippet=_snippet(node.lines, dep.line),
                        message=(
                            f"Migration '{node.app}.{node.name}' depends on missing migration "
                            f"'{dep.app}.{dep.name}'."
                        ),
                        recommendation=(
                            "Update `dependencies` to reference an existing migration name or "
                            "restore the missing migration file."
                        ),
                        fix_example=f'dependencies = [("{dep.app}", "0001_initial")]',
                    )
                )
    return findings


def _check_multiple_heads(
    nodes: dict[MigrationRef, _MigrationNode],
    replaced_map: dict[MigrationRef, MigrationRef],
    target_rel_paths: set[str] | None,
) -> list[MigrationFinding]:
    rule = RULE_MAP["DSM015"]
    apps_nodes: dict[str, list[_MigrationNode]] = {}
    for ref, node in nodes.items():
        if not node.has_dependencies_attr or ref in replaced_map:
            continue
        apps_nodes.setdefault(node.app, []).append(node)

    findings: list[MigrationFinding] = []
    for app_label, app_migs in sorted(apps_nodes.items()):
        if len(app_migs) < 2:
            continue

        referenced_parents: set[str] = set()
        for mig in app_migs:
            for dep in mig.dependencies:
                if dep.app != app_label:
                    continue
                resolved_app, resolved_name = _resolve_target((dep.app, dep.name), replaced_map)
                if resolved_app == app_label:
                    referenced_parents.add(resolved_name)

        heads = sorted(
            (m for m in app_migs if m.name not in referenced_parents),
            key=lambda m: m.name,
        )
        if len(heads) < 2:
            continue

        primary = heads[-1]
        if target_rel_paths is not None:
            for head in reversed(heads):
                if head.file_path in target_rel_paths:
                    primary = head
                    break

        head_names = ", ".join(h.name for h in heads)
        findings.append(
            MigrationFinding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                file_path=primary.file_path,
                line=primary.dependencies_line,
                column=1,
                snippet=_snippet(primary.lines, primary.dependencies_line),
                message=f"App '{app_label}' has {len(heads)} unmerged migration heads: {head_names}.",
                recommendation="Run `python manage.py makemigrations --merge` to create a merge migration.",
                fix_example=f"python manage.py makemigrations --merge {app_label}",
            )
        )
    return findings


def _canonical_cycle(cycle: list[MigrationRef]) -> tuple[MigrationRef, ...]:
    smallest = min(range(len(cycle)), key=lambda i: cycle[i])
    return tuple(cycle[smallest:] + cycle[:smallest])


def _check_circular_dependencies(
    nodes: dict[MigrationRef, _MigrationNode],
    replaced_map: dict[MigrationRef, MigrationRef],
    target_rel_paths: set[str] | None,
) -> list[MigrationFinding]:
    rule = RULE_MAP["DSM016"]
    state: dict[MigrationRef, int] = {}  # 0/absent=unvisited, 1=visiting, 2=visited
    stack: list[MigrationRef] = []
    seen_cycles: set[tuple[MigrationRef, ...]] = set()
    findings: list[MigrationFinding] = []

    def dfs(curr: MigrationRef) -> None:
        state[curr] = 1
        stack.append(curr)
        node = nodes[curr]
        for dep in node.dependencies:
            if dep.name in {"__first__", "__latest__"}:
                continue
            nxt = _resolve_target((dep.app, dep.name), replaced_map)
            if nxt not in nodes:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = stack.index(nxt)
                cycle = stack[idx:]
                canon = _canonical_cycle(cycle)
                if canon not in seen_cycles:
                    seen_cycles.add(canon)
                    primary_ref = curr
                    if target_rel_paths is not None:
                        for ref in cycle:
                            if nodes[ref].file_path in target_rel_paths:
                                primary_ref = ref
                                break
                    primary = nodes[primary_ref]
                    chain = " -> ".join(f"{a}.{n}" for a, n in [*cycle, cycle[0]])
                    findings.append(
                        MigrationFinding(
                            rule_id=rule.id,
                            title=rule.title,
                            severity=rule.severity,
                            category=rule.category,
                            file_path=primary.file_path,
                            line=primary.dependencies_line,
                            column=1,
                            snippet=_snippet(primary.lines, primary.dependencies_line),
                            message=f"Circular migration dependency detected: {chain}.",
                            recommendation="Break the cycle by splitting one migration or removing the back-reference.",
                            fix_example="# Ensure dependencies form a strict DAG without cycles",
                        )
                    )
            elif nxt_state == 0:
                dfs(nxt)
        stack.pop()
        state[curr] = 2

    for ref in sorted(nodes):
        if ref in replaced_map:
            continue
        if state.get(ref, 0) == 0:
            dfs(ref)

    return findings


def analyze_migration_graph(
    files: list[Path],
    root: Path,
    file_contents: dict[Path, str] | None = None,
    target_rel_paths: set[str] | None = None,
) -> list[MigrationFinding]:
    """Analyze ``dependencies`` and ``replaces`` across discovered migrations."""
    nodes: dict[MigrationRef, _MigrationNode] = {}
    known_apps: set[str] = set()
    replaced_map: dict[MigrationRef, MigrationRef] = {}

    for file_path in files:
        if file_contents is not None and file_path in file_contents:
            content = file_contents[file_path]
        else:
            try:
                content = file_path.read_text(encoding="utf-8")
            except OSError:
                continue

        known_apps.add(file_path.parent.parent.name)
        node = _parse_migration_node(file_path, root, content)
        if node is None:
            continue
        ref = (node.app, node.name)
        nodes[ref] = node
        for replaced_ref in node.replaces:
            if replaced_ref != ref:
                replaced_map[replaced_ref] = ref

    findings: list[MigrationFinding] = []
    findings.extend(_check_broken_dependencies(nodes, known_apps, replaced_map))
    findings.extend(_check_multiple_heads(nodes, replaced_map, target_rel_paths))
    findings.extend(_check_circular_dependencies(nodes, replaced_map, target_rel_paths))
    return findings
