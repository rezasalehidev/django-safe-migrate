"""Migration file discovery, config loading, and scan orchestration."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import tomllib

from .rules import RULE_MAP, scan_migration_ast
from .suppressions import is_finding_suppressed
from .types import (
    FailThreshold,
    Grade,
    MigrationFinding,
    ScanOptions,
    ScanReport,
    ScanSummary,
    Severity,
)

_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
}

_SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

_SEVERITY_PENALTY: dict[Severity, int] = {
    "critical": 20,
    "high": 10,
    "medium": 4,
    "low": 1,
}

_PREFIX_RE = re.compile(r"^(\d{4,})_.*\.py$")


def load_config(root: Path, explicit_path: str | None = None) -> dict[str, object]:
    """Load configuration from ``.dsmrc.json`` or ``pyproject.toml``."""
    if explicit_path:
        cfg_file = (root / explicit_path).resolve()
        if cfg_file.is_file():
            try:
                return json.loads(cfg_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return {}

    rc_file = root / ".dsmrc.json"
    if rc_file.is_file():
        try:
            return json.loads(rc_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            tool_section = data.get("tool", {})
            tool_cfg = tool_section.get("django-migrate-doctor") or tool_section.get(
                "django-safe-migrate", {}
            )
            return tool_cfg if isinstance(tool_cfg, dict) else {}
        except (OSError, tomllib.TOMLDecodeError):
            return {}

    return {}


def discover_migration_files(
    root: Path, ignore_paths: tuple[str, ...] = ()
) -> list[Path]:
    """Discover Django migration Python files under ``*/migrations/*.py``."""
    results: list[Path] = []
    for current_root, dir_names, file_names in os.walk(root):
        dir_names[:] = [d for d in dir_names if d not in _IGNORED_DIRS]
        current_path = Path(current_root)
        if current_path.name != "migrations":
            continue

        for file_name in sorted(file_names):
            if not file_name.endswith(".py") or file_name == "__init__.py":
                continue
            full_path = current_path / file_name
            rel = full_path.relative_to(root).as_posix()
            if any(pat in rel for pat in ignore_paths):
                continue
            results.append(full_path)

    return sorted(results)


def _detect_duplicate_prefixes(
    files: list[Path], root: Path
) -> list[MigrationFinding]:
    grouped: dict[tuple[Path, str], list[Path]] = {}
    for file_path in files:
        match = _PREFIX_RE.match(file_path.name)
        if not match:
            continue
        key = (file_path.parent, match.group(1))
        grouped.setdefault(key, []).append(file_path)

    findings: list[MigrationFinding] = []
    rule = RULE_MAP["DSM011"]
    for (_, prefix), paths in grouped.items():
        if len(paths) < 2:
            continue
        names = ", ".join(p.name for p in paths)
        rel_path = paths[1].relative_to(root).as_posix()
        findings.append(
            MigrationFinding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                file_path=rel_path,
                line=1,
                column=1,
                snippet=names,
                message=f"Multiple migrations share prefix '{prefix}' in {paths[0].parent.name}/: {names}.",
                recommendation="Run `python manage.py makemigrations --merge` or renumber the branch migration cleanly.",
                fix_example="python manage.py makemigrations --merge",
            )
        )
    return findings


def _compute_grade(score: int) -> Grade:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def exceeds_fail_threshold(
    findings: list[MigrationFinding], threshold: FailThreshold
) -> bool:
    """Return True if any finding meets or exceeds ``threshold``."""
    if threshold == "none":
        return False
    min_weight = _SEVERITY_ORDER[threshold]
    return any(_SEVERITY_ORDER[f.severity] >= min_weight for f in findings)


def scan_migrations(options: ScanOptions) -> ScanReport:
    """Scan a Django project's migration files and return a scored report."""
    started = time.monotonic()
    root = Path(options.root_dir).resolve()
    cfg = load_config(root, options.config_path)

    cfg_ignore_rules = tuple(str(r) for r in cfg.get("ignore_rules", []))  # type: ignore[union-attr]
    cfg_ignore_paths = tuple(str(p) for p in cfg.get("ignore_paths", []))  # type: ignore[union-attr]

    ignore_rules = {r.upper() for r in (*cfg_ignore_rules, *options.ignore_rules)}
    only_rules = {r.upper() for r in options.only_rules} if options.only_rules else None
    ignore_paths = (*cfg_ignore_paths, *options.ignore_paths)

    files = discover_migration_files(root, ignore_paths)
    raw_findings: list[MigrationFinding] = _detect_duplicate_prefixes(files, root)

    for file_path in files:
        try:
            content = file_path.read_text(encoding="utf-8")
        except OSError:
            continue
        rel = file_path.relative_to(root).as_posix()
        lines = content.splitlines()
        for finding in scan_migration_ast(rel, content):
            if not is_finding_suppressed(lines, finding.line, finding.rule_id):
                raw_findings.append(finding)

    filtered = [
        f
        for f in raw_findings
        if f.rule_id.upper() not in ignore_rules
        and (only_rules is None or f.rule_id.upper() in only_rules)
    ]
    filtered.sort(
        key=lambda f: (-_SEVERITY_ORDER[f.severity], f.file_path, f.line)
    )

    critical = sum(1 for f in filtered if f.severity == "critical")
    high = sum(1 for f in filtered if f.severity == "high")
    medium = sum(1 for f in filtered if f.severity == "medium")
    low = sum(1 for f in filtered if f.severity == "low")
    penalty = sum(_SEVERITY_PENALTY[f.severity] for f in filtered)
    score = max(0, 100 - penalty)
    duration_ms = int((time.monotonic() - started) * 1000)

    summary = ScanSummary(
        total=len(filtered),
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        score=score,
        grade=_compute_grade(score),
        files_scanned=len(files),
        duration_ms=duration_ms,
    )
    return ScanReport(root_dir=str(root), findings=filtered, summary=summary)
