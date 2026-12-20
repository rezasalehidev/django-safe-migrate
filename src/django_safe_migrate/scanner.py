"""Migration file discovery, config loading, git-diff filtering, and scan orchestration."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

import tomllib

from .baseline import filter_baselined_findings, load_baseline
from .graph import analyze_migration_graph
from .rules import RULE_MAP, RULE_PRESETS, scan_migration_ast
from .suppressions import is_finding_suppressed
from .types import (
    FailThreshold,
    Grade,
    MigrationFinding,
    PresetName,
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


def _extract_toml_config(data: dict[str, object]) -> dict[str, object]:
    tool_section = data.get("tool", {})
    if isinstance(tool_section, dict):
        tool_cfg = tool_section.get("django-migrate-doctor") or tool_section.get(
            "django-safe-migrate"
        )
        if isinstance(tool_cfg, dict):
            return tool_cfg
    return data if "tool" not in data else {}


def load_config(root: Path, explicit_path: str | None = None) -> dict[str, object]:
    """Load configuration from ``.dsmrc.json`` or ``pyproject.toml``."""
    if explicit_path:
        cfg_file = Path(explicit_path)
        if not cfg_file.is_absolute():
            cfg_file = (root / explicit_path).resolve()
        if cfg_file.is_file():
            try:
                text = cfg_file.read_text(encoding="utf-8")
                if cfg_file.suffix.lower() == ".toml":
                    return _extract_toml_config(tomllib.loads(text))
                parsed = json.loads(text)
                return parsed if isinstance(parsed, dict) else {}
            except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError):
                return {}

    rc_file = root / ".dsmrc.json"
    if rc_file.is_file():
        try:
            parsed = json.loads(rc_file.read_text(encoding="utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            tool_section = data.get("tool", {})
            if isinstance(tool_section, dict):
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


def _run_git(cwd: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def discover_changed_files(root: Path, since: str | None = None) -> set[Path]:
    """Return resolved file paths added or modified in git (plus untracked files)."""
    top_res = _run_git(root, ["rev-parse", "--show-toplevel"])
    if top_res.returncode != 0:
        raise ValueError("Not inside a git repository; --changed-only / --since requires git.")
    git_root = Path(top_res.stdout.strip()).resolve()

    rel_paths: set[str] = set()
    if since:
        diff_res = _run_git(
            git_root, ["diff", "--name-only", "--diff-filter=ACMRT", since, "--"]
        )
        if diff_res.returncode != 0:
            detail = diff_res.stderr.strip() or diff_res.stdout.strip() or "unknown git error"
            raise ValueError(f"Invalid git reference '{since}': {detail}")
        rel_paths.update(line.strip() for line in diff_res.stdout.splitlines() if line.strip())
    else:
        head_res = _run_git(git_root, ["rev-parse", "--verify", "HEAD"])
        if head_res.returncode == 0:
            diff_res = _run_git(
                git_root, ["diff", "--name-only", "--diff-filter=ACMRT", "HEAD", "--"]
            )
            rel_paths.update(line.strip() for line in diff_res.stdout.splitlines() if line.strip())
        else:
            for extra in (["--cached"], []):
                diff_res = _run_git(
                    git_root, ["diff", "--name-only", "--diff-filter=ACMRT", *extra, "--"]
                )
                rel_paths.update(
                    line.strip() for line in diff_res.stdout.splitlines() if line.strip()
                )

    untracked_res = _run_git(git_root, ["ls-files", "--others", "--exclude-standard"])
    if untracked_res.returncode == 0:
        rel_paths.update(
            line.strip() for line in untracked_res.stdout.splitlines() if line.strip()
        )

    return {(git_root / rel).resolve() for rel in rel_paths}


def _detect_duplicate_prefixes(
    files: list[Path],
    root: Path,
    target_rel_paths: set[str] | None = None,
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
        chosen = paths[1]
        if target_rel_paths is not None:
            for candidate in paths:
                if candidate.relative_to(root).as_posix() in target_rel_paths:
                    chosen = candidate
                    break
        rel_path = chosen.relative_to(root).as_posix()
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


def _cfg_str_tuple(cfg: dict[str, object], key: str) -> tuple[str, ...]:
    raw = cfg.get(key, ())
    if isinstance(raw, (list, tuple)):
        return tuple(str(item) for item in raw)
    return ()


def _resolve_root_and_includes(
    root_dir: str, include_paths: tuple[str, ...]
) -> tuple[Path, tuple[str, ...]]:
    candidate = Path(root_dir).resolve()
    if candidate.is_file():
        project_root = (
            candidate.parent.parent.parent
            if candidate.parent.name == "migrations"
            else candidate.parent
        )
        rel = candidate.relative_to(project_root).as_posix()
        return project_root, (*include_paths, rel)
    return candidate, include_paths


def _compute_active_rules(
    *,
    preset: PresetName | str | None,
    only_rules: set[str] | None,
    ignore_rules: set[str],
) -> set[str] | None:
    allowed: set[str] | None = None
    if preset:
        if preset not in RULE_PRESETS:
            valid = ", ".join(sorted(RULE_PRESETS))
            raise ValueError(f"Unknown preset '{preset}'. Valid presets: {valid}")
        allowed = set(RULE_PRESETS[preset])  # type: ignore[index]
    if only_rules is not None:
        allowed = only_rules if allowed is None else (allowed & only_rules)
    if allowed is not None:
        return allowed - ignore_rules
    return None


def scan_migrations(options: ScanOptions) -> ScanReport:
    """Scan a Django project's migration files and return a scored report."""
    started = time.monotonic()
    root, initial_includes = _resolve_root_and_includes(
        options.root_dir, options.include_paths
    )
    cfg = load_config(root, options.config_path)

    ignore_rules = {
        r.upper() for r in (*_cfg_str_tuple(cfg, "ignore_rules"), *options.ignore_rules)
    }
    cfg_only = _cfg_str_tuple(cfg, "only_rules")
    merged_only = (*cfg_only, *options.only_rules)
    only_rules = {r.upper() for r in merged_only} if merged_only else None
    ignore_paths = (*_cfg_str_tuple(cfg, "ignore_paths"), *options.ignore_paths)
    include_paths = (*_cfg_str_tuple(cfg, "include_paths"), *initial_includes)

    raw_preset = options.preset or cfg.get("preset")
    preset = str(raw_preset) if raw_preset else None
    active_only = _compute_active_rules(
        preset=preset, only_rules=only_rules, ignore_rules=ignore_rules
    )

    def _rule_enabled(rule_id: str) -> bool:
        upper = rule_id.upper()
        if upper in ignore_rules:
            return False
        return active_only is None or upper in active_only

    all_files = discover_migration_files(root, ignore_paths)
    target_files = list(all_files)

    if options.changed_only or options.since:
        changed_set = discover_changed_files(root, since=options.since)
        target_files = [f for f in target_files if f.resolve() in changed_set]

    if include_paths:
        target_files = [
            f
            for f in target_files
            if any(pat in f.relative_to(root).as_posix() for pat in include_paths)
        ]

    has_scope_filter = bool(options.changed_only or options.since or include_paths)
    target_rel_paths = (
        {f.relative_to(root).as_posix() for f in target_files} if has_scope_filter else None
    )

    file_contents: dict[Path, str] = {}
    for file_path in all_files:
        try:
            file_contents[file_path] = file_path.read_text(encoding="utf-8")
        except OSError:
            continue

    raw_findings: list[MigrationFinding] = []
    raw_findings.extend(_detect_duplicate_prefixes(all_files, root, target_rel_paths))
    raw_findings.extend(
        analyze_migration_graph(
            all_files,
            root,
            file_contents=file_contents,
            target_rel_paths=target_rel_paths,
        )
    )

    suppressed_count = 0
    for file_path in target_files:
        content = file_contents.get(file_path)
        if content is None:
            continue
        rel = file_path.relative_to(root).as_posix()
        lines = content.splitlines()
        for finding in scan_migration_ast(rel, content):
            if is_finding_suppressed(lines, finding.line, finding.rule_id):
                if _rule_enabled(finding.rule_id):
                    suppressed_count += 1
            else:
                raw_findings.append(finding)

    filtered = [
        f
        for f in raw_findings
        if _rule_enabled(f.rule_id)
        and (target_rel_paths is None or f.file_path in target_rel_paths)
    ]

    baselined_count = 0
    raw_baseline = options.baseline_path or cfg.get("baseline")
    if isinstance(raw_baseline, str) and raw_baseline:
        bpath = Path(raw_baseline)
        if not bpath.is_absolute():
            bpath = (root / raw_baseline).resolve()
        baseline_counts = load_baseline(bpath)
        filtered, baselined_count = filter_baselined_findings(filtered, baseline_counts)

    filtered.sort(key=lambda f: (-_SEVERITY_ORDER[f.severity], f.file_path, f.line))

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
        files_scanned=len(target_files),
        duration_ms=duration_ms,
        suppressed=suppressed_count,
        baselined=baselined_count,
    )
    return ScanReport(root_dir=str(root), findings=filtered, summary=summary)
