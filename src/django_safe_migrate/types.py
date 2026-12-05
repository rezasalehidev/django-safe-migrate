"""Core data types for django-safe-migrate."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["critical", "high", "medium", "low"]
FailThreshold = Literal["critical", "high", "medium", "low", "none"]
OutputFormat = Literal["pretty", "json", "sarif"]
Grade = Literal["A", "B", "C", "D", "F"]


@dataclass(frozen=True)
class RuleDefinition:
    """Metadata describing a migration safety rule."""

    id: str
    title: str
    severity: Severity
    category: str
    description: str


@dataclass(frozen=True)
class MigrationFinding:
    """Single migration safety issue discovered in a Django project."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    line: int
    column: int
    snippet: str
    message: str
    recommendation: str
    fix_example: str


@dataclass(frozen=True)
class ScanOptions:
    """Configuration options accepted by ``scan_migrations``."""

    root_dir: str
    ignore_rules: tuple[str, ...] = ()
    only_rules: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    config_path: str | None = None


@dataclass(frozen=True)
class ScanSummary:
    """Aggregated counts and zero-downtime safety score."""

    total: int
    critical: int
    high: int
    medium: int
    low: int
    score: int
    grade: Grade
    files_scanned: int
    duration_ms: int


@dataclass(frozen=True)
class ScanReport:
    """Complete scan output returned by ``scan_migrations``."""

    root_dir: str
    findings: list[MigrationFinding] = field(default_factory=list)
    summary: ScanSummary | None = None
