"""AST-powered zero-downtime migration linter for Django projects."""

from .formatters import format_json_report, format_pretty_report, format_sarif_report
from .rules import RULE_DEFINITIONS, RULE_MAP
from .scanner import exceeds_fail_threshold, scan_migrations
from .types import (
    MigrationFinding,
    RuleDefinition,
    ScanOptions,
    ScanReport,
    ScanSummary,
    Severity,
)

__version__ = "0.1.0"

__all__ = [
    "RULE_DEFINITIONS",
    "RULE_MAP",
    "MigrationFinding",
    "RuleDefinition",
    "ScanOptions",
    "ScanReport",
    "ScanSummary",
    "Severity",
    "__version__",
    "exceeds_fail_threshold",
    "format_json_report",
    "format_pretty_report",
    "format_sarif_report",
    "scan_migrations",
]
