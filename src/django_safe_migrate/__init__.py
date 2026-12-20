"""AST-powered zero-downtime migration linter for Django projects."""

from ._version import __version__
from .baseline import (
    filter_baselined_findings,
    finding_fingerprint,
    load_baseline,
    save_baseline,
)
from .formatters import (
    format_github_report,
    format_json_report,
    format_markdown_report,
    format_pretty_report,
    format_sarif_report,
)
from .graph import analyze_migration_graph
from .rules import RULE_DEFINITIONS, RULE_MAP, RULE_PRESETS, scan_migration_ast
from .scanner import (
    discover_changed_files,
    discover_migration_files,
    exceeds_fail_threshold,
    load_config,
    scan_migrations,
)
from .types import (
    FailThreshold,
    Grade,
    MigrationFinding,
    OutputFormat,
    PresetName,
    RuleDefinition,
    ScanOptions,
    ScanReport,
    ScanSummary,
    Severity,
)

__all__ = [
    "RULE_DEFINITIONS",
    "RULE_MAP",
    "RULE_PRESETS",
    "FailThreshold",
    "Grade",
    "MigrationFinding",
    "OutputFormat",
    "PresetName",
    "RuleDefinition",
    "ScanOptions",
    "ScanReport",
    "ScanSummary",
    "Severity",
    "__version__",
    "analyze_migration_graph",
    "discover_changed_files",
    "discover_migration_files",
    "exceeds_fail_threshold",
    "filter_baselined_findings",
    "finding_fingerprint",
    "format_github_report",
    "format_json_report",
    "format_markdown_report",
    "format_pretty_report",
    "format_sarif_report",
    "load_baseline",
    "load_config",
    "save_baseline",
    "scan_migration_ast",
    "scan_migrations",
]
