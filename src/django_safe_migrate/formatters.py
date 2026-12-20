"""Pretty terminal, JSON, SARIF v2.1.0, Markdown, and GitHub Actions report formatters."""

from __future__ import annotations

import json
from dataclasses import asdict

from ._version import __version__
from .rules import RULE_MAP
from .types import MigrationFinding, ScanReport, Severity

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "bright_red": "\033[91m",
    "red": "\033[31m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "green": "\033[32m",
    "gray": "\033[90m",
}


def _c(text: str, code: str, use_color: bool) -> str:
    return f"{_ANSI[code]}{text}{_ANSI['reset']}" if use_color else text


def _sev_color(severity: Severity) -> str:
    return {
        "critical": "bright_red",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
    }[severity]


def _format_finding(f: MigrationFinding, idx: int, use_color: bool) -> str:
    badge = _c(f"[{f.severity.upper()}]", _sev_color(f.severity), use_color)
    rule_id = _c(f.rule_id, "bold", use_color)
    loc = _c(f"{f.file_path}:{f.line}:{f.column}", "cyan", use_color)
    lines = [
        f"  {idx}. {badge} {rule_id} {f.title}",
        f"     {_c('Location:', 'dim', use_color)} {loc}",
        f"     {_c('Code:    ', 'dim', use_color)} {f.snippet}",
        f"     {_c('Issue:   ', 'dim', use_color)} {f.message}",
        f"     {_c('Fix:     ', 'dim', use_color)} {f.recommendation}",
    ]
    if f.fix_example:
        ex_lines = "\n".join(
            f"       {_c(line, 'green', use_color)}" for line in f.fix_example.splitlines()
        )
        lines.append(f"     {_c('Example:', 'dim', use_color)}\n{ex_lines}")
    return "\n".join(lines)


def format_pretty_report(report: ScanReport, use_color: bool = True) -> str:
    """Format a scan report as human-readable terminal output."""
    summary = report.summary
    assert summary is not None
    score_color = "green" if summary.score >= 80 else "yellow"

    counts_note = (
        f"Findings: {summary.total} total "
        f"({summary.critical} critical, {summary.high} high, "
        f"{summary.medium} medium, {summary.low} low)"
    )
    extra_parts: list[str] = []
    if summary.suppressed > 0:
        extra_parts.append(f"{summary.suppressed} suppressed")
    if summary.baselined > 0:
        extra_parts.append(f"{summary.baselined} baselined")
    if extra_parts:
        counts_note += f" [{', '.join(extra_parts)}]"

    out = [
        "",
        f"{_c('django-migrate-doctor', 'bold', use_color)}  {_c('(Zero-Downtime Migration Auditor)', 'gray', use_color)}",
        _c("-" * 64, "gray", use_color),
        f"Scanned {summary.files_scanned} migration file(s) in {summary.duration_ms}ms",
        f"Safety Score: {_c(f'{summary.score}/100 (Grade {summary.grade})', score_color, use_color)}",
        counts_note,
    ]

    if not report.findings:
        out.extend(
            [
                "",
                _c(
                    "  ✓ All scanned Django migrations look safe for zero-downtime deploy.",
                    "green",
                    use_color,
                ),
                "",
            ]
        )
        return "\n".join(out)

    out.append("")
    for idx, finding in enumerate(report.findings, start=1):
        out.append(_format_finding(finding, idx, use_color))
        out.append("")
    return "\n".join(out)


def format_json_report(report: ScanReport) -> str:
    """Format a scan report as JSON."""
    payload = {
        "root_dir": report.root_dir,
        "summary": asdict(report.summary) if report.summary else None,
        "findings": [asdict(f) for f in report.findings],
    }
    return json.dumps(payload, indent=2)


def _sarif_level(severity: Severity) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def format_sarif_report(report: ScanReport) -> str:
    """Format a scan report as SARIF v2.1.0 for GitHub Code Scanning."""
    seen: set[str] = set()
    rules = []
    for f in report.findings:
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        rule_def = RULE_MAP.get(f.rule_id)
        rules.append(
            {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": rule_def.description if rule_def else f.message},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "django-migrate-doctor",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": _sarif_level(f.severity),
                        "message": {"text": f"{f.message} Fix: {f.recommendation}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file_path},
                                    "region": {
                                        "startLine": f.line,
                                        "startColumn": f.column,
                                    },
                                }
                            }
                        ],
                    }
                    for f in report.findings
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_markdown_report(report: ScanReport) -> str:
    """Format a scan report as GitHub-flavored Markdown suitable for PR comments."""
    summary = report.summary
    assert summary is not None

    lines = [
        "## django-migrate-doctor Report",
        "",
        (
            f"**Safety Score:** `{summary.score}/100` (Grade **{summary.grade}**) | "
            f"**Files Scanned:** {summary.files_scanned} | "
            f"**Duration:** {summary.duration_ms}ms"
        ),
        "",
        "| Total | Critical | High | Medium | Low | Suppressed | Baselined |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {summary.total} | {summary.critical} | {summary.high} | "
            f"{summary.medium} | {summary.low} | {summary.suppressed} | {summary.baselined} |"
        ),
        "",
    ]

    if not report.findings:
        lines.append("All scanned Django migrations look safe for zero-downtime deploy.")
        return "\n".join(lines)

    lines.append("### Findings")
    lines.append("")
    for idx, f in enumerate(report.findings, start=1):
        lines.extend(
            [
                f"#### {idx}. `[{f.severity.upper()}]` {f.rule_id} — {f.title}",
                f"- **Location:** `{f.file_path}:{f.line}:{f.column}`",
                f"- **Issue:** {f.message}",
                f"- **Fix:** {f.recommendation}",
            ]
        )
        if f.fix_example:
            lines.extend(["", "```python", f.fix_example, "```"])
        lines.append("")
    return "\n".join(lines).rstrip()


def _escape_github_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_github_prop(text: str) -> str:
    return (
        _escape_github_data(text)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _github_level(severity: Severity) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "notice"


def format_github_report(report: ScanReport) -> str:
    """Format findings as GitHub Actions workflow annotation commands."""
    lines: list[str] = []
    for f in report.findings:
        level = _github_level(f.severity)
        title = _escape_github_prop(f"{f.rule_id}: {f.title}")
        file_prop = _escape_github_prop(f.file_path)
        body = _escape_github_data(f"{f.message} Fix: {f.recommendation}")
        lines.append(
            f"::{level} file={file_prop},line={f.line},col={f.column},title={title}::{body}"
        )
    return "\n".join(lines)
