"""Baseline snapshot management for regression-only CI checks."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from .types import MigrationFinding

BASELINE_VERSION = 1

_WHITESPACE_RE = re.compile(r"\s+")


def _normalize_snippet(snippet: str) -> str:
    return _WHITESPACE_RE.sub(" ", snippet.strip())


def finding_fingerprint(finding: MigrationFinding) -> str:
    """Return a deterministic fingerprint for a finding independent of line number shifts."""
    normalized = _normalize_snippet(finding.snippet)
    payload = f"{finding.rule_id}|{finding.file_path}|{normalized}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def load_baseline(path: Path) -> Counter[str]:
    """Load baseline finding counts from a JSON baseline file."""
    if not path.is_file():
        raise ValueError(f"Baseline file not found: {path}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid baseline file '{path}': {exc}") from exc

    entries = raw.get("entries") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise TypeError(f"Malformed baseline format in '{path}': missing 'entries' list")

    counts: Counter[str] = Counter()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        fp = entry.get("fingerprint")
        count = entry.get("count", 1)
        if isinstance(fp, str) and fp and isinstance(count, int) and count > 0:
            counts[fp] += count
    return counts


def save_baseline(path: Path, findings: list[MigrationFinding]) -> int:
    """Write ``findings`` to a JSON baseline file and return unique entry count."""
    grouped: dict[str, dict[str, object]] = {}
    for finding in findings:
        fp = finding_fingerprint(finding)
        if fp not in grouped:
            grouped[fp] = {
                "fingerprint": fp,
                "rule_id": finding.rule_id,
                "file_path": finding.file_path,
                "snippet": _normalize_snippet(finding.snippet),
                "count": 0,
            }
        grouped[fp]["count"] = int(grouped[fp]["count"]) + 1  # type: ignore[arg-type]

    entries = sorted(
        grouped.values(),
        key=lambda e: (str(e["file_path"]), str(e["rule_id"]), str(e["fingerprint"])),
    )
    payload = {
        "version": BASELINE_VERSION,
        "entries": entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def filter_baselined_findings(
    findings: list[MigrationFinding], baseline_counts: Counter[str]
) -> tuple[list[MigrationFinding], int]:
    """Filter out findings covered by ``baseline_counts`` and return ``(active, baselined_count)``."""
    remaining = Counter(baseline_counts)
    active: list[MigrationFinding] = []
    baselined_count = 0

    for finding in findings:
        fp = finding_fingerprint(finding)
        if remaining[fp] > 0:
            remaining[fp] -= 1
            baselined_count += 1
        else:
            active.append(finding)

    return active, baselined_count
