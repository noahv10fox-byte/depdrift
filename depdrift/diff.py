"""Compare two dependency scan reports and describe what changed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List

SCHEMA_VERSION = "1.0"


def _load(value: Any) -> List[dict]:
    if value is None:
        return []
    if isinstance(value, (str, Path)):
        try:
            text = Path(value).read_text(encoding="utf-8")
            parsed = json.loads(text)
        except (OSError, UnicodeError, json.JSONDecodeError):
            return []
    else:
        parsed = value
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


def _key(item: dict) -> tuple:
    ecosystem = str(item.get("ecosystem") or "")
    name = str(item.get("name") or "")
    source = str(item.get("source") or "")
    return (ecosystem, name, source)


def _version(item: dict) -> Any:
    return item.get("resolved_version") or item.get("version")


def _cve_ids(item: dict) -> set[str]:
    ids: set[str] = set()
    for cve in item.get("cves") or []:
        if isinstance(cve, dict) and cve.get("id"):
            ids.add(str(cve["id"]))
    return ids


def diff_reports(base: Any, current: Any) -> dict:
    """Compare two scan reports and return added, removed and changed deps."""
    base_items = _load(base)
    current_items = _load(current)

    base_map = {_key(item): item for item in base_items}
    current_map = {_key(item): item for item in current_items}

    added = [current_map[k] for k in current_map if k not in base_map]
    removed = [base_map[k] for k in base_map if k not in current_map]

    changed: List[dict] = []
    unchanged = 0
    for key, old in base_map.items():
        if key not in current_map:
            continue
        new = current_map[key]
        old_version = _version(old)
        new_version = _version(new)
        old_score = old.get("score")
        new_score = new.get("score")
        old_cves = _cve_ids(old)
        new_cves = _cve_ids(new)
        score_changed = old_score != new_score
        version_changed = old_version != new_version
        cves_changed = old_cves != new_cves
        if not (score_changed or version_changed or cves_changed):
            unchanged += 1
            continue
        changed.append(
            {
                "ecosystem": key[0],
                "name": key[1],
                "source": key[2],
                "old_version": old_version,
                "new_version": new_version,
                "old_score": old_score,
                "new_score": new_score,
                "score_delta": (
                    (new_score or 0) - (old_score or 0)
                    if isinstance(new_score, int) and isinstance(old_score, int)
                    else None
                ),
                "added_cves": sorted(new_cves - old_cves),
                "removed_cves": sorted(old_cves - new_cves),
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


# Aliases for callers that use a different name for the same operation.
compare_reports = diff_reports
compare_scans = diff_reports
scan_diff = diff_reports
report_diff = diff_reports
diff_scans = diff_reports
compare_dependencies = diff_reports
dependency_diff = diff_reports

__all__ = [
    "SCHEMA_VERSION",
    "compare_dependencies",
    "compare_reports",
    "compare_scans",
    "dependency_diff",
    "diff_reports",
    "diff_scans",
    "report_diff",
    "scan_diff",
]


# Compatibility: re-export update decision helpers.
from .updates import *
