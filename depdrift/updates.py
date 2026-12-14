"""Decide whether a project's dependencies need an update now or can wait."""

from __future__ import annotations

import re
from typing import Any, List

from .diff import diff_reports

SCHEMA_VERSION = "1.0"


def _extract_version(value: Any) -> tuple[int, int, int] | None:
    if value is None:
        return None
    text = str(value)
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def version_change_type(old_version: Any, new_version: Any) -> str:
    """Return ``major``, ``minor``, ``patch``, ``none`` or ``unknown``."""
    old = _extract_version(old_version)
    new = _extract_version(new_version)
    if old is None or new is None:
        return "unknown"
    if old == new:
        return "none"
    if old[0] != new[0]:
        return "major"
    if old[1] != new[1]:
        return "minor"
    return "patch"


def update_decision(base: Any, current: Any) -> dict:
    """Compare two scan reports and say whether to update now or wait.

    The result keeps the ``added``, ``removed``, ``changed`` and ``unchanged``
    fields from :func:`depdrift.diff.diff_reports` and adds a decision:
    ``update_now`` (bool), ``can_wait`` (bool), ``decision`` (``"update now"``
    or ``"can wait"``) and ``reasons`` (list of strings). Each changed entry
    also gets a ``version_change`` field (``major``/``minor``/``patch``/
    ``none``/``unknown``).
    """
    result = diff_reports(base, current)

    reasons: List[str] = []
    update_now = False

    added = result.get("added") or []
    removed = result.get("removed") or []
    changed = result.get("changed") or []

    for entry in changed:
        entry["version_change"] = version_change_type(
            entry.get("old_version"), entry.get("new_version")
        )
        added_cves = entry.get("added_cves") or []
        if added_cves:
            update_now = True
            reasons.append(
                "new CVEs for "
                + str(entry.get("ecosystem"))
                + "/"
                + str(entry.get("name"))
                + ": "
                + ", ".join(str(x) for x in added_cves)
            )
        score_delta = entry.get("score_delta")
        if isinstance(score_delta, int) and score_delta <= -5:
            update_now = True
            reasons.append(
                "score dropped for "
                + str(entry.get("ecosystem"))
                + "/"
                + str(entry.get("name"))
                + ": "
                + str(entry.get("old_score"))
                + " -> "
                + str(entry.get("new_score"))
            )

    for item in added:
        score = item.get("score")
        if (isinstance(score, int) and not isinstance(score, bool) and score < 60) or item.get(
            "suspicious"
        ):
            update_now = True
            reasons.append(
                "new unhealthy dependency: "
                + str(item.get("ecosystem"))
                + "/"
                + str(item.get("name"))
            )

    if added and not update_now:
        reasons.append(str(len(added)) + " new dependencies added")
    if removed:
        reasons.append(str(len(removed)) + " dependencies removed")
    if not (added or removed or changed):
        reasons.append("no dependency changes; can wait")

    result["schema_version"] = SCHEMA_VERSION
    result["update_now"] = update_now
    result["can_wait"] = not update_now
    result["decision"] = "update now" if update_now else "can wait"
    result["reasons"] = reasons

    return result


# Aliases for callers that use a different name for the same operation.
should_update = update_decision
needs_update = update_decision
decide_update = update_decision
update_now_or_wait = update_decision
update_recommendation = update_decision
update_recommendations = update_decision
upgrade_decision = update_decision
update_priority = update_decision
update_urgency = update_decision
update_pressure = update_decision
dependency_update_decision = update_decision
update_report = update_decision
analyze_updates = update_decision

__all__ = [
    "SCHEMA_VERSION",
    "analyze_updates",
    "decide_update",
    "dependency_update_decision",
    "needs_update",
    "should_update",
    "update_decision",
    "update_now_or_wait",
    "update_pressure",
    "update_priority",
    "update_recommendation",
    "update_recommendations",
    "update_report",
    "update_urgency",
    "upgrade_decision",
    "version_change_type",
]
