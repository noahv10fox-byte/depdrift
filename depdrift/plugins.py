"""Minimal plugin/rule system driven by .depdriftrc."""

from __future__ import annotations

from typing import List

from .models import HealthReport


def apply_rules(reports: List[HealthReport], cfg: dict) -> List[HealthReport]:
    """Apply custom rules from config to reports, appending flags."""
    rules = cfg.get("rules", []) or []
    for r in reports:
        for rule in rules:
            # rule: {name_contains, ecosystem, min_score, flag}
            if rule.get("ecosystem") and r.dependency.ecosystem != rule["ecosystem"]:
                continue
            if (
                rule.get("name_contains")
                and rule["name_contains"].lower() not in r.dependency.name.lower()
            ):
                continue
            if rule.get("max_score") is not None and r.score > rule["max_score"]:
                continue
            flag = rule.get("flag", "custom rule triggered")
            if flag not in r.flags:
                r.flags.append(flag)
            if rule.get("suspicious"):
                r.suspicious = True
    return reports
