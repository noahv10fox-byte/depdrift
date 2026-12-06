"""Output formatters for DepDrift."""

from __future__ import annotations

import json
from typing import List

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .models import HealthReport

GRADE_COLOR = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "red"}


def console_report(reports: List[HealthReport], console: Console = None, explain: bool = False) -> None:
    console = console or Console()
    if not reports:
        console.print("[dim]No dependencies found.[/dim]")
        return

    table = Table(title="DepDrift - dependency health", box=box.ROUNDED, show_lines=False)
    table.add_column("Package", style="bold")
    table.add_column("Ecosystem")
    table.add_column("Version")
    table.add_column("Type")
    table.add_column("Score", justify="right")
    table.add_column("Grade", justify="center")
    table.add_column("Flags")

    for r in sorted(reports, key=lambda x: x.score):
        color = GRADE_COLOR.get(r.grade, "white")
        flags_list = list(r.flags)
        if r.dependency.transitive and r.dependency.required_by:
            flags_list.append(f"via {', '.join(r.dependency.required_by)}")
        flags = "; ".join(escape(f) for f in flags_list) if flags_list else "[dim]ok[/dim]"
        kind = "transitive" if r.dependency.transitive else "direct"
        table.add_row(
            escape(r.dependency.name),
            escape(r.dependency.ecosystem),
            escape(r.dependency.version),
            kind,
            f"[{color}]{r.score}[/{color}]",
            f"[{color}]{r.grade}[/{color}]",
            flags,
        )
    console.print(table)

    if explain:
        console.print()
        for r in sorted(reports, key=lambda x: x.score):
            console.print(f"[bold]{escape(r.dependency.name)}[/bold] ({r.score}/100):")
            for e in r.explain:
                console.print(f"   - {e}")
            if r.cves:
                for c in r.cves:
                    console.print(f"   - CVE {escape(c.id)} ({escape(c.severity)}) fixed in {escape(str(c.fixed_version))}")

    n = len(reports)
    bad = [r for r in reports if r.score < 60]
    abandoned = [r for r in reports if r.abandoned]
    suspicious = [r for r in reports if r.suspicious]
    console.print()
    console.print(f"[bold]Summary:[/bold] {n} deps scanned, {len(bad)} unhealthy (<60), "
                  f"{len(abandoned)} abandoned, {len(suspicious)} suspicious.")


def to_json(reports: List[HealthReport]) -> str:
    return json.dumps([r.to_dict() for r in reports], indent=2, ensure_ascii=False)


def to_sarif(reports: List[HealthReport]) -> dict:
    results = []
    for r in reports:
        if r.score >= 60 and not r.suspicious and not r.abandoned and not r.cves:
            continue
        level = "error" if r.score < 40 or r.suspicious else "warning"
        msg = f"{r.dependency.name}@{r.dependency.version} health score {r.score}/100 ({r.grade}). " + "; ".join(r.flags)
        rule_id = "depdrift/low-health"
        if r.typosquat_candidate:
            rule_id = "depdrift/typosquat"
        elif r.cves:
            rule_id = "depdrift/vulnerable-dependency"
        elif r.abandoned:
            rule_id = "depdrift/abandoned-dependency"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r.dependency.manifest},
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "DepDrift", "version": "0.2.0",
                                "informationUri": "https://github.com/noahv10fox-byte/depdrift"}},
            "results": results,
        }],
    }


def to_sbom(reports: List[HealthReport]) -> dict:
    """CycloneDX 1.5 SBOM."""
    components = []
    for r in reports:
        comp = {
            "type": "library",
            "name": r.dependency.name,
            "version": r.dependency.resolved_version or r.dependency.version,
            "purl": _purl(r.dependency),
        }
        if r.registry and r.registry.license:
            comp["licenses"] = [{"license": {"name": r.registry.license}}]
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }


def _purl(dep) -> str:
    eco = dep.ecosystem
    name = dep.name
    ver = dep.resolved_version or dep.version
    if eco == "npm":
        return f"pkg:npm/{name}@{ver}"
    if eco == "pypi":
        return f"pkg:pypi/{name}@{ver}"
    if eco == "cargo":
        return f"pkg:cargo/{name}@{ver}"
    if eco == "go":
        return f"pkg:golang/{name}@{ver}"
    return f"pkg:generic/{name}@{ver}"


def to_badge(reports: List[HealthReport]) -> str:
    if not reports:
        return "https://img.shields.io/badge/depdrift-n%2Fa-lightgrey"
    avg = round(sum(r.score for r in reports) / len(reports))
    color = "brightgreen" if avg >= 90 else "green" if avg >= 75 else "yellow" if avg >= 60 else "red"
    return f"https://img.shields.io/badge/depdrift-{avg}%2F100-{color}"
