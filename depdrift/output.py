"""Output formatters for DepDrift."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List
from urllib.parse import quote

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .models import HealthReport
from .versions import known_package_version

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
        if r.dependency.source:
            flags_list.append(f"source: {r.dependency.source}")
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
                console.print(f"   - {escape(e)}")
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


def _sarif_artifact_location(manifest: str, root=None) -> dict:
    target = Path(manifest)
    if root is None:
        if target.is_absolute():
            return {"uri": target.resolve().as_uri()}
        return {"uri": quote(target.as_posix(), safe="/-._~:")}

    root_path = Path(root).resolve()
    if not target.is_absolute():
        target = root_path / target
    target = target.resolve()
    try:
        relative = target.relative_to(root_path).as_posix()
    except ValueError:
        return {"uri": target.as_uri()}
    return {
        "uri": quote(relative, safe="/-._~:"),
        "uriBaseId": "%SRCROOT%",
    }


def to_sarif(reports: List[HealthReport], root=None, min_score: int = 60) -> dict:
    results = []
    rule_descriptions = {
        "depdrift/low-health": (
            "Low dependency health",
            f"Dependency health score is below the configured threshold ({min_score}).",
        ),
        "depdrift/typosquat": ("Possible typosquat", "Dependency name resembles a popular package."),
        "depdrift/vulnerable-dependency": ("Known vulnerability", "Dependency version has a known vulnerability."),
        "depdrift/abandoned-dependency": ("Abandoned dependency", "Dependency has not had a recent release."),
        "depdrift/metadata-unavailable": ("Dependency data unavailable", "Registry metadata could not be retrieved; the score is provisional."),
    }
    for r in reports:
        if r.dependency.local:
            continue
        metadata_unavailable = (
            r.registry is None
            or (r.registry.found is None and r.registry.error != "local dependency")
        )
        if metadata_unavailable and not (r.suspicious or r.abandoned or r.cves):
            source_hint = (
                f" from a {r.dependency.source} source"
                if r.dependency.source else ""
            )
            results.append({
                "ruleId": "depdrift/metadata-unavailable",
                "level": "note",
                "message": {"text": f"{r.dependency.name}{source_hint}: registry metadata is unavailable; score {r.score}/100 is provisional."},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": _sarif_artifact_location(
                            r.dependency.manifest, root
                        )
                    }
                }],
            })
            continue
        if r.score >= min_score and not r.suspicious and not r.abandoned and not r.cves:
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
                    "artifactLocation": _sarif_artifact_location(
                        r.dependency.manifest, root
                    ),
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "DepDrift", "version": __version__,
                "informationUri": "https://github.com/noahv10fox-byte/depdrift",
                "rules": [
                    {"id": rule_id, "name": title, "shortDescription": {"text": title},
                     "fullDescription": {"text": description}}
                    for rule_id, (title, description) in rule_descriptions.items()
                ],
            }},
            "results": results,
            **({
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": Path(root).resolve().as_uri().rstrip("/") + "/"}
                }
            } if root is not None else {}),
        }],
    }


def to_sbom(reports: List[HealthReport]) -> dict:
    """CycloneDX 1.5 SBOM."""
    components = []
    for r in reports:
        version = known_package_version(r.dependency)
        comp = {
            "type": "library",
            "name": r.dependency.name,
        }
        if not r.dependency.local and not r.dependency.source:
            comp["purl"] = _purl(r.dependency, version)
        if version:
            comp["version"] = version
        if r.registry and r.registry.license:
            comp["licenses"] = [{"license": {"name": r.registry.license}}]
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }


def _purl(dep, version=None) -> str:
    eco = dep.ecosystem
    name = re.sub(r"[-_.]+", "-", dep.name).lower() if eco == "pypi" else dep.name
    name = quote(name, safe="/-._~")
    ver = quote(version or "", safe="-._~")
    if eco == "npm":
        return f"pkg:npm/{name}" + (f"@{ver}" if ver else "")
    if eco == "pypi":
        return f"pkg:pypi/{name}" + (f"@{ver}" if ver else "")
    if eco == "cargo":
        return f"pkg:cargo/{name}" + (f"@{ver}" if ver else "")
    if eco == "go":
        return f"pkg:golang/{name}" + (f"@{ver}" if ver else "")
    return f"pkg:generic/{name}" + (f"@{ver}" if ver else "")


def to_badge(reports: List[HealthReport]) -> str:
    if not reports:
        return "https://img.shields.io/badge/depdrift-n%2Fa-lightgrey"
    available = [
        report for report in reports
        if not report.dependency.local
        and report.registry is not None
        and report.registry.found is not None
    ]
    if not available:
        return "https://img.shields.io/badge/depdrift-n%2Fa-lightgrey"
    avg = round(sum(r.score for r in available) / len(available))
    color = "brightgreen" if avg >= 90 else "green" if avg >= 75 else "yellow" if avg >= 60 else "red"
    return f"https://img.shields.io/badge/depdrift-{avg}%2F100-{color}"
