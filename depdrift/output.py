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
from .lotl import redact_command_line
from .models import HealthReport
from .versions import known_package_version

GRADE_COLOR = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "red"}


def console_report(
    reports: List[HealthReport], console: Console = None, explain: bool = False
) -> None:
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
                    console.print(
                        f"   - CVE {escape(c.id)} ({escape(c.severity)}) fixed in {escape(str(c.fixed_version))}"
                    )

    n = len(reports)
    bad = [r for r in reports if r.score < 60]
    abandoned = [r for r in reports if r.abandoned]
    suspicious = [r for r in reports if r.suspicious]
    console.print()
    console.print(
        f"[bold]Summary:[/bold] {n} deps scanned, {len(bad)} unhealthy (<60), "
        f"{len(abandoned)} abandoned, {len(suspicious)} suspicious."
    )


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
        "depdrift/typosquat": (
            "Possible typosquat",
            "Dependency name resembles a popular package.",
        ),
        "depdrift/vulnerable-dependency": (
            "Known vulnerability",
            "Dependency version has a known vulnerability.",
        ),
        "depdrift/abandoned-dependency": (
            "Abandoned dependency",
            "Dependency has not had a recent release.",
        ),
        "depdrift/metadata-unavailable": (
            "Dependency data unavailable",
            "Registry metadata could not be retrieved; the score is provisional.",
        ),
    }
    for r in reports:
        if r.dependency.local:
            continue
        metadata_unavailable = r.registry is None or (
            r.registry.found is None and r.registry.error != "local dependency"
        )
        if metadata_unavailable and not (r.suspicious or r.abandoned or r.cves):
            source_hint = f" from a {r.dependency.source} source" if r.dependency.source else ""
            results.append(
                {
                    "ruleId": "depdrift/metadata-unavailable",
                    "level": "note",
                    "message": {
                        "text": f"{r.dependency.name}{source_hint}: registry metadata is unavailable; score {r.score}/100 is provisional."
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": _sarif_artifact_location(
                                    r.dependency.manifest, root
                                )
                            }
                        }
                    ],
                }
            )
            continue
        if r.score >= min_score and not r.suspicious and not r.abandoned and not r.cves:
            continue
        level = "error" if r.score < 40 or r.suspicious else "warning"
        msg = (
            f"{r.dependency.name}@{r.dependency.version} health score {r.score}/100 ({r.grade}). "
            + "; ".join(r.flags)
        )
        rule_id = "depdrift/low-health"
        if r.typosquat_candidate:
            rule_id = "depdrift/typosquat"
        elif r.cves:
            rule_id = "depdrift/vulnerable-dependency"
        elif r.abandoned:
            rule_id = "depdrift/abandoned-dependency"
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": _sarif_artifact_location(
                                r.dependency.manifest, root
                            ),
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DepDrift",
                        "version": __version__,
                        "informationUri": "https://github.com/noahv10fox-byte/depdrift",
                        "rules": [
                            {
                                "id": rule_id,
                                "name": title,
                                "shortDescription": {"text": title},
                                "fullDescription": {"text": description},
                            }
                            for rule_id, (title, description) in rule_descriptions.items()
                        ],
                    }
                },
                "results": results,
                **(
                    {
                        "originalUriBaseIds": {
                            "%SRCROOT%": {"uri": Path(root).resolve().as_uri().rstrip("/") + "/"}
                        }
                    }
                    if root is not None
                    else {}
                ),
            }
        ],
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
        report
        for report in reports
        if not report.dependency.local
        and report.registry is not None
        and report.registry.found is not None
    ]
    if not available:
        return "https://img.shields.io/badge/depdrift-n%2Fa-lightgrey"
    avg = round(sum(r.score for r in available) / len(available))
    color = (
        "brightgreen" if avg >= 90 else "green" if avg >= 75 else "yellow" if avg >= 60 else "red"
    )
    return f"https://img.shields.io/badge/depdrift-{avg}%2F100-{color}"


def _safe(value) -> str:
    """Neutralise Rich markup in untrusted telemetry text.

    Telemetry is attacker-controlled: a host or account containing ``[red]``
    must not be able to style (or spoof) the console report.
    """
    return str(value if value is not None else "").replace("[", "(").replace("]", ")")


LOTL_SEVERITY_STYLE = {
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


def lotl_console_report(report: dict, console: Console = None, brief: bool = False) -> None:
    """Print a LotL telemetry report as a readable console summary.

    Rendering goes through a buffer and is then ASCII-escaped, so the output
    also works on legacy Windows consoles using cp1252.
    """
    from io import StringIO

    from rich.console import Console as RichConsole

    width = console.width if console is not None else Console().width
    width = max(60, min(int(width), 160))
    buf = StringIO()
    out = RichConsole(file=buf, force_terminal=False, width=width)

    summary = report.get("summary") or {}
    out.print()
    out.print(
        f"[bold]LotL telemetry[/bold] - {report.get('events_total', 0)} events, "
        f"{report.get('events_mapped', 0)} mapped to a LotL binary"
    )
    out.print(
        f"High: [red]{summary.get('high', 0)}[/red]  "
        f"Medium: [yellow]{summary.get('medium', 0)}[/yellow]  "
        f"Low: [cyan]{summary.get('low', 0)}[/cyan]  "
        f"Info: {summary.get('info', 0)}"
    )
    if not report.get("baseline_learned"):
        out.print(
            "[yellow]No baseline loaded[/yellow] - with no history, 'rare' is not "
            "evaluated; treat low-severity signals as informational."
        )

    coverage = report.get("field_coverage") or {}
    if coverage and coverage.get("command_line", 100) < 50:
        out.print(
            "[yellow]Data quality[/yellow] - only "
            f"{coverage.get('command_line')}% of events carry a command line; "
            "argument-based signals are limited. Check your telemetry export."
        )
    filters = report.get("filters") or {}
    if any(filters.get(key) for key in ("since", "until", "hosts", "accounts", "binaries")):
        out.print(f"[dim]Filters: {escape(str(filters))}[/dim]")

    findings = report.get("findings") or []

    def _print_simple_table(title: str, headers: list, rows: list) -> None:
        out.print(f"[bold]{title}[/bold]")
        widths = [
            max([len(str(head))] + [len(str(row[i])) for row in rows])
            for i, head in enumerate(headers)
        ]
        # Shrink only the free-text columns (never the timestamp or host) until
        # the table fits the terminal, so Rich cannot re-wrap rows.
        budget = max(50, width - (3 * len(headers) + 1))
        shrinkable = [i for i, h in enumerate(headers) if h in ("Signals", "Binary", "Parent")]
        shrinkable.sort(key=lambda i: -widths[i])
        while sum(widths) > budget and shrinkable:
            changed = False
            for index in shrinkable:
                if sum(widths) <= budget:
                    break
                if widths[index] > 11:
                    widths[index] -= 1
                    changed = True
            if not changed:
                break

        def _fit(value, index: int) -> str:
            text = _safe(value)
            limit = widths[index]
            return text if len(text) <= limit else text[: max(1, limit - 1)] + "~"

        rule = "+-" + "-+-".join("-" * w for w in widths) + "-+"
        out.print(rule)
        out.print(
            "| " + " | ".join(_fit(h, i).ljust(widths[i]) for i, h in enumerate(headers)) + " |"
        )
        out.print(rule)
        for row in rows:
            out.print(
                "| " + " | ".join(_fit(c, i).ljust(widths[i]) for i, c in enumerate(row)) + " |"
            )
        out.print(rule)

    if findings:

        def _row(finding: dict) -> dict:
            return {
                "Time": (finding.get("timestamp") or "")[:19],
                "Host": finding.get("host") or "-",
                "Account": finding.get("account") or "-",
                "Binary": f"{finding.get('binary')} ({finding.get('binary_role')})",
                "Parent": finding.get("parent") or "-",
                "Sev": finding.get("severity", "info"),
                "Score": str(finding.get("score", 0)),
                "Signals": ",".join(s["key"] for s in finding.get("signals") or []),
            }

        # Fit the widest useful set of columns into the terminal instead of
        # wrapping a 100+ character table into an unreadable block.
        if width >= 115:
            headers = ["Time", "Host", "Account", "Binary", "Parent", "Sev", "Score", "Signals"]
        elif width >= 95:
            headers = ["Time", "Host", "Account", "Binary", "Sev", "Score", "Signals"]
        else:
            headers = ["Time", "Host", "Binary", "Sev", "Score"]
        _print_simple_table(
            "LotL findings",
            headers,
            [[_row(finding)[head] for head in headers] for finding in findings],
        )

    out.print()
    groups = {}
    for f in findings:
        groups.setdefault("By host", {}).setdefault(f.get("host") or "<unknown>", []).append(f)
        groups.setdefault("By account", {}).setdefault(f.get("account") or "<unknown>", []).append(
            f
        )
        groups.setdefault("By binary", {}).setdefault(f.get("binary"), []).append(f)
    for title in ("By host", "By account", "By binary"):
        rows_map = groups.get(title) or {}
        if not rows_map:
            continue
        _print_simple_table(
            title,
            ["Key", "Events", "High", "Medium", "Low", "Max score"],
            [
                [
                    key,
                    str(len(items)),
                    str(sum(1 for f in items if f.get("severity") == "high")),
                    str(sum(1 for f in items if f.get("severity") == "medium")),
                    str(sum(1 for f in items if f.get("severity") == "low")),
                    str(max(f.get("score", 0) for f in items)),
                ]
                for key, items in sorted(
                    rows_map.items(), key=lambda kv: -max(f.get("score", 0) for f in kv[1])
                )
            ],
        )

    techniques = report.get("techniques") or []
    if techniques:
        out.print()
        _print_simple_table(
            "ATT&CK techniques",
            ["Technique", "Name", "Findings"],
            [[t.get("id", ""), t.get("name", ""), str(t.get("count", 0))] for t in techniques],
        )

    drift = report.get("baseline_drift") or {}
    drift_counts = drift.get("counts") or {}
    if drift_counts:
        out.print()
        _print_simple_table(
            "Baseline drift vs previous",
            ["Change", "Count"],
            [
                ["New host/account/binary", str(drift_counts.get("appeared", 0))],
                ["No longer observed", str(drift_counts.get("disappeared", 0))],
                ["New parent pairs", str(drift_counts.get("new_parents", 0))],
            ],
        )
        for row in (drift.get("appeared") or [])[:5]:
            out.print(
                f"  [dim]+ {_safe(row.get('host'))} / {_safe(row.get('account'))} / "
                f"{_safe(row.get('binary'))} ({row.get('count')} events)[/dim]"
            )
        if drift_counts.get("appeared", 0) > 5:
            out.print(f"  [dim]... {drift_counts['appeared'] - 5} more in the report[/dim]")

    chains = report.get("chains") or []
    if chains:
        out.print()
        out.print("[bold]Possible execution chains[/bold]")
        for c in chains:
            out.print(
                f"  - {_safe(c.get('host'))} / {_safe(c.get('account'))}: "
                f"download ({_safe(c.get('download_binary'))}) -> "
                f"execute ({_safe(c.get('execute_binary'))}) "
                f"[dim]+{c.get('gap_seconds', 0)}s[/dim]"
            )

    for f in [] if brief else findings:
        out.print()
        out.print(
            f"[bold]{_safe(f.get('timestamp', ''))}[/bold] | {_safe(f.get('host'))} | "
            f"{_safe(f.get('account'))} | {_safe(f.get('binary'))} "
            f"(parent: {_safe(f.get('parent') or '-')}) | "
            f"[bold]{_safe(f.get('severity'))}[/bold] ({f.get('score')}/100)"
        )
        for s in f.get("signals") or []:
            style = LOTL_SEVERITY_STYLE.get(s.get("severity"), "")
            out.print(f"  - [{style}]{_safe(s.get('label'))}[/{style}] - {_safe(s.get('detail'))}")
        if f.get("hypothesis"):
            out.print(f"  [dim]Hypothesis: {_safe(f['hypothesis'])}[/dim]")
        if f.get("decoded_preview"):
            out.print(
                f"  [dim]Decoded preview (offline, never executed): "
                f"{escape(f['decoded_preview'])}[/dim]"
            )
        if f.get("command_line"):
            out.print(
                f"  [dim]Command: {escape(redact_command_line(f['command_line']))}[/dim]"
            )
        if f.get("destination"):
            out.print(f"  [dim]Destination: {escape(f['destination'])}[/dim]")

    # cp1252 consoles cannot render rich's box/arrow glyphs; replace only
    # characters that code page cannot encode, keeping ASCII intact
    # (including backslashes in Windows accounts and paths).
    text = buf.getvalue()
    try:
        text.encode("cp1252")
    except UnicodeEncodeError:
        text = text.encode("cp1252", "replace").decode("cp1252")
    (console or RichConsole()).print(text)


def lotl_to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


LOTL_CSV_FIELDS = (
    "timestamp",
    "host",
    "account",
    "binary",
    "parent",
    "destination",
    "score",
    "severity",
    "signals",
    "command_line",
)


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in an exported cell."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def lotl_to_csv(report: dict) -> str:
    """Flatten findings to CSV for import into a SIEM/ticketing tool."""
    import csv
    import io

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(LOTL_CSV_FIELDS)
    for f in report.get("findings") or []:
        writer.writerow(
            [
                _csv_safe(f.get("timestamp", "")),
                _csv_safe(f.get("host", "")),
                _csv_safe(f.get("account", "")),
                _csv_safe(f.get("binary", "")),
                _csv_safe(f.get("parent", "")),
                _csv_safe(f.get("destination", "")),
                f.get("score", 0),
                _csv_safe(f.get("severity", "")),
                _csv_safe(";".join(s.get("key", "") for s in f.get("signals") or [])),
                _csv_safe(redact_command_line(f.get("command_line", ""))),
            ]
        )
    return buffer.getvalue()


_LOTL_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}

# GitHub code scanning ranks alerts by this CVSS-like score.
_SARIF_SECURITY_SCORE = {"high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def _lotl_sarif_rules(report: dict) -> list:
    seen = {}
    for f in report.get("findings") or []:
        for sg in f.get("signals") or []:
            key = sg.get("key")
            if not key or key in seen:
                continue
            tags = ["security", "lotl"]
            if sg.get("technique"):
                tags.append("attack:" + sg["technique"])
            seen[key] = {
                "id": key,
                "name": sg.get("label", key),
                "shortDescription": {"text": sg.get("label", key)},
                "fullDescription": {"text": sg.get("hypothesis") or sg.get("detail") or ""},
                "helpUri": "https://github.com/noahv10fox-byte/depdrift/blob/main/docs/lotl.md",
                "properties": {
                    "tags": tags,
                    "severity": sg.get("severity", "info"),
                    "security-severity": _SARIF_SECURITY_SCORE.get(sg.get("severity"), "0.0"),
                },
            }
    return list(seen.values())


def lotl_to_sarif(report: dict) -> str:
    """Emit SARIF 2.1.0 for GitHub code scanning / SIEM ingestion."""
    results = []
    for f in report.get("findings") or []:
        for sg in f.get("signals") or []:
            results.append(
                {
                    "ruleId": sg.get("key"),
                    "level": _LOTL_SARIF_LEVEL.get(sg.get("severity"), "note"),
                    "message": {"text": f"{sg.get('label')}: {sg.get('detail')}".strip()},
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": f.get("host") or "<unknown>",
                                    "kind": "host",
                                    "fullyQualifiedName": (f.get("host") or "")
                                    + "/"
                                    + (f.get("account") or ""),
                                }
                            ]
                        }
                    ],
                    "properties": {
                        "security-severity": _SARIF_SECURITY_SCORE.get(f.get("severity"), "0.0"),
                        "score": f.get("score", 0),
                        "severity": f.get("severity", "info"),
                        "confidence": f.get("confidence", "low"),
                        "binary": f.get("binary", ""),
                        "parent": f.get("parent", ""),
                        "account": f.get("account", ""),
                        "timestamp": f.get("timestamp", ""),
                        "techniques": f.get("techniques") or [],
                    },
                }
            )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DepDrift LotL",
                        "informationUri": "https://github.com/noahv10fox-byte/depdrift",
                        "rules": _lotl_sarif_rules(report),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _md_cell(value) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def lotl_to_markdown(report: dict) -> str:
    """Render the report as GitHub-flavoured Markdown (PR comments, issues)."""
    lines = ["## DepDrift LotL telemetry report", ""]
    summary = report.get("summary") or {}
    lines.append(
        f"- Events: **{report.get('events_total', 0)}** (mapped: {report.get('events_mapped', 0)})"
    )
    lines.append(
        f"- High: **{summary.get('high', 0)}** - Medium: {summary.get('medium', 0)} - "
        f"Low: {summary.get('low', 0)} - Info: {summary.get('info', 0)}"
    )
    if not report.get("baseline_learned"):
        lines.append("- _No baseline loaded; rarity signals are not evaluated._")

    findings = report.get("findings") or []
    if findings:
        lines += [
            "",
            "| Time | Host | Account | Binary | Parent | Sev | Score | Signals |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for f in findings:
            sigs = ", ".join(s.get("key", "") for s in f.get("signals") or [])
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell((f.get("timestamp") or "")[:19]),
                        _md_cell(f.get("host")),
                        _md_cell(f.get("account")),
                        _md_cell(f.get("binary")),
                        _md_cell(f.get("parent")),
                        _md_cell(f.get("severity")),
                        _md_cell(f.get("score")),
                        _md_cell(sigs),
                    ]
                )
                + " |"
            )

    techniques = report.get("techniques") or []
    if techniques:
        lines += [
            "",
            "### ATT&CK techniques",
            "",
            "| Technique | Name | Findings |",
            "| --- | --- | --- |",
        ]
        for t in techniques:
            lines.append(
                f"| {_md_cell(t.get('id'))} | {_md_cell(t.get('name'))} | {t.get('count', 0)} |"
            )

    drift = report.get("baseline_drift") or {}
    drift_counts = drift.get("counts") or {}
    if drift_counts:
        lines += [
            "",
            "### Baseline drift vs previous",
            "",
            f"- New host/account/binary: **{drift_counts.get('appeared', 0)}**",
            f"- No longer observed: {drift_counts.get('disappeared', 0)}",
            f"- New parent pairs: {drift_counts.get('new_parents', 0)}",
        ]
        appeared = (drift.get("appeared") or [])[:10]
        if appeared:
            lines.append("")
            lines.append("Newly observed pairs:")
            lines.append("")
            for row in appeared:
                lines.append(
                    f"- `{_md_cell(row.get('host'))}` / `{_md_cell(row.get('account'))}` / "
                    f"`{_md_cell(row.get('binary'))}` ({row.get('count')} events)"
                )

    chains = report.get("chains") or []
    if chains:
        lines += ["", "### Possible execution chains", ""]
        for c in chains:
            lines.append(
                f"- {_md_cell(c.get('host'))} / {_md_cell(c.get('account'))}: "
                f"`{c.get('download_binary')}` -> `{c.get('execute_binary')}` "
                f"({c.get('gap_seconds', 0)}s)"
            )

    lines += ["", "_Advisory output: hypotheses for investigation, not verdicts._"]
    return "\n".join(lines) + "\n"


def lotl_to_jsonl(report: dict) -> str:
    """Stream findings as JSON Lines: one self-contained record per line."""
    lines = [
        json.dumps(f, ensure_ascii=False, sort_keys=True) for f in report.get("findings") or []
    ]
    return "\n".join(lines) + ("\n" if lines else "")


_LOTL_HTML_STYLE = """
:root { color-scheme: light dark; }
body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       margin: 0; padding: 24px; background: #f7f8fa; color: #1c1f23; }
h1 { font-size: 20px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 28px 0 8px; }
.meta { color: #5a6472; font-size: 13px; }
.cards { display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0; }
.card { background: #fff; border: 1px solid #dfe3e8; border-radius: 8px;
        padding: 12px 16px; min-width: 96px; }
.card .n { font-size: 22px; font-weight: 600; }
.card .l { font-size: 12px; color: #5a6472; text-transform: uppercase; letter-spacing: .04em; }
table { border-collapse: collapse; width: 100%; background: #fff; font-size: 13px;
        border: 1px solid #dfe3e8; border-radius: 8px; overflow: hidden; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #eceff3;
         vertical-align: top; }
th { background: #f1f3f6; font-weight: 600; font-size: 12px; }
tr:last-child td { border-bottom: 0; }
.sev-high { color: #b3261e; font-weight: 600; }
.sev-medium { color: #8a5a00; font-weight: 600; }
.sev-low { color: #0550ae; }
.sev-info { color: #5a6472; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
       font-size: 12px; word-break: break-word; }
details { margin: 4px 0 12px; }
summary { cursor: pointer; }
.note { background: #fff8e6; border: 1px solid #f0dca8; border-radius: 8px;
        padding: 10px 12px; font-size: 13px; margin: 16px 0; }
@media (prefers-color-scheme: dark) {
  body { background: #14171b; color: #e6e9ee; }
  .card, table { background: #1b1f25; border-color: #2a3138; }
  th { background: #21272e; }
  th, td { border-color: #2a3138; }
  .meta, .card .l, .sev-info { color: #9aa4b1; }
  .note { background: #2a2415; border-color: #4a3d1c; }
}
"""


def lotl_to_html(report: dict) -> str:
    """Render a self-contained HTML report (no scripts, no external assets).

    Every telemetry value is HTML-escaped, so a hostile host, account or command
    line cannot inject markup into the page.
    """
    import html as html_mod

    esc = html_mod.escape
    summary = report.get("summary") or {}
    findings = report.get("findings") or []
    coverage = report.get("field_coverage") or {}
    filters = report.get("filters") or {}

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>DepDrift LotL telemetry report</title>",
        f"<style>{_LOTL_HTML_STYLE}</style></head><body>",
        "<h1>DepDrift LotL telemetry report</h1>",
        (
            f'<p class="meta">{esc(str(report.get("events_total", 0)))} events analysed'
            f" - {esc(str(report.get('events_mapped', 0)))} mapped - generated "
            f"{esc(str(report.get('generated_at', '')))} - schema "
            f"{esc(str(report.get('schema_version', '')))}</p>"
        ),
    ]

    if not report.get("baseline_learned"):
        parts.append(
            '<p class="note">No baseline was loaded, so rarity is not evaluated. '
            "Pass a baseline learned from a separate history window for meaningful "
            "novelty signals.</p>"
        )
    if filters and any(filters.get(k) for k in ("since", "until", "hosts", "accounts", "binaries")):
        shown = ", ".join(f"{k}={v}" for k, v in filters.items() if v)
        parts.append(f'<p class="meta">Filters: {esc(shown)}</p>')

    cards = [
        ("High", summary.get("high", 0), "sev-high"),
        ("Medium", summary.get("medium", 0), "sev-medium"),
        ("Low", summary.get("low", 0), "sev-low"),
        ("Info", summary.get("info", 0), "sev-info"),
        ("Suppressed", report.get("suppressed", 0), "sev-info"),
        ("Duplicates", report.get("duplicates", 0), "sev-info"),
    ]
    parts.append('<div class="cards">')
    for label, value, css in cards:
        parts.append(
            f'<div class="card"><div class="n {css}">{esc(str(value))}</div>'
            f'<div class="l">{esc(label)}</div></div>'
        )
    parts.append("</div>")

    if coverage and coverage.get("command_line", 100) < 50:
        parts.append(
            '<p class="note">Data quality: only '
            f"{esc(str(coverage.get('command_line')))}% of events carry a command line, "
            "so argument-based signals are limited.</p>"
        )

    if findings:
        parts.append("<h2>Findings</h2><table><thead><tr>")
        for head in ("Time", "Host", "Account", "Binary", "Parent", "Sev", "Score", "Signals"):
            parts.append(f"<th>{esc(head)}</th>")
        parts.append("</tr></thead><tbody>")
        for f in findings:
            signals = ", ".join(sg.get("key", "") for sg in f.get("signals") or [])
            parts.append(
                "<tr>"
                f"<td><code>{esc(str(f.get('timestamp', '')))}</code></td>"
                f"<td>{esc(str(f.get('host', '')))}</td>"
                f"<td>{esc(str(f.get('account', '')))}</td>"
                f"<td>{esc(str(f.get('binary', '')))}</td>"
                f"<td>{esc(str(f.get('parent') or '-'))}</td>"
                f'<td class="sev-{esc(str(f.get("severity", "info")))}">'
                f"{esc(str(f.get('severity', 'info')))}</td>"
                f"<td>{esc(str(f.get('score', 0)))}</td>"
                f"<td><code>{esc(signals)}</code></td>"
                "</tr>"
            )
        parts.append("</tbody></table>")

        parts.append("<h2>Details</h2>")
        for f in findings:
            parts.append("<details><summary>")
            parts.append(
                f"<strong>{esc(str(f.get('timestamp', '')))}</strong> - "
                f"{esc(str(f.get('host', '')))} / {esc(str(f.get('account', '')))} - "
                f"{esc(str(f.get('binary', '')))} - "
                f"{esc(str(f.get('severity', 'info')))} ({esc(str(f.get('score', 0)))}/100)"
            )
            parts.append("</summary><ul>")
            for sg in f.get("signals") or []:
                technique = f" [{esc(str(sg.get('technique')))}]" if sg.get("technique") else ""
                parts.append(
                    f"<li><strong>{esc(str(sg.get('label', '')))}</strong>"
                    f"{esc(technique)} - {esc(str(sg.get('detail', '')))}</li>"
                )
            parts.append("</ul>")
            if f.get("hypothesis"):
                parts.append(f'<p class="meta">{esc(str(f["hypothesis"]))}</p>')
            if f.get("decoded_preview"):
                parts.append(
                    '<p class="meta">Decoded preview (offline, never executed): '
                    f"<code>{esc(str(f['decoded_preview']))}</code></p>"
                )
            if f.get("command_line"):
                parts.append(
                    f"<p><code>{esc(str(redact_command_line(str(f['command_line']))))}</code></p>"
                )
            parts.append("</details>")

    techniques = report.get("techniques") or []
    if techniques:
        parts.append("<h2>ATT&amp;CK techniques</h2><table><thead><tr>")
        parts.append("<th>Technique</th><th>Name</th><th>Findings</th></tr></thead><tbody>")
        for t in techniques:
            parts.append(
                f"<tr><td><code>{esc(str(t.get('id', '')))}</code></td>"
                f"<td>{esc(str(t.get('name', '')))}</td>"
                f"<td>{esc(str(t.get('count', 0)))}</td></tr>"
            )
        parts.append("</tbody></table>")

    drift = report.get("baseline_drift") or {}
    drift_counts = drift.get("counts") or {}
    if drift_counts:
        parts.append("<h2>Baseline drift vs previous</h2><table><thead><tr>")
        parts.append("<th>Change</th><th>Count</th></tr></thead><tbody>")
        for label, key in (
            ("New host/account/binary", "appeared"),
            ("No longer observed", "disappeared"),
            ("New parent pairs", "new_parents"),
        ):
            parts.append(
                f"<tr><td>{esc(label)}</td><td>{esc(str(drift_counts.get(key, 0)))}</td></tr>"
            )
        parts.append("</tbody></table>")
        if drift.get("appeared"):
            parts.append("<ul>")
            for row in drift["appeared"][:10]:
                parts.append(
                    f"<li>+ {esc(str(row.get('host')))} / {esc(str(row.get('account')))} / "
                    f"<code>{esc(str(row.get('binary')))}</code> "
                    f"({esc(str(row.get('count')))} events)</li>"
                )
            parts.append("</ul>")

    chains = report.get("chains") or []
    if chains:
        parts.append("<h2>Possible execution chains</h2><ul>")
        for c in chains:
            parts.append(
                f"<li>{esc(str(c.get('host', '')))} / {esc(str(c.get('account', '')))}: "
                f"<code>{esc(str(c.get('download_binary', '')))}</code> -> "
                f"<code>{esc(str(c.get('execute_binary', '')))}</code> "
                f"(+{esc(str(c.get('gap_seconds', 0)))}s)</li>"
            )
        parts.append("</ul>")

    parts.append(
        '<p class="meta">Advisory output: hypotheses for investigation, not verdicts. '
        "No telemetry was executed or modified.</p>"
    )
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"
