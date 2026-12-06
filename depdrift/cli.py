"""DepDrift command-line interface."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import List

import click
from rich.console import Console

from . import __version__
from .cache import clear as cache_clear
from .config import load_config
from .models import Dependency, HealthReport
from .output import console_report, to_json, to_sarif, to_sbom
from .parsers import ALL_PARSERS, PARSERS
from .plugins import apply_rules
from .registries.base import make_registry
from .registries.osv import fetch_cves
from .scoring import compute_score
from .typosquat import check as typosquat_check

console = Console()

_LETTER_PATTERNS = {
    "C": ["####", "#   ", "#   ", "#   ", "####"],
    "I": ["### ", " #  ", " #  ", " #  ", "### "],
    "B": ["### ", "#  #", "### ", "#  #", "### "],
    "E": ["####", "#   ", "### ", "#   ", "####"],
    "R": ["### ", "#  #", "### ", "# # ", "#  #"],
    "S": ["####", "#   ", "### ", "   #", "####"],
    "P": ["### ", "#  #", "### ", "#   ", "#   "],
    "A": [" ## ", "#  #", "####", "#  #", "#  #"],
    " ": ["    ", "    ", "    ", "    ", "    "],
}


def _render_banner(text: str) -> str:
    text = text.upper()
    rows = [""] * 5
    for ch in text:
        pat = _LETTER_PATTERNS.get(ch, _LETTER_PATTERNS[" "])
        for i in range(5):
            rows[i] += pat[i] + " "
    return "\n".join(rows)


def _print_banner() -> None:
    console.print(_render_banner("CIBERESPAI"), style="bold cyan")
    console.print("  ; dev by 15 yrs old student", style="dim italic")


def _collect_manifests(root: Path, include_lockfiles: bool = True) -> List[Path]:
    manifests = []
    if root.is_file():
        return [root]
    parsers = ALL_PARSERS if include_lockfiles else PARSERS
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".tox"}]
        for fn in filenames:
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            for cls in parsers:
                if cls.matches(str(full)):
                    manifests.append(full)
                    break
    return manifests


def _parse_all(manifests: List[Path]) -> List[Dependency]:
    deps: List[Dependency] = []
    for m in manifests:
        for cls in ALL_PARSERS:
            if cls.matches(str(m)):
                deps.extend(cls().parse(str(m)))
                break
    return deps


def _scan(root: Path, no_network: bool, use_cache: bool, ecosystem_filter, cfg,
           include_lockfiles: bool = True) -> List[HealthReport]:
    manifests = _collect_manifests(root, include_lockfiles=include_lockfiles)
    if not manifests:
        return []
    deps = _parse_all(manifests)
    if ecosystem_filter:
        eco_set = set(ecosystem_filter)
        deps = [d for d in deps if d.ecosystem in eco_set]
    # dedupe
    seen = set()
    unique = []
    for d in deps:
        key = (d.ecosystem, d.name.lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append(d)
    deps = unique

    # allowlist from config
    allow = set(cfg.get("allowlist", []) or [])
    if allow:
        deps = [d for d in deps if d.name not in allow]

    from concurrent.futures import ThreadPoolExecutor

    def _process_one(d: Dependency) -> HealthReport:
        reg = None
        if not no_network:
            try:
                reg = make_registry(d.ecosystem).fetch_cached(d.name, use_cache=use_cache)
            except Exception as e:  # noqa: BLE001
                from .models import RegistryInfo
                reg = RegistryInfo(name=d.name, ecosystem=d.ecosystem, found=False, error=str(e))
        else:
            from .models import RegistryInfo
            reg = RegistryInfo(name=d.name, ecosystem=d.ecosystem, found=False, error="offline mode")

        report = HealthReport(dependency=d, registry=reg)
        report.typosquat_candidate = typosquat_check(d.name, d.ecosystem)
        ver = (d.resolved_version or d.version or "").strip()
        is_concrete = ver and not any(c in ver for c in "^~>=<* ")
        if is_concrete:
            try:
                report.cves = fetch_cves(d.name, d.ecosystem, ver,
                                        use_cache=use_cache,
                                        allow_network=not no_network)
            except Exception:  # noqa: BLE001
                report.cves = []
        else:
            report.cves = []
        compute_score(report, cfg)
        return report

    max_workers = min(8, len(deps)) if deps else 1
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        reports = list(ex.map(_process_one, deps))
    try:
        reports = apply_rules(reports, cfg)
    except Exception:  # noqa: BLE001, S110
        pass
    return reports


@click.group()
@click.version_option(__version__, prog_name="depdrift")
def main():
    """DepDrift: detect abandoned and suspicious dependencies."""


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("-f", "--format", "fmt", type=click.Choice(["table", "json", "sarif", "sbom"]), default="table", help="Output format.")
@click.option("-o", "--output", "out_file", type=click.Path(), default=None, help="Write output to file.")
@click.option("--min-score", type=int, default=None, help="Exit with code 1 if any dependency scores below this threshold.")
@click.option("--ecosystem", "ecosystems", multiple=True, help="Filter to ecosystem(s): npm, pypi, go, cargo.")
@click.option("--no-network", is_flag=True, help="Skip registry lookups (offline mode).")
@click.option("--top", type=int, default=None, help="Show only the N lowest-scoring dependencies.")
@click.option("--explain", is_flag=True, help="Show score explanation per dependency.")
@click.option("--no-cache", is_flag=True, help="Disable registry cache.")
@click.option("--sbom-out", type=click.Path(), default=None, help="Also write a CycloneDX SBOM to this file.")
@click.option("--watch", is_flag=True, help="Watch manifests and re-scan on change.")
@click.option("--config", "config_path", type=click.Path(), default=None, help="Path to config file.")
@click.option("--no-lockfiles", is_flag=True, help="Skip lockfiles (scan direct manifests only).")
def scan(path, fmt, out_file, min_score, ecosystems, no_network, top, explain, no_cache, sbom_out, watch, config_path, no_lockfiles):
    """Scan a project for abandoned/suspicious dependencies."""
    _print_banner()
    root = Path(path).resolve()
    cfg = {}
    if config_path:
        try:
            cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            cfg = load_config(root)
    else:
        cfg = load_config(root)

    # apply config defaults
    if min_score is None:
        min_score = cfg.get("min_score")
    if not ecosystems and cfg.get("ecosystems"):
        ecosystems = tuple(cfg["ecosystems"])

    def run_once():
        reports = _scan(root, no_network, not no_cache, ecosystems, cfg,
                        include_lockfiles=not no_lockfiles)
        if not reports:
            manifests = _collect_manifests(root)
            if not manifests:
                console.print("[yellow]No supported manifests found.[/yellow]")
                return 0
            console.print("[yellow]No dependencies found.[/yellow]")
            return 0
        if top is not None:
            reports = sorted(reports, key=lambda r: r.score)[:top]

        if fmt == "table":
            console_report(reports, console, explain=explain)
        elif fmt == "json":
            out = to_json(reports)
            if out_file:
                Path(out_file).write_text(out, encoding="utf-8")
                console.print(f"[green]Wrote JSON to {out_file}[/green]")
            else:
                print(out)
        elif fmt == "sarif":
            out = json.dumps(to_sarif(reports), indent=2)
            if out_file:
                Path(out_file).write_text(out, encoding="utf-8")
                console.print(f"[green]Wrote SARIF to {out_file}[/green]")
            else:
                print(out)
        elif fmt == "sbom":
            out = json.dumps(to_sbom(reports), indent=2)
            if out_file:
                Path(out_file).write_text(out, encoding="utf-8")
                console.print(f"[green]Wrote SBOM to {out_file}[/green]")
            else:
                print(out)

        if sbom_out:
            Path(sbom_out).write_text(json.dumps(to_sbom(reports), indent=2), encoding="utf-8")
            console.print(f"[green]Wrote SBOM to {sbom_out}[/green]")

        if min_score is not None:
            failing = [r for r in reports if r.score < min_score]
            if failing:
                console.print(f"[red]{len(failing)} dependency(ies) below min score {min_score}.[/red]")
                return 1
        return 0

    if watch:
        console.print("[dim]Watching for changes... (Ctrl+C to stop)[/dim]")
        last_mtime = 0
        try:
            while True:
                mtimes = []
                for m in _collect_manifests(root):
                    try:
                        mtimes.append(m.stat().st_mtime)
                    except OSError:
                        pass
                cur = max(mtimes) if mtimes else 0
                if cur != last_mtime:
                    last_mtime = cur
                    console.print("\n[bold]--- re-scan ---[/bold]")
                    run_once()
                time.sleep(2)
        except KeyboardInterrupt:
            console.print("\n[dim]Stopped watching.[/dim]")
        return

    code = run_once()
    sys.exit(code)


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("-o", "--output", "out_file", type=click.Path(), default="depdrift-baseline.json")
def baseline(path, out_file):
    """Save current scan as a baseline for future diffs."""
    root = Path(path).resolve()

    cfg = load_config(root)
    reports = _scan(root, False, True, None, cfg)
    data = [r.to_dict() for r in reports]
    Path(out_file).write_text(json.dumps(data, indent=2), encoding="utf-8")
    console.print(f"[green]Baseline saved to {out_file} ({len(reports)} deps)[/green]")


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--baseline", "base_file", type=click.Path(exists=True), required=True)
def diff(path, base_file):
    """Compare current scan against a baseline; report regressions."""
    root = Path(path).resolve()

    cfg = load_config(root)
    current = _scan(root, False, True, None, cfg)
    try:
        base_data = json.loads(Path(base_file).read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        console.print(f"[red]Cannot read baseline: {e}[/red]")
        sys.exit(1)
    base_map = {d["name"]: d for d in base_data}
    regressions = []
    new_deps = []
    for r in current:
        if r.dependency.name in base_map:
            old_score = base_map[r.dependency.name].get("score", 0)
            if r.score < old_score - 5:
                regressions.append((r.dependency.name, old_score, r.score))
        else:
            new_deps.append(r.dependency.name)
    removed = [n for n in base_map if n not in {r.dependency.name for r in current}]
    if regressions:
        console.print("[red]Regressions (score dropped >5):[/red]")
        for name, old, new in regressions:
            console.print(f"  {name}: {old} -> {new}")
    if new_deps:
        console.print("[yellow]New dependencies:[/yellow]")
        for n in new_deps:
            console.print(f"  {n}")
    if removed:
        console.print("[dim]Removed dependencies:[/dim]")
        for n in removed:
            console.print(f"  {n}")
    if not (regressions or new_deps or removed):
        console.print("[green]No changes vs baseline.[/green]")


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--min-score", type=int, default=60)
def badge(path, min_score):
    """Print a shields.io badge URL for the project's overall score."""
    root = Path(path).resolve()

    cfg = load_config(root)
    reports = _scan(root, True, True, None, cfg)
    if not reports:
        console.print("no dependencies")
        return
    avg = round(sum(r.score for r in reports) / len(reports))
    color = "brightgreen" if avg >= 90 else "green" if avg >= 75 else "yellow" if avg >= 60 else "red"
    url = f"https://img.shields.io/badge/depdrift-{avg}%2F100-{color}"
    console.print(url)
    console.print(f"Markdown: ![DepDrift]({url})")



def _apply_upgrades(root: Path, suggestions, console: Console) -> int:
    """Apply suggested upgrades to manifests. Returns number changed."""
    import json as _json
    import re as _re
    import shutil
    from pathlib import Path as _P

    from .parsers import ALL_PARSERS

    suggested = {n: tgt for n, _, tgt, _, _ in suggestions}
    by_manifest = {}
    for m in _collect_manifests(root):
        try:
            deps = []
            for cls in ALL_PARSERS:
                if cls.matches(str(m)):
                    deps = cls().parse(str(m))
                    break
        except Exception:  # noqa: BLE001
            deps = []
        items = [(n, suggested[n]) for n in {d.name for d in deps} if n in suggested]
        if items:
            by_manifest[str(m)] = items

    changed = 0
    for mpath, items in by_manifest.items():
        p = _P(mpath)
        try:
            if not p.resolve().is_relative_to(root.resolve()):
                console.print(f"[yellow]Skipping path outside project root: {p}[/yellow]")
                continue
        except ValueError:
            console.print(f"[yellow]Skipping path outside project root: {p}[/yellow]")
            continue
        if p.name == "package.json":
            try:
                data = _json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001, S112
                continue
            for name, target in items:
                for group in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    if group in data and name in (data.get(group) or {}):
                        data[group][name] = target
            shutil.copy2(p, str(p) + ".bak")
            p.write_text(_json.dumps(data, indent=2) + "\n", encoding="utf-8")
            changed += 1
        elif p.name.startswith("requirements") and p.name.endswith(".txt"):
            target_map = {n: tgt for n, tgt in items}
            out_lines = []
            for line in p.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith(("#", "-")):
                    mm = _re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", stripped)
                    if mm and mm.group(1) in target_map:
                        out_lines.append(f"{mm.group(1)}=={target_map[mm.group(1)]}")
                        continue
                out_lines.append(line)
            shutil.copy2(p, str(p) + ".bak")
            p.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
            changed += 1
        else:
            console.print(f"[yellow]--apply not supported for {p.name}; apply manually.[/yellow]")
    if changed:
        console.print(f"[green]Applied upgrades to {changed} manifest(s) (.bak backups created).[/green]")
    return changed


@main.command("fix")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--apply", is_flag=True, help="Apply suggested upgrades (writes manifest).")
@click.option("--no-network", is_flag=True, help="Skip registry lookups (offline mode).")
def fix(path, apply, no_network):
    """Suggest safe upgrades for low-scoring dependencies."""
    root = Path(path).resolve()
    cfg = load_config(root)

    reports = _scan(root, no_network, True, None, cfg)
    suggestions = []
    for r in reports:
        if r.score >= 70 and not r.suspicious and not r.cves:
            continue
        reg = r.registry
        latest = reg.latest_version if reg else None
        fixed = None
        for c in (r.cves or []):
            if c.fixed_version:
                fixed = c.fixed_version
                break
        target = fixed or latest
        if not target or target == r.dependency.version:
            continue
        if "security" in str(target).lower():
            continue
        suggestions.append((r.dependency.name, r.dependency.version, target, r.score, r.flags))
    if not suggestions:
        console.print("[green]No upgrades suggested.[/green]")
        return
    console.print("[bold]Suggested upgrades:[/bold]")
    for name, ver, target, score, flags in suggestions:
        console.print(f"  {name}: {ver} -> {target}  (score {score}, {', '.join(flags)})")
    if apply:
        _apply_upgrades(root, suggestions, console)


@main.command("init-hook")
@click.argument("path", default=".", type=click.Path(exists=True))
def init_hook(path):
    """Generate a pre-commit hook that blocks low-scoring deps."""
    root = Path(path).resolve()
    hook_dir = root / ".git" / "hooks"
    try:
        if not hook_dir.resolve().is_relative_to(root.resolve()):
            console.print("[red]Refusing to write outside project root.[/red]")
            return
    except ValueError:
        console.print("[red]Refusing to write outside project root.[/red]")
        return
    if not hook_dir.exists() or not hook_dir.is_dir():
        console.print("[red]Not a git repo (no .git/hooks).[/red]")
        return
    hook = hook_dir / "pre-commit"
    content = """#!/bin/sh
# DepDrift pre-commit hook
python -m depdrift scan . --min-score 60 --no-network >/dev/null 2>&1
if [ $? -ne 0 ]; then
  echo "DepDrift: dependency health below threshold. Run: depdrift scan ."
  exit 1
fi
"""
    hook.write_text(content, encoding="utf-8")
    try:
        hook.chmod(0o755)
    except Exception:  # noqa: BLE001, S110
        pass
    console.print(f"[green]Wrote pre-commit hook to {hook}[/green]")


@main.command("cache-clear")
def cache_clear_cmd():
    """Clear the registry cache."""
    n = cache_clear()
    console.print(f"[green]Cleared {n} cached entries.[/green]")


if __name__ == "__main__":
    main()
