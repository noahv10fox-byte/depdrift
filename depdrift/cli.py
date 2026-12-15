"""DepDrift command-line interface."""

from __future__ import annotations

import io
import json
import os
import sys
import time
from pathlib import Path
from typing import List
from urllib.parse import urlsplit

import click
from rich.console import Console

from . import __version__
from .cache import clear as cache_clear
from .config import load_config
from .models import Dependency, HealthReport, RegistryInfo
from .output import console_report, to_badge, to_json, to_sarif, to_sbom
from .parsers import ALL_PARSERS, PARSERS
from .parsers.lockfiles import CargoLockParser, PackageLockParser, PoetryLockParser
from .plugins import apply_rules
from .registries.base import make_registry
from .registries.osv import fetch_cves
from .scoring import compute_score
from .typosquat import check as typosquat_check
from .versions import known_package_version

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


def _print_banner(err: bool = False) -> None:
    target = Console(stderr=True) if err else console
    target.print(_render_banner("CIBERESPAI"), style="bold cyan")
    target.print("  ; dev by 15 yrs old student", style="dim italic")


def _status(message: str) -> None:
    """Print a non-data message to stderr so stdout stays machine-readable."""
    from rich.console import Console as _Console

    _Console(stderr=True).print(message)


def _dependency_key(ecosystem: str, name: str) -> tuple[str, str]:
    if ecosystem == "go":
        normalized = name
    elif ecosystem == "pypi":
        from packaging.utils import canonicalize_name

        normalized = canonicalize_name(name)
    else:
        normalized = name.lower()
    return ecosystem, normalized


def _write_text(path, content: str) -> None:
    try:
        Path(path).write_text(content, encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise click.ClickException(f"cannot write {path}: {exc}") from exc


def _validate_output_paths(root: Path, outputs, config_path=None) -> None:
    inputs = {manifest.resolve() for manifest in _collect_manifests(root)}
    config_root = root if root.is_dir() else root.parent
    inputs.update(
        (config_root / name).resolve()
        for name in (".depdriftrc", ".depdriftrc.json", "depdrift.json", ".npmrc")
        if (config_root / name).exists()
    )
    if config_path:
        inputs.add(Path(config_path).resolve())
    output_paths = [Path(path).resolve() for path in outputs if path]
    if len(set(output_paths)) != len(output_paths):
        raise click.ClickException("output files must be different paths")
    if any(output in inputs for output in output_paths):
        raise click.ClickException("refusing to overwrite a scanned manifest or configuration file")


def _collect_manifests(root: Path, include_lockfiles: bool = True) -> List[Path]:
    manifests = []
    if root.is_file():
        return [root]
    parsers = ALL_PARSERS if include_lockfiles else PARSERS
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d
            not in {
                ".git",
                "node_modules",
                ".venv",
                "venv",
                "dist",
                "build",
                "target",
                "vendor",
                "__pycache__",
                ".tox",
            }
        ]
        for fn in filenames:
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            for cls in parsers:
                if cls.matches(str(full)):
                    manifests.append(full)
                    break
    return manifests


def _parse_all(manifests: List[Path], project_root: Path | None = None) -> List[Dependency]:
    project_root = project_root.resolve() if project_root else None
    deps: List[Dependency] = []
    for m in manifests:
        for cls in ALL_PARSERS:
            if cls.matches(str(m)):
                try:
                    parser = cls()
                    if cls.name == "pip":
                        deps.extend(parser.parse(str(m), project_root=project_root))
                    else:
                        deps.extend(parser.parse(str(m)))
                except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
                    raise click.ClickException(f"Could not parse {m}: {exc}") from exc
                break
    lock_names = {"package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "cargo.lock"}
    locked = [d for d in deps if Path(d.manifest).name.lower() in lock_names]
    declarations = [d for d in deps if Path(d.manifest).name.lower() not in lock_names]
    locked_names = {_dependency_key(d.ecosystem, d.name) for d in locked}
    declared_by_name = {}
    for declaration in declarations:
        key = _dependency_key(declaration.ecosystem, declaration.name)
        declared_by_name.setdefault(key, []).append(declaration)
    for d in locked:
        matching = declared_by_name.get(_dependency_key(d.ecosystem, d.name), [])
        if any(declaration.direct for declaration in matching):
            d.direct = True
            d.transitive = False
        if any(declaration.local for declaration in matching):
            d.local = True
            d.source = "path"
        elif not d.source:
            d.source = next(
                (declaration.source for declaration in matching if declaration.source),
                None,
            )
    # A lockfile is authoritative for versions; retain declaration-only packages
    # when the lockfile does not contain them.
    deps = locked + [
        d for d in declarations if _dependency_key(d.ecosystem, d.name) not in locked_names
    ]
    unique = {}
    for dep in deps:
        key = (
            *_dependency_key(dep.ecosystem, dep.name),
            dep.source or "",
            dep.resolved_version or dep.version,
        )
        if key not in unique:
            unique[key] = dep
        else:
            existing = unique[key]
            existing.direct = existing.direct or dep.direct
            existing.transitive = not existing.direct
            existing.local = existing.local or dep.local
            if not existing.source:
                existing.source = dep.source
            for parent in dep.required_by:
                if parent not in existing.required_by:
                    existing.required_by.append(parent)
    return list(unique.values())


def _apply_npm_registry_sources(root: Path, deps: List[Dependency]) -> None:
    project_root = root if root.is_dir() else root.parent
    settings_cache = {}
    for dep in deps:
        if dep.ecosystem != "npm" or dep.local or dep.source:
            continue
        directory = Path(dep.manifest).resolve().parent
        directories = []
        current = directory
        while current == project_root or current.is_relative_to(project_root):
            directories.append(current)
            if current == project_root:
                break
            current = current.parent

        default_custom = False
        scoped_custom = {}
        for current in reversed(directories):
            if current not in settings_cache:
                path = current / ".npmrc"
                settings = []
                if path.exists():
                    try:
                        settings = path.read_text(encoding="utf-8").splitlines()
                    except (OSError, UnicodeError) as exc:
                        raise click.ClickException(f"cannot read {path}: {exc}") from exc
                settings_cache[current] = settings
            for raw in settings_cache[current]:
                line = raw.strip()
                if not line or line.startswith(("#", ";")) or "=" not in line:
                    continue
                key, value = (part.strip() for part in line.split("=", 1))
                if key == "registry":
                    default_custom = not _is_public_npm_registry(value)
                elif key.startswith("@") and key.endswith(":registry"):
                    scope = key[: -len(":registry")].lower()
                    scoped_custom[scope] = not _is_public_npm_registry(value)

        package_scope = dep.name.split("/", 1)[0].lower() if dep.name.startswith("@") else None
        custom = (
            scoped_custom.get(package_scope, default_custom) if package_scope else default_custom
        )
        if custom:
            dep.source = "custom-registry"


def _is_public_npm_registry(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme.lower() == "https"
            and parsed.hostname is not None
            and parsed.hostname.lower()
            in {
                "registry.npmjs.org",
                "registry.yarnpkg.com",
            }
            and parsed.port in (None, 443)
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def _validate_config(cfg: dict) -> None:
    list_keys = ("allowlist", "allow_licenses", "deny_licenses", "ecosystems")
    for key in list_keys:
        if key in cfg and (
            not isinstance(cfg[key], list) or any(not isinstance(value, str) for value in cfg[key])
        ):
            raise ValueError(f"configuration field '{key}' must be a list of strings")
    if "min_score" in cfg and (
        not isinstance(cfg["min_score"], int)
        or isinstance(cfg["min_score"], bool)
        or not 0 <= cfg["min_score"] <= 100
    ):
        raise ValueError("configuration field 'min_score' must be an integer from 0 to 100")
    if "ecosystems" in cfg and any(
        ecosystem not in {"npm", "pypi", "go", "cargo"} for ecosystem in cfg["ecosystems"]
    ):
        raise ValueError("configuration field 'ecosystems' contains an unsupported ecosystem")
    if "rules" in cfg and (
        not isinstance(cfg["rules"], list)
        or any(not isinstance(rule, dict) for rule in cfg["rules"])
    ):
        raise ValueError("configuration field 'rules' must be a list of objects")
    for index, rule in enumerate(cfg.get("rules", [])):
        if "max_score" in rule and (
            not isinstance(rule["max_score"], int)
            or isinstance(rule["max_score"], bool)
            or not 0 <= rule["max_score"] <= 100
        ):
            raise ValueError(f"rules[{index}].max_score must be an integer from 0 to 100")
        if "ecosystem" in rule and (
            not isinstance(rule["ecosystem"], str)
            or rule["ecosystem"] not in {"npm", "pypi", "go", "cargo"}
        ):
            raise ValueError(f"rules[{index}].ecosystem is not supported")
        for key in ("name_contains", "flag"):
            if key in rule and not isinstance(rule[key], str):
                raise ValueError(f"rules[{index}].{key} must be a string")
        if "suspicious" in rule and not isinstance(rule["suspicious"], bool):
            raise ValueError(f"rules[{index}].suspicious must be a boolean")


def _load_config(root: Path) -> dict:
    try:
        cfg = load_config(root)
        _validate_config(cfg)
        return cfg
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


def _scan(
    root: Path,
    no_network: bool,
    use_cache: bool,
    ecosystem_filter,
    cfg,
    include_lockfiles: bool = True,
) -> List[HealthReport]:
    manifests = _collect_manifests(root, include_lockfiles=include_lockfiles)
    if not manifests:
        return []
    deps = _parse_all(manifests, root if root.is_dir() else root.parent)
    _apply_npm_registry_sources(root, deps)
    if ecosystem_filter:
        eco_set = set(ecosystem_filter)
        deps = [d for d in deps if d.ecosystem in eco_set]
    # dedupe
    # allowlist from config
    allow_names = [str(name) for name in (cfg.get("allowlist", []) or [])]
    if allow_names:
        allow = {
            ecosystem: {_dependency_key(ecosystem, name)[1] for name in allow_names}
            for ecosystem in ("npm", "pypi", "go", "cargo")
        }
        deps = [
            dep
            for dep in deps
            if _dependency_key(dep.ecosystem, dep.name)[1] not in allow[dep.ecosystem]
        ]

    from concurrent.futures import ThreadPoolExecutor

    def _process_one(d: Dependency) -> HealthReport:
        reg = None
        if d.local:
            reg = RegistryInfo(
                name=d.name, ecosystem=d.ecosystem, found=None, error="local dependency"
            )
        elif d.source:
            reg = RegistryInfo(
                name=d.name,
                ecosystem=d.ecosystem,
                found=None,
                error="non-registry dependency source",
            )
        else:
            reg = make_registry(d.ecosystem).fetch_cached(
                d.name, use_cache=use_cache, allow_network=not no_network
            )
        if reg and not d.local:
            installed_version = d.resolved_version or d.version
            if installed_version in reg.yanked_versions:
                reg.yanked = reg.yanked_versions[installed_version]
            elif installed_version != reg.latest_version:
                reg.yanked = None
            if installed_version in reg.install_scripts_by_version:
                reg.install_scripts = reg.install_scripts_by_version[installed_version]
            elif installed_version != reg.latest_version:
                reg.install_scripts = []

        report = HealthReport(dependency=d, registry=reg)
        report.typosquat_candidate = None if d.local else typosquat_check(d.name, d.ecosystem)
        vulnerability_version = known_package_version(d)
        if vulnerability_version:
            cves = fetch_cves(
                d.name,
                d.ecosystem,
                vulnerability_version,
                use_cache=use_cache,
                allow_network=not no_network,
            )
            report.cves = cves or []
            report.cves_known = cves is not None
        else:
            report.cves = []
            report.cves_known = False
        compute_score(report, cfg)
        return report

    max_workers = min(8, len(deps)) if deps else 1
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        reports = list(ex.map(_process_one, deps))
    return apply_rules(reports, cfg)


@click.group()
@click.version_option(__version__, prog_name="depdrift")
def main():
    """DepDrift: detect abandoned and suspicious dependencies."""


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["table", "json", "sarif", "sbom"]),
    default="table",
    help="Output format.",
)
@click.option(
    "-o", "--output", "out_file", type=click.Path(), default=None, help="Write output to file."
)
@click.option(
    "--min-score",
    type=click.IntRange(0, 100),
    default=None,
    help="Exit with code 1 if any dependency scores below this threshold.",
)
@click.option(
    "--ecosystem",
    "ecosystems",
    multiple=True,
    type=click.Choice(["npm", "pypi", "go", "cargo"]),
    help="Filter to ecosystem(s): npm, pypi, go, cargo.",
)
@click.option("--no-network", is_flag=True, help="Skip registry lookups (offline mode).")
@click.option(
    "--top",
    type=click.IntRange(min=0),
    default=None,
    help="Show only the N lowest-scoring dependencies.",
)
@click.option("--explain", is_flag=True, help="Show score explanation per dependency.")
@click.option("--no-cache", is_flag=True, help="Disable registry cache.")
@click.option(
    "--sbom-out", type=click.Path(), default=None, help="Also write a CycloneDX SBOM to this file."
)
@click.option("--watch", is_flag=True, help="Watch manifests and re-scan on change.")
@click.option(
    "--config", "config_path", type=click.Path(), default=None, help="Path to config file."
)
@click.option("--no-lockfiles", is_flag=True, help="Skip lockfiles (scan direct manifests only).")
def scan(
    path,
    fmt,
    out_file,
    min_score,
    ecosystems,
    no_network,
    top,
    explain,
    no_cache,
    sbom_out,
    watch,
    config_path,
    no_lockfiles,
):
    """Scan a project for abandoned/suspicious dependencies."""
    root = Path(path).resolve()
    try:
        if config_path:
            cfg_data = json.loads(Path(config_path).read_text(encoding="utf-8"))
            if not isinstance(cfg_data, dict):
                raise ValueError("configuration must be a JSON object")
            cfg = cfg_data
        else:
            cfg = load_config(root)
        _validate_config(cfg)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    _validate_output_paths(root, [out_file, sbom_out], config_path)

    # apply config defaults
    if min_score is None:
        min_score = cfg.get("min_score")
    if min_score is not None:
        try:
            min_score = click.IntRange(0, 100).convert(min_score, None, None)
        except click.BadParameter as exc:
            raise click.ClickException(f"invalid min_score: {exc}") from exc
    if not ecosystems and cfg.get("ecosystems"):
        ecosystems = tuple(cfg["ecosystems"])
    if any(eco not in {"npm", "pypi", "go", "cargo"} for eco in ecosystems):
        raise click.ClickException("unsupported ecosystem; choose npm, pypi, go, or cargo")
    status_console = Console(stderr=fmt in {"json", "sarif", "sbom"} and not out_file)

    def run_once():
        reports = _scan(
            root, no_network, not no_cache, ecosystems, cfg, include_lockfiles=not no_lockfiles
        )
        if min_score is not None:
            failing = [
                r
                for r in reports
                if r.score < min_score
                and not (r.registry and r.registry.error == "local dependency")
                and not (
                    r.registry
                    and r.registry.found is None
                    and r.registry.error
                    not in {"offline mode", "non-registry dependency source", "local dependency"}
                )
            ]
        else:
            failing = []
        visible = sorted(reports, key=lambda r: r.score)[:top] if top is not None else reports
        if fmt == "table":
            if not out_file:
                _print_banner()
            if not _collect_manifests(root) and not out_file:
                status_console.print("[yellow]No supported manifests found.[/yellow]")
            elif out_file:
                buffer = io.StringIO()
                console_report(visible, Console(file=buffer, force_terminal=False), explain=explain)
                _write_text(out_file, buffer.getvalue())
                status_console.print(f"[green]Wrote table to {out_file}[/green]")
            else:
                console_report(visible, console, explain=explain)
        elif fmt == "json":
            out = to_json(visible)
            if out_file:
                _write_text(out_file, out)
                status_console.print(f"[green]Wrote JSON to {out_file}[/green]")
            else:
                print(out)
        elif fmt == "sarif":
            sarif_threshold = min_score if min_score is not None else 60
            out = json.dumps(to_sarif(visible, root, sarif_threshold), indent=2)
            if out_file:
                _write_text(out_file, out)
                status_console.print(f"[green]Wrote SARIF to {out_file}[/green]")
            else:
                print(out)
        elif fmt == "sbom":
            out = json.dumps(to_sbom(visible), indent=2)
            if out_file:
                _write_text(out_file, out)
                status_console.print(f"[green]Wrote SBOM to {out_file}[/green]")
            else:
                print(out)

        if sbom_out:
            _write_text(sbom_out, json.dumps(to_sbom(reports), indent=2))
            status_console.print(f"[green]Wrote SBOM to {sbom_out}[/green]")

        if failing:
            status_console.print(
                f"[red]{len(failing)} dependency(ies) below min score {min_score}.[/red]"
            )
            return 1
        return 0

    if watch and fmt != "table":
        raise click.ClickException("--watch currently supports table output only")
    if watch:
        status_console.print("[dim]Watching for changes... (Ctrl+C to stop)[/dim]")
        last_snapshot = None
        status = 0
        try:
            while True:
                snapshot = {}
                for m in _collect_manifests(root):
                    try:
                        stat = m.stat()
                        snapshot[str(m)] = (stat.st_mtime_ns, stat.st_size)
                    except OSError:
                        pass
                if snapshot != last_snapshot:
                    last_snapshot = snapshot
                    status_console.print("\n[bold]--- re-scan ---[/bold]")
                    status = run_once()
                time.sleep(2)
        except KeyboardInterrupt:
            status_console.print("\n[dim]Stopped watching.[/dim]")
        sys.exit(status)

    code = run_once()
    sys.exit(code)


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("-o", "--output", "out_file", type=click.Path(), default="depdrift-baseline.json")
def baseline(path, out_file):
    """Save current scan as a baseline for future diffs."""
    root = Path(path).resolve()

    cfg = _load_config(root)
    reports = _scan(root, False, True, None, cfg)
    data = [r.to_dict() for r in reports]
    _validate_output_paths(root, [out_file])
    _write_text(out_file, json.dumps(data, indent=2))
    console.print(f"[green]Baseline saved to {out_file} ({len(reports)} deps)[/green]")


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--baseline", "base_file", type=click.Path(exists=True), required=True)
def diff(path, base_file):
    """Compare current scan against a baseline; report regressions."""
    root = Path(path).resolve()

    cfg = _load_config(root)
    current = _scan(root, False, True, None, cfg)
    try:
        base_data = json.loads(Path(base_file).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as e:
        console.print(f"[red]Cannot read baseline: {e}[/red]")
        sys.exit(1)
    if not isinstance(base_data, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("name"), str)
        or not isinstance(item.get("ecosystem"), str)
        or not isinstance(item.get("score"), int)
        or isinstance(item.get("score"), bool)
        or not 0 <= item["score"] <= 100
        or not isinstance(item.get("resolved_version") or item.get("version"), str)
        for item in base_data
    ):
        console.print("[red]Cannot read baseline: expected a list of dependency records.[/red]")
        sys.exit(1)

    def key(item):
        version = item.get("resolved_version") or item.get("version")
        return (
            *_dependency_key(item["ecosystem"], item["name"]),
            item.get("source") or "",
            version,
        )

    base_map = {key(d): d for d in base_data}
    regressions = []
    new_deps = []
    for r in current:
        dep_key = (
            *_dependency_key(r.dependency.ecosystem, r.dependency.name),
            r.dependency.source or "",
            r.dependency.resolved_version or r.dependency.version,
        )
        if dep_key in base_map:
            old_score = base_map[dep_key].get("score", 0)
            if r.score < old_score - 5:
                regressions.append((r.dependency.ecosystem, r.dependency.name, old_score, r.score))
        else:
            new_deps.append((r.dependency.ecosystem, r.dependency.name))
    current_keys = {
        (
            *_dependency_key(r.dependency.ecosystem, r.dependency.name),
            r.dependency.source or "",
            r.dependency.resolved_version or r.dependency.version,
        )
        for r in current
    }
    removed = [key for key in base_map if key not in current_keys]
    if regressions:
        console.print("[red]Regressions (score dropped >5):[/red]")
        for ecosystem, name, old, new in regressions:
            console.print(f"  {ecosystem}/{name}: {old} -> {new}")
    if new_deps:
        console.print("[yellow]New dependencies:[/yellow]")
        for ecosystem, name in new_deps:
            console.print(f"  {ecosystem}/{name}")
    if removed:
        console.print("[dim]Removed dependencies:[/dim]")
        for ecosystem, name, source, version in removed:
            source_label = f" ({source})" if source else ""
            console.print(f"  {ecosystem}/{name}@{version}{source_label}")
    if not (regressions or new_deps or removed):
        console.print("[green]No changes vs baseline.[/green]")
    sys.exit(1 if regressions else 0)


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
def badge(path):
    """Print a shields.io badge URL for the project's overall score."""
    root = Path(path).resolve()

    cfg = _load_config(root)
    reports = _scan(root, False, True, None, cfg)
    if not reports:
        console.print("no dependencies")
        return
    url = to_badge(reports)
    console.print(url)
    console.print(f"Markdown: ![DepDrift]({url})")


def _lock_versions_compatible(ecosystem: str, manifest_version: str, lock_version: str) -> bool:
    """Return whether a lockfile version satisfies a manifest version spec."""
    manifest_version = (manifest_version or "").strip()
    lock_version = (lock_version or "").strip()
    if not manifest_version or not lock_version:
        return True
    if manifest_version == lock_version:
        return True

    if ecosystem == "pypi":
        try:
            from packaging.specifiers import SpecifierSet
            from packaging.version import Version

            spec_text = manifest_version
            if not any(ch in spec_text for ch in "<>=!~^"):
                spec_text = "==" + spec_text
            return Version(lock_version) in SpecifierSet(spec_text)
        except (ValueError, TypeError, AttributeError):
            return manifest_version == lock_version

    def _parts(value: str) -> tuple[int, int, int]:
        cleaned = value.lstrip("vV").split("-", 1)[0].split("+", 1)[0]
        numbers = []
        for part in cleaned.split("."):
            digits = ""
            for char in part:
                if char.isdigit():
                    digits += char
                else:
                    break
            numbers.append(int(digits) if digits else 0)
        while len(numbers) < 3:
            numbers.append(0)
        return tuple(numbers[:3])  # type: ignore[return-value]

    spec = manifest_version
    try:
        if spec.startswith("^"):
            base = _parts(spec[1:])
            version = _parts(lock_version)
            if base[0] != 0:
                return version[0] == base[0] and version >= base
            if base[1] != 0:
                return version[0] == 0 and version[1] == base[1] and version >= base
            return version[0] == 0 and version[1] == 0 and version[2] == base[2] and version >= base
        if spec.startswith("~"):
            base = _parts(spec[1:])
            version = _parts(lock_version)
            return version[0] == base[0] and version[1] == base[1] and version >= base
        for operator in (">=", "<=", ">", "<", "==", "="):
            if spec.startswith(operator):
                base = _parts(spec[len(operator) :])
                version = _parts(lock_version)
                if operator in {">=", "=", "=="}:
                    return version >= base
                if operator == ">":
                    return version > base
                if operator == "<=":
                    return version <= base
                if operator == "<":
                    return version < base
        if spec in {"*", "latest", ""}:
            return True
        return _parts(spec) == _parts(lock_version)
    except (ValueError, TypeError):
        return manifest_version == lock_version


def _lock_drift(root: Path) -> dict:
    from typing import Any, cast

    manifests = _collect_manifests(root, include_lockfiles=True)
    declared: set[tuple[str, str]] = set()
    locked: set[tuple[str, str]] = set()
    declared_versions: dict[tuple[str, str], set[str]] = {}
    locked_versions: dict[tuple[str, str], set[str]] = {}
    manifest_files: list[str] = []
    lock_files: list[str] = []
    for m in manifests:
        for cls in ALL_PARSERS:
            if cls.matches(str(m)):
                try:
                    parser_cls = cast(Any, cls)
                    parser = parser_cls()
                    if cls.name == "pip":
                        deps = cast(Any, parser).parse(str(m), project_root=root)
                    else:
                        deps = cast(Any, parser).parse(str(m))
                except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
                    deps = []
                name_set = {_dependency_key(d.ecosystem, d.name) for d in deps}
                if cls in (PackageLockParser, PoetryLockParser, CargoLockParser):
                    locked.update(name_set)
                    lock_files.append(str(m))
                    for dep in deps:
                        key = _dependency_key(dep.ecosystem, dep.name)
                        locked_versions.setdefault(key, set()).add(
                            str(dep.resolved_version or dep.version)
                        )
                else:
                    declared.update(name_set)
                    manifest_files.append(str(m))
                    for dep in deps:
                        key = _dependency_key(dep.ecosystem, dep.name)
                        declared_versions.setdefault(key, set()).add(str(dep.version))
                break
    missing = sorted(declared - locked)
    extra = sorted(locked - declared)
    version_mismatches: list[dict[str, str]] = []
    for key in sorted(declared & locked):
        ecosystem, name = key
        manifest_versions = declared_versions.get(key, set())
        lockfile_versions = locked_versions.get(key, set())
        if not manifest_versions or not lockfile_versions:
            continue
        compatible = any(
            _lock_versions_compatible(ecosystem, manifest_version, lock_version)
            for manifest_version in manifest_versions
            for lock_version in lockfile_versions
        )
        if compatible:
            continue
        manifest_version = min(manifest_versions)
        lock_version = min(lockfile_versions)
        version_mismatches.append(
            {
                "ecosystem": ecosystem,
                "name": name,
                "manifest_version": manifest_version,
                "lockfile_version": lock_version,
            }
        )
    return {
        "schema_version": "1.0",
        "manifests": manifest_files,
        "lockfiles": lock_files,
        "missing_from_lockfile": [{"ecosystem": e, "name": n} for (e, n) in missing],
        "extra_in_lockfile": [{"ecosystem": e, "name": n} for (e, n) in extra],
        "version_mismatches": version_mismatches,
    }


def _dependency_conflicts(root: Path) -> dict:
    from .conflicts import find_conflicts

    return find_conflicts(root)


@main.command("conflicts")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("-f", "--format", "fmt", default="text", type=click.Choice(["text", "json"]))
@click.option("-o", "--output", "out_file", type=click.Path(), default=None)
def conflicts(path, fmt, out_file):
    """Report dependency declarations repeated across manifests."""
    root = Path(path).resolve()
    result = _dependency_conflicts(root)
    if fmt == "json":
        out = json.dumps(result, indent=2)
    else:
        lines = ["DepDrift - dependency conflicts", "=" * 40]
        lines.append("manifests: " + str(len(result["manifests"])))
        if result["conflicts"]:
            lines.append("Conflicts:")
            for item in result["conflicts"]:
                lines.append(
                    "  - "
                    + item["ecosystem"]
                    + "/"
                    + item["name"]
                    + ": "
                    + ", ".join(item["versions"])
                )
        else:
            lines.append("No repeated dependencies.")
        if result["errors"]:
            lines.append("Errors:")
            for item in result["errors"]:
                lines.append("  - " + item["manifest"] + ": " + item["error"])
        out = "\n".join(lines)
    if out_file:
        _write_text(Path(out_file), out)
        console.print(f"[green]Wrote output to {out_file}[/green]")
    else:
        print(out)
    if result["conflicts"]:
        sys.exit(1)


# Aliases for the conflicts command.
main.add_command(conflicts, name="duplicates")
main.add_command(conflicts, name="inventory")
main.add_command(conflicts, name="deps")


@main.command("lock-check")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("-f", "--format", "fmt", default="text", type=click.Choice(["text", "json"]))
@click.option("-o", "--output", "out_file", type=click.Path(), default=None)
def lock_check(path, fmt, out_file):
    """Check that manifests and lockfiles agree."""
    root = Path(path).resolve()
    result = _lock_drift(root)
    if not result["lockfiles"]:
        console.print("[red]No supported lockfile found.[/red]")
        sys.exit(2)
    if not result["manifests"]:
        console.print("[red]No supported manifest found.[/red]")
        sys.exit(2)
    if fmt == "json":
        out = json.dumps(result, indent=2)
    else:
        lines = ["DepDrift - lockfile check", "=" * 40]
        lines.append("manifests: " + str(len(result["manifests"])))
        lines.append("lockfiles: " + str(len(result["lockfiles"])))
        if result["missing_from_lockfile"]:
            lines.append("Missing from lockfile:")
            for item in result["missing_from_lockfile"]:
                lines.append("  - " + item["ecosystem"] + "/" + item["name"])
        if result["extra_in_lockfile"]:
            lines.append("Extra in lockfile:")
            for item in result["extra_in_lockfile"]:
                lines.append("  - " + item["ecosystem"] + "/" + item["name"])
        if result.get("version_mismatches"):
            lines.append("Version mismatches:")
            for item in result["version_mismatches"]:
                lines.append(
                    "  - "
                    + item["ecosystem"]
                    + "/"
                    + item["name"]
                    + ": manifest "
                    + item["manifest_version"]
                    + ", lockfile "
                    + item["lockfile_version"]
                )
        if (
            not result["missing_from_lockfile"]
            and not result["extra_in_lockfile"]
            and not result.get("version_mismatches")
        ):
            lines.append("No drift detected.")
        out = chr(10).join(lines) + chr(10)
    if out_file:
        _write_text(Path(out_file), out)
        console.print(f"[green]Wrote output to {out_file}[/green]")
    else:
        print(out, end="")
    drift = bool(
        result["missing_from_lockfile"]
        or result["extra_in_lockfile"]
        or result.get("version_mismatches")
    )
    sys.exit(1 if drift else 0)


def _apply_upgrades(root: Path, suggestions, console: Console) -> int:
    """Apply suggested upgrades to manifests. Returns number changed."""
    import json as _json
    import re as _re
    import shutil
    from pathlib import Path as _P

    from packaging.requirements import InvalidRequirement, Requirement

    from .parsers import ALL_PARSERS

    targets = {}
    for eco, name, _, target, _, _ in suggestions:
        targets.setdefault(_dependency_key(eco, name), set()).add(target)
    suggested = {key: next(iter(values)) for key, values in targets.items() if len(values) == 1}
    by_manifest = {}
    requirements_manifests = set()
    for m in _collect_manifests(root):
        try:
            deps = []
            parser_name = None
            for cls in ALL_PARSERS:
                if cls.matches(str(m)):
                    parser = cls()
                    if cls.name == "pip":
                        deps = parser.parse(
                            str(m), project_root=root if root.is_dir() else root.parent
                        )
                    else:
                        deps = parser.parse(str(m))
                    parser_name = cls.name
                    break
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
            console.print(f"[yellow]Cannot parse {m}: {exc}[/yellow]")
            continue
        for dep in deps:
            target = suggested.get(_dependency_key(dep.ecosystem, dep.name))
            if not target:
                continue
            manifest = dep.manifest if parser_name == "pip" else str(m)
            by_manifest.setdefault(manifest, {})[dep.name] = target
            if parser_name == "pip":
                requirements_manifests.add(manifest)

    changed = 0
    for mpath, item_map in by_manifest.items():
        items = list(item_map.items())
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
            except (OSError, UnicodeError, _json.JSONDecodeError) as exc:
                raise click.ClickException(f"cannot update {p}: {exc}") from exc
            changed_file = False
            for name, target in items:
                for group in (
                    "dependencies",
                    "devDependencies",
                    "peerDependencies",
                    "optionalDependencies",
                ):
                    for manifest_name, spec in (data.get(group) or {}).items():
                        package_name = manifest_name
                        is_alias = isinstance(spec, str) and spec.startswith("npm:")
                        if is_alias:
                            alias_package, separator, _ = spec[4:].rpartition("@")
                            package_name = alias_package if separator else spec[4:]
                        if package_name.lower() != name.lower():
                            continue
                        updated_spec = f"npm:{package_name}@{target}" if is_alias else target
                        if spec != updated_spec:
                            data[group][manifest_name] = updated_spec
                            changed_file = True
            if not changed_file:
                continue
            backup = _P(str(p) + ".bak")
            if backup.exists() or backup.is_symlink():
                raise click.ClickException(f"refusing to overwrite existing backup: {backup}")
            try:
                shutil.copy2(p, backup)
            except OSError as exc:
                raise click.ClickException(f"cannot back up {p}: {exc}") from exc
            _write_text(p, _json.dumps(data, indent=2) + "\n")
            changed += 1
        elif (
            p.name.startswith("requirements") and p.name.endswith(".txt")
        ) or mpath in requirements_manifests:
            target_map = {_dependency_key("pypi", name)[1]: target for name, target in items}
            out_lines = []
            changed_file = False
            try:
                requirement_lines = p.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError) as exc:
                raise click.ClickException(f"cannot update {p}: {exc}") from exc
            groups = []
            group = []
            for line in requirement_lines:
                group.append(line)
                if not line.rstrip().endswith("\\"):
                    groups.append(group)
                    group = []
            if group:
                groups.append(group)

            for group in groups:
                parts = [line.strip() for line in group]
                stripped = " ".join(
                    part[:-1].rstrip() if part.endswith("\\") else part for part in parts
                ).strip()
                if not stripped or stripped.startswith(("#", "-")):
                    out_lines.extend(group)
                    continue
                if _re.search(r"\s--hash(?:=|\s+)", stripped):
                    out_lines.extend(group)
                    console.print(
                        f"[yellow]Skipping hashed requirement in {p}; refreshed hashes are required.[/yellow]"
                    )
                    continue
                requirement_text, marker, comment = stripped.partition(" #")
                try:
                    requirement = Requirement(requirement_text)
                except InvalidRequirement:
                    out_lines.extend(group)
                    continue
                target = target_map.get(_dependency_key("pypi", requirement.name)[1])
                if not target or requirement.url:
                    out_lines.extend(group)
                    continue
                extras = f"[{','.join(sorted(requirement.extras))}]" if requirement.extras else ""
                updated = f"{requirement.name}{extras}=={target}"
                if requirement.marker:
                    updated += f"; {requirement.marker}"
                if marker:
                    updated += f" #{comment}"
                first_line = group[0]
                indent = first_line[: len(first_line) - len(first_line.lstrip())]
                out_lines.append(indent + updated)
                changed_file = changed_file or updated != stripped
            if not changed_file:
                continue
            backup = _P(str(p) + ".bak")
            if backup.exists() or backup.is_symlink():
                raise click.ClickException(f"refusing to overwrite existing backup: {backup}")
            try:
                shutil.copy2(p, backup)
            except OSError as exc:
                raise click.ClickException(f"cannot back up {p}: {exc}") from exc
            _write_text(p, "\n".join(out_lines) + "\n")
            changed += 1
        else:
            console.print(f"[yellow]--apply not supported for {p.name}; apply manually.[/yellow]")
    if changed:
        console.print(
            f"[green]Applied upgrades to {changed} manifest(s) (.bak backups created).[/green]"
        )
    return changed


@main.command("fix")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--apply", is_flag=True, help="Apply suggested upgrades (writes manifest).")
@click.option("--no-network", is_flag=True, help="Skip registry lookups (offline mode).")
def fix(path, apply, no_network):
    """Suggest safe upgrades for low-scoring dependencies."""
    import re as _re

    from packaging.version import InvalidVersion, Version

    root = Path(path).resolve()
    cfg = _load_config(root)

    reports = _scan(root, no_network, True, None, cfg)
    suggestions = []
    for r in reports:
        if r.score >= 70 and not r.suspicious and not r.cves:
            continue
        reg = r.registry
        latest = reg.latest_version if reg else None
        if latest and reg.yanked_versions.get(latest) is True:
            latest = None
        fixed_versions = [
            c.fixed_version
            for c in (r.cves or [])
            if isinstance(c.fixed_version, str) and c.fixed_version
        ]
        fixed = None
        if fixed_versions:
            try:
                fixed = str(max(fixed_versions, key=Version))
            except (InvalidVersion, TypeError):
                if len(set(fixed_versions)) == 1:
                    fixed = fixed_versions[0]
        target = fixed
        if target and reg and reg.yanked_versions.get(target) is True:
            target = None
        if target is None and latest:
            current_match = _re.match(
                r"^[~^<>=v ]*(\d+)\.(\d+)\.",
                r.dependency.resolved_version or r.dependency.version,
            )
            target_match = _re.match(r"^v?(\d+)\.(\d+)\.", latest)
            compatible = (
                current_match
                and target_match
                and current_match.group(1) == target_match.group(1)
                and (
                    current_match.group(1) != "0" or current_match.group(2) == target_match.group(2)
                )
            )
            if compatible:
                target = latest
        if not target or target in {r.dependency.version, r.dependency.resolved_version}:
            continue
        if "security" in str(target).lower():
            continue
        suggestions.append(
            (
                r.dependency.ecosystem,
                r.dependency.name,
                r.dependency.version,
                target,
                r.score,
                r.flags,
            )
        )
    if not suggestions:
        console.print("[green]No upgrades suggested.[/green]")
        return
    console.print("[bold]Suggested upgrades:[/bold]")
    for ecosystem, name, ver, target, score, flags in suggestions:
        console.print(
            f"  {ecosystem}/{name}: {ver} -> {target}  (score {score}, {', '.join(flags)})"
        )
    if apply:
        _apply_upgrades(root, suggestions, console)


@main.command("init-hook")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--min-score", type=click.IntRange(0, 100), default=60)
def init_hook(path, min_score):
    """Generate a pre-commit hook that blocks low-scoring deps."""
    root = Path(path).resolve()
    try:
        import subprocess  # nosec

        git_path = subprocess.run(  # nosec
            ["git", "-C", str(root), "rev-parse", "--git-path", "hooks"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        raise click.ClickException(f"cannot locate Git hooks directory: {exc}") from exc
    hook_dir = Path(git_path)
    if not hook_dir.is_absolute():
        hook_dir = root / hook_dir
    try:
        hook_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise click.ClickException(f"cannot create Git hooks directory {hook_dir}: {exc}") from exc
    hook = hook_dir / "pre-commit"
    if hook.exists() or hook.is_symlink():
        raise click.ClickException(f"refusing to overwrite existing hook: {hook}")
    content = f"""#!/bin/sh
# DepDrift pre-commit hook
{sys.executable} -m depdrift scan . --min-score {min_score} >/dev/null 2>&1
if [ $? -ne 0 ]; then
  echo "DepDrift: dependency health below threshold. Run: depdrift scan ."
  exit 1
fi
"""
    _write_text(hook, content)
    try:
        hook.chmod(0o755)
    except OSError as exc:
        raise click.ClickException(
            f"hook was written but could not be made executable: {exc}"
        ) from exc
    console.print(f"[green]Wrote pre-commit hook to {hook}[/green]")


@main.command("cache-clear")
def cache_clear_cmd():
    """Clear the registry cache."""
    n = cache_clear()
    console.print(f"[green]Cleared {n} cached entries.[/green]")


@main.command("lotl")
@click.argument("path", required=False, default=None, type=click.Path(exists=True))
@click.option(
    "--events",
    "events_file",
    type=click.Path(exists=True),
    default=None,
    help="Telemetry export (JSON array, JSON object with 'events', or JSON-lines).",
)
@click.option(
    "--baseline-file",
    "baseline_file",
    type=click.Path(exists=True),
    multiple=True,
    help="Baseline JSON produced by 'depdrift lotl --save-baseline' (repeatable; counts merge).",
)
@click.option(
    "--compare-baseline",
    "compare_baseline",
    type=click.Path(exists=True),
    default=None,
    help="Previous baseline to diff against: reports what appeared or disappeared.",
)
@click.option(
    "--save-baseline",
    "save_baseline",
    type=click.Path(),
    default=None,
    help="Learn a baseline from this input and write it to the given path.",
)
@click.option(
    "--window-days",
    default=30,
    show_default=True,
    type=click.IntRange(1, 3650),
    help="Lookback window used when learning a baseline.",
)
@click.option(
    "--demo",
    is_flag=True,
    help="Run against the built-in offline sample telemetry (no input needed).",
)
@click.option(
    "-f",
    "--format",
    "fmt",
    default="table",
    type=click.Choice(["table", "json", "jsonl", "csv", "sarif", "markdown", "html"]),
    help="Output format (sarif for GitHub code scanning, markdown for PR comments).",
)
@click.option(
    "-o", "--output", "out_file", type=click.Path(), default=None, help="Write output to a file."
)
@click.option(
    "--min-score",
    default=None,
    type=click.IntRange(0, 100),
    help="Exit with code 1 if any finding reaches this score (default: never).",
)
@click.option(
    "--include-unmapped",
    is_flag=True,
    help="Also list events whose binary is not in the LotL catalog (informational).",
)
@click.option(
    "--no-baseline",
    is_flag=True,
    help="Do not load a baseline; report observed context only.",
)
@click.option(
    "--allow",
    "allow_file",
    type=click.Path(exists=True),
    default=None,
    help="Allowlist JSON of known-good context to suppress (see docs/lotl.md).",
)
@click.option(
    "--dedupe",
    is_flag=True,
    help="Collapse repeated identical findings, keeping the most recent.",
)
@click.option(
    "--since",
    default=None,
    help="Only analyze events at or after this ISO-8601 timestamp.",
)
@click.option(
    "--until",
    default=None,
    help="Only analyze events at or before this ISO-8601 timestamp.",
)
@click.option(
    "--host",
    "hosts",
    multiple=True,
    help="Only analyze these hosts (repeatable, comma-separated accepted).",
)
@click.option(
    "--account",
    "accounts",
    multiple=True,
    help="Only analyze these accounts (repeatable, comma-separated accepted).",
)
@click.option(
    "--binary",
    "binaries",
    multiple=True,
    help="Only analyze these binaries (repeatable, comma-separated accepted).",
)
@click.option(
    "--brief",
    is_flag=True,
    help="Tables and summary only: skip the per-finding detail blocks.",
)
@click.option(
    "--fail-on",
    "fail_on",
    default=None,
    type=click.Choice(["high", "medium", "low", "info"]),
    help="Exit with code 1 when a finding at or above this severity is present.",
)
def lotl(
    path,
    events_file,
    baseline_file,
    compare_baseline,
    save_baseline,
    window_days,
    demo,
    fmt,
    out_file,
    min_score,
    include_unmapped,
    no_baseline,
    allow_file,
    dedupe,
    fail_on,
    brief,
    since,
    until,
    hosts,
    accounts,
    binaries,
):
    """Map Living-off-the-Land execution telemetry and flag context that does
    not fit the expected pattern for a host/account.

    Read-only analysis of telemetry you already collect: nothing is executed,
    downloaded or modified, and no secrets are read or printed.

    \b
    Examples:
      depdrift lotl --demo
      depdrift lotl --events sysmon-export.json --baseline-file baseline.json
      depdrift lotl --events events.jsonl -f json -o lotl.json
      depdrift lotl --events events.json --save-baseline baseline.json
      depdrift lotl --events events.jsonl --allow allowlist.json --dedupe
      depdrift lotl --events events.jsonl -f sarif -o lotl.sarif --fail-on high
      depdrift lotl --events events.jsonl --host ws-042 --since 2026-12-01
      depdrift lotl --events events.jsonl --brief
      depdrift lotl --events today.jsonl --compare-baseline last-week.json
    """
    from .lotl import (
        Baseline,
        baseline_drift,
        build_report,
        demo_baseline,
        demo_events,
        filter_events,
        load_allowlist,
        load_events_from_path,
    )
    from .output import (
        lotl_console_report,
        lotl_to_csv,
        lotl_to_html,
        lotl_to_json,
        lotl_to_jsonl,
        lotl_to_markdown,
        lotl_to_sarif,
    )

    def _read_baseline(paths):
        """Load one or more baselines and merge their counts (never fatal)."""
        try:
            loaded = [
                Baseline.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
                for path in paths
            ]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            _status(f"Cannot read baseline: {exc}")
            sys.exit(2)
        merged = loaded[0]
        for extra in loaded[1:]:
            merged.merge(extra)
        return merged

    # Keep stdout clean for machine-readable output: the banner/status goes to
    # stderr unless the user asked for a human-readable table.
    if fmt != "table":
        _print_banner(err=True)
    else:
        _print_banner()

    source = events_file or path
    learned_from_input = False
    if demo:
        if source:
            console.print(
                "[yellow]Ignoring positional path; --demo uses built-in sample telemetry.[/yellow]"
            )
        events = demo_events()
        if no_baseline:
            baseline = Baseline(window_days=window_days)
        elif baseline_file:
            baseline = _read_baseline(baseline_file)
            _status("Using the supplied baseline instead of the built-in demo baseline.")
        else:
            baseline = demo_baseline()
    elif source:
        try:
            events = load_events_from_path(source)
        except (OSError, ValueError) as exc:
            _status(f"Cannot read telemetry: {exc}")
            sys.exit(2)
        if not events:
            _status("No process events found in the input.")
            return
        if no_baseline and not baseline_file:
            baseline = Baseline(window_days=window_days)
        elif baseline_file:
            baseline = _read_baseline(baseline_file)
            if len(baseline_file) > 1:
                _status(f"Merged {len(baseline_file)} baseline files.")
        else:
            # No baseline supplied: learn one from the same input, and say so,
            # otherwise 'rare' would be overstated.
            baseline = Baseline(window_days=window_days).learn(events)
            learned_from_input = True
            _status(
                "No baseline file given; learned a baseline from the same input. "
                "Rarity signals are then meaningless - prefer a separate historical baseline."
            )
    else:
        console.print("[red]Provide --events/<path> or --demo.[/red]")
        sys.exit(2)

    if save_baseline:
        # The baseline may already have been learned from this same input
        # above; learning it twice would double every count in the saved file.
        if not learned_from_input:
            baseline.learn(events, window_days=window_days)
        Path(save_baseline).write_text(json.dumps(baseline.to_dict(), indent=2), encoding="utf-8")
        _status(f"Baseline saved to {save_baseline}")

    drift = None
    if compare_baseline:
        drift = baseline_drift(_read_baseline([compare_baseline]), baseline)
        counts = drift["counts"]
        _status(
            "Baseline drift: "
            f"{counts['appeared']} new, {counts['disappeared']} gone, "
            f"{counts['new_parents']} new parent pairs."
        )

    allowlist = None
    if allow_file:
        try:
            allowlist = load_allowlist(allow_file)
        except (OSError, ValueError) as exc:
            _status(f"Cannot read allowlist: {exc}")
            sys.exit(2)
        _status(f"Loaded {len(allowlist)} allowlist rule(s).")

    # Filters scope the analysis only; the baseline above stays estate-wide so
    # "rare" keeps its meaning.
    def _split(values):
        out = []
        for value in values:
            out.extend(part.strip() for part in value.split(",") if part.strip())
        return out

    hosts = _split(hosts)
    accounts = _split(accounts)
    binaries = _split(binaries)
    unfiltered_total = len(events)
    try:
        events = filter_events(
            events,
            since=since,
            until=until,
            hosts=hosts,
            accounts=accounts,
            binaries=binaries,
        )
    except ValueError as exc:
        _status(f"Cannot apply filter: {exc}")
        sys.exit(2)
    if (since or until or hosts or accounts or binaries) and not events:
        # Keep machine consumers working: emit a valid empty report instead of
        # no output at all.
        _status(f"No events matched the filters (out of {unfiltered_total}).")

    report = build_report(
        events,
        baseline,
        include_unmapped=include_unmapped,
        allowlist=allowlist,
        dedupe=dedupe,
        baseline_drift=drift,
        filters={
            "since": since or "",
            "until": until or "",
            "hosts": hosts,
            "accounts": accounts,
            "binaries": binaries,
        },
    )
    report["events_scanned"] = unfiltered_total

    if fmt == "json":
        payload = lotl_to_json(report)
    elif fmt == "jsonl":
        payload = lotl_to_jsonl(report)
    elif fmt == "csv":
        payload = lotl_to_csv(report)
    elif fmt == "sarif":
        payload = lotl_to_sarif(report)
    elif fmt == "markdown":
        payload = lotl_to_markdown(report)
    elif fmt == "html":
        payload = lotl_to_html(report)
    else:
        payload = None

    if out_file:
        if fmt == "table":
            with open(out_file, "w", encoding="utf-8") as fh:
                from rich.console import Console

                lotl_console_report(
                    report,
                    console=Console(file=fh, force_terminal=False),
                    brief=brief,
                )
        else:
            Path(out_file).write_text(payload, encoding="utf-8")
        _status(f"Wrote {fmt} report to {out_file}")
    elif fmt == "table":
        lotl_console_report(report, brief=brief)
    else:
        print(payload)

    if min_score is not None:
        worst = max((f["score"] for f in report.get("findings") or []), default=0)
        if worst >= min_score:
            _status(f"{worst}/100 finding meets --min-score {min_score}.")
            sys.exit(1)

    if fail_on:
        order = {"info": 0, "low": 1, "medium": 2, "high": 3}
        threshold = order[fail_on]
        worst = max(
            (order.get(f.get("severity"), 0) for f in report.get("findings") or []),
            default=-1,
        )
        if worst >= threshold:
            _status(f"A finding at or above '{fail_on}' severity is present.")
            sys.exit(1)


@main.command("help")
def help_cmd():
    """List all available commands and their descriptions."""
    console.print("[bold]DepDrift commands[/bold]")
    console.print()
    for name in sorted(main.commands):
        cmd = main.commands[name]
        help_text = (cmd.help or "").strip().splitlines()
        summary = help_text[0] if help_text else ""
        console.print(f"  [cyan]{name}[/cyan]  {summary}")
    console.print()
    console.print("Use [bold]depdrift <command> --help[/bold] for details on a command.")


if __name__ == "__main__":
    main()
