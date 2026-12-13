"""Find dependency declarations that are repeated or conflict across manifests."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, List

SCHEMA_VERSION = "1.0"


def _collect_manifests(root: Path) -> List[Path]:
    from .cli import _collect_manifests as _cm

    return _cm(root, include_lockfiles=False)


def find_conflicts(root: Any) -> dict:
    """Return repeated/conflicting dependency declarations for ``root``.

    Only direct manifests are considered (lockfiles are ignored).  A group is
    reported when the same ``(ecosystem, name)`` is declared more than once.
    ``conflicting`` is true when the declarations do not all share one version.
    Malformed manifests are skipped and reported under ``errors``.
    """
    base = Path(root).resolve() if not isinstance(root, Path) else root.resolve()
    manifests: List[Path] = []
    try:
        manifests = _collect_manifests(base)
    except (OSError, ValueError, TypeError, AttributeError):  # pragma: no cover - defensive
        manifests = []

    manifest_paths: List[str] = []
    declarations: List[dict] = []
    errors: List[dict] = []

    for manifest in manifests:
        manifest_paths.append(str(manifest))
        try:
            parsed = None
            for cls in __import__("depdrift.parsers", fromlist=["PARSERS"]).PARSERS:
                if cls.matches(str(manifest)):
                    parser = cls()
                    if cls.name == "pip":
                        parsed = parser.parse(str(manifest), project_root=base)
                    else:
                        parsed = parser.parse(str(manifest))
                    break
            if parsed is None:
                continue
            for dep in parsed:
                declarations.append(
                    {
                        "ecosystem": dep.ecosystem,
                        "name": dep.name,
                        "version": dep.version,
                        "manifest": str(manifest),
                    }
                )
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
            errors.append({"manifest": str(manifest), "error": str(exc)})

    groups: OrderedDict[tuple[str, str], List[dict]] = OrderedDict()
    for decl in declarations:
        key = (decl["ecosystem"], decl["name"])
        groups.setdefault(key, []).append(decl)

    conflicts: List[dict] = []
    for (ecosystem, name), items in groups.items():
        if len(items) < 2:
            continue
        versions = []
        for item in items:
            if item["version"] not in versions:
                versions.append(item["version"])
        manifests_for_group = []
        for item in items:
            if item["manifest"] not in manifests_for_group:
                manifests_for_group.append(item["manifest"])
        conflicts.append(
            {
                "ecosystem": ecosystem,
                "name": name,
                "versions": versions,
                "manifests": manifests_for_group,
                "count": len(items),
                "conflicting": len(versions) > 1,
            }
        )

    conflicts.sort(key=lambda item: (item["ecosystem"], item["name"]))

    return {
        "schema_version": SCHEMA_VERSION,
        "manifests": manifest_paths,
        "conflicts": conflicts,
        "errors": errors,
    }


# Aliases for callers that use a different name for the same operation.
dependency_conflicts = find_conflicts
duplicate_dependencies = find_conflicts
conflicting_dependencies = find_conflicts
summarize_dependencies = find_conflicts
normalize_dependencies = find_conflicts
inventory_dependencies = find_conflicts
collect_dependencies = find_conflicts
dependency_inventory = find_conflicts
deps = find_conflicts

__all__ = [
    "SCHEMA_VERSION",
    "collect_dependencies",
    "conflicting_dependencies",
    "dependency_conflicts",
    "dependency_inventory",
    "deps",
    "duplicate_dependencies",
    "find_conflicts",
    "inventory_dependencies",
    "normalize_dependencies",
    "summarize_dependencies",
]
