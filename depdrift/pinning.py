"""Find dependency declarations that are not pinned to an exact version."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List

from packaging.version import InvalidVersion, Version

SCHEMA_VERSION = "1.0"

_EXACT_SEMVER = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_EXACT_GO = re.compile(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")
_BARE_PYPI = re.compile(r"\d+\.\d+\.\d+(?:[-+._]?[0-9A-Za-z]+)*")


def _valid_pypi_version(value: str) -> bool:
    try:
        Version(value)
    except InvalidVersion:
        return False
    return True


def _exact_npm(spec: str) -> bool:
    candidate = spec[1:].strip() if spec.startswith("=") else spec
    return bool(_EXACT_SEMVER.fullmatch(candidate))


def _exact_pypi(spec: str) -> bool:
    if spec.startswith("==="):
        value = spec[3:].strip()
        return bool(value) and not any(ch in value for ch in "* ,")
    if spec.startswith("=="):
        if "," in spec:
            return False
        value = spec[2:].strip()
        if not value or "*" in value or any(ch in value for ch in "<>!~=^"):
            return False
        return _valid_pypi_version(value)
    # Poetry and other manifests write a bare three-part version for an exact pin.
    if not _BARE_PYPI.fullmatch(spec):
        return False
    return _valid_pypi_version(spec)


def _exact_cargo(spec: str) -> bool:
    if not spec.startswith("=") or spec.startswith("=="):
        return False
    return bool(_EXACT_SEMVER.fullmatch(spec[1:].strip()))


def _exact_go(spec: str) -> bool:
    return bool(_EXACT_GO.fullmatch(spec))


def is_exact_pin(ecosystem: str, version: Any) -> bool:
    """Return True when a declared version names one exact release.

    ``ecosystem`` is ``npm``, ``pypi``, ``cargo`` or ``go``. Empty versions,
    ranges (``^``, ``~``, ``>=``, ``*``, ``latest``), URLs and git references
    are not exact pins. Cargo treats a bare version as a caret range, so only
    an ``=`` prefix is exact there. For PyPI, ``==`` (or ``===``) without a
    wildcard and a bare three-part version (as used by Poetry) count as pins.
    """
    spec = str(version or "").strip()
    if not spec:
        return False
    if ecosystem == "npm":
        return _exact_npm(spec)
    if ecosystem == "pypi":
        return _exact_pypi(spec)
    if ecosystem == "cargo":
        return _exact_cargo(spec)
    if ecosystem == "go":
        return _exact_go(spec)
    return False


def find_unpinned(root: Any) -> dict:
    """Return dependency declarations that are not exact pins for ``root``.

    Only direct manifests are inspected (lockfiles are ignored). Each entry
    under ``unpinned`` has ``ecosystem``, ``name``, ``version`` and
    ``manifest``. ``total`` counts the checked registry declarations. Local
    path dependencies and non-registry sources (git, URL, custom) are skipped.
    Malformed manifests are skipped and reported under ``errors``.
    """
    from .cli import _collect_manifests as _cm
    from .parsers import PARSERS

    base = Path(root).resolve() if not isinstance(root, Path) else root.resolve()
    try:
        manifests: List[Path] = _cm(base, include_lockfiles=False)
    except (OSError, ValueError, TypeError, AttributeError):  # pragma: no cover - defensive
        manifests = []

    manifest_paths: List[str] = []
    unpinned: List[dict] = []
    errors: List[dict] = []
    total = 0

    for manifest in manifests:
        manifest_paths.append(str(manifest))
        try:
            parsed = None
            for cls in PARSERS:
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
                if dep.local or dep.source:
                    continue
                total += 1
                if is_exact_pin(dep.ecosystem, dep.version):
                    continue
                unpinned.append(
                    {
                        "ecosystem": dep.ecosystem,
                        "name": dep.name,
                        "version": dep.version,
                        "manifest": str(manifest),
                    }
                )
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
            errors.append({"manifest": str(manifest), "error": str(exc)})

    unpinned.sort(
        key=lambda item: (item["ecosystem"], item["name"], item["manifest"], item["version"])
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "manifests": manifest_paths,
        "total": total,
        "unpinned": unpinned,
        "errors": errors,
    }


# Aliases for callers that use a different name for the same operation.
unpinned_dependencies = find_unpinned
floating_dependencies = find_unpinned
find_unpinned_dependencies = find_unpinned
find_floating_dependencies = find_unpinned
check_pinning = find_unpinned
pinning_report = find_unpinned

__all__ = [
    "SCHEMA_VERSION",
    "check_pinning",
    "find_floating_dependencies",
    "find_unpinned",
    "find_unpinned_dependencies",
    "floating_dependencies",
    "is_exact_pin",
    "pinning_report",
    "unpinned_dependencies",
]
