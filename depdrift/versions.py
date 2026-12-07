"""Version extraction for operations that require an exact dependency version."""

from __future__ import annotations

import re

from .models import Dependency

_SEMVER = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def known_package_version(dep: Dependency) -> str | None:
    if dep.local or dep.source:
        return None
    if dep.resolved_version:
        resolved = dep.resolved_version.strip()
        if dep.ecosystem in {"npm", "cargo", "go"}:
            return resolved if _SEMVER.fullmatch(resolved) else None
        if dep.ecosystem == "pypi":
            from packaging.version import InvalidVersion, Version

            try:
                Version(resolved)
            except InvalidVersion:
                return None
            return resolved

    version = dep.version.strip()
    if dep.ecosystem == "npm":
        if _SEMVER.fullmatch(version):
            return version
    elif dep.ecosystem == "pypi":
        from packaging.requirements import InvalidRequirement, Requirement
        from packaging.version import InvalidVersion, Version

        try:
            requirement = Requirement(dep.name + version)
            specifiers = list(requirement.specifier)
            if (
                len(specifiers) != 1
                or specifiers[0].operator != "=="
                or "*" in specifiers[0].version
            ):
                return None
            Version(specifiers[0].version)
        except (InvalidRequirement, InvalidVersion):
            return None
        return specifiers[0].version
    elif dep.ecosystem == "cargo":
        match = re.fullmatch(
            r"=\s*(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)", version
        )
        if match:
            return match.group(1)
    return None
