"""Parser for pyproject.toml (PEP 621 and Poetry)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement

from ..models import Dependency
from .base import BaseParser

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore


def _source_for_url(url: str) -> tuple[str, bool]:
    scheme = urlsplit(url).scheme.lower()
    local = scheme in {"file", "git+file"} or not scheme
    if local:
        return "path", True
    return ("git" if scheme.startswith("git+") else "url"), False


class PyProjectParser(BaseParser):
    name = "pyproject"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "pyproject.toml"

    def parse(self, path: str) -> List[Dependency]:
        if tomllib is None:
            raise ValueError("TOML parsing requires tomli on Python versions below 3.11")
        p = Path(path)
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise ValueError(f"cannot parse {p}: {exc}") from exc
        deps: List[Dependency] = []

        # PEP 621
        project = data.get("project") or {}
        for spec in project.get("dependencies") or []:
            try:
                requirement = Requirement(str(spec))
            except InvalidRequirement as exc:
                raise ValueError(f"invalid PEP 508 requirement {spec!r}: {exc}") from exc
            source = None
            local = False
            if requirement.url:
                source, local = _source_for_url(requirement.url)
                ver = "*"
            else:
                ver = str(requirement.specifier) or "*"
            deps.append(
                Dependency(
                    requirement.name,
                    ver,
                    "pypi",
                    str(p),
                    True,
                    "dependencies",
                    local=local,
                    source=source,
                )
            )
        for group_name, items in (project.get("optional-dependencies") or {}).items():
            for spec in items or []:
                try:
                    requirement = Requirement(str(spec))
                except InvalidRequirement as exc:
                    raise ValueError(f"invalid PEP 508 requirement {spec!r}: {exc}") from exc
                source = None
                local = False
                if requirement.url:
                    source, local = _source_for_url(requirement.url)
                    ver = "*"
                else:
                    ver = str(requirement.specifier) or "*"
                deps.append(
                    Dependency(
                        requirement.name,
                        ver,
                        "pypi",
                        str(p),
                        True,
                        f"optional:{group_name}",
                        local=local,
                        source=source,
                    )
                )

        # Poetry
        poetry = (data.get("tool") or {}).get("poetry") or {}
        for section, group in (
            ("dependencies", "dependencies"),
            ("dev-dependencies", "devDependencies"),
        ):
            for name, spec in (poetry.get(section) or {}).items():
                if name.lower() == "python":
                    continue
                ver = (
                    spec
                    if isinstance(spec, str)
                    else (spec.get("version", "*") if isinstance(spec, dict) else "*")
                )
                source = None
                local = False
                if isinstance(spec, dict):
                    if spec.get("path"):
                        source, local = "path", True
                    elif spec.get("git"):
                        source = "git"
                    elif spec.get("url"):
                        source, local = _source_for_url(str(spec["url"]))
                    elif spec.get("source") and str(spec["source"]).casefold() != "pypi":
                        source = "custom-registry"
                deps.append(
                    Dependency(
                        name, str(ver), "pypi", str(p), True, group, local=local, source=source
                    )
                )
        # Poetry group.dependencies
        for gname, gdata in (poetry.get("group") or {}).items():
            for name, spec in ((gdata or {}).get("dependencies") or {}).items():
                ver = (
                    spec
                    if isinstance(spec, str)
                    else (spec.get("version", "*") if isinstance(spec, dict) else "*")
                )
                source = None
                local = False
                if isinstance(spec, dict):
                    if spec.get("path"):
                        source, local = "path", True
                    elif spec.get("git"):
                        source = "git"
                    elif spec.get("url"):
                        source, local = _source_for_url(str(spec["url"]))
                    elif spec.get("source") and str(spec["source"]).casefold() != "pypi":
                        source = "custom-registry"
                deps.append(
                    Dependency(
                        name,
                        str(ver),
                        "pypi",
                        str(p),
                        True,
                        f"poetry:{gname}",
                        local=local,
                        source=source,
                    )
                )

        return deps
