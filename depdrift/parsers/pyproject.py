"""Parser for pyproject.toml (PEP 621 and Poetry)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

from ..models import Dependency
from .base import BaseParser

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _name_from_pep508(spec: str) -> tuple[str, str]:
    # "requests>=2.31" -> ("requests", ">=2.31")
    m = _REQ_NAME_RE.match(spec)
    if not m:
        return spec.strip(), "*"
    name = m.group(1)
    rest = spec[m.end():].strip()
    # strip extras/env markers
    if rest.startswith("["):
        idx = rest.find("]")
        if idx != -1:
            rest = rest[idx + 1 :].strip()
    if ";" in rest:
        rest = rest.split(";", 1)[0].strip()
    return name, rest or "*"


class PyProjectParser(BaseParser):
    name = "pyproject"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "pyproject.toml"

    def parse(self, path: str) -> List[Dependency]:
        if tomllib is None:
            return []
        p = Path(path)
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return []
        deps: List[Dependency] = []

        # PEP 621
        project = data.get("project") or {}
        for spec in project.get("dependencies") or []:
            name, ver = _name_from_pep508(str(spec))
            deps.append(Dependency(name, ver, "pypi", str(p), True, "dependencies"))
        for group_name, items in (project.get("optional-dependencies") or {}).items():
            for spec in items or []:
                name, ver = _name_from_pep508(str(spec))
                deps.append(Dependency(name, ver, "pypi", str(p), True, f"optional:{group_name}"))

        # Poetry
        poetry = (data.get("tool") or {}).get("poetry") or {}
        for section, group in (("dependencies", "dependencies"), ("dev-dependencies", "devDependencies")):
            for name, spec in (poetry.get(section) or {}).items():
                if name.lower() == "python":
                    continue
                ver = spec if isinstance(spec, str) else (spec.get("version", "*") if isinstance(spec, dict) else "*")
                deps.append(Dependency(name, str(ver), "pypi", str(p), True, group))
        # Poetry group.dependencies
        for gname, gdata in (poetry.get("group") or {}).items():
            for name, spec in ((gdata or {}).get("dependencies") or {}).items():
                ver = spec if isinstance(spec, str) else (spec.get("version", "*") if isinstance(spec, dict) else "*")
                deps.append(Dependency(name, str(ver), "pypi", str(p), True, f"poetry:{gname}"))

        return deps
