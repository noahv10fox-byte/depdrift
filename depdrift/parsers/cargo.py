"""Parser for Cargo.toml (Rust)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from ..models import Dependency
from .base import BaseParser

try:
    import tomllib
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore


class CargoParser(BaseParser):
    name = "cargo"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "Cargo.toml"

    def parse(self, path: str) -> List[Dependency]:
        if tomllib is None:
            return []
        p = Path(path)
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return []
        deps: List[Dependency] = []

        def _add(section_name, group, is_dev=False):
            sec = data.get(section_name) or {}
            for name, spec in sec.items():
                if isinstance(spec, str):
                    ver = spec
                elif isinstance(spec, dict):
                    ver = spec.get("version", "*")
                    if spec.get("git") or spec.get("path"):
                        ver = spec.get("version", "git/path")
                else:
                    ver = "*"
                deps.append(Dependency(
                    name=name,
                    version=str(ver),
                    ecosystem="cargo",
                    manifest=str(p),
                    direct=True,
                    group=group,
                ))

        _add("dependencies", "dependencies")
        _add("dev-dependencies", "devDependencies")
        _add("build-dependencies", "buildDependencies")

        # workspace dependencies
        ws = (data.get("workspace") or {}).get("dependencies") or {}
        for name, spec in ws.items():
            ver = spec if isinstance(spec, str) else (spec.get("version", "*") if isinstance(spec, dict) else "*")
            deps.append(Dependency(name, str(ver), "cargo", str(p), True, "workspace"))

        # target-specific
        for tdata in (data.get("target") or {}).values():
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, spec in ((tdata or {}).get(sec) or {}).items():
                    ver = spec if isinstance(spec, str) else (spec.get("version", "*") if isinstance(spec, dict) else "*")
                    deps.append(Dependency(name, str(ver), "cargo", str(p), True, f"target:{sec}"))

        return deps
