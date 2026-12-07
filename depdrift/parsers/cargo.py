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
            raise ValueError("TOML parsing requires tomli on Python versions below 3.11")
        p = Path(path)
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise ValueError(f"cannot parse {p}: {exc}") from exc
        deps: List[Dependency] = []

        def dependency_source(spec):
            if not isinstance(spec, dict):
                return None, False
            if spec.get("path"):
                return "path", True
            if spec.get("git"):
                return "git", False
            registry = spec.get("registry")
            if registry and registry not in {"crates-io", "crates_io"}:
                return "custom-registry", False
            return None, False

        def _add(section_name, group, is_dev=False):
            sec = data.get(section_name) or {}
            for name, spec in sec.items():
                if isinstance(spec, str):
                    ver = spec
                elif isinstance(spec, dict):
                    ver = spec.get("version", "*")
                else:
                    ver = "*"
                source, local = dependency_source(spec)
                deps.append(
                    Dependency(
                        name=name,
                        version=str(ver),
                        ecosystem="cargo",
                        manifest=str(p),
                        direct=True,
                        group=group,
                        local=local,
                        source=source,
                    )
                )

        _add("dependencies", "dependencies")
        _add("dev-dependencies", "devDependencies")
        _add("build-dependencies", "buildDependencies")

        # workspace dependencies
        ws = (data.get("workspace") or {}).get("dependencies") or {}
        for name, spec in ws.items():
            ver = (
                spec
                if isinstance(spec, str)
                else (spec.get("version", "*") if isinstance(spec, dict) else "*")
            )
            source, local = dependency_source(spec)
            deps.append(
                Dependency(
                    name, str(ver), "cargo", str(p), True, "workspace", local=local, source=source
                )
            )

        # target-specific
        for tdata in (data.get("target") or {}).values():
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, spec in ((tdata or {}).get(sec) or {}).items():
                    ver = (
                        spec
                        if isinstance(spec, str)
                        else (spec.get("version", "*") if isinstance(spec, dict) else "*")
                    )
                    source, local = dependency_source(spec)
                    deps.append(
                        Dependency(
                            name,
                            str(ver),
                            "cargo",
                            str(p),
                            True,
                            f"target:{sec}",
                            local=local,
                            source=source,
                        )
                    )

        return deps
