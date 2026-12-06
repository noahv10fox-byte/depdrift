"""Parsers for lockfiles (resolved dependency trees)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List

try:
    import tomllib
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore

from ..models import Dependency
from .base import BaseParser


class PackageLockParser(BaseParser):
    name = "package-lock"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "package-lock.json"

    def parse(self, path: str) -> List[Dependency]:
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        deps: List[Dependency] = []
        required_by: dict = {}
        # lockfileVersion 2/3: packages map
        packages = data.get("packages") or {}
        for pkg_path, meta in packages.items():
            if not pkg_path or pkg_path == "":
                continue
            # node_modules/foo or node_modules/foo/node_modules/bar
            name = pkg_path.split("node_modules/")[-1]
            if not name:
                continue
            version = meta.get("version", "*")
            # mark top-level (direct) vs nested (transitive)
            is_direct = pkg_path.count("node_modules/") == 1
            parent = None
            if not is_direct:
                parent = pkg_path.rsplit("/node_modules/", 1)[0].split("node_modules/")[-1]
                if parent:
                    required_by.setdefault(name, [])
                    if parent not in required_by[name]:
                        required_by[name].append(parent)
            deps.append(Dependency(
                name=name,
                version=version,
                ecosystem="npm",
                manifest=str(p),
                direct=is_direct,
                group="devDependencies" if meta.get("dev") else "dependencies",
                resolved_version=version,
                transitive=not is_direct,
                required_by=[parent] if parent else [],
            ))
        # fallback lockfileVersion 1: dependencies tree
        if not packages:
            def walk(tree, parent=None):
                for name, meta in (tree or {}).items():
                    ver = meta.get("version", "*")
                    rb = [parent] if parent else []
                    if parent:
                        required_by.setdefault(name, [])
                        if parent not in required_by[name]:
                            required_by[name].append(parent)
                    deps.append(Dependency(name, ver, "npm", str(p), parent is None, "dependencies", ver, parent is not None, rb))
                    walk(meta.get("dependencies") or {}, name)
            walk(data.get("dependencies") or {}, None)
        # de-dupe by name keeping first (prefer direct) but merge required_by
        seen = {}
        for d in deps:
            if d.name in seen:
                for pr in d.required_by:
                    if pr not in seen[d.name].required_by:
                        seen[d.name].required_by.append(pr)
                if d.direct and not seen[d.name].direct:
                    keep = seen[d.name].required_by
                    seen[d.name] = d
                    seen[d.name].required_by = keep
                continue
            seen[d.name] = d
        final = []
        seen2 = set()
        for d in deps:
            if d.name in seen2:
                continue
            seen2.add(d.name)
            final.append(seen[d.name])
        return final


class PoetryLockParser(BaseParser):
    name = "poetry-lock"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "poetry.lock"

    def parse(self, path: str) -> List[Dependency]:
        if tomllib is None:
            return []
        try:
            import tomllib as _t
        except ImportError:
            try:
                import tomli as _t  # type: ignore
            except ImportError:
                _t = None
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            return []
        if _t is None:
            return []
        try:
            data = _t.loads(text)
        except Exception:  # noqa: BLE001
            return []
        deps: List[Dependency] = []
        for pkg in data.get("package", []) or []:
            name = pkg.get("name")
            if not name:
                continue
            ver = pkg.get("version", "*")
            req = list((pkg.get("dependencies") or {}).keys())
            deps.append(Dependency(
                name=name,
                version=ver,
                ecosystem="pypi",
                manifest=str(p),
                direct=False,
                group="dependencies",
                resolved_version=ver,
                transitive=True,
                required_by=req,
            ))
        return deps


class CargoLockParser(BaseParser):
    name = "cargo-lock"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "Cargo.lock"

    def parse(self, path: str) -> List[Dependency]:
        try:
            import tomllib as _t
        except ImportError:
            try:
                import tomli as _t  # type: ignore
            except ImportError:
                _t = None
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            return []
        if _t is None:
            return []
        try:
            data = _t.loads(text)
        except Exception:  # noqa: BLE001
            return []
        deps: List[Dependency] = []
        for pkg in data.get("package", []) or []:
            name = pkg.get("name")
            if not name:
                continue
            ver = pkg.get("version", "*")
            deps.append(Dependency(
                name=name,
                version=ver,
                ecosystem="cargo",
                manifest=str(p),
                direct=False,
                group="dependencies",
                resolved_version=ver,
                transitive=True,
            ))
        return deps


class GoSumParser(BaseParser):
    name = "go-sum"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "go.sum"

    def parse(self, path: str) -> List[Dependency]:
        p = Path(path)
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        deps: List[Dependency] = []
        seen = set()
        for raw in lines:
            parts = raw.split()
            if len(parts) < 2:
                continue
            mod = parts[0]
            ver = parts[1].split("/")[0]
            if mod in seen:
                continue
            seen.add(mod)
            deps.append(Dependency(
                name=mod,
                version=ver,
                ecosystem="go",
                manifest=str(p),
                direct=False,
                group="dependencies",
                resolved_version=ver,
                transitive=True,
            ))
        return deps


LOCKFILE_PARSERS = [PackageLockParser, PoetryLockParser, CargoLockParser, GoSumParser]
