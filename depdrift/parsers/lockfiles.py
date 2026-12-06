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
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot parse {p}: {exc}") from exc
        if not isinstance(data, dict):
            raise TypeError(f"cannot parse {p}: expected a JSON object")
        deps: List[Dependency] = []
        # lockfileVersion 2/3: packages map
        packages = data.get("packages") or {}
        root_meta = packages.get("", {})
        direct_names = set()
        for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            direct_names.update((root_meta.get(group) or {}).keys())
        for pkg_path, meta in packages.items():
            if not pkg_path or pkg_path == "":
                continue
            # node_modules/foo or node_modules/foo/node_modules/bar
            path_name = pkg_path.split("node_modules/")[-1]
            if not path_name:
                continue
            name = meta.get("name") or path_name
            version = meta.get("version", "*")
            is_direct = name in direct_names or path_name in direct_names
            parent = None
            if not is_direct:
                parent = pkg_path.rsplit("/node_modules/", 1)[0].split("node_modules/")[-1]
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
                    deps.append(Dependency(name, ver, "npm", str(p), parent is None, "dependencies", ver, parent is not None, rb))
                    walk(meta.get("dependencies") or {}, name)
            walk(data.get("dependencies") or {}, None)
        # Keep distinct installed versions while merging provenance for duplicates.
        seen = {}
        for d in deps:
            key = (d.name, d.resolved_version or d.version)
            if key in seen:
                existing = seen[key]
                existing.direct = existing.direct or d.direct
                existing.transitive = not existing.direct
                for pr in d.required_by:
                    if pr not in existing.required_by:
                        existing.required_by.append(pr)
                continue
            seen[key] = d
        return list(seen.values())


class PoetryLockParser(BaseParser):
    name = "poetry-lock"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "poetry.lock"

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
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"cannot read {p}: {exc}") from exc
        if _t is None:
            raise ValueError("TOML parsing requires tomli on Python versions below 3.11")
        try:
            data = _t.loads(text)
        except ValueError as exc:
            raise ValueError(f"cannot parse {p}: {exc}") from exc
        deps: List[Dependency] = []
        for pkg in data.get("package", []) or []:
            name = pkg.get("name")
            if not name:
                continue
            ver = pkg.get("version", "*")
            deps.append(Dependency(
                name=name,
                version=ver,
                ecosystem="pypi",
                manifest=str(p),
                direct=False,
                group="dependencies",
                resolved_version=ver,
                transitive=True,
            ))
        by_name = {}
        for dep in deps:
            by_name.setdefault(dep.name, []).append(dep)
        for pkg in data.get("package", []) or []:
            parent = pkg.get("name")
            for child in (pkg.get("dependencies") or {}):
                for dep in by_name.get(child, []):
                    if parent not in dep.required_by:
                        dep.required_by.append(parent)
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
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"cannot read {p}: {exc}") from exc
        if _t is None:
            raise ValueError("TOML parsing requires tomli on Python versions below 3.11")
        try:
            data = _t.loads(text)
        except ValueError as exc:
            raise ValueError(f"cannot parse {p}: {exc}") from exc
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
    """Expose checksum entries for callers; go.sum is not a resolved dependency graph."""

    name = "go-sum"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "go.sum"

    def parse(self, path: str) -> List[Dependency]:
        p = Path(path)
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"cannot read {p}: {exc}") from exc
        deps: List[Dependency] = []
        seen = set()
        for raw in lines:
            parts = raw.split()
            if len(parts) < 2:
                continue
            mod = parts[0]
            ver = parts[1].split("/")[0]
            key = (mod, ver)
            if key in seen:
                continue
            seen.add(key)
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


LOCKFILE_PARSERS = [PackageLockParser, PoetryLockParser, CargoLockParser]
