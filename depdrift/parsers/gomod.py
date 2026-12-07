"""Parser for go.mod."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

from ..models import Dependency
from .base import BaseParser

_REQ = re.compile(r"^\s*([^\s]+)\s+(v[^\s]+)")


class GoModParser(BaseParser):
    name = "go"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "go.mod"

    def parse(self, path: str) -> List[Dependency]:
        p = Path(path)
        deps: List[Dependency] = []
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"cannot read {p}: {exc}") from exc
        in_require = False
        in_replace = False
        replacements = {}
        for raw in lines:
            line = raw.strip()
            if line.startswith("replace ("):
                in_replace = True
                continue
            if in_replace and line == ")":
                in_replace = False
                continue
            if line.startswith("replace ") and not line.startswith("replace ("):
                replacement = line[len("replace ") :].split("//", 1)[0].strip()
                _record_replacement(replacement, replacements)
                continue
            if in_replace:
                if not line or line.startswith("//"):
                    continue
                _record_replacement(line.split("//", 1)[0].strip(), replacements)
                continue
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if line.startswith("require ") and not line.startswith("require ("):
                line = line[len("require ") :].strip()
                indirect = line.endswith("// indirect")
                line = line.split("//", 1)[0].strip()
                m = _REQ.match(line)
                if m:
                    deps.append(
                        Dependency(
                            m.group(1),
                            m.group(2),
                            "go",
                            str(p),
                            not indirect,
                            "dependencies",
                            transitive=indirect,
                        )
                    )
                continue
            if in_require:
                if not line or line.startswith("//"):
                    continue
                indirect = line.endswith("// indirect")
                line = line.split("//", 1)[0].strip()
                m = _REQ.match(line)
                if m:
                    deps.append(
                        Dependency(
                            m.group(1),
                            m.group(2),
                            "go",
                            str(p),
                            not indirect,
                            "dependencies",
                            transitive=indirect,
                        )
                    )
        for dep in deps:
            replacement_source = replacements.get((dep.name, dep.version))
            if replacement_source is None:
                replacement_source = replacements.get((dep.name, None))
            if replacement_source:
                dep.source = replacement_source
                dep.local = replacement_source == "path"
        return deps


def _record_replacement(line: str, replacements: dict[tuple[str, str | None], str]) -> None:
    parts = line.split("=>", 1)
    if len(parts) != 2:
        return
    old_module = parts[0].split()
    new_module = parts[1].split()
    if not old_module or not new_module:
        return
    old_version = old_module[1] if len(old_module) > 1 else None
    new_path = new_module[0]
    if (
        new_path.startswith(("./", "../", "/", ".\\", "..\\"))
        or Path(new_path).is_absolute()
        or re.match(r"^[A-Za-z]:[\\/]", new_path)
    ):
        replacements[(old_module[0], old_version)] = "path"
    else:
        replacements[(old_module[0], old_version)] = "replacement"
