"""Parser for package.json (npm)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List

from ..models import Dependency
from .base import BaseParser


class NpmParser(BaseParser):
    name = "npm"

    @classmethod
    def matches(cls, path: str) -> bool:
        return os.path.basename(path) == "package.json"

    def parse(self, path: str) -> List[Dependency]:
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        deps: List[Dependency] = []
        for group in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for name, ver in (data.get(group) or {}).items():
                deps.append(Dependency(
                    name=name,
                    version=str(ver),
                    ecosystem="npm",
                    manifest=str(p),
                    direct=True,
                    group=group,
                ))
        return deps
