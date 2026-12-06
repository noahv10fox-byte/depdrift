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
        except OSError:
            return []
        in_require = False
        for raw in lines:
            line = raw.strip()
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if line.startswith("require ") and not line.startswith("require ("):
                line = line[len("require "):].strip()
                m = _REQ.match(line)
                if m:
                    deps.append(Dependency(m.group(1), m.group(2), "go", str(p), True, "dependencies"))
                continue
            if in_require:
                if not line or line.startswith("//"):
                    continue
                m = _REQ.match(line)
                if m:
                    deps.append(Dependency(m.group(1), m.group(2), "go", str(p), True, "dependencies"))
        return deps
