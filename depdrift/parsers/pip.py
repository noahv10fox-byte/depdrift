"""Parser for requirements.txt (pip)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

from ..models import Dependency
from .base import BaseParser

# Matches: name, name==1.0, name>=1.0, name[extra]==1.0, name @ url, etc.
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)\Z")


class PipParser(BaseParser):
    name = "pip"

    @classmethod
    def matches(cls, path: str) -> bool:
        base = os.path.basename(path).lower()
        return base == "requirements.txt" or base.startswith(("requirements-",)) and base.endswith(".txt")

    def parse(self, path: str) -> List[Dependency]:
        p = Path(path)
        deps: List[Dependency] = []
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith(("#", "-")):
                continue
            # strip inline comments
            if " #" in line:
                line = line.split(" #", 1)[0].strip()
            m = _REQ_RE.match(line)
            if not m:
                continue
            name = m.group(1)
            spec = m.group(2).strip()
            # handle "name @ url"
            if "@" in spec and "://" in spec:
                spec = spec.split("@", 1)[0].strip() or spec
            deps.append(Dependency(
                name=name,
                version=spec or "*",
                ecosystem="pypi",
                manifest=str(p),
                direct=True,
                group="dependencies",
            ))
        return deps
