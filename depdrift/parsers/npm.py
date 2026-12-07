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
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot parse {p}: {exc}") from exc
        if not isinstance(data, dict):
            raise TypeError(f"cannot parse {p}: expected a JSON object")
        deps: List[Dependency] = []
        for group in (
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ):
            for name, ver in (data.get(group) or {}).items():
                version = str(ver)
                local = version.startswith(("workspace:", "file:", "link:"))
                source = "path" if local else None
                if version.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")):
                    source = "git"
                elif version.startswith(("http://", "https://")):
                    source = "url"
                if version.startswith("npm:"):
                    if version[4:].startswith("@"):
                        scope, _, package = version[4:].partition("/")
                        name = f"{scope}/{package.split('@', 1)[0]}"
                    else:
                        name = version[4:].split("@", 1)[0]
                deps.append(
                    Dependency(
                        name=name,
                        version=version,
                        ecosystem="npm",
                        manifest=str(p),
                        direct=True,
                        group=group,
                        local=local,
                        source=source,
                    )
                )
        return deps
