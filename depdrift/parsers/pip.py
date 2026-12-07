"""Parser for requirements.txt (pip)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement

from ..models import Dependency
from .base import BaseParser


class PipParser(BaseParser):
    name = "pip"

    @classmethod
    def matches(cls, path: str) -> bool:
        base = os.path.basename(path).lower()
        return (
            base == "requirements.txt"
            or base.startswith(("requirements-",))
            and base.endswith(".txt")
        )

    def parse(self, path: str, project_root: Path | None = None) -> List[Dependency]:
        seen = set()
        include_root = (project_root or Path(path).resolve().parent).resolve()

        def parse_file(p: Path, inherited_custom_source: bool = False) -> List[Dependency]:
            try:
                p = p.resolve()
            except (OSError, RuntimeError) as exc:
                raise ValueError(f"cannot resolve requirements include {p}: {exc}") from exc
            if not p.is_relative_to(include_root):
                raise ValueError(f"requirements include escapes project root {include_root}: {p}")
            if p in seen:
                return []
            seen.add(p)
            try:
                lines = p.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError) as exc:
                raise ValueError(f"cannot read {p}: {exc}") from exc
            logical_lines = []
            continued = ""
            start_line = 1
            for line_number, raw in enumerate(lines, 1):
                part = raw.strip()
                if not continued:
                    start_line = line_number
                if part.endswith("\\"):
                    continued += part[:-1].rstrip() + " "
                    continue
                logical_lines.append((start_line, continued + part))
                continued = ""
            if continued:
                logical_lines.append((start_line, continued.rstrip()))

            custom_source = inherited_custom_source or _uses_custom_index(
                [raw for _, raw in logical_lines]
            )
            deps: List[Dependency] = []
            for line_number, raw in logical_lines:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if " #" in line:
                    line = line.split(" #", 1)[0].strip()
                include = re.match(r"^(?:-r|--requirement)(?:\s+|=)(.+)$", line)
                if (
                    include is None
                    and line.startswith("-r")
                    and len(line) > 2
                    and line[2] not in " =\t"
                ):
                    include_path = line[2:]
                else:
                    include_path = include.group(1).strip().strip("\"'") if include else None
                if include_path:
                    if urlsplit(include_path).scheme:
                        raise ValueError(
                            f"remote requirements include is not supported in {p}:{line_number}"
                        )
                    deps.extend(parse_file(p.parent / include_path, custom_source))
                    continue
                if line.startswith("-"):
                    if line.startswith(("-e", "--editable")):
                        raise ValueError(
                            f"editable requirements are not supported in {p}:{line_number}"
                        )
                    continue
                line = re.split(r"\s+--hash(?:=|\s+)", line, maxsplit=1)[0].strip()
                try:
                    requirement = Requirement(line)
                except InvalidRequirement as exc:
                    raise ValueError(f"invalid requirement in {p}:{line_number}: {exc}") from exc
                local = False
                source = None
                if requirement.url:
                    scheme = urlsplit(requirement.url).scheme.lower()
                    local = scheme in {"file", "git+file"} or not scheme
                    source = "path" if local else ("git" if scheme.startswith("git+") else "url")
                    version = "*"
                else:
                    version = str(requirement.specifier) or "*"
                deps.append(
                    Dependency(
                        name=requirement.name,
                        version=version,
                        ecosystem="pypi",
                        manifest=str(p),
                        direct=True,
                        group="dependencies",
                        local=local,
                        source=source
                        or ("custom-registry" if custom_source and not local else None),
                    )
                )
            return deps

        return parse_file(Path(path))


def _uses_custom_index(lines: List[str]) -> bool:
    for raw in lines:
        line = raw.strip()
        if line.startswith(("--no-index", "--find-links", "-f ")):
            return True
        match = re.match(
            r"^(?:--index-url|--extra-index-url|-i)(?:=|\s+)(\S+)",
            line,
        )
        if not match:
            continue
        host = urlsplit(match.group(1)).hostname
        if host not in {"pypi.org", "pypi.python.org"}:
            return True
    return False
