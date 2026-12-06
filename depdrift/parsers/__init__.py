"""Manifest parsers."""

from .base import BaseParser
from .cargo import CargoParser
from .gomod import GoModParser
from .lockfiles import CargoLockParser, GoSumParser, PackageLockParser, PoetryLockParser
from .npm import NpmParser
from .pip import PipParser
from .pyproject import PyProjectParser

PARSERS = [NpmParser, PipParser, PyProjectParser, GoModParser, CargoParser]
LOCKFILE_PARSERS = [PackageLockParser, PoetryLockParser, CargoLockParser, GoSumParser]
ALL_PARSERS = PARSERS + LOCKFILE_PARSERS


def detect_parsers(path: str):
    found = []
    for cls in ALL_PARSERS:
        if cls.matches(path):
            found.append(cls())
    return found


__all__ = [
    "ALL_PARSERS",
    "LOCKFILE_PARSERS",
    "PARSERS",
    "BaseParser",
    "CargoLockParser",
    "CargoParser",
    "GoModParser",
    "GoSumParser",
    "NpmParser",
    "PackageLockParser",
    "PipParser",
    "PoetryLockParser",
    "PyProjectParser",
    "detect_parsers",
]
