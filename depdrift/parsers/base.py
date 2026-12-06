"""Base manifest parser."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from ..models import Dependency


class BaseParser(ABC):
    name: str = ""

    @classmethod
    @abstractmethod
    def matches(cls, path: str) -> bool:
        ...

    @abstractmethod
    def parse(self, path: str) -> List[Dependency]:
        ...
