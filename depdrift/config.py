"""Configuration file support (.depdriftrc)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

CONFIG_NAMES = (".depdriftrc", ".depdriftrc.json", "depdrift.json")


def load_config(root: Path) -> Dict[str, Any]:
    base = root if root.is_dir() else root.parent
    for name in CONFIG_NAMES:
        p = base / name
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"Cannot read configuration {p}: {exc}") from exc
            if not isinstance(data, dict):
                raise ValueError(f"Configuration {p} must contain a JSON object")
            return data
    return {}


def get(cfg: Dict[str, Any], key: str, default=None):
    return cfg.get(key, default)
