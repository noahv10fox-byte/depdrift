"""Configuration file support (.depdriftrc)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

CONFIG_NAMES = (".depdriftrc", ".depdriftrc.json", "depdrift.json")


def load_config(root: Path) -> Dict[str, Any]:
    for name in CONFIG_NAMES:
        p = root / name if root.is_dir() else root.parent / name
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return {}
    # walk up
    cur = root if root.is_dir() else root.parent
    for _ in range(5):
        for name in CONFIG_NAMES:
            p = cur / name
            if p.exists():
                try:
                    return json.loads(p.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    return {}
        if cur.parent == cur:
            break
        cur = cur.parent
    return {}


def get(cfg: Dict[str, Any], key: str, default=None):
    return cfg.get(key, default)
