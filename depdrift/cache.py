"""Simple on-disk TTL cache for registry lookups."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Optional

CACHE_DIR = Path.home() / ".cache" / "depdrift"
DEFAULT_TTL = 3600  # 1 hour


def _key(ecosystem: str, name: str) -> str:
    safe_eco = "".join(c for c in ecosystem if c.isalnum() or c in ("-", "_"))
    digest = hashlib.sha256(f"{ecosystem}\0{name}".encode()).hexdigest()
    return f"{safe_eco}__{digest}.json"


def get(ecosystem: str, name: str, ttl: int = DEFAULT_TTL) -> Optional[dict]:
    if CACHE_DIR.is_symlink() or not CACHE_DIR.is_dir():
        return None
    p = CACHE_DIR / _key(ecosystem, name)
    if not p.is_file() or p.is_symlink():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    timestamp = data.get("_ts")
    if not isinstance(timestamp, (int, float)):
        return None
    if time.time() - timestamp > ttl:
        return None
    return data.get("value")


def set(ecosystem: str, name: str, value: Any) -> None:
    try:
        if CACHE_DIR.is_symlink():
            return
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        p = CACHE_DIR / _key(ecosystem, name)
        tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
        tmp.write_text(
            json.dumps({"_ts": time.time(), "value": value}, default=str), encoding="utf-8"
        )
        tmp.replace(p)
    except OSError:
        pass


def clear() -> int:
    n = 0
    if CACHE_DIR.is_dir() and not CACHE_DIR.is_symlink():
        for f in CACHE_DIR.glob("*.json"):
            try:
                f.unlink()
                n += 1
            except OSError:
                pass
    return n


def _cve_key(ecosystem: str, name: str, version: str) -> tuple[str, str]:
    return (f"cve:{ecosystem}", f"{name}@{version}")


def get_cves(ecosystem: str, name: str, version: str, ttl: int = 86400) -> Optional[list]:
    eco, key = _cve_key(ecosystem, name, version)
    return get(eco, key, ttl=ttl)


def set_cves(ecosystem: str, name: str, version: str, value: list) -> None:
    eco, key = _cve_key(ecosystem, name, version)
    set(eco, key, value)
