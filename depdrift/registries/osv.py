"""OSV.dev vulnerability client."""

from __future__ import annotations

from typing import Optional

import requests

from .. import cache as _cache
from ..models import CVE
from .base import is_safe_package_name

OSV_API = "https://api.osv.dev/v1/query"

ECOSYSTEM_MAP = {"npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io"}


def _cve_to_dict(c: CVE) -> dict:
    return {"id": c.id, "severity": c.severity, "summary": c.summary, "fixed_version": c.fixed_version}


def _dict_to_cve(d: dict) -> CVE:
    return CVE(id=d.get("id", ""), severity=d.get("severity", "MEDIUM"),
               summary=d.get("summary", ""), fixed_version=d.get("fixed_version"))


def fetch_cves(name: str, ecosystem: str, version: Optional[str] = None,
               use_cache: bool = True, allow_network: bool = True) -> list[CVE]:
    if not is_safe_package_name(name):
        return []
    eco = ECOSYSTEM_MAP.get(ecosystem, ecosystem)
    v = (version or "").strip()
    if v:
        v = v.lstrip("^~>=< ")
    cache_version = v if v and v != "*" else "*"

    if use_cache and cache_version != "*":
        cached = _cache.get_cves(ecosystem, name, cache_version)
        if cached is not None:
            try:
                return [_dict_to_cve(d) for d in cached]
            except Exception:  # noqa: BLE001, S110
                pass

    if not allow_network:
        return []

    payload = {"package": {"name": name, "ecosystem": eco}}
    if cache_version != "*":
        payload["version"] = cache_version

    cves: list[CVE] = []
    try:
        r = requests.post(OSV_API, json=payload, timeout=15)
        if not r.ok:
            return cves
        data = r.json()
    except Exception:  # noqa: BLE001
        return cves
    for vuln in data.get("vulns", []) or []:
        vid = vuln.get("id", "")
        sev = "MEDIUM"
        for s in vuln.get("severity", []) or []:
            score_str = s.get("score", "")
            if score_str and score_str.replace(".", "").isdigit():
                try:
                    sc = float(score_str)
                    if sc >= 9:
                        sev = "CRITICAL"
                    elif sc >= 7:
                        sev = "HIGH"
                    elif sc >= 4:
                        sev = "MEDIUM"
                    else:
                        sev = "LOW"
                except ValueError:
                    pass
        fixed = None
        for aff in vuln.get("affected", []) or []:
            for rng in aff.get("ranges", []) or []:
                for ev in rng.get("events", []) or []:
                    if "fixed" in ev:
                        fixed = ev["fixed"]
        summary = vuln.get("summary") or vuln.get("details", "")[:120]
        cves.append(CVE(id=vid, severity=sev, summary=summary, fixed_version=fixed))

    if use_cache and cache_version != "*":
        try:
            _cache.set_cves(ecosystem, name, cache_version, [_cve_to_dict(c) for c in cves])
        except Exception:  # noqa: BLE001, S110
            pass
    return cves
