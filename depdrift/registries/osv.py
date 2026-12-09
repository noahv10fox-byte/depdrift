"""OSV.dev vulnerability client."""

from __future__ import annotations

from typing import Optional

import requests
from packaging.version import InvalidVersion, Version

from .. import cache as _cache
from ..models import CVE
from .base import is_safe_package_name

OSV_API = "https://api.osv.dev/v1/query"

ECOSYSTEM_MAP = {"npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io"}


def _cve_to_dict(c: CVE) -> dict:
    return {
        "id": c.id,
        "severity": c.severity,
        "summary": c.summary,
        "fixed_version": c.fixed_version,
    }


def _dict_to_cve(d: dict) -> CVE:
    if not isinstance(d, dict):
        raise TypeError("invalid vulnerability cache entry")
    if not isinstance(d.get("id"), str) or not d["id"]:
        raise TypeError("invalid vulnerability id in cache entry")
    if not isinstance(d.get("severity", "MEDIUM"), str):
        raise TypeError("invalid vulnerability severity in cache entry")
    if not isinstance(d.get("summary", ""), str):
        raise TypeError("invalid vulnerability summary in cache entry")
    if d.get("fixed_version") is not None and not isinstance(d["fixed_version"], str):
        raise TypeError("invalid fixed version in vulnerability cache entry")
    return CVE(
        id=d.get("id", ""),
        severity=d.get("severity", "MEDIUM"),
        summary=d.get("summary", ""),
        fixed_version=d.get("fixed_version"),
    )


def _package_matches(affected_package: dict, name: str, ecosystem: str) -> bool:
    if not isinstance(affected_package, dict):
        return False
    affected_name = affected_package.get("name")
    if not isinstance(affected_name, str) or not affected_name:
        return False
    if ecosystem == "go":
        if affected_name != name:
            return False
    elif ecosystem == "pypi":
        from packaging.utils import canonicalize_name

        if canonicalize_name(affected_name) != canonicalize_name(name):
            return False
    elif affected_name.casefold() != name.casefold():
        return False
    affected_ecosystem = affected_package.get("ecosystem")
    expected_ecosystem = ECOSYSTEM_MAP.get(ecosystem, ecosystem)
    return not (
        isinstance(affected_ecosystem, str)
        and affected_ecosystem.casefold() != expected_ecosystem.casefold()
    )


def _version(value: str):
    try:
        return Version(value.removeprefix("v"))
    except (InvalidVersion, AttributeError, TypeError):
        return None


def _fixed_version(affected: dict, current_version: str) -> Optional[str]:
    candidates = []
    matching = []
    current = _version(current_version) if current_version else None
    if current_version and current is None:
        return None
    ranges = affected.get("ranges", []) or []
    if not isinstance(ranges, list):
        return None
    for version_range in ranges:
        if not isinstance(version_range, dict):
            continue
        introduced = None
        events = version_range.get("events", []) or []
        if not isinstance(events, list):
            continue
        for event in events:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                if not isinstance(event["introduced"], str):
                    return None
                introduced = event["introduced"]
            elif "fixed" in event:
                fixed = event["fixed"]
                if not isinstance(fixed, str):
                    introduced = None
                    continue
                candidates.append(fixed)
                lower = _version(introduced) if introduced else None
                upper = _version(fixed)
                if (
                    current is not None
                    and upper is not None
                    and (lower is None or lower <= current)
                    and current < upper
                ):
                    matching.append(fixed)
                introduced = None
            elif "last_affected" in event or "limit" in event:
                introduced = None
    matched = set(matching)
    if len(matched) == 1:
        return next(iter(matched))
    if matched:
        return None
    if current is not None:
        return None
    unique_candidates = set(candidates)
    return next(iter(unique_candidates)) if len(unique_candidates) == 1 else None


def fetch_cves(
    name: str,
    ecosystem: str,
    version: Optional[str] = None,
    use_cache: bool = True,
    allow_network: bool = True,
) -> Optional[list[CVE]]:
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
            except Exception:  # noqa: BLE001, S110  # nosec B110
                pass

    if not allow_network:
        return None

    payload = {"package": {"name": name, "ecosystem": eco}}
    if cache_version != "*":
        payload["version"] = cache_version

    cves: list[CVE] = []
    try:
        r = requests.post(OSV_API, json=payload, timeout=15, headers={"User-Agent": "depdrift"})
        if not r.ok:
            return None
        data = r.json()
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(data, dict):
        return None
    vulnerabilities = data.get("vulns", []) or []
    if not isinstance(vulnerabilities, list):
        return None
    for vuln in vulnerabilities:
        if not isinstance(vuln, dict):
            continue
        vid = vuln.get("id", "")
        if not isinstance(vid, str) or not vid:
            continue
        database_specific = vuln.get("database_specific") or {}
        if not isinstance(database_specific, dict):
            database_specific = {}
        sev = str(database_specific.get("severity") or "MEDIUM").upper()
        cvss_scores = []
        severity_entries = vuln.get("severity", []) or []
        if not isinstance(severity_entries, list):
            severity_entries = []
        for s in severity_entries:
            if not isinstance(s, dict):
                continue
            score_str = s.get("score", "")
            if not isinstance(score_str, str):
                continue
            if score_str and score_str.replace(".", "", 1).isdigit():
                try:
                    sc = float(score_str)
                except ValueError:
                    continue
            elif score_str.startswith(("CVSS:", "AV:")):
                try:
                    from cvss import CVSS2, CVSS3, CVSS4

                    parser = (
                        CVSS4
                        if score_str.startswith("CVSS:4")
                        else CVSS3
                        if score_str.startswith("CVSS:3")
                        else CVSS2
                    )
                    sc = parser(score_str).scores()[0]
                except (ImportError, ValueError):
                    continue
            else:
                continue
            cvss_scores.append(sc)
        if cvss_scores:
            highest = max(cvss_scores)
            if highest >= 9:
                sev = "CRITICAL"
            elif highest >= 7:
                sev = "HIGH"
            elif highest >= 4:
                sev = "MEDIUM"
            else:
                sev = "LOW"
        affected = vuln.get("affected", []) or []
        if not isinstance(affected, list) or any(not isinstance(item, dict) for item in affected):
            continue
        if not affected:
            continue
        matching = []
        for aff in affected:
            affected_package = aff.get("package") or {}
            if not _package_matches(affected_package, name, ecosystem):
                continue
            matching.append(aff)
        if affected and not matching:
            continue
        fixed_versions = {
            fixed for aff in matching if (fixed := _fixed_version(aff, cache_version))
        }
        fixed = next(iter(fixed_versions)) if len(fixed_versions) == 1 else None
        summary = vuln.get("summary")
        if not isinstance(summary, str) or not summary:
            details = vuln.get("details", "")
            summary = details[:120] if isinstance(details, str) else ""
        cves.append(CVE(id=vid, severity=sev, summary=summary, fixed_version=fixed))

    if use_cache and cache_version != "*":
        try:
            _cache.set_cves(ecosystem, name, cache_version, [_cve_to_dict(c) for c in cves])
        except Exception:  # noqa: BLE001, S110  # nosec B110
            pass
    return cves
