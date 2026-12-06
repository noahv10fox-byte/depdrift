"""Health scoring for dependencies."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from .malware import is_known_malicious, suspicious_install_scripts
from .models import HealthReport, Signal

ABANDONED_DAYS = 730
STALE_DAYS = 365

ECO_WEIGHTS = {
    "npm": {"recency": 0.28, "maintainers": 0.18, "popularity": 0.15, "presence": 0.15, "license": 0.10, "yanked": 0.06, "cve": 0.08},
    "pypi": {"recency": 0.28, "maintainers": 0.16, "popularity": 0.15, "presence": 0.15, "license": 0.12, "yanked": 0.06, "cve": 0.08},
    "cargo": {"recency": 0.26, "maintainers": 0.18, "popularity": 0.14, "presence": 0.16, "license": 0.12, "yanked": 0.06, "cve": 0.08},
    "go": {"recency": 0.26, "maintainers": 0.14, "popularity": 0.12, "presence": 0.18, "license": 0.12, "yanked": 0.06, "cve": 0.12},
}


def _days_since(dt: Optional[datetime]) -> Optional[int]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


def _cve_score(cves) -> float:
    if not cves:
        return 1.0
    sev_map = {"CRITICAL": 0.0, "HIGH": 0.2, "MEDIUM": 0.5, "LOW": 0.8}
    return min(sev_map.get(c.severity, 0.5) for c in cves)


def _recency_value(days, offline) -> float:
    if offline:
        return 0.5
    if days is None:
        return 0.0
    if days <= 90:
        return 1.0
    if days <= STALE_DAYS:
        return 0.7
    if days <= ABANDONED_DAYS:
        return 0.35
    return 0.05


def _maintainer_value(n, offline) -> float:
    if offline:
        return 0.5
    if n == 0:
        return 0.4
    if n == 1:
        return 0.35
    if n <= 3:
        return 0.7
    return 1.0


def _popularity_value(downloads, offline) -> float:
    if offline or downloads is None:
        return 0.5
    thresholds = [(1_000_000, 1.0), (100_000, 0.85), (10_000, 0.7), (1_000, 0.5), (100, 0.3)]
    for limit, val in thresholds:
        if downloads >= limit:
            return val
    return 0.15


def compute_score(report: HealthReport, cfg: Optional[dict] = None) -> HealthReport:
    reg = report.registry
    offline = bool(reg and getattr(reg, "error", None) == "offline mode")
    eco = report.dependency.ecosystem
    weights = ECO_WEIGHTS.get(eco, ECO_WEIGHTS["npm"])

    signals: List[Signal] = []
    flags: List[str] = []
    explain: List[str] = []

    if offline:
        flags.append("offline mode: registry data unavailable")
        explain.append("offline mode: registry signals set to neutral 0.5")

    # Recency
    days = _days_since(reg.published_at) if reg else None
    recency = _recency_value(days, offline)
    if not offline:
        if days is None:
            flags.append("no release date available")
            explain.append("recency: no release date -> 0.0")
        elif days > ABANDONED_DAYS:
            flags.append(f"no release in {days} days (abandoned)")
            report.abandoned = True
            explain.append(f"recency: abandoned {days}d -> 0.05")
        elif days > STALE_DAYS:
            flags.append(f"no release in {days} days (stale)")
            explain.append(f"recency: stale {days}d -> 0.35")
        else:
            explain.append(f"recency: released {days}d ago -> {recency}")
    signals.append(Signal("recency", "Recent release", recency, weights["recency"],
                          f"{days} days since last release" if days is not None else "unknown"))

    # Maintainers
    n_maint = len(reg.maintainers) if reg else 0
    maint = _maintainer_value(n_maint, offline)
    if not offline:
        if n_maint == 0:
            flags.append("maintainer count unknown")
            explain.append("maintainers: unknown -> 0.4")
        elif n_maint == 1:
            flags.append("single maintainer (bus factor 1)")
            explain.append("maintainers: single -> 0.35")
        else:
            explain.append(f"maintainers: {n_maint} -> {maint}")
    signals.append(Signal("maintainers", "Maintainer count", maint, weights["maintainers"],
                          f"{n_maint} maintainer(s)"))

    # Popularity
    downloads = reg.weekly_downloads if reg else None
    pop = _popularity_value(downloads, offline)
    if not offline and downloads is not None and downloads < 100:
        flags.append("very low download count")
    explain.append(f"popularity: {downloads}/wk -> {pop}")
    signals.append(Signal("popularity", "Weekly downloads", pop, weights["popularity"],
                          f"{downloads:,}/week" if downloads is not None else "unknown"))

    # License
    has_license = bool(reg and reg.license)
    lic_name = reg.license if (reg and reg.license) else None
    deny = {str(x).lower() for x in ((cfg or {}).get("deny_licenses") or [])}
    allow = {str(x).lower() for x in ((cfg or {}).get("allow_licenses") or [])}
    if not offline:
        if not has_license:
            lic = 0.2
            flags.append("no license declared")
            explain.append("license: missing -> 0.2")
        elif deny and lic_name.lower() in deny:
            lic = 0.0
            flags.append(f"license {lic_name} denied by policy")
            report.suspicious = True
            explain.append(f"license: {lic_name} denied -> 0.0")
        elif allow and lic_name.lower() not in allow:
            lic = 0.2
            flags.append(f"license {lic_name} not in allowlist")
            explain.append(f"license: {lic_name} not allowed -> 0.2")
        else:
            lic = 1.0
            explain.append(f"license: {lic_name} -> 1.0")
    else:
        lic = 0.5
    signals.append(Signal("license", "License declared", lic, weights["license"],
                          lic_name if lic_name else "missing"))

    # Presence
    found = bool(reg and reg.found)
    presence = 0.5 if offline else (1.0 if found else 0.0)
    if not offline and not found:
        flags.append("package not found in registry")
        report.suspicious = True
        explain.append("presence: NOT FOUND -> 0.0")
    elif not offline:
        explain.append("presence: found -> 1.0")
    signals.append(Signal("presence", "Found in registry", presence, weights["presence"],
                          "found" if found else "NOT FOUND"))

    # Yanked
    yanked = bool(reg and reg.yanked)
    if yanked:
        flags.append("latest release is yanked/deprecated")
        report.suspicious = True
        explain.append("yanked: yes -> 0.0")
    signals.append(Signal("yanked", "Not yanked", 0.0 if yanked else 1.0, weights["yanked"],
                          "yanked" if yanked else "ok"))

    # CVEs
    cves = list(report.cves or [])
    report.cves = cves
    if cves:
        for c in cves:
            flags.append(f"CVE {c.id} ({c.severity})")
            explain.append(f"cve: {c.id} {c.severity} -> penalty")
        report.suspicious = True
    signals.append(Signal("cve", "No known CVEs", _cve_score(cves), weights["cve"],
                          ", ".join(c.id for c in cves) if cves else "none"))

    # Install scripts
    install_scripts = reg.install_scripts if reg else []
    if install_scripts:
        flags.append("install scripts present (postinstall etc.)")
        explain.append("install_scripts: present -> suspicion")
        report.suspicious = True
        sus = suspicious_install_scripts(install_scripts)
        if sus:
            flags.append("suspicious install script content")
            report.suspicious = True
            explain.append("install_scripts: suspicious content")

    # Known malicious
    if is_known_malicious(report.dependency.name, report.dependency.ecosystem):
        flags.append("KNOWN MALICIOUS PACKAGE")
        report.suspicious = True
        explain.append("malware: known malicious")

    # Typosquat
    if report.typosquat_candidate:
        flags.append(f"possible typosquat of '{report.typosquat_candidate}'")
        report.suspicious = True
        explain.append(f"typosquat: resembles {report.typosquat_candidate}")

    total_weight = sum(s.weight for s in signals)
    weighted = sum(s.value * s.weight for s in signals) / total_weight if total_weight else 0.0
    score = round(weighted * 100)

    # Hard penalties
    penalties = []
    if report.typosquat_candidate:
        penalties.append((40, "typosquat -40"))
    if yanked:
        penalties.append((25, "yanked -25"))
    if cves:
        pen = min(sum({"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}.get(c.severity, 10) for c in cves), 60)
        penalties.append((pen, f"CVEs -{pen}"))
    if install_scripts:
        penalties.append((15, "install scripts -15"))
    sus = suspicious_install_scripts(install_scripts)
    if sus:
        penalties.append((40, "suspicious install script -40"))
    for amount, msg in penalties:
        score = max(0, score - amount)
        explain.append(f"penalty: {msg}")
    if (not found) and (not offline):
        score = 0
        explain.append("penalty: not found -> 0")
    if is_known_malicious(report.dependency.name, report.dependency.ecosystem):
        score = 0
        explain.append("penalty: known malicious -> 0")

    report.score = score
    report.signals = signals
    report.flags = flags
    report.explain = explain

    if score >= 90:
        report.grade = "A"
    elif score >= 75:
        report.grade = "B"
    elif score >= 60:
        report.grade = "C"
    elif score >= 40:
        report.grade = "D"
    else:
        report.grade = "F"

    return report
