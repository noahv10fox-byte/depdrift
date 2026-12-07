"""Health scoring for dependencies."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from .malware import is_known_malicious, suspicious_install_scripts
from .models import HealthReport, Signal

ABANDONED_DAYS = 730
STALE_DAYS = 365

ECO_WEIGHTS = {
    "npm": {
        "recency": 0.28,
        "maintainers": 0.18,
        "popularity": 0.15,
        "presence": 0.15,
        "license": 0.10,
        "yanked": 0.06,
        "cve": 0.08,
    },
    "pypi": {
        "recency": 0.28,
        "maintainers": 0.16,
        "popularity": 0.15,
        "presence": 0.15,
        "license": 0.12,
        "yanked": 0.06,
        "cve": 0.08,
    },
    "cargo": {
        "recency": 0.26,
        "maintainers": 0.18,
        "popularity": 0.14,
        "presence": 0.16,
        "license": 0.12,
        "yanked": 0.06,
        "cve": 0.08,
    },
    "go": {
        "recency": 0.26,
        "maintainers": 0.14,
        "popularity": 0.12,
        "presence": 0.18,
        "license": 0.12,
        "yanked": 0.06,
        "cve": 0.12,
    },
}


def _days_since(dt: Optional[datetime]) -> Optional[int]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


def _cve_score(cves, known=True) -> float:
    if not cves:
        return 1.0 if known else 0.5
    sev_map = {"CRITICAL": 0.0, "HIGH": 0.2, "MEDIUM": 0.5, "LOW": 0.8}
    return min(sev_map.get(c.severity, 0.5) for c in cves)


def _recency_value(days, offline) -> float:
    if offline or days is None:
        return 0.5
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
    offline = bool(reg and reg.error == "offline mode")
    unavailable = bool(reg is None or (reg.found is None and not offline))
    eco = report.dependency.ecosystem
    weights = ECO_WEIGHTS.get(eco, ECO_WEIGHTS["npm"])

    signals: List[Signal] = []
    flags: List[str] = []
    explain: List[str] = []

    if offline:
        flags.append("offline mode: registry data unavailable")
        explain.append("offline mode: registry signals set to neutral 0.5")
    elif reg and reg.error == "local dependency":
        flags.append("local dependency is not checked against a public registry")
        explain.append("registry signals set to neutral 0.5 for local dependency")
    elif reg and reg.error == "non-registry dependency source":
        flags.append("dependency source cannot be checked against the public registry")
        explain.append("registry signals set to neutral 0.5 for non-registry source")
    elif unavailable and not (reg and reg.error == "local dependency"):
        flags.append(
            f"registry lookup failed: {reg.error}"
            if reg and reg.error
            else "registry data unavailable"
        )

    # Recency
    days = _days_since(reg.published_at) if reg else None
    recency = _recency_value(days, offline or unavailable)
    if not (offline or unavailable):
        if days is None:
            flags.append("release date unavailable")
            explain.append("recency: unknown -> 0.5")
        elif days > ABANDONED_DAYS:
            flags.append(f"no release in {days} days (abandoned)")
            report.abandoned = True
            explain.append(f"recency: abandoned {days}d -> 0.05")
        elif days > STALE_DAYS:
            flags.append(f"no release in {days} days (stale)")
            explain.append(f"recency: stale {days}d -> 0.35")
        else:
            explain.append(f"recency: released {days}d ago -> {recency}")
    signals.append(
        Signal(
            "recency",
            "Recent release",
            recency,
            weights["recency"],
            f"{days} days since last release" if days is not None else "unknown",
        )
    )

    # Maintainers
    n_maint = len(reg.maintainers) if reg else 0
    maintainers_known = bool(reg and reg.maintainers_known)
    maint = _maintainer_value(n_maint, offline or unavailable or not maintainers_known)
    if not (offline or unavailable or not maintainers_known):
        if n_maint == 0:
            flags.append("maintainer count unknown")
            explain.append("maintainers: unknown -> 0.4")
        elif n_maint == 1:
            flags.append("single maintainer (bus factor 1)")
            explain.append("maintainers: single -> 0.35")
        else:
            explain.append(f"maintainers: {n_maint} -> {maint}")
    signals.append(
        Signal(
            "maintainers",
            "Maintainer count",
            maint,
            weights["maintainers"],
            f"{n_maint} maintainer(s)" if maintainers_known else "unknown",
        )
    )

    # Popularity
    downloads = reg.weekly_downloads if reg else None
    downloads_known = bool(reg and reg.downloads_known)
    if (
        not downloads_known
        or not isinstance(downloads, int)
        or isinstance(downloads, bool)
        or downloads < 0
    ):
        downloads = None
        downloads_known = False
    pop = _popularity_value(downloads, offline or unavailable or not downloads_known)
    if (
        not (offline or unavailable or not downloads_known)
        and downloads is not None
        and downloads < 100
    ):
        flags.append("very low download count")
    explain.append(f"popularity: {downloads}/wk -> {pop}")
    signals.append(
        Signal(
            "popularity",
            "Weekly downloads",
            pop,
            weights["popularity"],
            f"{downloads:,}/week" if downloads is not None else "unknown",
        )
    )

    # License
    lic_name = reg.license if reg and isinstance(reg.license, str) and reg.license else None
    license_known = bool(
        reg and reg.license_known and (reg.license is None or isinstance(reg.license, str))
    )
    has_license = bool(lic_name)
    deny = {str(x).lower() for x in ((cfg or {}).get("deny_licenses") or [])}
    allow = {str(x).lower() for x in ((cfg or {}).get("allow_licenses") or [])}
    if not (offline or unavailable or not license_known):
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
    license_detail = (
        "unknown"
        if (offline or unavailable or not license_known)
        else (lic_name if lic_name else "missing")
    )
    signals.append(Signal("license", "License declared", lic, weights["license"], license_detail))

    # Presence
    found = bool(reg and reg.found)
    presence = 0.5 if (offline or unavailable) else (1.0 if found else 0.0)
    if not (offline or unavailable) and not found:
        flags.append("package not found in registry")
        report.suspicious = True
        explain.append("presence: NOT FOUND -> 0.0")
    elif not (offline or unavailable):
        explain.append("presence: found -> 1.0")
    presence_detail = "unknown" if (offline or unavailable) else ("found" if found else "NOT FOUND")
    signals.append(
        Signal("presence", "Found in registry", presence, weights["presence"], presence_detail)
    )

    # Yanked
    yanked = bool(reg and reg.yanked is True and not (offline or unavailable))
    if yanked:
        flags.append("installed release is yanked/deprecated")
        report.suspicious = True
        explain.append("yanked: yes -> 0.0")
    yanked_unknown = (
        offline
        or unavailable
        or (reg is not None and not reg.yanked_known)
        or (reg is not None and reg.yanked is None)
    )
    yanked_value = 0.5 if yanked_unknown else (0.0 if yanked else 1.0)
    signals.append(
        Signal(
            "yanked",
            "Not yanked",
            yanked_value,
            weights["yanked"],
            "unknown" if yanked_unknown else ("yanked" if yanked else "ok"),
        )
    )

    # CVEs
    cves = list(report.cves or [])
    report.cves = cves
    if cves:
        for c in cves:
            flags.append(f"CVE {c.id} ({c.severity})")
            explain.append(f"cve: {c.id} {c.severity} -> penalty")
        report.suspicious = True
    cves_known = report.cves_known or bool(cves)
    cve_known = cves_known and not (offline or unavailable)
    signals.append(
        Signal(
            "cve",
            "No known CVEs",
            _cve_score(cves, cve_known),
            weights["cve"],
            ", ".join(c.id for c in cves) if cves else ("none" if cve_known else "unknown"),
        )
    )

    # Install scripts
    install_scripts = reg.install_scripts if reg else []
    if install_scripts:
        flags.append("install scripts present (postinstall etc.)")
        explain.append("install_scripts: present; inspect before trusting")
        sus = suspicious_install_scripts(install_scripts)
        if sus:
            flags.append("suspicious install script content")
            report.suspicious = True
            explain.append("install_scripts: suspicious content")

    # Known malicious
    malicious = not report.dependency.local and is_known_malicious(
        report.dependency.name,
        report.dependency.ecosystem,
        report.dependency.resolved_version or report.dependency.version,
    )
    if malicious:
        flags.append("KNOWN MALICIOUS PACKAGE")
        report.suspicious = True
        explain.append("malware: known malicious")

    # Typosquat
    if report.typosquat_candidate and not report.dependency.local:
        flags.append(f"possible typosquat of '{report.typosquat_candidate}'")
        report.suspicious = True
        explain.append(f"typosquat: resembles {report.typosquat_candidate}")

    total_weight = sum(s.weight for s in signals)
    weighted = sum(s.value * s.weight for s in signals) / total_weight if total_weight else 0.0
    score = round(weighted * 100)

    # Hard penalties
    penalties = []
    if report.typosquat_candidate and not report.dependency.local:
        penalties.append((40, "typosquat -40"))
    if yanked:
        penalties.append((25, "yanked -25"))
    if cves:
        pen = min(
            sum(
                {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}.get(c.severity, 10)
                for c in cves
            ),
            60,
        )
        penalties.append((pen, f"CVEs -{pen}"))
    sus = suspicious_install_scripts(install_scripts)
    if sus:
        penalties.append((40, "suspicious install script -40"))
    for amount, msg in penalties:
        score = max(0, score - amount)
        explain.append(f"penalty: {msg}")
    if (not found) and not (offline or unavailable):
        score = 0
        explain.append("penalty: not found -> 0")
    if malicious:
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
