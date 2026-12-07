"""Core data models for DepDrift."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional


@dataclass
class Dependency:
    """A single dependency declared in a manifest."""

    name: str
    version: str  # raw spec, e.g. "^1.2.3", ">=2.0", "1.0.0"
    ecosystem: str  # "npm", "pypi", "go", "cargo"
    manifest: str  # path to the manifest file
    direct: bool = True
    group: str = "dependencies"  # dependencies / devDependencies / ...
    resolved_version: Optional[str] = None  # version pinned by a lockfile
    transitive: bool = False
    required_by: List[str] = field(default_factory=list)
    local: bool = False
    source: Optional[str] = None


@dataclass
class Maintainer:
    name: str
    email: Optional[str] = None


@dataclass
class CVE:
    id: str
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW
    summary: str = ""
    fixed_version: Optional[str] = None


@dataclass
class RegistryInfo:
    """Metadata fetched from a package registry."""

    name: str
    ecosystem: str
    latest_version: Optional[str] = None
    published_at: Optional[datetime] = None  # release date of latest version
    first_published_at: Optional[datetime] = None
    maintainers: List[Maintainer] = field(default_factory=list)
    maintainers_known: bool = True
    weekly_downloads: Optional[int] = None
    downloads_known: bool = True
    license: Optional[str] = None
    license_known: bool = True
    homepage: Optional[str] = None
    repository: Optional[str] = None
    description: Optional[str] = None
    yanked: Optional[bool] = False
    yanked_known: bool = True
    yanked_versions: dict[str, bool] = field(default_factory=dict)
    found: Optional[bool] = True
    error: Optional[str] = None
    # New
    cves: List[CVE] = field(default_factory=list)

    install_scripts: List[str] = field(default_factory=list)  # npm postinstall etc
    install_scripts_by_version: dict[str, List[str]] = field(default_factory=dict)


@dataclass
class Signal:
    """A single health signal contributing to the score."""

    key: str
    label: str
    value: float  # 0..1, higher is better
    weight: float
    detail: str


@dataclass
class HealthReport:
    """Health assessment for one dependency."""

    dependency: Dependency
    registry: Optional[RegistryInfo] = None
    score: int = 0  # 0..100
    grade: str = "F"  # A/B/C/D/F
    signals: List[Signal] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)  # human-readable warnings
    typosquat_candidate: Optional[str] = None  # if name looks like a popular package
    abandoned: bool = False
    suspicious: bool = False
    cves: List[CVE] = field(default_factory=list)
    cves_known: bool = False
    explain: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.dependency.name,
            "version": self.dependency.version,
            "resolved_version": self.dependency.resolved_version,
            "ecosystem": self.dependency.ecosystem,
            "manifest": self.dependency.manifest,
            "direct": self.dependency.direct,
            "transitive": self.dependency.transitive,
            "required_by": self.dependency.required_by,
            "local": self.dependency.local,
            "source": self.dependency.source,
            "group": self.dependency.group,
            "score": self.score,
            "grade": self.grade,
            "abandoned": self.abandoned,
            "suspicious": self.suspicious,
            "flags": self.flags,
            "typosquat_candidate": self.typosquat_candidate,
            "cves": [
                {
                    "id": c.id,
                    "severity": c.severity,
                    "summary": c.summary,
                    "fixed_version": c.fixed_version,
                }
                for c in self.cves
            ],
            "cves_known": self.cves_known,
            "registry": {
                "latest_version": self.registry.latest_version if self.registry else None,
                "published_at": self.registry.published_at.isoformat()
                if (self.registry and self.registry.published_at)
                else None,
                "first_published_at": self.registry.first_published_at.isoformat()
                if (self.registry and self.registry.first_published_at)
                else None,
                "maintainers": [
                    m.name for m in (self.registry.maintainers if self.registry else [])
                ],
                "maintainers_known": self.registry.maintainers_known if self.registry else False,
                "weekly_downloads": self.registry.weekly_downloads if self.registry else None,
                "downloads_known": self.registry.downloads_known if self.registry else False,
                "license": self.registry.license if self.registry else None,
                "license_known": self.registry.license_known if self.registry else False,
                "error": self.registry.error if self.registry else None,
                "found": self.registry.found if self.registry else None,
                "yanked": self.registry.yanked if self.registry else None,
                "yanked_known": self.registry.yanked_known if self.registry else False,
                "install_scripts": self.registry.install_scripts if self.registry else [],
            },
            "signals": [
                {
                    "key": s.key,
                    "label": s.label,
                    "value": s.value,
                    "weight": s.weight,
                    "detail": s.detail,
                }
                for s in self.signals
            ],
            "explain": self.explain,
        }
