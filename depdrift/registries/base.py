"""Base registry client."""

from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod

from .. import cache as _cache
from ..models import RegistryInfo

SAFE_NAME_RE = re.compile(r"^@?[\w][\w./@-]{0,511}\Z", re.UNICODE)


def is_safe_package_name(name: str) -> bool:
    """Reject names that could enable path traversal or URL injection."""
    if not name or not isinstance(name, str):
        return False
    if ".." in name or "\x00" in name:
        return False
    return bool(SAFE_NAME_RE.match(name))


class BaseRegistry(ABC):
    ecosystem: str = ""

    @abstractmethod
    def fetch(self, name: str) -> RegistryInfo:
        ...

    def fetch_many(self, names: list[str]) -> dict[str, RegistryInfo]:
        out = {}
        for n in names:
            out[n] = self.fetch(n)
        return out

    def fetch_cached(self, name: str, use_cache: bool = True, ttl: int = 3600,
                     retries: int = 2, allow_network: bool = True) -> RegistryInfo:
        if use_cache:
            cached = _cache.get(self.ecosystem, name, ttl=ttl)
            if cached is not None:
                try:
                    if (
                        self.ecosystem == "npm"
                        and "install_scripts_by_version" not in cached
                    ):
                        raise ValueError("outdated npm registry cache entry")
                    cached_info = _dict_to_info(cached)
                    if cached_info.name == name and cached_info.ecosystem == self.ecosystem:
                        return cached_info
                except (KeyError, TypeError, ValueError):
                    pass
        if not allow_network:
            return RegistryInfo(name=name, ecosystem=self.ecosystem, found=None,
                                error="offline mode")
        for attempt in range(retries + 1):
            try:
                info = self.fetch(name)
                if info.error and info.found is None and attempt < retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as e:  # noqa: BLE001
                if attempt < retries:
                    time.sleep(0.5 * (attempt + 1))
                else:
                    info = RegistryInfo(name=name, ecosystem=self.ecosystem, found=None, error=str(e))
        if use_cache and getattr(info, "found", False) and not getattr(info, "error", None):
            try:
                _cache.set(self.ecosystem, name, _info_to_dict(info))
            except Exception:  # noqa: BLE001, S110
                pass
        return info


def _info_to_dict(info: RegistryInfo) -> dict:
    return {
        "name": info.name, "ecosystem": info.ecosystem,
        "latest_version": info.latest_version,
        "published_at": info.published_at.isoformat() if info.published_at else None,
        "first_published_at": info.first_published_at.isoformat() if info.first_published_at else None,
        "maintainers": [{"name": m.name, "email": m.email} for m in info.maintainers],
        "maintainers_known": info.maintainers_known,
        "weekly_downloads": info.weekly_downloads, "license": info.license,
        "downloads_known": info.downloads_known, "license_known": info.license_known,
        "homepage": info.homepage, "repository": info.repository,
        "description": info.description, "yanked": info.yanked,
        "yanked_versions": info.yanked_versions, "yanked_known": info.yanked_known,
        "found": info.found,
        "error": info.error,
        "install_scripts": info.install_scripts,
        "install_scripts_by_version": info.install_scripts_by_version,
    }


def _dict_to_info(d: dict) -> RegistryInfo:
    from datetime import datetime

    from ..models import Maintainer

    if not isinstance(d, dict) or not isinstance(d.get("name"), str) or not isinstance(
        d.get("ecosystem"), str
    ):
        raise TypeError("invalid registry cache entry")
    if not isinstance(d.get("yanked_versions", {}), dict):
        raise TypeError("invalid yanked versions in registry cache")
    maintainers = d.get("maintainers", [])
    if not isinstance(maintainers, list) or any(not isinstance(item, dict) for item in maintainers):
        raise TypeError("invalid maintainers in registry cache")
    if not isinstance(d.get("install_scripts", []), list):
        raise TypeError("invalid install scripts in registry cache")
    scripts_by_version = d.get("install_scripts_by_version", {})
    if not isinstance(scripts_by_version, dict) or any(
        not isinstance(scripts, list) for scripts in scripts_by_version.values()
    ):
        raise TypeError("invalid versioned install scripts in registry cache")

    def _dt(s):
        if not s:
            return None
        try:
            return datetime.fromisoformat(s)
        except Exception:  # noqa: BLE001
            return None

    return RegistryInfo(
        name=d["name"], ecosystem=d["ecosystem"],
        latest_version=d.get("latest_version"),
        published_at=_dt(d.get("published_at")),
        first_published_at=_dt(d.get("first_published_at")),
        maintainers=[Maintainer(m.get("name", ""), m.get("email")) for m in d.get("maintainers", [])],
        maintainers_known=d.get("maintainers_known", True),
        weekly_downloads=d.get("weekly_downloads"), license=d.get("license"),
        downloads_known=d.get("downloads_known", True),
        license_known=d.get("license_known", True),
        homepage=d.get("homepage"), repository=d.get("repository"),
        description=d.get("description"), yanked=d.get("yanked", False),
        yanked_versions=d.get("yanked_versions", {}),
        yanked_known=d.get("yanked_known", True),
        found=d.get("found", True), error=d.get("error"),
        install_scripts=d.get("install_scripts", []),
        install_scripts_by_version=d.get("install_scripts_by_version", {}),
    )


def make_registry(ecosystem: str):
    if ecosystem == "npm":
        from .npm import NpmRegistry
        return NpmRegistry()
    if ecosystem == "pypi":
        from .pypi import PyPIRegistry
        return PyPIRegistry()
    if ecosystem == "cargo":
        from .crates import CratesRegistry
        return CratesRegistry()
    if ecosystem == "go":
        from .go import GoRegistry
        return GoRegistry()
    raise ValueError(f"no registry client for ecosystem: {ecosystem}")
