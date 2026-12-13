"""PyPI registry client."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

import requests

from ..models import RegistryInfo
from .base import BaseRegistry, is_safe_package_name

PYPI_API = "https://pypi.org/pypi"
PYPISTATS = "https://pypistats.org/api/packages"


class PyPIRegistry(BaseRegistry):
    ecosystem = "pypi"

    def fetch(self, name: str) -> RegistryInfo:
        info = RegistryInfo(name=name, ecosystem=self.ecosystem)
        if not is_safe_package_name(name):
            info.found = False
            info.error = "invalid package name"
            return info
        qname = quote(name, safe="")
        try:
            r = requests.get(
                f"{PYPI_API}/{qname}/json", timeout=15, headers={"User-Agent": "depdrift"}
            )
            if r.status_code == 404:
                info.found = False
                info.error = "not found in PyPI"
                return info
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            info.found = None
            info.error = str(e)
            return info

        if not isinstance(data, dict):
            info.found = False
            info.error = "invalid response from PyPI"
            return info

        info.found = True
        meta = data.get("info", {})
        if not isinstance(meta, dict):
            meta = {}
        info.latest_version = meta.get("version")
        info.description = meta.get("summary")
        info.homepage = meta.get("home_page") or meta.get("project_url")
        info.license = meta.get("license")
        info.repository = (meta.get("project_urls") or {}).get("Source") or (
            meta.get("project_urls") or {}
        ).get("Repository")

        # PyPI's project JSON exposes author text, not verified maintainer accounts.
        info.maintainers = []
        info.maintainers_known = False

        # release time from releases
        releases = data.get("releases", {})
        if not isinstance(releases, dict):
            releases = {}
        info.yanked_versions = {
            version: bool(files) and all(bool(file.get("yanked", False)) for file in files)
            for version, files in releases.items()
            if isinstance(version, str) and isinstance(files, list)
        }
        ver = info.latest_version
        if (
            ver
            and ver in releases
            and isinstance(releases[ver], list)
            and releases[ver]
            and isinstance(releases[ver][0], dict)
        ):
            upload = releases[ver][0].get("upload_time_iso_8601") or releases[ver][0].get(
                "upload_time"
            )
            try:
                info.published_at = datetime.fromisoformat(upload.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                pass
        # first published: earliest release upload_time
        first = None
        for files in releases.values():
            if not isinstance(files, list) or not files or not isinstance(files[0], dict):
                continue
            t = files[0].get("upload_time_iso_8601") or files[0].get("upload_time")
            try:
                dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
                if first is None or dt < first:
                    first = dt
            except (ValueError, AttributeError):
                continue
        info.first_published_at = first

        # yanked?
        if ver and ver in releases and releases[ver]:
            info.yanked = info.yanked_versions.get(ver, False)

        # weekly downloads via pypistats (best effort)
        info.downloads_known = False
        try:
            dr = requests.get(
                f"{PYPISTATS}/{qname}/recent", timeout=15, headers={"User-Agent": "depdrift"}
            )
            if dr.ok:
                downloads = dr.json().get("data", {}).get("last_week")
                if (
                    isinstance(downloads, int)
                    and not isinstance(downloads, bool)
                    and downloads >= 0
                ):
                    info.weekly_downloads = downloads
                    info.downloads_known = True
        except Exception:  # noqa: BLE001, S110  # nosec B110
            pass

        return info
