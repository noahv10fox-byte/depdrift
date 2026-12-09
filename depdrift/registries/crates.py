"""crates.io registry client."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

import requests

from ..models import Maintainer, RegistryInfo
from .base import BaseRegistry, is_safe_package_name

CRATES_API = "https://crates.io/api/v1/crates"


class CratesRegistry(BaseRegistry):
    ecosystem = "cargo"

    def fetch(self, name: str) -> RegistryInfo:
        info = RegistryInfo(name=name, ecosystem=self.ecosystem)
        if not is_safe_package_name(name):
            info.found = False
            info.error = "invalid package name"
            return info
        qname = quote(name, safe="")
        try:
            r = requests.get(
                f"{CRATES_API}/{qname}", timeout=15, headers={"User-Agent": "depdrift"}
            )
            if r.status_code == 404:
                info.found = False
                info.error = "not found in crates.io"
                return info
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            info.found = None
            info.error = str(e)
            return info

        if not isinstance(data, dict):
            info.found = False
            info.error = "invalid response from crates.io"
            return info

        crate = data.get("crate", {})
        if not isinstance(crate, dict):
            crate = {}
        info.found = True
        info.latest_version = crate.get("max_version") or crate.get("newest_version")
        info.description = crate.get("description")
        info.homepage = crate.get("homepage")
        info.repository = crate.get("repository")
        info.license = None
        info.weekly_downloads = None
        info.downloads_known = False

        # versions
        versions = data.get("versions", [])
        if not isinstance(versions, list):
            versions = []
        versions = [v for v in versions if isinstance(v, dict)]
        info.yanked_versions = {
            version["num"]: bool(version.get("yanked"))
            for version in versions
            if isinstance(version, dict) and version.get("num")
        }
        if versions:
            latest = next(
                (version for version in versions if version.get("num") == info.latest_version),
                versions[0],
            )
            info.published_at = _parse_dt(latest.get("created_at"))
            info.license = latest.get("license")
            info.yanked = info.yanked_versions.get(info.latest_version, bool(latest.get("yanked")))

        # maintainers
        try:
            mr = requests.get(
                f"{CRATES_API}/{qname}/owners", timeout=15, headers={"User-Agent": "depdrift"}
            )
            if mr.ok:
                owners = mr.json().get("users", [])
                info.maintainers = [
                    Maintainer(o.get("name") or o.get("login", ""), None) for o in owners
                ]
            else:
                info.maintainers_known = False
        except Exception:  # noqa: BLE001
            info.maintainers_known = False

        # first published
        if versions:
            oldest = versions[-1]
            info.first_published_at = _parse_dt(oldest.get("created_at"))

        return info


def _parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
