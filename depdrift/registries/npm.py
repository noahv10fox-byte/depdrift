"""npm registry client."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

import requests

from ..models import Maintainer, RegistryInfo
from .base import BaseRegistry, is_safe_package_name

NPM_API = "https://registry.npmjs.org"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week"


def _license_name(value) -> str | None:
    if isinstance(value, str):
        return value or None
    if isinstance(value, dict):
        for key in ("type", "name"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
    return None


class NpmRegistry(BaseRegistry):
    ecosystem = "npm"

    def fetch(self, name: str) -> RegistryInfo:
        info = RegistryInfo(name=name, ecosystem=self.ecosystem)
        if not is_safe_package_name(name):
            info.found = False
            info.error = "invalid package name"
            return info
        qname = quote(name, safe="@/")
        try:
            r = requests.get(f"{NPM_API}/{qname}", timeout=15, headers={"User-Agent": "depdrift"})
            if r.status_code == 404:
                info.found = False
                info.error = "not found in npm registry"
                return info
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            info.found = None
            info.error = str(e)
            return info

        if not isinstance(data, dict):
            info.found = False
            info.error = "invalid response from npm registry"
            return info

        info.found = True
        dist_tags = data.get("dist-tags", {})
        if not isinstance(dist_tags, dict):
            dist_tags = {}
        info.latest_version = dist_tags.get("latest")
        info.description = data.get("description")
        info.homepage = data.get("homepage")
        repo = data.get("repository")
        if isinstance(repo, dict):
            info.repository = repo.get("url")
        elif isinstance(repo, str):
            info.repository = repo
        raw_license = data.get("license")
        info.license = _license_name(raw_license)
        if raw_license is not None and info.license is None:
            info.license_known = False

        # latest version metadata
        versions = data.get("versions", {})
        if not isinstance(versions, dict):
            versions = {}
        info.yanked_versions = {
            version: bool(meta.get("deprecated"))
            for version, meta in versions.items()
            if isinstance(version, str) and isinstance(meta, dict)
        }
        for version, metadata in versions.items():
            if not isinstance(version, str) or not isinstance(metadata, dict):
                continue
            scripts = metadata.get("scripts") or {}
            version_scripts = [
                f"{key}: {scripts[key]}"
                for key in ("preinstall", "install", "postinstall", "prepare")
                if key in scripts
            ]
            info.install_scripts_by_version[version] = version_scripts
        info.yanked = info.yanked_versions.get(info.latest_version, False)
        latest_meta = versions.get(info.latest_version or "", {})
        if latest_meta:
            latest_license = latest_meta.get("license")
            if not info.license:
                info.license = _license_name(latest_license)
                if latest_license is not None and info.license is None:
                    info.license_known = False
                elif info.license:
                    info.license_known = True
            # install scripts (supply-chain risk)
            scripts = latest_meta.get("scripts") or {}
            for key in ("preinstall", "install", "postinstall", "prepare"):
                if key in scripts:
                    info.install_scripts.append(f"{key}: {scripts[key]}")

        # maintainers
        maintainers = data.get("maintainers") or latest_meta.get("maintainers") or []
        if not isinstance(maintainers, list):
            maintainers = []
        info.maintainers_known = "maintainers" in data or "maintainers" in latest_meta
        info.maintainers = [
            Maintainer(m.get("name", ""), m.get("email"))
            for m in maintainers
            if isinstance(m, dict)
        ]

        # time
        times = data.get("time", {})
        if info.latest_version and info.latest_version in times:
            try:
                info.published_at = datetime.fromisoformat(
                    times[info.latest_version].replace("Z", "+00:00")
                )
            except ValueError:
                pass
        if "created" in times:
            try:
                info.first_published_at = datetime.fromisoformat(
                    times["created"].replace("Z", "+00:00")
                )
            except ValueError:
                pass

        # weekly downloads
        info.downloads_known = False
        try:
            downloads_name = quote(name, safe="@")
            dr = requests.get(
                f"{NPM_DOWNLOADS}/{downloads_name}", timeout=15, headers={"User-Agent": "depdrift"}
            )
            if dr.ok:
                downloads = dr.json().get("downloads")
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
