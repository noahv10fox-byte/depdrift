"""npm registry client."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

import requests

from ..models import Maintainer, RegistryInfo
from .base import BaseRegistry, is_safe_package_name

NPM_API = "https://registry.npmjs.org"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week"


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
            r = requests.get(f"{NPM_API}/{qname}", timeout=15)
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

        info.found = True
        info.latest_version = data.get("dist-tags", {}).get("latest")
        info.description = data.get("description")
        info.homepage = data.get("homepage")
        repo = data.get("repository")
        if isinstance(repo, dict):
            info.repository = repo.get("url")
        elif isinstance(repo, str):
            info.repository = repo
        info.license = data.get("license")

        # latest version metadata
        versions = data.get("versions", {})
        info.yanked_versions = {
            version: bool(meta.get("deprecated")) for version, meta in versions.items()
        }
        for version, metadata in versions.items():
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
            info.license = info.license or latest_meta.get("license")
            # install scripts (supply-chain risk)
            scripts = latest_meta.get("scripts") or {}
            for key in ("preinstall", "install", "postinstall", "prepare"):
                if key in scripts:
                    info.install_scripts.append(f"{key}: {scripts[key]}")

        # maintainers
        maintainers = data.get("maintainers") or latest_meta.get("maintainers") or []
        info.maintainers_known = (
            "maintainers" in data or "maintainers" in latest_meta
        )
        info.maintainers = [Maintainer(m.get("name", ""), m.get("email")) for m in maintainers]

        # time
        times = data.get("time", {})
        if info.latest_version and info.latest_version in times:
            try:
                info.published_at = datetime.fromisoformat(times[info.latest_version].replace("Z", "+00:00"))
            except ValueError:
                pass
        if "created" in times:
            try:
                info.first_published_at = datetime.fromisoformat(times["created"].replace("Z", "+00:00"))
            except ValueError:
                pass

        # weekly downloads
        info.downloads_known = False
        try:
            downloads_name = quote(name, safe="@")
            dr = requests.get(f"{NPM_DOWNLOADS}/{downloads_name}", timeout=15)
            if dr.ok:
                info.weekly_downloads = dr.json().get("downloads")
                info.downloads_known = info.weekly_downloads is not None
        except Exception:  # noqa: BLE001, S110
            pass

        return info
