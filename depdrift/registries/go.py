"""Go module proxy client."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

import requests

from ..models import RegistryInfo
from .base import BaseRegistry, is_safe_package_name

GO_PROXY = "https://proxy.golang.org"


class GoRegistry(BaseRegistry):
    ecosystem = "go"

    def fetch(self, name: str) -> RegistryInfo:
        info = RegistryInfo(name=name, ecosystem=self.ecosystem)
        if not is_safe_package_name(name):
            info.found = False
            info.error = "invalid package name"
            return info
        escaped = "".join(f"!{char.lower()}" if char.isupper() else char for char in name)
        qname = quote(escaped, safe="/!@._-~")
        try:
            r = requests.get(
                f"{GO_PROXY}/{qname}/@latest", timeout=15, headers={"User-Agent": "depdrift"}
            )
            if r.status_code == 404:
                info.found = False
                info.error = "not found in Go module proxy"
                return info
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            info.found = None
            info.error = str(e)
            return info

        if not isinstance(data, dict):
            info.found = False
            info.error = "invalid response from Go module proxy"
            return info

        info.found = True
        info.latest_version = data.get("Version")
        t = data.get("Time")
        if t:
            try:
                info.published_at = datetime.fromisoformat(t.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                pass
        # Go has no maintainer/download counts in proxy; keep neutral
        info.maintainers = []
        info.maintainers_known = False
        info.weekly_downloads = None
        info.downloads_known = False
        info.license = None
        info.license_known = False
        info.yanked_known = False
        return info
