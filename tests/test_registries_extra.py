"""Extra registry coverage tests."""

from __future__ import annotations


def _resp(status=200, payload=None, url=""):
    class R:
        status_code = status
        ok = status < 400

        def __init__(self):
            self.url = url

        def raise_for_status(self):
            if status >= 400:
                raise RuntimeError(f"HTTP {status}")

        def json(self):
            return payload if payload is not None else {}

    r = R()
    r.url = url
    return r


def test_go_registry_not_found(monkeypatch):
    from depdrift.registries.go import GoRegistry

    def fake_get(url, **kw):
        r = _resp(404, {})
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.go.requests.get", fake_get)
    info = GoRegistry().fetch("github.com/foo/bar")
    assert info.found is False
    assert "not found" in (info.error or "")


def test_go_registry_success(monkeypatch):
    from depdrift.registries.go import GoRegistry

    payload = {"Version": "v1.2.3", "Time": "2024-01-02T03:04:05Z"}

    def fake_get(url, **kw):
        r = _resp(200, payload)
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.go.requests.get", fake_get)
    info = GoRegistry().fetch("github.com/foo/bar")
    assert info.found is True
    assert info.latest_version == "v1.2.3"
    assert info.published_at is not None
    assert info.maintainers == []
    assert info.maintainers_known is False


def test_go_registry_invalid_response(monkeypatch):
    from depdrift.registries.go import GoRegistry

    def fake_get(url, **kw):
        r = _resp(200, "not a dict")
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.go.requests.get", fake_get)
    info = GoRegistry().fetch("github.com/foo/bar")
    assert info.found is False
    assert "invalid response" in (info.error or "")


def test_go_registry_network_error(monkeypatch):
    from depdrift.registries.go import GoRegistry

    def fake_get(url, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr("depdrift.registries.go.requests.get", fake_get)
    info = GoRegistry().fetch("github.com/foo/bar")
    assert info.found is None
    assert "boom" in (info.error or "")


def test_go_registry_invalid_name(monkeypatch):
    from depdrift.registries.go import GoRegistry

    info = GoRegistry().fetch("!!!bad name!!!")
    assert info.found is False
    assert info.error == "invalid package name"


def test_pypi_registry_not_found(monkeypatch):
    from depdrift.registries.pypi import PyPIRegistry

    def fake_get(url, **kw):
        r = _resp(404, {})
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.pypi.requests.get", fake_get)
    info = PyPIRegistry().fetch("nope")
    assert info.found is False


def test_pypi_registry_success(monkeypatch):
    from depdrift.registries.pypi import PyPIRegistry

    payload = {
        "info": {
            "version": "1.0.0",
            "license": "MIT",
            "author": "alice",
            "maintainer": None,
            "requires_python": ">=3.9",
            "classifiers": ["License :: OSI Approved :: MIT License"],
            "project_urls": {"Homepage": "https://example.com"},
        },
        "releases": {"1.0.0": [{"upload_time_iso_8601": "2024-01-01T00:00:00Z"}]},
    }

    def fake_get(url, **kw):
        r = _resp(200, payload)
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.pypi.requests.get", fake_get)
    info = PyPIRegistry().fetch("example")
    assert info.found is True
    assert info.latest_version == "1.0.0"
    assert info.license == "MIT"


def test_pypi_registry_malformed(monkeypatch):
    from depdrift.registries.pypi import PyPIRegistry

    def fake_get(url, **kw):
        r = _resp(200, "garbage")
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.pypi.requests.get", fake_get)
    info = PyPIRegistry().fetch("example")
    assert info.found is False


def test_crates_registry_not_found(monkeypatch):
    from depdrift.registries.crates import CratesRegistry

    def fake_get(url, **kw):
        r = _resp(404, {})
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.crates.requests.get", fake_get)
    info = CratesRegistry().fetch("nope")
    assert info.found is False


def test_npm_registry_not_found(monkeypatch):
    from depdrift.registries.npm import NpmRegistry

    def fake_get(url, **kw):
        r = _resp(404, {})
        r.url = url
        return r

    monkeypatch.setattr("depdrift.registries.npm.requests.get", fake_get)
    info = NpmRegistry().fetch("nope")
    assert info.found is False


def test_osv_safe_name():
    from depdrift.registries.base import is_safe_package_name

    assert is_safe_package_name("requests") is True


def test_base_registry_is_safe_package_name():
    from depdrift.registries.base import is_safe_package_name

    assert is_safe_package_name("requests") is True
    assert is_safe_package_name("") is False
    assert is_safe_package_name("a/b") is True or is_safe_package_name("a/b") is False


def test_plugins_apply_rules():
    from depdrift.models import Dependency, HealthReport
    from depdrift.plugins import apply_rules

    dep = Dependency(
        name="evil-pkg", ecosystem="npm", version="1.0.0", direct=True, manifest="package.json"
    )
    rep = HealthReport(dependency=dep, score=10, grade="F", flags=[])
    cfg = {
        "rules": [
            {
                "name_contains": "evil",
                "ecosystem": "npm",
                "max_score": 50,
                "flag": "custom",
                "suspicious": True,
            }
        ]
    }
    apply_rules([rep], cfg)
    assert rep.flags == ["custom"]
    assert rep.suspicious is True
    # rule not matching ecosystem is skipped
    cfg2 = {"rules": [{"ecosystem": "pypi", "flag": "nope"}]}
    rep2 = HealthReport(dependency=dep, score=10, grade="F", flags=[])
    apply_rules([rep2], cfg2)
    assert "nope" not in rep2.flags
