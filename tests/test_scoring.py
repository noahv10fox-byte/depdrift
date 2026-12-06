from depdrift.models import Dependency, HealthReport, RegistryInfo
from depdrift.scoring import compute_score


def _make(dep_name, ecosystem, reg=None, typosquat=None):
    dep = Dependency(name=dep_name, version="1.0.0", ecosystem=ecosystem, manifest="m")
    report = HealthReport(dependency=dep, registry=reg, typosquat_candidate=typosquat)
    return compute_score(report)


def test_offline_mode_neutral():
    reg = RegistryInfo(name="foo", ecosystem="npm", found=False, error="offline mode")
    r = _make("foo", "npm", reg)
    assert 40 <= r.score <= 60
    assert not r.suspicious


def test_typosquat_penalty():
    reg = RegistryInfo(name="axois", ecosystem="npm", found=False, error="offline mode")
    r = _make("axois", "npm", reg, typosquat="axios")
    assert r.suspicious
    assert r.score < 30


def test_not_found_zero():
    reg = RegistryInfo(name="nope", ecosystem="npm", found=False, error="404")
    r = _make("nope", "npm", reg)
    assert r.score == 0
    assert r.suspicious
    assert "package not found in registry" in r.flags


def test_license_deny_policy():
    reg = RegistryInfo(name="pkg", ecosystem="npm", license="GPL-3.0", found=True)
    dep = Dependency(name="pkg", version="1.0.0", ecosystem="npm", manifest="m")
    report = HealthReport(dependency=dep, registry=reg)
    report = compute_score(report, cfg={"deny_licenses": ["gpl-3.0"]})
    assert report.suspicious
    assert any("denied by policy" in f for f in report.flags)


def test_license_allow_policy():
    reg = RegistryInfo(name="pkg", ecosystem="npm", license="GPL-3.0", found=True)
    dep = Dependency(name="pkg", version="1.0.0", ecosystem="npm", manifest="m")
    report = HealthReport(dependency=dep, registry=reg)
    report = compute_score(report, cfg={"allow_licenses": ["mit", "apache-2.0"]})
    assert any("not in allowlist" in f for f in report.flags)
