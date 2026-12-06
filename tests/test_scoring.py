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
