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


def test_registry_lookup_failure_is_unknown_not_missing():
    reg = RegistryInfo(name="pkg", ecosystem="npm", found=None, error="timeout")
    report = _make("pkg", "npm", reg)
    assert report.score > 0
    assert "package not found in registry" not in report.flags
    assert any("registry lookup failed" in flag for flag in report.flags)


def test_missing_registry_status_is_unknown_not_missing():
    reg = RegistryInfo(name="pkg", ecosystem="npm", found=None, error=None)
    report = _make("pkg", "npm", reg)
    assert report.score > 0
    assert report.suspicious is False
    assert "package not found in registry" not in report.flags
    assert "registry data unavailable" in report.flags


def test_absent_registry_object_is_unknown_not_missing():
    dep = Dependency("pkg", "1.0.0", "npm", "m")
    report = compute_score(HealthReport(dependency=dep))
    assert report.score > 0
    assert report.suspicious is False
    assert "registry data unavailable" in report.flags


def test_offline_cve_and_yanked_signals_are_neutral():
    reg = RegistryInfo(name="pkg", ecosystem="npm", found=None, error="offline mode")
    report = _make("pkg", "npm", reg)
    values = {signal.key: signal.value for signal in report.signals}
    assert values["cve"] == 0.5
    assert values["yanked"] == 0.5


def test_unknown_maintainer_count_is_neutral_and_labeled_unknown():
    reg = RegistryInfo("pkg", "pypi", found=True, maintainers_known=False)
    report = _make("pkg", "pypi", reg)
    signal = next(signal for signal in report.signals if signal.key == "maintainers")
    assert signal.value == 0.5
    assert signal.detail == "unknown"


def test_missing_release_date_is_neutral_not_zero():
    reg = RegistryInfo("pkg", "npm", found=True, published_at=None)
    report = _make("pkg", "npm", reg)
    signal = next(signal for signal in report.signals if signal.key == "recency")
    assert signal.value == 0.5
    assert "recency: unknown -> 0.5" in report.explain
    assert "no release date available" not in report.flags


def test_invalid_registry_score_metadata_is_treated_as_unknown():
    reg = RegistryInfo(
        "pkg",
        "npm",
        found=True,
        weekly_downloads="unknown",
        license={"type": "MIT"},
    )
    report = _make("pkg", "npm", reg)
    signals = {signal.key: signal for signal in report.signals}
    assert signals["popularity"].value == 0.5
    assert signals["popularity"].detail == "unknown"
    assert signals["license"].value == 0.5
    assert signals["license"].detail == "unknown"


def test_safe_install_script_is_not_automatically_suspicious():
    reg = RegistryInfo(
        name="pkg",
        ecosystem="npm",
        found=True,
        license="MIT",
        install_scripts=["postinstall: echo ready"],
    )
    report = _make("pkg", "npm", reg)
    assert report.suspicious is False
    assert not any("install scripts -" in line for line in report.explain)


def test_known_malware_detection_is_version_scoped():
    compromised = HealthReport(
        dependency=Dependency("event-stream", "3.3.6", "npm", "package.json"),
        registry=RegistryInfo("event-stream", "npm", found=True),
    )
    compute_score(compromised)
    safe_version = HealthReport(
        dependency=Dependency("event-stream", "4.0.0", "npm", "package.json"),
        registry=RegistryInfo("event-stream", "npm", found=True),
    )
    compute_score(safe_version)
    assert "KNOWN MALICIOUS PACKAGE" in compromised.flags
    assert "KNOWN MALICIOUS PACKAGE" not in safe_version.flags
