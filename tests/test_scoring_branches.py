from datetime import datetime, timedelta, timezone

from depdrift.models import Dependency, HealthReport, RegistryInfo
from depdrift.scoring import compute_score


def make_dep(name="react", eco="npm"):
    return Dependency(name=name, version="1.0.0", ecosystem=eco, manifest="m.json")


def test_score_offline():
    reg = RegistryInfo(name="react", ecosystem="npm", error="offline mode")
    report = HealthReport(dependency=make_dep(), registry=reg)
    compute_score(report)
    assert report.score >= 0


def test_score_local():
    reg = RegistryInfo(name="react", ecosystem="npm", error="local dependency")
    report = HealthReport(dependency=make_dep(), registry=reg)
    compute_score(report)
    assert report.score >= 0


def test_score_non_registry():
    reg = RegistryInfo(name="react", ecosystem="npm", error="non-registry dependency source")
    report = HealthReport(dependency=make_dep(), registry=reg)
    compute_score(report)
    assert report.score >= 0


def test_score_unavailable():
    reg = RegistryInfo(name="react", ecosystem="npm", found=None, error="boom")
    report = HealthReport(dependency=make_dep(), registry=reg)
    compute_score(report)
    assert report.score >= 0


def test_score_full_registry():
    reg = RegistryInfo(
        name="react",
        ecosystem="npm",
        found=True,
        latest_version="1.0.0",
        published_at=datetime.now(timezone.utc) - timedelta(days=10),
        maintainers=[],
        maintainers_known=True,
        weekly_downloads=50,
        downloads_known=True,
        license="MIT",
        license_known=True,
        yanked=False,
        yanked_known=True,
    )
    report = HealthReport(dependency=make_dep(), registry=reg)
    compute_score(report)
    assert report.score >= 0


def test_score_old_release():
    reg = RegistryInfo(
        name="react",
        ecosystem="npm",
        found=True,
        latest_version="1.0.0",
        published_at=datetime.now(timezone.utc) - timedelta(days=500),
        maintainers=[],
        maintainers_known=True,
        weekly_downloads=1000000,
        downloads_known=True,
        license="MIT",
        license_known=True,
        yanked=False,
        yanked_known=True,
    )
    report = HealthReport(dependency=make_dep(), registry=reg)
    compute_score(report)
    assert report.score >= 0
