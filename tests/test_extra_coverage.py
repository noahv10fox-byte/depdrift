"""Extra coverage for small modules and entry point."""

from __future__ import annotations

import runpy

import pytest

from depdrift import cache


def test_main_module_runs_version(monkeypatch):
    monkeypatch.setattr("sys.argv", ["depdrift", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("depdrift.__main__", run_name="__main__")
    assert exc.value.code == 0


def test_cache_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path / "cache")
    cache.set("npm", "react", {"name": "react", "found": True})
    assert cache.get("npm", "react")["name"] == "react"
    cache.clear()
    assert cache.get("npm", "react") is None


def test_cache_expired(tmp_path, monkeypatch):
    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path / "cache")
    cache.set("npm", "react", {"name": "react"})
    import time

    time.sleep(0.01)
    assert cache.get("npm", "react", ttl=0) is None


@pytest.mark.parametrize(
    "cls_name,ecosystem",
    [
        ("NpmRegistry", "npm"),
        ("PyPIRegistry", "pypi"),
        ("CratesRegistry", "crates"),
        ("GoRegistry", "go"),
    ],
)
def test_registry_fetch_cached_offline(cls_name, ecosystem):
    import importlib

    mod = importlib.import_module(
        f"depdrift.registries.{ecosystem if ecosystem != 'crates' else 'crates'}"
    )
    cls = getattr(mod, cls_name)
    reg = cls()
    info = reg.fetch_cached("not-a-real-package-xyz", use_cache=False, allow_network=False)
    assert info is not None
    assert info.found is None or info.found is False


def test_is_safe_package_name():
    from depdrift.registries.base import is_safe_package_name

    assert is_safe_package_name("react")
    assert not is_safe_package_name("")
    assert not is_safe_package_name("../evil")


def test_lotl_demo_cli():
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    result = runner.invoke(main, ["lotl", "--demo"])
    assert result.exit_code == 0


def test_lotl_examples_cli(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "lotl",
            "--events",
            "examples/lotl/events.jsonl",
            "--baseline-file",
            "examples/lotl/baseline.json",
            "--allow",
            "examples/lotl/allowlist.json",
            "--dedupe",
            "-f",
            "sarif",
            "-o",
            str(tmp_path / "lotl.sarif"),
        ],
    )
    assert result.exit_code == 0
    assert (tmp_path / "lotl.sarif").stat().st_size > 0


def test_scan_examples(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    for path in ("examples/demo", "examples/tiny", "examples/npmtest"):
        result = runner.invoke(
            main, ["scan", path, "--no-network", "-f", "json", "-o", str(tmp_path / "out.json")]
        )
        assert result.exit_code == 0, result.output


def test_unknown_option():
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    result = runner.invoke(main, ["scan", ".", "--nope"])
    assert result.exit_code != 0
    assert "no such option" in result.output.lower() or "usage" in result.output.lower()


def test_missing_manifest_path():
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    result = runner.invoke(main, ["scan", "does-not-exist"])
    assert result.exit_code != 0


def _fake_response(status=200, payload=None):
    class R:
        status_code = status
        ok = status < 400

        def raise_for_status(self):
            if status >= 400:
                raise RuntimeError(f"HTTP {status}")

        def json(self):
            return payload if payload is not None else {}

    return R()


def test_npm_fetch_success(monkeypatch):
    from depdrift.registries import npm

    payload = {
        "dist-tags": {"latest": "1.0.0"},
        "description": "desc",
        "license": "MIT",
        "maintainers": [{"name": "a", "email": "a@x.com"}],
        "time": {"1.0.0": "2024-01-01T00:00:00Z", "created": "2023-01-01T00:00:00Z"},
        "versions": {"1.0.0": {"scripts": {"install": "echo hi"}, "license": "MIT"}},
    }

    monkeypatch.setattr(
        "depdrift.registries.npm.requests.get", lambda *a, **k: _fake_response(200, payload)
    )
    info = npm.NpmRegistry().fetch("react")
    assert info.found is True
    assert info.latest_version == "1.0.0"


def test_pypi_fetch_success(monkeypatch):
    from depdrift.registries import pypi

    payload = {
        "info": {
            "version": "1.0.0",
            "summary": "desc",
            "license": "MIT",
            "project_urls": {"Source": "https://x"},
        },
        "releases": {"1.0.0": [{"yanked": False, "upload_time_iso_8601": "2024-01-01T00:00:00Z"}]},
    }

    monkeypatch.setattr(
        "depdrift.registries.pypi.requests.get", lambda *a, **k: _fake_response(200, payload)
    )
    info = pypi.PyPIRegistry().fetch("requests")
    assert info.found is True
    assert info.latest_version == "1.0.0"


def test_pyproject_parser_variants(tmp_path):
    from depdrift.parsers.pyproject import PyProjectParser

    content = """
[project]
dependencies = ["requests>=2.0", "local @ file:///tmp/x"]
[project.optional-dependencies]
dev = ["pytest"]

[tool.poetry.dependencies]
python = "^3.10"
flask = "2.0"
foo = {version = "1.0", git = "https://example.com/foo.git"}
bar = {path = "../bar"}
baz = {url = "https://example.com/baz.whl"}
qux = {source = "private"}

[tool.poetry.group.test.dependencies]
pytest = "^7"
"""
    p = tmp_path / "pyproject.toml"
    p.write_text(content, encoding="utf-8")
    deps = PyProjectParser().parse(str(p))
    names = {d.name for d in deps}
    assert "requests" in names and "flask" in names


def test_cargo_parser(tmp_path):
    from depdrift.parsers.cargo import CargoParser

    content = """
[dependencies]
serde = "1.0"
foo = { version = "0.1", git = "https://example.com/foo.git" }
bar = { path = "../bar" }

[dev-dependencies]
tokio = "1.0"
"""
    p = tmp_path / "Cargo.toml"
    p.write_text(content, encoding="utf-8")
    deps = CargoParser().parse(str(p))
    names = {d.name for d in deps}
    assert "serde" in names and "tokio" in names


def test_gomod_parser(tmp_path):
    from depdrift.parsers.gomod import GoModParser

    content = """
module example.com/foo

go 1.21

require (
    github.com/a/b v1.2.3
    github.com/c/d v0.1.0 // indirect
)

require github.com/e/f v2.0.0

replace github.com/a/b => github.com/x/y v9.9.9
"""
    p = tmp_path / "go.mod"
    p.write_text(content, encoding="utf-8")
    deps = GoModParser().parse(str(p))
    names = {d.name for d in deps}
    assert "github.com/a/b" in names


def test_osv_query(monkeypatch):
    from depdrift.registries import osv

    payload = {
        "vulns": [
            {
                "id": "CVE-1",
                "summary": "bad",
                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                "affected": [
                    {
                        "package": {"name": "react", "ecosystem": "npm"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
                    }
                ],
            }
        ]
    }

    class R:
        status_code = 200
        ok = True

        def raise_for_status(self):
            pass

        def json(self):
            return payload

    monkeypatch.setattr("depdrift.registries.osv.requests.post", lambda *a, **k: R())
    vulns = osv.fetch_cves("react", "npm", "1.0.0")
    assert isinstance(vulns, list)


def test_package_lock_parser(tmp_path):
    import json

    from depdrift.parsers.lockfiles import PackageLockParser

    data = {
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"react": "^18.0.0"}},
            "node_modules/react": {"name": "react", "version": "18.2.0"},
        },
    }
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    deps = PackageLockParser().parse(str(p))
    assert any(d.name == "react" for d in deps)


def test_detect_parsers():
    from depdrift.parsers import detect_parsers

    assert detect_parsers("package.json") is not None


def test_cache_cves(tmp_path, monkeypatch):
    from depdrift import cache

    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path / "cache")
    cache.set_cves("npm", "react", "1.0.0", [{"id": "CVE-1"}])
    assert cache.get_cves("npm", "react", "1.0.0") == [{"id": "CVE-1"}]


def test_cli_extra_commands(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    # badge
    r = runner.invoke(main, ["badge", "examples/demo"])
    assert r.exit_code == 0
    # init-hook (may require git; ignore exit code for coverage)
    runner.invoke(main, ["init-hook", "--path", str(tmp_path)])
    # cache-clear
    r = runner.invoke(main, ["cache-clear"])
    assert r.exit_code == 0


def test_cli_diff_and_baseline(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    runner.invoke(
        main,
        ["scan", "examples/demo", "--no-network", "-f", "json", "-o", str(tmp_path / "a.json")],
    )
    runner.invoke(
        main, ["baseline", "save", str(tmp_path / "a.json"), "--out", str(tmp_path / "base.json")]
    )
    runner.invoke(
        main, ["diff", str(tmp_path / "a.json"), "--baseline", str(tmp_path / "base.json")]
    )
    runner.invoke(main, ["fix", "examples/demo", "--no-network"])


def test_scan_sarif_and_sbom(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    r = runner.invoke(
        main,
        ["scan", "examples/demo", "--no-network", "-f", "sarif", "-o", str(tmp_path / "out.sarif")],
    )
    assert r.exit_code == 0
    r = runner.invoke(
        main,
        ["scan", "examples/demo", "--no-network", "-f", "sbom", "-o", str(tmp_path / "out.sbom")],
    )
    assert r.exit_code == 0


def test_output_helpers(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    runner.invoke(
        main,
        ["scan", "examples/demo", "--no-network", "-f", "json", "-o", str(tmp_path / "out.json")],
    )
    import json

    data = json.loads((tmp_path / "out.json").read_text())
    # reconstruct minimal report not needed; call badge via CLI already
    assert data


def test_registry_fetch_cached_retry_and_cache(monkeypatch, tmp_path):
    from depdrift import cache
    from depdrift.registries import npm

    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path / "cache")
    calls = {"n": 0}

    def fake_fetch(self, name):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        from depdrift.models import RegistryInfo

        return RegistryInfo(name=name, ecosystem="npm", found=True)

    monkeypatch.setattr(npm.NpmRegistry, "fetch", fake_fetch)
    reg = npm.NpmRegistry()
    info = reg.fetch_cached("react", use_cache=False, allow_network=True, retries=1)
    assert info.found is True


def test_registry_fetch_cached_cache_hit(monkeypatch, tmp_path):
    from depdrift import cache
    from depdrift.registries import npm

    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path / "cache")
    reg = npm.NpmRegistry()
    # populate cache by calling set directly
    cache.set(
        reg.ecosystem,
        "react",
        {
            "name": "react",
            "ecosystem": "npm",
            "found": True,
            "latest_version": "1.0.0",
            "published_at": None,
            "first_published_at": None,
            "maintainers": [],
            "maintainers_known": True,
            "weekly_downloads": None,
            "license": None,
            "downloads_known": False,
            "license_known": False,
            "homepage": None,
            "repository": None,
            "description": None,
            "yanked": False,
            "yanked_versions": {},
            "yanked_known": True,
            "error": None,
            "install_scripts": [],
            "install_scripts_by_version": {},
        },
    )
    info = reg.fetch_cached("react", use_cache=True, allow_network=False)
    assert info.found is True


def test_console_report():
    from io import StringIO

    from rich.console import Console

    from depdrift.models import Dependency, HealthReport, RegistryInfo
    from depdrift.output import console_report

    dep = Dependency(name="react", version="1.0.0", ecosystem="npm", manifest="m.json")
    reg = RegistryInfo(name="react", ecosystem="npm", error="offline mode")
    report = HealthReport(
        dependency=dep, registry=reg, score=50, grade="D", flags=["x"], explain=["e"]
    )
    buf = StringIO()
    console_report([report], console=Console(file=buf), explain=True)
    assert "react" in buf.getvalue()


def test_to_sarif_sbom():
    from depdrift.models import Dependency, HealthReport, RegistryInfo
    from depdrift.output import to_sarif, to_sbom

    dep = Dependency(name="react", version="1.0.0", ecosystem="npm", manifest="m.json")
    reg = RegistryInfo(name="react", ecosystem="npm", found=True)
    report = HealthReport(dependency=dep, registry=reg, score=50, grade="D")
    sarif = to_sarif([report], root=".", min_score=60)
    assert "runs" in sarif
    sbom = to_sbom([report])
    assert "components" in sbom


def test_osv_fetch_cves_with_vuln(monkeypatch):
    from depdrift.registries import osv

    payload = {
        "vulns": [
            {
                "id": "CVE-1",
                "summary": "bad",
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
                "affected": [
                    {
                        "package": {"name": "react", "ecosystem": "npm"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
                    }
                ],
            }
        ]
    }

    class R:
        status_code = 200
        ok = True

        def raise_for_status(self):
            pass

        def json(self):
            return payload

    monkeypatch.setattr("depdrift.registries.osv.requests.post", lambda *a, **k: R())
    vulns = osv.fetch_cves("react", "npm", "1.0.0")
    assert isinstance(vulns, list)
    assert vulns and vulns[0].id == "CVE-1"


def test_cli_scan_options(tmp_path):
    from click.testing import CliRunner

    from depdrift.cli import main

    runner = CliRunner()
    for args in (
        ["scan", "examples/demo", "--no-network", "--min-score", "10", "--explain"],
        ["scan", "examples/demo", "--no-network", "--ecosystem", "npm", "--top", "1"],
        ["scan", "examples/demo", "--no-network", "-f", "json"],
        ["scan", "examples/tiny", "--no-network", "--no-lockfiles"],
    ):
        r = runner.invoke(main, args)
        assert r.exit_code == 0, r.output
