import json
from pathlib import Path

from click.testing import CliRunner

from depdrift import cache
from depdrift.cli import main


def _make_project(tmp_path: Path) -> Path:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"lodash": "4.17.20"}}),
        encoding="utf-8",
    )
    return tmp_path


def test_version():
    runner = CliRunner()
    res = runner.invoke(main, ["--version"])
    assert res.exit_code == 0
    assert "0.2.0" in res.output


def test_banner_present(tmp_path):
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network"])
    assert "#" in res.output
    assert "dev by 15 yrs old student" in res.output


def test_scan_no_manifests(tmp_path):
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network"])
    assert res.exit_code == 0
    assert "No supported manifests" in res.output or "No dependencies" in res.output


def test_scan_json_offline(tmp_path):
    root = _make_project(tmp_path)
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(root), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    data = json.loads(res.output[res.output.index("[") :])
    assert isinstance(data, list)
    assert any(d["name"] == "lodash" for d in data)


def test_scan_min_score_fails(tmp_path):
    root = _make_project(tmp_path)
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(root), "--no-network", "--min-score", "100"])
    assert res.exit_code == 1


def test_badge_offline(tmp_path):
    root = _make_project(tmp_path)
    runner = CliRunner()
    res = runner.invoke(main, ["badge", str(root)])
    assert res.exit_code == 0
    assert "shields.io" in res.output


def test_fix_no_suggestions_offline(tmp_path):
    root = _make_project(tmp_path)
    runner = CliRunner()
    res = runner.invoke(main, ["fix", str(root), "--no-network"])
    # network disabled -> no latest version -> no suggestions
    assert res.exit_code == 0


def test_cache_clear():
    runner = CliRunner()
    res = runner.invoke(main, ["cache-clear"])
    assert res.exit_code == 0
    assert "Cleared" in res.output


def test_no_lockfiles_flag(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"lodash":"4.17.20"}}', encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "--no-lockfiles"])
    assert res.exit_code == 0


def test_offline_cve_cache(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"lodash":"4.17.20"}}', encoding="utf-8")
    # prime the CVE cache as if previously fetched online
    cache.set_cves("npm", "lodash", "4.17.20", [
        {"id": "CVE-CACHED", "severity": "HIGH",
         "summary": "cached", "fixed_version": "4.17.21"}
    ])
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    assert "CVE-CACHED" in res.output


def test_transitive_provenance(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"foo":"1.0.0"}}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "t",
        "lockfileVersion": 2,
        "packages": {
            "": {"dependencies": {"foo": "1.0.0"}},
            "node_modules/foo": {"version": "1.0.0"},
            "node_modules/foo/node_modules/bar": {"version": "2.0.0"},
        }
    }), encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    data = json.loads(res.output[res.output.index("["):])
    bar = next(d for d in data if d["name"] == "bar")
    assert bar["transitive"] is True
    assert "foo" in bar["required_by"]


def test_transitive_lockfile(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"foo":"1.0.0"}}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "t",
        "lockfileVersion": 2,
        "packages": {
            "": {"dependencies": {"foo": "1.0.0"}},
            "node_modules/foo": {"version": "1.0.0"},
            "node_modules/foo/node_modules/bar": {"version": "2.0.0"},
        }
    }), encoding="utf-8")
    runner = CliRunner()
    # default: includes transitive dep 'bar'
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    data = json.loads(res.output[res.output.index("["):])
    names = {d["name"] for d in data}
    assert "foo" in names
    assert "bar" in names
    # --no-lockfiles: only direct dep 'foo'
    res2 = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "--no-lockfiles", "-f", "json"])
    assert res2.exit_code == 0
    data2 = json.loads(res2.output[res2.output.index("["):])
    names2 = {d["name"] for d in data2}
    assert "foo" in names2
    assert "bar" not in names2
