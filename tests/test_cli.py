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
    assert "0.12.0" in res.output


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


def test_manifest_discovery_skips_vendor_and_build_outputs(tmp_path):
    from depdrift.cli import _collect_manifests

    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"react": "18.0.0"}}),
        encoding="utf-8",
    )
    for folder in ("vendor", "target", "dist"):
        nested = tmp_path / folder
        nested.mkdir()
        (nested / "package.json").write_text(
            json.dumps({"dependencies": {"unrelated": "1.0.0"}}),
            encoding="utf-8",
        )
    assert _collect_manifests(tmp_path) == [tmp_path / "package.json"]


def test_scan_json_offline(tmp_path):
    root = _make_project(tmp_path)
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(root), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert isinstance(data, list)
    assert any(d["name"] == "lodash" for d in data)


def test_scan_min_score_fails(tmp_path):
    root = _make_project(tmp_path)
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(root), "--no-network", "--min-score", "100"])
    assert res.exit_code == 1


def test_vulnerability_queries_require_a_resolved_or_exact_version():
    from depdrift.models import Dependency
    from depdrift.versions import known_package_version

    assert known_package_version(Dependency("pkg", "1.2.3", "npm", "package.json")) == "1.2.3"
    assert (
        known_package_version(Dependency("pkg", "==1.2.3", "pypi", "requirements.txt")) == "1.2.3"
    )
    assert known_package_version(Dependency("pkg", "==1.0", "pypi", "requirements.txt")) == "1.0"
    assert known_package_version(Dependency("pkg", ">=1.2.3", "pypi", "requirements.txt")) is None
    assert known_package_version(Dependency("pkg", "1.2.3", "cargo", "Cargo.toml")) is None
    assert known_package_version(Dependency("pkg", "=1.2.3", "cargo", "Cargo.toml")) == "1.2.3"
    assert known_package_version(Dependency("example.com/pkg", "v1.2.3", "go", "go.mod")) is None
    assert (
        known_package_version(
            Dependency("pkg", "*", "npm", "package-lock.json", resolved_version="*")
        )
        is None
    )
    assert (
        known_package_version(
            Dependency("pkg", "1.2.3", "pypi", "poetry.lock", resolved_version="*")
        )
        is None
    )


def test_pypi_allowlist_matches_normalized_project_names(tmp_path):
    from depdrift.cli import _scan

    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["Foo_Bar>=1.0"]\n',
        encoding="utf-8",
    )
    reports = _scan(
        tmp_path,
        no_network=True,
        use_cache=False,
        ecosystem_filter=None,
        cfg={"allowlist": ["foo.bar"]},
    )
    assert reports == []


def test_min_score_does_not_fail_for_local_workspace_dependency(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"local-lib": "workspace:*"}}), encoding="utf-8"
    )
    res = CliRunner().invoke(
        main, ["scan", str(tmp_path), "--no-network", "--min-score", "100", "-f", "json"]
    )
    assert res.exit_code == 0


def test_min_score_fails_for_unverified_remote_source(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"remote-lib": "git+https://example.test/lib.git"}}),
        encoding="utf-8",
    )
    res = CliRunner().invoke(
        main, ["scan", str(tmp_path), "--no-network", "--min-score", "100", "-f", "json"]
    )
    assert res.exit_code == 1


def test_badge_uses_scored_registry_data(monkeypatch, tmp_path):
    root = _make_project(tmp_path)
    from depdrift.models import Dependency, HealthReport, RegistryInfo

    report = HealthReport(
        dependency=Dependency("lodash", "4.17.20", "npm", str(root / "package.json")),
        registry=RegistryInfo("lodash", "npm", found=True),
        score=82,
    )
    calls = []

    def fake_scan(*args, **kwargs):
        calls.append(args[1])
        return [report]

    monkeypatch.setattr("depdrift.cli._scan", fake_scan)
    runner = CliRunner()
    res = runner.invoke(main, ["badge", str(root)])
    assert res.exit_code == 0
    assert "depdrift-82" in res.output
    assert calls == [False]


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
        '{"name":"t","dependencies":{"lodash":"4.17.20"}}', encoding="utf-8"
    )
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "--no-lockfiles"])
    assert res.exit_code == 0


def test_offline_cve_cache(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"lodash":"4.17.20"}}', encoding="utf-8"
    )
    # prime the CVE cache as if previously fetched online
    cache.set_cves(
        "npm",
        "lodash",
        "4.17.20",
        [{"id": "CVE-CACHED", "severity": "HIGH", "summary": "cached", "fixed_version": "4.17.21"}],
    )
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    assert "CVE-CACHED" in res.stdout


def test_transitive_provenance(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"foo":"1.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "t",
                "lockfileVersion": 2,
                "packages": {
                    "": {"dependencies": {"foo": "1.0.0"}},
                    "node_modules/foo": {"version": "1.0.0"},
                    "node_modules/foo/node_modules/bar": {"version": "2.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    bar = next(d for d in data if d["name"] == "bar")
    assert bar["transitive"] is True
    assert "foo" in bar["required_by"]


def test_transitive_lockfile(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"t","dependencies":{"foo":"1.0.0"}}', encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "t",
                "lockfileVersion": 2,
                "packages": {
                    "": {"dependencies": {"foo": "1.0.0"}},
                    "node_modules/foo": {"version": "1.0.0"},
                    "node_modules/foo/node_modules/bar": {"version": "2.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    # default: includes transitive dep 'bar'
    res = runner.invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    names = {d["name"] for d in data}
    assert "foo" in names
    assert "bar" in names
    # --no-lockfiles: only direct dep 'foo'
    res2 = runner.invoke(
        main, ["scan", str(tmp_path), "--no-network", "--no-lockfiles", "-f", "json"]
    )
    assert res2.exit_code == 0
    data2 = json.loads(res2.stdout)
    names2 = {d["name"] for d in data2}
    assert "foo" in names2
    assert "bar" not in names2


def test_scan_empty_json_is_valid(tmp_path):
    res = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-network", "-f", "json"])
    assert res.exit_code == 0
    assert json.loads(res.stdout) == []


def test_top_zero_does_not_skip_min_score(tmp_path):
    root = _make_project(tmp_path)
    try:
        runner = CliRunner(mix_stderr=False)
    except TypeError:
        runner = CliRunner()
    res = runner.invoke(
        main, ["scan", str(root), "--no-network", "--top", "0", "--min-score", "100", "-f", "json"]
    )
    assert res.exit_code == 1
    assert json.loads(res.stdout) == []


def test_invalid_ecosystem_is_rejected(tmp_path):
    res = CliRunner().invoke(main, ["scan", str(tmp_path), "--ecosystem", "npn"])
    assert res.exit_code == 2


def test_table_output_file_is_written(tmp_path):
    root = _make_project(tmp_path)
    output = tmp_path / "report.txt"
    res = CliRunner().invoke(main, ["scan", str(root), "--no-network", "-o", str(output)])
    assert res.exit_code == 0
    assert "Package" in output.read_text(encoding="utf-8")


def test_scan_refuses_to_overwrite_manifest_with_report(tmp_path):
    root = _make_project(tmp_path)
    manifest = root / "package.json"
    original = manifest.read_text(encoding="utf-8")
    result = CliRunner().invoke(
        main, ["scan", str(root), "--no-network", "-f", "json", "-o", str(manifest)]
    )
    assert result.exit_code == 1
    assert "refusing to overwrite" in result.output
    assert manifest.read_text(encoding="utf-8") == original


def test_bad_config_is_reported(tmp_path):
    config = tmp_path / "bad.json"
    config.write_text("[]", encoding="utf-8")
    res = CliRunner().invoke(main, ["scan", str(tmp_path), "--config", str(config)])
    assert res.exit_code == 1
    assert "JSON object" in res.output


def test_invalid_rule_ecosystem_is_reported_without_traceback(tmp_path):
    config = tmp_path / "bad-rules.json"
    config.write_text(json.dumps({"rules": [{"ecosystem": []}]}), encoding="utf-8")
    result = CliRunner().invoke(
        main, ["scan", str(tmp_path), "--config", str(config), "-f", "json"]
    )
    assert result.exit_code == 1
    assert "rules[0].ecosystem is not supported" in result.output


def test_diff_exits_nonzero_on_regression(tmp_path, monkeypatch):
    from depdrift import cli
    from depdrift.models import Dependency, HealthReport

    report = HealthReport(
        dependency=Dependency("pkg", "1.0.0", "npm", "package.json"),
        score=40,
    )
    monkeypatch.setattr(cli, "_scan", lambda *args, **kwargs: [report])
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            [
                {
                    "name": "pkg",
                    "ecosystem": "npm",
                    "version": "1.0.0",
                    "score": 90,
                }
            ]
        ),
        encoding="utf-8",
    )
    res = CliRunner().invoke(main, ["diff", str(tmp_path), "--baseline", str(baseline)])
    assert res.exit_code == 1
    assert "Regressions" in res.output


def test_diff_detects_go_module_case_variant_as_new(tmp_path, monkeypatch):
    from depdrift import cli
    from depdrift.models import Dependency, HealthReport

    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            [
                {
                    "name": "example.com/Foo",
                    "ecosystem": "go",
                    "version": "v1.0.0",
                    "score": 80,
                }
            ]
        ),
        encoding="utf-8",
    )
    current = [
        HealthReport(
            dependency=Dependency(name, "v1.0.0", "go", "go.mod"),
            score=80,
        )
        for name in ("example.com/Foo", "example.com/foo")
    ]
    monkeypatch.setattr(cli, "_scan", lambda *args, **kwargs: current)

    result = CliRunner().invoke(main, ["diff", str(tmp_path), "--baseline", str(baseline)])
    assert result.exit_code == 0
    assert "New dependencies" in result.output
    assert "example.com/foo" in result.output


def test_diff_detects_dependency_source_change(tmp_path, monkeypatch):
    from depdrift import cli
    from depdrift.models import Dependency, HealthReport

    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            [
                {
                    "name": "same-package",
                    "ecosystem": "cargo",
                    "version": "1.0.0",
                    "source": "git",
                    "score": 80,
                }
            ]
        ),
        encoding="utf-8",
    )
    current = [
        HealthReport(
            dependency=Dependency("same-package", "1.0.0", "cargo", "Cargo.toml"),
            score=80,
        )
    ]
    monkeypatch.setattr(cli, "_scan", lambda *args, **kwargs: current)

    result = CliRunner().invoke(main, ["diff", str(tmp_path), "--baseline", str(baseline)])
    assert result.exit_code == 0
    assert "New dependencies" in result.output
    assert "Removed dependencies" in result.output


def test_init_hook_does_not_overwrite_existing_hook(tmp_path):
    import subprocess

    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    hook_dir = tmp_path / ".git" / "hooks"
    hook_dir.mkdir(parents=True, exist_ok=True)
    hook = hook_dir / "pre-commit"
    hook.write_text("custom hook", encoding="utf-8")
    res = CliRunner().invoke(main, ["init-hook", str(tmp_path)])
    assert res.exit_code == 1
    assert hook.read_text(encoding="utf-8") == "custom hook"


def test_lotl_save_baseline_learns_events_once(tmp_path):
    events = tmp_path / "events.json"
    events.write_text(
        json.dumps(
            [
                {
                    "timestamp": "2026-12-01T00:00:00Z",
                    "host": "ws-1",
                    "account": "a",
                    "image": "C:/Windows/System32/cmd.exe",
                    "command_line": "cmd.exe /c whoami",
                },
                {
                    "timestamp": "2026-12-01T00:00:01Z",
                    "host": "ws-1",
                    "account": "a",
                    "image": "C:/Windows/System32/cmd.exe",
                    "command_line": "cmd.exe /c whoami",
                },
            ]
        ),
        encoding="utf-8",
    )
    baseline = tmp_path / "baseline.json"
    result = CliRunner().invoke(
        main,
        ["lotl", "--events", str(events), "--save-baseline", str(baseline), "-f", "json"],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(baseline.read_text(encoding="utf-8"))
    # Two events on the same (host, account, binary) key must count as two, not four.
    assert max(data["occurrences"].values()) == 2
