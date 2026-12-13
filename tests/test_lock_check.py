"""Tests for the lock-check command."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from depdrift.cli import main


def _write(path: Path, data) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def test_lock_check_no_drift(tmp_path):
    _write(tmp_path / "package.json", {"dependencies": {"react": "^18.2.0"}})
    _write(
        tmp_path / "package-lock.json",
        {
            "name": "x",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"react": "^18.2.0"}},
                "node_modules/react": {"version": "18.2.0"},
            },
        },
    )
    runner = CliRunner()
    result = runner.invoke(main, ["lock-check", str(tmp_path)])
    assert result.exit_code == 0
    assert "No drift detected." in result.output


def test_lock_check_missing_from_lockfile(tmp_path):
    _write(tmp_path / "package.json", {"dependencies": {"react": "^18.2.0", "lodash": "^4.17.21"}})
    _write(
        tmp_path / "package-lock.json",
        {
            "name": "x",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"react": "^18.2.0"}},
                "node_modules/react": {"version": "18.2.0"},
            },
        },
    )
    runner = CliRunner()
    result = runner.invoke(main, ["lock-check", str(tmp_path)])
    assert result.exit_code == 1
    assert "npm/lodash" in result.output


def test_lock_check_extra_in_lockfile(tmp_path):
    _write(tmp_path / "package.json", {"dependencies": {"react": "^18.2.0"}})
    _write(
        tmp_path / "package-lock.json",
        {
            "name": "x",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"react": "^18.2.0", "lodash": "^4.17.21"}},
                "node_modules/react": {"version": "18.2.0"},
                "node_modules/lodash": {"version": "4.17.21"},
            },
        },
    )
    runner = CliRunner()
    result = runner.invoke(main, ["lock-check", str(tmp_path)])
    assert result.exit_code == 1
    assert "npm/lodash" in result.output


def test_lock_check_no_lockfile(tmp_path):
    _write(tmp_path / "package.json", {"dependencies": {"react": "^18.2.0"}})
    runner = CliRunner()
    result = runner.invoke(main, ["lock-check", str(tmp_path)])
    assert result.exit_code == 2
    assert "No supported lockfile" in result.output


def test_lock_check_json_schema_version(tmp_path):
    _write(tmp_path / "package.json", {"dependencies": {"react": "^18.2.0"}})
    _write(
        tmp_path / "package-lock.json",
        {
            "name": "x",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"react": "^18.2.0"}},
                "node_modules/react": {"version": "18.2.0"},
            },
        },
    )
    runner = CliRunner()
    result = runner.invoke(main, ["lock-check", str(tmp_path), "-f", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["schema_version"] == "1.0"
