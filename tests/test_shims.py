from pathlib import Path

import depdrift.dependencies
import depdrift.deps
import depdrift.inventory
import depdrift.normalizer
import depdrift.services
import depdrift.update
import depdrift.urgency
from depdrift.cli import _lock_drift


def test_shims_importable():
    assert depdrift.dependencies is not None
    assert depdrift.deps is not None
    assert depdrift.inventory is not None
    assert depdrift.normalizer is not None
    assert depdrift.services is not None
    assert depdrift.update is not None
    assert depdrift.urgency is not None


def test_lock_drift_no_manifests(tmp_path: Path):
    result = _lock_drift(tmp_path)
    assert result["manifests"] == []
    assert result["lockfiles"] == []
    assert result["missing_from_lockfile"] == []
    assert result["extra_in_lockfile"] == []


def test_lock_drift_with_manifest_and_lockfile(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "^18.2.0", "lodash": "^4.17.21"}}',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        '{"name": "x", "lockfileVersion": 3, "packages": {"": {"dependencies": {"react": "^18.2.0"}}, "node_modules/react": {"version": "18.2.0"}}}',
        encoding="utf-8",
    )
    result = _lock_drift(tmp_path)
    assert "npm/react" not in [(x["ecosystem"], x["name"]) for x in result["missing_from_lockfile"]]
    assert ("npm", "lodash") in [
        (x["ecosystem"], x["name"]) for x in result["missing_from_lockfile"]
    ]
