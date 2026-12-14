from __future__ import annotations

from pathlib import Path

from depdrift.updates import update_decision, version_change_type


def test_empty_inputs():
    result = update_decision(None, None)
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []
    assert result["unchanged"] == 0
    assert result["update_now"] is False
    assert result["can_wait"] is True
    assert result["decision"] == "can wait"


def test_identical_scans():
    data = [{"name": "react", "ecosystem": "npm", "version": "18.0.0", "score": 90}]
    result = update_decision(data, [dict(data[0])])
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []
    assert result["unchanged"] == 1
    assert result["update_now"] is False
    assert result["can_wait"] is True


def test_missing_version():
    base = [{"name": "foo", "ecosystem": "pypi", "score": 50}]
    current = [{"name": "foo", "ecosystem": "pypi", "score": 60}]
    result = update_decision(base, current)
    assert len(result["changed"]) == 1
    assert result["changed"][0]["old_version"] is None
    assert result["changed"][0]["new_version"] is None
    assert result["changed"][0]["version_change"] == "unknown"


def test_broken_file(tmp_path: Path):
    bad = tmp_path / "broken.json"
    bad.write_text("{not json", encoding="utf-8")
    result = update_decision(bad, [])
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []
    assert result["update_now"] is False


def test_new_cve_requires_update():
    base = [{"name": "x", "ecosystem": "pypi", "version": "1.0", "score": 80, "cves": []}]
    current = [
        {
            "name": "x",
            "ecosystem": "pypi",
            "version": "1.1",
            "score": 80,
            "cves": [{"id": "CVE-2"}],
        }
    ]
    result = update_decision(base, current)
    assert result["update_now"] is True
    assert result["can_wait"] is False
    assert any("CVE-2" in reason for reason in result["reasons"])


def test_score_drop_requires_update():
    base = [{"name": "x", "ecosystem": "pypi", "version": "1.0", "score": 80}]
    current = [{"name": "x", "ecosystem": "pypi", "version": "1.0", "score": 70}]
    result = update_decision(base, current)
    assert result["update_now"] is True
    assert result["changed"][0]["score_delta"] == -10


def test_version_change_type():
    assert version_change_type("1.0.0", "2.0.0") == "major"
    assert version_change_type("1.0.0", "1.1.0") == "minor"
    assert version_change_type("1.0.0", "1.0.1") == "patch"
    assert version_change_type("1.0.0", "1.0.0") == "none"
    assert version_change_type(None, "1.0.0") == "unknown"


def test_no_dependencies_project_like_empty():
    result = update_decision([], [])
    assert result["update_now"] is False
    assert result["reasons"] == ["no dependency changes; can wait"]


def test_added_healthy_and_removed_and_unhealthy():
    base = [{"name": "a", "ecosystem": "npm", "version": "1.0", "score": 80}]
    current = [
        {"name": "b", "ecosystem": "npm", "version": "2.0", "score": 90},
        {"name": "c", "ecosystem": "npm", "version": "3.0", "score": 50},
    ]
    result = update_decision(base, current)
    assert result["update_now"] is True
    assert any("new unhealthy dependency" in r for r in result["reasons"])
    # removed dependency reason
    assert any("dependencies removed" in r for r in result["reasons"])

    base2 = []
    current2 = [{"name": "d", "ecosystem": "npm", "version": "1.0", "score": 90}]
    result2 = update_decision(base2, current2)
    assert result2["update_now"] is False
    assert any("new dependencies added" in r for r in result2["reasons"])
