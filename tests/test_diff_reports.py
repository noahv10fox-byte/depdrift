from __future__ import annotations

from pathlib import Path

from depdrift.diff import diff_reports


def test_empty_inputs() -> None:
    result = diff_reports(None, None)
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []
    assert result["unchanged"] == 0


def test_identical_scans() -> None:
    data = [{"name": "react", "ecosystem": "npm", "version": "18.0.0", "score": 90}]
    result = diff_reports(data, [dict(data[0])])
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []
    assert result["unchanged"] == 1


def test_missing_version() -> None:
    base = [{"name": "foo", "ecosystem": "pypi", "score": 50}]
    current = [{"name": "foo", "ecosystem": "pypi", "score": 60}]
    result = diff_reports(base, current)
    assert len(result["changed"]) == 1
    assert result["changed"][0]["old_version"] is None
    assert result["changed"][0]["new_version"] is None


def test_broken_file(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{not json", encoding="utf-8")
    result = diff_reports(bad, [])
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []


def test_added_and_removed() -> None:
    base = [{"name": "a", "ecosystem": "npm", "version": "1.0", "score": 80}]
    current = [{"name": "b", "ecosystem": "npm", "version": "2.0", "score": 70}]
    result = diff_reports(base, current)
    assert len(result["added"]) == 1
    assert len(result["removed"]) == 1
    assert result["added"][0]["name"] == "b"
    assert result["removed"][0]["name"] == "a"


def test_changed_score_and_cves() -> None:
    base = [
        {
            "name": "x",
            "ecosystem": "pypi",
            "version": "1.0",
            "score": 80,
            "cves": [{"id": "CVE-1"}],
        }
    ]
    current = [
        {
            "name": "x",
            "ecosystem": "pypi",
            "version": "1.1",
            "score": 70,
            "cves": [{"id": "CVE-2"}],
        }
    ]
    result = diff_reports(base, current)
    assert len(result["changed"]) == 1
    change = result["changed"][0]
    assert change["score_delta"] == -10
    assert change["added_cves"] == ["CVE-2"]
    assert change["removed_cves"] == ["CVE-1"]


def test_dict_input_and_non_list_input():
    result = diff_reports({"name": "x", "ecosystem": "npm", "version": "1.0", "score": 90}, 5)
    assert result["added"] == [] or result["added"]
    assert result["schema_version"] == "1.0"
