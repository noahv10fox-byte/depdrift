from pathlib import Path

from depdrift.conflicts import find_conflicts


def test_find_conflicts_empty(tmp_path: Path):
    result = find_conflicts(tmp_path)
    assert result["conflicts"] == []
    assert result["errors"] == []
    assert result["schema_version"] == "1.0"


def test_find_conflicts_repeated_and_conflicting(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "^18.0.0"}}', encoding="utf-8"
    )
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "package.json").write_text(
        '{"dependencies": {"react": "^17.0.0"}}', encoding="utf-8"
    )
    result = find_conflicts(tmp_path)
    assert len(result["conflicts"]) == 1
    assert result["conflicts"][0]["ecosystem"] == "npm"
    assert result["conflicts"][0]["name"] == "react"
    assert result["conflicts"][0]["conflicting"] is True


def test_find_conflicts_broken_manifest(tmp_path: Path):
    (tmp_path / "package.json").write_text("{not json", encoding="utf-8")
    result = find_conflicts(tmp_path)
    assert len(result["errors"]) == 1
