"""Tests for the pinning report: detect declarations without an exact version."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from depdrift.pinning import SCHEMA_VERSION, find_unpinned, is_exact_pin


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("18.2.0", True),
        ("=18.2.0", True),
        ("v18.2.0", True),
        ("1.2.3-beta.1", True),
        ("^18.2.0", False),
        ("~18.2.0", False),
        (">=18.2.0", False),
        ("*", False),
        ("latest", False),
        ("1.x", False),
        ("1.2", False),
        ("https://example.com/pkg.tgz", False),
        ("git+https://example.com/repo.git", False),
        ("npm:other@1.2.3", False),
        ("", False),
        (None, False),
    ],
)
def test_npm_exact_pin(version, expected):
    assert is_exact_pin("npm", version) is expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("==1.2.3", True),
        ("==1.2", True),
        ("===1.2.3", True),
        ("1.2.3", True),
        ("1.2.3rc1", True),
        ("==1.2.*", False),
        ("==1.2.3,!=1.2.4", False),
        (">=1.0", False),
        ("~=1.2", False),
        ("^1.2.3", False),
        ("1.2", False),
        ("*", False),
        ("", False),
    ],
)
def test_pypi_exact_pin(version, expected):
    assert is_exact_pin("pypi", version) is expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("=1.2.3", True),
        ("=v1.2.3", True),
        ("1.2.3", False),
        ("^1.2.3", False),
        ("=1.2", False),
        (">=1.2.3", False),
        ("", False),
    ],
)
def test_cargo_exact_pin(version, expected):
    assert is_exact_pin("cargo", version) is expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("v1.2.3", True),
        ("v1.2.3+incompatible", True),
        ("v0.0.0-20240101000000-abcdefabcdef", True),
        ("v1.2", False),
        (">=v1.2.3", False),
        ("", False),
    ],
)
def test_go_exact_pin(version, expected):
    assert is_exact_pin("go", version) is expected


def test_unknown_ecosystem_is_not_pinned():
    assert is_exact_pin("maven", "1.2.3") is False


def test_find_unpinned_empty_dir(tmp_path: Path):
    result = find_unpinned(tmp_path)
    assert result == {
        "schema_version": SCHEMA_VERSION,
        "manifests": [],
        "total": 0,
        "unpinned": [],
        "errors": [],
    }


def test_find_unpinned_reports_ranges_and_pinned(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "react": "^18.2.0",
                    "lodash": "4.17.21",
                    "local-lib": "file:../local-lib",
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\nclick>=8.2\n",
        encoding="utf-8",
    )
    result = find_unpinned(tmp_path)
    assert result["schema_version"] == "1.0"
    assert result["total"] == 4
    assert result["errors"] == []
    by_name = {item["name"]: item for item in result["unpinned"]}
    assert set(by_name) == {"react", "click"}
    assert by_name["react"]["ecosystem"] == "npm"
    assert by_name["react"]["version"] == "^18.2.0"
    assert by_name["click"]["ecosystem"] == "pypi"
    assert by_name["click"]["version"] == ">=8.2"
    assert all(
        item["manifest"].endswith(("package.json", "requirements.txt"))
        for item in result["unpinned"]
    )


def test_find_unpinned_accepts_string_root(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    result = find_unpinned(str(tmp_path))
    assert result["total"] == 1
    assert result["unpinned"] == []


def test_find_unpinned_ignores_lockfiles(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^18.2.0"}}), encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "x",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"react": "^18.2.0"}},
                    "node_modules/react": {"version": "18.2.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    result = find_unpinned(tmp_path)
    assert [Path(path).name for path in result["manifests"]] == ["package.json"]
    assert result["total"] == 1
    assert [item["name"] for item in result["unpinned"]] == ["react"]


def test_find_unpinned_reports_malformed_manifest(tmp_path: Path):
    (tmp_path / "package.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("click>=8.2\n", encoding="utf-8")
    result = find_unpinned(tmp_path)
    assert len(result["errors"]) == 1
    assert result["errors"][0]["manifest"].endswith("package.json")
    assert [item["name"] for item in result["unpinned"]] == ["click"]


def test_find_unpinned_sorts_entries(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("zeta>=1.0\nalpha>=1.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"beta": "^1.0.0"}}), encoding="utf-8"
    )
    result = find_unpinned(tmp_path)
    assert [(item["ecosystem"], item["name"]) for item in result["unpinned"]] == [
        ("npm", "beta"),
        ("pypi", "alpha"),
        ("pypi", "zeta"),
    ]


def test_find_unpinned_aliases():
    from depdrift import pinning

    assert pinning.unpinned_dependencies is find_unpinned
    assert pinning.floating_dependencies is find_unpinned
    assert pinning.check_pinning is find_unpinned
