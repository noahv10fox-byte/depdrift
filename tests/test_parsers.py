import json
import os
import tempfile

from depdrift.parsers.cargo import CargoParser
from depdrift.parsers.gomod import GoModParser
from depdrift.parsers.npm import NpmParser
from depdrift.parsers.pip import PipParser
from depdrift.parsers.pyproject import PyProjectParser


def _write(tmp, name, content):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path


def test_npm_parser():
    with tempfile.TemporaryDirectory() as d:
        path = _write(
            d,
            "package.json",
            json.dumps(
                {
                    "dependencies": {"react": "^18.2.0", "lodash": "4.17.21"},
                    "devDependencies": {"eslint": "^8.0.0"},
                }
            ),
        )
        deps = NpmParser().parse(path)
        names = {dep.name for dep in deps}
        assert names == {"react", "lodash", "eslint"}
        assert all(dep.ecosystem == "npm" for dep in deps)


def test_pip_parser():
    with tempfile.TemporaryDirectory() as d:
        _write(d, "other.txt", "idna==3.4\n")
        path = _write(
            d,
            "requirements.txt",
            "requests>=2.31.0\nnumpy==1.26.0\n# comment\nflask\n-r other.txt\n",
        )
        deps = PipParser().parse(path)
        names = {dep.name for dep in deps}
        assert names == {"requests", "numpy", "flask", "idna"}


def test_pip_parser_joins_continuation_lines_and_hash_options(tmp_path):
    path = _write(
        str(tmp_path),
        "requirements.txt",
        ("requests \\\n    >=2.31.0; python_version >= '3.10' \\\n    --hash=sha256:deadbeef\n"),
    )
    deps = PipParser().parse(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert deps[0].version == ">=2.31.0"


def test_pip_parser_detects_private_index_on_continued_option(tmp_path):
    path = _write(
        str(tmp_path),
        "requirements.txt",
        ("demo==1.0.0\n--index-url \\\n    https://packages.example.test/simple\n"),
    )
    deps = PipParser().parse(path)
    assert deps[0].source == "custom-registry"


def test_pip_parser_rejects_includes_outside_project_root(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = _write(str(tmp_path), "outside.txt", "secret-package==1.0\n")
    path = _write(str(project), "requirements.txt", "-r ../outside.txt\n")
    try:
        PipParser().parse(path, project_root=project)
    except ValueError as exc:
        assert "escapes project root" in str(exc)
    else:
        raise AssertionError(f"unexpectedly followed include to {outside}")


def test_pip_remote_direct_reference_is_not_mislabeled_local(tmp_path):
    path = _write(str(tmp_path), "requirements.txt", "demo @ git+https://example.test/demo.git\n")
    dep = PipParser().parse(path)[0]
    assert dep.local is False
    assert dep.source == "git"
    assert dep.version == "*"


def test_pip_private_index_marks_packages_as_unverified(tmp_path):
    path = _write(
        str(tmp_path),
        "requirements.txt",
        """
demo==1.2.3
--index-url https://packages.example.test/simple
""",
    )
    dep = PipParser().parse(path)[0]
    assert dep.source == "custom-registry"


def test_pip_invalid_requirement_is_not_silently_ignored(tmp_path):
    path = _write(str(tmp_path), "requirements.txt", "this is not a valid requirement\n")
    try:
        PipParser().parse(path)
    except ValueError as exc:
        assert "invalid requirement" in str(exc)
    else:
        raise AssertionError("invalid requirement should be reported")


def test_pyproject_pep621():
    with tempfile.TemporaryDirectory() as d:
        path = _write(
            d,
            "pyproject.toml",
            """
[project]
dependencies = ["requests>=2.31", "numpy"]
[project.optional-dependencies]
dev = ["pytest>=7"]
""",
        )
        deps = PyProjectParser().parse(path)
        names = {dep.name for dep in deps}
        assert "requests" in names
        assert "numpy" in names
        assert "pytest" in names


def test_pyproject_pep508_direct_references_are_classified(tmp_path):
    path = _write(
        str(tmp_path),
        "pyproject.toml",
        """
[project]
dependencies = [
  "remote-demo @ git+https://example.test/demo.git",
  "local-demo @ file:../local-demo",
]
""",
    )
    deps = {dep.name: dep for dep in PyProjectParser().parse(path)}
    assert deps["remote-demo"].source == "git"
    assert deps["remote-demo"].local is False
    assert deps["local-demo"].source == "path"
    assert deps["local-demo"].local is True


def test_pyproject_poetry():
    with tempfile.TemporaryDirectory() as d:
        path = _write(
            d,
            "pyproject.toml",
            """
[tool.poetry.dependencies]
python = "^3.9"
requests = "^2.31"
[tool.poetry.group.dev.dependencies]
pytest = "^7"
""",
        )
        deps = PyProjectParser().parse(path)
        names = {dep.name for dep in deps}
        assert "requests" in names
        assert "pytest" in names
        assert "python" not in names


def test_gomod():
    with tempfile.TemporaryDirectory() as d:
        path = _write(
            d,
            "go.mod",
            """
module example.com/foo
go 1.21
require (
    github.com/gin-gonic/gin v1.9.1
    github.com/stretchr/testify v1.8.4
)
require golang.org/x/crypto v0.14.0
""",
        )
        deps = GoModParser().parse(path)
        names = {dep.name for dep in deps}
        assert "github.com/gin-gonic/gin" in names
        assert "golang.org/x/crypto" in names


def test_gomod_indirect_dependency_is_not_direct(tmp_path):
    path = _write(
        str(tmp_path),
        "go.mod",
        "module example.com/demo\nrequire example.com/lib v1.2.3 // indirect\n",
    )
    dep = GoModParser().parse(path)[0]
    assert dep.direct is False
    assert dep.transitive is True


def test_gomod_local_and_remote_replacements_are_not_checked_as_original_modules(tmp_path):
    path = _write(
        str(tmp_path),
        "go.mod",
        """
module example.com/demo
require (
  example.com/local v1.2.3
  example.com/remote v2.0.0
)
replace example.com/local v1.2.3 => ../local
replace example.com/remote => example.net/fork v2.1.0
""",
    )
    deps = {dep.name: dep for dep in GoModParser().parse(path)}
    assert deps["example.com/local"].local is True
    assert deps["example.com/local"].source == "path"
    assert deps["example.com/remote"].source == "replacement"
    assert deps["example.com/remote"].local is False


def test_cargo_git_dependency_is_not_labeled_local(tmp_path):
    path = _write(
        str(tmp_path),
        "Cargo.toml",
        """
[dependencies]
remote = { git = "https://example.test/remote.git" }
local = { path = "../local" }
""",
    )
    deps = {dep.name: dep for dep in CargoParser().parse(path)}
    assert deps["remote"].source == "git"
    assert deps["remote"].local is False
    assert deps["local"].source == "path"
    assert deps["local"].local is True


def test_npm_remote_git_dependency_is_not_labeled_local(tmp_path):
    dep = NpmParser().parse(
        _write(
            str(tmp_path),
            "package.json",
            json.dumps({"dependencies": {"remote": "git+https://example.test/remote.git"}}),
        )
    )[0]
    assert dep.local is False
    assert dep.source == "git"
