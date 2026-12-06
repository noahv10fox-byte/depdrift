import json
import os
import tempfile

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
        path = _write(d, "package.json", json.dumps({
            "dependencies": {"react": "^18.2.0", "lodash": "4.17.21"},
            "devDependencies": {"eslint": "^8.0.0"},
        }))
        deps = NpmParser().parse(path)
        names = {dep.name for dep in deps}
        assert names == {"react", "lodash", "eslint"}
        assert all(dep.ecosystem == "npm" for dep in deps)


def test_pip_parser():
    with tempfile.TemporaryDirectory() as d:
        path = _write(d, "requirements.txt", "requests>=2.31.0\nnumpy==1.26.0\n# comment\nflask\n-r other.txt\n")
        deps = PipParser().parse(path)
        names = {dep.name for dep in deps}
        assert names == {"requests", "numpy", "flask"}


def test_pyproject_pep621():
    with tempfile.TemporaryDirectory() as d:
        path = _write(d, "pyproject.toml", """
[project]
dependencies = ["requests>=2.31", "numpy"]
[project.optional-dependencies]
dev = ["pytest>=7"]
""")
        deps = PyProjectParser().parse(path)
        names = {dep.name for dep in deps}
        assert "requests" in names
        assert "numpy" in names
        assert "pytest" in names


def test_pyproject_poetry():
    with tempfile.TemporaryDirectory() as d:
        path = _write(d, "pyproject.toml", """
[tool.poetry.dependencies]
python = "^3.9"
requests = "^2.31"
[tool.poetry.group.dev.dependencies]
pytest = "^7"
""")
        deps = PyProjectParser().parse(path)
        names = {dep.name for dep in deps}
        assert "requests" in names
        assert "pytest" in names
        assert "python" not in names


def test_gomod():
    with tempfile.TemporaryDirectory() as d:
        path = _write(d, "go.mod", """
module example.com/foo
go 1.21
require (
    github.com/gin-gonic/gin v1.9.1
    github.com/stretchr/testify v1.8.4
)
require golang.org/x/crypto v0.14.0
""")
        deps = GoModParser().parse(path)
        names = {dep.name for dep in deps}
        assert "github.com/gin-gonic/gin" in names
        assert "golang.org/x/crypto" in names
