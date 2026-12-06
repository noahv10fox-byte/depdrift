from depdrift.typosquat import check


def test_exact_match_not_flagged():
    assert check("react", "npm") is None
    assert check("requests", "pypi") is None


def test_typosquat_detected():
    assert check("axois", "npm") == "axios"
    assert check("reqeusts", "pypi") == "requests"
    assert check("lodahs", "npm") == "lodash"


def test_unrelated_not_flagged():
    assert check("completely-different-name", "npm") is None
    assert check("my-internal-lib", "pypi") is None


def test_go_module_paths_check_the_module_name():
    assert check("github.com/gin-gonic/gni", "go") == "gin"
    assert check("github.com/gin-gonic/gin", "go") is None
    assert check("github.com/gin-gonic/gni/v2", "go") == "gin"
