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
