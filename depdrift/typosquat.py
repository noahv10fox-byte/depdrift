"""Typosquatting detection."""

from __future__ import annotations

import unicodedata
from typing import Optional

POPULAR: dict[str, list[str]] = {
    "npm": [
        "react",
        "lodash",
        "axios",
        "express",
        "moment",
        "chalk",
        "commander",
        "debug",
        "uuid",
        "webpack",
        "babel",
        "eslint",
        "prettier",
        "typescript",
        "jquery",
        "vue",
        "angular",
        "next",
        "nuxt",
        "svelte",
        "tailwindcss",
        "bootstrap",
        "underscore",
        "async",
        "request",
        "bluebird",
        "socket.io",
        "mongoose",
        "sequelize",
        "prisma",
        "dotenv",
        "cors",
        "helmet",
        "passport",
        "jsonwebtoken",
        "bcrypt",
        "nodemon",
        "pm2",
    ],
    "pypi": [
        "requests",
        "numpy",
        "pandas",
        "flask",
        "django",
        "fastapi",
        "scipy",
        "matplotlib",
        "scikit-learn",
        "tensorflow",
        "torch",
        "pytest",
        "black",
        "ruff",
        "mypy",
        "pydantic",
        "sqlalchemy",
        "celery",
        "redis",
        "boto3",
        "pillow",
        "cryptography",
        "paramiko",
        "scrapy",
        "beautifulsoup4",
        "lxml",
        "aiohttp",
        "httpx",
        "uvicorn",
        "gunicorn",
        "click",
        "typer",
        "rich",
        "jinja2",
        "werkzeug",
        "starlette",
        "tqdm",
        "colorama",
        "python-dotenv",
    ],
    "go": ["gin", "cobra", "viper", "logrus", "echo", "mux", "testify"],
    "cargo": [
        "serde",
        "tokio",
        "clap",
        "reqwest",
        "actix",
        "rocket",
        "axum",
        "tracing",
        "anyhow",
        "thiserror",
        "rayon",
        "rand",
        "regex",
    ],
}

# Homoglyph / confusable character map (common in typosquats)
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "α": "a",
        "е": "e",
        "ε": "e",
        "о": "o",
        "ο": "o",
        "р": "p",
        "ρ": "p",
        "с": "c",
        "ϲ": "c",
        "х": "x",
        "χ": "x",
        "у": "y",
        "і": "i",
        "ӏ": "l",
        "ⅼ": "l",
    }
)


def _confusable_normalize(name: str) -> str:
    return unicodedata.normalize("NFKC", name).lower().translate(_CONFUSABLES)


def _strip_separators(name: str) -> str:
    n = name.lower()
    n = n.replace("-", "").replace("_", "").replace(".", "").replace("/", "")
    return n


def _normalize(name: str) -> str:
    return _confusable_normalize(_strip_separators(name))


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


def check(name: str, ecosystem: str) -> Optional[str]:
    popular = POPULAR.get(ecosystem, [])
    if ecosystem == "go" and "/" in name:
        parts = name.rstrip("/").split("/")
        if parts and len(parts) > 1 and parts[-1].startswith("v") and parts[-1][1:].isdigit():
            parts.pop()
        name = parts[-1] if parts else name
    canonical = _strip_separators(name)
    popular_canonical = {_strip_separators(p): p for p in popular}
    if canonical in popular_canonical:
        return None
    nname = _normalize(name)
    popular_norms = {_normalize(p): p for p in popular}
    if nname in popular_norms:
        return popular_norms[nname]

    best = None
    best_dist = 3
    for cand in popular:
        cn = _normalize(cand)
        if not cn or cn == nname:
            continue
        if abs(len(cn) - len(nname)) > 2:
            continue
        d = _levenshtein(nname, cn)
        if 0 < d < best_dist:
            best_dist = d
            best = cand
    if best is not None and 1 <= best_dist <= 2:
        return best
    return None
