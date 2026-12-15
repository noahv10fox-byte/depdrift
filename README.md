# DepDrift

**Detect abandoned, unmaintained and suspicious dependencies before they become a supply-chain incident.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)

## Credits

<p align="center">
  <img src="https://github.com/JUANKARFOX.png" width="96" alt="noah aguilar" />
</p>

<p align="center">
  <strong>noah aguilar</strong> — <a href="https://github.com/JUANKARFOX">@JUANKARFOX</a><br/>
  Student, 15 yrs old.<br/>
  Switzerland
</p>

![DepDrift showcase](docs/showcase/showcase.gif)

DepDrift scans your project's dependency manifests, queries public registries, and computes a **health score (0-100)** for every dependency. It flags abandoned packages, bus-factor-1 maintainers, typosquats, yanked releases and missing licenses — and emits SARIF for GitHub Code Scanning.

```
$ depdrift scan .

Found 2 manifest(s). Parsing...
Resolving 9 unique dependencies...

+-----------------------------------------------------------------------------+
| Package  | Ecosystem | Version  | Score | Grade | Flags                     |
+-----------------------------------------------------------------------------+
| react    | npm       | ^18.2.0  |    94 |   A   | ok                        |
| lodash   | npm       | ^4.17.21 |    88 |   B   | ok                        |
| axois    | npm       | ^1.6.0   |     0 |   F   | possible typosquat of ... |
+-----------------------------------------------------------------------------+

Summary: 9 deps scanned, 1 unhealthy (<60), 0 abandoned, 1 suspicious.
```

## Why DepDrift?

Most dependency tools tell you **"there is a CVE"**. DepDrift tells you **"this dependency is dying"** — before the CVE exists:

- A maintainer who stopped publishing 2 years ago.
- A package with a single maintainer and 50 weekly downloads.
- A typosquat (`axois` instead of `axios`) sitting in your `package.json`.
- A yanked release you accidentally pinned.

These are the signals behind real supply-chain incidents (XZ Utils, `event-stream`, `ua-parser-js`). DepDrift surfaces them in seconds, offline-capable, with no account required.

## Features

- **Multi-ecosystem**: npm, PyPI, Go modules, Cargo (Rust).
- **Manifests + lockfiles**: `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, plus `package-lock.json`, `npm-shrinkwrap.json`, `poetry.lock`, and `Cargo.lock`. Go dependencies come from `go.mod`; `go.sum` is not treated as a lockfile because it can contain checksums for versions not selected by the current module graph.
- **Health score 0-100** with letter grade (A-F), combining recency, maintainer count, popularity, license, registry presence and yanked status.
- **Typosquatting detection** against curated lists of popular packages (Levenshtein + normalization).
- **Offline mode** (`--no-network`) for air-gapped environments.
- **Output formats**: pretty table, JSON, SARIF 2.1.0 (GitHub Code Scanning), CycloneDX SBOM.
- **CI-friendly**: `--min-score` exits non-zero so you can gate PRs.
- **No account, no cloud, no telemetry.**

## Install

```bash
pip install depdrift
```

Or run from source:

```bash
git clone https://github.com/noahv10fox-byte/depdrift.git
cd depdrift
pip install -e .
```

## Usage

```text
#### ###  ###  #### ###  #### #### ###   ##  ###  
#     #   #  # #    #  # #    #    #  # #  #  #   
#     #   ###  ###  ###  ###  ###  ###  ####  #   
#     #   #  # #    # #  #       # #    #  #  #   
#### ###  ###  #### #  # #### #### #    #  # ###  
  ; dev by 15 yrs old student
```

```bash
# Scan current directory
depdrift scan

# Scan a path
depdrift scan ./my-project

# Offline (no registry calls)
depdrift scan . --no-network

# JSON output
depdrift scan . -f json -o report.json

# SARIF for GitHub Code Scanning
depdrift scan . -f sarif -o depdrift.sarif

# Gate PRs: fail if any dependency scores below 60
depdrift scan . --min-score 60

# Only npm
depdrift scan . --ecosystem npm
```

## GitHub Action

Add to `.github/workflows/depdrift.yml`:

```yaml
name: DepDrift
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install depdrift
      - run: depdrift scan . --min-score 60 -f sarif -o depdrift.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: depdrift.sarif
```

## Configuration

Create `.depdriftrc` (or `depdrift.json`) in your project root:

```json
{
  "min_score": 60,
  "ecosystems": ["npm", "pypi"],
  "allowlist": ["lodash"],
  "allow_licenses": ["mit", "apache-2.0"],
  "deny_licenses": ["gpl-3.0"],
  "rules": []
}
```

- `allow_licenses` / `deny_licenses`: license policy. A dependency whose license is denied (or not in the allowlist) is flagged and scored lower.
- Lockfile scans mark transitive dependencies and record `required_by` (shown as `via ...` in the table and in JSON output).
- When registry or vulnerability data is unavailable, DepDrift reports it as unknown rather than treating a failed request as proof that a package is missing or safe.
- Local path/workspace dependencies are excluded from public registry checks. Git, URL, and custom-registry dependencies are reported as unverified instead of being matched to an unrelated public package.
- Registry sources recorded in npm, Poetry, and Cargo lockfiles are respected. `requirements.txt` includes are followed only within the scanned project root; `fix --apply` leaves hashed requirements unchanged because updated hashes must be supplied.
- Vulnerability lookups use lockfile-resolved versions or exact declared pins. For Go, `go.mod` requirements are not treated as selected versions because minimal version selection can choose a newer module; without a resolved Go graph, CVE status remains unknown.

## How scoring works

Each dependency gets a weighted score:

| Signal | Weight | What it measures |
|---|---|---|
| Signal | npm | PyPI | Cargo | Go |
|---|---:|---:|---:|---:|
| Recent release | 28% | 28% | 26% | 26% |
| Maintainer count | 18% | 16% | 18% | 14% |
| Weekly downloads | 15% | 15% | 14% | 12% |
| Registry presence | 15% | 15% | 16% | 18% |
| License declared | 10% | 12% | 12% | 12% |
| Not yanked | 6% | 6% | 6% | 6% |
| No known CVEs | 8% | 8% | 8% | 12% |

Hard penalties: typosquat (-40), yanked (-25), not found (0).

Grades: A (90+), B (75+), C (60+), D (40+), F (<40).

Some registries do not expose verified maintainer identities or weekly download counts. Those signals remain unknown and are scored neutrally; PyPI author fields are not treated as maintainer accounts.

## New in 0.2.0

- Cargo (Rust) support + crates.io client.
- CVE detection via OSV.dev with severity and fixed-version hints.
- Lockfile parsing for transitive dependencies.
- `depdrift fix` — suggest safe upgrades.
- `depdrift diff` / `depdrift baseline` — regression detection.
- `depdrift badge` — shields.io badge URL.
- `depdrift init-hook` — pre-commit hook generator.
- CycloneDX SBOM export (`-f sbom`).
- `.depdriftrc` config file (allowlist, min_score, ecosystems).
- `--explain` flag for score breakdown.
- `--watch` mode for continuous scanning.
- Known-malicious package list + suspicious install-script content analysis.
- License allow/deny policy via `.depdriftrc`.
- Transitive dependency provenance (`required_by` / `via ...`).
- `depdrift fix --apply` to write upgrades (with `.bak` backups).
- Registry cache (`~/.cache/depdrift`) with `depdrift cache-clear`.
- Improved typosquat detection (Unicode confusables).
- Ecosystem-specific scoring weights.
- Docker image + PyPI release workflow.

## New in 0.12.0

- `depdrift.pinning.find_unpinned` and `is_exact_pin`: find manifest
  declarations that are not pinned to an exact version.

## New in 0.11.0

- `depdrift lock-check` reports `version_mismatches` when a manifest dependency
  does not match the version recorded in the lockfile.

## New in 0.10.0

- `depdrift.updates.update_decision`: decide whether to update now or wait from
  two scan reports, with reasons and version bump types.

## Roadmap

- [ ] GitHub dependency graph integration
- [ ] VS Code extension
- [ ] Malware-list integration (Phylum/Socket)
- [ ] Install-script deep analysis
- [ ] SLSA reproducibility checks

## Contributing

PRs welcome. Run tests:

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT — see [LICENSE](LICENSE).

## Lockfile check

`depdrift lock-check PATH` compares the packages declared in manifests with those
recorded in lockfiles and reports drift:

```bash
$ depdrift lock-check .
DepDrift - lockfile check
========================================
manifests: 1
lockfiles: 1
Missing from lockfile:
  - npm/lodash
```

Exit codes: `0` no drift, `1` drift found, `2` no supported manifest or lockfile.

JSON output (`-f json`) includes `schema_version` (currently `1.0`) and
`version_mismatches` when a dependency declared in a manifest does not match
the version recorded in the lockfile.

## Dependency conflicts

`depdrift conflicts PATH` (aliases: `duplicates`, `inventory`, `deps`) reports
dependency declarations that are repeated across manifests, including their
versions and source manifests:

```bash
$ depdrift conflicts .
DepDrift - dependency conflicts
========================================
manifests: 2
Conflicts:
  - npm/react: ^18.0.0, ^17.0.0
```

Exit codes: `0` no conflicts, `1` at least one repeated dependency.

JSON output (`-f json`) includes `schema_version` (currently `1.0`).

## Compare scan reports

`depdrift.diff.diff_reports(base, current)` compares two scan reports (lists of
dependency records) and returns added, removed and changed dependencies,
including score deltas and CVE changes:

```python
from depdrift.diff import diff_reports

result = diff_reports(baseline_json, current_json)
print(result["added"], result["removed"], result["changed"])
```

Limits: reports are matched on `(ecosystem, name, source)`; a changed version
counts as a change, not as removal plus addition. Missing or unreadable files
yield an empty list. An empty input returns no changes.

## Update now or wait

`depdrift.updates.update_decision(base, current)` compares two scan reports and
says whether dependencies should be updated now or can wait. It keeps the
`added`, `removed`, `changed` and `unchanged` fields and adds `update_now`,
`can_wait`, `decision` and `reasons`. Each changed entry also gets a
`version_change` (`major`, `minor`, `patch`, `none` or `unknown`):

```python
from depdrift.updates import update_decision

result = update_decision(baseline_json, current_json)
print(result["decision"], result["reasons"])
```

Example result:

```json
{
  "schema_version": "1.0",
  "added": [],
  "removed": [],
  "changed": [
    {
      "ecosystem": "pypi",
      "name": "x",
      "source": "",
      "old_version": "1.0",
      "new_version": "1.1",
      "old_score": 80,
      "new_score": 70,
      "score_delta": -10,
      "added_cves": ["CVE-2"],
      "removed_cves": [],
      "version_change": "minor"
    }
  ],
  "unchanged": 0,
  "update_now": true,
  "can_wait": false,
  "decision": "update now",
  "reasons": ["new CVEs for pypi/x: CVE-2", "score dropped for pypi/x: 80 -> 70"]
}
```

Limits: a score drop of more than 5 points, a new CVE or a new unhealthy
dependency makes the decision `update now`. Missing or unreadable files yield an
empty comparison and `can wait`. Packages without a parseable version get
`version_change: "unknown"`.

## Unpinned dependencies

`depdrift.pinning.find_unpinned(root)` lists manifest dependencies that are not
pinned to an exact version. Ranges can resolve to a different release later, so
they are a supply-chain risk when no lockfile is used:

```python
from depdrift.pinning import find_unpinned, is_exact_pin

print(is_exact_pin("npm", "18.2.0"), is_exact_pin("npm", "^18.2.0"))
print(find_unpinned("."))
```

```json
{
  "schema_version": "1.0",
  "manifests": ["/path/to/project/package.json"],
  "total": 2,
  "unpinned": [
    {"ecosystem": "npm", "name": "react", "version": "^18.2.0", "manifest": "/path/to/project/package.json"}
  ],
  "errors": []
}
```

Limits: only direct manifests are inspected (lockfiles are ignored); local path
dependencies and non-registry sources (git, URL, custom) are skipped; Cargo
requires an `=` prefix for an exact pin because a bare version is a caret range;
malformed manifests are skipped and listed under `errors`.

## Exit codes


| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | A dependency scored below `--min-score`, or a command failed. |
| 2 | Usage error, missing file, or invalid argument. |

## Limits

- Registry and vulnerability lookups need network access unless `--no-network` is used.
- CVE status is unknown when a lockfile or resolved version is not available.
- Go module versions are not treated as selected versions; CVE status stays unknown.
- Coverage of network-only paths is excluded from the offline test suite.
- `lock-check` compares manifest and lockfile versions; checksums are not verified.
- `conflicts` compares manifest declarations only; lockfiles are ignored and malformed manifests are skipped.

## Publish a version

1. Update the version in `pyproject.toml` and `depdrift/__init__.py`.
2. Commit and push to `main`.
3. Create and push a tag `vX.Y.Z`. The `Release` workflow checks the version, builds the wheel and sdist, and attaches them to the GitHub release.
