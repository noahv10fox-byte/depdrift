# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [Unreleased]

## [0.12.0] - 2026-12-15

### Added

- `depdrift.pinning.find_unpinned` lists manifest declarations that are not
  pinned to an exact version, with `schema_version`, `total`, `unpinned` and
  `errors`. `is_exact_pin` tells whether a version spec is an exact pin for
  npm, PyPI, Cargo or Go. Local path and non-registry sources are skipped.

## [0.11.0] - 2026-12-15

### Added

- `depdrift lock-check` now reports `version_mismatches` when a dependency declared
  in a manifest does not match the version recorded in the lockfile.

## [0.10.0] - 2026-12-14

### Added

* `depdrift.updates.update_decision` compares two scan reports and says whether
  to update now or wait, with reasons and per-change version bump type.

 - 2026-12-14

### Added

* `depdrift.diff.diff_reports` compares two scan reports and lists added,
  removed and changed dependencies, including score deltas and CVE changes.

## [0.8.0] - 2026-12-13

### Added

- `depdrift conflicts` (aliases: `duplicates`, `inventory`, `deps`): report
  dependency declarations repeated across manifests, with their versions and
  source manifests. Exits non-zero when a conflict is found.
- JSON output includes `schema_version` (1.0) for conflict reports.

## [0.7.0] - 2026-12-13

### Added

- `depdrift lock-check`: compare manifest declarations with lockfiles and report
  missing or extra dependencies (exit codes 0/1/2).
- JSON output includes `schema_version` (1.0) for lock-check results.

## [0.2.0] - 2026-12-07

### Added

- `depdrift lotl`: Living-off-the-Land telemetry mapper. Learns a per-host/account
  baseline and reports context that does not fit as advisory hypotheses.
- LotL binary catalog (~88 entries) with role, shell flag and closest MITRE ATT&CK
  technique mapping (42 techniques).
- Signal families: unexpected parent, outbound URL, download flags, staging paths,
  encoding/obfuscation, credential phrasing, masquerade, proxy execution,
  defense evasion, persistence, archive staging, inline interpreter code,
  download-and-execute, destination reputation, baseline novelty/rarity and
  unseen parents.
- Baseline persistence with `--save-baseline` / `--baseline-file` and a versioned
  JSON schema (`schema_version`), including parent-process pairs.
- Offline decode preview for encoded commands: printable, truncated, decoded in
  memory only - never executed or written to disk.
- SARIF rules/results carry `security-severity` and `helpUri`, so GitHub code
  scanning ranks LotL alerts sensibly.
- Execution-chain correlation (download followed by shell start within 15 minutes).
- Windows Event Log / Sysmon XML input (`.xml`), with DTD/ENTITY rejection,
  a 64 MiB cap and clear parse errors.
- Repeatable `--baseline-file` (counts merge across sites/sensors) and
  `--compare-baseline` drift reporting: new, disappeared and new-parent pairs.
- Report provenance: `tool_version` and `baseline_generated_at`.
- Allowlist support for known-good context with mandatory matcher keys.
- `--dedupe` to collapse repeated identical findings.
- Investigation filters: `--since`, `--until`, `--host`, `--account`, `--binary`
  (baseline stays estate-wide) plus `--brief` for tables-only output.
- `field_coverage` in every report with a console warning for thin exports.
- Output formats: table, JSON, JSON Lines, CSV, SARIF 2.1.0, Markdown and a
  self-contained HTML report.
  Machine-readable output keeps stdout clean; status goes to stderr.
- Input support for JSON arrays, `{ "events": [...] }`, streamed JSON Lines,
  CSV with case-insensitive, export-tolerant headers, and Windows Event Log /
  Sysmon XML exports.
- CI gates: `--min-score N` and `--fail-on {high,medium,low,info}`.
- `docs/lotl.md` and runnable examples under `examples/lotl/`.
- `docs/lotl.schema.json`: JSON Schema (draft-07) for the report, covered by tests.
- Optional LotL inputs (`lotl-events`, `lotl-baseline`, `lotl-allow`, `lotl-format`,
  `lotl-output`, `lotl-fail-on`) in the composite GitHub Action.

### Security
- Command-line analysis is capped at 8,192 characters and CSV cells at 1 MiB, so
  crafted telemetry cannot turn heuristics into a CPU or memory sink.

- CSV export neutralises spreadsheet formula injection (`=`, `+`, `-`, `@`, tab, CR).
- URL userinfo (`user:password@host`) is redacted before it reaches any report.
- Control characters (including the C1 CSI byte, 0x9B), are stripped from telemetry text so data
  cannot inject ANSI escapes into terminals or reports.
- SARIF/Markdown/CSV writers escape their respective control characters.

## [0.1.0] - 2026-11-01

### Added

- Initial dependency health scanner: npm, PyPI, Go, crates.io and Packagist
  resolution, abandonment scoring, typosquat detection, license checks, malware
  blocklist, CI gates and SARIF output.
