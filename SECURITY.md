# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| < 0.2 | No |

## Input parsing

Telemetry is treated as untrusted: text is stripped of control/ANSI
characters, URLs are redacted, CSV cells are escaped against formula
injection, HTML output is fully escaped, and XML inputs with DTD or
ENTITY declarations are rejected before parsing (64 MiB cap). The
tool never executes, downloads, blocks or captures anything.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Use GitHub's private vulnerability reporting on this repository
(Security -> Report a vulnerability) or email the maintainers listed in the
repository profile. Include:

* what the issue is and where it lives (file, command, input);
* the smallest input or reproduction you can share;
* the impact you believe it has;
* whether you want public credit.

You can expect an acknowledgement within a few days and a coordinated fix and
disclosure timeline. Please give us a reasonable window to ship a fix before
publishing details.

## Scope

DepDrift is a local, read-only analysis tool. In scope:

* unsanitised telemetry text reaching a terminal, HTML, CSV, Markdown or SARIF
  consumer (escape injection, formula injection);
* path handling that could write outside the requested output path;
* dependency resolution behaviour that could fetch or trust unintended content;
* credential or token disclosure in generated reports or logs;
* denial of service through crafted input files (unbounded parsing, pathological
  patterns) on realistic file sizes.

Out of scope:

* findings being wrong about your environment - these are advisory heuristics,
  reported with a hypothesis, not a guarantee;
* running the tool against telemetry you are not authorised to analyse - see
  `docs/lotl.md` for the ethics position;
* the effect of the telemetry itself (DepDrift never executes what it reads).

## Security design notes

* `depdrift lotl` never executes, downloads or modifies anything. It reads an
  export you already have.
* It never reads, captures or prints credentials; only command *shape* is
  inspected and URL userinfo is redacted.
* Telemetry is untrusted input: control characters are stripped, network
  destinations are masked, and CSV cells starting with a formula trigger are
  prefixed with an apostrophe.
* Reports are deterministic given the same input and baseline; nothing is
  uploaded anywhere.
