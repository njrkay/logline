# Changelog

## 1.0.0 — 2026-12-19

First release, in two editions.

Directory edition (`plugin/`, Markdown skill only):

- `triage` skill: turns a log into what went wrong, when, and what to check next, using Read,
  Glob and Grep alone: level and error counts, patterns found by masking variable parts, counts
  per time interval from a timestamp prefix, first and last occurrences, bursts and patterns
  that start late, and a check that pattern counts add up to the level totals.
- Format notes for ISO 8601, syslog (RFC 3164 and 5424), access logs, logfmt and JSON lines
  (pino, bunyan, zap, structlog, logrus, ECS, Google Cloud Logging), and for Java, Python and Go
  stack traces.
- Masking guidance for quoted lines: e-mail and IP addresses, Authorization and Cookie values,
  session ids, secret-named keys, tokens in URLs and JWTs.

Full edition (repository root, local install):

- `cluster_logs.py`: standard-library clusterer that groups entries into masked templates, joins
  Java, Python and Go stack traces with the exception type and first own frame, reads plain
  text, JSON lines, `.gz` and standard input, flags spikes and late patterns, and redacts
  samples by default.
- 72 tests, run in CI on Linux, macOS and Windows.
