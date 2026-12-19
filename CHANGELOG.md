# Changelog

## 0.1.0 — 2026-12-19

First release.

- `triage` skill: turns a log into what went wrong, when, and what to check next.
- `cluster_logs.py`: groups entries into masked templates (numbers, ids, UUIDs, addresses,
  quoted values, durations, sizes); joins Java, Python and Go stack traces and keeps the
  exception type and innermost own frame; parses ISO 8601, syslog, web server access log, epoch
  and slash timestamps and JSON-lines fields; flags spikes and patterns that start late;
  redacts samples by default. Reads plain text, JSON lines, .gz and standard input. Standard
  library only.
