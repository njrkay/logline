# Changelog

## 0.1.1 — 2026-12-19

Directory edition (`plugin/`):

- The triage method is now written for Read, Glob and Grep alone: counting a pattern per time
  interval with a time prefix, finding first and last occurrences, spotting bursts and new
  patterns from those counts, reconciling pattern counts with level totals, and working with
  large and multiple files. Compressed logs are named as out of reach of these tools.
- Format notes corrected and extended: logfmt, RFC 5424 syslog, syslog day padding and missing
  year, access-log status codes, JSON-lines field names for pino, bunyan, zap, structlog, logrus,
  ECS and Google Cloud Logging, Java root causes, Python chained exceptions and Go panic frames.
- Masking guidance now covers IPv6, whole Authorization and Cookie values, session ids, prefixed
  secret keys such as `access_token`, and tokens in URLs.
- The description no longer says nothing leaves your machine: the lines Claude reads are part of
  the conversation.

Full edition (`cluster_logs.py`):

- Fixed crashes on a JSON line with a `NaN` or infinite level, on a deeply nested JSON line, and
  on a truncated `.gz` file.
- Access-log lines take their level from the status code, not from a word such as `/error` in
  the path.
- Go panic traces stay one entry (their function lines are not indented) and report the first
  frame outside the Go runtime.
- Redaction now masks keys that end in a secret word (`access_token`, `client_secret`,
  `DB_PASSWORD`), quoted values with spaces, every cookie, `JSESSIONID` and other session ids,
  any `Authorization` scheme and IPv6 addresses.
- JSON lines: flat ECS keys (`log.level`), pino `err.stack`, zap `stacktrace`, levels written
  as numeric strings, HTTP `status` fields, and microsecond or nanosecond epoch times.
- `--since` and `--until` reject a time they cannot read instead of ignoring it.
- Syslog lines dated after today are taken as last year's.
- `--top 0` shows every pattern in text output, as it already did in JSON.

## 0.1.0 — 2026-12-19

First release.

- `triage` skill: turns a log into what went wrong, when, and what to check next.
- `cluster_logs.py`: groups entries into masked templates (numbers, ids, UUIDs, addresses,
  quoted values, durations, sizes); joins Java, Python and Go stack traces and keeps the
  exception type and innermost own frame; parses ISO 8601, syslog, web server access log, epoch
  and slash timestamps and JSON-lines fields; flags spikes and patterns that start late;
  redacts samples by default. Reads plain text, JSON lines, .gz and standard input. Standard
  library only.
