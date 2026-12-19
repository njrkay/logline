# Logline

**Turns a log file into what went wrong, when, and what to check next.**

A production log can be millions of lines of the same ten messages, with the one line that
matters buried in the middle. Logline groups the entries into patterns, masks the parts that
vary (ids, numbers, addresses), joins stack traces to the line that raised them, and marks the
patterns that burst or only started late. Claude then reads a page of patterns instead of the
whole file and explains the incident.

**Try it without Claude:**

```bash
python3 skills/triage/scripts/cluster_logs.py /var/log/app/service.log --top 10
```


## Two editions

This repository holds two editions of the plugin:

- **`plugin/`, the Claude directory edition.** Markdown skills only, with no hooks and no scripts,
  as the directory requires of publishers that are not Verified organizations. Claude follows the
  same method by hand with its Read, Glob and Grep tools: it counts patterns per time interval
  with searches instead of running the clusterer, and cannot look inside `.gz` files. Install it
  from **Customize → Plugins** in Claude. See [plugin/README.md](plugin/README.md).
- **The repository root, the full edition** described below, with the bundled code. Install it
  locally with `claude --plugin-dir ./logline`; it is not in the directory.

## What it does

| Component | Where it runs | What it does |
|---|---|---|
| `/logline:triage [log-file ...]` (skill) | chat, Cowork, Claude Code | Runs the clusterer on the files you name, attach or paste, then writes a short triage: the patterns that explain the problem, how they line up in time, the likely cause and the next checks, and what is normal noise. Also triggers on its own when you share a log and ask what is wrong. |
| `skills/triage/scripts/cluster_logs.py` | anywhere Python 3.9+ runs | The clusterer. Standard library only, no network. Usable on its own. |

### What the clusterer does

- **Reads** plain text logs, JSON lines (pino, bunyan, zap, structlog, Logstash-style fields),
  web server access logs, `.gz` files and standard input; several files in one run.
- **Joins** multi-line entries: Java and Kotlin stack traces with `Caused by`, Python
  tracebacks through the final exception line, Go panics and indented continuation lines.
- **Finds** the time (ISO 8601 with offsets, syslog, access-log, epoch seconds or
  milliseconds, `YYYY/MM/DD`) and level (TRACE to FATAL, numeric JSON levels, HTTP status for
  access logs) of each entry.
- **Groups** entries into templates by masking variable parts (`<num>`, `<uuid>`, `<ip>`,
  `<email>`, `<hex>`, `<dur>`, `<size>`, `<time>`, quoted strings) and merging near-identical
  templates. Stack traces are also grouped by exception type and innermost own frame, and access
  logs by status code.
- **Flags** spikes (a pattern's busiest interval at five times its average or more) and patterns
  that appear only in the last fifth of the window.
- **Ranks** patterns by level, volume, spikes, novelty and stack traces, and prints a timeline of
  all entries and of errors.
- **Redacts** samples by default: e-mail, IPv4 and IPv6 addresses, values of
  `password`/`secret`/`token`/`api_key`-style keys (also `access_token`, `client_secret`,
  `DB_PASSWORD` and other keys that end in such a word, quoted values included), whole
  `Authorization` and `Cookie`/`Set-Cookie` values, session ids, bearer and basic credentials,
  JWTs and passwords in URLs.

## Install

The directory lists the Markdown edition: **Customize → Plugins** in Claude, search for
*Logline*. For this full edition, from the folder that holds a checkout:
`claude --plugin-dir ./logline`.

Requirements: Python 3.9 or later where the triage runs (Claude's chat sandbox has it). On
Windows the skill uses `python` or `py -3` when `python3` is not present.

## Use it

1. "Here's the service log from last night's outage. What happened?"
2. "What changed in these logs after 14:00?"
3. "Summarise the errors in logs/ for the payments service."
4. "Is this stack trace new or has it been happening all week?"

**Standalone**

```bash
python3 skills/triage/scripts/cluster_logs.py app.log --min-level warn
python3 skills/triage/scripts/cluster_logs.py api-*.log.gz --since 2026-12-19T14:00:00Z --format json
kubectl logs deploy/api --since=2h | python3 skills/triage/scripts/cluster_logs.py -
```

## Limits

- Grouping is heuristic: two different messages with the same shape can share a template, and
  one message whose wording varies a lot can split into several.
- Times without an offset are taken as written; times with an offset are converted to UTC.
  Syslog lines carry no year, so the current year is assumed.
- Redaction is pattern-based. It does not find names or street addresses in samples, and
  cannot promise to catch every secret format.
- `--since` and `--until` take a full date and time (`2026-12-19T14:00:00Z`); anything else is
  rejected rather than ignored. A truncated `.gz` file stops the run with an error.
- Memory grows with the number of distinct patterns (capped at 20,000), not with file size.

## What the plugin reads, runs, writes, and sends

- **Reads:** the log files you point it at.
- **Runs:** the bundled Python script only. Nothing is installed; there are no dependencies and
  no compiled code. `.github/` and `tests/` are development files that the plugin never runs.
- **Writes:** nothing, apart from a temporary copy of log text you paste into the conversation.
- **Sends:** nothing. The script makes no network requests; what it prints is read by Claude in
  your conversation.

See [PRIVACY.md](PRIVACY.md).

## Test it

```bash
python3 tests/test_logline.py        # clustering, stack traces, formats, redaction, filters, speed
python3 tests/check_submission.py    # the directory's pre-submission rules
claude plugin validate .
```

The test logs are generated by `tests/make_logs.py` and contain no real data. CI runs the tests
on Linux, macOS and Windows with Python 3.9 and 3.13.

## Security and contact

Report a secret that slips through redaction, or a log format it misreads, at
https://github.com/njrkay/logline/issues.

## License

MIT, see [LICENSE](LICENSE).
