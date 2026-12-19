---
name: triage
description: >-
  Triage a log file or a pasted log: groups thousands of lines into a few patterns, then explains
  what went wrong, when it started, and what to check next. Finds bursts of errors, errors that
  only started late in the window, and repeated stack traces (Java, Python, Go), in plain text,
  JSON lines and web server access logs. Use when the user shares or points to a log and asks
  what is wrong, what changed, why a service failed, or to summarise errors. Not for writing
  logging code, configuring log shippers, or questions about one single log line.
argument-hint: "[log-file ...] [since TIME]"
allowed-tools: Read Glob Grep
---

# Triage a log

Turn a log into a short account of what happened. The work is read-only: never restart services,
delete logs or change configuration unless the user asks.

Logs hold personal data and secrets. When quoting lines, mask e-mail and IP addresses, values of
`password`, `secret`, `token`, `api_key`-style fields, bearer and basic credentials, JWTs
(`eyJ...`) and passwords inside URLs, unless the user asks for the raw values.

## 1. Get the log

| Situation | What to do |
|---|---|
| A file is named or attached | Use it; several files (one per service or host) can be triaged together. |
| Log lines are pasted | Work from the conversation. |
| A directory is named | List the `*.log`, `*.jsonl` and `*.out` files with Glob and pick the ones that match the question; ask if it is unclear. |
| A time is known ("since the deploy at 14:00") | Restrict every step below to that window. |

## 2. Size it up

Before reading lines, get the shape with Grep counts (`output_mode: count`):

- total lines, and lines per level: `ERROR|FATAL|CRITICAL|SEVERE|PANIC`, `WARN`, `INFO`;
- stack traces: `Exception|Error:|Traceback|panic:|Caused by:`;
- for access logs, status classes: `" 5\d\d `, `" 4\d\d `.

Read the first and last lines to learn the time range and the format (ISO 8601, syslog, access
log, JSON lines). For JSON lines, the message, level and time are fields (`msg`/`message`,
`level`/`severity`, `time`/`ts`/`@timestamp`); numeric levels 50 and 60 are errors.

## 3. Group the lines into patterns

Follow [references/method.md](references/method.md): mask the parts that vary (numbers, ids,
UUIDs, addresses, durations, quoted values) so that lines with the same shape become one
pattern, join stack traces to the line that raised them, and count each pattern with Grep. For
each pattern of interest, note its count, first and last time, and whether it bursts or only
starts late.

For files too large to page through, work from Grep counts and samples: search for each error
pattern, count it, and read a few matches with context lines around them. Do not read a large
file end to end.

## 4. Write the triage

Lead with one or two sentences: what is going wrong, since when, and how much. Then:

1. **What matters**: the two or three patterns that explain the problem, each with count, time
   range and its flags (burst, new). Quote one masked sample, and the exception and the first
   frame from the application's own code when there is a stack trace.
2. **Timeline**: how the patterns line up in time. A burst of one error right before another
   starts is often cause and effect; say so only when the times support it.
3. **Likely cause and next checks**: the dependency named in the error, a deploy or
   configuration change at the burst time, resource limits. Mark guesses as guesses.
4. **Noise**: one line on high-volume patterns that are normal.
