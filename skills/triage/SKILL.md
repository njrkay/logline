---
name: triage
description: >-
  Triage a log file or a pasted log: groups thousands of lines into a few patterns with a
  bundled script, then explains what went wrong, when it started, and what to check next. Finds
  bursts of errors, errors that only started late in the window, and repeated stack traces
  (Java, Python, Go), and reads plain text, JSON lines, web server access logs and .gz files.
  Use when the user shares or points to a log and asks what is wrong, what changed, why a
  service failed, or to summarise errors. Not for writing logging code, configuring log
  shippers, or questions about one single log line.
argument-hint: "[log-file ...] [--since TIME]"
allowed-tools: Read Glob Grep
---

# Triage a log

Turn a log into a short account of what happened. The work is read-only: never restart
services, delete logs or change configuration unless the user asks.

## 1. Get the log

| Situation | What to do |
|---|---|
| A file is named or attached | Use it. Several files (one per service or host) can go in one run. |
| The user pasted log lines | Save them verbatim to a temporary file outside the repository first. |
| A directory is named | List the `*.log`, `*.jsonl`, `*.log.gz` and `*.out` files with Glob and use the ones that match what the user is asking about; ask if it is unclear. |
| Only a time is known ("since the deploy at 14:00") | Pass `--since` and `--until` as full date-times (`2026-12-19T14:00:00Z`), in the log's time zone if it has no offset. |

Logs can hold personal data and secrets. Samples are redacted by default; keep it that way
unless the user needs the raw values, and do not copy raw secrets into the answer.

## 2. Run the clusterer

```bash
python3 ${CLAUDE_SKILL_DIR}/scripts/cluster_logs.py <file> [<file> ...] --top 15
```

- On Windows, if `python3` is not found, use `python` or `py -3`. Python 3.9 or later.
- In chat on claude.ai `${CLAUDE_SKILL_DIR}` is not substituted; run the script by its path
  relative to this file (`scripts/cluster_logs.py`).
- Useful options: `--min-level warn` to drop the noise, `--since`/`--until` to window it,
  `--format json` for exact numbers, `--top 40` when many patterns matter (`--top 0` for all).
- If it stops on a truncated or corrupt `.gz` file, say so and leave that file out.
- If Python is not available, read the log with Read and Grep (search for ERROR, FATAL,
  Exception, Traceback, panic) and say that the triage was manual.

## 3. Write the triage

Lead with one or two sentences: what is going wrong, since when, and how much. Then:

1. **What matters**: the two or three patterns that explain the problem, each with its count,
   time range, and the flags the script gives (SPIKE with its time, NEW late in the window).
   Quote one redacted sample line and the exception and frame when there is a stack trace.
2. **Timeline**: how the patterns line up in time. A spike of one error right before another
   starts is usually cause and effect; say so only when the times support it.
3. **Likely cause and next checks**: concrete things to look at (the dependency named in the
   error, a deploy or config change at the spike time, resource limits). Mark guesses as guesses.
4. **Noise**: one line on the high-volume patterns that are normal and can be ignored.

Keep templates as the script prints them (`<num>`, `<ip>`, `<uuid>` mark the variable parts).
If the user asks about a single pattern, use Grep on the raw file to pull more examples.
