# Grouping log lines into patterns

## Entries

A log entry is one line, plus the lines that continue it:

- lines that start with whitespace, `at ` (Java frames), `Caused by:`, `... N more`;
- a Python traceback: `Traceback (most recent call last):`, the indented `File "..."` lines,
  and the final `SomethingError: message` line;
- a Go panic: `panic: ...` followed by `goroutine N [running]:` and indented frames.

Keep these with the line above them, and record for the entry: the exception type (the last
`...Error`/`...Exception` line, or the innermost `Caused by:`), and the first frame that belongs to
the application rather than a framework or the standard library.

## Time and level

- Time: ISO 8601 (`2026-12-19T10:22:01.123Z`, `2026-12-19 10:22:01,123`), access-log
  (`[19/Dec/2026:10:22:01 +0000]`), syslog (`Dec 19 10:22:01`, no year), epoch seconds or
  milliseconds at the start of the line. Times with an offset are compared in UTC.
- Level: the first of `TRACE DEBUG INFO NOTICE WARN WARNING ERROR ERR SEVERE CRITICAL FATAL
  ALERT EMERG PANIC` near the start of the line; for access logs, status 5xx is an error and 4xx a
  warning.

## Masking

Strip the timestamp, level and leading `[thread]` or `[module]` blocks, then replace, in this
order:

| Variable part | Replace with |
|---|---|
| UUIDs | `<uuid>` |
| e-mail addresses | `<email>` |
| URLs | `<url>` (for access logs keep the method and path, masking ids in the path) |
| IPv4 and IPv6 addresses, with ports | `<ip>` |
| timestamps inside the message | `<time>` |
| hex numbers and hex ids of 8 or more characters | `<hex>` |
| long random-looking ids (24+ characters) | `<id>` |
| quoted strings | `"<str>"` |
| durations (`250ms`, `3.5s`) | `<dur>` |
| sizes (`12KB`, `3 MiB`) | `<size>` |
| any other number | `<num>` |
| words containing digits (`exec-12`, `job4031`) | `<id>` |

Lines whose masked text is the same, or differs in only a few words, are one pattern. Keep
patterns with different exception types, or (for access logs) different status codes, apart.

To count a pattern, turn its fixed words into a Grep regular expression (for example
`Query failed for order \d+`) and count matches.

## Flags

Split the time range into about 60 equal intervals (1 minute for an hour of logs, 5 minutes for
a few hours, 1 hour for a few days).

- **Burst**: the pattern's busiest interval holds at least 10 entries and at least five times
  its average per interval.
- **New**: the pattern first appears in the last fifth of the time range.

## Ranking

Rank patterns by level first (fatal, error, warning, then the rest), then by whether they burst
or are new, carry a stack trace, and by volume. High-volume info patterns are usually noise;
mention them in one line.
