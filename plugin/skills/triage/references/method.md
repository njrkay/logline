# Triage method with Read, Glob and Grep

These tools read and search text; they do not run programs, decompress files or do arithmetic.
Every step below is either a Grep count, a Grep listing of a few matching lines, or a Read of a
slice of a file, with the arithmetic done by you from the numbers they return.

## 1. The tools

- **Grep** takes a regular expression in Rust regex syntax: `\d`, `\s`, `\w`, `\b`, `[...]`,
  `(a|b)`, `{n}` work; lookahead, lookbehind and backreferences do not. It is case-sensitive
  unless you set `-i`. Escape `( ) [ ] { } . * + ? | \ ^ $` when you mean them literally.
  - `output_mode: count` returns the number of matching lines per file (a line with two matches
    counts once). Point `path` at a directory and set `glob` (such as `*.log`) to count in every
    file at once.
  - `output_mode: content` with `-n` returns the matching lines with their line numbers. Always
    set `head_limit` (50 to 200) so that a common match does not flood the conversation. `-A`,
    `-B` and `-C` add lines of context, which is how you see the stack trace under an error line.
  - `multiline: true` lets a pattern span lines; it is slow on large files, so prefer `-A`.
- **Read** takes `offset` (the first line number) and `limit` (how many lines). Use it for the
  first lines, the last lines (`offset` = the line count minus 30) and the lines around a Grep
  hit. Very long lines can come back shortened.
- **Glob** finds files by name pattern, such as `**/*.log`.

Compressed files (`.gz`, `.bz2`, `.xz`, `.zst`, `.zip`) cannot be read or searched with these
tools. Ask the user to decompress them first; doing it for them needs their permission and is
outside this skill's tools. Rotated plain files such as `app.log.1` are
fine.

## 2. Size and format

- All lines: count `^`. Entries: count the timestamp at line start (such as
  `^\d{4}-\d\d-\d\d[T ]\d\d:`). Lines minus entries are continuation lines, mostly stack traces.
- Read the first and the last 30 lines to learn the layout, the time range and the time zone.
- Anchor level patterns to where the layout writes the level, for example
  `^\S+ \S+ +(ERROR|FATAL)\b` for `2026-12-19 10:22:01,123 ERROR ...`. An unanchored `ERROR`
  also counts messages that merely mention an error.

| Format | Looks like | Time prefix to anchor on | Level |
|---|---|---|---|
| Plain text, ISO 8601 | `2026-12-19 10:22:01,123 ERROR [main] c.e.Svc - ...` or `2026-12-19T10:22:01.123Z ...` | `^2026-12-19 10:2` or `^2026-12-19T10:2` | the first level word after the time: `TRACE DEBUG INFO NOTICE WARN WARNING ERROR ERR SEVERE CRITICAL FATAL ALERT EMERG PANIC` |
| logfmt (logrus text, Go slog, Heroku) | `time=2026-12-19T10:22:01Z level=error msg="..."` | `time="?2026-12-19T10:2` | `level=(error\|fatal\|panic)`, lower case |
| Python logging, default format | `ERROR:root:message` | none: this format has no time | the word before the first colon |
| Syslog (RFC 3164, journal short output) | `Dec 19 10:22:01 host app[42]: ...` | `^Dec 19 10:2`; days 1 to 9 are padded with a space: `^Dec  9 10:2` | usually not written; go by the words in the message |
| Syslog (RFC 5424) | `<11>1 2026-12-19T10:22:01Z host app 42 - - ...` | `^<\d+>1 2026-12-19T10:2` | the number in `<...>` modulo 8: 0 to 3 error or worse, 4 warning, 5 notice, 6 info, 7 debug |
| Web server access log (common, combined) | `203.0.113.9 - - [19/Dec/2026:10:22:01 +0000] "POST /orders" 503 512 "-" "agent"` | `\[19/Dec/2026:10:2` | the status after the quoted request: `" 5\d\d ` error, `" 4\d\d ` warning; never a word such as `/error` in the path or the user agent |
| Epoch time at line start | `1766138521.123 ...` | a prefix of the digits (section 5) | as for plain text |

Syslog lines carry no year: take it from the user or the surrounding context, and remember that
December lines in a log read in January belong to the year before. Times written with an offset
(`+0100`) are local to that offset; convert to UTC before comparing files or the user's times.

In access logs, 5xx is a server error (502, 503 and 504 usually mean an upstream or gateway
problem), 4xx is a client error and rarely the incident itself, except 429 (rate limited) and,
in nginx, 499 (the client gave up, often because the upstream was slow).

### JSON lines

One line is one entry; field order and spacing vary, so allow for them in patterns
(`"level":\s*50`, `"level":\s*"error"`). A stack trace sits inside a field, with `\n` escapes.

| Logger | Message | Level | Time | Error and stack |
|---|---|---|---|---|
| pino | `msg` | `level`, a number: 10 trace, 20 debug, 30 info, 40 warn, 50 error, 60 fatal | `time`, epoch milliseconds | `err.type`, `err.message`, `err.stack` |
| bunyan | `msg` | `level`, the same numbers as pino | `time`, ISO 8601 | `err.stack` |
| zap (production) | `msg` | `level`: debug, info, warn, error, dpanic, panic, fatal | `ts`, epoch seconds with a fraction | `stacktrace`, `error` |
| structlog | `event` | `level` | `timestamp` (when a timestamper is configured) | `exception` |
| logrus | `msg` | `level`: trace, debug, info, warning, error, fatal, panic | `time`, RFC 3339 | `error` |
| ECS, Logstash | `message` | `log.level`, often written as one flat key | `@timestamp` | `error.type`, `error.message`, `error.stack_trace` |
| Google Cloud Logging | `message` | `severity`: DEFAULT, DEBUG, INFO, NOTICE, WARNING, ERROR, CRITICAL, ALERT, EMERGENCY | `timestamp` or `time` | in `message` |

To count pino and bunyan errors and worse, use `"level":\s*[56]0\b`.

## 3. Entries and stack traces

An entry is the line that starts with a time (or a level, when there is no time), plus the lines
that continue it:

- **Java and Kotlin**: the exception line (`java.lang.IllegalStateException: ...`), frames
  `\tat com.example.Svc.load(Svc.java:41)`, `Caused by: X: ...`, `\t... 42 more`, and indented
  `Suppressed:` blocks. The exception type is on the first line; the root cause is the last
  `Caused by:`. The application frame nearest the failure is the first `at` line from the top
  that belongs to the application's own code (not the
  Java or Kotlin standard classes, including the runtime's internal ones, and not a framework).
- **Python**: `Traceback (most recent call last):`, pairs of `  File "<path>", line 12, in load_orders`
  and the line of code, then `ValueError: ...` at the start of a line. The most recent
  call is last, so the application frame nearest the failure is the last `File` line whose path
  is in the application's own code, not in Python's own modules or in modules from other projects. Chained exceptions put two tracebacks in one entry,
  joined by `During handling of the above exception, another exception occurred:` or
  `The above exception was the direct cause of the following exception:`; the last exception
  line is the one raised, the first is the root cause.
- **Go**: `panic: ...` (or `fatal error: ...`), an optional `[signal SIGSEGV: ...]` line, a blank
  line, `goroutine 1 [running]:`, then for each frame a function line that is not indented
  (`main.handler(0xc000010000)`) and an indented file line (`/app/handler.go:12 +0x1d`), then
  `created by ...` and often a final status line. The function lines are part of the panic, not new
  entries. The application frame is the first function after `goroutine N [running]:` that is
  not in `runtime.`.
- **JavaScript and .NET**: the message line, then indented `at ...` lines; .NET also has
  `--- End of inner exception stack trace ---`.
- Any other line that starts with whitespace continues the entry above it.

With Grep: see a trace with `-A 40` on the error line that starts it (with a `head_limit`); count
traces by their first line, not by frames; tally root causes by listing `^Caused by: [\w.$]+`
or the final exception lines (`^[\w.]+(Error|Exception): `).

## 4. Patterns

1. **List candidates.** Grep the error lines, then the warning lines, in content mode with `-n`
   and a `head_limit` of 100 to 200. A listing shows the start of the file first, so also list
   within the middle and the last part of the time range with a time prefix
   (`^2026-12-19 10:5.*ERROR`); a pattern that starts late would otherwise be missed.
2. **Mask the parts that vary** to see which lines share a shape. Strip the time, the level and
   leading `[thread]` or `[module]` blocks, then replace, in this order:

   | Variable part | Replace with |
   |---|---|
   | UUIDs | `<uuid>` |
   | e-mail addresses | `<email>` |
   | URLs | `<url>` (for access logs keep the method and path, masking ids in the path) |
   | IPv4 and IPv6 addresses, with ports | `<ip>` |
   | timestamps inside the message | `<time>` |
   | hex numbers (`0x1f`) and hex ids of 8 or more characters | `<hex>` |
   | long random-looking ids (24+ characters) | `<id>` |
   | quoted strings | `"<str>"` |
   | durations (`250ms`, `3.5s`) | `<dur>` |
   | sizes (`12KB`, `3 MiB`) | `<size>` |
   | any other number | `<num>` |
   | words containing digits (`worker-12`, `job4031`) | `<id>` |

   Lines whose masked text is the same, or differs in only a few words, are one pattern. Keep
   patterns with different exception types, or (for access logs) different status codes, apart.
3. **Count each pattern** with a regular expression built from its fixed words, with `.*` or
   `\S+` for the masked parts, for example `Query failed for order \d+`. Match only the line
   that starts the entry, never the frames of its stack trace.
4. **Reconcile.** Add up the counts of the patterns found at each level. If they fall short of
   the level total, there are patterns you have not seen: Grep cannot exclude the known ones
   (no lookahead), so count the level per time interval, find the intervals where your patterns
   do not account for the total, and list lines there. If a gap remains, report how many entries
   are unaccounted for.

## 5. Time: intervals, first and last, bursts, new

Count a pattern per interval by putting a time prefix in front of it. Dropping trailing digits
of the time widens the interval:

| Interval | ISO text | Access log | Syslog |
|---|---|---|---|
| one hour | `^2026-12-19 10:` | `\[19/Dec/2026:10:` | `^Dec 19 10:` |
| ten minutes (10:40 to 10:49) | `^2026-12-19 10:4` | `\[19/Dec/2026:10:4` | `^Dec 19 10:4` |
| one minute | `^2026-12-19 10:42` | `\[19/Dec/2026:10:42` | `^Dec 19 10:42` |

Combine prefix and pattern: `^2026-12-19 10:4.*Query failed for order`. For ISO times with a
`T` write `T` in place of the space; for JSON lines put the field in front
(`"time":\s*"2026-12-19T10:4`). For epoch times, drop the last k digits for intervals of about
10^k seconds (or milliseconds): seven of the ten digits of epoch seconds give 1,000-second
intervals, about 17 minutes.

- **Plan the counts**: 6 to 12 coarse intervals over the whole range (one Grep each), then the
  next finer prefix inside the busiest one. One minute is fine enough for an hour of logs.
- **First occurrence**: content mode, `-n`, `head_limit: 1`. Lines from several threads or
  merged files can be slightly out of order, so read a few lines around it.
- **Last occurrence**: the last interval with a non-zero count, then a listing inside it.
- **Burst**: the busiest interval at the finest level you counted holds at least 10 entries and
  at least five times the pattern's average for an interval of that length (its total times the
  interval length, divided by the whole time range). For example, 300 entries over 60 minutes
  average 5 a minute, so a minute with 25 or more is a burst.
- **New**: the pattern's first occurrence falls in the last fifth of the time range.

## 6. Large and multiple files

- **Large files**: do not Read them end to end. Work from Grep counts, listings with a
  `head_limit`, and Read slices with `offset` and `limit` around the line numbers Grep reports.
- **Several files**: count across all of them at once with a directory `path` and a `glob`, which
  returns one count per file; note which file (host, service) each pattern comes from, check
  each file's time zone, and compare first occurrences across files to see where a problem
  started.

## 7. Ranking

Rank patterns by level first (fatal, error, warning, then the rest), then by whether they burst
or are new, carry a stack trace, and by volume. High-volume info patterns are usually noise;
mention them in one line.
