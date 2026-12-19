---
name: triage
description: >-
  Triage a log file or a pasted log: groups thousands of lines into a few patterns, then explains
  what went wrong, when it started, and what to check next. Finds bursts of errors, errors that
  only started late in the window, and repeated stack traces (Java, Python, Go), in plain text,
  logfmt, JSON lines, syslog and web server access logs. Use when the user shares or points to a
  log and asks what is wrong, what changed, why a service failed, or to summarise errors. Not
  for writing logging code, configuring log shippers, or questions about one single log line.
argument-hint: "[log-file ...] [since TIME]"
allowed-tools: Read Glob Grep
---

# Triage a log

Turn a log into a short account of what happened, using only Read, Glob and Grep: count with
Grep, read slices with Read, never page through a large file end to end. The work is read-only:
never restart services, delete logs or change configuration unless the user asks.

## Privacy

You read raw lines, but logs hold personal data and secrets. In everything you show (quoted
lines, pattern templates, the Grep patterns you mention), mask the following unless the user asks
for raw values:

- e-mail addresses as `<email>`; IPv4 and IPv6 addresses as `<ip>`, including short IPv6 forms
  such as `2001:db8::1` and `fe80::1%eth0`;
- the whole value of `Authorization` and `Proxy-Authorization` headers, whatever the scheme
  (Bearer, Basic, Token, Digest, signed cloud requests), and any `Bearer ...` or `Basic ...`
  credential elsewhere in a line;
- JWTs (three dot-separated base64url parts, the first starting `eyJ`);
- every name=value pair in `Cookie` and `Set-Cookie` values, and session ids (`JSESSIONID`,
  `PHPSESSID`, `sid`, `connect.sid`, `session_id`);
- the value of any key whose name ends in a secret word, such as `password`, `passwd`, `pwd`,
  `secret`, `client_secret`, `token`, `access_token`, `refresh_token`, `api_key`, `access_key`,
  `private_key`, `credentials` or `signature`, in `key=value`, `key: value`, JSON
  `"key": "value"` and URL query string form (keep the key, replace the whole value, quoted
  values included);
- credentials in URLs: `https://user:password@host` becomes `https://<user>:<redacted>@host`, and
  a token used as the user name (`https://<token>@host`) is masked too;
- PEM private key blocks, and names, phone numbers, postal addresses, card numbers or customer
  ids that identify a person, where you notice them.

Masking is by pattern and can miss a format; if you are unsure a line is clean, describe it
instead of quoting it.

## 1. Get the log

| Situation | What to do |
|---|---|
| A file is named or attached | Use it; several files (one per service or host) can be triaged together. |
| Log lines are pasted | Work from the conversation: Grep cannot search it, so count by reading. For a very long paste, ask for the file instead. |
| A directory is named | Glob for `**/*.log`, `**/*.log.[0-9]*`, `**/*.jsonl`, `**/*.out` and `**/*.txt`, and pick the files that match the question; ask if it is unclear. |
| A compressed file (`.gz`, `.bz2`, `.xz`, `.zst`, `.zip`) | Read, Glob and Grep cannot look inside it. Ask the user to decompress it, or to approve a shell command that does; that is outside this skill's tools and needs their permission. |
| A time is known ("since the deploy at 14:00") | Restrict every count and search below to that window with a time prefix (method, section 5). |

## 2. Size it up

Follow [references/method.md](references/method.md), sections 1 and 2:

- count all lines (Grep `^`, `output_mode: count`) and the lines that start an entry (the
  timestamp at line start); the difference is stack traces and other continuation lines;
- Read the first 30 lines, and the last 30 (`offset` = line count minus 30), to learn the format,
  the time range and the time zone;
- count lines per level, with the level pattern anchored where the format writes it, so that a
  word such as "error" inside a message or a URL path is not counted;
- count trace starts: `^Traceback \(most recent call last\)`, `^(panic|fatal error): `, and list
  `^Caused by: [\w.$]+` with a `head_limit` to tally Java root causes;
- for access logs, count status classes: `" 5\d\d ` and `" 4\d\d `.

## 3. Group the lines into patterns

Follow [references/method.md](references/method.md), sections 3 to 5: list a sample of error and
warning lines from the start, middle and end of the time range (Grep in content mode, always
with a `head_limit`), mask the parts that vary to see which lines share a shape, join stack
traces to the line that raised them, and count each pattern with Grep. Check that the pattern
counts add up to the level totals; if they do not, there are patterns you have not seen yet.

For each pattern of interest, find its count, first and last time, and whether it bursts or only
starts late, by counting it per time interval with a time prefix.

## 4. Write the triage

Lead with one or two sentences: what is going wrong, since when, and how much. Then:

1. **What matters**: the two or three patterns that explain the problem, each with count, time
   range and its flags (burst, new). Quote one masked sample, and the exception and the
   application frame nearest the failure when there is a stack trace.
2. **Timeline**: how the patterns line up in time. A burst of one error right before another
   starts is often cause and effect; say so only when the times support it.
3. **Likely cause and next checks**: the dependency named in the error, a deploy or
   configuration change at the burst time, resource limits. Mark guesses as guesses.
4. **Noise**: one line on high-volume patterns that are normal.

Say how the numbers were obtained (Grep counts, or reading a sample), and name any file you could
not read, such as a compressed one.
