# Logline

**Turns a log file into what went wrong, when, and what to check next.**

A production log can be millions of lines of the same ten messages, with the one line that
matters buried in the middle. Logline has Claude size the log up with search counts, group the
entries into patterns by masking the parts that vary (ids, numbers, addresses), join stack traces
to the line that raised them, and flag the patterns that burst or only started late, by counting
them per time interval, then explain the incident from a page of patterns instead of the whole
file.

## Skill

| Skill | What it does |
|---|---|
| `/logline:triage [log-file ...]` | Sizes the log up with Grep counts by level and error type, groups entries into patterns following [the method](skills/triage/references/method.md), and writes a short triage: the patterns that explain the problem, how they line up in time, the likely cause and next checks, and what is normal noise. Reads plain text, logfmt, JSON lines (pino, bunyan, zap, structlog, logrus, ECS), syslog and web server access logs, with Java, Python and Go stack traces. Masks e-mail and IP addresses, credentials, cookies, session ids and tokens in quoted lines. |

## Install

From the directory in Claude: **Customize → Plugins**, search for *Logline*.

## Use it

1. "Here's the service log from last night's outage. What happened?"
2. "What changed in these logs after 14:00?"
3. "Summarise the errors in logs/ for the payments service."
4. "Is this stack trace new or has it been happening all week?"

## Limits

- Claude uses only its file reading and search tools (Read, Glob, Grep). It works from search
  counts and samples rather than reading every line, so the grouping is heuristic, counts are as
  exact as the search patterns, and a pattern that never shows up in the samples can be missed;
  the triage says when counts do not add up.
- Compressed logs (`.gz`, `.zip` and similar) cannot be searched with these tools: decompress
  them first, or approve a shell command for that when Claude asks.
- Pasted logs cannot be searched, only read, so a long paste is better shared as a file.
- Claude reads the raw lines. Masking applies to what it quotes back, is pattern-based, and
  cannot catch every kind of personal data.
- The repository root also holds a standalone command-line clusterer (standard-library Python)
  for very large files; it is not part of this plugin.

## What the plugin reads, runs, writes, and sends

The plugin is Markdown only: it contains no code and runs nothing itself. Claude reads the log
files you point it at with its file and search tools; what it reads is part of your conversation
with Claude, like any file you share. The plugin writes nothing and sends nothing anywhere. See
[PRIVACY.md](https://github.com/njrkay/logline/blob/main/PRIVACY.md).

## Contact

https://github.com/njrkay/logline/issues

## License

MIT, see [LICENSE](LICENSE).
