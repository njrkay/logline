# Logline

**Turns a log file into what went wrong, when, and what to check next.**

A production log can be millions of lines of the same ten messages, with the one line that
matters buried in the middle. Logline has Claude size the log up with counts, group the entries
into patterns by masking the parts that vary (ids, numbers, addresses), join stack traces to the
line that raised them, and flag the patterns that burst or only started late, then explain the
incident from a page of patterns instead of the whole file.

## Skill

| Skill | What it does |
|---|---|
| `/logline:triage [log-file ...]` | Sizes the log up with Grep counts by level and error type, groups entries into patterns following `references/method.md`, and writes a short triage: the patterns that explain the problem, how they line up in time, the likely cause and next checks, and what is normal noise. Masks e-mail and IP addresses, secrets and tokens in quoted lines. |

## Install

From the directory in Claude: **Customize → Plugins**, search for *Logline*.

## Use it

1. "Here's the service log from last night's outage. What happened?"
2. "What changed in these logs after 14:00?"
3. "Summarise the errors in logs/ for the payments service."
4. "Is this stack trace new or has it been happening all week?"

## Limits

Claude works from Grep counts and samples rather than reading every line, so the grouping is
heuristic and counts are as exact as the search patterns. Masking of secrets in quoted lines is
pattern-based and cannot catch every kind of personal data. The repository root also holds a
standalone command-line clusterer (standard-library Python) for very large files; it is not part
of this plugin.

## What the plugin reads, runs, writes, and sends

The plugin is Markdown only: it contains no code and runs nothing itself. Claude reads the log
files you point it at with its file and search tools. Nothing is written and nothing is sent
anywhere by the plugin. See [PRIVACY.md](https://github.com/njrkay/logline/blob/main/PRIVACY.md).

## Contact

https://github.com/njrkay/logline/issues

## License

MIT, see [LICENSE](LICENSE).
