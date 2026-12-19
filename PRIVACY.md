# Privacy

Logline collects nothing. There is no telemetry, no account and no service behind it. This
policy covers both editions: the Markdown-only edition in the Claude plugin directory
(`plugin/` in this repository) and the full edition with a bundled script (the repository root).

## What it reads

The log files you point it at, or the log text you paste.

- **Directory edition:** Claude reads the files with its own file reading and search tools. The
  plugin contains no code.
- **Full edition:** the bundled script reads the files; pasted text is first saved to a
  temporary file.

## What it writes

- **Directory edition:** nothing.
- **Full edition:** nothing, except a temporary copy of pasted log text. Delete it when you are
  done.

## Masking and redaction

Logs often hold personal data and secrets. The skill tells Claude to mask e-mail and IP
addresses (IPv4 and IPv6), credentials in `Authorization` headers and URLs, cookies and session
ids, JWTs, and the values of password, secret, token and key fields in anything it quotes back,
unless you ask for the raw values. In the full edition the script also redacts the sample entries
it prints by default; pass `--no-redact` only when you need the raw values. Masking is
pattern-based and cannot catch every kind of personal data.

## What leaves your machine

Nothing, from the plugin: neither edition makes network requests. The log lines Claude reads,
directly or from the script's output, are part of your conversation with Claude and are handled
under Anthropic's own privacy policy, the same as any file you share with Claude.

## Contact

Questions or concerns: https://github.com/njrkay/logline/issues
