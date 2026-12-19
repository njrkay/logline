# Privacy

Logline runs on your machine and collects nothing. There is no telemetry, no account and no
service behind it: the plugin's script makes no network requests.

## What it reads

The log files you point it at (or that you paste, which the skill first saves to a temporary
file).

## What it writes

Nothing, except a temporary copy of pasted log text. Delete it when you are done.

## Redaction

The script's output includes up to two sample entries per pattern. By default it masks e-mail
addresses, IPv4 addresses, values of `password`/`secret`/`token`/`api_key`-style fields, bearer
and basic credentials, JWTs and passwords embedded in URLs before printing them, and the
pattern templates mask numbers, ids and addresses. Pass `--no-redact` only when you need the raw
values. Redaction is pattern-based and cannot catch every kind of personal data.

## What leaves your machine

Nothing, from the plugin. What the script prints is read by Claude in your conversation, under
Anthropic's own privacy policy; in chat on claude.ai, files you attach are processed the same way.

## Contact

Questions or concerns: https://github.com/njrkay/logline/issues
