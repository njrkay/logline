#!/usr/bin/env python3
"""Logline: group log lines into patterns so a large log can be read in a minute.

    python3 cluster_logs.py FILE [FILE ...] [--top 15] [--format text|json] [--min-level warn]
                            [--since ISO] [--until ISO] [--no-redact]

FILE may be plain text, JSON lines, or .gz; `-` reads standard input. Standard library only, no
network access. Multi-line entries (Java and Python stack traces, Go panics, indented continuation
lines) are joined to the line that starts them.

Each pattern is a template with its variable parts masked (numbers, ids, addresses, quoted
values), with its count, levels, first and last time, a spike flag when it bursts, a new flag
when it first appears late in the window, and up to two sample entries. Samples are redacted by
default: e-mail addresses, IPv4 and IPv6 addresses, secrets in key=value pairs (including keys
such as access_token or DB_PASSWORD), Authorization and Cookie header values, bearer and basic
credentials, passwords in URLs and JWTs are masked. Patterns are ranked by severity, volume,
spikes and novelty.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import io
import ipaddress
import json
import math
import re
import sys
import zlib
from collections import Counter, defaultdict

LEVELS = {"trace": 0, "debug": 1, "info": 2, "notice": 2, "warn": 3, "error": 4, "fatal": 5}
LEVEL_WORDS = {
    "TRACE": "trace", "DEBUG": "debug", "DBG": "debug", "FINE": "debug", "FINER": "trace", "FINEST": "trace",
    "INFO": "info", "INF": "info", "NOTICE": "notice", "WARN": "warn", "WARNING": "warn", "WRN": "warn",
    "ERROR": "error", "ERR": "error", "SEVERE": "error", "CRIT": "fatal", "CRITICAL": "fatal",
    "FATAL": "fatal", "ALERT": "fatal", "EMERG": "fatal", "EMERGENCY": "fatal", "PANIC": "fatal",
}
LEVEL_RE = re.compile(r"(?<![\w-])(" + "|".join(sorted(LEVEL_WORDS, key=len, reverse=True)) + r")(?![\w-])", re.I)
LEVEL_WEIGHT = {"trace": 0.05, "debug": 0.1, "info": 0.5, "notice": 0.6, "warn": 2.0, "error": 4.0, "fatal": 6.0, None: 0.5}

NOW = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
TS_PATTERNS = [
    # 2026-12-19T10:22:01.123Z, 2026-12-19 10:22:01,123 +0100
    ("iso", re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s?(Z|[+-]\d{2}:?\d{2})?")),
    # [19/Dec/2026:10:22:01 +0000]  (web server access logs)
    ("clf", re.compile(r"\[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]")),
    # Dec 19 10:22:01  (syslog, no year)
    ("syslog", re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})")),
    # 2026/12/19 10:22:01
    ("slash", re.compile(r"(\d{4})/(\d{2})/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?")),
    # 1734603721 or 1734603721123 at the start of the line
    ("epoch", re.compile(r"^(\d{10})(?:\.(\d+)|(\d{3}))?\b")),
]

CONT_RE = re.compile(r"^(\s+\S|\s*at [\w$.<>/]+\(|\s*Caused by:|\s*\.\.\. \d+ (more|common frames)|Traceback \(most recent call last\)|\s*File \")")
EXC_LINE_RE = re.compile(r"^([A-Za-z_][\w.$]*(Error|Exception|Exit|Interrupt|Warning|Fault|Panic|Failure))(:|$)")
EXC_ANY_RE = re.compile(r"\b((?:[a-z_][\w$]*\.)*[A-Z][\w$]*(?:Error|Exception|Fault|Failure))\b")
PY_FRAME_RE = re.compile(r'File "([^"]+)", line \d+, in (\S+)')
JAVA_FRAME_RE = re.compile(r"at ([\w$.<>/]+)\(")
GO_PANIC_RE = re.compile(r"^panic: ")
# lines of a Go panic after "goroutine N [running]:": function calls (not indented), "created by",
# the "[signal ...]" note and the "exit status N" that `go run` prints
GO_TRACE_RE = re.compile(r"^(created by |\[signal |exit status \d|[\w./()*\[\]-]+\(.*\)\s*$)")
GO_FUNC_RE = re.compile(r"^([\w./-]+(?:\.\(\*?\w+\))?\.[\w.]+)\(")
# an IPv6 candidate: hex groups and colons (optionally an IPv4 tail and a %zone); checked with
# the ipaddress module so that times such as 10:22:01 and words such as Foo::Bar are left alone
IPV6_CAND_RE = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:.]*[0-9A-Fa-f])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f.]*(?:%[\w.-]+)?(?![\w:])")


class IPv6Mask:
    """IPV6_CAND_RE, run only on text that can hold an IPv6 address (it is slow on long text)."""

    @staticmethod
    def sub(rep, text):
        return IPV6_CAND_RE.sub(rep, text) if "::" in text or text.count(":") >= 7 else text


def _ipv6(m):
    cand = m.group(0).split("%", 1)[0]
    try:
        ipaddress.IPv6Address(cand)
    except ValueError:
        return m.group(0)
    return "<ip>"

MASKS = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b"), "<email>"),
    (re.compile(r"\bhttps?://[^\s\"'<>]+"), "<url>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<ip>"),
    (IPv6Mask, _ipv6),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "<time>"),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b"), "<time>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<hex>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b", re.I), "<hex>"),
    (re.compile(r"\b[A-Za-z0-9_-]{24,}\b(?<![a-z_]{24})"), "<id>"),
    (re.compile(r"\"(?:[^\"\\]|\\.){0,200}\""), "\"<str>\""),
    (re.compile(r"(?<![\w])'(?:[^'\\]|\\.){1,200}'"), "'<str>'"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|us|µs|ns|s|sec|secs|seconds|m|min|h)\b"), "<dur>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:[KMGT]i?B|bytes|B)\b"), "<size>"),
    (re.compile(r"(?<![\w.])[-+]?\d+(?:[.,]\d+)*(?![\w])"), "<num>"),
    (re.compile(r"\b(?=\w*\d)\w+\b"), "<id>"),
]

SECRET_KEYS = (r"pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
               r"credentials?|j?sess(?:ion)?[_-]?id|phpsessid|sid|auth[_-]?key|signature")


def _secret_value(m):
    v = m.group(3)
    q = v[0] if v[:1] in ("\"", "'") and len(v) > 1 and v[-1] == v[0] else ""
    return f"{m.group(1)}{m.group(2)}{q}<redacted>{q}"


REDACT = [
    # whole Cookie / Set-Cookie header values: every name=value pair in them
    (re.compile(r"(?i)\b((?:set-)?cookie)(\"?\s*[:=]\s*)(\"[^\"\n]*\"|[^\"\n]*)"), _secret_value),
    # Authorization headers with any scheme (Bearer, Basic, Token, Digest, AWS4-HMAC-SHA256 ...)
    (re.compile(r"(?i)\b((?:proxy-)?authorization)(\"?\s*[:=]\s*)(\"[^\"\n]*\"|(?!<)(?:[A-Za-z][\w-]*\s+)?[^\s\"',;]+)"), _secret_value),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "://<user>:<redacted>@"),
    (re.compile(r"(?i)\bbearer\s+(?!<)[A-Za-z0-9._~+/=-]+"), "Bearer <redacted>"),
    (re.compile(r"(?i)\bbasic\s+(?!<)[A-Za-z0-9+/=]{8,}"), "Basic <redacted>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"), "<jwt>"),
    # key=value, key: value and "key": "value", also for keys that end in a secret word
    # (access_token, client_secret, DB_PASSWORD, AWS_SECRET_ACCESS_KEY, JSESSIONID)
    (re.compile(r"(?i)(?<![a-z0-9])((?:" + SECRET_KEYS + r"))(\"?\s*[=:]\s*)"
                r"(\"[^\"\n]*\"|'[^'\n]*'|(?!Bearer |Basic |<)[^\s\"',;&}]+)"), _secret_value),
    (re.compile(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b"), "<email>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (IPv6Mask, _ipv6),
]


# ---------------------------------------------------------------- reading
def open_text(path: str):
    if path == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    with open(path, "rb") as fh:
        magic = fh.read(2)
    if magic == b"\x1f\x8b":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace", newline="")


def parse_time(text: str, year_hint: int):
    """Return (datetime or None, end index of the timestamp in text or 0)."""
    head = text[:120]
    for kind, rx in TS_PATTERNS:
        m = rx.search(head)
        if not m or (kind in ("syslog", "epoch") and m.start() != 0):
            continue
        try:
            if kind == "iso":
                y, mo, d, h, mi, s, frac, tz = m.groups()
                t = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s),
                                int((frac or "0")[:6].ljust(6, "0")))
                t = apply_tz(t, tz)
            elif kind == "clf":
                d, mon, y, h, mi, s, tz = m.groups()
                t = apply_tz(dt.datetime(int(y), MONTHS[mon], int(d), int(h), int(mi), int(s)), tz)
            elif kind == "syslog":
                mon, d, h, mi, s = m.groups()
                if mon not in MONTHS:
                    continue
                t = dt.datetime(year_hint, MONTHS[mon], int(d), int(h), int(mi), int(s))
                if t - NOW > dt.timedelta(days=2):   # December lines read in January: last year
                    t = t.replace(year=year_hint - 1)
            elif kind == "slash":
                y, mo, d, h, mi, s, frac = m.groups()
                t = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), int((frac or "0")[:6].ljust(6, "0")))
            else:
                secs, frac, ms = m.groups()
                t = dt.datetime.fromtimestamp(int(secs), dt.timezone.utc).replace(tzinfo=None)
                if ms:
                    t += dt.timedelta(milliseconds=int(ms))
                elif frac:
                    t += dt.timedelta(microseconds=int(frac[:6].ljust(6, "0")))
            return t, m.end()
        except (ValueError, KeyError, OverflowError, OSError):
            continue
    return None, 0


def apply_tz(t: dt.datetime, tz):
    """Normalise to naive UTC so times from different offsets compare correctly."""
    if not tz:
        return t
    if tz == "Z":
        return t
    sign = 1 if tz[0] == "+" else -1
    digits = tz[1:].replace(":", "")
    offset = dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
    return t - sign * offset


def find_level(text: str):
    # access logs: "GET /x HTTP/1.1" 503. The status decides, not a word such as /error in the
    # path or the user agent; a level word before the quoted request still wins.
    acc = re.search(r"\"\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s[^\"]*\"\s(\d{3})\b", text)
    m = LEVEL_RE.search(text[:160])
    if acc and (m is None or m.start() > acc.start()):
        return status_level(int(acc.group(1)))
    if m:
        return LEVEL_WORDS[m.group(1).upper()]
    return None


def status_level(code: int):
    return "error" if code >= 500 else "warn" if code >= 400 else "info"


def json_entry(line: str, year_hint: int = 2000):
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None

    def pick(*keys):
        for k in keys:
            if obj.get(k) not in (None, ""):   # flat dotted keys, as ECS writes "log.level"
                return obj[k]
            cur = obj
            for part in k.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    cur = None
                    break
            if cur not in (None, ""):
                return cur
        return None
    msg = pick("msg", "message", "event", "log", "text", "error.message", "err")
    lvl = pick("level", "severity", "lvl", "log.level", "levelname", "loglevel", "status")
    ts = pick("time", "timestamp", "ts", "@timestamp", "date", "datetime", "t")
    exc = pick("error.stack_trace", "error.stack", "err.stack", "stack_trace", "stacktrace", "stack", "exception",
               "exc_info", "error.type", "exception.type", "err.type")
    if isinstance(exc, bool):   # structlog's exc_info=True
        exc = None
    if msg is None:
        msg = " ".join(f"{k}={v}" for k, v in list(obj.items())[:6] if not isinstance(v, (dict, list)))
    level = None
    if isinstance(lvl, str) and lvl.strip().isdigit():
        lvl = int(lvl)
    if isinstance(lvl, str):
        level = LEVEL_WORDS.get(lvl.upper())
    elif isinstance(lvl, (int, float)) and not isinstance(lvl, bool) and math.isfinite(lvl):
        n = int(lvl)
        if 100 <= n <= 599:   # an HTTP status field
            level = status_level(n)
        else:   # pino/bunyan numeric levels
            level = {10: "trace", 20: "debug", 30: "info", 40: "warn", 50: "error", 60: "fatal"}.get(n)
    t = None
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        try:
            # seconds, milliseconds, microseconds or nanoseconds since the epoch
            secs = ts / 1e9 if ts > 1e17 else ts / 1e6 if ts > 1e14 else ts / 1000 if ts > 1e11 else ts
            t = dt.datetime.fromtimestamp(secs, dt.timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            t = None
    elif isinstance(ts, str):
        t, _ = parse_time(ts, year_hint)
    if isinstance(exc, dict):   # pino/bunyan err object without a stack: keep its type and message
        exc = ": ".join(str(exc[k]) for k in ("type", "message") if exc.get(k))
    return {"time": t, "level": level, "message": str(msg), "exc": str(exc)[:2000] if exc else ""}


class Entry:
    __slots__ = ("time", "level", "message", "extra", "raw", "source")

    def __init__(self, time, level, message, raw, source):
        self.time, self.level, self.message, self.raw, self.source = time, level, message, raw, source
        self.extra: list[str] = []


def read_entries(paths, year_hint):
    """Yield Entry objects, joining continuation lines to the entry they belong to."""
    for path in paths:
        cur = None
        in_trace = False
        in_go = False
        with open_text(path) as fh:
            for line in fh:
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                stripped = line.lstrip()
                if cur is not None:
                    if CONT_RE.match(line):
                        cur.extra.append(line)
                        if stripped.startswith("Traceback"):
                            in_trace = True
                        continue
                    if in_trace and EXC_LINE_RE.match(line):
                        cur.extra.append(line)
                        in_trace = False
                        continue
                    in_trace = False
                    if in_go and GO_TRACE_RE.match(line) and parse_time(line, year_hint)[0] is None:
                        cur.extra.append(line)
                        continue
                    in_go = False
                if stripped.startswith("{"):
                    j = json_entry(stripped, year_hint)
                    if j is not None:
                        if cur is not None:
                            yield cur
                        cur = Entry(j["time"], j["level"], j["message"], line, path)
                        if j["exc"]:
                            cur.extra.extend(j["exc"].splitlines()[:40])
                        continue
                t, end = parse_time(line, year_hint)
                msg = line[end:] if end else line
                level = find_level(line)
                if t is None and level is None and cur is not None and not GO_PANIC_RE.match(line) \
                        and (EXC_LINE_RE.match(line) or line.startswith("goroutine ")):
                    cur.extra.append(line)
                    in_go = line.startswith("goroutine ")
                    continue
                if cur is not None:
                    yield cur
                cur = Entry(t, level, clean_message(msg, level), line, path)
                in_go = bool(GO_PANIC_RE.match(line))
        if cur is not None:
            yield cur


ACCESS_RE = re.compile(r"\"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE) (\S+) HTTP/[\d.]+\" (\d{3})\b")


def clean_message(msg: str, level):
    """Drop leading separators, the level word and [thread] or [module] blocks so templates start
    at the message itself."""
    m = ACCESS_RE.search(msg)
    if m:
        path = m.group(2).split("?", 1)[0]
        return f"{m.group(1)} {path}"
    for _ in range(4):
        before = msg
        msg = msg.lstrip(" \t:|-")
        if level and LEVEL_RE.match(msg):
            msg = LEVEL_RE.sub("", msg, count=1)
        msg = re.sub(r"^\[[^\]]{0,80}\]", "", msg)
        if msg == before:
            break
    return msg.strip(" \t:|-")


def entry_key(e) -> str:
    """Extra grouping key: the HTTP status of an access-log line."""
    m = ACCESS_RE.search(e.raw)
    return f"HTTP {m.group(3)}" if m else ""


# ---------------------------------------------------------------- templates
def mask(text: str) -> str:
    text = text[:600]
    for rx, rep in MASKS:
        text = rx.sub(rep, text)
    return re.sub(r"\s+", " ", text).strip()


def exception_signature(entry: Entry) -> str:
    """Exception type and the innermost own frame, for entries that carry a stack trace."""
    if not entry.extra:
        m = EXC_ANY_RE.search(entry.message)
        return m.group(1) if m else ""
    exc, frame = "", ""
    for ln in entry.extra:
        s = ln.strip()
        m = EXC_LINE_RE.match(s) or (re.match(r"^Caused by: ([\w.$]+)", s))
        if m:
            exc = m.group(1)
        if not frame:
            fm = JAVA_FRAME_RE.search(s)
            if fm and not fm.group(1).startswith(("java.", "javax.", "sun.", "jdk.", "kotlin.", "scala.")):
                frame = fm.group(1)
    if GO_PANIC_RE.match(entry.raw):
        exc = exc or "panic"
        for ln in entry.extra:   # the first function outside the Go runtime
            gm = GO_FUNC_RE.match(ln)
            if gm and not gm.group(1).startswith("runtime."):
                frame = gm.group(1)
                break
    for ln in entry.extra:
        pm = PY_FRAME_RE.search(ln)
        if pm and "site-packages" not in pm.group(1) and "/lib/python" not in pm.group(1):
            frame = f"{pm.group(1).replace(chr(92), '/').rsplit('/', 1)[-1]}:{pm.group(2)}"
    if not exc:
        m = EXC_ANY_RE.search(entry.message + " " + " ".join(entry.extra[:3]))
        exc = m.group(1) if m else ""
    return f"{exc} @ {frame}" if frame else exc


class Cluster:
    __slots__ = ("tokens", "count", "levels", "first", "last", "samples", "buckets", "exc", "sources", "order")

    def __init__(self, tokens, order):
        self.tokens = tokens
        self.count = 0
        self.levels: Counter = Counter()
        self.first = self.last = None
        self.samples: list[str] = []
        self.buckets: Counter = Counter()
        self.exc = ""
        self.sources: Counter = Counter()
        self.order = order

    @property
    def template(self):
        return " ".join(self.tokens)


class Clusterer:
    """Drain-style grouping: candidates share token count and first token; a template absorbs a
    line when most of their tokens agree, and the tokens that differ become <*>."""

    def __init__(self, threshold=0.6, max_per_group=300, max_total=20000):
        self.groups: dict = defaultdict(list)
        self.threshold = threshold
        self.max_per_group = max_per_group
        self.max_total = max_total
        self.total = 0
        self.overflow = None

    def add(self, tokens, key_extra):
        head = tokens[0] if tokens and "<" not in tokens[0] else "*"
        gkey = (len(tokens), head, key_extra)
        best, best_sim = None, 0.0
        for c in self.groups[gkey]:
            same = sum(1 for a, b in zip(c.tokens, tokens) if a == b or a == "<*>")
            sim = same / max(len(tokens), 1)
            if sim > best_sim:
                best, best_sim = c, sim
        if best is not None and (best_sim >= self.threshold or len(tokens) <= 2 and best_sim >= 0.5):
            best.tokens = [a if a == b else "<*>" for a, b in zip(best.tokens, tokens)]
            return best
        if len(self.groups[gkey]) >= self.max_per_group or self.total >= self.max_total:
            if self.overflow is None:
                self.overflow = Cluster(["<other", "patterns>"], -1)
            return self.overflow
        c = Cluster(list(tokens), self.total)
        self.groups[gkey].append(c)
        self.total += 1
        return c

    def clusters(self):
        out = [c for g in self.groups.values() for c in g]
        if self.overflow is not None:
            out.append(self.overflow)
        return out


def redact(text: str) -> str:
    for rx, rep in REDACT:
        text = rx.sub(rep, text)
    return text


# ---------------------------------------------------------------- analysis
NICE_BUCKETS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 6 * 3600, 86400, 7 * 86400]


def choose_bucket(span_seconds: float) -> int:
    for b in NICE_BUCKETS:
        if span_seconds / b <= 80:
            return b
    return NICE_BUCKETS[-1]


def fmt_bucket(b: int) -> str:
    return f"{b}s" if b < 60 else f"{b // 60}m" if b < 3600 else f"{b // 3600}h" if b < 86400 else f"{b // 86400}d"


def iso(t):
    return t.strftime("%Y-%m-%d %H:%M:%S") if t else None


def analyze(paths, args):
    year_hint = dt.datetime.now(dt.timezone.utc).year
    since = parse_time(args.since, year_hint)[0] if args.since else None
    until = parse_time(args.until, year_hint)[0] if args.until else None
    min_level = LEVELS.get(args.min_level) if args.min_level else None
    cl = Clusterer()
    timed: list = []   # (cluster, time) for bucketing after the span is known
    stats = Counter()
    level_totals: Counter = Counter()
    first = last = None
    for e in read_entries(paths, year_hint):
        stats["entries"] += 1
        stats["lines"] += 1 + len(e.extra)
        if e.time is not None:
            if since and e.time < since:
                continue
            if until and e.time > until:
                continue
        if min_level is not None and LEVELS.get(e.level, 2) < min_level:
            continue
        stats["kept"] += 1
        sig = entry_key(e) or (exception_signature(e) if (e.extra or e.level in ("error", "fatal")) else "")
        text = e.message if args.no_redact else redact(e.message)
        tokens = mask(text).split(" ") if text.strip() else ["<empty>"]
        tokens = tokens[:40]
        c = cl.add(tokens, sig)
        c.count += 1
        c.levels[e.level or "unknown"] += 1
        c.sources[e.source] += 1
        if sig and not c.exc:
            c.exc = sig
        level_totals[e.level or "unknown"] += 1
        if e.time is not None:
            stats["timed"] += 1
            c.first = e.time if c.first is None or e.time < c.first else c.first
            c.last = e.time if c.last is None or e.time > c.last else c.last
            first = e.time if first is None or e.time < first else first
            last = e.time if last is None or e.time > last else last
            if len(timed) < 5_000_000:
                timed.append((c, e.time))
        sample = (e.raw + ("\n" + "\n".join(e.extra[:12]) if e.extra else ""))[:1500]
        if not args.no_redact:
            sample = redact(sample)
        if len(c.samples) < 2:
            c.samples.append(sample)
        else:
            c.samples[1] = sample
    clusters = [c for c in cl.clusters() if c.count]
    bucket = None
    totals_by_bucket: Counter = Counter()
    errors_by_bucket: Counter = Counter()
    n_buckets = 0
    if first is not None and last is not None and last > first:
        span = (last - first).total_seconds()
        bucket = choose_bucket(span)
        n_buckets = int(span // bucket) + 1
        for c, t in timed:
            b = int((t - first).total_seconds() // bucket)
            c.buckets[b] += 1
            totals_by_bucket[b] += 1
        for c in clusters:
            if c.levels.get("error", 0) + c.levels.get("fatal", 0) > 0:
                for b, n in c.buckets.items():
                    errors_by_bucket[b] += n
    results = []
    for c in clusters:
        lvl = max(c.levels, key=lambda k: (LEVELS.get(k, 2), c.levels[k]))
        spike = None
        if bucket and n_buckets >= 6 and c.buckets:
            peak_b, peak = max(c.buckets.items(), key=lambda kv: kv[1])
            mean = c.count / n_buckets
            if peak >= 10 and peak >= 5 * mean:
                spike = {"at": iso(first + dt.timedelta(seconds=peak_b * bucket)), "count": peak,
                         "per": fmt_bucket(bucket), "times_mean": round(peak / mean, 1)}
        new = bool(bucket and c.first and first and (c.first - first).total_seconds() > 0.8 * (last - first).total_seconds()
                   and n_buckets >= 6)
        score = LEVEL_WEIGHT.get(lvl, 0.5) * math.log(c.count + 1, 2) + (3 if spike else 0) + (2 if new else 0) \
            + (1.5 if c.exc else 0)
        results.append({
            "template": c.template, "count": c.count, "level": lvl, "levels": dict(c.levels),
            "first": iso(c.first), "last": iso(c.last), "exception": c.exc or None, "spike": spike, "new": new,
            "sources": dict(c.sources) if len(paths) > 1 else None, "samples": c.samples, "score": round(score, 2),
        })
    results.sort(key=lambda r: (-r["score"], -r["count"]))
    timeline = None
    if bucket:
        timeline = {"bucket": fmt_bucket(bucket), "start": iso(first),
                    "all": [totals_by_bucket.get(i, 0) for i in range(n_buckets)],
                    "errors": [errors_by_bucket.get(i, 0) for i in range(n_buckets)]}
    summary = {"files": paths, "lines": stats["lines"], "entries": stats["entries"], "kept": stats["kept"],
               "with_time": stats["timed"], "start": iso(first), "end": iso(last), "patterns": len(results),
               "levels": dict(level_totals), "timeline": timeline, "redacted": not args.no_redact}
    return summary, results


# ---------------------------------------------------------------- output
BARS = " ▁▂▃▄▅▆▇█"


def spark(values):
    if not values:
        return ""
    if len(values) > 80:
        step = len(values) / 80
        values = [sum(values[int(i * step):int((i + 1) * step)] or [0]) for i in range(80)]
    top = max(values) or 1
    return "".join(BARS[min(8, math.ceil(v / top * 8))] if v else BARS[0] for v in values)


def render_text(summary, results, top):
    out = []
    lv = summary["levels"]
    lv_text = ", ".join(f"{k} {lv[k]}" for k in sorted(lv, key=lambda k: -LEVELS.get(k, 2)))
    out.append(f"Logline: {summary['entries']} entries ({summary['lines']} lines) in {len(results)} patterns"
               + (f", {summary['kept']} after filters" if summary["kept"] != summary["entries"] else ""))
    if summary["start"]:
        out.append(f"Time: {summary['start']} to {summary['end']} (UTC where the log gave an offset)")
    out.append(f"Levels: {lv_text}")
    tl = summary["timeline"]
    if tl:
        out.append(f"All entries per {tl['bucket']}: |{spark(tl['all'])}|")
        if any(tl["errors"]):
            out.append(f"Errors per {tl['bucket']}:      |{spark(tl['errors'])}|")
    out.append("")
    shown = results[:top] if top else results
    for i, r in enumerate(shown, 1):
        flags = []
        if r["spike"]:
            s = r["spike"]
            flags.append(f"SPIKE {s['count']}/{s['per']} at {s['at']} ({s['times_mean']}x its average)")
        if r["new"]:
            flags.append("NEW late in the window")
        when = f"{r['first']} .. {r['last']}" if r["first"] else "no timestamps"
        out.append(f"#{i}  {r['level'].upper()}  x{r['count']}  {when}" + (f"  [{'; '.join(flags)}]" if flags else ""))
        out.append(f"    {r['template'][:300]}")
        if r["exception"]:
            label = "status" if r["exception"].startswith("HTTP ") else "exception"
            out.append(f"    {label}: {r['exception'].replace('HTTP ', '') if label == 'status' else r['exception']}")
        if r["sources"]:
            out.append("    files: " + ", ".join(f"{k} ({v})" for k, v in r["sources"].items()))
        for s in r["samples"][:2]:
            first_lines = s.splitlines()[:6]
            out.append("    e.g. " + first_lines[0][:400])
            for extra in first_lines[1:]:
                out.append("         " + extra[:200])
        out.append("")
    if top and len(results) > top:
        rest = sum(r["count"] for r in results[top:])
        out.append(f"... {len(results) - top} more patterns ({rest} entries); use --top to see more.")
    if summary["redacted"]:
        out.append("Samples are redacted (e-mail and IP addresses, secrets, tokens); --no-redact shows them as written.")
    return "\n".join(out).rstrip() + "\n"


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description="Group log lines into patterns.")
    ap.add_argument("files", nargs="+", help="log files (plain, JSON lines or .gz); - for standard input")
    ap.add_argument("--top", type=int, default=15, help="patterns to show (0 for all)")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--min-level", choices=sorted(LEVELS, key=LEVELS.get))
    ap.add_argument("--since", help="ignore entries before this time (e.g. 2026-12-19T10:00:00Z)")
    ap.add_argument("--until", help="ignore entries after this time")
    ap.add_argument("--no-redact", action="store_true", help="show samples exactly as written")
    a = ap.parse_args(argv)
    for opt in ("since", "until"):
        value = getattr(a, opt)
        if value and parse_time(value, NOW.year)[0] is None:
            ap.error(f"--{opt} {value!r} is not a time this script reads; use a full date and time "
                     "such as 2026-12-19T14:00:00Z")
    try:
        summary, results = analyze(a.files, a)
    except (OSError, EOFError, zlib.error) as exc:
        print(f"logline: {exc} (a truncated or corrupt .gz file, or one still being written?)"
              if not isinstance(exc, FileNotFoundError) and not isinstance(exc, IsADirectoryError)
              and not isinstance(exc, PermissionError) else f"logline: {exc}", file=sys.stderr)
        return 3
    if summary["entries"] == 0:
        print("logline: no log entries found in the input", file=sys.stderr)
        return 3
    if a.format == "json":
        print(json.dumps({"summary": summary, "patterns": results[:a.top] if a.top else results}, indent=2, ensure_ascii=False))
    else:
        print(render_text(summary, results, a.top), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
