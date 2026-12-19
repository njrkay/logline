#!/usr/bin/env python3
"""Tests for the Logline clusterer. Standard library only.

    python3 tests/test_logline.py
"""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "skills", "triage", "scripts", "cluster_logs.py")
sys.path.insert(0, HERE)
import make_logs  # noqa: E402

FAILS: list = []
PASSES = 0


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
    else:
        FAILS.append(f"{name}: {str(detail)[:600]}")


def run(args, stdin=None):
    r = subprocess.run([sys.executable, SCRIPT] + args, input=stdin, capture_output=True, text=True, encoding="utf-8")
    return r.returncode, r.stdout, r.stderr


def run_json(paths, *extra):
    rc, out, err = run(list(paths) + ["--format", "json", "--top", "0"] + list(extra))
    if rc != 0:
        return None, err
    return json.loads(out), err


with tempfile.TemporaryDirectory() as td:
    def write(name, text, newline="\n"):
        p = os.path.join(td, name)
        with open(p, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)
        return p

    app = write("app.log", make_logs.app_log())
    py = write("worker.log", make_logs.python_log())
    js = write("api.jsonl", make_logs.json_log())
    acc = write("access.log", make_logs.access_log())
    sec = write("secrets.log", make_logs.secrets_log())

    # ---- Java service log: spike, new error, stack traces joined
    d, err = run_json([app])
    check("app parsed", d is not None, err)
    if d:
        pats = d["patterns"]
        top = pats[0]
        check("app top is the db timeout", "OrderRepository" in top["template"] and top["level"] == "error", top["template"])
        check("app spike flagged", top["spike"] is not None, top)
        check("app exception found", "PSQLException" in (top["exception"] or ""), top["exception"])
        check("app stack joined", d["summary"]["lines"] > d["summary"]["entries"], d["summary"])
        mailer = [p for p in pats if "InvoiceMailer" in p["template"]]
        check("app mailer one pattern", len(mailer) == 1, [p["template"] for p in pats])
        check("app mailer new", mailer and mailer[0]["new"], mailer)
        check("app few patterns", len(pats) <= 8, [p["template"] for p in pats])
        check("app email not in template", all("@example.com" not in p["template"] for p in pats))
        check("app timeline", d["summary"]["timeline"]["bucket"] == "1m", d["summary"]["timeline"])

    # ---- Python tracebacks and JSON lines, two files at once
    d, err = run_json([py, js])
    check("py+json parsed", d is not None, err)
    if d:
        pats = d["patterns"]
        ce = [p for p in pats if (p["exception"] or "").startswith("ConnectionError")]
        check("py traceback grouped", len(ce) == 1 and ce[0]["count"] == 30, [(p["template"], p["count"], p["exception"]) for p in pats])
        check("py innermost frame", ce and "db.py:fetch" in ce[0]["exception"], ce)
        check("py entries", d["summary"]["entries"] == 60 + 200, d["summary"])
        up = [p for p in pats if p["template"] == "upstream timed out"]
        check("json numeric level", up and up[0]["level"] == "error" and up[0]["count"] == 10, up)
        check("json secret redacted", all("abc123secretvalue" not in s for p in pats for s in p["samples"]))
        check("sources listed", any(p["sources"] for p in pats))

    # ---- access log: status codes split patterns
    d, err = run_json([acc])
    check("access parsed", d is not None, err)
    if d:
        bad = [p for p in d["patterns"] if p["exception"] == "HTTP 503"]
        check("access 503 pattern", bad and bad[0]["count"] == 10 and bad[0]["level"] == "error", d["patterns"])
        check("access ip redacted", all("10.0." not in s for p in d["patterns"] for s in p["samples"]))

    # ---- redaction
    rc, out, _ = run([sec])
    for secret in ("hunter2", "s3cr3t", "XYZ123", "alice@example.com", "203.0.113.9", "abc.def.ghi"):
        check(f"redacted {secret}", secret not in out, out)
    rc, out, _ = run([sec, "--no-redact"])
    check("no-redact shows raw", "hunter2" in out and "alice@example.com" in out, out)

    # ---- filters
    d, _ = run_json([app], "--min-level", "error")
    check("min-level", d and all(p["level"] in ("error", "fatal") for p in d["patterns"]), d and [p["level"] for p in d["patterns"]])
    d, _ = run_json([app], "--since", "2026-12-19T10:50:00")
    check("since", d and all(p["first"] >= "2026-12-19 10:50:00" for p in d["patterns"] if p["first"]), d and d["summary"])

    # ---- formats: gzip, standard input, Windows line endings, empty input
    gz = os.path.join(td, "app.log.gz")
    with gzip.open(gz, "wt", encoding="utf-8") as fh:
        fh.write(make_logs.app_log())
    d, err = run_json([gz])
    check("gzip", d and d["summary"]["entries"] > 1000, err)
    rc, out, err = run(["-", "--format", "json"], stdin=make_logs.python_log())
    check("stdin", rc == 0 and json.loads(out)["summary"]["entries"] == 60, err)
    crlf = write("crlf.log", make_logs.python_log(), newline="\r\n")
    d, err = run_json([crlf])
    check("crlf", d and d["summary"]["entries"] == 60 and all("\r" not in p["template"] for p in d["patterns"]), err)
    empty = write("empty.log", "\n\n")
    rc, _, err = run([empty])
    check("empty exit 3", rc == 3 and "no log entries" in err, err)
    rc, _, err = run([os.path.join(td, "missing.log")])
    check("missing exit 3", rc == 3, err)

    # ---- odd input: none of these may crash the run
    def write_bytes(name, data):
        p = os.path.join(td, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    one = write("single.log", "2026-12-19 10:00:00 ERROR only one entry\n")
    d, err = run_json([one])
    check("single entry", d and d["summary"]["entries"] == 1 and d["summary"]["timeline"] is None
          and d["patterns"][0]["spike"] is None and not d["patterns"][0]["new"], err)
    latin = write_bytes("latin1.log", b"2026-12-19 10:00:00 ERROR caf\xe9 \xff\xfe failed\nplain line without time\n")
    d, err = run_json([latin])
    check("non-utf8 bytes", d and d["summary"]["entries"] == 2, err)
    notime = write("notime.log", "starting\nworker ready\n  continued\nstopping\n")
    d, err = run_json([notime])
    check("no timestamps", d and d["summary"]["entries"] == 3 and d["summary"]["start"] is None
          and all(p["first"] is None for p in d["patterns"]), err)
    odd_json = write("odd.jsonl", '["2026-12-19T10:00:00Z","error","boom"]\n[1,2,3]\n'
                     '{"level": NaN, "msg": "nan level"}\n{"level": Infinity, "msg": "inf level"}\n'
                     '{"time": 1e400, "msg": "huge time"}\n' + '{"a":' * 50000 + "\n")
    d, err = run_json([odd_json])
    check("odd json lines", d and d["summary"]["entries"] == 6, err)
    trunc = os.path.join(td, "truncated.log.gz")
    data = gzip.compress(make_logs.app_log(minutes=5).encode())
    with open(trunc, "wb") as fh:
        fh.write(data[: len(data) // 2])
    rc, out, err = run([trunc])
    check("truncated gzip exit 3", rc == 3 and "Traceback" not in err and "truncated" in err, err)
    rc, _, err = run([one, "--since", "14:00"])
    check("unreadable --since rejected", rc == 2 and "--since" in err, err)

    # ---- access log: the status decides the level, not a word in the path
    acc2 = write("access2.log", '10.0.0.1 - - [19/Dec/2026:10:00:00 +0000] "GET /error/report HTTP/1.1" 200 12 "-" "x"\n'
                 '10.0.0.2 - - [19/Dec/2026:10:00:01 +0000] "POST /api/alert HTTP/2.0" 502 0 "-" "x"\n')
    d, err = run_json([acc2])
    lv = {p["exception"]: p["level"] for p in d["patterns"]} if d else {}
    check("access level from status", lv.get("HTTP 200") == "info" and lv.get("HTTP 502") == "error", d and d["patterns"])
    quoted = write("quoted.log", '2026-12-19 10:00:00 ERROR upstream rejected "GET /x HTTP/1.1" 200 after retry\n')
    d, err = run_json([quoted])
    check("level word before a quoted request wins", d and d["patterns"][0]["level"] == "error", d and d["patterns"])

    # ---- Go panic: function lines of the trace stay with the panic
    go = write("go.log", "2026/12/19 10:00:00 starting server\n"
               "panic: runtime error: index out of range [5] with length 3\n\n"
               "goroutine 1 [running]:\n"
               "main.handler(0xc000010000)\n\t/app/internal/error/handler.go:12 +0x1d\n"
               "main.main()\n\t/app/main.go:8 +0x25\nexit status 2\n")
    d, err = run_json([go])
    check("go panic joined", d and d["summary"]["entries"] == 2, d and [p["template"] for p in d["patterns"]])
    panic = [p for p in d["patterns"] if p["level"] == "fatal"] if d else []
    check("go panic frame", panic and panic[0]["exception"] == "panic @ main.handler", panic)

    # ---- JSON field names: flat ECS keys, pino err object, zap stacktrace, string and status levels
    jf = write("fields.jsonl", "\n".join([
        json.dumps({"log.level": "error", "message": "ecs flat", "@timestamp": "2026-12-19T10:00:00Z",
                    "error.stack_trace": "java.lang.IllegalStateException: x\n\tat com.example.A.b(A.java:1)"}),
        json.dumps({"level": 50, "time": 1766138400000, "msg": "pino err",
                    "err": {"type": "TypeError", "message": "bad", "stack": "TypeError: bad\n    at f (/app/x.js:1:1)"}}),
        json.dumps({"level": "error", "ts": 1766138401.5, "msg": "zap err", "stacktrace": "main.f\n\t/app/a.go:1"}),
        json.dumps({"level": "50", "msg": "string level"}),
        json.dumps({"status": 503, "msg": "json access"}),
        json.dumps({"level": "info", "time": 1766138402000000000, "msg": "nanosecond time"}),
        json.dumps({"event": "structlog event", "level": "warning", "timestamp": "2026-12-19T10:00:03Z", "exc_info": True}),
    ]) + "\n")
    d, err = run_json([jf])
    by = {p["template"]: p for p in d["patterns"]} if d else {}
    check("ecs flat level", by.get("ecs flat", {}).get("level") == "error", by.get("ecs flat"))
    check("ecs stack", "IllegalStateException" in (by.get("ecs flat", {}).get("exception") or ""), by.get("ecs flat"))
    check("pino err stack", "TypeError" in (by.get("pino err", {}).get("exception") or ""), by.get("pino err"))
    check("zap stacktrace", any("a.go" in s for s in by.get("zap err", {}).get("samples", [])), by.get("zap err"))
    check("string numeric level", by.get("string level", {}).get("level") == "error", by.get("string level"))
    check("json status level", by.get("json access", {}).get("level") == "error", by.get("json access"))
    check("ns epoch", (by.get("nanosecond time", {}).get("first") or "").startswith("2025-12-19 10:00:02"), by.get("nanosecond time"))
    check("structlog", by.get("structlog event", {}).get("level") == "warn"
          and not any("True" in s.splitlines()[1:] for s in by.get("structlog event", {}).get("samples", [])), by.get("structlog event"))

    # ---- redaction of secrets the first version missed
    sec2 = write("secrets2.log", "\n".join([
        "2026-12-19T10:00:00Z ERROR access_token=AAA111 refresh_token=BBB222 client_secret=CCC333 "
        "DB_PASSWORD=DDD444 AWS_SECRET_ACCESS_KEY=EEE555",
        "2026-12-19T10:00:01Z ERROR Cookie: theme=dark; sid=FFF666; JSESSIONID=GGG777",
        "2026-12-19T10:00:02Z ERROR Authorization: Token HHH888 password=\"two words III999\"",
        '2026-12-19T10:00:03Z ERROR {"access_token": "JJJ000", "Set-Cookie": "a=KKK111; Path=/"}',
        "2026-12-19T10:00:04Z ERROR from 2001:db8::7334 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334 and fe80::1%eth0",
        "2026-12-19T10:00:05Z WARN slow call at 10:22:01 to Foo::Bar took 3s token_count=5",
    ]) + "\n")
    rc, out, _ = run([sec2, "--top", "50"])
    for secret in ("AAA111", "BBB222", "CCC333", "DDD444", "EEE555", "FFF666", "GGG777", "HHH888", "III999",
                   "two words", "JJJ000", "KKK111", "2001:db8::7334", "8a2e:0370:7334", "fe80::1"):
        check(f"redacted {secret}", secret not in out, out)
    check("redaction leaves times and names", "10:22:01" in out and "Foo::Bar" in out and "token_count=5" in out, out)

    # ---- syslog lines from late last year, read early this year, keep last year's date
    now = time.gmtime()
    ahead = time.gmtime(time.time() + 5 * 86400)
    if ahead.tm_year == now.tm_year:
        sl = write("syslog.log", time.strftime("%b %d 10:00:00 host app[1]: ERROR disk full\n", ahead))
        d, err = run_json([sl])
        check("syslog year rollover", d and d["patterns"][0]["first"].startswith(str(now.tm_year - 1)), d and d["patterns"])

    # ---- text output and speed
    rc, out, _ = run([app, "--top", "3"])
    check("text header", out.startswith("Logline: "), out[:200])
    check("text top limit", out.count("\n#") <= 3 and "more patterns" in out, out)
    big = write("big.log", make_logs.app_log(minutes=600, seed=3))
    t0 = time.time()
    rc, out, _ = run([big, "--format", "json"])
    secs = time.time() - t0
    n = json.loads(out)["summary"]["lines"] if rc == 0 else 0
    check("speed", rc == 0 and secs < 60, f"{n} lines in {secs:.1f}s")
    print(f"(speed: {n} lines in {secs:.1f}s)")

for f in FAILS:
    print("FAIL ", f)
print(f"{PASSES} passed, {len(FAILS)} failed")
sys.exit(1 if FAILS else 0)
