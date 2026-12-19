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
