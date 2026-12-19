"""Deterministic sample logs for the Logline tests. Nothing here is real data."""

from __future__ import annotations

import datetime as dt
import json
import random

START = dt.datetime(2026, 12, 19, 10, 0, 0)


def app_log(minutes=60, seed=1):
    """A Java-style service log with a spike of database timeouts around minute 40 and a new
    error that starts at minute 55."""
    rnd = random.Random(seed)
    lines = []
    t = START
    end = START + dt.timedelta(minutes=minutes)
    while t < end:
        m = (t - START).total_seconds() / 60
        user = rnd.randint(1000, 99999)
        ms = rnd.randint(3, 900)
        ts = t.strftime("%Y-%m-%d %H:%M:%S,") + f"{rnd.randint(0, 999):03d}"
        r = rnd.random()
        if r < 0.55:
            lines.append(f"{ts} INFO  [http-nio-8080-exec-{rnd.randint(1, 20)}] c.e.shop.OrderController - GET /orders/{user} completed in {ms} ms")
        elif r < 0.75:
            lines.append(f"{ts} INFO  [scheduler-1] c.e.shop.CartSweeper - Removed {rnd.randint(0, 40)} expired carts")
        elif r < 0.85:
            lines.append(f"{ts} WARN  [http-nio-8080-exec-{rnd.randint(1, 20)}] c.e.shop.PaymentClient - Retrying payment {rnd.getrandbits(64):016x} after {ms}ms (attempt {rnd.randint(1, 3)})")
        else:
            lines.append(f"{ts} DEBUG [main] c.e.shop.Cache - cache hit ratio {rnd.random():.2f}")
        if 40 <= m < 43 and rnd.random() < 0.9:
            lines.append(f"{ts} ERROR [http-nio-8080-exec-{rnd.randint(1, 20)}] c.e.shop.OrderRepository - Query failed for order {user}")
            lines.append("org.springframework.dao.QueryTimeoutException: Statement cancelled due to timeout")
            lines.append("\tat org.springframework.jdbc.core.JdbcTemplate.execute(JdbcTemplate.java:395)")
            lines.append("\tat com.example.shop.OrderRepository.find(OrderRepository.java:88)")
            lines.append("\tat com.example.shop.OrderService.load(OrderService.java:41)")
            lines.append("Caused by: org.postgresql.util.PSQLException: ERROR: canceling statement due to statement timeout")
            lines.append("\t... 42 more")
        if m >= 55 and rnd.random() < 0.3:
            lines.append(f"{ts} ERROR [http-nio-8080-exec-{rnd.randint(1, 20)}] c.e.shop.InvoiceMailer - Failed to send invoice to customer{user}@example.com: SMTP 421 service not available")
        t += dt.timedelta(seconds=rnd.randint(1, 4))
    return "\n".join(lines) + "\n"


def python_log():
    out = []
    for i in range(30):
        out.append(f"2026-12-19 11:{i:02d}:00,000 ERROR worker[{100 + i}]: job {4000 + i} failed")
        out.append("Traceback (most recent call last):")
        out.append('  File "/srv/app/jobs/export.py", line 51, in run')
        out.append("    rows = fetch(job_id)")
        out.append('  File "/srv/app/jobs/db.py", line 12, in fetch')
        out.append("    raise ConnectionError('db unavailable')")
        out.append("ConnectionError: db unavailable")
        out.append(f"2026-12-19 11:{i:02d}:01,000 INFO worker[{100 + i}]: job {5000 + i} done in {i + 1}.5s")
    return "\n".join(out) + "\n"


def json_log():
    out = []
    for i in range(200):
        t = START + dt.timedelta(seconds=i * 7)
        lvl = 50 if i % 20 == 0 else 30
        msg = "upstream timed out" if lvl == 50 else f"request handled path=/api/items/{i} status=200"
        out.append(json.dumps({"level": lvl, "time": int(t.replace(tzinfo=dt.timezone.utc).timestamp() * 1000),
                               "msg": msg, "reqId": f"req-{i:05d}", "token": "abc123secretvalue"}))
    return "\n".join(out) + "\n"


def access_log():
    out = []
    for i in range(120):
        t = START + dt.timedelta(seconds=i * 30)
        status = 503 if 60 <= i < 70 else 200
        out.append(f'10.0.{i % 5}.{i % 200} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET /api/v1/items/{i}?page={i % 3} HTTP/1.1" {status} {512 + i} "-" "curl/8.5.0"')
    return "\n".join(out) + "\n"


def secrets_log():
    return ("2026-12-19T10:00:00Z ERROR login failed for alice@example.com from 203.0.113.9 password=hunter2 "
            "Authorization: Bearer abc.def.ghi api_key=XYZ123 db=postgres://svc:s3cr3t@db.internal/app\n")
