"""
soc-bench.py - how fast this server's SOC collector reads scanner traffic (run on the server, any user):
    /opt/tucker-venv/bin/python /opt/tucker/deploy/soc-bench.py [lines]
Generates synthetic scanner log lines in memory (nothing is written to the real logs or the feed), runs them through
the collector's web reader, and prints lines per second for two cases: one scanner flooding (the fast path) and many
scanners at once (every line fully matched).
Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import datetime as dt
import os
import random
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["SOC_ALBERT"] = "0"
from app.soc import collect  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 50000
PATHS = ["/.env", "/.git/config", "/wp-login.php", "/?id=1%20UNION%20SELECT%201", "/v1/chat/completions", "/api/tags",
         "/actuator/env", "/cgi-bin/.%2e/.%2e/etc/passwd", "/remote/fgt_lang?lang=x", "/?q={{7*7}}"] + [f"/d{i}/" for i in range(200)]
UA = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"


def line(ip, path, now):
    t = dt.datetime.fromtimestamp(now - random.uniform(0, 50), dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{t}] "GET {path} HTTP/1.1" 404 300 "-" "{UA}" cf="NL|North Holland|Amsterdam"'


for label, ips in (("one scanner flooding", ["45.148.10.7"]), ("200 scanners at once", [f"45.148.{i // 200}.{i % 200 + 1}" for i in range(200)])):
    c = collect.Collector(tempfile.mkdtemp(), time.time())
    lines = [line(random.choice(ips), random.choice(PATHS), c.now) for _ in range(N)]
    t0 = time.perf_counter()
    c.web_access(lines)
    secs = time.perf_counter() - t0
    print(f"{label:22s} {N:>7,} lines in {secs:5.1f}s = {N / secs:>8,.0f} lines/s  ({len(c.new)} events)")
