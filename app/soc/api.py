"""
api.py - the SOC for AI page's endpoints.

  GET /api/soc/feed            the whole published feed (app/soc/collect.py rewrites it every few seconds)
  GET /api/soc/feed?since=T    only what's new after time T (events, log-wall lines, Albert's log) plus the totals,
                               so the page can stream lines in as they happen without downloading everything again
  GET /api/soc/library         the attack library, by log type

The universal delay (SOC_DELAY_SECONDS) is enforced twice: the collector only publishes what is old enough, and
this endpoint drops anything newer again before answering. Read-only, no cookies.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import time

from fastapi import APIRouter, Response

from . import collect
from . import library

router = APIRouter()


_cache = {"mtime": None, "feed": None}


def _read(path) -> dict | None:
    """The feed file, parsed once per change (it's rewritten every few seconds; many visitors poll it)."""
    try:
        m = path.stat().st_mtime
        if _cache["mtime"] != m:
            _cache["feed"], _cache["mtime"] = json.loads(path.read_text()), m
        return _cache["feed"]
    except (OSError, ValueError):
        return None


def load_feed(path=None, now=None, since=None) -> dict:
    now = now or time.time()
    feed = _read(path or (collect.FEED_DIR / "feed.json"))
    if feed is None:
        return {"published": None, "delay_seconds": collect.DELAY, "events": [], "incidents": [], "kpi": {}, "logs": {},
                "albert_log": [], "offline": "The SOC collector hasn't published a feed yet."}
    cutoff = now - collect.DELAY
    newer = (lambda ts: ts > since) if since is not None else (lambda ts: True)
    out = dict(feed)
    out["events"] = [e for e in feed.get("events", []) if e.get("ts", now) <= cutoff and newer(e.get("ts", 0))]
    out["logs"] = {k: [x for x in v if x.get("ts", now) <= cutoff and newer(x.get("ts", 0))] for k, v in feed.get("logs", {}).items()}
    out["albert_log"] = [x for x in feed.get("albert_log", []) if newer(x.get("ts", 0))]
    out["incidents"] = [i for i in feed.get("incidents", []) if i.get("last", now) <= cutoff]
    out["delay_seconds"] = collect.DELAY
    out["stale"] = bool(feed.get("published")) and now - feed["published"] > 60
    out["server_now"] = now
    return out


@router.get("/api/soc/feed")
def soc_feed(response: Response, since: float | None = None):
    response.headers["Cache-Control"] = "no-store"
    return load_feed(since=since)


@router.get("/api/soc/library")
def soc_library(response: Response):
    response.headers["Cache-Control"] = "public, max-age=3600"
    return library.catalog()
