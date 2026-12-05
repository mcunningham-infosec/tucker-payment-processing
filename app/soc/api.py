"""
api.py - the SOC for AI page's endpoints.

  GET /api/soc/feed            the whole published feed (app/soc/collect.py rewrites it every few seconds)
  GET /api/soc/feed?since=N    only what was published after sequence number N (events, log-wall lines, Albert's log)
                               plus the totals, so the page streams lines in as they happen; &rev= leaves out the
                               24-hour aggregates when the page already has them
  GET /api/soc/library         the attack library, by log type

The universal delay (SOC_DELAY_SECONDS) is enforced twice: the collector only publishes what is old enough, and
this endpoint drops anything newer again before answering. Read-only, no cookies.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import time

from .safejson import SafeJSONResponse
from fastapi import APIRouter, Response

from . import collect
from . import library

router = APIRouter(default_response_class=SafeJSONResponse)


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


def load_feed(path=None, now=None, since=None, rev=None) -> dict:
    """The feed for one page. `since` is the sequence number the page got last time (`cursor`): only items first
    published after it come back, so late arrivals are never skipped. `rev` is the aggregates fingerprint the page
    already has: if nothing in them changed, they're left out (a page polling every 2 seconds then gets a few KB)."""
    now = now or time.time()
    feed = _read(path or (collect.FEED_DIR / "feed.json"))
    if feed is None:
        return {"published": None, "delay_seconds": collect.DELAY, "events": [], "incidents": [], "kpi": {}, "logs": {},
                "albert_log": [], "offline": "The SOC collector hasn't published a feed yet."}
    cutoff = now - collect.DELAY
    lists = {"events": feed.get("events", []), "albert_log": feed.get("albert_log", []),
             **{"log:" + k: v for k, v in feed.get("logs", {}).items()}}
    # The delay is enforced again here. Anything held back by it holds the cursor back too, so it is sent later
    # instead of being skipped.
    held = [x.get("q", 0) for v in lists.values() for x in v
            if x.get("ts", now) > cutoff and (since is None or x.get("q", 0) > since)]
    cursor = (min(held) - 1) if held else max([feed.get("seq", 0)] + [x.get("q", 0) for v in lists.values() for x in v])
    def pick(v, delayed=True):
        if since is None:                               # a page's first load: everything old enough
            return [x for x in v if not delayed or x.get("ts", now) <= cutoff]
        return [x for x in v if (not delayed or x.get("ts", now) <= cutoff) and since < x.get("q", 0) <= cursor]
    out = dict(feed)
    out["events"] = pick(lists["events"])
    out["logs"] = {k: pick(v) for k, v in feed.get("logs", {}).items()}
    out["albert_log"] = pick(lists["albert_log"], delayed=False)
    out["incidents"] = [i for i in feed.get("incidents", []) if i.get("last", now) <= cutoff]
    out["cursor"] = cursor
    if since is not None and rev and rev == feed.get("agg_rev"):
        for k in collect.AGGREGATES:
            out.pop(k, None)
    out["delay_seconds"] = collect.DELAY
    out["stale"] = bool(feed.get("published")) and now - feed["published"] > 60
    out["server_now"] = now
    return out


@router.get("/api/soc/feed")
def soc_feed(response: Response, since: float | None = None, rev: str | None = None):
    response.headers["Cache-Control"] = "no-store"
    return load_feed(since=since, rev=(rev or "")[:20] or None)


@router.get("/api/soc/library")
def soc_library(response: Response):
    response.headers["Cache-Control"] = "public, max-age=3600"
    return library.catalog()
