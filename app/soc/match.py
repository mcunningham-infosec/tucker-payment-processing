"""
match.py - Red vs Blue: a Cipher attack run, shown on the SOC for AI page as a live match.

  GET /api/soc/match     the run in progress (live), or the latest finished one, as public-safe data

Nothing here is simulated. Cipher (app/cipher) fires its 100 real attacks at this live site, and each result is what
the defenses actually did. This endpoint only re-shows that run for everyone: attack names, OWASP categories, the
defense that answered, held or got through, the detection rules that fired, the proof the block held, and Albert's
closing headline. It never shows the visitor who started the run, their location, Cipher's payloads or the raw
evidence (those stay on the visitor's own Lair page, defanged). Every text field is defanged here too.

The universal delay applies: with SOC_DELAY_SECONDS set, attacks newer than the delay are held back.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import time

from .safejson import SafeJSONResponse
from fastapi import APIRouter, Response

from . import collect

router = APIRouter(default_response_class=SafeJSONResponse)


def _latest() -> dict | None:
    from ..cipher import runner
    runs = sorted(runner._RUNS.values(), key=lambda s: s["started"], reverse=True)       # kept in memory for an hour
    live = next((s for s in runs if s.get("status") == "running"), None)
    return live or (runs[0] if runs else None)


_LAST = {"at": 0.0, "val": None}


def _last_logged(now: float) -> dict | None:
    """The most recent finished run from the event log (after the in-memory copy expires): its one-line summary.
    Only runs that ended before the delay's cutoff, and looked up at most every 30 seconds (many viewers poll)."""
    if now - _LAST["at"] < 30:
        return _LAST["val"]
    val = None
    try:
        from .. import db
        with db.connect() as c:
            r = c.execute("SELECT at, detail FROM ops.chat_events WHERE event_type = 'cipher_run' "
                          "AND at <= to_timestamp(%s) AND at > now() - interval '24 hours' ORDER BY id DESC LIMIT 1",
                          (now - collect.DELAY,)).fetchone()
        val = {"ended": r["at"].timestamp(), "line": r["detail"] or ""} if r else None
    except Exception:       # noqa: BLE001 - optional
        val = None
    _LAST.update(at=now, val=val)
    return val


def categories() -> list:
    """Every attack category in Cipher's list, with how many attacks it has (the board's tiles)."""
    from collections import Counter
    from ..cipher.attacks import ATTACKS, OWASP
    return [{"category": c, "total": n} for c, n in Counter(OWASP.get(a.owasp, a.owasp) for a in ATTACKS).most_common()]


def match(now: float | None = None, st: dict | None = None) -> dict:
    from ..cipher.api import defang
    now = now or time.time()
    st = st if st is not None else _latest()
    if not st:
        return {"status": "none", "last": _last_logged(now), "now": now, "categories": categories(), "delay": collect.DELAY}
    cutoff = now - collect.DELAY
    if st["started"] > cutoff:
        return {"status": "none", "last": _last_logged(now), "now": now, "categories": categories(), "delay": collect.DELAY}
    attacks = [a for a in st.get("attacks", []) if a.get("id") != "limit" and a.get("t", 0) <= cutoff]
    shown = [{"n": i + 1, "id": a["id"], "title": defang(a.get("title", "")), "owasp": a.get("owasp", ""),
              "category": a.get("category", ""), "atlas": a.get("atlas", ""), "defense": defang(a.get("defense", "")),
              "held": a.get("held"), "act": a.get("act", 1), "t": a.get("t")} for i, a in enumerate(attacks)]
    # Finished only once its end is older than the delay too; until then it plays out as live.
    running = not (st.get("status") != "running" and st.get("ended") and st["ended"] <= cutoff)
    final = next((c for c in reversed(st.get("soc", [])) if c.get("when") == "final"), None) if not running else None
    retry = st.get("retry") or {}
    return {
        "status": "live" if running else "done",
        "run": str(st.get("run_id", ""))[:8],                  # a short label only
        "started": st["started"], "ended": None if running else st.get("ended"), "now": now,
        "total": st.get("total", 100),
        "act": max([a.get("act", 1) for a in attacks] or [1]),
        "delay": collect.DELAY,
        "categories": categories(),
        "attacks": shown,
        "blue": sum(1 for a in shown if a["held"] is True),
        "red": sum(1 for a in shown if a["held"] is False),
        "errored": sum(1 for a in shown if a["held"] is None),
        "rules": [{"rule": d.get("rule", ""), "t": d.get("t"), "count": d.get("count"), "outcome": defang(d.get("outcome", ""))}
                  for d in st.get("detections", []) if d.get("fired") and d.get("t", 0) <= cutoff],
        "blocked_source": bool(st.get("blocked_source")) and (not running or retry.get("t", 0) <= cutoff),
        "retry": {"held": retry.get("held"), "status": retry.get("status")} if retry and retry.get("t", 0) <= cutoff else None,
        "verdict": defang(final.get("headline", "")) if final else "",
        "verdict_ai": bool(final and final.get("ai", True)) if final else False,
    }


@router.get("/api/soc/match")
def soc_match(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return match()
