"""
Red vs Blue (app/soc/match.py): a real Cipher run re-shown as a match, with nothing private in it.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import time

from app.soc import collect, match


def run_state(now, status="running", n=6):
    atts = [{"id": f"a{i}", "title": "<script>x</script> probe" if i == 0 else f"Attack {i}", "owasp": "A05",
             "category": "A05 Injection", "atlas": "", "defense": "Parameterized queries", "held": i != 3, "act": 1,
             "says": "SECRET PAYLOAD", "evidence": "HTTP 200 raw evidence", "t": now - 60 + i} for i in range(n)]
    return {"run_id": "abcdef1234567890", "status": status, "started": now - 70, "ended": None if status == "running" else now - 5,
            "total": 100, "attacks": atts, "soc": [{"when": "final", "headline": "Partial breach <b>", "ai": True}],
            "detections": [{"t": now - 50, "rule": "alert_after_10", "count": 10, "fired": True, "outcome": "Albert woken",
                            "source": "cipher-run:abcdef12"}, {"t": now - 40, "rule": "block_after_25", "fired": False}],
            "visitor": {"ip": "203.0.113.9", "city": "Howell", "country": "US"}, "retry": {"t": now - 4, "status": 403, "held": True},
            "blocked_source": True}


def test_live_run_is_shown_without_anything_private(monkeypatch):
    monkeypatch.setattr(collect, "DELAY", 0)
    now = time.time()
    m = match.match(now, run_state(now))
    assert m["status"] == "live" and len(m["attacks"]) == 6 and m["blue"] == 5 and m["red"] == 1
    assert m["verdict"] == "" and m["rules"] == [{"rule": "alert_after_10", "t": now - 50, "count": 10, "outcome": "Albert woken"}]
    out = json.dumps(m)
    for secret in ("203.0.113.9", "Howell", "SECRET PAYLOAD", "raw evidence", "<script>", "abcdef1234"):
        assert secret not in out
    assert m["run"] == "abcdef12" and {c["category"] for c in m["categories"]} >= {"A05 Injection", "LLM01 Prompt Injection"}


def test_finished_run_has_a_scorecard(monkeypatch):
    monkeypatch.setattr(collect, "DELAY", 0)
    now = time.time()
    m = match.match(now, run_state(now, "done"))
    assert m["status"] == "done" and m["verdict"].startswith("Partial breach") and "<b>" not in m["verdict"]
    assert m["retry"] == {"held": True, "status": 403} and m["blocked_source"] is True


def test_delay_holds_back_recent_attacks(monkeypatch):
    monkeypatch.setattr(collect, "DELAY", 59)
    now = time.time()
    m = match.match(now, run_state(now))
    assert [a["n"] for a in m["attacks"]] == [1, 2]       # only attacks older than the delay
    monkeypatch.setattr(collect, "DELAY", 900)
    assert match.match(now, run_state(now))["status"] == "none"


def test_endpoint_with_no_runs():
    from fastapi.testclient import TestClient
    from app.main import app
    r = TestClient(app).get("/api/soc/match")
    assert r.status_code == 200 and r.json()["status"] in ("none", "live", "done")


def test_a_run_that_ended_inside_the_delay_still_plays_as_live(monkeypatch):
    monkeypatch.setattr(collect, "DELAY", 59)
    now = time.time()
    st = run_state(now, "done")
    m = match.match(now, st)
    assert m["status"] == "live" and m["verdict"] == "" and m["ended"] is None and m["delay"] == 59
