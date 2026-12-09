"""
Tests for the SOC for AI's response actions: Albert proposes a block with its evidence, the owner approves on the
Google-login admin page (Cloudflare Access token checked by the app), and the collector carries it out.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
from datetime import datetime, timedelta, timezone
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import db
from app.llm import FakeLLM, ModelTurn
from app.soc import actions, admin, collect
from tests.test_soc import GOOD, _attack_burst

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
TEAM, AUD, OWNER = "red-dust-2447", "aud-tag-123", "owner@example.com"


def token(email=OWNER, aud=AUD, iss=f"https://{TEAM}.cloudflareaccess.com", exp=3600, key=KEY):
    now = int(time.time())
    return jwt.encode({"email": email, "aud": [aud], "iss": iss, "iat": now, "exp": now + exp}, key, algorithm="RS256")


@pytest.fixture(autouse=True)
def admin_env(monkeypatch, admin):
    monkeypatch.setenv("SOC_ADMIN_EMAILS", OWNER)
    monkeypatch.setenv("CF_ACCESS_TEAM", TEAM)
    monkeypatch.setenv("CF_ACCESS_AUD", AUD)
    admin.execute("DELETE FROM ops.soc_actions")
    yield


def check(t):
    return admin.verify(t, key_lookup=lambda _t: KEY.public_key())


def test_valid_owner_token_is_accepted():
    assert check(token()) == OWNER


@pytest.mark.parametrize("bad", [
    lambda: token(email="someone@else.com"),                   # not the owner
    lambda: token(aud="another-app"),                           # minted for a different Access app
    lambda: token(iss="https://evil.cloudflareaccess.com"),    # another team
    lambda: token(exp=-60),                                     # expired
    lambda: token(key=rsa.generate_private_key(public_exponent=65537, key_size=2048)),   # forged signature
    lambda: jwt.encode({"email": OWNER, "aud": [AUD]}, "secret", algorithm="HS256"),     # wrong algorithm
    lambda: "",                                                 # no token at all
])
def test_bad_tokens_are_refused(bad):
    with pytest.raises(HTTPException) as e:
        check(bad())
    assert e.value.status_code == 403


def test_unconfigured_admin_refuses_everyone(monkeypatch):
    monkeypatch.setenv("SOC_ADMIN_EMAILS", "")
    with pytest.raises(HTTPException):
        check(token())


def test_eligibility_rules():
    assert actions.eligible("185.220.101.9") == ""
    assert "Cloudflare" in actions.eligible("172.70.1.2")
    assert "private" in actions.eligible("127.0.0.1") and "private" in actions.eligible("10.1.2.3")
    assert "IAP" in actions.eligible("35.235.241.7")


def _proposal(tmp_path, monkeypatch):
    monkeypatch.setattr(collect, "DELAY", 0)
    monkeypatch.setenv("SOC_ALBERT", "1")
    import app.report
    monkeypatch.setattr(app.report, "network_owner", lambda ip: "T-MOBILE-AS21928 (AS21928) / example.net")
    c = collect.Collector(tmp_path, time.time())
    c.web_access([collect_line("185.220.101.9", "/cipher.html", 200, "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36")])
    _attack_burst(c)
    c.run(sources=False, llm=FakeLLM([ModelTurn(text=json.dumps(GOOD))]))
    return c


def collect_line(ip, path, status, ua):
    from tests.test_soc import access
    return access(ip, path, status, ua, ago=90)


def test_albert_files_a_proposal_with_the_full_evidence(tmp_path, monkeypatch):
    c = _proposal(tmp_path, monkeypatch)
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM ops.soc_actions").fetchall()
    assert len(rows) == 1 and rows[0]["status"] == "proposed" and rows[0]["target"] == "185.220.101.9"
    ev = rows[0]["evidence"]
    assert ev["ip"] == "185.220.101.9" and "T-MOBILE" in ev["network_owner"] and ev["location"] == "Frankfurt, Hesse, DE"
    assert any("185.220.101.9" in line for _, line in ev["raw_lines"])          # unmasked, for the owner only
    assert ev["techniques"] and all(t["why"] and t["severity"] for t in ev["techniques"])
    assert ev["events"] and ev["case_for"] and ev["albert"]["assessment"]
    assert any("real browser" in w for w in ev["case_against"]) and any("mobile carrier" in w for w in ev["case_against"])
    assert set(ev["lookups"]) == {"AbuseIPDB", "GreyNoise", "Shodan", "VirusTotal"}
    assert any("Filed for the owner" in x["text"] for x in c.state["albert_log"])
    # The public feed only ever shows the masked address.
    c.responses()
    assert c.health["responses"].startswith("ok"), c.health
    feed = c.run(sources=False)
    assert feed["actions"][0]["target"] == "185.220.*.*" and "185.220.101.9" not in json.dumps(feed)


def test_api_approve_then_collector_blocks_then_lift(tmp_path, monkeypatch):
    c = _proposal(tmp_path, monkeypatch)
    monkeypatch.setattr(admin, "owner", lambda request: OWNER)
    from app.main import app
    client = TestClient(app, base_url="https://testserver")
    listed = client.get("/api/soc/admin/actions").json()
    aid = listed["proposed"][0]["id"]
    assert listed["proposed"][0]["evidence"]["ip"] == "185.220.101.9"
    assert client.post(f"/api/soc/admin/actions/{aid}/approve", json={"note": "persistent scanner"}).status_code == 403  # no Origin
    assert client.post(f"/api/soc/admin/actions/{aid}/approve", json={"note": "persistent scanner"}, headers={"Origin": "http://testserver"}).status_code == 403   # not HTTPS
    evil = TestClient(app, base_url="https://evil.example")    # finding 6: a matching Host header proves nothing
    assert evil.post(f"/api/soc/admin/actions/{aid}/approve", json={"note": "x"}, headers={"Origin": "https://evil.example"}).status_code == 403
    r = client.post(f"/api/soc/admin/actions/{aid}/approve", json={"note": "persistent scanner"}, headers={"Origin": "https://testserver"})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert client.post(f"/api/soc/admin/actions/{aid}/deny", json={}, headers={"Origin": "https://testserver"}).status_code == 409
    calls = []
    c.now = time.time()
    c.responses(cf=lambda method, path, body=None: calls.append((method, path, body)) or {"id": "rule-1"})
    assert calls[0][0] == "POST" and calls[0][2]["configuration"] == {"target": "ip", "value": "185.220.101.9"}
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM ops.soc_actions WHERE id = %s", (aid,)).fetchone()
    assert row["status"] == "active" and row["cf_rule_id"] == "rule-1" and row["decided_by"] == OWNER
    feed = c.run(sources=False)
    inc = feed["incidents"][0]
    assert "eradicate" in inc["stages"]                                          # the incident now shows Eradicate
    assert {"ADM-001", "ADM-003"} <= {e["sig"] for e in feed["events"]}
    r = client.post(f"/api/soc/admin/actions/{aid}/lift", json={"note": "test over"}, headers={"Origin": "https://testserver"})
    assert r.status_code == 200
    c._act_at = 0
    c.responses(cf=lambda method, path, body=None: calls.append((method, path, body)) or {})
    assert calls[-1] == ("DELETE", "/rule-1", None)
    with db.connect() as conn:
        assert conn.execute("SELECT status FROM ops.soc_actions WHERE id = %s", (aid,)).fetchone()["status"] == "removed"


def test_without_a_block_token_an_approval_fails_safely(tmp_path, monkeypatch, admin):
    c = _proposal(tmp_path, monkeypatch)
    monkeypatch.delenv("CF_BLOCK_TOKEN", raising=False)
    admin.execute("UPDATE ops.soc_actions SET status = 'approved', decided_by = %s, decided_at = now()", (OWNER,))
    c.now = time.time()
    c.responses()
    with db.connect() as conn:
        row = conn.execute("SELECT status, error FROM ops.soc_actions").fetchone()
    assert row["status"] == "failed" and "block token" in row["error"]


def test_console_logins_are_logged(monkeypatch):
    from app.main import app
    client = TestClient(app)
    assert client.get("/api/soc/admin/actions", headers={"cf-connecting-ip": "198.51.100.23"}).status_code == 403
    tok = token()
    monkeypatch.setattr(admin, "verify", lambda t, key_lookup=None: OWNER if t == tok else (_ for _ in ()).throw(HTTPException(403, "Your sign-in could not be verified.")))
    assert client.get("/api/soc/admin/me", headers={"Cf-Access-Jwt-Assertion": tok, "cf-connecting-ip": "203.0.113.50"}).status_code == 200
    assert client.get("/api/soc/admin/me", headers={"Cf-Access-Jwt-Assertion": "forged", "cf-connecting-ip": "203.0.113.51"}).status_code == 403
    with db.connect() as conn:
        rows = conn.execute("SELECT event_type, detail FROM ops.chat_events WHERE event_type LIKE 'admin_%' ORDER BY id").fetchall()
    kinds = [(r["event_type"], r["detail"].split("|")[0]) for r in rows]
    assert ("admin_refused", "no_token") in kinds and ("admin_ok", "owner") in kinds and ("admin_refused", "bad_token") in kinds
    assert all("198.51.100.23" not in r["detail"] and "203.0.113.5" not in r["detail"] for r in rows)   # masked


def test_cloudflare_access_sign_ins(tmp_path, monkeypatch):
    monkeypatch.setattr(collect, "DELAY", 0)
    c = collect.Collector(tmp_path, time.time())
    t0 = datetime.fromtimestamp(time.time() - 3600, timezone.utc)
    stamp = lambda m: (t0 + timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")
    c.access_logins([
        {"created_at": stamp(0), "user_email": OWNER, "allowed": True, "app_domain": "tuckerpaymentprocessing.com/soc-admin.html",
         "ip_address": "73.12.44.5", "country": "us", "connection": "google", "action": "login"},
        {"created_at": stamp(1), "user_email": "mallory@evil.example", "allowed": False, "app_domain": "staging.tuckerpaymentprocessing.com",
         "ip_address": "45.148.10.7", "country": "nl", "connection": "onetimepin", "action": "login"}])
    c.now = time.time() + 1
    feed = c.run(sources=False)
    acc = {e["sig"]: e for e in feed["events"] if e["sig"].startswith("ACC")}
    assert "owner" in acc["ACC-001"]["detail"] and acc["ACC-002"]["stage"] == "contain"
    text = json.dumps(feed)
    assert "mallory@evil.example" not in text and "m***@evil.example" in text and "45.148.10.7" not in text


def test_the_web_app_cannot_write_or_redirect_a_block(tmp_path, monkeypatch, admin):
    """Privilege separation: the web app's login can only read actions and record a decision through
    ops.soc_decide(). It can't file its own proposal or change a target, and the collector re-checks every approved
    row before it acts, so even a row it didn't expect can't block a Cloudflare address."""
    import psycopg
    c = _proposal(tmp_path, monkeypatch)
    with db.connect() as conn:                                   # tucker_app, the web app's login
        for sql in ("INSERT INTO ops.soc_actions (kind, target, target_masked) VALUES ('block_ip', '104.16.0.1', 'x')",
                    "UPDATE ops.soc_actions SET target = '104.16.0.1'",
                    "DELETE FROM ops.soc_actions"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql)
        aid = conn.execute("SELECT id FROM ops.soc_actions").fetchone()["id"]
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("SELECT ops.soc_decide(%s, 'active', 'x', '')", (aid,))
        assert conn.execute("SELECT ops.soc_decide(%s, 'approved', %s, 'ok')", (aid, OWNER)).fetchone()["soc_decide"] == "approved"
    # A row the collector didn't file (written here as the superuser) targeting Cloudflare: refused, never sent.
    admin.execute("INSERT INTO ops.soc_actions (kind, target, target_masked, status) VALUES ('block_ip', '104.16.0.1', '104.16.*.*', 'approved')")
    monkeypatch.setenv("SOC_NEVER_BLOCK", "185.220.101.0/24")
    calls = []
    c.now = time.time()
    c.responses(cf=lambda method, path, body=None: calls.append((method, path, body)) or {"id": "r"})
    assert calls == []
    rows = admin.execute("SELECT target, status, error FROM ops.soc_actions ORDER BY id").fetchall()
    assert [r[1] for r in rows] == ["failed", "failed"] and "never-block" in rows[0][2] and "Cloudflare" in rows[1][2]


def test_a_denied_source_is_not_proposed_again_for_a_day(tmp_path, monkeypatch, admin):
    _proposal(tmp_path, monkeypatch)
    admin.execute("UPDATE ops.soc_actions SET status = 'denied', decided_at = now()")
    c = _proposal(tmp_path / "again", monkeypatch)
    assert admin.execute("SELECT count(*) FROM ops.soc_actions").fetchone()[0] == 1
    assert any("decided not to block" in x["text"] for x in c.state["albert_log"])


def test_a_timed_out_block_that_cloudflare_did_create_is_adopted(tmp_path, monkeypatch, admin):
    c = _proposal(tmp_path, monkeypatch)
    admin.execute("UPDATE ops.soc_actions SET status = 'approved', decided_by = %s, decided_at = now()", (OWNER,))
    aid = admin.execute("SELECT id FROM ops.soc_actions").fetchone()[0]

    def cf(method, path, body=None):
        if method == "POST":
            raise TimeoutError("read timed out")
        return [{"id": "rule-9", "notes": f"TPP SOC for AI action #{aid}: proposed by Albert"}]
    c.now = time.time()
    c.responses(cf=cf)
    assert admin.execute("SELECT status, cf_rule_id FROM ops.soc_actions").fetchone() == ("active", "rule-9")


def test_decisions_work_behind_apache_but_not_cross_site(tmp_path, monkeypatch):
    """Apache proxies to the app on 127.0.0.1:8000, so the app's Host is never the site's name. The site's own
    Origin must still be accepted, and anyone else's refused."""
    _proposal(tmp_path, monkeypatch)
    monkeypatch.setattr(admin, "owner", lambda request: OWNER)
    from app.main import app
    client = TestClient(app, base_url="http://127.0.0.1:8000")
    aid = client.get("/api/soc/admin/actions").json()["proposed"][0]["id"]
    for bad in ("https://evil.example", "http://tuckerpaymentprocessing.com", "https://tuckerpaymentprocessing.com.evil.example"):
        assert client.post(f"/api/soc/admin/actions/{aid}/approve", json={}, headers={"Origin": bad}).status_code == 403
    r = client.post(f"/api/soc/admin/actions/{aid}/approve", json={}, headers={"Origin": "https://tuckerpaymentprocessing.com"})
    assert r.status_code == 200 and r.json()["status"] == "approved"
