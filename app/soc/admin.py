"""
admin.py - the owner's SOC admin API: review Albert's block proposals with their evidence, approve or deny, lift blocks.

  GET  /api/soc/admin/me                      who is signed in
  GET  /api/soc/admin/actions                 open proposals (with full evidence), active blocks, recent history
  POST /api/soc/admin/actions/{id}/approve    {"note": "..."}  proposed -> approved (the collector then blocks it)
  POST /api/soc/admin/actions/{id}/deny       {"note": "..."}  proposed -> denied
  POST /api/soc/admin/actions/{id}/lift       active -> lift_requested (the collector removes the block)

Two locks, both required:
  1. Cloudflare Access in front of /soc-admin.html and /api/soc/admin/*: Google login (with the owner's 2FA), owner's
     email only. Nobody else gets a request through to the server.
  2. This code checks Cloudflare's signed login token (the Cf-Access-Jwt-Assertion header) on every request: RS256
     signature against the team's published keys, the application's audience tag, the issuer, the expiry and the
     owner's email. So even a mistake in the Cloudflare setup can't open this API.
Changes also require a same-origin request with a JSON body (no cross-site form posts).
The web app never touches Cloudflare: it only records the owner's decision. The collector carries it out.

Settings (in /etc/tucker/tucker.env): SOC_ADMIN_EMAILS (comma list), CF_ACCESS_TEAM (e.g. red-dust-2447),
CF_ACCESS_AUD (comma list of Access application audience tags).

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import os
import time

from .safejson import SafeJSONResponse
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import db

router = APIRouter(default_response_class=SafeJSONResponse)
_jwks = {"client": None, "team": None}


def _settings():
    emails = {e.strip().lower() for e in os.environ.get("SOC_ADMIN_EMAILS", "").split(",") if e.strip()}
    auds = [a.strip() for a in os.environ.get("CF_ACCESS_AUD", "").split(",") if a.strip()]
    return emails, os.environ.get("CF_ACCESS_TEAM", "").strip(), auds


def verify(token: str, key_lookup=None) -> str:
    """The signed-in owner's email, or raise 403. key_lookup(token) -> signing key (tests pass their own)."""
    import jwt
    emails, team, auds = _settings()
    if not (emails and team and auds):
        raise HTTPException(403, "Admin is not configured on this server.")
    if not token:
        raise HTTPException(403, "Sign in through Cloudflare Access.")
    issuer = f"https://{team}.cloudflareaccess.com"
    try:
        if key_lookup is None:
            if _jwks["client"] is None or _jwks["team"] != team:
                _jwks["client"], _jwks["team"] = jwt.PyJWKClient(f"{issuer}/cdn-cgi/access/certs", cache_keys=True, lifespan=3600), team
            key = _jwks["client"].get_signing_key_from_jwt(token).key
        else:
            key = key_lookup(token)
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=auds, issuer=issuer,
                            options={"require": ["exp", "iat", "aud", "iss"]})
    except Exception:       # noqa: BLE001 - any failure is the same answer
        raise HTTPException(403, "Your sign-in could not be verified.") from None
    email = str(claims.get("email", "")).lower()
    if email not in emails:
        raise HTTPException(403, "This account is not allowed here.")
    return email


_last_ok = {}


def _client(request: Request) -> str:
    from ..soc.collect import mask_ip
    ip = request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "")
    return mask_ip(ip) if ip else "unknown"


def owner(request: Request) -> str:
    """The verified owner, or 403. Every refusal is logged; a good sign-in is logged once per 10 minutes per address
    (the console refreshes every 15 seconds). Logged to ops.chat_events as labels only, never the token."""
    try:
        email = verify(request.headers.get("Cf-Access-Jwt-Assertion", ""))
    except HTTPException as e:
        try:
            reason = {"Sign in through Cloudflare Access.": "no_token", "Your sign-in could not be verified.": "bad_token",
                      "This account is not allowed here.": "wrong_account", "Admin is not configured on this server.": "not_configured"}.get(e.detail, "refused")
            db.record_event("system", "admin_refused", f"{reason}|{_client(request)}|{request.url.path[:60]}")
        except Exception:       # noqa: BLE001 - logging must never change the answer
            pass
        raise
    where = _client(request)
    if time.time() - _last_ok.get(where, 0) > 600:
        _last_ok[where] = time.time()
        try:
            db.record_event("system", "admin_ok", f"owner|{where}")
        except Exception:       # noqa: BLE001
            pass
    return email


SITE_ORIGINS = ("https://tuckerpaymentprocessing.com", "https://www.tuckerpaymentprocessing.com",
                "https://staging.tuckerpaymentprocessing.com")


def _same_origin(request: Request):
    """Changes must come from this site's own page, over HTTPS. Apache proxies to the app on 127.0.0.1, so the Host
    the app sees isn't the site's name: the Origin is checked against the site's own addresses (SOC_SITE_ORIGINS
    adds more), or against the Host when a request reaches the app directly (tests)."""
    origin = request.headers.get("origin", "")
    extra = tuple(o.strip() for o in os.environ.get("SOC_SITE_ORIGINS", "").split(",") if o.strip())
    host = request.headers.get("host", "")
    if not origin or not (origin in SITE_ORIGINS + extra or (host and origin == f"https://{host}")):
        raise HTTPException(403, "Cross-site request refused.")


class Decision(BaseModel):
    note: str = ""


def _row(r: dict, full: bool) -> dict:
    out = {k: (v.timestamp() if hasattr(v, "timestamp") else v) for k, v in r.items() if k != "evidence" or full}
    return out


@router.get("/api/soc/admin/me")
def me(request: Request):
    return {"email": owner(request)}


@router.get("/api/soc/admin/actions")
def list_actions(request: Request):
    owner(request)
    with db.connect() as c:
        open_ = c.execute("SELECT * FROM ops.soc_actions WHERE status = 'proposed' ORDER BY id DESC").fetchall()
        active = c.execute("SELECT * FROM ops.soc_actions WHERE status IN ('approved', 'active', 'lift_requested') "
                           "ORDER BY id DESC").fetchall()
        history = c.execute("SELECT * FROM ops.soc_actions WHERE status IN ('denied', 'removed', 'expired', 'failed') "
                            "ORDER BY id DESC LIMIT 50").fetchall()
    return {"proposed": [_row(r, True) for r in open_], "active": [_row(r, True) for r in active],
            "history": [_row(r, False) for r in history], "now": time.time()}


def _decide(request: Request, action_id: int, decision: str, note: str, gone: str):
    """The owner's decision, through the database's one door for it (ops.soc_decide): this app's login can read
    actions but can't write a proposal or change a target, so a bug here can't make the collector block anyone."""
    who = owner(request)
    _same_origin(request)
    with db.connect() as c:
        status = c.execute("SELECT ops.soc_decide(%s, %s, %s, %s) AS s", (action_id, decision, who, note or "")).fetchone()["s"]
    if not status:
        raise HTTPException(409, gone)
    return {"ok": True, "id": action_id, "status": status}


@router.post("/api/soc/admin/actions/{action_id}/approve")
def approve(action_id: int, body: Decision, request: Request):
    return _decide(request, action_id, "approved", body.note, "That action isn't waiting for this decision any more.")


@router.post("/api/soc/admin/actions/{action_id}/deny")
def deny(action_id: int, body: Decision, request: Request):
    return _decide(request, action_id, "denied", body.note, "That action isn't waiting for this decision any more.")


@router.post("/api/soc/admin/actions/{action_id}/lift")
def lift(action_id: int, body: Decision, request: Request):
    return _decide(request, action_id, "lift_requested", body.note, "That block isn't active.")
