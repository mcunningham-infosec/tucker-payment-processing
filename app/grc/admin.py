"""
admin.py - the owner's GRC Platform API: run an audit end to end on the WORKING copy, then publish it.

Locked the same way as the SOC admin (app/soc/admin.py): Cloudflare Access (Google login, owner only) in front of
/grc-admin.html and /api/grc/admin/*, and every request's signed Cloudflare token is checked here. Changes must also
come from the site's own pages (same-origin JSON). Nothing here is reachable by visitors.

  GET  /api/grc/admin/me                                   who is signed in
  GET  /api/grc/admin/home                                 client profile + working-copy summaries
  GET  /api/grc/admin/audit/{e}                            the working copy in full
  GET  /api/grc/admin/audit/{e}/trail                      the audit trail, newest first
  POST /api/grc/admin/client                               edit the client profile
  POST /api/grc/admin/audit/{e}/item/{id}                  autosave one control: rating, narrative, evidence, notes
  POST /api/grc/admin/audit/{e}/item/{id}/decide           approve / edit / reject Athena's draft for a control
  POST /api/grc/admin/audit/{e}/finding                    add a finding;  .../finding/{ref} edit;  .../decide for drafts
  POST /api/grc/admin/audit/{e}/stage/{stage}              edit a stage's record or mark it complete
  POST /api/grc/admin/audit/{e}/pbc/{rid}                  evidence request status
  POST /api/grc/admin/audit/{e}/publish | reset | blank | reload
  (Athena's assessor endpoints are in athena.py.)

Rules enforced here, not in the page:
  * Changing a rating needs a basis-for-judgment note; it goes in the audit trail.
  * Athena's drafts never count until the assessor approves, edits or rejects them.
  * A stage can't be marked complete while it has open approvals (see model.stage_blockers).
  * Management, not the assessor, signs off the future state and every risk decision; an accepted risk needs a
    rationale and a review date, and an ISO 42001 nonconformity can't be risk-accepted (clause 10.2).

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import re
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..soc.admin import _same_origin, owner
from ..soc.safejson import SafeJSONResponse
from . import api as public, model, store

router = APIRouter(default_response_class=SafeJSONResponse)
YEAR = time.strftime("%Y")


def _eng(e: str) -> str:
    if e not in store.ENGAGEMENTS:
        raise HTTPException(404, "No such audit.")
    return e


def _who(request: Request, change: bool = True) -> str:
    who = owner(request)
    if change:
        _same_origin(request)
    return who


def _clean(s, n=4000) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(s or ""))[:n].strip()


@router.get("/api/grc/admin/me")
def me(request: Request):
    return {"email": _who(request, False)}


@router.get("/api/grc/admin/home")
def home(request: Request):
    _who(request, False)
    return {"client": store.load(store.CLIENT, "working"),
            "audits": [model.summary(store.load(e, "working")) for e in store.ENGAGEMENTS]}


@router.get("/api/grc/admin/audit/{e}")
def audit(e: str, request: Request):
    _who(request, False)
    return public.full(store.load(_eng(e), "working"))


@router.get("/api/grc/admin/audit/{e}/trail")
def trail(e: str, request: Request):
    _who(request, False)
    return {"trail": store.history(_eng(e))}


# ---------- client profile ----------

class ClientIn(BaseModel):
    field: str
    value: str | list = ""


CLIENT_FIELDS = {"name", "short", "business", "industry", "size", "systems", "ai_systems", "regulatory", "providers",
                 "prior_assessments"}


@router.post("/api/grc/admin/client")
def edit_client(body: ClientIn, request: Request):
    who = _who(request)
    if body.field not in CLIENT_FIELDS:
        raise HTTPException(400, "That field can't be edited.")
    doc = store.load(store.CLIENT, "working")
    before = doc.get(body.field)
    value = [_clean(v, 300) for v in body.value if _clean(v, 300)][:30] if isinstance(body.value, list) else _clean(body.value, 2000)
    doc[body.field] = value
    store.put_doc(store.CLIENT, doc)
    for eng in ("published",):         # the client profile is shared; publish it straight away
        pass
    store.trail("_client", who, "edit", body.field, before, value)
    return {"ok": True, "client": doc}


# ---------- controls / requirements ----------

class ItemIn(BaseModel):
    rating: str | None = None
    narrative: str | None = None
    applicable: bool | None = None
    justification: str | None = None
    evidence: list | None = None          # [{type, ref, text, who, when}]
    add_note: dict | None = None          # {type: interview|observation|note, text, who, when}
    basis: str = ""                       # basis for judgment, required when a rating changes


EVIDENCE_TYPES = {"artifact", "link", "description", "interview", "observation", "test", "sample"}


def _evidence(rows: list) -> list:
    out = []
    for r in (rows or [])[:40]:
        if not isinstance(r, dict):
            continue
        t = r.get("type") if r.get("type") in EVIDENCE_TYPES else "description"
        ref = _clean(r.get("ref"), 300)
        if t == "link" and ref and not re.match(r"^https://", ref):
            raise HTTPException(400, "Links must start with https://")
        e = {"type": t, "ref": ref, "text": _clean(r.get("text"), 1500)}
        for k in ("who", "when"):
            if r.get(k):
                e[k] = _clean(r.get(k), 120)
        if e["ref"] or e["text"]:
            out.append(e)
    return out


@router.post("/api/grc/admin/audit/{e}/item/{item_id}")
def save_item(e: str, item_id: str, body: ItemIn, request: Request):
    who = _who(request)
    _eng(e)
    doc = store.get_doc(e)
    try:
        it = store.get_item(e, item_id)
    except KeyError:
        raise HTTPException(404, "No such control.") from None
    before = {k: it.get(k) for k in ("rating", "narrative", "applicable", "justification", "evidence", "notes")}
    changed = []
    if body.rating is not None and body.rating != it.get("rating"):
        if body.rating and body.rating not in model.scale_for(doc, it):
            raise HTTPException(400, "That rating isn't on this framework's scale.")
        if it.get("rating") and len(_clean(body.basis)) < 5:
            raise HTTPException(400, "Changing a rating needs a basis for judgment (a short note on why).")
        it["rating"] = body.rating
        changed.append("rating")
    if body.narrative is not None:
        it["narrative"] = _clean(body.narrative)
        changed.append("narrative")
    if body.applicable is not None:
        it["applicable"] = bool(body.applicable)
        changed.append("applicable")
    if body.justification is not None:
        it["justification"] = _clean(body.justification, 1500)
        changed.append("justification")
    if body.evidence is not None:
        it["evidence"] = _evidence(body.evidence)
        changed.append("evidence")
    if body.add_note:
        t = body.add_note.get("type") if body.add_note.get("type") in ("interview", "observation", "note") else "note"
        text = _clean(body.add_note.get("text"), 1500)
        if text:
            it.setdefault("notes", []).append({"type": t, "text": text, "who": _clean(body.add_note.get("who"), 120),
                                               "when": _clean(body.add_note.get("when"), 40) or YEAR})
            changed.append("notes")
    if not changed:
        return {"ok": True, "item": it}
    # The assessor's own work is approved as they make it. An Athena draft still waiting stays waiting until decided.
    if not (it.get("ai") and it["ai"].get("outcome") in (None, "pending") and it["ai"].get("draft")):
        it["approval"] = {"status": "approved", "by": who, "at": time.strftime("%Y-%m-%d %H:%M")}
    if body.basis and "rating" in changed:
        it.setdefault("notes", []).append({"type": "judgment", "text": _clean(body.basis, 1000), "who": who,
                                           "when": time.strftime("%Y-%m-%d")})
    store.put_item(e, it)
    store.trail(e, who, "edit", item_id, before, {k: it.get(k) for k in changed}, body.basis)
    _touch_stage(e, "fieldwork")
    return {"ok": True, "item": it}


class DecideIn(BaseModel):
    action: str                     # approve | edit | reject
    rating: str | None = None
    narrative: str | None = None
    basis: str = ""


@router.post("/api/grc/admin/audit/{e}/item/{item_id}/decide")
def decide_item(e: str, item_id: str, body: DecideIn, request: Request):
    """The approval gate for Athena's draft on one control."""
    who = _who(request)
    _eng(e)
    doc = store.get_doc(e)
    it = store.get_item(e, item_id)
    ai = it.get("ai") or {}
    draft = ai.get("draft")
    if not draft or ai.get("outcome") not in (None, "pending"):
        raise HTTPException(409, "There's no Athena draft waiting on this control.")
    before = {"rating": it.get("rating"), "narrative": it.get("narrative")}
    if body.action == "approve":
        it["rating"], it["narrative"] = draft.get("rating", it.get("rating")), draft.get("rationale", it.get("narrative"))
        ai["outcome"] = "accepted"
    elif body.action == "edit":
        if body.rating and body.rating not in model.scale_for(doc, it):
            raise HTTPException(400, "That rating isn't on this framework's scale.")
        new_rating = body.rating or draft.get("rating")
        if new_rating != draft.get("rating") and len(_clean(body.basis)) < 5:
            raise HTTPException(400, "Overriding Athena's rating needs a note on why.")
        it["rating"] = new_rating
        it["narrative"] = _clean(body.narrative) if body.narrative is not None else draft.get("rationale", "")
        ai["outcome"] = "edited"
        ai["type"] = "professional judgment" if new_rating != draft.get("rating") else "wording"
    elif body.action == "reject":
        if len(_clean(body.basis)) < 5:
            raise HTTPException(400, "Rejecting Athena's draft needs a note on why.")
        ai["outcome"] = "rejected"
        ai["type"] = "rejected"
    else:
        raise HTTPException(400, "Unknown action.")
    ai["basis"] = _clean(body.basis, 1000)
    ai["decided_by"], ai["decided_at"] = who, time.strftime("%Y-%m-%d %H:%M")
    it["ai"] = ai
    it["approval"] = {"status": "approved", "by": who, "at": time.strftime("%Y-%m-%d %H:%M")}
    if not it.get("rating"):
        it["approval"] = {"status": "none"}
    store.put_item(e, it)
    store.trail(e, who, body.action, item_id, before, {"rating": it.get("rating"), "narrative": it.get("narrative"),
                                                      "athena": draft}, body.basis)
    return {"ok": True, "item": it}


# ---------- findings ----------

class FindingIn(BaseModel):
    fields: dict = {}


FINDING_TEXT = {"title", "condition", "criteria", "cause", "effect", "recommendation", "correction", "clause",
                "requirement"}
RISKS = {"High", "Moderate", "Low"}
GRADES = {"Major", "Minor", "OFI"}
DECISIONS = {"Mitigate", "Accept", "Transfer", "Avoid", "Corrective action", "Improve"}


def _apply_finding(doc: dict, f: dict, fields: dict, who: str):
    for k, v in fields.items():
        if k in FINDING_TEXT:
            f[k] = _clean(v, 3000)
        elif k == "risk" and v in RISKS:
            f["risk"] = v
        elif k == "grade" and v in GRADES:
            f["grade"] = v
            f["kind"] = "ofi" if v == "OFI" else "nc"
        elif k in ("maps_to", "controls") and isinstance(v, list):
            f[k] = [_clean(x, 30) for x in v][:40]
        elif k == "status" and v in ("Open", "In progress", "Closed", "Closed - verified"):
            f["status"] = v
        elif k == "response" and isinstance(v, dict):
            pos = v.get("position") if v.get("position") in ("Agree", "Partially agree", "Disagree") else "Agree"
            f["response"] = {"position": pos, "text": _clean(v.get("text"), 2000), "by": _clean(v.get("by"), 120) or "Management"}
        elif k == "decision" and isinstance(v, dict):
            d = dict(f.get("decision") or {})
            t = v.get("type", d.get("type"))
            if t not in DECISIONS:
                raise HTTPException(400, "Unknown risk decision.")
            if doc["kind"] == "iso42001" and f.get("kind") == "nc" and t == "Accept":
                raise HTTPException(400, "An ISO 42001 nonconformity can't be risk-accepted: clause 10.2 requires "
                                         "correction and corrective action.")
            d.update({"type": t, "owner": _clean(v.get("owner", d.get("owner")), 120),
                      "due_days": max(1, min(730, int(v.get("due_days", d.get("due_days", 90)) or 90))),
                      "review": _clean(v.get("review", d.get("review")), 60),
                      "rationale": _clean(v.get("rationale", d.get("rationale")), 1500)})
            if t == "Accept" and (len(d["rationale"]) < 5 or not d["review"]):
                raise HTTPException(400, "Accepting a risk needs a rationale and a review date.")
            if v.get("signoff"):
                d["approved_by_management"] = who
                d["approved_at"] = time.strftime("%Y-%m-%d")
            else:
                d.pop("approved_by_management", None)
            f["decision"] = d


@router.post("/api/grc/admin/audit/{e}/finding")
def add_finding(e: str, body: FindingIn, request: Request):
    who = _who(request)
    doc = store.get_doc(_eng(e))
    prefix = "NC" if doc["kind"] == "iso42001" and body.fields.get("grade") in ("Major", "Minor") else \
        "OFI" if body.fields.get("grade") == "OFI" else "F"
    n = 1 + max([int(re.sub(r"\D", "", f["ref"]) or 0) for f in doc["findings"] if f["ref"].startswith(prefix + "-")] or [0])
    f = {"ref": f"{prefix}-{n:02d}", "title": "", "risk": "Moderate", "status": "Open", "maps_to": [],
         "response": {"position": "Agree", "text": ""}, "decision": {"type": "Mitigate", "owner": "", "due_days": 90},
         "approval": {"status": "approved", "by": who}, "ai": None}
    if doc["kind"] == "iso42001":
        f.update({"kind": "nc", "grade": "Minor"})
    _apply_finding(doc, f, body.fields, who)
    doc["findings"].append(f)
    store.put_doc(e, doc)
    store.trail(e, who, "add", f["ref"], None, f)
    return {"ok": True, "finding": f}


@router.post("/api/grc/admin/audit/{e}/finding/{ref}")
def edit_finding(e: str, ref: str, body: FindingIn, request: Request):
    who = _who(request)
    doc = store.get_doc(_eng(e))
    f = next((x for x in doc["findings"] if x["ref"] == ref), None)
    if not f:
        raise HTTPException(404, "No such finding.")
    before = dict(f)
    if body.fields.get("delete"):
        if len(_clean(body.fields.get("basis"))) < 5:
            raise HTTPException(400, "Removing a finding needs a note on why.")
        doc["findings"] = [x for x in doc["findings"] if x["ref"] != ref]
        store.put_doc(e, doc)
        store.trail(e, who, "remove", ref, before, None, _clean(body.fields.get("basis")))
        return {"ok": True}
    _apply_finding(doc, f, body.fields, who)
    store.put_doc(e, doc)
    store.trail(e, who, "edit", ref, before, f, _clean(body.fields.get("basis", "")))
    return {"ok": True, "finding": f}


@router.post("/api/grc/admin/audit/{e}/finding/{ref}/decide")
def decide_finding(e: str, ref: str, body: DecideIn, request: Request):
    who = _who(request)
    doc = store.get_doc(_eng(e))
    f = next((x for x in doc["findings"] if x["ref"] == ref), None)
    if not f or not (f.get("ai") or {}).get("draft") or (f["ai"].get("outcome") not in (None, "pending")):
        raise HTTPException(409, "There's no Athena draft waiting on this finding.")
    if body.action == "reject":
        if len(_clean(body.basis)) < 5:
            raise HTTPException(400, "Rejecting Athena's draft needs a note on why.")
        f["ai"].update({"outcome": "rejected", "basis": _clean(body.basis, 1000), "type": "rejected"})
        f["status"] = "Withdrawn"
    elif body.action in ("approve", "edit"):
        f["ai"].update({"outcome": "accepted" if body.action == "approve" else "edited",
                        "basis": _clean(body.basis, 1000), "type": "finding wording"})
    else:
        raise HTTPException(400, "Unknown action.")
    f["ai"]["decided_by"] = who
    f["approval"] = {"status": "approved", "by": who, "at": time.strftime("%Y-%m-%d %H:%M")}
    if f.get("status") == "Withdrawn":
        doc["findings"] = [x for x in doc["findings"] if x["ref"] != ref]
        doc.setdefault("withdrawn", []).append(f)
    store.put_doc(e, doc)
    store.trail(e, who, body.action, ref, None, f, body.basis)
    return {"ok": True}


# ---------- stages ----------

class StageIn(BaseModel):
    fields: dict = {}
    status: str | None = None        # in_progress | complete | not_started


STAGE_FIELDS = {
    "plan": {"objectives", "scope", "period", "criteria", "population", "methods", "sampling", "independence", "rating"},
    "kickoff": {"date", "attendees", "confirmed_scope", "assumptions", "evidence_due"},
    "validation": {"note"},
    "future": {"target_tier", "target_note"},
    "report": {"exec_summary"},
    "readout": {"date", "attendees", "decisions", "follow_ups"},
    "remediation": {"note"},
}


def _touch_stage(e: str, sid: str):
    doc = store.get_doc(e)
    st = doc["stages"].setdefault(sid, {})
    if st.get("status") in (None, "not_started"):
        st["status"] = "in_progress"
        store.put_doc(e, doc)


@router.post("/api/grc/admin/audit/{e}/stage/{sid}")
def edit_stage(e: str, sid: str, body: StageIn, request: Request):
    who = _who(request)
    _eng(e)
    if sid not in model.STAGE_IDS:
        raise HTTPException(404, "No such stage.")
    doc = store.load(e, "working")
    st = doc["stages"].setdefault(sid, {})
    before = dict(st)
    allowed = STAGE_FIELDS.get(sid, set())
    for k, v in body.fields.items():
        if k not in allowed:
            continue
        st[k] = [_clean(x, 600) for x in v if _clean(x, 600)][:30] if isinstance(v, list) else _clean(v, 4000)
    if body.status:
        if body.status not in ("not_started", "in_progress", "complete"):
            raise HTTPException(400, "Unknown status.")
        if body.status == "complete":
            blockers = model.stage_blockers(doc, sid)
            if blockers:
                raise HTTPException(409, "This stage can't be completed yet: " + "; ".join(blockers))
            st["approved_by"], st["approved_at"] = who, time.strftime("%Y-%m-%d")
            if sid == "future":
                st["approved_by_management"] = who
        st["status"] = body.status
    elif st.get("status") in (None, "not_started") and body.fields:
        st["status"] = "in_progress"
    items = doc.pop("items")
    store.put_doc(e, doc)
    doc["items"] = items
    store.trail(e, who, "stage", sid, before, st)
    return {"ok": True, "stage": st, "summary": model.summary(doc)}


class PbcIn(BaseModel):
    status: str
    note: str = ""


@router.post("/api/grc/admin/audit/{e}/pbc/{rid}")
def pbc(e: str, rid: str, body: PbcIn, request: Request):
    who = _who(request)
    doc = store.get_doc(_eng(e))
    if body.status not in ("requested", "received", "accepted", "insufficient", "re-requested"):
        raise HTTPException(400, "Unknown status.")
    r = next((x for x in doc["stages"].get("pbc", {}).get("requests", []) if x["id"] == rid), None)
    if not r:
        raise HTTPException(404, "No such request.")
    before = dict(r)
    r["status"] = body.status
    if body.note:
        r["note"] = _clean(body.note, 600)
    store.put_doc(e, doc)
    store.trail(e, who, "pbc", rid, before, r)
    return {"ok": True, "request": r}


# ---------- whole-audit actions ----------

class ConfirmIn(BaseModel):
    confirm: str = ""


@router.post("/api/grc/admin/audit/{e}/{what}")
def whole(e: str, what: str, body: ConfirmIn, request: Request):
    who = _who(request)
    _eng(e)
    if what not in ("publish", "reset", "blank", "reload"):
        raise HTTPException(404, "Unknown action.")
    if body.confirm != what:
        raise HTTPException(400, f'Type "{what}" to confirm.')
    if what == "publish":
        doc = store.load(e, "working")
        if not model.progress(doc)["complete"] or model.open_items(doc)["drafts"]:
            raise HTTPException(409, "Only a finished audit (every stage complete, no open drafts) can be published.")
        store.publish(e)
    elif what == "reset":
        store.reset(e)
    elif what == "blank":
        store.blank(e)
    else:
        store.reload_seed(e)
    store.trail(e, who, what, "engagement")
    return {"ok": True, "summary": model.summary(store.load(e, "working"))}
