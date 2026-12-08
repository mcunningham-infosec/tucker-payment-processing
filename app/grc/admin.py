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
import json
import os
import re
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..soc.admin import _same_origin, owner
from ..soc.safejson import SafeJSONResponse
from . import api as public, model, store

router = APIRouter(default_response_class=SafeJSONResponse)
YEAR = time.strftime("%Y")
# The name that appears in the audit record (and, once published, on the public site). The owner's sign-in email stays
# in the private audit trail only.
ASSESSOR_NAME = os.environ.get("GRC_ASSESSOR_NAME", "Michael Cunningham")


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M")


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
    value = [_clean(v, 300) for v in body.value if _clean(v, 300)][:30] if isinstance(body.value, list) else _clean(body.value, 2000)
    with store.locked_doc(store.CLIENT) as doc:
        before = doc.get(body.field)
        doc[body.field] = value
    store.copy_client_to_published()       # the client profile is shared by every audit: it goes public at once
    store.trail("_client", who, "edit", body.field, before, value)
    return {"ok": True, "client": store.load(store.CLIENT, "working")}


# ---------- controls / requirements ----------

class ItemIn(BaseModel):
    rating: str | None = None
    narrative: str | None = None
    applicable: bool | None = None
    justification: str | None = None
    add_evidence: dict | None = None      # {type, ref, text}
    remove_evidence: int | None = None    # index into the evidence list
    add_note: dict | None = None          # {type: interview|observation|note, text, who, when}
    basis: str = ""                       # basis for judgment: required to change a rating or applicability


EVIDENCE_TYPES = {"artifact", "link", "description", "interview", "observation", "test", "sample"}


def _one_evidence(r: dict) -> dict | None:
    if not isinstance(r, dict):
        return None
    t = r.get("type") if r.get("type") in EVIDENCE_TYPES else "description"
    ref = _clean(r.get("ref"), 300)
    if t == "link" and ref and not re.match(r"^https://", ref):
        raise HTTPException(400, "Links must start with https://")
    e = {"type": t, "ref": ref, "text": _clean(r.get("text"), 1000)}
    return e if (e["ref"] or e["text"]) else None


@router.post("/api/grc/admin/audit/{e}/item/{item_id}")
def save_item(e: str, item_id: str, body: ItemIn, request: Request):
    who = _who(request)
    _eng(e)
    doc = store.get_doc(e)
    try:
        with store.locked_item(e, item_id) as it:
            before = {k: it.get(k) for k in ("rating", "narrative", "applicable", "justification")}
            changed = []
            if body.rating is not None and body.rating != (it.get("rating") or ""):
                if body.rating and body.rating not in model.scale_for(doc, it):
                    raise HTTPException(400, "That rating isn't on this framework's scale.")
                if it.get("rating") and len(_clean(body.basis)) < 5:
                    raise HTTPException(400, "Changing a rating needs a basis for judgment (a short note on why).")
                it["rating"] = body.rating
                changed.append("rating")
            if body.applicable is not None and bool(body.applicable) != it.get("applicable", True):
                if len(_clean(body.basis)) < 5:
                    raise HTTPException(400, "Changing whether a control applies needs a basis for judgment.")
                it["applicable"] = bool(body.applicable)
                changed.append("applicable")
            if body.narrative is not None and _clean(body.narrative, 3000) != (it.get("narrative") or ""):
                it["narrative"] = _clean(body.narrative, 3000)
                changed.append("narrative")
            if body.justification is not None:
                it["justification"] = _clean(body.justification, 1500)
                changed.append("justification")
            if body.add_evidence:
                ev = _one_evidence(body.add_evidence)
                if ev:
                    if len(it.get("evidence") or []) >= 40:
                        raise HTTPException(400, "That control already has 40 pieces of evidence.")
                    it.setdefault("evidence", []).append(ev)
                    changed.append("evidence")
            if body.remove_evidence is not None:
                rows = it.get("evidence") or []
                if not 0 <= body.remove_evidence < len(rows):
                    raise HTTPException(400, "No such evidence item.")
                rows.pop(body.remove_evidence)
                changed.append("evidence")
            if body.add_note:
                t = body.add_note.get("type") if body.add_note.get("type") in ("interview", "observation", "note") else "note"
                text = _clean(body.add_note.get("text"), 1000)
                if text:
                    it.setdefault("notes", []).append({"type": t, "text": text, "who": _clean(body.add_note.get("who"), 120),
                                                       "when": _clean(body.add_note.get("when"), 40) or YEAR})
                    changed.append("notes")
            if changed:
                # The assessor's own work is approved as they make it. An Athena draft still waiting stays waiting.
                ai = it.get("ai") or {}
                if not (ai.get("draft") and ai.get("outcome") in (None, "pending")):
                    it["approval"] = {"status": "approved", "by": ASSESSOR_NAME, "at": _now()}
                if body.basis and ("rating" in changed or "applicable" in changed):
                    it.setdefault("notes", []).append({"type": "judgment", "text": _clean(body.basis, 1000),
                                                       "who": ASSESSOR_NAME, "when": time.strftime("%Y-%m-%d")})
            result = dict(it)
    except KeyError:
        raise HTTPException(404, "No such control.") from None
    if changed:
        store.trail(e, who, "edit", item_id, before, {k: result.get(k) for k in changed}, body.basis)
        _touch_stage(e, "fieldwork")
    return {"ok": True, "item": result}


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
    try:
        with store.locked_item(e, item_id) as it:
            ai = it.get("ai") or {}
            draft = ai.get("draft")
            if not draft or ai.get("outcome") not in (None, "pending"):
                raise HTTPException(409, "There's no Athena draft waiting on this control.")
            before = {"rating": it.get("rating"), "narrative": it.get("narrative")}
            if body.action == "approve":
                it["rating"], it["narrative"] = draft.get("rating", it.get("rating")), draft.get("rationale", it.get("narrative"))
                ai["outcome"], ai["type"] = "accepted", ""
                ai["narrative_from_ai"] = True
            elif body.action == "edit":
                if body.rating and body.rating not in model.scale_for(doc, it):
                    raise HTTPException(400, "That rating isn't on this framework's scale.")
                new_rating = body.rating or draft.get("rating")
                if new_rating != draft.get("rating") and len(_clean(body.basis)) < 5:
                    raise HTTPException(400, "Overriding Athena's rating needs a note on why.")
                it["rating"] = new_rating
                it["narrative"] = _clean(body.narrative, 3000) if body.narrative is not None else draft.get("rationale", "")
                ai["narrative_from_ai"] = body.narrative is None
                ai["outcome"] = "edited"
                ai["type"] = "professional judgment" if new_rating != draft.get("rating") else "wording"
            elif body.action == "reject":
                if len(_clean(body.basis)) < 5:
                    raise HTTPException(400, "Rejecting Athena's draft needs a note on why.")
                ai["outcome"], ai["type"] = "rejected", "rejected"
            else:
                raise HTTPException(400, "Unknown action.")
            ai["basis"] = _clean(body.basis, 1000)
            ai["decided_by"], ai["decided_at"] = ASSESSOR_NAME, _now()
            it["ai"] = ai
            it["approval"] = {"status": "approved", "by": ASSESSOR_NAME, "at": _now()} if it.get("rating") else {"status": "none"}
            result = dict(it)
    except KeyError:
        raise HTTPException(404, "No such control.") from None
    store.trail(e, who, body.action, item_id, before, {"rating": result.get("rating"), "athena": draft}, body.basis)
    return {"ok": True, "item": result}


# ---------- findings ----------

class FindingIn(BaseModel):
    fields: dict = {}


FINDING_TEXT = {"title", "condition", "criteria", "cause", "effect", "recommendation", "correction", "clause",
                "requirement"}
RISKS = {"High", "Moderate", "Low"}
GRADES = {"Major", "Minor", "OFI"}
DECISIONS = {"Mitigate", "Accept", "Transfer", "Avoid", "Corrective action", "Improve"}


def _apply_finding(doc: dict, f: dict, fields: dict, who: str):
    if fields.get("grade") in GRADES:          # the grade first, so the rules below judge the finding's final kind
        f["grade"] = fields["grade"]
        f["kind"] = "ofi" if fields["grade"] == "OFI" else "nc"
    for k, v in fields.items():
        if k in FINDING_TEXT:
            f[k] = _clean(v, 1000)
        elif k == "risk" and v in RISKS:
            f["risk"] = v
        elif k == "grade":
            continue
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
            due = v.get("due_days", d.get("due_days", 90))
            if not isinstance(due, (int, float)) and not (isinstance(due, str) and due.isdigit()):
                raise HTTPException(400, "Due needs a number of days.")
            d.update({"type": t, "owner": _clean(v.get("owner", d.get("owner")), 120),
                      "due_days": max(1, min(730, int(due))),
                      "review": _clean(v.get("review", d.get("review")), 60),
                      "rationale": _clean(v.get("rationale", d.get("rationale")), 1500)})
            if t == "Accept" and (len(d["rationale"]) < 5 or not d["review"]):
                raise HTTPException(400, "Accepting a risk needs a rationale and a review date.")
            if v.get("signoff"):
                d["approved_by_management"] = ASSESSOR_NAME + " (as TPP management)"
                d["approved_at"] = time.strftime("%Y-%m-%d")
            else:
                d.pop("approved_by_management", None)
            f["decision"] = d
    # Rules on the finding's final state (whatever order the fields came in, and on every later edit).
    if doc["kind"] == "iso42001" and f.get("kind") == "nc" and (f.get("decision") or {}).get("type") == "Accept":
        raise HTTPException(400, "An ISO 42001 nonconformity can't be risk-accepted: clause 10.2 requires "
                                 "correction and corrective action.")


@router.post("/api/grc/admin/audit/{e}/finding")
def add_finding(e: str, body: FindingIn, request: Request):
    who = _who(request)
    _eng(e)
    with store.locked_doc(e) as doc:
        grade = body.fields.get("grade")
        if doc["kind"] == "iso42001":
            grade = grade if grade in GRADES else "Minor"
            prefix = "OFI" if grade == "OFI" else "NC"
        else:
            prefix = "F"
        taken = [f["ref"] for f in doc["findings"] + doc.get("withdrawn", [])]
        n = 1 + max([int(re.sub(r"\D", "", r) or 0) for r in taken if r.startswith(prefix + "-")] or [0])
        f = {"ref": f"{prefix}-{n:02d}", "title": "", "risk": "Moderate", "status": "Open", "maps_to": [],
             "response": {"position": "Agree", "text": ""}, "decision": {"type": "Mitigate", "owner": "", "due_days": 90},
             "approval": {"status": "approved", "by": ASSESSOR_NAME}, "ai": None}
        if doc["kind"] == "iso42001":
            f.update({"kind": "ofi" if grade == "OFI" else "nc", "grade": grade,
                      "decision": {"type": "Improve" if grade == "OFI" else "Corrective action", "owner": "", "due_days": 90}})
        _apply_finding(doc, f, {k: v for k, v in body.fields.items() if k != "grade"}, who)
        doc["findings"].append(f)
    store.trail(e, who, "add", f["ref"], None, f)
    return {"ok": True, "finding": f}


@router.post("/api/grc/admin/audit/{e}/finding/{ref}")
def edit_finding(e: str, ref: str, body: FindingIn, request: Request):
    who = _who(request)
    _eng(e)
    with store.locked_doc(e) as doc:
        f = next((x for x in doc["findings"] if x["ref"] == ref), None)
        if not f:
            raise HTTPException(404, "No such finding.")
        before = json.loads(json.dumps(f))
        if body.fields.get("delete"):
            if len(_clean(body.fields.get("basis"))) < 5:
                raise HTTPException(400, "Removing a finding needs a note on why.")
            doc["findings"] = [x for x in doc["findings"] if x["ref"] != ref]
            doc.setdefault("withdrawn", []).append(f)
            removed = True
        else:
            _apply_finding(doc, f, body.fields, who)
            removed = False
    store.trail(e, who, "remove" if removed else "edit", ref, before, None if removed else f, _clean(body.fields.get("basis", "")))
    return {"ok": True} if removed else {"ok": True, "finding": f}


@router.post("/api/grc/admin/audit/{e}/finding/{ref}/decide")
def decide_finding(e: str, ref: str, body: DecideIn, request: Request):
    who = _who(request)
    _eng(e)
    with store.locked_doc(e) as doc:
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
        f["ai"]["decided_by"] = ASSESSOR_NAME
        f["approval"] = {"status": "approved", "by": ASSESSOR_NAME, "at": _now()}
        if f.get("status") == "Withdrawn":
            doc["findings"] = [x for x in doc["findings"] if x["ref"] != ref]
            doc.setdefault("withdrawn", []).append(f)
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
    with store.locked_doc(e) as doc:
        st = doc["stages"].setdefault(sid, {})
        if st.get("status") in (None, "not_started"):
            st["status"] = "in_progress"


@router.post("/api/grc/admin/audit/{e}/stage/{sid}")
def edit_stage(e: str, sid: str, body: StageIn, request: Request):
    who = _who(request)
    _eng(e)
    if sid not in model.STAGE_IDS:
        raise HTTPException(404, "No such stage.")
    if body.status and body.status not in ("not_started", "in_progress", "complete"):
        raise HTTPException(400, "Unknown status.")
    items = store.load(e, "working")["items"]
    with store.locked_doc(e) as doc:
        st = doc["stages"].setdefault(sid, {})
        before = dict(st)
        allowed = STAGE_FIELDS.get(sid, set())
        for k, v in body.fields.items():
            if k not in allowed:
                continue
            st[k] = [_clean(x, 600) for x in v if _clean(x, 600)][:30] if isinstance(v, list) else _clean(v, 3000)
        if body.status == "complete":
            blockers = model.stage_blockers({**doc, "items": items}, sid)
            if blockers:
                raise HTTPException(409, "This stage can't be completed yet: " + "; ".join(blockers))
            st["approved_by"], st["approved_at"] = ASSESSOR_NAME, time.strftime("%Y-%m-%d")
            if sid == "future":
                st["approved_by_management"] = ASSESSOR_NAME + " (as TPP management)"
            st["status"] = "complete"
        elif body.status:
            st["status"] = body.status
        elif st.get("status") in (None, "not_started") and body.fields:
            st["status"] = "in_progress"
        after = dict(st)
        summary = model.summary({**doc, "items": items})
    store.trail(e, who, "stage", sid, before, after)
    return {"ok": True, "stage": after, "summary": summary}


class PbcIn(BaseModel):
    status: str
    note: str = ""


@router.post("/api/grc/admin/audit/{e}/pbc/{rid}")
def pbc(e: str, rid: str, body: PbcIn, request: Request):
    who = _who(request)
    _eng(e)
    if body.status not in ("requested", "received", "accepted", "insufficient", "re-requested"):
        raise HTTPException(400, "Unknown status.")
    with store.locked_doc(e) as doc:
        r = next((x for x in doc["stages"].get("pbc", {}).get("requests", []) if x["id"] == rid), None)
        if not r:
            raise HTTPException(404, "No such request.")
        before = dict(r)
        r["status"] = body.status
        if body.note:
            r["note"] = _clean(body.note, 600)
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
        open_ = {k: v for k, v in model.open_items(doc).items() if v}
        if not model.progress(doc)["complete"] or open_:
            raise HTTPException(409, "Only a finished audit can be published: every stage complete and nothing open"
                                + (" (" + ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in open_.items()) + ")" if open_ else "") + ".")
        store.publish(e)
    elif what == "reset":
        store.reset(e)
    elif what == "blank":
        store.blank(e)
    else:
        store.reload_seed(e)
    store.trail(e, who, what, "engagement")
    return {"ok": True, "summary": model.summary(store.load(e, "working"))}
