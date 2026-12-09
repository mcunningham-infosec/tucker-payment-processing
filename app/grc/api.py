"""
api.py - the AI GRC Platform's public, read-only endpoints. Visitors only ever see the PUBLISHED copy of each audit:
finished, assessor-approved content. Work in progress is visible only through the owner's admin API (admin.py).

  GET /api/grc/home              the client profile and a summary of every audit (stage, % complete, results)
  GET /api/grc/audit/{id}        one audit in full: plan and stage records, every control with its evidence,
                                 findings, profile, roll-ups, roadmap and the AI-use disclosure figures

Read-only, no cookies, no AI calls: nothing a visitor does here can change an audit or spend money.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
from fastapi import APIRouter, HTTPException

from ..soc.safejson import SafeJSONResponse
from . import model, store

router = APIRouter(default_response_class=SafeJSONResponse)


def full(doc: dict) -> dict:
    """An audit with every computed view the pages and the report need."""
    out = dict(doc)
    out["summary"] = model.summary(doc)
    out["groups"] = model.groups(doc)
    out["roadmap"] = model.roadmap(doc)
    out["stage_info"] = [{"id": s, "name": n, "about": a} for s, n, a in model.STAGES]
    out["scales"] = {k: list(v) for k, v in model.SCALES.items()}
    out["ai_use"] = model.ai_use(doc)
    if doc["kind"] == "csf":
        out["profile"] = model.csf_profile(doc)
    return out


@router.get("/api/grc/home")
def home():
    client = store.load(store.CLIENT)
    return {"client": client, "audits": [model.summary(store.load(e)) for e in store.ENGAGEMENTS]}


@router.get("/api/grc/audit/{engagement}")
def audit(engagement: str):
    if engagement not in store.ENGAGEMENTS:
        raise HTTPException(404, "No such audit.")
    return full(store.load(engagement))
