"""
model.py - the AI GRC Platform's rules: rating scales per framework, how results roll up, and how far each audit has got.

Pure functions over an engagement document (no database, no AI), so every number on the AI GRC Platform pages and in
its reports is computed the same way and is covered by tests. The roll-ups reproduce the published reports exactly
(for example the CSF assessment's 75% and its six function scores).

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""

# Rating scale per framework: label -> score (None = excluded from scoring). Order is the dropdown order.
SCALES = {
    "csf": {"Satisfied": 1.0, "Inherited": 1.0, "Partially satisfied": 0.5, "Other than satisfied": 0.0,
            "Not applicable": None},
    "airmf": {"Met": 1.0, "Partially met": 0.5, "Not met": 0.0, "Not applicable": None},
    "iso_clauses": {"Conforming": 1.0, "Conforming, with OFI": 1.0, "Minor nonconformity": 0.5,
                    "Major nonconformity": 0.0},
    "iso_annex_a": {"Implemented": 1.0, "Inherited": 1.0, "Partially implemented": 0.5, "Not implemented": 0.0,
                    "Excluded": None},
    # PCI DSS ROC result values: a requirement is met or not; "Not Tested" is excluded like "Not Applicable".
    "pci": {"In Place": 1.0, "In Place with CCW": 1.0, "Not in Place": 0.0, "Not Applicable": None, "Not Tested": None},
    "euaia": {"Met": 1.0, "Partly met": 0.5, "Not met": 0.0, "Not applicable": None},
}

STAGES = [
    ("plan", "Plan", "Objectives, scope, criteria, methods, sampling and roles, agreed before any evidence is collected."),
    ("kickoff", "Kickoff", "The record of the kickoff: who attended, confirmed scope, assumptions, evidence due dates."),
    ("pbc", "Evidence requests", "The evidence request list (PBC): one request per artifact, tracked to acceptance."),
    ("fieldwork", "Fieldwork", "Evidence review, interviews, observations and testing, recorded per control."),
    ("findings", "Findings", "Ratings and findings: Athena may draft, the assessor approves every one."),
    ("validation", "Validation", "Findings walked with control owners; management's response recorded per finding."),
    ("future", "Future state", "Target profile, roadmap and every risk decision: signed off by management, not the assessor."),
    ("report", "Report", "Draft, quality review checklist, then final. Only approved content reaches it."),
    ("readout", "Readout", "The record of the readout: attendees, decisions, follow-ups."),
    ("remediation", "Remediation", "Findings tracked to closure; closures verified by testing again."),
]
STAGE_IDS = [s[0] for s in STAGES]


def is_iso(doc: dict) -> bool:
    """ISO management-system audits (42001, 27001) share clauses 4-10, Annex A via the SoA, and NC/OFI grading."""
    return doc.get("family") == "iso" or doc["kind"] in ("iso42001", "iso27001")


def scale_for(doc: dict, item: dict) -> dict:
    if is_iso(doc):
        return SCALES["iso_annex_a" if item.get("section") == "annex_a" else "iso_clauses"]
    return SCALES[doc["kind"]]


def item_score(doc: dict, item: dict):
    """0..1 for a scored item, None when excluded (not applicable / excluded / unrated)."""
    if not item.get("applicable", True):
        return None
    return scale_for(doc, item).get(item.get("rating", ""))


def band(pct: float, kind: str) -> str:
    """A percentage as the framework's own words: CSF tiers for functions, Achieved bands for categories."""
    if kind == "tier":
        return "Tier 3 Repeatable" if pct >= 85 else "Tier 2 Risk Informed" if pct >= 60 else "Tier 1 Partial"
    return ("Achieved" if pct >= 85 else "Largely achieved" if pct >= 65 else
            "Partially achieved" if pct >= 35 else "Not achieved")


def _mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def counts(doc: dict) -> dict:
    out = {}
    for it in doc["items"]:
        r = it.get("rating") or "Not rated"
        out[r] = out.get(r, 0) + 1
    return out


def overall(doc: dict):
    s = _mean([item_score(doc, it) for it in doc["items"]])
    return None if s is None else round(100 * s)


def csf_profile(doc: dict) -> list:
    """Each CSF subcategory's score from its mapped controls; subcategories with no mapped (non-PM) control take
    their category's average and are marked derived - the method the published report uses."""
    by_sub = {}
    for it in doc["items"]:
        sc = item_score(doc, it)
        if sc is None:
            continue
        for sub in it.get("maps_to", []):
            by_sub.setdefault(sub, []).append(sc)
    rows = []
    for p in doc.get("profile", []):
        s = _mean(by_sub.get(p["id"], []))
        rows.append({**p, "score": s, "derived": s is None})
    for p in rows:
        if p["score"] is None:
            p["score"] = _mean([q["score"] for q in rows if q["category"] == p["category"] and not q["derived"]])
    for p in rows:
        p["current"] = band(100 * (p["score"] or 0), "achieved")
    return rows


def groups(doc: dict) -> list:
    """Results by family / function / clause group, in document order."""
    order, acc = [], {}
    for it in doc["items"]:
        g = it.get("group_name") or it.get("group")
        if g not in acc:
            order.append(g)
            acc[g] = {"name": g, "code": it.get("group"), "items": 0, "scores": [], "counts": {}}
        a = acc[g]
        a["items"] += 1
        a["scores"].append(item_score(doc, it))
        r = it.get("rating") or "Not rated"
        a["counts"][r] = a["counts"].get(r, 0) + 1
    out = []
    for g in order:
        a = acc[g]
        s = _mean(a["scores"])
        out.append({"name": a["name"], "code": a["code"], "items": a["items"], "counts": a["counts"],
                    "score": None if s is None else round(100 * s)})
    return out


def functions(doc: dict) -> list:
    """Headline results: CSF functions (score + tier), AI RMF functions (score + band), 42001 clause/Annex A summary."""
    if doc["kind"] == "csf":
        prof = csf_profile(doc)
        names = []
        for p in prof:
            if p["function"] not in names:
                names.append(p["function"])
        out = []
        for f in names:
            # A function's score is the mean of its categories' scores (each category = mean of its subcategories),
            # so a category with many subcategories doesn't outweigh the rest. This is the published report's method.
            cats = []
            for p in prof:
                if p["function"] == f and p["category"] not in cats:
                    cats.append(p["category"])
            s = _mean([_mean([p["score"] for p in prof if p["category"] == c]) for c in cats])
            pct = round(100 * (s or 0))
            out.append({"name": f, "score": pct, "current": band(pct, "tier"),
                        "target": doc["stages"]["future"].get("target_tier", "Tier 3 Repeatable")})
        return out
    if doc["kind"] == "pci":
        out = []
        for g in groups(doc):
            nip = g["counts"].get("Not in Place", 0)
            out.append({"name": g["name"].split(":")[0], "score": g["score"] or 0,
                        "current": "In place" if not nip else f"{nip} not in place", "target": "In place"})
        return out
    if doc["kind"] in ("airmf", "euaia"):
        out = []
        for g in groups(doc):
            out.append({"name": g["name"], "score": g["score"], "current": band(g["score"] or 0, "achieved"),
                        "target": "Achieved"})
        return out
    if not is_iso(doc):
        return []
    clauses = [it for it in doc["items"] if it.get("section") == "clauses"]
    annex = [it for it in doc["items"] if it.get("section") == "annex_a"]
    nc = [f for f in doc["findings"] if f.get("kind") == "nc"]
    return [{"name": "Clauses 4-10", "score": round(100 * (_mean([item_score(doc, i) for i in clauses]) or 0)),
             "current": f"{sum(1 for f in nc if f.get('grade') == 'Major')} major, "
                        f"{sum(1 for f in nc if f.get('grade') == 'Minor')} minor NC",
             "target": "No open major NC"},
            {"name": "Annex A (SoA)", "score": round(100 * (_mean([item_score(doc, i) for i in annex]) or 0)),
             "current": f"{sum(1 for i in annex if i.get('rating') == 'Implemented')} of {sum(1 for i in annex if i.get('applicable', True))} implemented",
             "target": "All applicable implemented"}]


def open_items(doc: dict) -> dict:
    """What still needs a human decision: drafts awaiting approval, evidence outstanding, responses and decisions pending."""
    drafts = sum(1 for it in doc["items"] if (it.get("approval") or {}).get("status") == "pending")
    drafts += sum(1 for f in doc["findings"] if (f.get("approval") or {}).get("status") == "pending")
    pbc = sum(1 for r in doc["stages"].get("pbc", {}).get("requests", []) if r.get("status") != "accepted")
    responses = sum(1 for f in doc["findings"] if not (f.get("response") or {}).get("text"))
    decisions = sum(1 for f in doc["findings"] if not (f.get("decision") or {}).get("approved_by_management"))
    unrated = sum(1 for it in doc["items"] if it.get("applicable", True) and not it.get("rating"))
    return {"drafts": drafts, "evidence_outstanding": pbc, "responses_pending": responses,
            "decisions_pending": decisions, "unrated": unrated}


def progress(doc: dict) -> dict:
    """Per-stage status and overall % complete (each of the ten stages counts equally)."""
    st = doc["stages"]
    per = []
    for sid, name, _ in STAGES:
        s = st.get(sid, {}).get("status", "not_started")
        per.append({"id": sid, "name": name, "status": s})
    # The audit is the first nine stages; remediation runs on after the report, so it doesn't hold the audit open.
    audit = per[:-1]
    done = sum(1 for p in audit if p["status"] == "complete") + 0.5 * sum(1 for p in audit if p["status"] == "in_progress")
    current = next((p for p in audit if p["status"] != "complete"), None)
    return {"stages": per, "pct": round(100 * done / len(audit)), "current": current["id"] if current else None,
            "complete": current is None}


def findings_summary(doc: dict) -> dict:
    out = {}
    for f in doc["findings"]:
        k = f.get("grade") if is_iso(doc) or doc["kind"] == "pci" else f.get("risk")
        out[k] = out.get(k, 0) + 1
    return out


def roadmap(doc: dict) -> list:
    """Findings sequenced by due date and risk (the 30 / 60 / 90 / 180-day buckets of the published reports)."""
    rank = {"High": 0, "Major": 0, "Action plan": 1, "Moderate": 1, "Minor": 1, "Low": 2, "OFI": 3}
    buckets = {}
    for f in doc["findings"]:
        d = (f.get("decision") or {}).get("due_days", 90)
        buckets.setdefault(d, []).append(f)
    out = []
    for d in sorted(buckets):
        fs = sorted(buckets[d], key=lambda f: (rank.get(f.get("grade") or f.get("risk"), 9), f["ref"]))
        out.append({"within_days": d, "items": [{"ref": f["ref"], "risk": f.get("grade") or f.get("risk"),
                                                 "title": f.get("title"), "action": f.get("recommendation"),
                                                 "decision": (f.get("decision") or {}).get("type")} for f in fs]})
    return out


def summary(doc: dict) -> dict:
    """Everything the engagement dashboard shows, in one call."""
    return {"id": doc["id"], "framework": doc["framework"], "short": doc["short"], "kind": doc["kind"],
            "items": len(doc["items"]), "item_label": doc["item_label"], "counts": counts(doc),
            "overall": overall(doc), "functions": functions(doc), "findings": findings_summary(doc),
            "open": open_items(doc), "progress": progress(doc)}


def ai_use(doc: dict) -> dict:
    """The AI-use disclosure: how much of this audit Athena drafted and what the assessor did with each draft.
    An item's "ai" record holds Athena's draft and the outcome: accepted as is, edited, or rejected."""
    drafted, outcome, disagreements = 0, {"accepted": 0, "edited": 0, "rejected": 0, "pending": 0}, []
    rated_same = rated = 0
    for kind, rows in (("item", doc["items"]), ("finding", doc["findings"])):
        for r in rows:
            ai = r.get("ai")
            if not ai or not ai.get("draft"):
                continue
            drafted += 1
            o = ai.get("outcome") or "pending"
            outcome[o] = outcome.get(o, 0) + 1
            if kind == "item" and o != "pending":
                rated += 1
                same = ai["draft"].get("rating") == r.get("rating")
                rated_same += same
                if o != "accepted" or not same:
                    disagreements.append({"id": r["id"], "title": r.get("title", ""), "athena": ai["draft"],
                                          "final": {"rating": r.get("rating"), "narrative": r.get("narrative")},
                                          "outcome": o, "type": ai.get("type") or ("rating" if not same else "wording"),
                                          "basis": ai.get("basis", "")})
    cal_rows = [r for g in (doc.get("calibration") or {}).values() for r in g.get("rows", [])]
    calibration = {"n": len(cal_rows), "agreement": round(100 * sum(r["agree"] for r in cal_rows) / len(cal_rows)) if cal_rows else None,
                   "groups": {k: {"agreement": v.get("agreement"), "n": len(v.get("rows", [])), "at": v.get("at")}
                              for k, v in (doc.get("calibration") or {}).items()},
                   "disagreements": [r for r in cal_rows if not r["agree"]]}
    return {"drafted": drafted, **outcome, "agreement": round(100 * rated_same / rated) if rated else None,
            "disagreements": disagreements, "calibration": calibration}


def stage_blockers(doc: dict, sid: str) -> list:
    """Why a stage can't be marked complete yet (empty list = it can). The approval gate, in code."""
    o = open_items(doc)
    st = doc["stages"]
    order = STAGE_IDS
    out = []
    i = order.index(sid)
    if sid not in ("plan", "remediation"):
        earlier = [s for s in order[:i] if st.get(s, {}).get("status") != "complete"]
        if earlier:
            out.append("finish " + ", ".join(earlier) + " first")
    if sid == "plan" and not (st.get("plan", {}).get("objectives") and st.get("plan", {}).get("scope")):
        out.append("the plan needs objectives and a scope")
    if sid == "pbc" and o["evidence_outstanding"]:
        out.append(f"{o['evidence_outstanding']} evidence requests aren't accepted yet")
    if sid in ("fieldwork", "findings"):
        if o["unrated"]:
            out.append(f"{o['unrated']} {doc['item_label']}s aren't rated")
        if o["drafts"]:
            out.append(f"{o['drafts']} Athena drafts are waiting for your decision")
    if sid == "validation" and o["responses_pending"]:
        out.append(f"{o['responses_pending']} findings have no management response")
    if sid == "future" and o["decisions_pending"]:
        out.append(f"{o['decisions_pending']} risk decisions aren't signed off by management")
    if sid == "report" and o["drafts"]:
        out.append("open Athena drafts")
    return out
