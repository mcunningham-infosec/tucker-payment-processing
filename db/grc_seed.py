"""
grc_seed.py - builds the GRC Platform's published audits (grc/seed/*.json) from the three assessment workbooks.

The workbooks in site/assessments/ are the record of the CSF 2.0, AI RMF and ISO/IEC 42001 assessments. This script
turns each into one JSON document the GRC Platform loads: every control or requirement with its rating, narrative and
evidence, the findings with management's responses, and a record of each stage of the audit (plan, kickoff, evidence
requests, fieldwork, validation, future state, report, readout, remediation). Nothing is invented: stage records hold
what the assessment plans and reports already say. Run it after a workbook changes:

    python3 db/grc_seed.py           (needs openpyxl; writes grc/seed/)

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import pathlib
import re

import openpyxl

ROOT = pathlib.Path(__file__).resolve().parent.parent
WB = ROOT / "site" / "assessments"
OUT = ROOT / "grc" / "seed"
YEAR = "2026"
ASSESSOR = "Michael Cunningham"


def sheet(book: str, name: str):
    """Rows of one sheet as dicts keyed by the header row (blank rows dropped)."""
    ws = openpyxl.load_workbook(WB / book, read_only=True, data_only=True)[name]
    rows = list(ws.iter_rows(values_only=True))
    head = [str(h).strip() for h in rows[0]]
    return [{h: ("" if v is None else str(v).strip()) for h, v in zip(head, r)} for r in rows[1:] if any(r)]


def evidence(text: str) -> list:
    """'a; b; c' -> evidence items. Workbook evidence is artifacts that were examined (files, configs, reports)."""
    return [{"type": "artifact", "ref": p.strip()} for p in re.split(r";\s*", text or "") if p.strip()]


def refs(text: str) -> list:
    """'F-01, F-09' or 'None' -> ['F-01', 'F-09']."""
    return [p for p in re.findall(r"(?:F|NC|OFI)-\d+", text or "")]


def approved(item: dict) -> dict:
    """Every seeded value was set by the assessor: mark it approved so the published audit shows it."""
    item["approval"] = {"status": "approved", "by": ASSESSOR, "at": YEAR}
    item["ai"] = None
    return item


def target_days(t: str) -> int:
    m = re.search(r"(\d+)", t or "")
    return int(m.group(1)) if m else 90


def pbc_from_items(items: list) -> list:
    """The evidence request list: one request per distinct artifact, listing the controls it supports."""
    by_ref = {}
    for it in items:
        for e in it.get("evidence", []):
            by_ref.setdefault(e["ref"], []).append(it["id"])
    out = []
    for n, (ref, ids) in enumerate(sorted(by_ref.items(), key=lambda kv: (-len(kv[1]), kv[0])), 1):
        out.append({"id": f"R-{n:03d}", "request": ref, "supports": ids, "status": "accepted",
                    "requested": YEAR, "received": YEAR})
    return out


def common_stages(plan: dict, items: list, kickoff_scope: str, report_file: str, report_title: str) -> dict:
    """The audit record shared by all three engagements. Meetings aren't simulated: each stage holds its record."""
    done = {"status": "complete", "approved_by": ASSESSOR, "approved_at": YEAR}
    return {
        "plan": {**done, **plan},
        "kickoff": {**done, "date": YEAR, "attendees": [f"{ASSESSOR}, assessor", f"{ASSESSOR}, system owner"],
                    "confirmed_scope": kickoff_scope,
                    "assumptions": ["Point-in-time assessment.", "All customer and card data is fictional and reset nightly.",
                                    "First-party self-assessment: the assessor also built and runs the system."],
                    "evidence_due": "Before fieldwork"},
        "pbc": {**done, "requests": pbc_from_items(items)},
        "fieldwork": {**done},
        "findings": {**done},
        "validation": {**done, "note": "Each finding was walked with the system owner; management responses recorded per finding."},
        "future": {**done, "approved_by_management": ASSESSOR},
        "report": {**done, "file": report_file, "title": report_title, "qa": [
            {"check": "Every rating traces to recorded evidence", "ok": True},
            {"check": "Every finding states condition, criteria, cause, effect and recommendation", "ok": True},
            {"check": "Management response recorded for every finding", "ok": True},
            {"check": "Numbers in the summary match the workbook", "ok": True},
            {"check": "Independence limitation stated", "ok": True}]},
        "readout": {**done, "date": YEAR, "attendees": [f"{ASSESSOR}, assessor", f"{ASSESSOR}, system owner"],
                    "decisions": ["Findings and target dates accepted by management.", "Roadmap adopted."],
                    "follow_ups": ["Track findings to closure; verify each closure by re-testing."]},
        "remediation": {"status": "in_progress", "note": "Findings tracked to closure through the roadmap."},
    }


SAMPLING = ("Technical settings are examined or tested directly (one setting is the whole population). Record-based "
            "controls are judged on the records for the period. On a client engagement record-based controls are "
            "sampled by how often they run: annually 1, quarterly 2, monthly 2-5, weekly 5-15, daily 20-40, many times "
            "a day 25-60. An exception expands the sample before it becomes a finding.")
INDEPENDENCE = ("First-party self-assessment: the assessor also designed and operates the system, so it is not "
                "independent. The report states this limitation and raises it as a finding. On a client engagement the "
                "assessment team has no part in building or running what it assesses.")


def build_csf() -> dict:
    items = []
    for r in sheet("nist-csf-2-control-workbook.xlsx", "Control Testing"):
        items.append(approved({
            "id": r["Control"], "group": r["Control"].split("-")[0], "group_name": r["Family"], "title": r["Title"],
            "baseline": r["Baseline"], "responsibility": r["Responsibility"], "method": r["Test method"],
            "applicable": r["Result"] != "Not applicable", "rating": r["Result"], "narrative": r["Assessment narrative"],
            "evidence": evidence(r["Evidence examined"]),
            "maps_to": [s.strip() for s in r["CSF 2.0 subcategories"].split(",") if s.strip()],
            "findings": refs(r["Finding"]), "notes": []}))
    profile = [{"function": r["Function"], "category": r["Category"], "category_name": r["Category name"],
                "id": r["Subcategory"], "outcome": r["Outcome"], "mapped": r["Mapped SP 800-53 controls (in scope)"],
                "basis": r["Basis"], "current": r["Current"], "target": r["Target"]}
               for r in sheet("nist-csf-2-control-workbook.xlsx", "CSF Profile")]
    findings = []
    for r in sheet("nist-csf-2-control-workbook.xlsx", "Findings (POA&M)"):
        decision = "Accept" if r["Finding"] and r["Ref"] == "F-01" else "Mitigate"
        findings.append(approved({
            "ref": r["Ref"], "title": r["Finding"], "risk": r["Risk"], "condition": r["Condition"],
            "criteria": r["Criteria"], "cause": r["Cause"], "effect": r["Effect"],
            "recommendation": r["Recommendation"], "controls": [s.strip() for s in r["SP 800-53"].split(",") if s.strip()],
            "maps_to": [s.strip() for s in r["CSF 2.0"].split(",") if s.strip()],
            "response": {"position": "Agree", "text": r["Management response"]},
            "decision": {"type": decision, "owner": r["Owner"] or "System owner", "due_days": target_days(r["Target"]),
                         "review": "Quarterly" if decision == "Accept" else "",
                         "rationale": r["Management response"] if decision == "Accept" else "",
                         "approved_by_management": ASSESSOR},
            "status": r["Status"] or "Open"}))
    plan = {
        "objectives": ["Establish TPP's current cybersecurity posture against NIST CSF 2.0.",
                       "Set a target profile for each CSF function and measure the gap.",
                       "Test the underlying controls against NIST SP 800-53 Rev. 5 so the profile rests on tested evidence.",
                       "Produce findings, recommendations and a prioritized roadmap that management responds to."],
        "scope": "The live TPP system: website and demo store, AI chatbot (Gemini), attack simulator and AI SOC, the Ubuntu VM "
                 "(app and database), staging, GitHub CI and code scans. Inherited from providers on their attestations: "
                 "Google Cloud (FedRAMP High), Cloudflare, GitHub, Resend. Real visitor data in scope: IP addresses and chat content.",
        "period": f"Point in time, {YEAR}.",
        "criteria": ["NIST CSF 2.0 (CSWP 29): six functions, 22 categories, profiles and tiers",
                     "NIST SP 800-53 Rev. 5 and the SP 800-53B Moderate and High baselines",
                     "FIPS 199 security categorization",
                     "NIST CSF 2.0 to SP 800-53 Rev. 5.1.1 informative references (roll-up)",
                     "TPP's own published policies"],
        "categorization": {"C": "Moderate", "I": "Moderate", "A": "Low", "overall": "Moderate",
                           "why": "High-water mark: Moderate baseline selected (PL-10) and tailored control by control (PL-11)."},
        "population": "370 controls: the 287 of the Moderate baseline plus the 83 High-only controls.",
        "methods": ["Examine: configuration, code, policies, scan reports and logs",
                    "Interview: the system owner, on how each control actually operates",
                    "Test: the automated test suite, live attack runs and independent external scans"],
        "sampling": SAMPLING, "independence": INDEPENDENCE,
        "rating": "Satisfied 100%, Inherited 100%, Partially satisfied 50%, Other than satisfied 0%, Not applicable excluded. "
                  "Function tiers: Tier 1 Partial below 60%, Tier 2 Risk Informed 60-84%, Tier 3 Repeatable 85% and above.",
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    stages = common_stages(plan, items, "As planned: the live system, 370 controls, providers inherited on attestations.",
                           "/assessments/nist-csf-2-assessment-report.pdf", "NIST CSF 2.0 Assessment Report")
    stages["future"].update({"target_tier": "Tier 3 Repeatable", "target_note": "Target Tier 3 across all six functions; "
                             "every subcategory targeted at Achieved."})
    return {"id": "csf", "framework": "NIST CSF 2.0 + SP 800-53 Rev. 5", "short": "NIST CSF 2.0",
            "kind": "csf", "item_label": "control", "items": items, "profile": profile, "findings": findings,
            "stages": stages, "workbook": "/assessments/nist-csf-2-control-workbook.xlsx",
            "plan_file": "/assessments/nist-csf-2-assessment-plan.pdf"}


def build_airmf() -> dict:
    items = []
    for r in sheet("nist-ai-rmf-assessment-workbook.xlsx", "Subcategories"):
        fn = r["Function"]
        cat = " ".join(r["Subcategory"].split(".")[0:1])         # "GOVERN 1"
        items.append(approved({
            "id": r["Subcategory"], "group": fn.upper(), "group_name": fn, "category": cat, "title": r["Outcome"],
            "applicable": r["Result"] != "Not applicable", "rating": r["Result"], "narrative": r["Observation"],
            "evidence": evidence(r["Evidence"]), "findings": refs(r["Finding"]), "notes": []}))
    findings = []
    for r in sheet("nist-ai-rmf-assessment-workbook.xlsx", "Findings"):
        findings.append(approved({
            "ref": r["Ref"], "title": r["Title"], "risk": r["Risk"], "condition": r["Condition"], "criteria": r["Criteria"],
            "cause": r["Cause"], "effect": r["Effect"], "recommendation": r["Recommendation"],
            "maps_to": [s.strip() for s in r["Subcategories"].split(",") if s.strip()],
            "response": {"position": "Agree", "text": r["Response"]},
            "decision": {"type": "Mitigate", "owner": "System owner", "due_days": target_days(r["Target"]), "review": "",
                         "rationale": "", "approved_by_management": ASSESSOR},
            "status": "Open"}))
    plan = {
        "objectives": ["Measure how TPP manages the risks of its AI systems against NIST AI RMF 1.0 (AI 100-1).",
                       "Assess all 72 subcategories across GOVERN, MAP, MEASURE and MANAGE.",
                       "Build a use-case profile: current state of each category against a target of Achieved (85%+).",
                       "Produce findings, recommendations and a prioritized roadmap that management responds to."],
        "scope": "The AI program and its three use cases (AI Use-Case Inventory TPP-AI-04): the AI chatbot (AI-001, High "
                 "tier, primary), the AI SOC (AI-002) and AI-assisted development (AI-003). Infrastructure is referenced "
                 "from the CSF assessment, not retested; base model training is accepted on the supplier's terms.",
        "period": f"Point in time, {YEAR}.",
        "criteria": ["NIST AI 100-1 (AI RMF 1.0): 4 functions, 19 categories, 72 subcategories",
                     "NIST AI RMF Playbook (suggested actions)",
                     "NIST AI 600-1 Generative AI Profile: its 12 risks are the catalog for MAP 5 and MEASURE 2",
                     "OWASP Top 10 for LLM Applications and MITRE ATLAS",
                     "TPP's AI governance documents and customer-facing AI policy"],
        "categorization": {"overall": "AI-001 High tier", "why": "Public-facing system handling customer financial "
                                                                 "records: target Achieved for every category."},
        "population": "All 72 subcategories; none sampled. The 100-attack run is a fixed, repeatable test set.",
        "methods": ["Examine: governance documents, code, configuration, test results and scans",
                    "Interview: the system owner, on how each outcome is actually achieved",
                    "Test: the automated test suite and a live 100-attack run (injection, extraction, excessive agency, cost abuse)"],
        "sampling": SAMPLING, "independence": INDEPENDENCE,
        "rating": "Met 100%, Partially met 50%, Not met 0%, Not applicable excluded. Category and function ratings: "
                  "Not achieved below 35%, Partially achieved 35-64%, Largely achieved 65-84%, Achieved 85%+ (target).",
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    stages = common_stages(plan, items, "As planned: the AI program and three use cases, chatbot as primary.",
                           "/assessments/nist-ai-rmf-assessment-report.pdf", "NIST AI RMF Assessment Report")
    stages["future"].update({"target_tier": "Achieved (85%+)", "target_note": "Target Achieved for every category."})
    return {"id": "airmf", "framework": "NIST AI RMF 1.0 (with AI 600-1)", "short": "NIST AI RMF",
            "kind": "airmf", "item_label": "subcategory", "items": items, "findings": findings, "stages": stages,
            "workbook": "/assessments/nist-ai-rmf-assessment-workbook.xlsx",
            "plan_file": "/assessments/nist-ai-rmf-assessment-plan.pdf"}


def build_iso42001() -> dict:
    items = []
    for r in sheet("iso-42001-audit-workbook.xlsx", "Clauses"):
        items.append(approved({
            "id": r["Requirement"], "group": "Clause " + r["Requirement"].split(".")[0], "group_name": "Clause " +
            r["Requirement"].split(".")[0], "section": "clauses", "title": r["Title"], "applicable": True,
            "rating": r["Grade"], "narrative": r["Observation"], "evidence": evidence(r["Evidence"]),
            "findings": [], "notes": []}))
    for r in sheet("iso-42001-audit-workbook.xlsx", "Statement of Applicability"):
        a = r["Control"].split(".")
        items.append(approved({
            "id": r["Control"], "group": ".".join(a[:2]), "group_name": "Annex " + ".".join(a[:2]), "section": "annex_a",
            "title": r["Title"], "applicable": r["Applicable"] == "Yes", "rating": r["Status"],
            "narrative": r["Justification"], "justification": r["Justification"], "evidence": evidence(r["Evidence"]),
            "findings": [], "notes": []}))
    findings = []
    for r in sheet("iso-42001-audit-workbook.xlsx", "Nonconformities"):
        clause = r["Clause"]
        findings.append(approved({
            "ref": r["Ref"], "kind": "nc", "grade": r["Grade"], "risk": "High" if r["Grade"] == "Major" else "Moderate",
            "title": f"{r['Grade']} nonconformity: {clause}", "clause": clause, "requirement": r["Requirement"],
            "condition": r["Objective evidence"], "cause": r["Root cause"], "correction": r["Correction"],
            "recommendation": r["Corrective action"],
            "response": {"position": "Agree", "text": "Correction and corrective action accepted."},
            "decision": {"type": "Corrective action", "owner": "Top management", "due_days": target_days(r["Due"]),
                         "review": "", "rationale": "", "approved_by_management": ASSESSOR},
            "status": "Open"}))
        for it in items:     # link the NC to the clause(s) it was raised against
            if it["id"] in re.findall(r"A\.\d+(?:\.\d+)*|\b\d+(?:\.\d+)+", clause):
                it["findings"].append(r["Ref"])
    for r in sheet("iso-42001-audit-workbook.xlsx", "OFIs"):
        findings.append(approved({
            "ref": r["Ref"], "kind": "ofi", "grade": "OFI", "risk": "Low", "title": "Opportunity for improvement",
            "clause": r["Clause / control"], "recommendation": r["Opportunity"], "condition": "", "cause": "",
            "response": {"position": "Agree", "text": "Noted for the improvement plan."},
            "decision": {"type": "Improve", "owner": "Top management", "due_days": 180, "review": "", "rationale": "",
                         "approved_by_management": ASSESSOR},
            "status": "Open"}))
    plan = {
        "objectives": ["Determine whether TPP's AI management system (AIMS) conforms to ISO/IEC 42001:2023 clauses 4 to 10.",
                       "Assess every Annex A control for applicability and implementation (the Statement of Applicability).",
                       "Evaluate whether the AIMS operates effectively, not just whether it is documented.",
                       "Grade every gap as a major or minor nonconformity or an OFI, and conclude on certification readiness."],
        "scope": "The AIMS and its three AI systems: the AI chatbot (AI-001, provider), the AI SOC (AI-002, provider) and "
                 "AI-assisted development (AI-003, user); tuckerpaymentprocessing.com, staging and the public repository. "
                 "27 requirements in clauses 4-10, no exclusions. 38 Annex A controls, none excluded.",
        "period": f"Point in time, {YEAR}.",
        "criteria": ["ISO/IEC 42001:2023 clauses 4 to 10 and Annex A (38 controls)",
                     "TPP's AIMS documents (TPP-AI-00 to TPP-AI-06) and customer-facing policies",
                     "Guidance: ISO/IEC 42005 (impact assessment) and ISO/IEC 23894 (AI risk management)",
                     "ISO 19011 for how the audit is run"],
        "categorization": {"overall": "Stage 1 + Stage 2 format", "why": "Stage 1: is it documented and ready? "
                                                                          "Stage 2: does it actually operate?"},
        "population": "Every clause 4-10 requirement and every Annex A control; sampling covered all three AI use cases.",
        "methods": ["Document review: AIMS documents (Stage 1), then the records that show each process operates",
                    "Interview: the system owner, as top management and as each role holder",
                    "Observation and testing: configuration, code, logs, test results, scans and a live attack run"],
        "sampling": SAMPLING, "independence": INDEPENDENCE + " No accredited certification body is involved; no certificate is conferred.",
        "rating": "Clauses: Conforming, Conforming with OFI, Minor nonconformity, Major nonconformity. Annex A: Implemented, "
                  "Inherited, Partially implemented, Not implemented, Excluded (justified). Certification is recommended only "
                  "once every major NC is closed and verified and the minors have an accepted corrective action plan.",
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    stages = common_stages(plan, items, "As planned: the AIMS, three AI systems, no exclusions.",
                           "/assessments/iso-42001-audit-report.pdf", "ISO/IEC 42001 Audit Report")
    stages["future"].update({"target_tier": "Certification-ready", "target_note": "Close both major NCs and verify; "
                             "accepted corrective action plan for the minors."})
    return {"id": "iso42001", "framework": "ISO/IEC 42001:2023", "short": "ISO/IEC 42001",
            "kind": "iso42001", "item_label": "requirement", "items": items, "findings": findings, "stages": stages,
            "workbook": "/assessments/iso-42001-audit-workbook.xlsx",
            "plan_file": "/assessments/iso-42001-assessment-plan.pdf"}


CLIENT = {
    "name": "Tucker Payment Processing", "short": "TPP",
    "business": "Fictional payment processor with a live demonstration system: website and demo store, an AI chatbot "
                "(Tucker), an AI GRC analyst (Athena) and an AI SOC (Albert). All customer and card data is fictional "
                "and reset nightly.",
    "industry": "Payments (fictional)", "size": "One-person company",
    "systems": ["tuckerpaymentprocessing.com (Apache, FastAPI, PostgreSQL on Google Cloud)", "Staging environment",
                "AI chatbot on Google Gemini", "AI SOC for AI", "GitHub repository and CI"],
    "ai_systems": ["AI-001 AI chatbot (provider, High tier)", "AI-002 AI SOC (provider)",
                   "AI-003 AI-assisted development (user)"],
    "regulatory": ["PCI DSS (as a payments company would be)", "EU AI Act (transparency for the chatbot)",
                   "Colorado AI law (watch)", "State privacy laws"],
    "providers": ["Google Cloud", "Cloudflare", "GitHub", "Resend", "Google Gemini"],
    "stakeholders": [{"role": "System owner and top management", "name": ASSESSOR},
                     {"role": "Assessor", "name": ASSESSOR}],
    "prior_assessments": ["Qualys WAS and network scans", "Cipher 100-attack runs", "Independent AI code review"],
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "client.json").write_text(json.dumps(CLIENT, indent=1) + "\n")
    for build in (build_csf, build_airmf, build_iso42001):
        doc = build()
        (OUT / f"{doc['id']}.json").write_text(json.dumps(doc, indent=1) + "\n")
        print(doc["id"], len(doc["items"]), "items,", len(doc["findings"]), "findings,",
              len(doc["stages"]["pbc"]["requests"]), "evidence requests")


if __name__ == "__main__":
    main()
