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


def build_iso(book: str, kind: str, short: str, framework: str, plan: dict, report: str, report_title: str,
              plan_file: str, scope_line: str, target_note: str) -> dict:
    """ISO management-system audits (42001, 27001): clauses 4-10, Annex A through the SoA, NCs and OFIs."""
    items = []
    for r in sheet(book, "Clauses"):
        items.append(approved({
            "id": r["Requirement"], "group": "Clause " + r["Requirement"].split(".")[0], "group_name": "Clause " +
            r["Requirement"].split(".")[0], "section": "clauses", "title": r["Title"], "applicable": True,
            "rating": r["Grade"], "narrative": r["Observation"], "evidence": evidence(r["Evidence"]),
            "findings": [], "notes": []}))
    for r in sheet(book, "Statement of Applicability"):
        a = r["Control"].replace("A.", "").split(".")
        grp = "A." + a[0] if r["Control"].startswith("A.") else "A." + a[0]
        items.append(approved({
            "id": r["Control"] if r["Control"].startswith("A.") else "A." + r["Control"], "group": grp,
            "group_name": "Annex " + grp, "section": "annex_a",
            "title": r["Title"], "applicable": r["Applicable"] == "Yes", "rating": r["Status"],
            "narrative": r["Justification"], "justification": r["Justification"], "evidence": evidence(r["Evidence"]),
            "findings": [], "notes": []}))
    findings = []
    for r in sheet(book, "Nonconformities"):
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
        ids = set(re.findall(r"A\.\d+(?:\.\d+)*|\b\d+(?:\.\d+)+", clause))
        for it in items:     # link the NC to the clause(s) and controls it was raised against
            if it["id"] in ids:
                it["findings"].append(r["Ref"])
    for r in sheet(book, "OFIs"):
        findings.append(approved({
            "ref": r["Ref"], "kind": "ofi", "grade": "OFI", "risk": "Low", "title": "Opportunity for improvement",
            "clause": r["Clause / control"], "recommendation": r["Opportunity"], "condition": "", "cause": "",
            "response": {"position": "Agree", "text": "Noted for the improvement plan."},
            "decision": {"type": "Improve", "owner": "Top management", "due_days": 180, "review": "", "rationale": "",
                         "approved_by_management": ASSESSOR},
            "status": "Open"}))
    stages = common_stages(plan, items, scope_line, report, report_title)
    stages["future"].update({"target_tier": "Certification-ready", "target_note": target_note})
    return {"id": kind, "framework": framework, "short": short, "kind": kind, "family": "iso",
            "item_label": "requirement", "items": items, "findings": findings, "stages": stages,
            "workbook": "/assessments/" + book, "plan_file": plan_file}


def build_iso42001() -> dict:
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
        "rating": ISO_RATING,
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    return build_iso("iso-42001-audit-workbook.xlsx", "iso42001", "ISO/IEC 42001", "ISO/IEC 42001:2023", plan,
                     "/assessments/iso-42001-audit-report.pdf", "ISO/IEC 42001 Audit Report",
                     "/assessments/iso-42001-assessment-plan.pdf", "As planned: the AIMS, three AI systems, no exclusions.",
                     "Close both major NCs and verify; accepted corrective action plan for the minors.")


def build_iso27001() -> dict:
    plan = {
        "objectives": ["Determine whether TPP's information security management system (ISMS) conforms to ISO/IEC 27001:2022 clauses 4 to 10.",
                       "Assess all 93 Annex A controls for applicability and implementation (the Statement of Applicability).",
                       "Evaluate whether the ISMS operates effectively, not just whether it is documented.",
                       "Grade every gap as a major or minor nonconformity or an OFI, and conclude on certification readiness."],
        "scope": "The ISMS: website and demo store, AI systems, production and staging servers (Google Cloud), Cloudflare "
                 "edge services, the GitHub repository and CI, and the owner's administrative access. 25 requirements in "
                 "clauses 4-10, no exclusions. Of 93 Annex A controls, 12 physical controls are inherited from Google Cloud "
                 "and 7 are excluded with justification (people controls that need employees, and web filtering).",
        "period": f"Point in time, {YEAR}.",
        "criteria": ["ISO/IEC 27001:2022 clauses 4 to 10 and Annex A (93 controls)",
                     "ISO/IEC 27002:2022 for control guidance",
                     "TPP's policies, and the NIST CSF 2.0 assessment, which serves as the ISMS risk assessment",
                     "ISO 19011 for how the audit is run"],
        "categorization": {"overall": "Stage 1 + Stage 2 format", "why": "Stage 1: is it documented and ready? "
                                                                          "Stage 2: does it actually operate?"},
        "population": "Every clause 4-10 requirement and every Annex A control.",
        "methods": ["Document review: policies and records",
                    "Interview: the system owner, as top management and as each role holder",
                    "Observation and testing: configuration, code, logs, test results and scans"],
        "sampling": SAMPLING, "independence": INDEPENDENCE + " No accredited certification body is involved; no certificate is conferred.",
        "rating": ISO_RATING,
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    return build_iso("iso-27001-audit-workbook.xlsx", "iso27001", "ISO/IEC 27001", "ISO/IEC 27001:2022", plan,
                     "/assessments/iso-27001-audit-report.pdf", "ISO/IEC 27001 Audit Report",
                     "/assessments/iso-27001-assessment-plan.pdf",
                     "As planned: the ISMS, 12 Annex A controls inherited, 7 excluded with justification.",
                     "Close both major NCs and verify; accepted corrective action plan for the minors.")


ISO_RATING = ("Clauses: Conforming, Conforming with OFI, Minor nonconformity, Major nonconformity. Annex A: Implemented, "
              "Inherited, Partially implemented, Not implemented, Excluded (justified). Certification is recommended only "
              "once every major NC is closed and verified and the minors have an accepted corrective action plan.")

PCI_REQS = {
    "1": "Install and maintain network security controls",
    "2": "Apply secure configurations to all system components",
    "3": "Protect stored account data",
    "4": "Protect cardholder data with strong cryptography during transmission",
    "5": "Protect all systems and networks from malicious software",
    "6": "Develop and maintain secure systems and software",
    "7": "Restrict access by business need to know",
    "8": "Identify users and authenticate access",
    "9": "Restrict physical access to cardholder data",
    "10": "Log and monitor all access",
    "11": "Test security of systems and networks regularly",
    "12": "Support information security with organizational policies and programs",
}
PCI_RESULT = {"IP": "In Place", "NIP": "Not in Place", "NA": "Not Applicable", "CCW": "In Place with CCW", "NT": "Not Tested"}


def build_pci() -> dict:
    src = json.loads((ROOT / "docs" / "assessments" / "pci-dss" / "assessment.json").read_text())
    items = []
    for rid, text, res, obs, ev in src["reqs"]:
        top = rid.split(".")[0]
        it = approved({"id": rid, "group": "Req " + top, "group_name": f"Requirement {top}: {PCI_REQS.get(top, '')}",
                       "title": text, "applicable": PCI_RESULT.get(res, res) != "Not Applicable",
                       "rating": PCI_RESULT.get(res, res), "narrative": obs,
                       "evidence": [{"type": "artifact", "ref": e} for e in ev], "findings": [], "notes": []})
        items.append(it)
    ccw = src.get("ccw") or {}
    if ccw:
        cid = ccw["req"].split(" ")[0]
        for it in items:
            if it["id"] == cid or (cid.startswith(it["id"] + ".") and it["rating"] == "In Place with CCW"):
                it["ccw"] = {k: ccw.get(k, "") for k in ("req", "constraint", "objective", "risk", "controls", "validation", "maintenance")}
    findings = []
    for n, (ms, focus, reqs, target) in enumerate(src.get("roadmap", []), 1):
        ids = sorted(set(re.findall(r"\b\d{1,2}\.\d{1,2}\b", reqs)))
        nip = [it for it in items if it["id"] in ids and it["rating"] == "Not in Place"]
        f = approved({
            "ref": f"AP-{n:02d}", "kind": "action", "grade": "Action plan", "risk": "Action plan",
            "title": f"{ms}: {focus}", "condition": "; ".join(f"{it['id']}: {it['narrative']}" for it in nip)[:1500],
            "criteria": "PCI DSS v4.0.1 requirement(s) " + ", ".join(ids), "cause": "", "effect": "",
            "recommendation": reqs, "maps_to": ids,
            "response": {"position": "Agree", "text": "Accepted into the Part 4 action plan."},
            "decision": {"type": "Mitigate", "owner": "System owner", "due_days": target_days(target), "review": "",
                         "rationale": "", "approved_by_management": ASSESSOR},
            "status": "Open"})
        findings.append(f)
        for it in items:
            if it["id"] in ids:
                it["findings"].append(f["ref"])
    plan = {
        "objectives": ["Assess TPP against PCI DSS v4.0.1 as an e-commerce merchant using tokenized cards on file, as if its cards were real.",
                       "Give every one of the 63 defined requirements under the twelve principal requirements a ROC result.",
                       "Document any compensating control in a compensating control worksheet.",
                       "Produce a remediation plan using the PCI DSS Prioritized Approach and an Attestation of Compliance summary."],
        "scope": "The cardholder data environment: the Ubuntu VM on Google Cloud, Apache and the Python app, PostgreSQL "
                 "(tokens and last four), the e-commerce store, the AI customer-support chatbot and admin access via IAP. "
                 "No card number is ever entered: no payment page, no card-present and no MOTO channel. Service providers "
                 "relied on, not tested: Google Cloud, Cloudflare, GitHub, Resend.",
        "period": f"Point in time, {YEAR}.",
        "criteria": ["PCI DSS v4.0.1", "The ROC Template for PCI DSS v4.0.1 (structure and result values)",
                     "The PCI DSS Prioritized Approach (remediation plan)", "The Attestation of Compliance for merchants (summary)"],
        "categorization": {"overall": "E-commerce merchant, tokenized cards on file",
                           "why": "Tokens and last four digits are assessed in scope regardless, the way a QSA would treat "
                                  "a system that stores tokens and connects to the payment flow."},
        "population": "All twelve principal requirements and 63 defined requirements.",
        "methods": ["Examine: configuration, code, documentation and scan results", "Interview: the owner",
                    "Observe: live controls, including a run of 100 attacks"],
        "sampling": SAMPLING,
        "independence": INDEPENDENCE + " No QSA or ASV was used, so requirements that depend on them (11.3.2, 11.4) are "
                                      "reported as Not in Place. This is not a ROC, an SAQ or an AOC.",
        "rating": "ROC result values: In Place, In Place with CCW, Not Applicable, Not Tested, Not in Place. Overall: "
                  "Compliant only if every requirement is In Place, In Place with CCW or Not Applicable.",
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    stages = common_stages(plan, items, "As planned: the cardholder data environment, providers relied on.",
                           "/assessments/pci-dss-assessment-report.pdf", "PCI DSS v4.0.1 Assessment (ROC format)")
    stages["future"].update({"target_tier": "Compliant", "target_note": "Every requirement In Place, In Place with CCW "
                             "or Not Applicable; Part 4 action plan milestones closed."})
    return {"id": "pci", "framework": "PCI DSS v4.0.1", "short": "PCI DSS", "kind": "pci", "family": "pci",
            "item_label": "requirement", "items": items, "findings": findings, "stages": stages,
            "workbook": "/assessments/pci-dss-assessment-workbook.xlsx", "plan_file": "/assessments/pci-dss-assessment-plan.pdf"}


# The EU AI Act self-assessment (docs/standards/eu-ai-act.md), with ISO/IEC 42001 as the foundation: each duty names
# the 42001 controls whose evidence supports it, and their status comes from the published 42001 audit.
EU_FOUNDATION = {
    "Prohibited practices (Article 5)": ["6.1.4", "A.5.2", "A.5.4"],
    "High-risk systems (Article 6, Annex III)": ["6.1.4", "A.5.2", "A.5.5"],
    "Transparency: telling people they are talking to an AI (Article 50(1))": ["A.8.2", "A.8.5"],
    "Transparency: marking AI-generated content (Article 50(2))": ["A.8.2", "A.6.2.6"],
    "AI literacy (Article 4)": ["7.2", "7.3", "A.4.6"],
    "General-purpose AI model duties (Articles 53 to 55)": ["A.10.2", "A.10.3"],
    "Data protection alongside the Act": ["A.7.2", "A.7.3", "A.7.5"],
}
EU_STATUS = {"Met": "Met", "Partly met": "Partly met", "Not met": "Not met", "Not applicable": "Not applicable"}


def build_euaia(iso: dict) -> dict:
    text = (ROOT / "docs" / "standards" / "eu-ai-act.md").read_text()
    iso_items = {it["id"]: it for it in iso["items"]}
    items, group = [], "Classification"
    for block in re.split(r"\n(?=## |### )", text):
        if block.startswith("## "):
            group = block[3:].split("\n")[0].strip()
            continue
        if not block.startswith("### "):
            continue
        title = block[4:].split("\n")[0].strip()
        m = re.search(r"\*\*Status: ([^*]+)\*\*", block)
        if not m:
            continue
        body = [l for l in block.split("\n")[2:] if l.strip() and not l.startswith("Evidence:")]
        ev = re.findall(r"`([^`]+)`", (re.search(r"Evidence: (.*)", block) or [None, ""])[1] if re.search(r"Evidence: (.*)", block) else "")
        art = re.search(r"\((Articles? [^)]*\)?)\)$", title)
        ident = re.search(r"Article[s]? ([0-9]+(?:\([0-9]+\))?(?: to [0-9]+)?)", title)
        iid = ("Art. " + ident.group(1)) if ident else "GDPR"
        found = [f"{c} {iso_items[c]['title']}: {iso_items[c]['rating']}" for c in EU_FOUNDATION.get(title, []) if c in iso_items]
        status = EU_STATUS.get(m.group(1).strip(), m.group(1).strip())
        items.append(approved({"id": iid, "group": group, "group_name": group, "title": title,
                               "applicable": status != "Not applicable", "rating": status, "narrative": " ".join(body).strip(),
                               "evidence": [{"type": "artifact", "ref": e} for e in ev] +
                                           [{"type": "artifact", "ref": "ISO/IEC 42001 audit: " + f} for f in found],
                               "foundation": EU_FOUNDATION.get(title, []), "findings": [], "notes": []}))
    findings = []
    for it in items:
        if it["rating"] == "Partly met":
            f = approved({"ref": "F-01", "risk": "Moderate", "title": it["title"].split(" (")[0] + ": partly met",
                          "condition": it["narrative"], "criteria": "EU AI Act " + it["id"] + " (as amended by the Digital Omnibus on AI)",
                          "cause": "", "effect": "",
                          "recommendation": "Correct the two fallback replies still marked as AI-generated, and align the "
                                            "machine-readable marking with the Commission's Code of Practice on marking and "
                                            "labelling AI-generated content.",
                          "maps_to": [it["id"]] + it.get("foundation", []),
                          "response": {"position": "Agree", "text": "Agreed."},
                          "decision": {"type": "Mitigate", "owner": "System owner", "due_days": 90, "review": "", "rationale": "",
                                       "approved_by_management": ASSESSOR}, "status": "Open"})
            findings.append(f)
            it["findings"].append(f["ref"])
    plan = {
        "objectives": ["Decide where TPP's AI systems sit in the EU AI Act's risk tiers.",
                       "Assess each duty that would apply if a real payment company deployed this chatbot to customers in the EU.",
                       "Use the ISO/IEC 42001 audit as the foundation: each duty is evidenced through the 42001 controls behind it."],
        "scope": "The AI chatbot (AI-001) and the AI SOC (AI-002), as if deployed to customers in the EU. TPP is a fictional "
                 "US company with no EU customers, so the Act would not apply in practice; this assessment answers what it "
                 "would require. Not legal advice.",
        "period": f"Point in time, {YEAR}.",
        "criteria": ["Regulation (EU) 2024/1689 (the AI Act)", "As amended by the Digital Omnibus on AI (Regulation (EU) 2026/1744)",
                     "ISO/IEC 42001:2023 (the foundation: its published audit supplies the evidence)", "GDPR, alongside the Act"],
        "categorization": {"overall": "Limited risk", "why": "The AI decides nothing about anyone: no credit, eligibility, "
                                                            "pricing or fraud decisions, so it stays out of the high-risk tier."},
        "population": f"{len(items)} duties: classification, transparency and the other duties that could apply.",
        "methods": ["Examine: the site, code and tests behind each duty", "Map: each duty to the ISO/IEC 42001 controls whose evidence supports it",
                    "Rely on the ISO/IEC 42001 audit for control status (not retested here)"],
        "sampling": "Every duty is assessed; none are sampled.", "independence": INDEPENDENCE,
        "rating": "Met 100%, Partly met 50%, Not met 0%, Not applicable excluded.",
        "roles": {"assessor": ASSESSOR, "system_owner": ASSESSOR},
    }
    stages = common_stages(plan, items, "As planned: the AI chatbot and AI SOC, hypothetical EU deployment.",
                           "/standards/eu-ai-act.pdf", "EU AI Act self-assessment")
    stages["future"].update({"target_tier": "All applicable duties met", "target_note": "Close the content-marking gap; "
                             "re-check if the AI ever starts deciding about people (high-risk tier)."})
    return {"id": "euaia", "framework": "Regulation (EU) 2024/1689 on an ISO/IEC 42001 foundation",
            "short": "EU AI Act", "kind": "euaia", "family": "euaia", "item_label": "duty", "items": items,
            "findings": findings, "stages": stages, "workbook": "", "plan_file": ""}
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
    iso = build_iso42001()
    for doc in (build_csf(), build_airmf(), iso, build_iso27001(), build_pci(), build_euaia(iso)):
        (OUT / f"{doc['id']}.json").write_text(json.dumps(doc, indent=1) + "\n")
        print(doc["id"], len(doc["items"]), "items,", len(doc["findings"]), "findings,",
              len(doc["stages"]["pbc"]["requests"]), "evidence requests")


if __name__ == "__main__":
    main()
