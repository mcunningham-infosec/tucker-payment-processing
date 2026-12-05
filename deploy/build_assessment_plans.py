"""
build_assessment_plans.py - build the assessment plans (HTML source + PDF) for each full assessment.

Every full assessment on the site has three documents: the plan (how it was set up), the report (what was found)
and the workbook (the evidence behind every result). The NIST CSF plan was written by hand
(docs/assessments/nist-csf/assessment-plan.html); this script builds the others in the same style from the data
below. Every fact here is taken from the matching report in site/assessments/.

    python deploy/build_assessment_plans.py          (needs Playwright with Chromium; run locally)

It writes docs/assessments/<name>/assessment-plan.html and site/assessments/<file>-assessment-plan.pdf.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import html
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
E = html.escape

BLUE, BLUE_DK, ORANGE, GREEN, GREEN2, RED, GREY, INK = "#1f5fbf", "#174a96", "#ff8a1f", "#2e8b57", "#3a9d6a", "#c0392b", "#6b6b6b", "#2b2b2b"

CSS = """
:root{--blue:#1f5fbf;--orange:#ff8a1f;--cream:#fff7ec;--ink:#2b2b2b;--muted:#555;--line:#e7dcc9}
*{box-sizing:border-box}
body{margin:0;font:11pt/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:#fff}
.cover{background:var(--blue);color:#fff;padding:28px 30px;border-radius:14px;margin-bottom:18px}
.cover .k{font-size:9.5pt;letter-spacing:.12em;font-weight:700;color:#ffd7ad}
.cover h1{font-size:26pt;line-height:1.1;margin:6px 0 6px}
.cover p{margin:0;color:#fff;font-size:11pt}
h2{color:var(--blue);font-size:15pt;margin:14px 0 6px;break-after:avoid}
h2 .n{display:inline-block;background:var(--orange);color:#fff;border-radius:6px;padding:0 8px;margin-right:8px;font-size:12pt}
p{margin:4px 0 8px}
ul,ol{margin:4px 0 8px 18px;padding:0}li{margin:2px 0}
.box{background:var(--cream);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin:8px 0}
.fig{margin:8px 0 8px;break-inside:avoid}
.fig svg{width:100%;height:auto;display:block}
.cap{font-size:9pt;color:var(--muted);margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:10pt;margin:6px 0 10px;break-inside:avoid}
th{background:var(--blue);color:#fff;text-align:left;padding:6px 8px}
td{padding:4px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.sec{}
h2+*,h2+p{break-before:avoid}
p,li{orphans:3;widows:3}
.foot{font-size:8pt;line-height:1.35;color:var(--muted);margin-top:6px;break-inside:avoid;border-top:1px solid var(--line);padding-top:4px}
.pb{break-before:page}
"""

FONT = 'font-family="system-ui,Segoe UI,Roboto,sans-serif"'


def lines(x, y, texts, size=14, gap=20, anchor="middle", weight="400"):
    """SVG text lines, white."""
    return "".join(f'<text x="{x}" y="{y + i * gap}" font-size="{size}" font-weight="{weight}" fill="#fff" '
                   f'text-anchor="{anchor}">{E(t)}</text>' for i, t in enumerate(texts))


def svg_trio(p):
    out = [f'<svg viewBox="0 0 900 190" xmlns="http://www.w3.org/2000/svg" {FONT}>']
    for i, (head, label, body, col) in enumerate([("WHY", "Objectives", p["trio"][0], BLUE),
                                                  ("WHAT", "Scope", p["trio"][1], GREEN),
                                                  ("AGAINST WHAT", "Criteria", p["trio"][2], ORANGE)]):
        x = i * 305
        cx = x + 145
        out.append(f'<rect x="{x}" y="0" width="290" height="190" rx="14" fill="{col}"/>')
        out.append(lines(cx, 44, [head], 30, weight="800") + lines(cx, 74, [label], 17, weight="700") + lines(cx, 112, body, 14))
    out.append("</svg>")
    return "".join(out)


def svg_scope(p):
    s = p["scope_fig"]
    out = [f'<svg viewBox="0 0 900 300" xmlns="http://www.w3.org/2000/svg" {FONT}>',
           '<rect x="2" y="2" width="596" height="296" rx="16" fill="#fff7ec" stroke="#1f5fbf" stroke-width="3" stroke-dasharray="10 6"/>',
           f'<text x="22" y="32" font-size="15" font-weight="800" fill="{BLUE}">{E(s["in_title"])}</text>']
    for i, item in enumerate(s["in"][:6]):
        x = 22 + (i % 2) * 286
        y = 48 + (i // 2) * 62
        out.append(f'<rect x="{x}" y="{y}" width="270" height="52" rx="10" fill="{BLUE}"/>')
        out.append(lines(x + 135, y + 32, [item], 14, weight="700"))
    for i, t in enumerate(s["notes"][:2]):
        out.append(f'<text x="22" y="{256 + i * 20}" font-size="13.5" fill="{INK}">{E(t)}</text>')
    out.append(f'<rect x="630" y="2" width="268" height="296" rx="16" fill="{ORANGE}"/>')
    out.append(lines(650, 32, [s["out_title"]], 15, anchor="start", weight="800"))
    out.append(lines(650, 62, s["out_intro"], 14, anchor="start"))
    y = 62 + len(s["out_intro"]) * 20 + 14
    for t in s["out"]:
        out.append(lines(650, y, ["• " + t], 15, anchor="start", weight="700"))
        y += 28
    out.append(lines(650, 262, s["out_foot"], 13, anchor="start"))
    out.append("</svg>")
    return "".join(out)


def svg_methods(p):
    m = p["methods"]
    n = len(m)
    h = n * 70 + (n - 1) * 20
    cols = [BLUE, GREEN, ORANGE, BLUE_DK]
    out = [f'<svg viewBox="0 0 900 {h}" xmlns="http://www.w3.org/2000/svg" {FONT}>',
           '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
           '<path d="M0 0L10 5L0 10z" fill="#2b2b2b"/></marker></defs>']
    mid = h / 2
    for i, (name, sub) in enumerate(m):
        y = i * 90
        out.append(f'<rect x="0" y="{y}" width="250" height="70" rx="12" fill="{cols[i % 4]}"/>')
        out.append(lines(125, y + 30, [name.upper()], 20, weight="800") + lines(125, y + 54, [sub], 13))
        out.append(f'<path d="M252 {y + 35} C310 {y + 35} 310 {mid} 356 {mid}" stroke="#2b2b2b" stroke-width="3" fill="none" marker-end="url(#a)"/>')
    out.append(f'<rect x="360" y="{mid - 45}" width="200" height="90" rx="12" fill="{BLUE_DK}"/>')
    out.append(lines(460, mid - 7, ["EVIDENCE"], 20, weight="800") + lines(460, mid + 17, ["checkable, recorded"], 13))
    out.append(f'<path d="M562 {mid} L666 {mid}" stroke="#2b2b2b" stroke-width="3" fill="none" marker-end="url(#a)"/>')
    out.append(f'<rect x="670" y="{mid - 45}" width="230" height="90" rx="12" fill="{INK}"/>')
    out.append(lines(785, mid - 7, [p["result_unit"][0]], 20, weight="800") + lines(785, mid + 17, [p["result_unit"][1]], 13))
    out.append("</svg>")
    return "".join(out)


def svg_scores(p):
    rows = p["score_rows"]
    out = []
    y = 0
    for row in rows:
        n = len(row)
        w = (900 - (n - 1) * 10) / n
        for i, (label, val, col) in enumerate(row):
            x = i * (w + 10)
            out.append(f'<rect x="{x:.0f}" y="{y}" width="{w:.0f}" height="80" rx="10" fill="{col}"/>')
            cx = x + w / 2
            lab = label if isinstance(label, list) else [label]
            out.append(lines(cx, y + 28 - (len(lab) - 1) * 8, lab, 14, gap=17, weight="700"))
            out.append(lines(cx, y + 64, [val], 18 if len(val) < 12 else 13, weight="700"))
        y += 94
    return f'<svg viewBox="0 0 900 {y - 14}" xmlns="http://www.w3.org/2000/svg" {FONT}>' + "".join(out) + "</svg>"


def svg_steps(p):
    st = p["steps"]
    cols = [BLUE, BLUE, GREEN, GREEN, GREEN, ORANGE, ORANGE, ORANGE, BLUE_DK, BLUE_DK]
    out = [f'<svg viewBox="0 0 900 230" xmlns="http://www.w3.org/2000/svg" {FONT}>',
           '<defs><marker id="b" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">'
           '<path d="M0 0L10 5L0 10z" fill="#2b2b2b"/></marker></defs>']
    pos = [(0, 0), (185, 0), (370, 0), (555, 0), (740, 0), (740, 140), (555, 140), (370, 140), (185, 140), (0, 140)]
    for i, ((x, y), (short, _)) in enumerate(zip(pos, st)):
        out.append(f'<rect x="{x}" y="{y}" width="160" height="90" rx="10" fill="{cols[i]}"/>')
        out.append(lines(x + 80, y + 36, [str(i + 1)], 22, weight="700"))
        sl = short if isinstance(short, list) else [short]
        out.append(lines(x + 80, y + 62 - (len(sl) - 1) * 9, sl, 14, gap=18, weight="700"))
    arrows = ["M162 45H181", "M347 45H366", "M532 45H551", "M717 45H736", "M820 92V136",
              "M738 185H719", "M553 185H534", "M368 185H349", "M183 185H164"]
    out.append('<g stroke="#2b2b2b" stroke-width="3" fill="none" marker-end="url(#b)">' +
               "".join(f'<path d="{a}"/>' for a in arrows) + "</g></svg>")
    return "".join(out)


def ul(items):
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


def table(head, rows):
    return ("<table><tr>" + "".join(f"<th>{E(h)}</th>" for h in head) + "</tr>" +
            "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")


def page(p):
    b = []
    b.append(f'<div class="cover"><div class="k">TUCKER PAYMENT PROCESSING · {E(p["kind"].upper())} · 2026</div>'
             f'<h1>{E(p["title"])}</h1><p>{E(p["tagline"])}</p></div>')
    b.append(f'<div class="box"><b>What this document is.</b> {p["what"]}</div>')
    b.append(f'<div class="fig">{svg_trio(p)}<div class="cap">Every assessment starts by agreeing these three. '
             'The conclusions at the end answer the objectives.</div></div>')
    n = 0

    def sec(title, body, cls="sec"):
        nonlocal n
        n += 1
        b.append(f'<div class="{cls}"><h2><span class="n">{n}</span>{E(title)}</h2>{body}</div>')
        return n
    s_obj = sec("Objectives (why)", ul(p["objectives"]))
    s_scope = sec("Scope (what)", f'<div class="fig">{svg_scope(p)}<div class="cap">{E(p["scope_fig"]["cap"])}</div></div>' + ul(p["scope"]))
    s_crit = sec("Criteria (against what)", ul(p["criteria"]))
    s_pre = sec(p["pre_title"], p["pre_body"])
    s_roles = sec("Roles and independence", p["roles"])
    s_meth = sec("Methods (how evidence is gathered)",
                 f'<div class="fig">{svg_methods(p)}<div class="cap">{E(p["methods_cap"])}</div></div>' + ul(p["methods_detail"]) +
                 "<p><b>Evidence rule:</b> a result is given only on evidence that can be checked. What the owner says is a lead, "
                 "confirmed by examining, observing or testing.</p>")
    s_samp = sec("Sampling", p["sampling"])
    s_rate = sec(p["rating_title"], f'<div class="fig">{svg_scores(p)}<div class="cap">{E(p["score_cap"])}</div></div>' + ul(p["rating"]))
    s_steps = sec("Engagement steps", f'<div class="fig">{svg_steps(p)}<div class="cap">Blue: plan. Green: fieldwork. '
                  'Orange: results. Navy: reporting and follow-up.</div></div>' +
                  '<ol style="margin-left:18px">' + "".join(f"<li><b>{E(' '.join(s) if isinstance(s, list) else s)}:</b> {d}</li>"
                                                            for s, d in p["steps"]) + "</ol>")
    s_risk = sec("Risks to the assessment and how they are handled", table(["Risk", "How it is handled"], p["risks"]))
    s_conf = sec("Confidentiality", "<p>The system is a public demonstration and the report is published by design. On a client "
                 "engagement, evidence, working papers and the report are confidential to the client and shared only with the "
                 "people the client names.</p>")
    s_del = sec("Deliverables", ul(p["deliverables"]))
    b.append('<div class="sec"><h2>How this plan maps to an ISO 19011 audit plan</h2>' + table(
        ["ISO 19011 audit plan element", "Where it is here"],
        [["Objectives, scope and criteria", f"Sections {s_obj} to {s_crit}"],
         ["Preparation before fieldwork (document review)", f"Section {s_pre}"],
         ["Audit methods and sampling", f"Sections {s_meth} and {s_samp}"],
         ["Roles, responsibilities and team competence", f"Section {s_roles}"],
         ["How findings are graded", f"Section {s_rate}"],
         ["Schedule and activities", f"Section {s_steps}"],
         ["Risks to the audit", f"Section {s_risk}"],
         ["Confidentiality", f"Section {s_conf}"],
         ["Reporting and follow-up", f"Sections {s_steps} and {s_del}"]]) + "</div>")
    b.append('<div class="foot">Tucker Payment Processing is fictional; the systems assessed are real and live at '
             'tuckerpaymentprocessing.com. Self-assessment of a demonstration system, not an independent audit, certification '
             'or attestation. © 2026 Michael Cunningham, Root Cause Associates.</div>')
    _ = (s_pre, s_rate)
    return (f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">\n<title>{E(p["title"])} - Tucker Payment Processing</title>\n'
            f'<!-- Built by deploy/build_assessment_plans.py. Edit the data there, not this file. -->\n<style>{CSS}</style></head><body>\n'
            + "\n".join(b) + "\n</body></html>\n")


SAMPLE_TABLE = table(["Control runs", "Annually", "Quarterly", "Monthly", "Weekly", "Daily", "Many times a day"],
                     [["<b>Sample</b>", "1", "2", "2 to 5", "5 to 15", "20 to 40", "25 to 60"]])
CLIENT_SAMPLING = ("<p>On a client engagement, record-based controls are sampled by how often the control runs. A common rule of "
                   "thumb:</p>" + SAMPLE_TABLE + "<p>The sampling basis is written down, and an exception expands the sample before "
                   "it becomes a finding.</p>")
OWNER = ("<p><b>Assessor and system owner:</b> Michael Cunningham.</p><p><b>Independence:</b> this is a first-party "
         "self-assessment. The assessor also designed and operates what is assessed, so it is not independent. {extra} On a client "
         "engagement the assessment team has no part in building or running what it assesses.</p>")

PLANS = {}

PLANS["nist-ai-rmf"] = dict(
    file="nist-ai-rmf", kind="Self-assessment (first-party)", title="NIST AI RMF Assessment Plan",
    tagline="What was assessed, against what, how and by whom: the plan behind the NIST AI RMF assessment report and its workbook.",
    what=("It is the plan agreed before any evidence is collected: objectives, scope, criteria, methods, roles, schedule and "
          "reporting. The AI RMF itself does not prescribe an assessment method, so this plan borrows the assessment-plan "
          "discipline of NIST SP 800-53A and the audit plan of ISO 19011."),
    trio=[["How TPP manages AI risk,", "all 72 subcategories, a target", "profile, findings and a roadmap"],
          ["The AI program and its", "three AI use cases, with", "the chatbot as primary"],
          ["AI RMF 1.0 · AI 600-1", "OWASP LLM Top 10", "MITRE ATLAS · TPP AI documents"]],
    objectives=["Measure how Tucker Payment Processing manages the risks of its AI systems against the NIST AI Risk Management "
                "Framework (AI RMF 1.0, NIST AI 100-1).",
                "Assess all 72 subcategories across the four functions: GOVERN, MAP, MEASURE and MANAGE.",
                "Build a use-case profile: the current state of each category against a target of Achieved (85% or more).",
                "Produce findings with recommendations and a prioritized remediation roadmap that management responds to."],
    scope_fig=dict(in_title="IN SCOPE: THE AI PROGRAM",
                   **{"in": ["AI governance program", "AI chatbot (AI-001, High tier)", "AI SOC (AI-002)",
                             "AI-assisted development (AI-003)", "Intake, inventory, tiering", "Risk and impact assessments"]},
                   notes=["Primary use case: the AI chatbot (Gemini, ten read-only tools,", "retrieval over four policies)."],
                   out_title="REFERENCED, NOT RETESTED", out_intro=["Covered elsewhere or", "accepted on supplier terms:"],
                   out=["Infrastructure (CSF)", "Base model training", "Supplier's internal tests"],
                   out_foot=["Infrastructure results come", "from the NIST CSF assessment."],
                   cap="The boundary: the AI program and its use cases, and what is taken from other assessments or suppliers."),
    scope=["<b>Period:</b> point in time, 2026.",
           "<b>Use cases:</b> the three in the AI Use-Case Inventory (TPP-AI-04): the AI chatbot, the AI SOC (incident report writer "
           "with one read-only tool) and AI-assisted development (Claude Code).",
           "<b>Handled differently:</b> supporting infrastructure was assessed in the NIST CSF 2.0 assessment and is referenced, not "
           "retested. The base model is a third-party general-purpose model; its training and internal testing are accepted on "
           "the supplier's terms and not assessed."],
    criteria=["NIST AI 100-1, the AI Risk Management Framework (AI RMF 1.0): four functions, 19 categories, 72 subcategories.",
              "The NIST AI RMF Playbook, for suggested actions.",
              "NIST AI 600-1, the Generative AI Profile: its twelve generative AI risks are the risk catalog for MAP 5 and MEASURE 2.",
              "The OWASP Top 10 for LLM Applications and MITRE ATLAS, for the security risks.",
              "Tucker's own AI governance documents and customer-facing AI policy."],
    pre_title="Profile and target (before any testing)",
    pre_body=("<p>The AI RMF has no maturity tiers, so a use-case profile is built instead. Each subcategory is rated for the current "
              "state, and the target is set at <b>Achieved (85% or more) for every category</b>, appropriate for a public-facing "
              "system handling customer financial records.</p>"),
    roles=OWNER.format(extra="The report states that limitation and raises it as finding F-01 (no independent or diverse "
                             "review of AI risk)."),
    methods=[("Examine", "governance docs, code, config"), ("Interview", "the system owner"), ("Test", "test suite, 100-attack run")],
    methods_cap="Each subcategory is assessed with the same three methods used in the NIST CSF assessment.",
    result_unit=["ONE RATING", "per subcategory"],
    methods_detail=["<b>Examine:</b> governance documents, code, configuration, test results and scan reports.",
                    "<b>Interview:</b> the system owner, on how each outcome is actually achieved.",
                    "<b>Test:</b> the automated test suite and a live run of 100 attacks covering prompt injection, data extraction, "
                    "excessive agency and cost abuse."],
    sampling=("<p>All 72 subcategories are assessed; none are sampled. The AI chatbot is the primary use case, and the other two are "
              "covered wherever a subcategory applies to them. The 100-attack run is the test set for the security risks: a fixed, "
              "repeatable set rather than a sample.</p>" + CLIENT_SAMPLING +
              "<p>With several AI systems, a client sample would start with the highest risk tier and include at least one system "
              "of each type in use (built in-house, bought, embedded in a vendor product).</p>"),
    rating_title="Rating and scoring",
    score_rows=[[("Met", "100%", GREEN), ("Partially met", "50%", ORANGE), ("Not met", "0%", RED), ("Not applicable", "excluded", GREY)],
                [(["Not achieved"], "below 35%", RED), (["Partially", "achieved"], "35 to 64%", ORANGE),
                 (["Largely", "achieved"], "65 to 84%", "#d9a400"), (["Achieved", "(target)"], "85% and above", GREEN)]],
    score_cap="Top: how each subcategory scores. Bottom: how a category's or function's score is rated.",
    rating=["<b>Met:</b> the outcome is achieved and evidence shows it operates. <b>Partially met:</b> achieved in part, or in place "
            "without the records or routine that show it operates. <b>Not met:</b> not achieved. <b>Not applicable:</b> the reason is recorded.",
            "Findings are rated High, Moderate or Low risk, each with a recommendation, a target date and a management response."],
    steps=[("Plan and scope", "objectives, scope, criteria, methods and roles (this plan)."),
           (["Profile and", "target"], "build the use-case profile and set the target for every category."),
           ("Collect evidence", "examine governance documents, code, configuration, test results and scans."),
           ("Interview", "the system owner."),
           ("Test", "the test suite and the 100-attack run."),
           (["Analyze", "and rate"], "rate each subcategory; score categories and functions."),
           ("Write findings", "each with the subcategories it affects and the evidence."),
           (["Management", "response"], "agree or disagree, with an owner and a date."),
           ("Readout", "report, workbook and roadmap issued."),
           ("Follow up", "findings tracked to closure through the roadmap; closures verified by testing again.")],
    risks=[["Not independent", "Stated in the report and raised as finding F-01."],
           ["Third-party model", "The base model's training and internal testing are accepted on the supplier's terms; the tests "
            "assess how the model behaves inside Tucker's guardrails."],
           ["Testing a live AI system", "Attack runs are capped by the site's own limits; a separate staging environment exists for "
            "anything that could disrupt the live site."],
           ["Point in time", "Results describe the AI systems as assessed in 2026; the nightly report, real-time alerts and tests on "
            "every change cover the time between assessments."]],
    deliverables=["The NIST AI RMF assessment report (14 pages): scope, profile, results by function and category, findings and roadmap.",
                  "The assessment workbook: all 72 subcategories with result, observation, evidence and related finding.",
                  "The quick AI RMF profile on the website."])

ISO_STEPS = [("Plan and scope", "objectives, scope, criteria, methods and roles (this plan)."),
             ("Stage 1", "documentation and readiness: each clause's documents reviewed for completeness."),
             ("Collect evidence", "Stage 2 begins: examine configuration, code, logs, test results and scans."),
             ("Interview", "the system owner."),
             ("Test", "the automated test suite and a live attack run."),
             (["Grade", "findings"], "grade each requirement; set each Annex A control's status in the Statement of Applicability."),
             (["Write", "NC reports"], "each nonconformity with its requirement, evidence and grade; opportunities for improvement."),
             (["Corrective", "action plan"], "the owner's actions and due dates for each nonconformity."),
             (["Audit", "conclusion"], "report and workbook issued, with the certification recommendation."),
             ("Follow up", "corrective actions verified; majors closed before a certification recommendation.")]
ISO_SCORES = [[("Conforming", "meets", GREEN), (["Conforming", "with OFI"], "improve", GREEN2),
               (["Minor", "nonconformity"], "single lapse", ORANGE), (["Major", "nonconformity"], "process missing", RED)],
              [("Implemented", "with evidence", GREEN), ("Inherited", "supplier certified", GREEN2),
               (["Partially", "implemented"], "no records", ORANGE), (["Not", "implemented"], "gap", RED), ("Excluded", "justified", GREY)]]
ISO_RATING = ["<b>Minor nonconformity:</b> a single lapse or partial fulfilment that does not undermine the management system. "
              "<b>Major nonconformity:</b> a required process is absent or has broken down, or there is significant doubt the system "
              "achieves its intended results.",
              "Certification is recommended only once every major nonconformity is closed and verified and the minors have an "
              "accepted corrective action plan."]


def iso_what(std):
    return (f"It is the ISO 19011 audit plan behind the {std} audit: objectives, scope, criteria, methods, roles, schedule and "
            "reporting, agreed before any evidence is collected. The audit itself is written in the format a certification body "
            "uses for a Stage 2 audit.")


PLANS["iso-42001"] = dict(
    file="iso-42001", kind="Self-assessment in certification audit format", title="ISO/IEC 42001 Audit Plan",
    tagline="What was audited, against what, how and by whom: the plan behind the ISO/IEC 42001 audit report and its workbook.",
    what=iso_what("ISO/IEC 42001:2023"),
    trio=[["Does the AI management", "system conform and work?", "Is it ready for certification?"],
          ["The AIMS and its three", "AI systems, site, staging", "and the public repository"],
          ["ISO/IEC 42001 clauses 4-10", "and Annex A · TPP AIMS", "documents · 42005 · 23894"]],
    objectives=["Determine whether Tucker Payment Processing's AI management system (AIMS) conforms to ISO/IEC 42001:2023 "
                "clauses 4 to 10.",
                "Assess every Annex A control for applicability and implementation, producing the Statement of Applicability.",
                "Evaluate whether the AIMS operates effectively, not just whether it is documented.",
                "Grade every gap as a major or minor nonconformity or an opportunity for improvement, and conclude whether "
                "certification would be recommended."],
    scope_fig=dict(in_title="IN SCOPE: THE AI MANAGEMENT SYSTEM",
                   **{"in": ["AI policy and AIMS processes", "AI chatbot (AI-001), provider", "AI SOC (AI-002), provider",
                             "AI-assisted dev (AI-003), user", "tuckerpaymentprocessing.com", "Staging and public repository"]},
                   notes=["27 requirements in clauses 4 to 10, no exclusions.", "38 Annex A controls, none excluded."],
                   out_title="NOT IN THIS AUDIT", out_intro=["Covered elsewhere or", "out of the AIMS:"],
                   out=["Base model training", "Infrastructure ISMS", "(ISO 27001 audit)"],
                   out_foot=["No accredited certification", "body is involved."],
                   cap="The boundary of the AIMS: the AI systems Tucker provides or uses, where they run and where their code lives."),
    scope=["<b>Period:</b> point in time, 2026.",
           "<b>AI roles:</b> Tucker is the AI provider for the AI chatbot and the AI SOC, and an AI user for AI-assisted software "
           "development (the systems in the AI Use-Case Inventory, TPP-AI-04).",
           "<b>Exclusions:</b> none from clauses 4 to 10; no Annex A controls excluded."],
    criteria=["ISO/IEC 42001:2023 clauses 4 to 10 and Annex A (38 controls).",
              "Tucker's own AIMS documents (TPP-AI-00 to TPP-AI-06) and the customer-facing policies.",
              "Guidance from ISO/IEC 42005 (AI system impact assessment) and ISO/IEC 23894 (AI risk management).",
              "ISO 19011 for how the audit itself is run."],
    pre_title="Audit structure: two stages",
    pre_body=("<p>The audit follows the two-stage structure of a certification audit.</p>" + table(
        ["Stage", "Question", "What happens"],
        [["Stage 1", "Is it documented and ready?", "The AIMS documents are reviewed for completeness against each clause."],
         ["Stage 2", "Does it actually operate?", "Evidence that each requirement operates is examined, the owner is interviewed "
                                                  "and controls are tested."]])),
    roles=OWNER.format(extra="The audit report states that limitation; the missing internal audit is itself a major nonconformity "
                             "(NC-01). No accredited certification body has audited the system, and the report confers no certification."),
    methods=[("Review documents", "AIMS documents, records"), ("Interview", "the system owner"), ("Observe and test", "test suite, live attack run")],
    methods_cap="ISO 19011's methods. Evidence is examined in the repository and on the live system.",
    result_unit=["ONE GRADE", "per requirement"],
    methods_detail=["<b>Document review:</b> the AIMS documents (Stage 1), then the records that show each process operates.",
                    "<b>Interview:</b> the system owner, as top management and as each role holder.",
                    "<b>Observation and testing:</b> configuration, code, logs, test results and scan reports on the live system; "
                    "the automated test suite and a live attack run."],
    sampling=("<p>Every requirement in clauses 4 to 10 and every Annex A control is assessed; none are skipped. Sampling covered all "
              "three AI use cases, so each process was checked against each system it applies to.</p>" + CLIENT_SAMPLING),
    rating_title="Grading",
    score_rows=ISO_SCORES, score_cap="Top: how each clause requirement is graded. Bottom: the status of each Annex A control.",
    rating=ISO_RATING,
    steps=ISO_STEPS,
    risks=[["Not independent", "Stated in the report; the missing internal audit is raised as major nonconformity NC-01."],
           ["No certification body", "The report says plainly that it confers no certification."],
           ["Testing a live AI system", "Attack runs are capped by the site's own limits; a separate staging environment exists for "
            "anything that could disrupt the live site."],
           ["Point in time", "Results describe the AIMS as audited in 2026; monitoring and tests on every change cover the time "
            "between audits."]],
    deliverables=["The ISO/IEC 42001 audit report (16 pages): conclusion, results by clause, Statement of Applicability, "
                  "nonconformity reports, opportunities for improvement and corrective action plan.",
                  "The audit workbook: clause results, the full Statement of Applicability and the nonconformity register.",
                  "The quick ISO 42001 profile on the website."])

PLANS["iso-27001"] = dict(
    file="iso-27001", kind="Self-assessment in certification audit format", title="ISO/IEC 27001 Audit Plan",
    tagline="What was audited, against what, how and by whom: the plan behind the ISO/IEC 27001 audit report and its workbook.",
    what=iso_what("ISO/IEC 27001:2022"),
    trio=[["Does the security", "management system conform", "and work? Certification-ready?"],
          ["The ISMS: site, store, AI,", "servers, Cloudflare, GitHub", "and admin access"],
          ["ISO/IEC 27001 clauses 4-10", "and Annex A · ISO 27002", "TPP policies · CSF assessment"]],
    objectives=["Determine whether Tucker Payment Processing's information security management system (ISMS) conforms to "
                "ISO/IEC 27001:2022 clauses 4 to 10.",
                "Assess all 93 Annex A controls for applicability and implementation, producing the Statement of Applicability.",
                "Evaluate whether the ISMS operates effectively, not just whether it is documented.",
                "Grade every gap as a major or minor nonconformity or an opportunity for improvement, and conclude whether "
                "certification would be recommended."],
    scope_fig=dict(in_title="IN SCOPE: THE ISMS",
                   **{"in": ["Website and demo store", "AI systems", "Production server (GCP)", "Staging server (GCP)",
                             "Cloudflare edge services", "GitHub repository and CI"]},
                   notes=["Plus the owner's administrative access.", "25 requirements in clauses 4 to 10, no exclusions."],
                   out_title="ANNEX A HANDLED", out_intro=["93 controls, of which:"],
                   out=["12 inherited (GCP)", "7 excluded, justified"],
                   out_foot=["Excluded: people controls that", "need employees, web filtering."],
                   cap="The boundary of the ISMS, and the Annex A controls that are inherited or excluded with justification."),
    scope=["<b>Period:</b> point in time, 2026.",
           "<b>Exclusions:</b> none from clauses 4 to 10. Seven Annex A controls are excluded with justification: people controls "
           "that need employees, and web filtering, which needs a corporate network.",
           "<b>Inherited:</b> twelve physical controls are inherited from Google Cloud on the strength of its own certification."],
    criteria=["ISO/IEC 27001:2022 clauses 4 to 10 and Annex A (93 controls).",
              "ISO/IEC 27002:2022 for control guidance.",
              "Tucker's policies, and the NIST CSF 2.0 assessment, which serves as the ISMS risk assessment.",
              "ISO 19011 for how the audit itself is run."],
    pre_title="Audit structure: two stages",
    pre_body=("<p>The audit follows the two-stage structure of a certification audit.</p>" + table(
        ["Stage", "Question", "What happens"],
        [["Stage 1", "Is it documented and ready?", "The ISMS documents are reviewed for completeness against each clause."],
         ["Stage 2", "Does it actually operate?", "Evidence that each requirement operates is examined, the owner is interviewed "
                                                  "and controls are tested."]])),
    roles=OWNER.format(extra="The audit report states that limitation; the missing internal audit is itself a major nonconformity "
                             "(NC-01). No accredited certification body has audited the system, and the report confers no certification."),
    methods=[("Review documents", "policies, records"), ("Interview", "the system owner"), ("Observe and test", "test suite, live attack run")],
    methods_cap="ISO 19011's methods. Evidence is examined in the repository and on the live system.",
    result_unit=["ONE GRADE", "per requirement"],
    methods_detail=["<b>Document review:</b> the ISMS documents (Stage 1), then the records that show each process operates.",
                    "<b>Interview:</b> the system owner, as top management and as each role holder.",
                    "<b>Observation and testing:</b> configuration, code, logs, test results and scan reports on the live system; "
                    "the automated test suite and a live attack run."],
    sampling=("<p>Every requirement in clauses 4 to 10 and every Annex A control is assessed. Sampling covered production and "
              "staging, every supplier and each control theme (organizational, people, physical and technological), so no part of "
              "the ISMS went unchecked.</p>" + CLIENT_SAMPLING),
    rating_title="Grading",
    score_rows=ISO_SCORES, score_cap="Top: how each clause requirement is graded. Bottom: the status of each Annex A control.",
    rating=ISO_RATING,
    steps=ISO_STEPS,
    risks=[["Not independent", "Stated in the report; the missing internal audit is raised as major nonconformity NC-01."],
           ["No certification body", "The report says plainly that it confers no certification."],
           ["Reliance on a supplier", "Physical controls are inherited from Google Cloud on the strength of its own certification."],
           ["Point in time", "Results describe the ISMS as audited in 2026; the nightly report, real-time alerts and scanning on "
            "every change cover the time between audits."]],
    deliverables=["The ISO/IEC 27001 audit report (19 pages): conclusion, results by clause, Statement of Applicability, "
                  "nonconformity reports, opportunities for improvement and corrective action plan.",
                  "The audit workbook: clause results, the full Statement of Applicability and the nonconformity register.",
                  "The quick ISO 27001 profile on the website."])

PLANS["pci-dss"] = dict(
    file="pci-dss", kind="Self-assessment in ROC format", title="PCI DSS v4.0.1 Assessment Plan",
    tagline="What was assessed, against what, how and by whom: the plan behind the PCI DSS assessment report and its workbook.",
    what=("It is the plan behind the PCI DSS assessment: objectives, scope, criteria, methods, roles, schedule and reporting, agreed "
          "before any evidence is collected. For PCI DSS, scoping the cardholder data environment is the most important part of "
          "the plan. The assessment uses the structure and result values of the Report on Compliance (ROC) template; it is not a "
          "ROC, an SAQ or an Attestation of Compliance, and no QSA has reviewed it."),
    trio=[["Where would TPP stand", "if its cards were real?", "Status for each requirement"],
          ["The cardholder data", "environment: one VM, its", "data flows and providers"],
          ["PCI DSS v4.0.1 · ROC", "template · Prioritized", "Approach · merchant AOC"]],
    objectives=["Assess Tucker Payment Processing against PCI DSS v4.0.1 as an e-commerce merchant using tokenized cards on file, "
                "as if its cards were real.",
                "Give every one of the 63 defined requirements under the twelve principal requirements a ROC result.",
                "Document any compensating control in a compensating control worksheet.",
                "Produce a remediation plan using the PCI DSS Prioritized Approach and an Attestation of Compliance summary."],
    scope_fig=dict(in_title="IN SCOPE: THE CARDHOLDER DATA ENVIRONMENT",
                   **{"in": ["Ubuntu VM on Google Cloud", "Apache and Python app", "PostgreSQL (tokens, last four)",
                             "E-commerce store", "AI customer-support chatbot", "Admin access via IAP"]},
                   notes=["No card number is ever entered: no payment page, no", "card-present and no MOTO channel."],
                   out_title="SERVICE PROVIDERS", out_intro=["Relied on, not tested:"],
                   out=["Google Cloud (9.x)", "Cloudflare", "GitHub", "Resend"],
                   out_foot=["Physical requirements rely on", "Google Cloud's PCI DSS attestation."],
                   cap="The cardholder data environment, kept small by design, and the service providers it depends on."),
    scope=["<b>Period:</b> point in time, 2026.",
           "<b>Scoping decision:</b> card tokens and last four digits are not account data under PCI DSS when the token cannot be "
           "used to recover the card number. The system is assessed as in scope regardless, the way a QSA would treat a system "
           "that stores tokens and connects to the payment flow.",
           "<b>Requirements:</b> all twelve principal requirements and 63 defined requirements."],
    criteria=["PCI DSS v4.0.1, the current version of the standard.",
              "The ROC Template for PCI DSS v4.0.1, for structure and result values.",
              "The PCI DSS Prioritized Approach, for the remediation plan.",
              "The Attestation of Compliance for merchants, for the summary."],
    pre_title="Account data flow (before any testing)",
    pre_body=("<p>Mapping where card data goes is the scoping step that decides everything else.</p>" + table(
        ["Data element", "Collected", "Transmitted", "Stored", "Displayed"],
        [["Primary account number", "Never", "Never", "Never", "Never"],
         ["Last four digits", "Seeded", "TLS only", "Yes", "Yes"],
         ["Card token", "Seeded", "Internal only", "Yes", "No"],
         ["CVV, track data, PIN", "Never", "Never", "Never", "Never"]])),
    roles=OWNER.format(extra="The report states that limitation. No QSA or Approved Scanning Vendor (ASV) was used, so the "
                             "requirements that depend on them (11.3.2, 11.4) are reported as Not in Place."),
    methods=[("Examine", "config, code, docs, scans"), ("Interview", "the owner"), ("Observe", "live controls, 100 attacks")],
    methods_cap="The PCI DSS testing methods: examine, interview and observe.",
    result_unit=["ONE RESULT", "per requirement"],
    methods_detail=["<b>Examine:</b> configuration, code, documentation and scan results.",
                    "<b>Interview:</b> the owner.",
                    "<b>Observe:</b> live controls, including a run of 100 attacks."],
    sampling=("<p>The cardholder data environment is one server, so every system component in scope is examined; nothing is "
              "sampled. Each of the 63 defined requirements gets its own result.</p>" + CLIENT_SAMPLING +
              "<p>In a larger environment PCI DSS lets an assessor sample system components and business facilities, but only with "
              "the sampling method and its justification documented in the report.</p>"),
    rating_title="Result values",
    score_rows=[[("In Place", "met", GREEN), (["In Place", "with CCW"], "compensating", GREEN2), ("Not Applicable", "justified", GREY),
                 ("Not Tested", "not assessed", "#8a6d00"), ("Not in Place", "not met", RED)]],
    score_cap="The ROC result values. A principal requirement is In Place only if every requirement under it is In Place, In Place "
              "with CCW or Not Applicable.",
    rating=["Results follow the ROC template exactly, so the report reads the way a QSA's would.",
            "Overall status is Compliant only if every applicable requirement is In Place or In Place with CCW."],
    steps=[("Plan and scope", "objectives, criteria, methods and roles (this plan)."),
           (["Scope the", "CDE"], "map the account data flow, payment channels and service providers."),
           ("Collect evidence", "examine configuration, code, documentation and scan results."),
           ("Interview", "the owner."),
           (["Observe and", "test"], "watch live controls operate, including the 100-attack run."),
           (["Assign", "results"], "a ROC result for each of the 63 requirements; roll up to the twelve."),
           (["Write", "findings"], "each requirement Not in Place with its evidence; the compensating control worksheet."),
           (["Remediation", "plan"], "prioritized with the PCI DSS Prioritized Approach."),
           ("Readout", "report, workbook and Attestation of Compliance summary issued."),
           ("Follow up", "remediation tracked to closure and verified at the next assessment.")],
    risks=[["Not independent; no QSA or ASV", "Stated in the report; the requirements that need a QSA or ASV are reported as Not in "
            "Place rather than assumed."],
           ["Fictional cards", "The system is assessed as if its cards were real, and the tokens are kept in scope."],
           ["Reliance on providers", "Physical requirements (9.x) rely on Google Cloud's PCI DSS attestation."],
           ["Point in time", "Results describe the system as assessed in 2026."]],
    deliverables=["The PCI DSS v4.0.1 assessment report (13 pages): compliance status, scope and cardholder data environment, "
                  "findings for all 63 requirements, remediation plan, Attestation of Compliance summary and compensating control worksheet.",
                  "The assessment workbook: every requirement with its result, observation and evidence.",
                  "The quick PCI DSS profile on the website."])

PLANS["soc-2"] = dict(
    file="soc-2", kind="Readiness assessment (not a CPA examination)", title="SOC 2 Readiness Assessment Plan",
    tagline="What was assessed, against what, how and by whom: the plan behind the SOC 2 readiness report and its workbook.",
    what=("It is the plan behind the SOC 2 readiness assessment: objectives, scope, criteria, methods, roles, schedule and reporting, "
          "agreed before any evidence is collected. A SOC 2 report is an attestation only a licensed CPA firm can issue; this is a "
          "readiness assessment laid out in the same sections, to show what an examination would find."),
    trio=[["Would TPP pass a SOC 2?", "Type 1 or Type 2", "readiness"],
          ["The TPP system: infra,", "software, people, procedures,", "data; providers carved out"],
          ["2017 Trust Services", "Criteria (2022 points of", "focus) · DC 200"]],
    objectives=["Evaluate whether Tucker Payment Processing is ready for a SOC 2 examination for Security, Availability and "
                "Confidentiality.",
                "Map each trust services criterion to the controls the system relies on, and test those controls the way a "
                "service auditor would for a Type 2 report.",
                "Draft the system description and management's assertion as they would appear in a real report.",
                "Record each exception with management's response, and conclude on Type 1 and Type 2 readiness."],
    scope_fig=dict(in_title="IN SCOPE: THE SYSTEM (DC 200 COMPONENTS)",
                   **{"in": ["Infrastructure (2 VMs, firewalls)", "Software (Apache, app, PostgreSQL)", "People (one owner)",
                             "Procedures (PRs, deploys, patching)", "Data (fictional, reset nightly)", "38 criteria, 3 categories"]},
                   notes=["Trust services categories: Security, Availability and", "Confidentiality."],
                   out_title="CARVED OUT", out_intro=["Subservice organizations:"],
                   out=["Google Cloud", "Cloudflare", "GitHub", "Gemini API", "Resend"],
                   out_foot=["2 criteria met by them are", "Not tested."],
                   cap="The system as a SOC 2 report describes it, and the subservice organizations carved out of it."),
    scope=["<b>Period:</b> a point-in-time readiness assessment, 2026. A Type 2 examination would need the controls operating "
           "over a review period, typically three to twelve months.",
           "<b>Carve-out method:</b> criteria met by subservice organizations are Not tested; a user would rely on those "
           "organizations' own SOC 2 reports.",
           "<b>Complementary user entity controls:</b> visitors do not enter real personal or payment information, and report "
           "suspected vulnerabilities through the published private channel."],
    criteria=["AICPA 2017 Trust Services Criteria for Security, Availability and Confidentiality, with the revised points of focus (2022).",
              "Description criteria DC 200, for the system description.",
              "Tucker's published service commitments: visitors told they are dealing with AI, no card numbers collected, the AI sees "
              "only the verified customer's records and cannot change anything, short-lived logs, continuous monitoring."],
    pre_title="Service commitments and system description (before any testing)",
    pre_body=("<p>A SOC 2 is tested against what the company promises. The plan starts by writing down the principal service "
              "commitments and system requirements, describing the system (DC 200) and deciding how subservice organizations are "
              "handled (carve-out). Management's assertion is drafted against that description.</p>"),
    roles=OWNER.format(extra="The report states that it is a first-party readiness assessment, not an examination; a CPA firm "
                             "would be engaged for the real report."),
    methods=[("Inquiry", "ask the owner"), ("Inspection", "documents, records, config"), ("Observation", "watch it operate"),
             ("Re-performance", "run the control again")],
    methods_cap="The four service auditor test methods. Inquiry alone is never enough to support a result.",
    result_unit=["ONE RESULT", "per criterion"],
    methods_detail=["<b>Inquiry:</b> asking the owner how each control works.",
                    "<b>Inspection:</b> published policies, configuration, records and reports.",
                    "<b>Observation:</b> watching the control operate on the live system.",
                    "<b>Re-performance:</b> running the control again to see that it produces the same result."],
    sampling=("<p>Where a control produces records, a sample is inspected, as a service auditor would: for example a sample of pull "
              "requests for change control, a sample nightly report for monitoring and a sample incident for incident handling. "
              "Configuration controls are inspected directly.</p>" + CLIENT_SAMPLING +
              "<p>For a Type 2 examination the samples are drawn from across the whole review period, not from a single day.</p>"),
    rating_title="Results",
    score_rows=[[(["No exceptions", "noted"], "designed and operating", GREEN), (["Exception", "noted"], "missing or not operating", RED),
                 (["Not tested", "(carved out)"], "subservice org", GREY)]],
    score_cap="The three results. Exceptions go to management for a response, as they would in a real report.",
    rating=["<b>No exceptions noted:</b> the control was suitably designed and the test found it operating. <b>Exception noted:</b> a "
            "control is missing or a test found it not operating. <b>Not tested:</b> the criterion is met by a carved-out subservice "
            "organization.",
            "The conclusion states readiness for Type 1 (design at a point in time) and Type 2 (operation over a period) separately."],
    steps=[("Plan and scope", "objectives, criteria, categories, methods and roles (this plan)."),
           (["Describe the", "system"], "service commitments, system description (DC 200), carve-outs, draft assertion."),
           (["Map criteria", "to controls"], "each criterion to the control the system relies on."),
           ("Inquiry", "the owner."),
           (["Inspect and", "re-perform"], "inspect records, observe and re-perform controls; sample records."),
           (["Assign", "results"], "a result for each of the 38 criteria."),
           (["Write", "exceptions"], "each exception with its criterion and what the test found."),
           (["Management", "responses"], "management's response to each exception."),
           ("Readout", "readiness conclusion, report and workbook issued."),
           ("Follow up", "close the exceptions, then a Type 1, then a Type 2 review period.")],
    risks=[["Not independent; not a CPA", "Stated in the report: a readiness assessment, not an examination."],
           ["Carved-out providers", "Criteria they meet are Not tested; a user relies on their own SOC 2 reports."],
           ["No review period", "Readiness is judged at a point in time; the report says a Type 2 needs three to twelve months of "
            "operation."],
           ["Testing a live system", "Tests are run without disrupting the site; a separate staging environment exists for anything "
            "that could."]],
    deliverables=["The SOC 2 readiness report (10 pages): readiness conclusion, draft management assertion, system description, "
                  "criteria with controls, tests and results, and management's responses.",
                  "The readiness workbook: every criterion with its control, test and result.",
                  "The quick SOC 2 profile on the website."])


def render_pdf(html_path, pdf_path):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        pg = b.new_page()
        pg.goto(html_path.resolve().as_uri())
        pg.pdf(path=str(pdf_path), format="Letter", print_background=True,
               margin={"top": "0.6in", "bottom": "0.6in", "left": "0.65in", "right": "0.65in"})
        b.close()


def main(names):
    for name in names or PLANS:
        p = PLANS[name]
        src = ROOT / "docs" / "assessments" / name / "assessment-plan.html"
        src.write_text(page(p), encoding="utf-8")
        pdf = ROOT / "site" / "assessments" / f"{p['file']}-assessment-plan.pdf"
        render_pdf(src, pdf)
        print("wrote", src.relative_to(ROOT), "and", pdf.relative_to(ROOT))


if __name__ == "__main__":
    main(sys.argv[1:])
