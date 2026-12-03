"""
build_ai_assessments.py - builds the full ISO/IEC 42001 audit report and the full NIST AI RMF assessment report
(PDFs) and their workbooks (XLSX), in the same advisory-firm style as the NIST CSF 2.0 assessment.

    python3 deploy/build_ai_assessments.py

Inputs:
  docs/assessments/iso-42001/audit.json        clause results, the Statement of Applicability for all 38 Annex A
                                               controls, nonconformity reports and opportunities for improvement
  docs/assessments/nist-ai-rmf/assessment.json  results for all 72 AI RMF subcategories and the findings register
Outputs (site/assessments/):
  iso-42001-audit-report.pdf, iso-42001-audit-workbook.xlsx
  nist-ai-rmf-assessment-report.pdf, nist-ai-rmf-assessment-workbook.xlsx

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import importlib.util
import json
import pathlib
from collections import Counter, OrderedDict

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, NextPageTemplate, PageBreak, PageTemplate,
                                Spacer, Table, TableStyle)

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "site" / "assessments"
_spec = importlib.util.spec_from_file_location("build_csf_assessment", ROOT / "deploy" / "build_csf_assessment.py")
csf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(csf)
P, grid, th, callout, pill = csf.P, csf.grid, csf.th, csf.callout, csf.pill
NAVY, TEAL, LIGHT, RULE, GREY = csf.NAVY, csf.TEAL, csf.LIGHT, csf.RULE, csf.GREY
YEAR = csf.YEAR
GREEN, BLUE, AMBER, RED, NA_GREY = (colors.HexColor(c) for c in ("#2E7D4F", "#3E7CB1", "#C98A12", "#B23A3A", "#8A939C"))
RISK_COLOR = csf.RISK_COLOR
REPO = "https://github.com/mcunningham-infosec/tucker-payment-processing"


def hexc(c):
    return c.hexval().replace("0x", "#")


def colored(text, c):
    return f'<font color="{hexc(c)}"><b>{text}</b></font>'


def page_fns(header, cover_lines, subtitle_lines, kind):
    """Header/footer and cover callbacks for one report."""
    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(0.8 * inch, 10.45 * inch, 7.7 * inch, 10.45 * inch)
        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(NAVY)
        canvas.drawString(0.8 * inch, 10.55 * inch, "TUCKER PAYMENT PROCESSING")
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawRightString(7.7 * inch, 10.55 * inch, f"{header}  |  {YEAR}")
        canvas.line(0.8 * inch, 0.62 * inch, 7.7 * inch, 0.62 * inch)
        canvas.drawString(0.8 * inch, 0.45 * inch, "Self-assessment of a fictional company's live demonstration "
                                                   "system. Not an independent audit or certification.")
        canvas.drawRightString(7.7 * inch, 0.45 * inch, f"Page {doc.page}")
        canvas.restoreState()

    def on_cover(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, 8.5 * inch, 11 * inch, stroke=0, fill=1)
        canvas.setFillColor(TEAL)
        canvas.rect(0, 3.1 * inch, 8.5 * inch, 0.08 * inch, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(0.9 * inch, 9.7 * inch, "TUCKER PAYMENT PROCESSING")
        canvas.setFont("Helvetica", 10)
        canvas.drawString(0.9 * inch, 9.48 * inch, "A fictional company running a live AI governance and security demonstration")
        canvas.setFont("Helvetica-Bold", 30)
        y = 7.2 * inch
        for line in cover_lines:
            canvas.drawString(0.9 * inch, y, line)
            y -= 0.48 * inch
        canvas.setFont("Helvetica", 13)
        y -= 0.02 * inch
        for line in subtitle_lines:
            canvas.drawString(0.9 * inch, y, line)
            y -= 0.25 * inch
        canvas.setFont("Helvetica", 10)
        y = 2.6 * inch
        for label, val in [("Assessment type", kind), ("Prepared by", "Michael Cunningham, Root Cause Associates"),
                           ("Period", YEAR), ("Report version", "1.0  Final")]:
            canvas.setFillColor(colors.HexColor("#9FB3C8"))
            canvas.drawString(0.9 * inch, y, label.upper())
            canvas.setFillColor(colors.white)
            canvas.drawString(2.6 * inch, y, val)
            y -= 0.28 * inch
        canvas.setFillColor(colors.HexColor("#9FB3C8"))
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(0.9 * inch, 0.6 * inch, "Tucker Payment Processing is fictional; the systems assessed are real "
                                                  "and live at tuckerpaymentprocessing.com.")
        canvas.restoreState()
    return on_page, on_cover


def new_doc(path, title, subject, header, cover_lines, subtitle_lines, kind):
    doc = BaseDocTemplate(str(path), pagesize=letter, leftMargin=0.8 * inch, rightMargin=0.8 * inch,
                          topMargin=0.85 * inch, bottomMargin=0.8 * inch, title=title,
                          author="Michael Cunningham", subject=subject)
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f")
    on_page, on_cover = page_fns(header, cover_lines, subtitle_lines, kind)
    doc.addPageTemplates([PageTemplate("cover", [frame], onPage=on_cover), PageTemplate("body", [frame], onPage=on_page)])
    return doc


def contents(toc, W, note):
    S = [P("Contents", "h1"), grid([[P(f"<b>{n}</b>"), P(t)] for n, t in toc], [0.5 * inch, W - 0.5 * inch], header=False),
         Spacer(1, 14), callout(note), PageBreak()]
    return S


def ev(paths):
    return ", ".join(f"<font face='Courier' size='6.8'>{p}</font>" for p in paths) if paths else "None available"


def finding_box(head, color, rows, W):
    data = [[P(head, "body"), ""]] + [[P(f"<b>{a}</b>", "small"), P(b, "small")] for a, b in rows]
    t = Table(data, colWidths=[1.35 * inch, W - 1.35 * inch])
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, RULE), ("LINEBELOW", (0, 0), (-1, 0), 0.6, RULE),
                           ("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("SPAN", (0, 0), (-1, 0)), ("LINEBEFORE", (0, 0), (0, -1), 3, color),
                           ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                           ("LEFTPADDING", (0, 0), (-1, -1), 7)]))
    return [KeepTogether([t]), Spacer(1, 9)]


def bar_chart(labels, values, caption, height=2.4):
    d = Drawing(6.9 * inch, height * inch)
    ch = HorizontalBarChart()
    ch.x, ch.y, ch.width, ch.height = 170, 26, 6.9 * inch - 190, (height - 0.45) * inch
    ch.data = [list(reversed(values))]
    ch.categoryAxis.categoryNames = list(reversed(labels))
    ch.categoryAxis.labels.fontName, ch.categoryAxis.labels.fontSize = "Helvetica", 7
    ch.categoryAxis.labels.boxAnchor = "e"
    ch.valueAxis.valueMin, ch.valueAxis.valueMax, ch.valueAxis.valueStep = 0, 100, 20
    ch.valueAxis.labels.fontName, ch.valueAxis.labels.fontSize = "Helvetica", 7
    ch.bars[0].fillColor = TEAL
    ch.bars[0].strokeColor = None
    ch.barLabelFormat = "%d%%"
    ch.barLabels.fontName, ch.barLabels.fontSize, ch.barLabels.dx = "Helvetica", 6.5, 10
    d.add(ch)
    d.add(String(170, 2, caption, fontName="Helvetica", fontSize=6.5, fillColor=GREY))
    return d


# ======================================================================= ISO management system audits
CL = OrderedDict([("C", ("Conforming", GREEN)), ("OFI", ("Conforming, with OFI", BLUE)),
                  ("MIN", ("Minor nonconformity", AMBER)), ("MAJ", ("Major nonconformity", RED))])
IMPL = OrderedDict([("I", ("Implemented", GREEN)), ("H", ("Inherited", BLUE)), ("P", ("Partially implemented", AMBER)),
                    ("N", ("Not implemented", RED)), ("X", ("Excluded", NA_GREY))])
CLAUSE_NAMES = OrderedDict([("4", "Context of the organization"), ("5", "Leadership"), ("6", "Planning"),
                            ("7", "Support"), ("8", "Operation"), ("9", "Performance evaluation"), ("10", "Improvement")])

ISO_DIR = ROOT / "docs" / "assessments" / "iso-42001"
ISO_PDF, ISO_XLSX = "iso-42001-audit-report.pdf", "iso-42001-audit-workbook.xlsx"
ANNEX_NAMES = OrderedDict([("A.2", "Policies related to AI"), ("A.3", "Internal organization"),
                           ("A.4", "Resources for AI systems"), ("A.5", "Assessing impacts of AI systems"),
                           ("A.6", "AI system life cycle"), ("A.7", "Data for AI systems"),
                           ("A.8", "Information for interested parties"), ("A.9", "Use of AI systems"),
                           ("A.10", "Third-party and customer relationships")])
I27_DIR = ROOT / "docs" / "assessments" / "iso-27001"
I27_PDF, I27_XLSX = "iso-27001-audit-report.pdf", "iso-27001-audit-workbook.xlsx"
THEMES = OrderedDict([("5", "Organizational controls"), ("6", "People controls"), ("7", "Physical controls"),
                      ("8", "Technological controls")])


def iso_load():
    return json.loads((ISO_DIR / "audit.json").read_text(encoding="utf-8"))


def i27_load():
    d = json.loads((I27_DIR / "audit.json").read_text(encoding="utf-8"))
    d["annex"] = [[a[0], a[1], "N" if a[2] == "X" else "Y", a[2], a[3], a[4]] for a in d["annex"]]
    return d


def annex_group(cid):
    return ".".join(cid.split(".")[:2])


ISO_CFG = dict(
    std="ISO/IEC 42001:2023", system="AI management system (AIMS)", short="AIMS", groups=ANNEX_NAMES,
    group_of=annex_group, n_controls=38, xlsx=ISO_XLSX, header="ISO/IEC 42001:2023 Audit Report",
    title="ISO/IEC 42001:2023 Audit Report - Tucker Payment Processing", subject="ISO/IEC 42001 AI management system audit",
    cover=["ISO/IEC 42001:2023", "AI Management System Audit"],
    cover_sub=["Clauses 4 to 10, Statement of Applicability for all 38 Annex A", "controls, and nonconformity reports"],
    data_path="docs/assessments/iso-42001/audit.json",
    strengths="Operational controls are code, so they run identically every time and are tested on every change. "
              "The AI systems have the least access their purpose needs and cannot move money or change records. "
              "Risk and impact assessments are documented, scored and published. The intake gate and use-case "
              "inventory keep the scope of the AIMS current.",
    works="the AI policy, inventory, intake and tiering, risk and impact assessments and the operational controls are in place",
    scope="The AI management system of Tucker Payment Processing covering the AI systems in the AI Use-Case "
          "Inventory (TPP-AI-04): the AI chatbot (AI-001) and the AI SOC (AI-002), for which the organization is "
          "the AI provider, and AI-assisted software development (AI-003), for which it is an AI user. Locations: "
          "tuckerpaymentprocessing.com, its staging environment and the public code repository. No exclusions "
          "were made from clauses 4 to 10; no Annex A controls were excluded.",
    criteria="ISO/IEC 42001:2023 clauses 4 to 10 and Annex A; the organization's own AIMS documents (TPP-AI-00 to "
             "TPP-AI-06 and the customer-facing policies); guidance from ISO/IEC 42005 (impact assessment), "
             "ISO/IEC 23894 (AI risk management) and ISO 19011 (auditing management systems).",
    sample="Sampling covered all three AI use cases.",
    soa_intro="ISO/IEC 42001 clause 6.1.3 requires a Statement of Applicability listing every Annex A control, whether "
              "it is applicable, the justification, and whether it is implemented. All 38 controls were determined "
              "applicable: the organization is an AI provider for two systems and an AI user for one, so every control "
              "area applies to at least one of them.",
    accepted="The organization accepted all five nonconformities.",
    integration=("Integration with ISO/IEC 27001", "The site's information security controls are audited separately in "
                 "the ISO/IEC 27001 audit report. Because both standards share the same clause structure, one internal "
                 "audit programme and one management review can close NC-01 and NC-02 for both management systems (OFI-04)."))

I27_CFG = dict(
    std="ISO/IEC 27001:2022", system="information security management system (ISMS)", short="ISMS", groups=THEMES,
    group_of=lambda cid: cid.split(".")[0], n_controls=93, xlsx=I27_XLSX, header="ISO/IEC 27001:2022 Audit Report",
    title="ISO/IEC 27001:2022 Audit Report - Tucker Payment Processing", subject="ISO/IEC 27001 information security management system audit",
    cover=["ISO/IEC 27001:2022", "Information Security", "Management System Audit"],
    cover_sub=["Clauses 4 to 10, Statement of Applicability for all 93 Annex A", "controls, and nonconformity reports"],
    data_path="docs/assessments/iso-27001/audit.json",
    strengths="Technical controls are strong and largely automated: identity-based admin access with no public SSH, "
              "two firewall layers, hardened web and SSH configuration, least-privilege database roles, encryption in "
              "transit with HSTS preload, daily patching, and code scanning and tests on every change. Physical "
              "controls are inherited from Google Cloud on the strength of its own certification.",
    works="risk assessment, the technical controls, change management and monitoring are in place",
    scope="The information security management system of Tucker Payment Processing covering the public website and "
          "demo store, the AI systems, the production and staging servers on Google Cloud, Cloudflare edge services, "
          "the GitHub repository and CI pipeline, and the owner's administrative access. No exclusions were made "
          "from clauses 4 to 10. Seven Annex A controls are excluded with justification (people controls that need "
          "employees, and web filtering, which needs a corporate network); twelve physical controls are inherited "
          "from Google Cloud.",
    criteria="ISO/IEC 27001:2022 clauses 4 to 10 and Annex A; ISO/IEC 27002:2022 for control guidance; the "
             "organization's policies and the NIST CSF 2.0 assessment, which serves as the ISMS risk assessment; "
             "ISO 19011 (auditing management systems).",
    sample="Sampling covered production and staging, every supplier and each control theme.",
    soa_intro="ISO/IEC 27001 clause 6.1.3 d) requires a Statement of Applicability with every Annex A control, its "
              "justification, whether it is implemented and the reason for any exclusion. Controls inherited from a "
              "supplier are applicable, implemented by the supplier and verified through its certification.",
    accepted="The organization accepted all seven nonconformities. Five match findings already raised in the NIST "
             "CSF 2.0 assessment, so one remediation roadmap closes both.",
    integration=("Integration with ISO/IEC 42001", "The AI management system is audited separately in the ISO/IEC 42001 "
                 "audit report, with the same two major nonconformities. One internal audit programme and one "
                 "management review would close NC-01 and NC-02 for both management systems."))


def audit_pdf(d, path, cfg):
    clauses, annex, ncs, ofis = d["clauses"], d["annex"], d["ncs"], d["ofis"]
    doc = new_doc(path, cfg["title"], cfg["subject"], cfg["header"], cfg["cover"], cfg["cover_sub"],
                  "Self-assessment in certification audit format")
    W = doc.width
    N = cfg["n_controls"]
    cc = Counter(c[2] for c in clauses)
    ac = Counter(a[3] for a in annex)
    majors = [n for n in ncs if n["grade"] == "Major"]
    minors = [n for n in ncs if n["grade"] == "Minor"]
    S = [NextPageTemplate("body"), PageBreak()]
    S += contents([("1", "Executive summary and audit conclusion"), ("2", "Audit scope, criteria and method"),
                   ("3", "Results by clause (4 to 10)"), ("4", f"Statement of Applicability (Annex A, {N} controls)"),
                   ("5", "Nonconformity reports"), ("6", "Opportunities for improvement"),
                   ("7", "Corrective action plan and next steps"), ("A", "Grading definitions and audit trail")], W,
                  f"<b>Companion workbook.</b> The clause results, the full Statement of Applicability and the "
                  f"nonconformity register are in the audit workbook (<i>{cfg['xlsx']}</i>), published alongside this report.")
    inh = f" and {ac['H']} inherited" if ac["H"] else ""
    S += [P("1  Executive summary and audit conclusion", "h1"),
          P(f"This report records an audit of Tucker Payment Processing's {cfg['system']} against {cfg['std']}, written "
            "in the format a certification body uses for a Stage 2 audit. Every requirement in clauses 4 to 10 was "
            "assessed, every Annex A control was assessed for applicability and implementation, and each gap was "
            "graded as a major or minor nonconformity or an opportunity for improvement."),
          callout(f"<b>Audit conclusion.</b> The {cfg['short']} is designed well and most of it operates: {cfg['works']}, "
                  f"and {ac['I']} of {N} Annex A controls are fully implemented{inh}. Two clauses that prove the system "
                  f"checks itself are missing: there has been no objective internal audit and no management review. "
                  f"<b>Certification would not be recommended at this time.</b> With the {len(majors)} major "
                  f"nonconformities closed and evidence of their correction verified, and an accepted corrective "
                  f"action plan for the {len(minors)} minor nonconformities, a recommendation for certification "
                  f"would be expected.", RED), Spacer(1, 8)]
    cw = [2.3 * inch] + [0.92 * inch] * 5
    S.append(grid([th(["Area assessed", "Conforming", "With OFI", "Minor NC", "Major NC", "Total"]),
                   [P("Clauses 4 to 10 (requirements)"), P(str(cc["C"])), P(str(cc["OFI"])), P(str(cc["MIN"])),
                    P(str(cc["MAJ"])), P(f"<b>{len(clauses)}</b>")]], cw))
    S.append(Spacer(1, 6))
    S.append(grid([th(["Annex A controls", "Implemented", "Inherited", "Partial", "Excluded", "Total"]),
                   [P("Statement of Applicability"), P(str(ac["I"])), P(str(ac["H"])), P(str(ac["P"])),
                    P(str(ac["X"])), P(f"<b>{N}</b>")]], cw))
    S += [P("Findings at a glance", "h2")]
    rows = [th(["Ref", "Grade", "Clause", "Finding", "Due"])]
    for n in ncs:
        rows.append([P(n["id"]), pill(n["grade"], RED if n["grade"] == "Major" else AMBER), P(n["clause"], "small"),
                     P(n["evidence"].split(". ")[0].rstrip(".") + ".", "small"), P(n["due"], "small")])
    S.append(grid(rows, [0.6 * inch, 0.75 * inch, 1.45 * inch, 3.3 * inch, 0.8 * inch]))
    S += [P("What works well", "h2"), P(cfg["strengths"]), PageBreak()]

    S += [P("2  Audit scope, criteria and method", "h1"), P("Scope", "h2"), P(cfg["scope"]),
          P("Audit criteria", "h2"), P(cfg["criteria"]), P("Method", "h2"),
          P(f"The audit followed the two-stage structure of a certification audit. <b>Stage 1</b> (documentation and "
            f"readiness): the {cfg['short']} documents were reviewed for completeness against each clause. <b>Stage 2</b> "
            "(implementation and effectiveness): evidence that each requirement operates was examined in the "
            "repository and on the live system (configuration, code, logs, test results, scan reports), the system "
            "owner was interviewed, and controls were tested through the automated test suite and a live attack run. "
            + cfg["sample"]),
          P("Limitations", "h2"),
          P(f"This is a first-party self-assessment written in certification audit format: the auditor designed and "
            f"operates the {cfg['short']}, which is itself the subject of major nonconformity NC-01. No accredited "
            "certification body has audited the system, and this report confers no certification."), PageBreak()]

    S += [P("3  Results by clause", "h1"),
          P("Each requirement of clauses 4 to 10 with its grade, the audit observation and the evidence examined.")]
    for num, name in CLAUSE_NAMES.items():
        S.append(P(f"Clause {num}  {name}", "h2"))
        rows = [th(["Req.", "Title", "Grade", "Observation and evidence"])]
        for c in [c for c in clauses if c[0].split(".")[0] == num]:
            lab, col = CL[c[2]]
            rows.append([P(f"<b>{c[0]}</b>", "small"), P(c[1], "small"), P(colored(lab, col), "small"),
                         P(f"{c[3]}<br/><font color='#5B6673'>Evidence: </font>{ev(c[4])}", "small")])
        S.append(grid(rows, [0.5 * inch, 1.35 * inch, 1.0 * inch, W - 2.85 * inch]))
    S.append(PageBreak())

    S += [P("4  Statement of Applicability", "h1"), P(cfg["soa_intro"])]
    labels, vals = [], []
    for g, name in cfg["groups"].items():
        st = [a[3] for a in annex if cfg["group_of"](a[0]) == g and a[3] != "X"]
        labels.append(f"{g}  {name}"[:40])
        vals.append(round(100 * sum(1 if s in "IH" else 0.5 if s == "P" else 0 for s in st) / len(st)))
    S.append(bar_chart(labels, vals, "Implementation by group (Implemented or Inherited = 100%, Partially = 50%; "
                                     "excluded controls left out)", 0.9 + 0.22 * len(labels)))
    for g, name in cfg["groups"].items():
        S.append(P(f"{g}  {name}", "h2"))
        rows = [th(["Control", "Title", "Appl.", "Status", "Justification and evidence"])]
        for a in [a for a in annex if cfg["group_of"](a[0]) == g]:
            lab, col = IMPL[a[3]]
            rows.append([P(f"<b>{a[0]}</b>", "small"), P(a[1], "small"), P("Yes" if a[2] == "Y" else "No", "small"),
                         P(colored(lab, col), "small"),
                         P(f"{a[4]}<br/><font color='#5B6673'>Evidence: </font>{ev(a[5])}" if a[5] else a[4], "small")])
        S.append(grid(rows, [0.6 * inch, 1.4 * inch, 0.45 * inch, 0.95 * inch, W - 3.4 * inch]))
    S.append(PageBreak())

    S += [P("5  Nonconformity reports", "h1"),
          P(f"A <b>major</b> nonconformity is the absence or total breakdown of a required process, or a situation "
            f"that raises significant doubt that the {cfg['short']} can achieve its intended results; it must be "
            "corrected and verified before certification. A <b>minor</b> nonconformity is a lapse that does not "
            "undermine the system; an accepted corrective action plan is enough, with closure verified at the next audit.")]
    for n in ncs:
        col = RED if n["grade"] == "Major" else AMBER
        S += finding_box(f"<b>{n['id']}  {n['clause']}</b>&nbsp;&nbsp;&nbsp;<font color='{hexc(col)}' size='8'><b>"
                         f"{n['grade'].upper()} NONCONFORMITY</b></font>", col,
                         [("Requirement", n["requirement"]), ("Objective evidence", n["evidence"]),
                          ("Root cause", n["cause"]), ("Correction", n["correction"]),
                          ("Corrective action", n["corrective"]), ("Due", n["due"])], W)
    S.append(PageBreak())

    S += [P("6  Opportunities for improvement", "h1"),
          P(f"Opportunities for improvement are not nonconformities and need no corrective action; they are the "
            f"auditor's view of where the {cfg['short']} could be stronger.")]
    S.append(grid([th(["Ref", "Clause / control", "Opportunity"])] +
                  [[P(o[0]), P(o[1], "small"), P(o[2], "small")] for o in ofis], [0.7 * inch, 1.2 * inch, W - 1.9 * inch]))
    S += [P("7  Corrective action plan and next steps", "h1"),
          P(cfg["accepted"] + " Major nonconformities are scheduled first because they block certification; the minor "
            "ones are quick to close because the processes largely exist and need writing down, records or dates.")]
    S.append(grid([th(["Ref", "Grade", "Corrective action", "Due"])] +
                  [[P(n["id"]), pill(n["grade"], RED if n["grade"] == "Major" else AMBER), P(n["corrective"], "small"),
                    P(n["due"], "small")] for n in sorted(ncs, key=lambda n: int(n["due"].split()[0]))],
                  [0.6 * inch, 0.75 * inch, W - 2.15 * inch, 0.8 * inch]))
    S += [P("Path to certification", "h2"),
          P("1. Close NC-01 and NC-02 and keep the records: the internal audit report and the management review "
            "minutes. 2. Submit the corrective action plan for the minor nonconformities. 3. A certification body "
            "verifies the major nonconformities are closed (by document review or a short follow-up visit) and "
            "recommends certification. 4. The certificate runs three years, with surveillance audits in years one "
            "and two and recertification in year three."),
          P(cfg["integration"][0], "h2"), P(cfg["integration"][1]), PageBreak()]

    S += [P("Appendix A  Grading definitions and audit trail", "h1"), P("Clause grades", "h2")]
    S.append(grid([th(["Grade", "Meaning"]),
                   [P(colored("Conforming", GREEN)), P("The requirement is met and evidence shows it operates.", "small")],
                   [P(colored("Conforming, with OFI", BLUE)), P("Met, with an opportunity for improvement noted.", "small")],
                   [P(colored("Minor nonconformity", AMBER)), P(f"A single lapse or partial fulfilment that does not "
                                                               f"undermine the {cfg['short']}.", "small")],
                   [P(colored("Major nonconformity", RED)), P(f"A required process is absent or has broken down, or "
                                                             f"there is significant doubt the {cfg['short']} achieves its "
                                                             "intended results.", "small")]], [1.7 * inch, W - 1.7 * inch]))
    S += [P("Annex A implementation status", "h2")]
    S.append(grid([th(["Status", "Meaning"]),
                   [P(colored("Implemented", GREEN)), P("In place and operating, with evidence.", "small")],
                   [P(colored("Inherited", BLUE)), P("Implemented by a supplier and verified through its own "
                                                     "certification or attestation.", "small")],
                   [P(colored("Partially implemented", AMBER)), P("In place in part, or in place without the records "
                                                                 "that show it operates.", "small")],
                   [P(colored("Not implemented", RED)), P("Applicable but not in place.", "small")],
                   [P(colored("Excluded", NA_GREY)), P("Not applicable, with the justification recorded.", "small")]],
                  [1.7 * inch, W - 1.7 * inch]))
    S += [P("Audit trail", "h2"),
          P(f"Every evidence reference is a path in the public repository ({REPO}), so each observation can be "
            f"checked against the evidence itself. The audit data behind this report is in {cfg['data_path']}.", "small")]
    doc.build(S)


def iso_pdf(d, path):
    audit_pdf(d, path, ISO_CFG)


# ======================================================================= NIST AI RMF
RMF_DIR = ROOT / "docs" / "assessments" / "nist-ai-rmf"
RMF_PDF, RMF_XLSX = "nist-ai-rmf-assessment-report.pdf", "nist-ai-rmf-assessment-workbook.xlsx"
RS = OrderedDict([("M", ("Met", GREEN)), ("P", ("Partially met", AMBER)), ("N", ("Not met", RED)),
                  ("NA", ("Not applicable", NA_GREY))])
FUNCS = OrderedDict([("GV", "Govern"), ("MP", "Map"), ("MS", "Measure"), ("MG", "Manage")])
CATS = OrderedDict([
    ("GV-1", "Policies, processes, procedures and practices are in place, transparent and implemented"),
    ("GV-2", "Accountability structures: people are empowered, responsible and trained"),
    ("GV-3", "Workforce diversity, equity, inclusion and accessibility inform risk decisions"),
    ("GV-4", "A culture that considers and communicates AI risk"),
    ("GV-5", "Robust engagement with relevant AI actors"),
    ("GV-6", "Risks from third-party software, data and supply chain are addressed"),
    ("MP-1", "Context is established and understood"),
    ("MP-2", "The AI system is categorized"),
    ("MP-3", "Capabilities, targeted usage, goals, benefits and costs are understood"),
    ("MP-4", "Risks and benefits are mapped for all components, including third parties"),
    ("MP-5", "Impacts to individuals, groups, communities, organizations and society are characterized"),
    ("MS-1", "Appropriate methods and metrics are identified and applied"),
    ("MS-2", "AI systems are evaluated for trustworthy characteristics"),
    ("MS-3", "Mechanisms for tracking identified AI risks over time are in place"),
    ("MS-4", "Feedback about the efficacy of measurement is gathered and assessed"),
    ("MG-1", "AI risks are prioritized, responded to and managed"),
    ("MG-2", "Strategies to maximize benefits and minimize negative impacts are planned and implemented"),
    ("MG-3", "AI risks and benefits from third-party entities are managed"),
    ("MG-4", "Risk treatments, response, recovery and communication are documented and monitored")])
SHORT = {"GV-1": "Policies and processes", "GV-2": "Accountability, training", "GV-3": "Diverse teams",
         "GV-4": "Risk culture", "GV-5": "Engage AI actors", "GV-6": "Third-party risk", "MP-1": "Context",
         "MP-2": "Categorization", "MP-3": "Benefits and costs", "MP-4": "Component risks", "MP-5": "Impacts on people",
         "MS-1": "Methods and metrics", "MS-2": "Trustworthiness (TEVV)", "MS-3": "Risk tracking",
         "MS-4": "Measurement feedback", "MG-1": "Prioritize and treat", "MG-2": "Benefits, fallbacks",
         "MG-3": "Third-party management", "MG-4": "Response and recovery"}
FULL = {"GV": "GOVERN", "MP": "MAP", "MS": "MEASURE", "MG": "MANAGE"}


def rmf_load():
    return json.loads((RMF_DIR / "assessment.json").read_text(encoding="utf-8"))


def sub_label(sid):
    f, n = sid.split("-")
    return f"{FULL[f]} {n}"


def rscore(sts):
    sts = [s for s in sts if s != "NA"]
    return sum(1 if s == "M" else 0.5 if s == "P" else 0 for s in sts) / len(sts) if sts else None


def rating(s):
    return "Achieved" if s >= 0.85 else "Largely achieved" if s >= 0.65 else "Partially achieved" if s >= 0.35 else "Not achieved"


def rmf_pdf(d, path):
    subs, findings = d["subs"], d["findings"]
    doc = new_doc(path, "NIST AI RMF Assessment Report - Tucker Payment Processing", "NIST AI Risk Management Framework assessment",
                  "NIST AI RMF 1.0 Assessment Report", ["NIST AI Risk Management", "Framework Assessment"],
                  ["All 72 subcategories of AI RMF 1.0, with the Generative AI", "Profile (NIST AI 600-1) as the risk catalog"],
                  "Self-assessment (first-party)")
    W = doc.width
    st = Counter(s[2] for s in subs)
    overall = rscore([s[2] for s in subs])
    S = [NextPageTemplate("body"), PageBreak()]
    S += contents([("1", "Executive summary"), ("2", "Scope, profile and approach"), ("3", "Results by function and category"),
                   ("4", "Findings and recommendations"), ("5", "Remediation roadmap"),
                   ("A", "Subcategory-by-subcategory results (all 72)"), ("B", "Rating definitions and method")], W,
                  f"<b>Companion workbook.</b> Every subcategory with its result, observation, evidence and related "
                  f"finding is in the assessment workbook (<i>{RMF_XLSX}</i>), published alongside this report.")
    fscore = OrderedDict((f, rscore([s[2] for s in subs if s[0].startswith(f)])) for f in FUNCS)
    cscore = OrderedDict((c, rscore([s[2] for s in subs if s[0].rsplit(".", 1)[0] == c])) for c in CATS)
    # 1
    S += [P("1  Executive summary", "h1"),
          P("This assessment measures how Tucker Payment Processing manages the risks of its AI systems against the "
            "NIST AI Risk Management Framework (AI RMF 1.0, NIST AI 100-1). All 72 subcategories across the four "
            "functions were assessed for the organization's AI program, with the AI chatbot (AI-001, High tier) as "
            "the primary use case. The Generative AI Profile (NIST AI 600-1) supplied the catalog of generative AI "
            "risks tested under MAP and MEASURE."),
          callout(f"<b>Overall conclusion.</b> GOVERN, MAP and MANAGE are strong: the policy framework, inventory, "
                  f"intake and tiering, risk and impact assessments, least-access design and the ability to "
                  f"deactivate the AI are all in place. MEASURE is the weakest function: security is tested "
                  f"thoroughly, but the accuracy of the AI's answers is not measured and no one independent of the "
                  f"builder has assessed the AI risk. Overall implementation score: <b>{overall:.0%}</b> of "
                  f"applicable subcategories. Target profile: every category Achieved (85% or more).")]
    S.append(Spacer(1, 8))
    rows = [th(["Function", "Subcats", "Met", "Partly", "Not met", "N/A", "Score", "Rating"])]
    for f, name in FUNCS.items():
        k = Counter(s[2] for s in subs if s[0].startswith(f))
        rows.append([P(f"<b>{name.upper()}</b>"), P(str(sum(k.values()))), P(str(k["M"])), P(str(k["P"])),
                     P(str(k["N"])), P(str(k["NA"])), P(f"{fscore[f]:.0%}"), P(rating(fscore[f]), "small")])
    rows.append([P("<b>Total</b>"), P(f"<b>{len(subs)}</b>"), P(f"<b>{st['M']}</b>"), P(f"<b>{st['P']}</b>"),
                 P(f"<b>{st['N']}</b>"), P(f"<b>{st['NA']}</b>"), P(f"<b>{overall:.0%}</b>"), P("")])
    S.append(grid(rows, [1.3 * inch, 0.65 * inch, 0.55 * inch, 0.6 * inch, 0.7 * inch, 0.5 * inch, 0.65 * inch, W - 4.95 * inch]))
    S += [P(f"Priority findings ({len(findings)} in total: {sum(f['risk']=='High' for f in findings)} high, "
            f"{sum(f['risk']=='Moderate' for f in findings)} moderate, {sum(f['risk']=='Low' for f in findings)} low; see section 4)", "h2")]
    pf = [th(["Ref", "Risk", "Finding", "Target"])]
    for f in findings:
        pf.append([P(f["id"]), pill(f["risk"], RISK_COLOR[f["risk"]]), P(f["title"]), P(f["timing"])])
    S.append(grid(pf, [0.6 * inch, 0.9 * inch, 4.3 * inch, 1.1 * inch]))
    S.append(PageBreak())
    # 2
    S += [P("2  Scope, profile and approach", "h1"), P("Scope", "h2"),
          P("The organization's AI program and the three AI use cases in the AI Use-Case Inventory (TPP-AI-04): the "
            "AI chatbot (Google Gemini, ten read-only tools, retrieval over four policies), the AI SOC (incident "
            "report writer with one read-only tool) and AI-assisted development (Claude Code). Supporting "
            "infrastructure was assessed in the NIST CSF 2.0 assessment and is referenced, not retested."),
          P("Use-case profile", "h2"),
          P("The AI RMF has no maturity tiers, so a use-case profile was built: each subcategory was rated Met, "
            "Partially met, Not met or Not applicable for the current state, and the target profile was set at "
            "Achieved (85% or more) for every category, appropriate for a public-facing system handling customer "
            "financial records."),
          P("Approach", "h2"),
          P("Each subcategory was assessed with three methods: <b>Examine</b> (governance documents, code, "
            "configuration, test results, scan reports), <b>Interview</b> (the system owner) and <b>Test</b> "
            "(automated test suite and a live run of 100 attacks covering prompt injection, data extraction, "
            "excessive agency and cost abuse). The twelve generative AI risks of NIST AI 600-1 were used as the risk "
            "catalog for MAP 5 and MEASURE 2, with the OWASP Top 10 for LLM Applications and MITRE ATLAS for the "
            "security risks."),
          P("Limitations", "h2"),
          P("First-party self-assessment: the assessor built and operates the system (finding F-01). The base "
            "model is a third-party general-purpose model; its training and internal testing were accepted on the "
            "supplier's terms and not assessed."), PageBreak()]
    # 3
    S += [P("3  Results by function and category", "h1"),
          bar_chart([f"{sub_label(c + '.0')[:-2]}  {SHORT[c]}" for c in CATS], [round(100 * cscore[c]) for c in CATS],
                    "Implementation score by category (Met = 100%, Partially met = 50%, Not met = 0%; N/A excluded)", 4.2)]
    rows = [th(["Category", "Subcats", "Score", "Current", "Target"])]
    for f, name in FUNCS.items():
        rows.append([P(f"<b>{name.upper()}</b>", "small"), "", "", "", ""])
        for c in [c for c in CATS if c.startswith(f)]:
            n = len([s for s in subs if s[0].rsplit(".", 1)[0] == c])
            rows.append([P(f"{sub_label(c + '.0')[:-2]}  {CATS[c]}", "small"), P(str(n), "small"),
                         P(f"{cscore[c]:.0%}", "small"), P(rating(cscore[c]), "small"), P("Achieved", "small")])
    t = grid(rows, [3.6 * inch, 0.6 * inch, 0.6 * inch, 1.15 * inch, W - 5.95 * inch], zebra=False)
    t.setStyle(TableStyle([x for i, r in enumerate(rows) if r[1] == "" for x in
                           (("BACKGROUND", (0, i), (-1, i), LIGHT), ("SPAN", (0, i), (-1, i)))]))
    S += [Spacer(1, 6), t, Spacer(1, 6),
          callout("<b>Reading the results.</b> Every gap traces to one of two roots. Measurement of answer quality "
                  "(F-03) and independent review (F-01) together account for most partially met subcategories in "
                  "MEASURE. The rest are records and routines that the new governance program requires but has not "
                  "yet run: training records, periodic reviews and a written incident plan."), PageBreak()]
    # 4
    S += [P("4  Findings and recommendations", "h1"),
          P("Each finding follows the condition, criteria, cause and effect format, with a recommendation and "
            "management's response.")]
    for f in findings:
        rc = RISK_COLOR[f["risk"]]
        S += finding_box(f"<b>{f['id']}  {f['title']}</b>&nbsp;&nbsp;&nbsp;<font color='{hexc(rc)}' size='8'><b>"
                         f"{f['risk'].upper()} RISK</b></font>", rc,
                         [("Condition", f["condition"]), ("Criteria", f["criteria"]), ("Cause", f["cause"]),
                          ("Effect", f["effect"]), ("Recommendation", f["recommendation"]),
                          ("Management response", f["response"]), ("Target", f["timing"]),
                          ("Subcategories", ", ".join(sub_label(s) for s in f["subs"]))], W)
    S.append(PageBreak())
    # 5
    S += [P("5  Remediation roadmap", "h1"),
          P("Findings are sequenced by risk and effort. Closing F-03 and F-01 moves MEASURE from its current rating "
            "to Achieved; the 30-day items are records for processes that already exist.")]
    for window in ["30 days", "60 days", "90 days"]:
        items = [f for f in findings if f["timing"] == window]
        if items:
            S.append(P(f"Within {window}", "h2"))
            S.append(grid([th(["Ref", "Risk", "Action"])] +
                          [[P(f["id"]), pill(f["risk"], RISK_COLOR[f["risk"]]), P(f["recommendation"], "small")] for f in items],
                          [0.6 * inch, 0.9 * inch, W - 1.5 * inch]))
    S += [P("How this maps to ISO/IEC 42001", "h2"),
          P("The same gaps appear as nonconformities in the ISO/IEC 42001 audit report: F-01 as NC-01 (internal "
            "audit), F-02 as NC-02 (management review), F-03 as NC-04 (objectives and verification), F-04 as NC-05 "
            "(awareness) and F-06 as OFI-02 (incident communication). One remediation program closes both.", "body"),
          PageBreak()]
    # A
    S += [P("Appendix A  Subcategory-by-subcategory results", "h1"),
          P("All 72 subcategories. Evidence paths for each are in the workbook.", "small"), Spacer(1, 4)]
    data = [th(["Sub.", "Outcome (AI RMF 1.0)", "Result", "Observation"])]
    for s in subs:
        lab, col = RS[s[2]]
        data.append([P(f"<b>{sub_label(s[0])}</b>", "tiny"), P(s[1], "tiny"), P(colored(lab, col), "tiny"), P(s[3], "tiny")])
    t = Table(data, colWidths=[0.75 * inch, 2.45 * inch, 0.8 * inch, W - 4.0 * inch], repeatRows=1)
    sty = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 0), (-1, -1), 0.3, RULE),
           ("TOPPADDING", (0, 0), (-1, -1), 1.8), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.8), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    sty += [("BACKGROUND", (0, i), (-1, i), LIGHT) for i in range(2, len(data), 2)]
    t.setStyle(TableStyle(sty))
    S += [t, PageBreak()]
    # B
    S += [P("Appendix B  Rating definitions and method", "h1")]
    S.append(grid([th(["Result", "Meaning"]),
                   [P(colored("Met", GREEN)), P("The outcome is achieved and evidence shows it operates.", "small")],
                   [P(colored("Partially met", AMBER)), P("Achieved in part, or in place without the records or "
                                                         "routine that show it operates.", "small")],
                   [P(colored("Not met", RED)), P("The outcome is not achieved.", "small")],
                   [P(colored("Not applicable", NA_GREY)), P("Does not apply to these systems; the reason is "
                                                            "recorded.", "small")]], [1.6 * inch, W - 1.6 * inch]))
    S += [P("Scoring", "h2"),
          P("Met scores 100%, Partially met 50%, Not met 0%; Not applicable is excluded. Category and function "
            "ratings: Achieved (85% and above), Largely achieved (65 to 84%), Partially achieved (35 to 64%), Not "
            "achieved (below 35%)."),
          P("Sources", "h2"),
          P("NIST AI 100-1 Artificial Intelligence Risk Management Framework (AI RMF 1.0); NIST AI RMF Playbook; "
            "NIST AI 600-1 Generative AI Profile; OWASP Top 10 for LLM Applications; MITRE ATLAS. Subcategory "
            "outcomes are paraphrased from AI RMF 1.0. The assessment data is in "
            "docs/assessments/nist-ai-rmf/assessment.json.", "small")]
    doc.build(S)


# ======================================================================= workbooks
def workbook(path, sheets):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    wb = Workbook()
    wb.remove(wb.active)
    for name, headers, rows, widths in sheets:
        ws = wb.create_sheet(name)
        ws.append(headers)
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor="0B2545")
            c.alignment = Alignment(vertical="top", wrap_text=True)
        for r in rows:
            ws.append(r)
        for i, w in enumerate(widths):
            ws.column_dimensions[chr(65 + i)].width = w
        for row in ws.iter_rows(min_row=2):
            for c in row:
                c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"
    wb.properties.creator = "Michael Cunningham"
    wb.save(path)


def iso_xlsx(d, path):
    workbook(path, [
        ("Clauses", ["Requirement", "Title", "Grade", "Observation", "Evidence"],
         [[c[0], c[1], CL[c[2]][0], c[3], "; ".join(c[4])] for c in d["clauses"]], [10, 34, 22, 90, 50]),
        ("Statement of Applicability", ["Control", "Title", "Applicable", "Status", "Justification", "Evidence"],
         [[a[0], a[1], "Yes" if a[2] == "Y" else "No", IMPL[a[3]][0], a[4], "; ".join(a[5])] for a in d["annex"]],
         [10, 40, 11, 20, 80, 45]),
        ("Nonconformities", ["Ref", "Grade", "Clause", "Requirement", "Objective evidence", "Root cause", "Correction",
                             "Corrective action", "Due"],
         [[n["id"], n["grade"], n["clause"], n["requirement"], n["evidence"], n["cause"], n["correction"],
           n["corrective"], n["due"]] for n in d["ncs"]], [8, 8, 22, 50, 50, 30, 40, 45, 8]),
        ("OFIs", ["Ref", "Clause / control", "Opportunity"], [list(o) for o in d["ofis"]], [8, 18, 100])])


def rmf_xlsx(d, path):
    fx = {s: f["id"] for f in d["findings"] for s in f["subs"]}
    workbook(path, [
        ("Subcategories", ["Subcategory", "Function", "Outcome", "Result", "Observation", "Evidence", "Finding"],
         [[sub_label(s[0]), FUNCS[s[0][:2]], s[1], RS[s[2]][0], s[3], "; ".join(s[4]), fx.get(s[0], "")]
          for s in d["subs"]], [13, 10, 60, 14, 70, 45, 8]),
        ("Findings", ["Ref", "Risk", "Title", "Condition", "Criteria", "Cause", "Effect", "Recommendation", "Response",
                      "Target", "Subcategories"],
         [[f["id"], f["risk"], f["title"], f["condition"], f["criteria"], f["cause"], f["effect"], f["recommendation"],
           f["response"], f["timing"], ", ".join(sub_label(s) for s in f["subs"])] for f in d["findings"]],
         [6, 9, 30, 45, 40, 25, 40, 50, 30, 9, 30])])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    iso, rmf, i27 = iso_load(), rmf_load(), i27_load()
    iso_pdf(iso, OUT / ISO_PDF)
    iso_xlsx(iso, OUT / ISO_XLSX)
    audit_pdf(i27, OUT / I27_PDF, I27_CFG)
    iso_xlsx(i27, OUT / I27_XLSX)
    rmf_pdf(rmf, OUT / RMF_PDF)
    rmf_xlsx(rmf, OUT / RMF_XLSX)
    for n in (ISO_PDF, ISO_XLSX, I27_PDF, I27_XLSX, RMF_PDF, RMF_XLSX):
        print("wrote", OUT / n)
    print("AI RMF overall", f"{rscore([s[2] for s in rmf['subs']]):.0%}")


if __name__ == "__main__":
    main()
