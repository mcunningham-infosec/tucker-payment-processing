"""
build_csf_assessment.py - builds the full NIST CSF 2.0 assessment report (PDF) and control workbook (XLSX).

    python3 deploy/build_csf_assessment.py

Inputs (all in docs/assessments/nist-csf/):
  controls.txt     one line per SP 800-53 Rev 5 control in the Moderate and High baselines: the result, who is
                   responsible, how it was tested, what was found and the evidence
  reference.json   the baselines (from NIST's OSCAL content) and the CSF 2.0 to SP 800-53 mappings (from NIST's
                   CSF 2.0 Reference Tool)
  findings.json    the findings register: condition, criteria, cause, effect, recommendation, response
Outputs:
  site/assessments/nist-csf-2-assessment-report.pdf
  site/assessments/nist-csf-2-control-workbook.xlsx

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import pathlib
from collections import Counter, OrderedDict

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, NextPageTemplate, PageBreak, PageTemplate,
                                Paragraph, Spacer, Table, TableStyle)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "assessments" / "nist-csf"
OUT = ROOT / "site" / "assessments"
PDF_NAME = "nist-csf-2-assessment-report.pdf"
XLSX_NAME = "nist-csf-2-control-workbook.xlsx"
YEAR = "2026"

STATUS = OrderedDict([("S", "Satisfied"), ("I", "Inherited"), ("P", "Partially satisfied"),
                      ("O", "Other than satisfied"), ("NA", "Not applicable")])
SCORE = {"S": 1.0, "I": 1.0, "P": 0.5, "O": 0.0}
RESP = {"C": "Tucker", "SH": "Shared", "P": "Provider"}
METHOD = {"E": "Examine", "I": "Interview", "T": "Test"}
FAMILY = OrderedDict([
    ("ac", "Access Control"), ("at", "Awareness and Training"), ("au", "Audit and Accountability"),
    ("ca", "Assessment, Authorization and Monitoring"), ("cm", "Configuration Management"),
    ("cp", "Contingency Planning"), ("ia", "Identification and Authentication"), ("ir", "Incident Response"),
    ("ma", "Maintenance"), ("mp", "Media Protection"), ("pe", "Physical and Environmental Protection"),
    ("pl", "Planning"), ("ps", "Personnel Security"), ("ra", "Risk Assessment"),
    ("sa", "System and Services Acquisition"), ("sc", "System and Communications Protection"),
    ("si", "System and Information Integrity"), ("sr", "Supply Chain Risk Management")])
FUNCTIONS = OrderedDict([("GV", "Govern"), ("ID", "Identify"), ("PR", "Protect"), ("DE", "Detect"),
                         ("RS", "Respond"), ("RC", "Recover")])

# Palette: navy and teal on white, the way an advisory firm's report reads.
NAVY = colors.HexColor("#0B2545")
TEAL = colors.HexColor("#13607C")
LIGHT = colors.HexColor("#EEF3F7")
RULE = colors.HexColor("#C9D3DD")
INK = colors.HexColor("#1C2430")
GREY = colors.HexColor("#5B6673")
RESULT_COLOR = {"S": colors.HexColor("#2E7D4F"), "I": colors.HexColor("#3E7CB1"), "P": colors.HexColor("#C98A12"),
                "O": colors.HexColor("#B23A3A"), "NA": colors.HexColor("#8A939C")}
RISK_COLOR = {"High": colors.HexColor("#B23A3A"), "Moderate": colors.HexColor("#C98A12"),
              "Low": colors.HexColor("#3E7CB1")}


def code(cid: str) -> str:
    """ac-2.1 -> AC-2(1), the way SP 800-53 writes it."""
    fam, rest = cid.split("-", 1)
    if "." in rest:
        base, enh = rest.split(".")
        return f"{fam.upper()}-{base}({enh})"
    return f"{fam.upper()}-{rest}"


def load():
    ref = json.loads((SRC / "reference.json").read_text())
    findings = json.loads((SRC / "findings.json").read_text())
    rows = {}
    for line in (SRC / "controls.txt").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        cid, st, resp, meth, text, ev = line.split("|")
        rows[cid] = dict(id=cid, status=st, resp=resp, method=meth, text=text, evidence=ev)
    controls = []
    for cid, title, base in ref["controls"]:
        r = rows[cid]
        r.update(title=title, baseline="Moderate" if base == "M" else "High only", family=cid.split("-")[0])
        controls.append(r)
    fref = {}
    for f in findings:
        for c in f["controls"]:
            fref.setdefault(c, []).append(f["id"])
    for r in controls:
        r["findings"] = ", ".join(fref.get(r["id"], []))
    return ref, controls, findings


def score(items):
    vals = [SCORE[i] for i in items if i in SCORE]
    return sum(vals) / len(vals) if vals else None


def tier(s):
    if s is None:
        return "-"
    return "Tier 3 Repeatable" if s >= 0.85 else "Tier 2 Risk Informed" if s >= 0.6 else "Tier 1 Partial"


def rating(s):
    if s is None:
        return "Not rated"
    return ("Achieved" if s >= 0.85 else "Largely achieved" if s >= 0.65 else
            "Partially achieved" if s >= 0.35 else "Not achieved")


def profile(ref, controls):
    """Roll the control results up to CSF 2.0 subcategories, categories and functions."""
    by_id = {c["id"]: c for c in controls}
    subs = []
    for s in ref["subcategories"]:
        mapped = [c for c in s["controls"] if c in by_id]
        sc = score([by_id[c]["status"] for c in mapped])
        subs.append(dict(s, mapped=mapped, score=sc))
    cats = OrderedDict()
    for s in subs:
        cats.setdefault(s["cat"], []).append(s)
    # Subcategories that map only to organization-level (PM) controls take their category's average.
    for cat, items in cats.items():
        known = [i["score"] for i in items if i["score"] is not None]
        avg = sum(known) / len(known) if known else 0.5
        for i in items:
            if i["score"] is None:
                i["score"], i["derived"] = avg, True
    catrows = []
    for cat, items in cats.items():
        catrows.append(dict(id=cat, name=ref["categories"].get(cat, cat), fn=cat[:2],
                            score=sum(i["score"] for i in items) / len(items), n=len(items)))
    fnrows = []
    for fn, name in FUNCTIONS.items():
        cs = [c["score"] for c in catrows if c["fn"] == fn]
        fnrows.append(dict(id=fn, name=name, score=sum(cs) / len(cs), cats=len(cs)))
    return subs, catrows, fnrows


# ---------------------------------------------------------------- PDF report
SS = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=NAVY, spaceBefore=4,
                         spaceAfter=10),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=TEAL, spaceBefore=10,
                         spaceAfter=5),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, spaceAfter=6),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8, leading=10.5, textColor=INK),
    "smallb": ParagraphStyle("smallb", fontName="Helvetica-Bold", fontSize=8, leading=10.5, textColor=INK),
    "th": ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white),
    "tiny": ParagraphStyle("tiny", fontName="Helvetica", fontSize=7, leading=8.6, textColor=INK),
    "callout": ParagraphStyle("callout", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK),
    "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK,
                             leftIndent=12, bulletIndent=2, spaceAfter=3),
}


def P(text, style="body"):
    return Paragraph(text, SS[style])


def grid(data, widths, header=True, zebra=True, size=None):
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
          ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
          ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5)]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), NAVY)]
    if zebra:
        for i in range(1 if header else 0, len(data)):
            if i % 2 == 0:
                st.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    t.setStyle(TableStyle(st))
    return t


def th(cells):
    return [P(c, "th") for c in cells]


def callout(text, color=TEAL):
    t = Table([[P(text, "callout")]], colWidths=[6.9 * inch])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("LINEBEFORE", (0, 0), (0, -1), 3, color),
                           ("LEFTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 8),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    return t


def pill(text, color):
    return Paragraph(f'<font color="white"><b>{text}</b></font>',
                     ParagraphStyle("pill", fontName="Helvetica-Bold", fontSize=7.5, leading=9, backColor=color,
                                    borderPadding=(1.5, 3, 1.5, 3), alignment=TA_LEFT))


def family_chart(controls):
    fams = list(FAMILY)
    d = Drawing(6.9 * inch, 3.95 * inch)
    ch = HorizontalBarChart()
    ch.x, ch.y, ch.width, ch.height = 190, 28, 6.9 * inch - 210, 3.5 * inch
    vals = []
    for f in fams:
        s = score([c["status"] for c in controls if c["family"] == f])
        vals.append(round(100 * s) if s is not None else 0)
    ch.data = [list(reversed(vals))]
    ch.categoryAxis.categoryNames = [f"{f.upper()}  {FAMILY[f]}"[:42] for f in reversed(fams)]
    ch.categoryAxis.labels.fontName, ch.categoryAxis.labels.fontSize = "Helvetica", 7
    ch.categoryAxis.labels.boxAnchor = "e"
    ch.valueAxis.valueMin, ch.valueAxis.valueMax, ch.valueAxis.valueStep = 0, 100, 20
    ch.valueAxis.labels.fontName, ch.valueAxis.labels.fontSize = "Helvetica", 7
    ch.bars[0].fillColor = TEAL
    ch.bars[0].strokeColor = None
    ch.barLabelFormat = "%d%%"
    ch.barLabels.fontName, ch.barLabels.fontSize, ch.barLabels.dx = "Helvetica", 6.5, 10
    d.add(ch)
    d.add(String(190, 2, "Control implementation score (Satisfied and Inherited = 100%, Partially = 50%; "
                          "Not applicable excluded)", fontName="Helvetica", fontSize=6.5, fillColor=GREY))
    return d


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
    canvas.drawRightString(7.7 * inch, 10.55 * inch, "NIST CSF 2.0 Assessment Report  |  " + YEAR)
    canvas.line(0.8 * inch, 0.62 * inch, 7.7 * inch, 0.62 * inch)
    canvas.drawString(0.8 * inch, 0.45 * inch, "Self-assessment of a fictional company's live demonstration "
                                               "system. Not an independent audit or attestation.")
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
    canvas.drawString(0.9 * inch, 7.2 * inch, "NIST Cybersecurity")
    canvas.drawString(0.9 * inch, 6.72 * inch, "Framework 2.0 Assessment")
    canvas.setFont("Helvetica", 13)
    canvas.drawString(0.9 * inch, 6.2 * inch, "Current and target profile, with control testing against the")
    canvas.drawString(0.9 * inch, 5.95 * inch, "NIST SP 800-53 Rev. 5 Moderate and High baselines")
    canvas.setFont("Helvetica", 10)
    y = 2.6 * inch
    for label, val in [("Assessment type", "Self-assessment (first-party)"), ("Prepared by", "Michael Cunningham"),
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


def build_pdf(ref, controls, findings, subs, cats, fns, path):
    doc = BaseDocTemplate(str(path), pagesize=letter, leftMargin=0.8 * inch, rightMargin=0.8 * inch,
                          topMargin=0.85 * inch, bottomMargin=0.8 * inch,
                          title="NIST CSF 2.0 Assessment Report - Tucker Payment Processing",
                          author="Michael Cunningham", subject="NIST CSF 2.0 and SP 800-53 Rev. 5 assessment")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f")
    doc.addPageTemplates([PageTemplate("cover", [frame], onPage=on_cover),
                          PageTemplate("body", [frame], onPage=on_page)])
    W = doc.width
    st = Counter(c["status"] for c in controls)
    mod = [c for c in controls if c["baseline"] == "Moderate"]
    hi = [c for c in controls if c["baseline"] != "Moderate"]
    stm, sth = Counter(c["status"] for c in mod), Counter(c["status"] for c in hi)
    applicable = len(controls) - st["NA"]
    overall = score([c["status"] for c in controls])
    tiers = sorted({tier(f["score"]) for f in fns})
    t_lo, t_hi = tiers[0].split(" ")[0] + " " + tiers[0].split(" ")[1], tiers[-1].split(" ")[0] + " " + tiers[-1].split(" ")[1]
    S = [NextPageTemplate("body"), PageBreak()]

    # Contents
    S += [P("Contents", "h1")]
    toc = [("1", "Executive summary"), ("2", "Scope, categorization and approach"), ("3", "Control testing results"),
           ("4", "CSF 2.0 current and target profile"), ("5", "Findings and recommendations"),
           ("6", "Remediation roadmap"), ("A", "Shared responsibility and inherited controls"),
           ("B", "Control-by-control results (all 370 controls)"), ("C", "Rating definitions and method")]
    S.append(grid([[P(f"<b>{n}</b>"), P(t)] for n, t in toc], [0.5 * inch, W - 0.5 * inch], header=False))
    S.append(Spacer(1, 14))
    S.append(callout("<b>Companion workbook.</b> Every control result, its test method, the evidence examined and its "
                     "mapping to CSF 2.0 subcategories is in the control workbook "
                     f"(<i>{XLSX_NAME}</i>), published alongside this report."))
    S.append(PageBreak())

    # 1 Executive summary
    S += [P("1  Executive summary", "h1"),
          P("Tucker Payment Processing engaged this assessment to establish its current cybersecurity posture against "
            "the NIST Cybersecurity Framework (CSF) 2.0, to set a target profile and to test the underlying controls "
            "against NIST SP 800-53 Revision 5. The system was categorized Moderate under FIPS 199, so the Moderate "
            "baseline (287 controls) is the required set; the 83 additional High-baseline controls were also tested "
            "to show the distance to a High posture."),
          callout(f"<b>Overall conclusion.</b> Technical controls are strong and largely automated: identity, "
                  f"boundary protection, configuration management, encryption and monitoring are built into code and "
                  f"verified on every change. The gaps are in the areas a one-person company finds hardest: "
                  f"separation of duties, a written and tested incident response plan, contingency planning with "
                  f"backups, log retention and independent assessment. Overall implementation score: "
                  f"<b>{overall:.0%}</b> of applicable controls. Current profile: <b>{t_lo} to {t_hi}</b> by function, "
                  f"against a target of Tier 3 (Repeatable) across all six functions.")]
    S.append(Spacer(1, 8))
    kpi = [th(["Measure", "Moderate baseline", "High-only controls", "Total"])]
    for k, lab in [("S", "Satisfied"), ("I", "Inherited from providers"), ("P", "Partially satisfied"),
                   ("O", "Other than satisfied"), ("NA", "Not applicable")]:
        kpi.append([P(lab), P(str(stm[k])), P(str(sth[k])), P(f"<b>{st[k]}</b>")])
    kpi.append([P("<b>Controls tested</b>"), P(f"<b>{len(mod)}</b>"), P(f"<b>{len(hi)}</b>"),
                P(f"<b>{len(controls)}</b>")])
    kpi.append([P("Implementation score"), P(f"{score([c['status'] for c in mod]):.0%}"),
                P(f"{score([c['status'] for c in hi]):.0%}"), P(f"<b>{overall:.0%}</b>")])
    S.append(grid(kpi, [2.6 * inch, 1.45 * inch, 1.45 * inch, 1.4 * inch]))
    S += [P("Current and target profile by CSF function", "h2")]
    fr = [th(["Function", "Score", "Current tier", "Target tier", "Gap"])]
    for f in fns:
        cur = tier(f["score"])
        fr.append([P(f"<b>{f['name']}</b> ({f['id']})"), P(f"{f['score']:.0%}"), P(cur), P("Tier 3 Repeatable"),
                   P("Met" if cur.startswith("Tier 3") else "One tier")])
    S.append(grid(fr, [1.7 * inch, 0.8 * inch, 1.6 * inch, 1.6 * inch, 1.2 * inch]))
    S += [P(f"Priority findings ({len(findings)} in total: {sum(f['risk']=='High' for f in findings)} high, {sum(f['risk']=='Moderate' for f in findings)} moderate, {sum(f['risk']=='Low' for f in findings)} low; see section 5)", "h2")]
    pf = [th(["Ref", "Risk", "Finding", "Target"])]
    for f in findings[:4]:
        pf.append([P(f["id"]), pill(f["risk"], RISK_COLOR[f["risk"]]), P(f["title"]), P(f["timing"])])
    S.append(grid(pf, [0.6 * inch, 0.9 * inch, 4.3 * inch, 1.1 * inch]))

    S.append(PageBreak())

    # 2 Scope
    S += [P("2  Scope, categorization and approach", "h1"), P("System in scope", "h2"),
          P("The Tucker Payment Processing website and its supporting infrastructure: a public website and demo store, "
            "an AI customer-support chatbot (Google Gemini) with read-only tools, an attack simulator and an AI "
            "security analyst (the AI SOC), one Ubuntu virtual machine in Google Cloud running Apache, a Python "
            "application and PostgreSQL, a separate staging environment, Cloudflare (DNS, TLS, web protection), "
            "GitHub (source, CI, code and dependency scanning) and Resend (alert email). All customer and card data "
            "is fictional and is reset nightly."),
          P("Security categorization (FIPS 199)", "h2")]
    cat_t = [th(["Objective", "Impact", "Rationale"]),
             [P("Confidentiality"), P("<b>Moderate</b>"), P("Card and account data is fictional, but the system is "
                                                          "built and operated as a payments company's would be; "
                                                          "disclosure of real visitor data (IP addresses, chat "
                                                          "content) would have a serious adverse effect.")],
             [P("Integrity"), P("<b>Moderate</b>"), P("Tampering with the AI's guardrails, the published policies or "
                                                      "the site would mislead visitors and damage trust.")],
             [P("Availability"), P("<b>Low</b>"), P("A demonstration system: an outage is inconvenient, not harmful.")],
             [P("<b>Overall</b>"), P("<b>Moderate</b>"), P("High-water mark. Moderate baseline selected (PL-10) and "
                                                          "tailored control by control (PL-11).")]]
    S.append(grid(cat_t, [1.3 * inch, 0.9 * inch, W - 2.2 * inch]))
    S += [P("Approach", "h2"),
          P("Controls were assessed using the SP 800-53A methods: <b>Examine</b> (configuration files, code, policies, "
            "scan reports and logs in the repository and on the live system), <b>Interview</b> (the system owner) and "
            "<b>Test</b> (automated test suite, live attack runs and independent external scans). Each control "
            "received one result from the scale in Appendix C. Results were then rolled up to the CSF 2.0 "
            "subcategories using NIST's own CSF 2.0 to SP 800-53 Rev. 5.1.1 informative references, giving a scored "
            "current profile per category and function."),
          P("The assessment followed the standard engagement life cycle: planning and scoping, categorization, "
            "evidence collection, interviews, testing, analysis, findings, management response and readout."),
          P("Limitations", "h2"),
          P("This is a first-party self-assessment: the assessor also designed and operates the system, so it is not "
            "independent (finding F-05). Provider controls were accepted on the basis of the providers' public "
            "attestations rather than tested. Organization-level program management (PM) controls sit outside the "
            "system baselines; CSF subcategories that map only to them inherit their category's average and are "
            "marked as derived in the workbook.")]
    S.append(PageBreak())

    # 3 Results
    S += [P("3  Control testing results", "h1"),
          P(f"{len(controls)} controls and control enhancements were tested: {len(mod)} in the Moderate baseline and "
            f"{len(hi)} that appear only in the High baseline. {applicable} were applicable after tailoring."),
          family_chart(controls), Spacer(1, 8), P("Results by control family", "h2")]
    ft = [th(["Family", "Tested", "Sat.", "Inh.", "Part.", "Other", "N/A", "Score"])]
    for f, name in FAMILY.items():
        cs = [c["status"] for c in controls if c["family"] == f]
        k = Counter(cs)
        s = score(cs)
        ft.append([P(f"<b>{f.upper()}</b> {name}", "small"), P(str(len(cs)), "small"), P(str(k["S"]), "small"),
                   P(str(k["I"]), "small"), P(str(k["P"]), "small"), P(str(k["O"]), "small"),
                   P(str(k["NA"]), "small"), P(f"{s:.0%}" if s is not None else "n/a", "smallb")])
    ft.append([P("<b>Total</b>", "small")] + [P(f"<b>{v}</b>", "small") for v in
                                               [len(controls), st["S"], st["I"], st["P"], st["O"], st["NA"],
                                                f"{overall:.0%}"]])
    S.append(grid(ft, [2.75 * inch] + [0.59 * inch] * 7))
    S.append(Spacer(1, 6))
    S.append(callout("<b>Reading the families.</b> Physical and environmental protection (PE) and media sanitization "
                     "are inherited in full from Google Cloud. Personnel security and several training controls are "
                     "not applicable to a one-person company. The lowest-scoring families, contingency planning (CP) "
                     "and incident response (IR), drive findings F-02 and F-03."))
    S.append(PageBreak())

    # 4 Profile
    S += [P("4  CSF 2.0 current and target profile", "h1"),
          P("Each CSF 2.0 category is scored from the controls mapped to its subcategories. The target profile is "
            "Tier 3 (Repeatable) for every function: practices formally approved, consistently applied and updated "
            "as risk changes. Tier ratings here describe the rigor of practice, not compliance.")]
    ct = [th(["Category", "Subcats", "Score", "Current", "Target"])]
    for fn, name in FUNCTIONS.items():
        ct.append([P(f"<b>{name.upper()} ({fn})</b>", "small"), "", "", "", ""])
        for c in [c for c in cats if c["fn"] == fn]:
            ct.append([P(f"{c['id']}  {c['name']}", "small"), P(str(c["n"]), "small"), P(f"{c['score']:.0%}", "small"),
                       P(rating(c["score"]), "small"), P("Achieved", "small")])
    t = grid(ct, [3.2 * inch, 0.65 * inch, 0.65 * inch, 1.35 * inch, 1.05 * inch], zebra=False)
    extra = []
    for i, row in enumerate(ct):
        if row[1] == "":
            extra += [("BACKGROUND", (0, i), (-1, i), LIGHT), ("SPAN", (0, i), (-1, i))]
    t.setStyle(TableStyle(extra))
    S.append(t)
    S.append(PageBreak())

    # 5 Findings
    S += [P("5  Findings and recommendations", "h1"),
          P("Each finding follows the condition, criteria, cause and effect format, with a recommendation and "
            "management's response. Risk ratings consider likelihood and impact for this system as categorized.")]
    for f in findings:
        rc = RISK_COLOR[f["risk"]].hexval().replace("0x", "#")
        rows = [[P(f"<b>{f['id']}  {f['title']}</b>&nbsp;&nbsp;&nbsp;<font color='{rc}' size='8'><b>"
                   f"{f['risk'].upper()} RISK</b></font>", "body"), ""]]
        for lab, key in [("Condition", "condition"), ("Criteria", "criteria"), ("Cause", "cause"), ("Effect", "effect"),
                         ("Recommendation", "recommendation"), ("Management response", "response")]:
            rows.append([P(f"<b>{lab}</b>", "small"), P(f[key], "small")])
        rows.append([P("<b>Target</b>", "small"), P(f["timing"], "small")])
        rows.append([P("<b>Related</b>", "small"),
                     P("SP 800-53: " + ", ".join(code(c) for c in f["controls"]) + "<br/>CSF 2.0: " +
                       ", ".join(f["csf"]), "small")])
        t = Table(rows, colWidths=[1.35 * inch, W - 1.35 * inch])
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, RULE), ("LINEBELOW", (0, 0), (-1, 0), 0.6, RULE),
                               ("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("SPAN", (0, 0), (-1, 0)),
                               ("LINEBEFORE", (0, 0), (0, -1), 3, RISK_COLOR[f["risk"]]),
                               ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                               ("LEFTPADDING", (0, 0), (-1, -1), 7)]))
        S += [KeepTogether([t]), Spacer(1, 9)]
    S.append(PageBreak())

    # 6 Roadmap
    S += [P("6  Remediation roadmap", "h1"),
          P("Findings are sequenced by risk and effort. The 30- and 90-day items close most of the gap to the Tier 3 "
            "target, because they turn practices that already work into documented, reviewed and tested ones. In "
            "Recover, an alternate processing site is not justified for a demonstration system and that residual "
            "risk is accepted.")]
    for window in ["30 days", "90 days", "180 days"]:
        items = [f for f in findings if f["timing"] == window]
        S.append(P(f"Within {window}", "h2"))
        S.append(grid([th(["Ref", "Risk", "Action"])] +
                      [[P(f["id"]), pill(f["risk"], RISK_COLOR[f["risk"]]), P(f["recommendation"], "small")]
                       for f in items], [0.6 * inch, 0.9 * inch, W - 1.5 * inch]))
    S.append(PageBreak())

    # Appendix A
    S += [P("Appendix A  Shared responsibility and inherited controls", "h1"),
          P("Cloud and edge providers carry part of the control burden. Inherited controls were accepted on the basis "
            "of the providers' published attestations (for Google Cloud, including its FedRAMP High authorization); "
            "shared controls split implementation between Tucker and the provider.")]
    rc = Counter(c["resp"] for c in controls if c["status"] != "NA")
    S.append(grid([th(["Responsibility", "Controls", "Examples"]),
                   [P("Tucker"), P(str(rc["C"])), P("Application guardrails, database roles, firewall rules, "
                                                     "configuration, logging, monitoring, testing", "small")],
                   [P("Shared"), P(str(rc["SH"])), P("Admin authentication (Google identity plus 2-step "
                                                      "verification, Tucker's IAP rules), encryption in transit "
                                                      "(Cloudflare and Apache), denial of service protection", "small")],
                   [P("Provider (inherited)"), P(str(rc["P"])), P("Physical and environmental protection, media "
                                                                   "sanitization, hardware supply chain, provider "
                                                                   "network redundancy", "small")]],
                  [1.6 * inch, 0.9 * inch, W - 2.5 * inch]))
    S.append(PageBreak())

    # Appendix B
    S += [P("Appendix B  Control-by-control results", "h1"),
          P("All 370 controls. The assessment narrative and evidence for each are in the control workbook.", "small"),
          Spacer(1, 4)]
    data = [th(["Control", "Title", "Baseline", "Result", "Resp.", "Finding"])]
    for c in controls:
        data.append([P(f"<b>{code(c['id'])}</b>", "tiny"), P(c["title"], "tiny"), P(c["baseline"], "tiny"),
                     P(f'<font color="{RESULT_COLOR[c["status"]].hexval().replace("0x", "#")}"><b>'
                       f'{STATUS[c["status"]]}</b></font>', "tiny"), P(RESP[c["resp"]], "tiny"),
                     P(c["findings"], "tiny")])
    t = Table(data, colWidths=[0.8 * inch, 2.75 * inch, 0.75 * inch, 1.2 * inch, 0.65 * inch, 0.75 * inch],
              repeatRows=1)
    sty = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 0), (-1, -1), 0.3, RULE),
           ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
           ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i in range(2, len(data), 2):
        sty.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    t.setStyle(TableStyle(sty))
    S.append(t)
    S.append(PageBreak())

    # Appendix C
    S += [P("Appendix C  Rating definitions and method", "h1"), P("Control results", "h2")]
    S.append(grid([th(["Result", "Meaning"]),
                   [P("Satisfied"), P("The control is implemented as intended and evidence supports it.", "small")],
                   [P("Inherited"), P("Provided by a cloud or edge provider and accepted on its attestation.",
                                      "small")],
                   [P("Partially satisfied"), P("Implemented in part, or implemented but not documented, reviewed or "
                                                "tested as the control requires.", "small")],
                   [P("Other than satisfied"), P("Not implemented, or implemented with a gap that defeats its "
                                                 "purpose (SP 800-53A terminology).", "small")],
                   [P("Not applicable"), P("Does not apply to this system after tailoring; the reason is recorded "
                                           "for each control.", "small")]], [1.6 * inch, W - 1.6 * inch]))
    S += [P("Scoring and tiers", "h2"),
          P("Satisfied and inherited controls score 100%, partially satisfied 50% and other than satisfied 0%; not "
            "applicable controls are excluded. Category results: Achieved (85% and above), Largely achieved "
            "(65 to 84%), Partially achieved (35 to 64%), Not achieved (below 35%). Function tiers: Tier 3 Repeatable "
            "(85% and above), Tier 2 Risk Informed (60 to 84%), Tier 1 Partial (below 60%)."),
          P("Sources", "h2"),
          P("NIST CSF 2.0 (CSWP 29); NIST SP 800-53 Rev. 5 and the SP 800-53B Moderate and High baselines (NIST OSCAL "
            "content); NIST SP 800-53A Rev. 5 assessment methods; NIST CSF 2.0 Reference Tool informative references "
            "to SP 800-53 Rev. 5.1.1; FIPS 199.", "small")]
    doc.build(S)


# ---------------------------------------------------------------- workbook
def build_xlsx(ref, controls, findings, subs, cats, fns, path):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    hdr_fill = PatternFill("solid", fgColor="0B2545")
    hdr_font = Font(bold=True, color="FFFFFF", name="Calibri", size=10)
    thin = Border(bottom=Side(style="thin", color="C9D3DD"))
    wrap = Alignment(wrap_text=True, vertical="top")
    fills = {"Satisfied": "DCEFE3", "Inherited": "DDE8F4", "Partially satisfied": "FBEBCB",
             "Other than satisfied": "F5D5D5", "Not applicable": "ECEEF0"}

    def sheet(ws, headers, rows, widths):
        ws.append(headers)
        for c in ws[1]:
            c.fill, c.font, c.alignment = hdr_fill, hdr_font, Alignment(wrap_text=True, vertical="center")
        for r in rows:
            ws.append(r)
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
        for row in ws.iter_rows(min_row=2):
            for c in row:
                c.alignment, c.border = wrap, thin
                c.font = Font(name="Calibri", size=10)
        ws.freeze_panes = "B2"
        ws.auto_filter.ref = ws.dimensions
        ws.row_dimensions[1].height = 30

    ws = wb.active
    ws.title = "Read me"
    lines = [("NIST CSF 2.0 Assessment - Control Workbook", True), ("Tucker Payment Processing (fictional company, "
             "live system)  |  Self-assessment  |  " + YEAR, False), ("", False),
             ("System categorization (FIPS 199): Moderate (C: Moderate, I: Moderate, A: Low)", False),
             ("Baselines tested: SP 800-53 Rev. 5 Moderate (287) plus High-only (83) = 370 controls", False),
             ("Methods: Examine, Interview, Test (SP 800-53A)", False), ("", False),
             ("Sheets", True), ("Summary - results by family and baseline", False),
             ("CSF Profile - current profile by CSF 2.0 subcategory, rolled up from mapped controls", False),
             ("Control Testing - every control with result, method, narrative, evidence and CSF mapping", False),
             ("Findings (POA&M) - findings register with risk, recommendation, owner response and target", False),
             ("", False), ("Companion report: " + PDF_NAME, False)]
    for text, bold in lines:
        ws.append([text])
        ws.cell(ws.max_row, 1).font = Font(name="Calibri", size=14 if bold and ws.max_row == 1 else 11, bold=bold,
                                           color="0B2545" if bold else "1C2430")
    ws.column_dimensions["A"].width = 110

    ws = wb.create_sheet("Summary")
    rows = []
    for f, name in FAMILY.items():
        cs = [c["status"] for c in controls if c["family"] == f]
        k = Counter(cs)
        s = score(cs)
        rows.append([f.upper(), name, len(cs), k["S"], k["I"], k["P"], k["O"], k["NA"],
                     round(s, 3) if s is not None else None])
    sheet(ws, ["Family", "Name", "Tested", "Satisfied", "Inherited", "Partially", "Other than satisfied",
               "Not applicable", "Score"], rows, [8, 40, 9, 10, 10, 10, 12, 12, 9])
    for r in ws.iter_rows(min_row=2, min_col=9, max_col=9):
        r[0].number_format = "0%"
    ws.append([])
    ws.append(["", "CSF function", "Score", "Current tier", "Target tier"])
    for c in ws[ws.max_row]:
        if c.value:
            c.fill, c.font = hdr_fill, hdr_font
    for f in fns:
        ws.append(["", f"{f['name']} ({f['id']})", round(f["score"], 3), tier(f["score"]), "Tier 3 Repeatable"])
        ws.cell(ws.max_row, 3).number_format = "0%"

    ws = wb.create_sheet("CSF Profile")
    by_id = {c["id"]: c for c in controls}
    rows = []
    for s in subs:
        rows.append([FUNCTIONS[s["fn"]], s["cat"], ref["categories"].get(s["cat"], ""), s["id"], s["text"],
                     ", ".join(code(c) for c in s["mapped"]) or "(organization-level PM controls only)",
                     round(s["score"], 3), rating(s["score"]), "Derived from category" if s.get("derived") else
                     "Mapped controls", "Achieved"])
    sheet(ws, ["Function", "Category", "Category name", "Subcategory", "Outcome", "Mapped SP 800-53 controls "
               "(in scope)", "Score", "Current", "Basis", "Target"], rows, [11, 9, 28, 11, 50, 40, 8, 17, 18, 11])
    for r in ws.iter_rows(min_row=2, min_col=7, max_col=7):
        r[0].number_format = "0%"

    ws = wb.create_sheet("Control Testing")
    csf_by_ctl = {}
    for s in subs:
        for c in s["mapped"]:
            csf_by_ctl.setdefault(c, []).append(s["id"])
    rows = []
    for c in controls:
        rows.append([code(c["id"]), FAMILY[c["family"]], c["title"], c["baseline"], RESP[c["resp"]],
                     ", ".join(METHOD[m] for m in c["method"].split(",")), STATUS[c["status"]], c["text"],
                     c["evidence"], ", ".join(csf_by_ctl.get(c["id"], [])), c["findings"]])
    sheet(ws, ["Control", "Family", "Title", "Baseline", "Responsibility", "Test method", "Result",
               "Assessment narrative", "Evidence examined", "CSF 2.0 subcategories", "Finding"], rows,
          [11, 22, 30, 11, 12, 16, 17, 70, 40, 26, 9])
    for row in ws.iter_rows(min_row=2, min_col=7, max_col=7):
        row[0].fill = PatternFill("solid", fgColor=fills[row[0].value])
        row[0].font = Font(name="Calibri", size=10, bold=True)
    dv = DataValidation(type="list", formula1='"' + ",".join(STATUS.values()) + '"', allow_blank=False)
    ws.add_data_validation(dv)
    dv.add(f"G2:G{ws.max_row}")

    ws = wb.create_sheet("Findings (POA&M)")
    rows = [[f["id"], f["title"], f["risk"], f["condition"], f["criteria"], f["cause"], f["effect"],
             f["recommendation"], f["response"], "System owner", f["timing"], "Open",
             ", ".join(code(c) for c in f["controls"]), ", ".join(f["csf"])] for f in findings]
    sheet(ws, ["Ref", "Finding", "Risk", "Condition", "Criteria", "Cause", "Effect", "Recommendation",
               "Management response", "Owner", "Target", "Status", "SP 800-53", "CSF 2.0"], rows,
          [7, 30, 10, 45, 40, 30, 40, 50, 40, 13, 10, 9, 26, 22])
    for row in ws.iter_rows(min_row=2, min_col=3, max_col=3):
        row[0].fill = PatternFill("solid", fgColor={"High": "F5D5D5", "Moderate": "FBEBCB", "Low": "DDE8F4"}[
            row[0].value])
    wb.properties.creator = "Michael Cunningham"
    wb.properties.title = "NIST CSF 2.0 Assessment - Control Workbook"
    wb.save(path)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    ref, controls, findings = load()
    subs, cats, fns = profile(ref, controls)
    build_pdf(ref, controls, findings, subs, cats, fns, OUT / PDF_NAME)
    build_xlsx(ref, controls, findings, subs, cats, fns, OUT / XLSX_NAME)
    print("wrote", OUT / PDF_NAME)
    print("wrote", OUT / XLSX_NAME)
    for f in fns:
        print(f"  {f['id']} {f['score']:.0%} {tier(f['score'])}")


if __name__ == "__main__":
    main()
