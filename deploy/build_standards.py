"""
build_standards.py - turn the standards write-ups (docs/standards/*.md) into website pages and PDFs.

The Markdown files in docs/standards/ are the single source of truth (they are also what GitHub shows). Run this
after editing one:

    python deploy/build_standards.py        (the PDFs need reportlab: pip install reportlab; run locally)

It writes site/standards.html (the list), one site/standard-<name>.html per standard and one
site/standards/<name>.pdf per standard. A test (tests/test_standards_pages.py) fails if the pages are out of date
or if a write-up names a file that doesn't exist, so the evidence can't quietly rot.

The write-ups use a small, fixed subset of Markdown: "# Title", a subtitle line, "## Section", "### Item",
"**Status: ...**", paragraphs, and an "Evidence:" line whose `backticked` repository paths become links to GitHub.
Everything is HTML-escaped first, so a write-up can never inject markup into a page.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import hashlib
import html
import importlib.util
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "standards"
SITE = ROOT / "site"
REPO = "https://github.com/mcunningham-infosec/tucker-payment-processing"

# Display order, page name and a one-line summary (shown on the list pages).
ORDER = [
    ("owasp-llm-top-10", "OWASP Top 10 for LLM Applications 2026", "Each of the ten AI risks, such as prompt injection, sensitive data disclosure and excessive agency, and the control that answers it."),
    ("owasp-agentic-top-10", "OWASP Top 10 for Agentic Applications 2026", "The risks of AI that uses tools and takes actions, from goal hijack to rogue agents, and why the site's three AI agents have agency without authority."),
    ("mitre-atlas", "MITRE ATLAS", "The attacker techniques that apply to the site's AI, from prompt injection to cost harvesting, and the defense against each."),
    ("nist-csf", "NIST Cybersecurity Framework (CSF) 2.0", "A profile across all six functions and 22 categories with tiers and the top gaps, plus the full assessment: a 21-page report, a 370-control workbook and the assessment plan."),
    ("nist-sp-800-53", "NIST SP 800-53 Revision 5", "A family-level profile across all 20 control families, from Access Control to Supply Chain Risk Management."),
    ("nist-rmf", "NIST Risk Management Framework (SP 800-37)", "The seven RMF steps, Prepare to Monitor, applied to the site, and where a federal assessor would want more."),
    ("nist-ai-rmf", "NIST AI Risk Management Framework", "How the AI chatbot's risks are governed, mapped, measured and managed across all 19 categories, plus the full assessment of all 72 subcategories."),
    ("nist-ai-600-1", "NIST AI 600-1: Generative AI Profile", "The twelve risks NIST names for generative AI, from confabulation to value chain risk, and how each is handled."),
    ("iso-42001", "ISO/IEC 42001:2023", "The AI management system behind the AI chatbot, plus a full audit report in certification format: every clause graded, all 38 Annex A controls and the nonconformities."),
    ("iso-23894", "ISO/IEC 23894:2023", "AI risk management: how the site's AI risks are identified, analyzed, treated and monitored, and the AI-specific risk sources."),
    ("iso-42005", "ISO/IEC 42005:2025", "An AI system impact assessment of the AI chatbot and the AI SOC: intended use, misuse, data, benefits, harms and residual risk."),
    ("eu-ai-act", "EU AI Act", "Where the AI chatbot sits in the EU's risk tiers, and the transparency duties that apply."),
    ("colorado-ai-laws", "Colorado AI laws: SB 26-189 and HB 26-1263", "Colorado's automated decision law, which replaced the Colorado AI Act, and its new chatbot law, both taking effect January 1, 2027."),
    ("model-risk-management", "Model Risk Management: SR 26-2 (formerly SR 11-7)", "The US banking agencies' model risk guidance, which now leaves generative AI out, applied to the site's AI the way a bank would."),
    ("pci-dss", "PCI DSS v4.0.1", "All twelve requirements for the store and support chat, starting with the biggest control: keeping card data out. Plus a full assessment in Report on Compliance format."),
    ("soc-2", "SOC 2 Trust Services Criteria", "A readiness review against the criteria a SOC 2 auditor tests, CC1 to CC9 plus the optional categories, and a full readiness report laid out like a SOC 2 Type 2 report."),
    ("iso-27001", "ISO/IEC 27001:2022", "The information security management system, plus a full audit report in certification format: every clause graded, all 93 Annex A controls and the nonconformities."),
    ("iso-27005", "ISO/IEC 27005:2022", "Information security risk management: context, assessment, treatment and monitoring, the process behind ISO/IEC 27001."),
]
STATUSES = ["Met", "Partly met", "Not applicable"]
CHIP = {"Met": "met", "Partly met": "partly", "Not applicable": "na"}

_spec = importlib.util.spec_from_file_location("build_policy_pages", ROOT / "deploy" / "build_policy_pages.py")
_policy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_policy)



def pdf_href(name: str) -> str:
    """Link to a standard's PDF, with a version taken from its source, so a cache can never serve an old PDF."""
    src = SRC / f"{name}.md"
    if not src.exists():
        return f"standards/{name}.pdf"
    return f"standards/{name}.pdf?v={hashlib.sha256(src.read_bytes()).hexdigest()[:10]}"

def _page(title: str, description: str, body: str, path: str = "") -> str:
    """A site page in the standard frame, with the standards stylesheet and the Standards tab marked as current."""
    out = _policy.page(title, description, body, path)
    out = out.replace('<a href="policies.html" aria-current="page">AI Policies</a>', '<a href="policies.html">AI Policies</a>', 1)
    out = out.replace('<a href="standards.html">Standards</a>', '<a href="standards.html" aria-current="page">Standards</a>', 1)
    return out.replace('<link rel="stylesheet" href="assets/tour.css',
                       f'<link rel="stylesheet" href="assets/standards.css?v={_policy.VERSION}">\n  <link rel="stylesheet" href="assets/tour.css', 1)


def parse(md: str) -> dict:
    """Split a write-up into title, subtitle and sections; each section has intro paragraphs and items."""
    lines = [l.rstrip() for l in md.strip().splitlines()]
    doc = {"title": lines[0].lstrip("# ").strip(), "subtitle": lines[1].strip(), "sections": []}
    section = item = None
    for line in lines[2:]:
        t = line.strip()
        if not t:
            continue
        if t.startswith("## "):
            section, item = {"heading": t[3:].strip(), "paras": [], "items": []}, None
            doc["sections"].append(section)
        elif t.startswith("### "):
            item = {"heading": t[4:].strip(), "status": "", "paras": [], "evidence": ""}
            section["items"].append(item)
        elif t.startswith("**Status:") and item is not None:
            item["status"] = t.strip("*").split(":", 1)[1].strip()
        elif t.startswith("Evidence:"):
            (item if item is not None else section)["evidence"] = t[len("Evidence:"):].strip()
        else:
            (item if item is not None else section)["paras"].append(t)
    return doc


def paths(text: str) -> list:
    """The repository paths named in `backticks`."""
    return [p for p in re.findall(r"`([^`]+)`", text) if "/" in p or p.endswith((".md", ".txt", ".py"))]


def inline(text: str) -> str:
    """Escape, then turn `repo/paths` into GitHub links and **bold** into <strong>."""
    out = html.escape(text, quote=False)

    def link(m):
        p = m.group(1)
        if p in paths(text):
            kind = "tree" if (ROOT / p).is_dir() else "blob"
            return f'<a href="{REPO}/{kind}/main/{p.rstrip("/")}"><code>{p}</code></a>'
        return f"<code>{p}</code>"

    out = re.sub(r"`([^`]+)`", link, out)
    # [text](assessments/file.pdf) and [text](https://...): site files and other sites open in a new tab, like every
    # other file and outside link on the site.
    out = re.sub(r"\[([^\]]+)\]\(((?:assessments/|https://)[^)\s]+)\)",
                 r'<a href="\2" target="_blank" rel="noopener noreferrer">\1</a>', out)
    return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", out)


def counts(doc: dict) -> dict:
    """How many items have each status."""
    c = {s: 0 for s in STATUSES}
    for sec in doc["sections"]:
        for it in sec["items"]:
            c[it["status"]] = c.get(it["status"], 0) + 1
    return c


# Notes that appear on a standard's web page only, not in its PDF, inserted after the named section.
# (The PDFs and formal reports stay exactly as issued; these add context for readers of the site.)
WEB_ONLY = {
    "pci-dss": ("About this document", """      <div class="req web-only" id="merchant-or-service-provider">
        <h3>Merchant or service provider? How the assessment was scoped</h3>
        <p>The PCI DSS assessment report treats Tucker Payment Processing as a <strong>merchant</strong>: a business that
          accepts cards for its own sales (here, Tucker's Treats orders). That is why requirement 12.9 is marked Not
          Applicable ("assessed as a merchant, not a service provider") and no service-provider-only requirement was tested.</p>
        <p>A real payment processor is a <strong>service provider</strong>: it stores, processes or transmits card data on
          behalf of other businesses, or can affect the security of their card data. The card brands set service provider
          levels by volume. A Level 1 service provider (more than 300,000 transactions a year) needs an annual Report on
          Compliance from a Qualified Security Assessor, on top of the quarterly external scans by an Approved Scanning
          Vendor that every assessed entity needs.</p>
        <p>Assessed as a service provider, these requirements would be added to the 63 already tested:</p>
        <ul>
          <li><strong>3.6.1.1</strong> A documented description of the cryptographic architecture: algorithms, protocols,
            keys, where each key is used and an inventory of HSMs and other cryptographic devices.</li>
          <li><strong>3.7.9</strong> Guidance for customers on transmitting, storing and updating any cryptographic keys
            shared with them.</li>
          <li><strong>8.2.3</strong> Unique authentication factors for each customer premises the provider can reach remotely.</li>
          <li><strong>8.3.10 and 8.3.10.1</strong> Where a password is the only factor for customer users, guidance on
            changing it and either a change at least every 90 days or dynamic analysis of account security.</li>
          <li><strong>11.4.6</strong> Penetration tests of segmentation controls at least every six months and after any
            change to them.</li>
          <li><strong>11.4.7</strong> Multi-tenant providers support their customers' external penetration testing.</li>
          <li><strong>11.5.1.1</strong> Intrusion detection or prevention that detects, alerts on and addresses covert
            malware communication channels.</li>
          <li><strong>12.4.1</strong> Executive management formally owns the protection of card data and the PCI DSS
            compliance program.</li>
          <li><strong>12.4.2 and 12.4.2.1</strong> Reviews at least every three months, by someone other than the person
            doing the task, that security procedures are being followed, documented with results and sign-off.</li>
          <li><strong>12.5.2.1</strong> PCI DSS scope documented and confirmed at least every six months and after any
            significant change.</li>
          <li><strong>12.5.3</strong> A significant change to the organization's structure triggers a documented review of
            its effect on scope and controls, reported to executive management.</li>
          <li><strong>12.9.1 and 12.9.2</strong> Written acknowledgment to customers of the provider's responsibility for
            their account data, and support for customers' requests about compliance status and who is responsible for which
            requirements.</li>
          <li><strong>Appendix A1</strong> Additional requirements for multi-tenant service providers, if the processor
            hosts customers' environments.</li>
        </ul>
        <p class="muted-line">This note is on the web page only. The PDF and the formal assessment report stay as issued,
          scoped as a merchant. Requirement numbers are from PCI DSS v4.0.1.</p>
      </div>"""),
}


# Standards that have a live audit in the AI GRC Platform. The write-up and its PDFs stay as issued; the button only
# takes the reader to the same audit, walked through stage by stage.
GRC_AUDIT = {"nist-csf": "csf", "nist-ai-rmf": "airmf", "iso-42001": "iso42001", "iso-27001": "iso27001",
             "pci-dss": "pci", "eu-ai-act": "euaia"}


def standard_page(name: str, doc: dict) -> str:
    """One write-up as a site page."""
    e = html.escape
    c = counts(doc)
    chips = " ".join(f'<span class="chip {CHIP[s]}">{c[s]} {e(s.lower())}</span>' for s in STATUSES if c[s])
    parts = ['    <section class="card policy standard">\n      <p class="crumb"><a href="standards.html">&larr; Standards</a></p>',
             f"      <h1>{e(doc['title'])}</h1>",
             f'      <p class="muted-line">{e(doc["subtitle"])}</p>',
             f'      <p class="std-summary">{chips} <a class="scan-all" href="{pdf_href(name)}">Download PDF</a>'
             + (f' <a class="grc-watch" href="grc.html?a={GRC_AUDIT[name]}">Watch this audit in the AI GRC Platform &#9654;</a>'
                if name in GRC_AUDIT else "") + '</p>']
    for sec in doc["sections"]:
        parts.append(f"      <h2>{e(sec['heading'])}</h2>")
        parts += [f"      <p>{inline(t)}</p>" for t in sec["paras"]]
        for it in sec["items"]:
            parts.append(f'      <div class="req"><h3>{e(it["heading"])} <span class="chip {CHIP.get(it["status"], "na")}">{e(it["status"])}</span></h3>')
            parts += [f"        <p>{inline(t)}</p>" for t in it["paras"]]
            parts.append("      </div>")
        if name in WEB_ONLY and WEB_ONLY[name][0] == sec["heading"]:
            parts.append(WEB_ONLY[name][1])
    parts.append('      <p class="muted-line source">Written by Michael Cunningham of Root Cause Associates; '
                 "a self-assessment, not an audit or certification.</p>\n    </section>")
    return _page(doc["title"], f"{doc['title']}: how Tucker Payment Processing (a fictional company) meets it, with evidence.",
                 "\n".join(parts), f"standard-{name}.html")


def index_page(docs: list) -> str:
    """The list of standards."""
    e = html.escape
    rows = []
    for name, title, summary, doc in docs:
        c = counts(doc)
        chips = " ".join(f'<span class="chip {CHIP[s]}">{c[s]} {e(s.lower())}</span>' for s in STATUSES if c[s])
        rows.append(f'        <li><a href="standard-{name}.html"><strong>{e(title)}</strong></a> &middot; <a href="{pdf_href(name)}">PDF</a><br>'
                    f'{e(summary)}<br>{chips}</li>')
    body = f"""    <section class="card intro standard">
      <h1>Built to recognized standards</h1>
      <p>For each standard, Michael Cunningham mapped every requirement to what the site actually does, with links to the
        code, configuration or test that proves it. Where the site falls short, or a one-person company can't show what
        a large one would, the write-up says so plainly. These are self-assessments, not audits or certifications.</p>
      <ul class="links policy-list">
{chr(10).join(rows)}
      </ul>
      <p class="muted-line">Each write-up is also in the code repository, in <a href="{REPO}/tree/main/docs/standards">docs/standards</a>.</p>
    </section>"""
    return _page("Standards", "How Tucker Payment Processing (a fictional company) maps to AI, security and payment standards.", body, "standards.html")


def load() -> list:
    """(name, title, summary, parsed doc) for every standard, in display order."""
    return [(n, t, s, parse((SRC / f"{n}.md").read_text(encoding="utf-8"))) for n, t, s in ORDER]


def build() -> dict:
    """Return {path: html} for every generated page (nothing is written)."""
    docs = load()
    out = {SITE / f"standard-{n}.html": standard_page(n, d) for n, _, _, d in docs}
    out[SITE / "standards.html"] = index_page(docs)
    return out


def pdf(name: str, doc: dict, path: pathlib.Path):
    """One write-up as a PDF, in the same style as the scan reports."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    BLUE, INK, MUTED, LINE = (colors.HexColor(c) for c in ("#1f5fbf", "#1b1f24", "#5b6470", "#d7dce2"))
    COLOR = {"Met": "#1e7d46", "Partly met": "#9a6700", "Not applicable": "#5b6470"}
    S = {k: ParagraphStyle(k, **v) for k, v in {
        "org": dict(fontName="Helvetica-Bold", fontSize=9, textColor=BLUE),
        "title": dict(fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=INK, spaceBefore=2),
        "sub": dict(fontName="Helvetica", fontSize=9.5, leading=13, textColor=MUTED, spaceAfter=4),
        "h2": dict(fontName="Helvetica-Bold", fontSize=12, textColor=BLUE, spaceBefore=12, spaceAfter=4, keepWithNext=1),
        "h3": dict(fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=INK, spaceBefore=8, spaceAfter=2),
        "body": dict(fontName="Helvetica", fontSize=9.3, leading=13.2, textColor=INK, spaceAfter=4),
        "ev": dict(fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED, spaceAfter=2),
        "small": dict(fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
    }.items()}

    def rl(text):
        """Our inline Markdown as ReportLab mini-markup (escaped first)."""
        t = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
        t = re.sub(r"\[([^\]]+)\]\((assessments/[^)\s]+)\)",
                   r'<link href="https://tuckerpaymentprocessing.com/\2" color="#1a4f8b"><u>\1</u></link>', t)
        t = re.sub(r"\[([^\]]+)\]\((https://[^)\s]+)\)", r'<link href="\2" color="#1a4f8b"><u>\1</u></link>', t)
        return re.sub(r"`([^`]+)`", r'<font name="Courier" size="8">\1</font>', t)

    c = counts(doc)
    summary = " &nbsp; ".join(f'<font color="{COLOR[s]}"><b>{c[s]} {s.lower()}</b></font>' for s in STATUSES if c[s])
    story = [Paragraph("Tucker Payment Processing &middot; Standards self-assessment by Michael Cunningham, Root Cause Associates", S["org"]),
             Paragraph(rl(doc["title"]), S["title"]), Paragraph(re.sub(r"(\w+) (\d{1,2}), (\d{4})", r"\1&nbsp;\2,&nbsp;\3", rl(doc["subtitle"])), S["sub"]),
             Paragraph(summary, S["body"])]
    for sec in doc["sections"]:
        # A section heading is never left alone at the foot of a page: it travels with its first paragraph or item.
        heading = [Paragraph(rl(sec["heading"]), S["h2"])]
        first = [Paragraph(rl(t), S["body"]) for t in sec["paras"][:1]]
        rest = [Paragraph(rl(t), S["body"]) for t in sec["paras"][1:]]
        # A section's Evidence line stays on the same page as the paragraph above it.
        ev = []  # Evidence lines are kept in the write-ups (and checked by tests) but not shown (Michael, Dec 4 2026)
        if rest:
            story.append(KeepTogether(heading + first) if first or not sec["items"] else heading[0])
            story += rest[:-1] + [KeepTogether(rest[-1:] + ev)]
        else:
            story.append(KeepTogether(heading + first + ev) if first or not sec["items"] else heading[0])
        lone_heading = not first
        for it in sec["items"]:
            head = Table([[Paragraph(rl(it["heading"]), S["h3"]),
                           Paragraph(f'<font color="{COLOR.get(it["status"], "#5b6470")}"><b>{rl(it["status"].upper())}</b></font>',
                                     ParagraphStyle("st", parent=S["h3"], alignment=2, fontSize=8.5))]],
                         colWidths=[5.4 * inch, 1.6 * inch])
            head.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.5, LINE), ("VALIGN", (0, 0), (-1, -1), "BOTTOM"),
                                      ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
            block = [head, Spacer(1, 3)] + [Paragraph(rl(t), S["body"]) for t in it["paras"]]
            if lone_heading:                      # heading followed directly by an item: keep them together
                story.pop()
                block = heading + block
                lone_heading = False
            story.append(KeepTogether(block))
    story += [Spacer(1, 10), Paragraph("Live site: https://tuckerpaymentprocessing.com", S["small"]),
              Paragraph("Written by Michael Cunningham of Root Cause Associates. A self-assessment, not an audit, certification "
                        "or legal opinion. Tucker Payment Processing is a fictional company and processes no real payments.", S["small"])]

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(0.75 * inch, 0.5 * inch, f"Tucker Payment Processing (fictional company) - {doc['title']} - self-assessment")
        canvas.drawRightString(7.75 * inch, 0.5 * inch, f"Page {d.page}")
        canvas.drawCentredString(4.25 * inch, 0.33 * inch, _policy.COPYRIGHT)
        canvas.restoreState()

    path.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(str(path), pagesize=letter, leftMargin=0.75 * inch, rightMargin=0.75 * inch, topMargin=0.7 * inch,
                      bottomMargin=0.8 * inch, title=doc["title"], author="Michael Cunningham", invariant=1,
                      subject="Tucker Payment Processing standards self-assessment", keywords=_policy.COPYRIGHT).build(story, onFirstPage=footer, onLaterPages=footer)


if __name__ == "__main__":
    for p, text in build().items():
        p.write_text(text, encoding="utf-8")
        print("wrote", p.relative_to(ROOT))
    if "--no-pdf" not in sys.argv:
        for n, _, _, d in load():
            pdf(n, d, SITE / "standards" / f"{n}.pdf")
            print("wrote", f"site/standards/{n}.pdf")
