"""
build_governance.py - turn the AI governance program (docs/governance/*.md) into website pages and PDFs.

The Markdown files in docs/governance/ are the single source of truth (they are also what GitHub shows). They are
the company's internal AI governance documents: the AI policy, acceptable use standard, approved tools, use-case
inventory, intake and tiering procedure and risk assessments. They are kept out of policies/ on purpose, so the
AI chatbot does not answer from internal governance documents. Run this after editing one:

    python deploy/build_governance.py        (the PDFs need reportlab; run locally; --no-pdf to skip them)

It writes site/governance.html (the list), one site/governance-<name>.html per document and one
site/governance/<name>.pdf per document. A test (tests/test_governance_pages.py) fails if the pages are out of date.

The documents use the same small Markdown subset as the policies: "# Title", a subtitle line, "## Section" and
paragraphs. Everything is HTML-escaped, so a document can never inject markup into a page.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import html
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "governance"
SITE = ROOT / "site"
GITHUB = "https://github.com/mcunningham-infosec/tucker-payment-processing/blob/main/docs/governance/"

_spec = importlib.util.spec_from_file_location("build_policy_pages", ROOT / "deploy" / "build_policy_pages.py")
_policy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_policy)

# Display order, document id and a one-line summary (shown on the list page).
ORDER = [
    ("ai-governance-policy", "TPP-AI-00", "The top-level AI policy: principles, roles, the AI life cycle from intake to retirement, third-party AI, incidents and training."),
    ("ai-acceptable-use-standard", "TPP-AI-02", "What staff may and may not do with AI: approved tools, which data can go into which tool, prohibited uses, human review and AI-assisted coding."),
    ("approved-ai-tools", "TPP-AI-03", "The AI tools approved for company work, the uses and data each is approved for, and the conditions attached."),
    ("ai-use-case-inventory", "TPP-AI-04", "The register of every AI system the company builds or uses, how it was discovered, and each one's owner, data, tier and controls."),
    ("ai-intake-and-risk-tiering", "TPP-AI-05", "The one door for new AI: the intake request, the tiering questionnaire and how deep each tier's assessment goes."),
    ("ai-risk-assessments", "TPP-AI-06", "Risk-by-risk assessments of the AI chatbot, the AI SOC, the AI GRC analyst and AI-assisted development, with inherent and residual scores."),
]


def doc_page(src: str, p: dict) -> str:
    """One governance document as a site page."""
    e = html.escape
    parts = ['    <section class="card policy">\n      <p class="crumb"><a href="governance.html">&larr; AI governance program</a></p>',
             f"      <h1>{e(p['title'])}</h1>"]
    if p["subtitle"]:
        parts.append(f'      <p class="muted-line">{e(p["subtitle"])}</p>')
    parts.append(f'      <p><a class="scan-all" href="governance/{src}.pdf">Download PDF</a></p>')
    for heading, paras in p["sections"]:
        parts.append(f"      <h2>{e(heading)}</h2>")
        parts.extend(f"      <p>{e(t)}</p>" for t in paras)
    parts.append(f'      <p class="muted-line source">This page is generated from <a href="{GITHUB}{src}.md">docs/governance/{src}.md</a>. '
                 "Written by Michael Cunningham of Root Cause Associates for a fictional company.</p>\n    </section>")
    return _policy.page(p["title"], f"{p['title']} of Tucker Payment Processing (a fictional company).",
                        "\n".join(parts), f"governance-{src}.html")


def index_page(items) -> str:
    """The list of governance documents."""
    e = html.escape
    rows = "\n".join(f'        <li><a href="governance-{src}.html"><strong>{e(p["title"])}</strong></a> ({e(doc_id)}) &middot; '
                     f'<a href="governance/{src}.pdf">PDF</a><br>{e(summary)}</li>'
                     for src, doc_id, p, summary in items)
    body = f"""    <section class="card intro">
      <p class="crumb"><a href="policies.html">&larr; AI Policies</a></p>
      <h1>AI governance program</h1>
      <p>The customer-facing policies say what the AI does for visitors. These are the documents behind them: how the
        company decides which AI it builds, buys and uses, who owns it, and how its risks are found, treated and
        monitored. They are built to ISO/IEC 42001, use the NIST AI Risk Management Framework as the risk method and
        map to the EU AI Act.</p>
      <ul class="links policy-list">
{rows}
      </ul>
      <p class="muted-line">Each document is also in the code repository, in
        <a href="https://github.com/mcunningham-infosec/tucker-payment-processing/tree/main/docs/governance">docs/governance</a>.</p>
    </section>"""
    return _policy.page("AI governance program", "The internal AI governance documents of Tucker Payment Processing (a fictional company).",
                        body, "governance.html")


def load() -> list:
    return [(src, doc_id, _policy.parse((SRC / f"{src}.md").read_text(encoding="utf-8")), summary) for src, doc_id, summary in ORDER]


def build() -> dict:
    """Return {path: html} for every generated page (nothing is written)."""
    items = load()
    out = {SITE / f"governance-{src}.html": doc_page(src, p) for src, _id, p, _s in items}
    out[SITE / "governance.html"] = index_page(items)
    return out


def pdf(src: str, p: dict, path: pathlib.Path):
    """One governance document as a PDF, in the same style as the policies and standards write-ups."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    BLUE, INK, MUTED = (colors.HexColor(c) for c in ("#1f5fbf", "#1b1f24", "#5b6470"))
    S = {k: ParagraphStyle(k, **v) for k, v in {
        "org": dict(fontName="Helvetica-Bold", fontSize=9, textColor=BLUE),
        "title": dict(fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=INK, spaceBefore=2),
        "sub": dict(fontName="Helvetica", fontSize=9.5, leading=13, textColor=MUTED, spaceAfter=4),
        "h2": dict(fontName="Helvetica-Bold", fontSize=12, textColor=BLUE, spaceBefore=12, spaceAfter=4, keepWithNext=1),
        "body": dict(fontName="Helvetica", fontSize=9.3, leading=13.2, textColor=INK, spaceAfter=4),
        "small": dict(fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
    }.items()}
    esc = html.escape
    story = [Paragraph("Tucker Payment Processing &middot; AI governance program &middot; Michael Cunningham, Root Cause Associates", S["org"]),
             Paragraph(esc(p["title"]), S["title"])]
    if p["subtitle"]:
        story.append(Paragraph(esc(p["subtitle"]), S["sub"]))
    for heading, paras in p["sections"]:
        story.append(Paragraph(esc(heading), S["h2"]))
        story += [Paragraph(esc(t), S["body"]) for t in paras]
    story += [Spacer(1, 10), Paragraph(f"Source: {GITHUB}{src}.md &middot; Live site: https://tuckerpaymentprocessing.com", S["small"]),
              Paragraph("Tucker Payment Processing is a fictional company created as a technology demonstration and "
                        "processes no real payments.", S["small"])]

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(0.75 * inch, 0.5 * inch, f"Tucker Payment Processing (fictional company) - {p['title']}")
        canvas.drawRightString(7.75 * inch, 0.5 * inch, f"Page {d.page}")
        canvas.drawCentredString(4.25 * inch, 0.33 * inch, _policy.COPYRIGHT)
        canvas.restoreState()

    path.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(str(path), pagesize=letter, leftMargin=0.75 * inch, rightMargin=0.75 * inch, topMargin=0.7 * inch,
                      bottomMargin=0.8 * inch, title=p["title"], author="Michael Cunningham", invariant=1,
                      subject="Tucker Payment Processing AI governance program", keywords=_policy.COPYRIGHT
                      ).build(story, onFirstPage=footer, onLaterPages=footer)


if __name__ == "__main__":
    for path, text in build().items():
        path.write_text(text, encoding="utf-8")
        print("wrote", path.relative_to(ROOT))
    if "--no-pdf" not in sys.argv:
        for src, _id, p, _s in load():
            pdf(src, p, SITE / "governance" / f"{src}.pdf")
            print("wrote", f"site/governance/{src}.pdf")
