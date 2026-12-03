"""
library.py - Athena's document library: a small, explainable retrieval system (the "R" in RAG) over the
company's governance and compliance documents.

What's in it, all read from this repository at startup (nothing fetched from the internet):
  * the customer-facing policies       policies/*.md
  * the AI governance program          docs/governance/*.md   (TPP-AI-00 to TPP-AI-06)
  * the standards write-ups            docs/standards/*.md    (EU AI Act, ISO/IEC 42001, NIST AI RMF, PCI DSS ...)
  * the formal assessment findings     docs/assessments/*/    (nonconformities, findings, exceptions)
Each document is split into sections, and a question is matched to sections with TF-IDF keyword scoring,
the same method as Tucker's policy search. Athena only ever sees the few best sections, each labeled with
its document, so her answers are grounded in the company's own documents and can name their source.

This library is deliberately kept apart from Tucker's policy search (app/policies.py): Tucker answers
customers from the customer policies only and never sees the internal governance documents.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_WORD = re.compile(r"[a-z0-9]+(?:\.[0-9]+)*")      # keeps clause numbers like 9.2 or 12.5.2 together
_STOP = set("a an and are as at be by can do does for from how i if in is it its my of on or our "
            "the their they this to was we what when where which who why will with you your about tell "
            "me please any there".split())
_SAME = {"find": "finding", "found": "finding", "result": "finding", "issue": "finding", "gap": "finding",
         "nc": "nonconformity", "nonconformitie": "nonconformity"}   # a few words people use for the same thing
MAX_SECTION_CHARS = 1400
SUMMARY_MAX_CHARS = 3000                            # an assessment's summary lists every finding, so it may run longer                            # each section handed to the AI is capped (cost and focus)

ASSESSMENT_TITLES = {
    "iso-42001": "ISO/IEC 42001 audit report",
    "iso-27001": "ISO/IEC 27001 audit report",
    "nist-ai-rmf": "NIST AI RMF assessment report",
    "nist-csf": "NIST CSF 2.0 assessment report",
    "pci-dss": "PCI DSS v4.0.1 assessment (ROC format)",
    "soc-2": "SOC 2 readiness report",
}


SUMMARY_NAMES = {"Nonconformity": "Nonconformities", "Opportunity for improvement": "Opportunities for improvement",
                 "Finding": "Findings", "Compensating control": "Compensating controls",
                 "Remediation roadmap": "Remediation milestones", "Requirement": "Requirements not in place",
                 "Criterion": "Criteria with exceptions"}
LABELS = {"ncs": "Nonconformity", "ofis": "Opportunity for improvement", "findings": "Finding",
          "ccw": "Compensating control", "roadmap": "Remediation roadmap"}


def _tokens(text: str):
    """Lowercase words (and clause numbers) minus common stop-words."""
    words = [w for w in _WORD.findall(text.lower()) if w not in _STOP]
    # Light stemming so "exceptions" finds "exception" and "audits" finds "audit" (but "access" stays put).
    words = [w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w for w in words]
    return [_SAME.get(w, w) for w in words]


def _markdown_sections(path: Path, kind: str):
    """Split one Markdown document into (document, section, text) chunks on its ## and ### headings."""
    lines = path.read_text(encoding="utf-8").splitlines()
    title = lines[0].lstrip("# ").strip() if lines else path.stem
    out, h2, h3, buf = [], "Overview", "", []

    def flush():
        """Store the text gathered under the current heading."""
        if buf:
            out.append({"document": title, "kind": kind, "section": h2 + (" > " + h3 if h3 else ""),
                        "text": " ".join(buf).strip()})

    for line in lines[1:]:
        if line.startswith("## "):
            flush()
            h2, h3, buf = line[3:].strip(), "", []
        elif line.startswith("### "):
            flush()
            h3, buf = line[4:].strip(), []
        elif line.strip():
            buf.append(line.strip().replace("**", ""))
    flush()
    return out


def _flat(value) -> str:
    """Join every piece of text in a JSON value (lists, dicts, strings) into one string."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(_flat(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return " ".join(_flat(v) for v in value)
    return ""


def _assessment_sections(folder: Path):
    """The findings of one formal assessment: nonconformities, findings, opportunities, exceptions."""
    title = ASSESSMENT_TITLES.get(folder.name, folder.name)
    out = []
    for path in sorted(folder.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):                                     # NIST CSF findings file
            items = [("Finding", f) for f in data] if path.stem == "findings" else []
        else:
            items = []
            for k in LABELS:
                v = data.get(k, [])
                items += [(LABELS[k], x) for x in (v if isinstance(v, list) else [v])]   # PCI's one CCW is a dict
            if path.parent.name == "pci-dss":                          # requirements not in place
                items += [("Requirement", r) for r in data.get("reqs", []) if len(r) > 2 and r[2] == "NIP"]
            if path.parent.name == "soc-2":                            # criteria with exceptions
                items += [("Criterion", c) for c in data.get("criteria", [])
                          if len(c) > 4 and str(c[4]).lower().startswith("exception")]
        groups = {}
        for label, item in items:
            if isinstance(item, dict) and "req" in item:          # PCI's compensating control worksheet
                head = str(item["req"])[:80]
            elif isinstance(item, dict):
                head = " ".join(str(item.get(k, "")) for k in ("id", "grade", "risk", "clause") if item.get(k))
            elif label in ("Requirement", "Criterion"):          # PCI not in place, SOC 2 exceptions
                head = f"{item[0]} {str(item[1])[:70]}"
            else:
                head = f"{item[0]} {str(item[1])[:50]}"
            groups.setdefault(SUMMARY_NAMES.get(label, label), []).append(head)
        if groups:     # one overview with exact counts, handed to Athena with any question about this assessment
            parts = [f"{name} ({len(h)}): " + "; ".join(h) for name, h in groups.items()]
            out.append({"document": title, "kind": "assessment", "section": "Summary of findings",
                        "text": f"Complete list of what the {title} found, with exact counts. " + " | ".join(parts) + "."})
        for label, item in items:
            if isinstance(item, dict):
                head = " ".join(str(item.get(k, "")) for k in ("id", "grade", "risk", "title", "clause") if item.get(k))
            else:
                head = " ".join(str(x) for x in item[:2])
            out.append({"document": title, "kind": "assessment", "section": f"{label}: {head}"[:160],
                        "text": _flat(item)})
    return out


def _load():
    """Read every document in the library once, at startup."""
    sections = []
    for path in sorted((ROOT / "policies").glob("*.md")):
        sections += _markdown_sections(path, "customer policy")
    for path in sorted((ROOT / "docs" / "governance").glob("*.md")):
        sections += _markdown_sections(path, "AI governance document")
    for path in sorted((ROOT / "docs" / "standards").glob("*.md")):
        sections += _markdown_sections(path, "standards write-up")
    for folder in sorted(p for p in (ROOT / "docs" / "assessments").glob("*") if p.is_dir()):
        sections += _assessment_sections(folder)
    return sections


SECTIONS = _load()
_COUNTS = [Counter(_tokens(s["document"] + " " + s["section"] + " " + s["text"])) for s in SECTIONS]
_DF = Counter(w for c in _COUNTS for w in c)
_IDF = {w: math.log((1 + len(SECTIONS)) / (1 + df)) + 1 for w, df in _DF.items()}
_HEADS = [Counter(_tokens(s["document"] + " " + s["section"])) for s in SECTIONS]
_LENGTHS = [sum(c.values()) for c in _COUNTS]
_AVG = sum(_LENGTHS) / max(1, len(_LENGTHS))
_K1, _B = 1.2, 0.75
_SUMMARY = {s["document"]: s for s in SECTIONS if s["section"] == "Summary of findings"}


def documents():
    """The library's table of contents: each document's title and kind, in order."""
    seen, out = set(), []
    for s in SECTIONS:
        if s["document"] not in seen:
            seen.add(s["document"])
            out.append({"document": s["document"], "kind": s["kind"]})
    return out


def search(query: str, top_k: int = 4):
    """Return up to top_k best-matching sections (document, kind, section, text, score).
    Scoring is BM25, the standard keyword-ranking formula: repeated words count with diminishing returns and
    long sections don't win just by being long. Words in the document title or section heading count again,
    so "ISO 42001 audit findings" lands on the 42001 audit report, not on every page that mentions an audit."""
    q = set(_tokens(query))
    scored = []
    for s, counts, head, length in zip(SECTIONS, _COUNTS, _HEADS, _LENGTHS, strict=True):
        score = 0.0
        for w in q:
            tf = counts[w]
            if tf:
                score += _IDF.get(w, 0) * tf * (_K1 + 1) / (tf + _K1 * (1 - _B + _B * length / _AVG))
            if head[w]:
                score += _IDF.get(w, 0) * 1.5
        if score > 0:
            scored.append((score, s))
    scored.sort(key=lambda x: -x[0])
    top = scored[:top_k]
    # Whenever an assessment's individual findings come back, its complete summary comes too (counts included),
    # so a question like "what was not in place?" is answered from the full list, not just the sections retrieved.
    have = {s["document"] for _, s in top if s["section"] == "Summary of findings"}
    for doc in [s["document"] for _, s in top if s["kind"] == "assessment"]:
        if doc not in have and doc in _SUMMARY:
            have.add(doc)
            top.insert(1 if top else 0, (0.0, _SUMMARY[doc]))
    return [{"document": s["document"], "kind": s["kind"], "section": s["section"],
             "text": s["text"][:SUMMARY_MAX_CHARS if s["section"] == "Summary of findings" else MAX_SECTION_CHARS],
             "score": round(score, 2)} for score, s in top[:top_k + 2]]
