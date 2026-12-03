"""
The full ISO/IEC 42001 audit and NIST AI RMF assessment are built from docs/assessments/*/ by
deploy/build_ai_assessments.py. These tests check the data is complete (all 27 clause requirements, all 38 Annex A
controls, all 72 AI RMF subcategories), that every evidence path exists, and that the reports are published.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ISO = json.loads((ROOT / "docs/assessments/iso-42001/audit.json").read_text(encoding="utf-8"))
I27 = json.loads((ROOT / "docs/assessments/iso-27001/audit.json").read_text(encoding="utf-8"))
PCI = json.loads((ROOT / "docs/assessments/pci-dss/assessment.json").read_text(encoding="utf-8"))
SOC = json.loads((ROOT / "docs/assessments/soc-2/assessment.json").read_text(encoding="utf-8"))
RMF = json.loads((ROOT / "docs/assessments/nist-ai-rmf/assessment.json").read_text(encoding="utf-8"))


def test_iso_42001_audit_is_complete():
    assert len(ISO["clauses"]) == 27
    assert len(ISO["annex"]) == 38 and len({a[0] for a in ISO["annex"]}) == 38
    assert {c[2] for c in ISO["clauses"]} <= {"C", "OFI", "MIN", "MAJ"}
    assert {a[3] for a in ISO["annex"]} <= {"I", "P", "N", "X"}


def test_iso_27001_audit_is_complete():
    assert len(I27["clauses"]) == 25
    ids = [a[0] for a in I27["annex"]]
    assert len(ids) == 93 and len(set(ids)) == 93
    assert {a[2] for a in I27["annex"]} <= {"I", "H", "P", "N", "X"}


def test_pci_and_soc2_are_complete():
    assert len(PCI["reqs"]) == 63 and len({r[0] for r in PCI["reqs"]}) == 63
    assert {r[2] for r in PCI["reqs"]} <= {"IP", "CCW", "NA", "NT", "NIP"}
    assert len(SOC["criteria"]) == 38 and len({c[0] for c in SOC["criteria"]}) == 38


def test_ai_rmf_assessment_covers_all_72_subcategories():
    ids = [s[0] for s in RMF["subs"]]
    assert len(ids) == 72 and len(set(ids)) == 72
    assert {s[2] for s in RMF["subs"]} <= {"M", "P", "N", "NA"}
    for f in RMF["findings"]:
        assert set(f["subs"]) <= set(ids), f["id"]


def test_every_evidence_path_exists():
    paths = {p for r in ISO["clauses"] + ISO["annex"] + I27["clauses"] + I27["annex"] for p in r[-1]} | {p for s in RMF["subs"] for p in s[4]} | {p for r in PCI["reqs"] for p in r[4]} | {p for c in SOC["criteria"] for p in c[6]}
    missing = [p for p in paths if not (ROOT / p).exists()]
    assert not missing, missing


def test_reports_are_published():
    for name in ("pci-dss-assessment-report.pdf", "pci-dss-assessment-workbook.xlsx", "soc-2-readiness-report.pdf", "soc-2-readiness-workbook.xlsx", "iso-27001-audit-report.pdf", "iso-27001-audit-workbook.xlsx", "iso-42001-audit-report.pdf", "iso-42001-audit-workbook.xlsx",
                 "nist-ai-rmf-assessment-report.pdf", "nist-ai-rmf-assessment-workbook.xlsx"):
        assert (ROOT / "site/assessments" / name).exists(), name
