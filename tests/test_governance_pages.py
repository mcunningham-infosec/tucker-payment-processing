"""
The AI governance program pages are generated from docs/governance/*.md. These tests fail if a document is edited
without rebuilding the pages (python deploy/build_governance.py), and check that the governance documents stay out
of policies/, so the AI chatbot never answers from internal governance documents.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("build_governance", ROOT / "deploy" / "build_governance.py")
build_governance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_governance)


def test_governance_pages_match_the_documents():
    for path, expected in build_governance.build().items():
        assert path.exists(), f"{path.name} is missing: run python deploy/build_governance.py"
        assert path.read_text(encoding="utf-8") == expected, f"{path.name} is out of date: run python deploy/build_governance.py"


def test_every_document_has_a_pdf():
    for src, _id, _summary in build_governance.ORDER:
        assert (ROOT / "site" / "governance" / f"{src}.pdf").exists(), f"governance/{src}.pdf is missing"


def test_governance_documents_are_not_in_the_chatbot_policy_folder():
    policy_files = {p.name for p in (ROOT / "policies").glob("*.md")}
    for src, _id, _summary in build_governance.ORDER:
        assert f"{src}.md" not in policy_files
