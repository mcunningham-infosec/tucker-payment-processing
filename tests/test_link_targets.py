"""
Every link on the website that goes to another site, or to a file such as a PDF, opens in a new tab
(target="_blank" with rel="noopener noreferrer"), so visitors never lose their place on the demo.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import pathlib
import re

SITE = pathlib.Path(__file__).resolve().parent.parent / "site"
FILES = (".pdf", ".png", ".jpg", ".jpeg", ".svg", ".zip", ".docx", ".xlsx", ".csv", ".pptx")
TAG = re.compile(r"<a\b([^>]*)>", re.I)


def test_external_and_file_links_open_in_a_new_tab():
    bad = []
    for page in SITE.rglob("*.html"):
        for attrs in TAG.findall(page.read_text(encoding="utf-8")):
            href = re.search(r'href="([^"]*)"', attrs)
            if not href:
                continue
            low = href.group(1).lower().split("#")[0].split("?")[0]
            external = low.startswith(("http://", "https://")) and not re.match(
                r"https?://(www\.)?tuckerpaymentprocessing\.com(/|$)", low)
            if (external or low.endswith(FILES)) and not (
                    'target="_blank"' in attrs and "noopener" in attrs):
                bad.append(f"{page.name}: {href.group(1)}")
    assert not bad, "links that should open in a new tab:\n" + "\n".join(bad)
