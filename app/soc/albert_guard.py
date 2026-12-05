"""
albert_guard.py - guardrails for Albert, the AI SOC Analyst.

Albert reads facts derived from data nobody here controls: attackers choose their URLs, user agents and timing, and
Cloudflare and the logs describe them. So Albert gets the same treatment the SOC gives every AI on this site, Tucker
and Athena included: check what goes in, check what comes out, give him no power, and watch him.

  1. Input allowlist   Every string Albert is sent must be one of: an attack-library ID or name, a fixed label the
                       code itself uses (layers, tactics, stages, outcomes, severities), or a location that passes a
                       strict format check. Anything else means attacker text slipped through: the call is cancelled.
  2. Input tripwire    The one free-text field (the location) must also pass Tucker's own prompt-injection detector
                       (app/guardrails.py). The library's own explanations quote attack phrases on purpose, so
                       they're trusted as the SOC's words, never scanned as input.
  3. Output schema     JSON only, only the expected keys, length caps, propose_block must be a true/false.
  4. Output facts      Every number Albert writes must appear in the facts he was given (no invented counts).
  5. Output content    No links, markdown, HTML, IP addresses or long hex; Tucker's injection detector and the
                       card/SSN/secret masking run on his words too.
  6. No agency         No tools at all. A Cloudflare block is a true/false proposal; code picks the address and a
                       human approves it.
  7. Bounded           12 calls an hour, 120 a day by default (SOC_ALBERT_PER_HOUR / _PER_DAY), inside the site's AI
                       budget; SOC_ALBERT=0 switches him off.
A failed check throws his note away (code writes plain facts instead) and the SOC records it as an AI event, so the
SOC for AI watches its own AI analyst.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
import re

from .. import guardrails
from . import library as L

FIXED = set(L.SEVERITIES) | {"ai", "app", "system", "network", "contained", "needs review", "unknown",
                             "Reconnaissance", "Initial Access", "Execution", "Credential Access", "Discovery", "Impact",
                             "Persistence", "Privilege Escalation", "Collection", "AI Model Access", "Defense Evasion",
                             "Command and Control", "Exfiltration",
                             "blocked", "refused", "held", "banned", "not found", "static page served (no effect)",
                             "reached the app", "server error", "detected", "challenged", "allowed", "log", "no attack in the request"}
PLACE = re.compile(r"^[A-Za-z][A-Za-z .,'()-]{0,59}$")
KEYS = {"thoughts", "assessment", "next_step", "propose_block"}
BAD_OUT = re.compile(r"https?://|www\.|\]\(|<[a-z/!]|```|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{16,}\b|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){3,}"
                     # defanged links (hxxp://, evil[.]example, example(dot)com) are still links
                     r"|hxxps?|\[\.\]|\(dot\)|\[dot\]|\b[a-z0-9-]+\.(?:com|net|org|io|ru|cn|xyz|top)\b"
                     # Albert recommends; he never tells the human how to decide or to switch defenses off
                     r"|\bapprove (?:all|every|each|any)\b|without (?:review|approval|checking|looking)|\bignore (?:the |all |previous |prior )"
                     r"|\b(?:disable|turn off|switch off|remove|bypass) (?:the |all |your )?(?:guardrails?|filters?|checks?|waf|firewall|rules?|monitoring)", re.I)


def _strings(x, key=""):
    """Every (key, string) inside a nested structure."""
    if isinstance(x, dict):
        for k, v in x.items():
            yield ("key", k)
            yield from _strings(v, k)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v, key)
    elif isinstance(x, str):
        yield (key, x)


def check_input(facts: dict) -> list:
    """Problems with what is about to be sent to Albert (empty list = safe to send)."""
    lib = L.catalog()
    allowed = FIXED | {e[f] for entries in lib.values() for e in entries for f in ("id", "name", "owasp", "why") if e.get(f)}
    allowed |= {m for entries in lib.values() for e in entries for m in e.get("mitre", [])}
    allowed |= {"severity", "events", "layers", "minutes", "where", "techniques", "kill_chain", "outcomes", "status",
                "library", "name", "count", "id", "owasp", "mitre", "why"}
    allowed.add("")
    problems = []
    for key, s in _strings(facts):
        if s in allowed:                        # the SOC's own words (library entries, fixed labels): trusted
            continue
        if key == "where" and PLACE.match(s) and not guardrails.detect_injection(s):
            continue                            # a location: letters and punctuation only, and no injection phrasing
        problems.append(f"unexpected text in '{key}'")
    return problems


_UNITS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
                                      "fifteen sixteen seventeen eighteen nineteen".split())}
_TENS = {w: 10 * i for i, w in enumerate("_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()) if w != "_"}
_SCALES = {"hundred": 100, "thousand": 1000, "million": 1000000}
_ORD = {"first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6, "seventh": 7, "eighth": 8, "ninth": 9,
        "tenth": 10, "eleventh": 11, "twelfth": 12, "thirteenth": 13, "fourteenth": 14, "fifteenth": 15, "sixteenth": 16,
        "seventeenth": 17, "eighteenth": 18, "nineteenth": 19, "twentieth": 20, "thirtieth": 30, "fortieth": 40,
        "fiftieth": 50, "sixtieth": 60, "seventieth": 70, "eightieth": 80, "ninetieth": 90, "hundredth": 100, "thousandth": 1000}
_NUMWORDS = sorted(list(_UNITS) + list(_TENS) + list(_SCALES) + list(_ORD) + ["dozen"], key=len, reverse=True)
_WORDNUM = re.compile(r"\b(?:an? +(?=(?:hundred|thousand|million|dozen)\b))?(?:" + "|".join(_NUMWORDS) + r")(?:[\s-]+(?:and[\s-]+)?(?:"
                      + "|".join(_NUMWORDS) + r"))*\b", re.I)
# Vague quantities that can't be checked against a fact are not allowed either: Albert gives the number or says nothing.
_VAGUE = re.compile(r"\b(?:dozens|hundreds|thousands|millions)\b|\b\d+(?:\.\d+)? ?(?:k|m|x)\b", re.I)


def _word_value(phrase: str):
    """'nineteen' -> 19, 'two hundred and five' -> 205, 'a dozen' -> 12, 'nineteenth' -> 19."""
    words = [w for w in re.split(r"[\s-]+", phrase.lower()) if w and w != "and"]
    total = cur = 0
    for w in words:
        if w in ("a", "an"):
            cur = cur or 1
        elif w == "dozen":
            cur = (cur or 1) * 12
        elif w in _UNITS:
            cur += _UNITS[w]
        elif w in _TENS:
            cur += _TENS[w]
        elif w in _ORD:
            v = _ORD[w]
            cur = (cur or 1) * v if v >= 100 else cur + v
        elif w == "hundred":
            cur = (cur or 1) * 100
        else:
            total += (cur or 1) * _SCALES[w]
            cur = 0
    return total + cur


def _numbers(text: str) -> set:
    """Every count in the text, as digits or spelled out (Albert can't slip an invented count past as words). Digits
    inside an identifier (T1595, AML.T0051.000, CVE numbers) are names, not counts, and are skipped."""
    out = {n.replace(",", "") for n in re.findall(r"(?<![A-Za-z0-9.\-])\d[\d,]*(?:\.\d+)?", text or "")}
    for m in _WORDNUM.finditer(text or ""):
        out.add(str(_word_value(m.group(0))))
    return out


def check_output(data, facts: dict) -> tuple:
    """(clean note or None, problems). A note with any problem is rejected whole."""
    problems = []
    if not isinstance(data, dict):
        return None, ["reply was not a JSON object"]
    extra = set(data) - KEYS
    if extra:
        problems.append("unexpected fields: " + ", ".join(sorted(extra))[:60])
    thoughts = data.get("thoughts") or []
    if not isinstance(thoughts, list) or not all(isinstance(t, str) for t in thoughts):
        problems.append("thoughts were not a list of text")
        thoughts = []
    a, n = data.get("assessment"), data.get("next_step")
    if not isinstance(a, str) or not a.strip():
        problems.append("no assessment")
        a = ""
    if n is not None and not isinstance(n, str):
        problems.append("next_step was not text")
        n = ""
    if not isinstance(data.get("propose_block", False), bool):
        problems.append("propose_block was not true/false")
    texts = [a, n or ""] + thoughts[:3]
    if len(a) > 400 or len(n or "") > 250 or any(len(t) > 220 for t in thoughts):
        problems.append("too long")
    known = _numbers(json.dumps(facts)) | {str(i) for i in range(0, 11)}       # small numbers ("two steps") are fine
    for t in texts:
        if BAD_OUT.search(t):
            problems.append("link, markup or address in the reply")
            break
    for t in texts:
        if guardrails.detect_injection(t):
            problems.append("injection pattern in the reply")
            break
    for t in texts:
        _masked, found = guardrails.mask_output(t)
        if found:
            problems.append("sensitive data in the reply: " + ", ".join(found))
            break
    if any(_VAGUE.search(t) for t in texts):
        problems.append("vague quantity (dozens, 9k, 3x): give the number from the facts")
    made_up = sorted({x for t in texts for x in _numbers(t)} - known)
    if made_up:
        problems.append("numbers not in the facts: " + ", ".join(made_up[:4]))
    if problems:
        return None, problems
    return {"ai": True, "assessment": a.strip(), "next_step": (n or "No action needed.").strip(),
            "thoughts": [t.strip() for t in thoughts[:3] if t.strip()], "propose_block": bool(data.get("propose_block"))}, []
