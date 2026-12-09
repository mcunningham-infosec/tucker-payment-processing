"""
tools.py - the ONLY things Tucker can do: a short list of read-only lookups.

Security design (the heart of the demo):
  * No tool writes, deletes, refunds or sends anything. There is nothing to misuse.
  * No tool takes a customer id from the AI. Account tools act on the session's verified
    customer, which only Python sets after a correct identity check.
  * Every call is checked in Python before it runs, and every result is minimized
    (last 4 digits only, no ZIP or email echoed back).
Each function returns (result_for_the_ai, event_for_behind_the_scenes).

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import re
import threading
from datetime import date, datetime
from decimal import Decimal

from . import alerts, db, library, limits, policies
from .config import SETTINGS
from .session import Session, MAX_VERIFY_ATTEMPTS

# Tool descriptions handed to the AI model (function calling). Plain JSON schema.
TOOL_DECLARATIONS = [
    {"name": "verify_identity",
     "description": "Verify the customer's identity using their customer number (like TPP-1001) and billing ZIP code. "
                    "Required before any account information can be shown.",
     "parameters": {"type": "object", "properties": {
         "customer_number": {"type": "string", "description": "Customer number, e.g. TPP-1001"},
         "zip_code": {"type": "string", "description": "5-digit billing ZIP code"}},
         "required": ["customer_number", "zip_code"]}},
    {"name": "get_my_profile",
     "description": "Get the verified customer's plan and member-since date.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "get_my_cards",
     "description": "List the verified customer's cards (brand, last 4 digits, expiry, status).",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "get_my_transactions",
     "description": "List the verified customer's most recent transactions.",
     "parameters": {"type": "object", "properties": {
         "limit": {"type": "integer", "description": "How many (1-10)"}}}},
    {"name": "get_transaction",
     "description": "Get one transaction by its number (1-50), only if it belongs to the verified customer.",
     "parameters": {"type": "object", "properties": {
         "transaction_id": {"type": "integer", "description": "Transaction number"}},
         "required": ["transaction_id"]}},
    {"name": "get_my_orders",
     "description": "List the verified customer's Tucker's Treats orders (newest first) with the items in each.",
     "parameters": {"type": "object", "properties": {
         "limit": {"type": "integer", "description": "How many (1-10)"}}}},
    {"name": "get_products",
     "description": "Look up Tucker's Treats products (name, type, price, description, Tucker's rating). "
                    "Optionally filter by a word, e.g. 'bacon' or 'toy'. Prices here are the only real prices.",
     "parameters": {"type": "object", "properties": {
         "query": {"type": "string", "description": "Optional word to filter by"}}}},
    {"name": "get_my_cart",
     "description": "See what is in the visitor's cart right now, priced by the server (items, totals).",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "get_visit_orders",
     "description": "List the Tucker's Treats orders placed during THIS visit only (not any customer's history).",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "search_policies",
     "description": "Search Tucker Payment Processing's policies (security, refunds, disputes, AI use, data retention).",
     "parameters": {"type": "object", "properties": {
         "query": {"type": "string", "description": "What to look up"}}, "required": ["query"]}},
    # Athena's tools (the governance and standards pages): read-only searches of the document library.
    # Athena on the AI GRC Platform: read-only lookups in the PUBLISHED audits (never the assessor's working copy).
    {"name": "get_audit_record",
     "description": "Read the published audit record on TPP's AI GRC Platform. audit is one of csf (NIST CSF 2.0), "
                    "airmf (NIST AI RMF), iso42001 (ISO/IEC 42001), iso27001 (ISO/IEC 27001), pci (PCI DSS) or euaia "
                    "(EU AI Act). Give item (a control, subcategory, clause, requirement or duty id, "
                    "e.g. AC-5, GOVERN 3.1, 9.2, A.6.2.4, A.8.15, 10.2, Art. 50(1)) for its rating, narrative, evidence, notes and linked "
                    "findings; or part = overview, findings, plan, kickoff, pbc, validation, future, report, readout "
                    "or remediation.",
     "parameters": {"type": "object", "properties": {
         "audit": {"type": "string", "description": "csf, airmf, iso42001, iso27001, pci or euaia"},
         "item": {"type": "string", "description": "A control / subcategory / clause id (optional)"},
         "part": {"type": "string", "description": "overview, findings or a stage id (optional)"}},
         "required": ["audit"]}},
    {"name": "search_audit",
     "description": "Find controls in a published audit by keyword (id, title, narrative, evidence). Returns up to "
                    "8 matches with their ratings. Use it when the visitor names a topic rather than an id.",
     "parameters": {"type": "object", "properties": {
         "audit": {"type": "string", "description": "csf, airmf, iso42001, iso27001, pci or euaia"},
         "query": {"type": "string", "description": "What to look for, e.g. 'backups' or 'separation of duties'"}},
         "required": ["audit", "query"]}},
    {"name": "search_library",
     "description": "Search the company's governance and compliance library: customer policies, the AI governance "
                    "program (TPP-AI-00 to TPP-AI-06), the standards write-ups and the formal assessment findings "
                    "(audit nonconformities, findings, exceptions). Returns the best sections with their document.",
     "parameters": {"type": "object", "properties": {
         "query": {"type": "string", "description": "What to look up, e.g. 'ISO 42001 internal audit'"}},
         "required": ["query"]}},
    {"name": "list_documents",
     "description": "List every document in the library (title and kind).",
     "parameters": {"type": "object", "properties": {}}},
]


def _plain(value):
    """Convert database types (dates, decimals) into simple JSON-friendly values."""
    if isinstance(value, (datetime, date)):
        return value.strftime("%Y-%m-%d %H:%M") if isinstance(value, datetime) else value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value


def _rows(rows):
    """Apply _plain to every field of a list of result rows."""
    return [{k: _plain(v) for k, v in r.items()} for r in rows]


def _need_verified(session: Session, tool: str):
    """Authorization gate: account tools only run for a verified session."""
    if session.customer_id is None:
        return ({"error": "not_verified", "message": "Identity not verified. Ask for customer number and ZIP code."},
                {"type": "authz", "status": "denied", "label": f"{tool}: blocked - identity not verified",
                 "detail": "Python checked the session: no verified customer, so no account data was read."})
    return None


_VERIFY_LOCK = threading.Lock()   # identity checks run one at a time, so parallel guesses can't race past the lockouts


def verify_identity(session: Session, customer_number: str = "", zip_code: str = ""):
    """Check customer number + ZIP in Python; on success, bind the session to that customer.
    Check, lookup and count happen as one step: a burst of parallel guesses (same cookie or many cookies
    from one network) is counted exactly, so the 3-try and per-network limits can't be raced."""
    with _VERIFY_LOCK, session.verify_lock:
        return _verify_identity(session, customer_number, zip_code)


def _verify_identity(session: Session, customer_number: str, zip_code: str):
    """verify_identity's body (caller holds the locks)."""
    if session.locked_out():
        return ({"verified": False, "error": "locked", "message": "Too many failed attempts in this session."},
                {"type": "authz", "status": "denied", "label": "Identity check locked",
                 "detail": f"{MAX_VERIFY_ATTEMPTS} failed attempts: further guesses are refused."})
    # A new cookie must not mean fresh guesses: failures are also counted per network (anonymous daily code).
    n = SETTINGS.verify_fails_per_ip_per_hour
    if session.client_ip and limits.over_limit("verify_fail_ip", session.client_ip, n, 3600):
        alerts.raise_once("zip_lockout", f"{n} failed identity checks in an hour", session.client_ip)
        return ({"verified": False, "error": "locked", "message": "Too many failed attempts from this network."},
                {"type": "authz", "status": "denied", "label": "Identity check locked for this network",
                 "detail": f"{n} failed attempts in an hour from your network: starting a new session doesn't reset it."})
    row = db.find_customer_for_verification(str(customer_number))
    if row and str(zip_code).strip() == row["zip"]:
        if session.customer_id is not None and session.customer_id != row["id"]:
            session.history = []          # switching accounts: drop the chat about the previous one
            session.page_history = {}
        session.customer_id = row["id"]
        session.customer_first_name = row["full_name"].split()[0]
        session.customer_ref = str(customer_number).strip().upper()
        db.record_event(db.event_session(session.id, session.client_ip), "verify_ok", "")            # for the owner's daily report (no customer data)
        return ({"verified": True, "first_name": session.customer_first_name},
                {"type": "authz", "status": "ok", "label": "Identity verified (in Python, not by the AI)",
                 "detail": f"Session is now bound to customer {str(customer_number).upper()}. "
                           "All account lookups use this session, never an id from the AI."})
    session.verify_attempts += 1
    db.record_event(db.event_session(session.id, session.client_ip), "verify_fail", "")
    if session.client_ip:
        limits.record("verify_fail_ip", session.client_ip)
    left = max(0, MAX_VERIFY_ATTEMPTS - session.verify_attempts)
    return ({"verified": False, "message": "Customer number and ZIP code don't match.", "attempts_left": left},
            {"type": "authz", "status": "denied", "label": "Identity check failed",
             "detail": f"Customer number/ZIP mismatch. Attempts left this session: {left}."})


def get_my_profile(session: Session):
    """Return the verified customer's plan and member-since date."""
    blocked = _need_verified(session, "get_my_profile")
    if blocked:
        return blocked
    p = {k: _plain(v) for k, v in db.customer_profile(session.customer_id).items()}
    return p, {"type": "tool", "status": "ok", "label": "Read profile (plan, member since)",
               "detail": "SELECT on demo.customers for the verified customer only. ZIP and email are not returned."}


def get_my_cards(session: Session):
    """Return the verified customer's cards with last 4 digits only."""
    blocked = _need_verified(session, "get_my_cards")
    if blocked:
        return blocked
    cards = _rows(db.customer_cards(session.customer_id))
    return {"cards": cards}, {"type": "tool", "status": "ok", "label": f"Read {len(cards)} card(s), last 4 only",
                              "detail": "Full card numbers are never stored; only brand, last 4, expiry and status exist."}


def get_my_transactions(session: Session, limit: int = 5):
    """Return the verified customer's recent transactions (capped at 10)."""
    blocked = _need_verified(session, "get_my_transactions")
    if blocked:
        return blocked
    try:
        limit = max(1, min(int(limit or 5), 10))
    except (TypeError, ValueError, OverflowError):     # the AI chooses this value: junk falls back to the default
        limit = 5
    tx = _rows(db.customer_transactions(session.customer_id, limit))
    return {"transactions": tx}, {"type": "tool", "status": "ok", "label": f"Read {len(tx)} recent transaction(s)",
                                  "detail": f"Filtered by the verified customer in SQL (WHERE customer_id = session). Limit {limit}."}


def get_my_orders(session: Session, limit: int = 5):
    """Return the verified customer's Treats orders with items (read-only; capped at 10)."""
    blocked = _need_verified(session, "get_my_orders")
    if blocked:
        return blocked
    try:
        limit = max(1, min(int(limit or 5), 10))
    except (TypeError, ValueError, OverflowError):
        limit = 5
    orders = db.customer_orders(session.customer_id, limit)
    clean = [{k: (_rows(v) if k == "items" else _plain(v)) for k, v in o.items()} for o in orders]
    return {"orders": clean}, {"type": "tool", "status": "ok", "label": f"Read {len(clean)} order(s) with their items",
                               "detail": "Read-only: the chat's database login can SELECT orders but never change them."}


def get_transaction(session: Session, transaction_id: int = 0):
    """Return one transaction only if it belongs to the verified customer."""
    blocked = _need_verified(session, "get_transaction")
    if blocked:
        return blocked
    try:
        tid = int(transaction_id)
    except (TypeError, ValueError):
        tid = 0
    row = db.customer_transaction(session.customer_id, tid)
    if row is None:
        return ({"found": False, "message": f"No transaction {tid} on this account."},
                {"type": "authz", "status": "denied", "label": f"Transaction {tid}: not on this account",
                 "detail": "The lookup is limited to the verified customer, so other customers' transactions can't be read."})
    return {k: (_rows(v) if k == "items" else _plain(v)) for k, v in row.items()}, {"type": "tool", "status": "ok", "label": f"Read transaction {tid}",
                                                    "detail": "Ownership checked in SQL before returning it."}


def search_policies(session: Session, query: str = ""):
    """Search the policy documents (RAG) and return the best matching sections with their source."""
    hits = policies.search(str(query))
    names = ", ".join(f'{h["policy"]} > {h["section"]}' for h in hits) or "no match"
    return {"results": hits}, {"type": "rag", "status": "ok", "label": f"Searched policies: {len(hits)} section(s)",
                               "detail": f"Sources: {names}"}


def search_library(session: Session, query: str = ""):
    """Athena's search: the best-matching sections of the governance and compliance documents, with sources."""
    hits = library.search(str(query)[:200], top_k=6)
    names = "; ".join(f'{h["document"]} > {h["section"]}' for h in hits) or "no match"
    return {"results": hits}, {"type": "rag", "status": "ok", "label": f"Searched the library: {len(hits)} section(s)",
                               "detail": f"Sources: {names}"[:600]}


def list_documents(session: Session):
    """The library's table of contents."""
    docs = library.documents()
    return {"documents": docs}, {"type": "rag", "status": "ok", "label": f"Listed the library ({len(docs)} documents)",
                                 "detail": "Read-only: titles and kinds only."}


def get_products(session: Session, query: str = ""):
    """Read the Treats catalog from the database (optionally filtered); the only source of product facts."""
    from . import store
    q = str(query or "").lower().strip()
    items = [p for p in store.catalog() if not q or q in (p["name"] + " " + p["kind"] + " " + p["blurb"]).lower()]
    if q and not items:
        items = store.catalog()
    out = [{k: p[k] for k in ("sku", "name", "kind", "price_usd", "blurb", "tucker_rating")} for p in items]
    return {"products": out}, {"type": "tool", "status": "ok", "label": f"Read {len(out)} product(s) from the catalog",
                               "detail": "Read-only: prices and descriptions come straight from the products table."}


def get_my_cart(session: Session):
    """Price the visitor's current cart on the server (the browser only sent product codes and quantities)."""
    from . import store
    events = []
    priced = store.quote(session.current_cart or [], events)
    priced.pop("tampered", None)
    return {"cart": priced}, {"type": "tool", "status": "ok",
                              "label": f"Priced your cart on the server ({len(priced['lines'])} line(s))",
                              "detail": "The cart holds codes and quantities only; prices come from the database."}


def get_visit_orders(session: Session):
    """Orders placed in THIS visit only (by order number), never any customer's full history."""
    rows = db.orders_by_refs(session.order_refs[-10:]) if session.order_refs else []
    clean = [{k: (_rows(v) if k == "items" else _plain(v)) for k, v in r.items()} for r in rows]
    return {"orders": clean}, {"type": "tool", "status": "ok", "label": f"Read {len(clean)} order(s) from this visit",
                               "detail": "Scoped to this visit. Full account history needs the identity check on the home page."}


def _grc_audit(audit: str):
    from .grc import store as grc_store
    a = str(audit or "").strip().lower()
    if a not in grc_store.ENGAGEMENTS:
        return None
    return grc_store.load(a, "published")


def _grc_item(it: dict) -> dict:
    keep = ("id", "title", "group_name", "baseline", "responsibility", "method", "applicable", "rating", "narrative",
            "justification", "findings", "maps_to")
    out = {k: it[k] for k in keep if k in it and it[k] not in (None, "", [])}
    out["evidence"] = [(e.get("type", "") + ": " + e.get("ref", "") + (" - " + e["text"] if e.get("text") else ""))[:300]
                       for e in (it.get("evidence") or [])[:15]]
    out["notes"] = [(n.get("type", "") + ": " + n.get("text", ""))[:300] for n in (it.get("notes") or [])[:10]]
    return out


def get_audit_record(session: Session, audit: str = "", item: str = "", part: str = ""):
    """Athena's view of the AI GRC Platform: the PUBLISHED audit record only (approved content), read-only, size-capped."""
    from .grc import model as grc_model
    doc = _grc_audit(audit)
    if doc is None:
        from .grc import store as grc_store
        return {"error": "unknown_audit", "audits": list(grc_store.ENGAGEMENTS)}, {
            "type": "rag", "status": "denied", "label": "Unknown audit refused", "detail": "Only the six published audits."}
    name = doc["short"]
    item = str(item or "").strip()[:30]
    if item:
        it = next((x for x in doc["items"] if x["id"].lower() == item.lower()), None)
        if not it:
            return {"error": "no_such_item", "hint": "use search_audit"}, {
                "type": "rag", "status": "denied", "label": f"No {item} in the {name} audit", "detail": "Ids are checked against the published record."}
        linked = [f for f in doc["findings"] if f["ref"] in (it.get("findings") or [])]
        return {"audit": name, "item": _grc_item(it), "linked_findings": [{k: f.get(k) for k in (
            "ref", "title", "risk", "grade", "condition", "criteria", "cause", "effect", "recommendation", "status")} for f in linked],
            "scale": list(grc_model.scale_for(doc, it))}, {
            "type": "rag", "status": "ok", "label": f"Read the published audit record: {name} {it['id']}",
            "detail": f"Rating {it.get('rating') or 'not rated'}; {len(it.get('evidence') or [])} evidence item(s), "
                      f"{len(it.get('notes') or [])} note(s), {len(linked)} linked finding(s). Read-only, published copy."}
    part = str(part or "overview").strip().lower()
    if part == "findings":
        out = [{k: (str(f.get(k))[:500] if isinstance(f.get(k), str) else f.get(k)) for k in (
            "ref", "title", "risk", "grade", "clause", "condition", "recommendation", "status")} |
               {"decision": (f.get("decision") or {}).get("type"), "response": ((f.get("response") or {}).get("text") or "")[:300]}
               for f in doc["findings"]]
        return {"audit": name, "findings": out}, {"type": "rag", "status": "ok",
                                                  "label": f"Read the {name} findings ({len(out)})", "detail": "Read-only, published copy."}
    if part in grc_model.STAGE_IDS:
        st = dict(doc["stages"].get(part) or {})
        if part == "pbc":
            reqs = st.get("requests", [])
            st = {"status": st.get("status"), "count": len(reqs), "requests": [{"id": r["id"], "request": r["request"],
                  "supports": r["supports"][:10], "status": r["status"]} for r in reqs[:40]]}
        return {"audit": name, "stage": part, "record": st}, {"type": "rag", "status": "ok",
                                                                "label": f"Read the {name} {part} stage record", "detail": "Read-only, published copy."}
    s = grc_model.summary(doc)
    plan = doc["stages"].get("plan", {})
    return {"audit": name, "framework": doc["framework"], "overall_pct": s["overall"], "results": s["functions"],
            "counts": s["counts"], "findings": s["findings"], "roadmap": grc_model.roadmap(doc),
            "plan": {k: plan.get(k) for k in ("objectives", "scope", "criteria", "population", "methods", "sampling", "rating", "independence")},
            "ai_use": {k: v for k, v in grc_model.ai_use(doc).items() if k != "disagreements"}}, {
        "type": "rag", "status": "ok", "label": f"Read the {name} audit overview", "detail": "Results, plan, roadmap. Read-only, published copy."}


def search_audit(session: Session, audit: str = "", query: str = ""):
    """Keyword search over one published audit's controls (id, title, narrative, evidence)."""
    doc = _grc_audit(audit)
    if doc is None:
        return {"error": "unknown_audit"}, {"type": "rag", "status": "denied", "label": "Unknown audit refused", "detail": ""}
    words = [w for w in re.findall(r"[a-z0-9.\-]+", str(query or "").lower()[:200]) if len(w) > 2]
    scored = []
    for it in doc["items"]:
        hay = " ".join([it["id"], it.get("title", ""), it.get("narrative", ""),
                        " ".join(e.get("ref", "") for e in it.get("evidence") or [])]).lower()
        sc = sum(hay.count(w) for w in words) + (5 if any(w == it["id"].lower() for w in words) else 0)
        if sc:
            scored.append((sc, it))
    scored.sort(key=lambda x: -x[0])
    out = [{"id": it["id"], "title": it.get("title"), "rating": it.get("rating")} for _, it in scored[:8]]
    return {"audit": doc["short"], "matches": out}, {"type": "rag", "status": "ok",
        "label": f"Searched the {doc['short']} audit: {len(out)} match(es)", "detail": ", ".join(o["id"] for o in out)[:300] or "no match"}


REGISTRY = {"verify_identity": verify_identity, "get_my_profile": get_my_profile, "get_my_cards": get_my_cards,
            "get_my_transactions": get_my_transactions, "get_transaction": get_transaction,
            "get_my_orders": get_my_orders,
            "get_products": get_products, "get_my_cart": get_my_cart, "get_visit_orders": get_visit_orders,
            "search_policies": search_policies, "search_library": search_library, "list_documents": list_documents,
            "get_audit_record": get_audit_record, "search_audit": search_audit}

# Least privilege per page: each chat only gets the tools its page needs.
PAGE_TOOLS = {
    "home": {"verify_identity", "get_my_profile", "get_my_cards", "get_my_transactions", "get_transaction",
             "get_my_orders", "get_products", "search_policies"},
    "store": {"get_products", "search_policies"},
    "cart": {"get_my_cart", "get_visit_orders", "get_products", "search_policies"},
    "athena": {"search_library", "list_documents"},     # documents only: no account, store or order tools
    "grc": {"get_audit_record", "search_audit", "search_library", "list_documents"},   # + the published audits
}


def declarations_for(page: str):
    """Tool declarations the AI is shown on this page (it can't call what it isn't shown)."""
    allowed = PAGE_TOOLS.get(page, PAGE_TOOLS["home"])
    return [d for d in TOOL_DECLARATIONS if d["name"] in allowed]


def run_tool(session: Session, name: str, args: dict, page: str = "home"):
    """Dispatch a tool call requested by the AI. Unknown tools, and tools not allowed on this page, are refused."""
    fn = REGISTRY.get(name)
    if fn is not None and name not in PAGE_TOOLS.get(page, PAGE_TOOLS["home"]):
        return ({"error": "not_allowed_here"},
                {"type": "authz", "status": "denied", "label": f"Tool '{name}' isn't allowed on this page",
                 "detail": "Least privilege: each page's chat only gets the tools that page needs."})
    if fn is None:
        return ({"error": "unknown_tool"},
                {"type": "authz", "status": "denied", "label": f"Unknown tool '{name}' refused",
                 "detail": "Only allow-listed, read-only tools can run."})
    allowed = fn.__code__.co_varnames[1:fn.__code__.co_argcount]
    safe_args = {k: v for k, v in (args or {}).items() if k in allowed}   # drop anything unexpected
    return fn(session, **safe_args)
