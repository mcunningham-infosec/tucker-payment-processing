"""
store.py - the AI GRC Platform's database access: working and published copies of each audit, and the audit trail.

Each audit (engagement) is one document (stage records, findings, profile) plus one row per control or requirement,
so autosaving one control rewrites one small row, not the whole audit. The first read loads the canonical audits from
grc/seed/*.json into both copies. All SQL is parameterized.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import copy as _copy
import json
import pathlib

from psycopg.types.json import Jsonb

from .. import db

SEED_DIR = pathlib.Path(__file__).resolve().parent.parent.parent / "grc" / "seed"
ENGAGEMENTS = ("csf", "airmf", "iso42001", "iso27001", "pci", "euaia")
CLIENT = "_client"


# Every seed file the platform may read, fixed when the module loads: a request picks one, never names a path.
SEED_FILES = {e: SEED_DIR / (e + ".json") for e in ENGAGEMENTS}
SEED_FILES[CLIENT] = SEED_DIR / "client.json"


def seed(engagement: str) -> dict:
    """The canonical audit (or the client profile) from the repository."""
    path = SEED_FILES.get(engagement)
    if path is None:
        raise ValueError("unknown engagement")
    return json.loads(path.read_text())


def _write(c, copy_: str, engagement: str, doc: dict):
    """Replace one copy of one engagement (document + items) inside the caller's transaction."""
    items = doc.get("items")
    head = {k: v for k, v in doc.items() if k != "items"}
    c.execute("INSERT INTO grc.docs (copy, engagement, doc) VALUES (%s, %s, %s) "
              "ON CONFLICT (copy, engagement) DO UPDATE SET doc = EXCLUDED.doc, updated_at = now()",
              (copy_, engagement, Jsonb(head)))
    if items is not None:
        c.execute("DELETE FROM grc.items WHERE copy = %s AND engagement = %s", (copy_, engagement))
        with c.cursor() as cur:
            cur.executemany("INSERT INTO grc.items (copy, engagement, item_id, ord, data) VALUES (%s, %s, %s, %s, %s)",
                            [(copy_, engagement, it["id"], n, Jsonb(it)) for n, it in enumerate(items)])


def ensure_seeded():
    """Load any missing engagement from the seed files into both copies (first run, or a new engagement)."""
    with db.connect() as c:
        have = {(r["copy"], r["engagement"]) for r in c.execute("SELECT copy, engagement FROM grc.docs").fetchall()}
        for eng in (CLIENT,) + ENGAGEMENTS:
            for copy_ in ("published", "working"):
                if (copy_, eng) not in have:
                    with c.transaction():
                        _write(c, copy_, eng, seed(eng))


def load(engagement: str, copy_: str = "published") -> dict:
    """One engagement as a single document with its items in order (or the client profile)."""
    ensure_seeded()
    with db.connect() as c:
        row = c.execute("SELECT doc FROM grc.docs WHERE copy = %s AND engagement = %s", (copy_, engagement)).fetchone()
        if not row:
            raise KeyError(engagement)
        doc = row["doc"]
        if engagement != CLIENT:
            doc["items"] = [r["data"] for r in c.execute(
                "SELECT data FROM grc.items WHERE copy = %s AND engagement = %s ORDER BY ord",
                (copy_, engagement)).fetchall()]
    return doc


def trail(engagement: str, who: str, action: str, target: str, before=None, after=None, note: str = ""):
    with db.connect() as c:
        c.execute("INSERT INTO grc.trail (engagement, who, action, target, before, after, note) "
                  "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                  (engagement, who[:120], action[:20], target[:60], Jsonb(before) if before is not None else None,
                   Jsonb(after) if after is not None else None, (note or "")[:1000]))


def history(engagement: str, limit: int = 200) -> list:
    with db.connect() as c:
        rows = c.execute("SELECT id, at, who, action, target, before, after, note FROM grc.trail "
                         "WHERE engagement = %s ORDER BY id DESC LIMIT %s", (engagement, limit)).fetchall()
    return [{**r, "at": r["at"].timestamp()} for r in rows]


def get_item(engagement: str, item_id: str) -> dict:
    ensure_seeded()
    with db.connect() as c:
        r = c.execute("SELECT data FROM grc.items WHERE copy = 'working' AND engagement = %s AND item_id = %s",
                      (engagement, item_id)).fetchone()
    if not r:
        raise KeyError(item_id)
    return r["data"]


from contextlib import contextmanager


@contextmanager
def locked_item(engagement: str, item_id: str):
    """Read one control FOR UPDATE, let the caller change it, write it back, all in one transaction, so two saves
    (or an Athena run and an edit) can't overwrite each other. Raises KeyError if it doesn't exist."""
    ensure_seeded()
    with db.connect() as c:
        with c.transaction():
            r = c.execute("SELECT data FROM grc.items WHERE copy = 'working' AND engagement = %s AND item_id = %s FOR UPDATE",
                          (engagement, item_id)).fetchone()
            if not r:
                raise KeyError(item_id)
            item = r["data"]
            yield item
            c.execute("UPDATE grc.items SET data = %s, updated_at = now() WHERE copy = 'working' AND engagement = %s "
                      "AND item_id = %s", (Jsonb(item), engagement, item_id))


@contextmanager
def locked_doc(engagement: str):
    """The working copy's document (stages, findings, profile) locked for one read-modify-write."""
    ensure_seeded()
    with db.connect() as c:
        with c.transaction():
            r = c.execute("SELECT doc FROM grc.docs WHERE copy = 'working' AND engagement = %s FOR UPDATE",
                          (engagement,)).fetchone()
            if not r:
                raise KeyError(engagement)
            doc = r["doc"]
            yield doc
            c.execute("UPDATE grc.docs SET doc = %s, updated_at = now() WHERE copy = 'working' AND engagement = %s",
                      (Jsonb({k: v for k, v in doc.items() if k != "items"}), engagement))


def put_item(engagement: str, item: dict):
    with db.connect() as c:
        n = c.execute("UPDATE grc.items SET data = %s, updated_at = now() WHERE copy = 'working' AND engagement = %s "
                      "AND item_id = %s", (Jsonb(item), engagement, item["id"])).rowcount
    if not n:
        raise KeyError(item["id"])


def get_doc(engagement: str) -> dict:
    """The working copy's document without its items (stages, findings, profile)."""
    ensure_seeded()
    with db.connect() as c:
        r = c.execute("SELECT doc FROM grc.docs WHERE copy = 'working' AND engagement = %s", (engagement,)).fetchone()
    if not r:
        raise KeyError(engagement)
    return r["doc"]


def put_doc(engagement: str, doc: dict):
    head = {k: v for k, v in doc.items() if k != "items"}
    with db.connect() as c:
        c.execute("UPDATE grc.docs SET doc = %s, updated_at = now() WHERE copy = 'working' AND engagement = %s",
                  (Jsonb(head), engagement))


def copy_client_to_published():
    with db.connect() as c:
        c.execute("INSERT INTO grc.docs (copy, engagement, doc) SELECT 'published', engagement, doc FROM grc.docs "
                  "WHERE copy = 'working' AND engagement = %s ON CONFLICT (copy, engagement) DO UPDATE SET "
                  "doc = EXCLUDED.doc, updated_at = now()", (CLIENT,))


def publish(engagement: str):
    """Working -> published (what visitors see)."""
    doc = load(engagement, "working")
    with db.connect() as c:
        with c.transaction():
            _write(c, "published", engagement, doc)


def reset(engagement: str):
    """Working copy <- published copy (undo every unpublished change)."""
    doc = load(engagement, "published")
    with db.connect() as c:
        with c.transaction():
            _write(c, "working", engagement, doc)


def reload_seed(engagement: str):
    """Both copies <- the canonical audit in the repository."""
    with db.connect() as c:
        with c.transaction():
            for copy_ in ("published", "working"):
                _write(c, copy_, engagement, seed(engagement))


def blank(engagement: str):
    """A fresh engagement on the working copy: same client, framework and control list; every stage, rating,
    narrative, evidence item, finding and decision emptied. The published copy is untouched."""
    doc = _copy.deepcopy(seed(engagement))
    keep_plan = {"roles": doc["stages"]["plan"].get("roles", {})}
    doc["stages"] = {sid: {"status": "not_started"} for sid in doc["stages"]}
    doc["stages"]["plan"].update(keep_plan)
    doc["stages"]["pbc"]["requests"] = []
    doc["findings"] = []
    for it in doc["items"]:
        for k in ("rating", "narrative", "justification"):
            if k in it:
                it[k] = ""
        it.update({"evidence": [], "notes": [], "findings": [], "applicable": True, "ai": None,
                   "approval": {"status": "none"}})
    for p in doc.get("profile", []):
        p["current"] = ""
    with db.connect() as c:
        with c.transaction():
            _write(c, "working", engagement, doc)
