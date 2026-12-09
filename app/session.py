"""
session.py - per-visitor conversation state, kept in server memory.

Each browser gets a random session id (in one strictly necessary, HttpOnly cookie).
The session holds WHO has been verified. That's the key security decision: the AI never
says whose data to fetch; the application looks it up from the verified session.
Sessions expire after 30 minutes of inactivity and nothing here is written to disk.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import secrets
import threading
import time
from dataclasses import dataclass, field

SESSION_TTL_SECONDS = 30 * 60
MAX_VERIFY_ATTEMPTS = 3
MAX_SESSIONS = 5000     # hard cap on live sessions, so a flood of new cookies can't exhaust the app's memory


@dataclass
class Session:
    """Everything we remember about one visitor's chat, only while it's active."""
    id: str
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    customer_id: int | None = None          # set ONLY by a successful identity check
    customer_first_name: str | None = None
    customer_ref: str | None = None         # e.g. TPP-1001, set together with customer_id
    verify_attempts: int = 0
    message_times: list = field(default_factory=list)
    message_count: int = 0
    history: list = field(default_factory=list)   # recent (role, text) pairs for context (home page chat)
    recent_inputs: list = field(default_factory=list)  # the visitor's last few messages, to catch an injection split across them
    page_history: dict = field(default_factory=dict)  # separate short histories for the store and cart chats
    current_cart: list = field(default_factory=list)  # the cart the browser sent with the latest cart-page message
    order_refs: list = field(default_factory=list)  # Treats orders placed in THIS visit (cart chat may show only these)
    cipher_run: str | None = None  # this visitor's Cipher's Lair run, if any
    client_ip: str | None = None  # the current request's IP, kept in memory only, for per-network limits (never stored)
    verify_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)  # one identity check at a time

    def locked_out(self) -> bool:
        """True after too many failed identity checks (stops guessing). Being verified already doesn't
        exempt a session: otherwise verifying as the published demo customer would allow unlimited guesses
        at everyone else."""
        return self.verify_attempts >= MAX_VERIFY_ATTEMPTS


_SESSIONS: dict[str, Session] = {}
_LOCK = threading.RLock()   # parallel requests run in worker threads: every change to the store happens under this lock


def get_or_create(session_id: str | None) -> Session:
    """Return the visitor's live session, or start a new one with a fresh random id."""
    with _LOCK:
        _expire_old()
        s = _SESSIONS.get(session_id or "")
        if s is None:
            if len(_SESSIONS) >= MAX_SESSIONS:
                _evict_one()
            s = Session(id=secrets.token_urlsafe(24))
            _SESSIONS[s.id] = s
        s.last_seen = time.time()
        return s


def peek(session_id: str | None) -> Session | None:
    """Look up a live session without creating one (used by read-only status checks)."""
    with _LOCK:
        _expire_old()
        return _SESSIONS.get(session_id or "")


_NEW_LOCK = threading.Lock()


def may_start(ip: str | None) -> bool:
    """May this network start another stored session? Counts new sessions per IP per minute (as an anonymous code,
    like every other limit) in one locked step. Cipher's signed demo runs open many on purpose, so they get four
    times the allowance on their own run id."""
    if not ip:
        return True
    from . import limits                 # imported here: limits needs the database, sessions mostly don't
    from .config import SETTINGS
    per_min = SETTINGS.new_sessions_per_ip_per_minute * (4 if ip.startswith("cipher-run:") else 1)
    with _NEW_LOCK:
        if limits.over_limit("session_new_ip", ip, per_min, 60):
            return False
        limits.record("session_new_ip", ip)
    return True


def count() -> int:
    """How many sessions are live right now (for tests and the health of the cap)."""
    with _LOCK:
        return len(_SESSIONS)


def sign_out_customer(s: Session):
    """Forget who the visitor verified as (the chat history about that account goes too)."""
    s.customer_id = s.customer_first_name = s.customer_ref = None
    s.history = []
    s.verify_attempts = 0


def rotate(s: Session):
    """Give a session a brand-new random id (used right after identity verification), dropping the old id."""
    with _LOCK:
        _SESSIONS.pop(s.id, None)
        s.id = secrets.token_urlsafe(24)
        _SESSIONS[s.id] = s


def reset(session_id: str | None):
    """Forget a visitor's session (the 'start over' button)."""
    with _LOCK:
        _SESSIONS.pop(session_id or "", None)


def _expire_old():
    """Drop sessions idle longer than the time limit (caller holds _LOCK)."""
    cutoff = time.time() - SESSION_TTL_SECONDS
    for sid in [k for k, v in _SESSIONS.items() if v.last_seen < cutoff]:
        _SESSIONS.pop(sid, None)


def _evict_one():
    """Store is full: drop the longest-idle session, preferring one that never verified (caller holds _LOCK)."""
    pool = [v for v in _SESSIONS.values() if v.customer_id is None] or list(_SESSIONS.values())
    oldest = min(pool, key=lambda v: v.last_seen)
    _SESSIONS.pop(oldest.id, None)
