"""
actions.py - the SOC for AI's response actions: Albert proposes, a human decides, code carries it out.

  1. Evidence   The collector keeps a private evidence file on each source that attacks the site: the full IP, where it
                is (Cloudflare's country, region and city), who owns the network (ASN and reverse DNS), first and last
                seen, request counts, status codes, user agents and its raw log lines. Nothing here is published; only
                the owner's admin page shows it.
  2. Propose    When Albert recommends a block, code checks the source is eligible (a public address, not Cloudflare,
                Google's IAP, the server itself or Cipher, not already blocked or waiting) and files a proposal in
                ops.soc_actions with the full evidence pack.
  3. Decide     The owner approves or denies on /soc-admin.html, behind Cloudflare Access (Google login + 2FA), and the
                app checks Cloudflare's signed login token itself (app/soc/admin.py).
  4. Act        The collector, not the web app, creates the Cloudflare IP block with a block-only token that only it can
                read (CF_BLOCK_TOKEN in /etc/tucker/soc-actions.env). Blocks expire after 7 days; the owner can lift one
                early. Every step becomes an event in the SOC feed, and an approved block lights Eradicate on its incident.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import datetime as dt
import ipaddress
import json
import os
import re
import urllib.request
from collections import Counter

from . import library as L

BLOCK_DAYS = int(os.environ.get("SOC_BLOCK_DAYS", "7"))
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 "
    "188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 "
    "131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32").split()]
GOOGLE_IAP = ipaddress.ip_network("35.235.240.0/20")
SHARED_NETWORK = re.compile(r"mobile|wireless|cellular|t-mobile|verizon|at&t|att-|sprint|vodafone|orange|telefonica|"
                            r"airtel|jio|cgnat|carrier", re.I)
ADMIN_EVENTS = L.ADMIN_EVENTS


def _never_block() -> list:
    """SOC_NEVER_BLOCK in /etc/tucker/tucker.env: addresses or networks never to block (the owner's home, a scanner
    being tested on purpose), comma separated."""
    out = []
    for x in os.environ.get("SOC_NEVER_BLOCK", "").split(","):
        try:
            out.append(ipaddress.ip_network(x.strip(), strict=False))
        except ValueError:
            continue
    return out


def eligible(ip: str) -> str:
    """'' if this address may be proposed for a block, otherwise the reason it may not."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "not an IP address"
    if a.version == 6 and a.ipv4_mapped:                # ::ffff:1.2.3.4 is 1.2.3.4
        a = a.ipv4_mapped
    if any(a in n for n in _never_block()):
        return "on the never-block list (SOC_NEVER_BLOCK)"
    if not a.is_global:
        return "private or internal address (the server itself, or Cipher)"
    if any(a in n for n in CLOUDFLARE):
        return "a Cloudflare address: blocking it would block real visitors"
    if a in GOOGLE_IAP:
        return "Google's IAP range: the owner's own SSH route"
    return ""


# ---------------------------------------------------------------- evidence (private state, never published)
def remember(st: dict, src: str, ip: str, ts: float, line: str, status: int = 0, ua: str = "", page: str = "",
             human: bool = False, attack: bool = False, where: tuple = ()):
    """Keep the evidence on a source: counters for every request, raw lines once it has attacked."""
    # Every source gets a tiny counter (first seen, requests, pages viewed like a person), so if it attacks later
    # the evidence shows what it did before. Only sources that attack get the full evidence file with raw lines.
    seen = st.setdefault("seen", {})
    c = seen.setdefault(src, {"first": ts, "last": ts, "requests": 0, "pages": {}})
    c["last"] = max(c["last"], ts)
    c["requests"] += 1
    if human and page:
        c["pages"][page] = c["pages"].get(page, 0) + 1
        if len(c["pages"]) > 20:
            c["pages"] = dict(Counter(c["pages"]).most_common(20))
    ev = st.setdefault("evidence", {})
    e = ev.get(src)
    if e is None:
        if not attack:
            return                                      # ordinary visitors leave no evidence file
        e = ev[src] = {"ip": ip, "first": c["first"], "last": ts, "requests": c["requests"] - 1, "attacks": 0,
                       "statuses": {}, "uas": {}, "pages": {k: v for k, v in c["pages"].items()}, "lines": [], "where": list(where)}
        if human and page:
            e["pages"][page] -= 1                       # counted again just below
    e["last"] = max(e["last"], ts)
    e["requests"] += 1
    e["attacks"] += 1 if attack else 0
    if status:
        e["statuses"][str(status)] = e["statuses"].get(str(status), 0) + 1
    if ua:
        e["uas"][ua[:160]] = e["uas"].get(ua[:160], 0) + 1
    if human and page:
        e["pages"][page] = e["pages"].get(page, 0) + 1
    e["pages"] = {k: v for k, v in e["pages"].items() if v > 0}
    if where and any(where) and sum(map(bool, where)) > sum(map(bool, e.get("where") or [])):
        e["where"] = list(where)                       # a fuller location (city, region, country) fills in a thinner one
    # Bounded however long it attacks: the first 10 lines (how it started) and the latest 30.
    if len(e["lines"]) >= 40:
        del e["lines"][10]
    e["lines"].append([ts, line[:300]])
    if len(e["uas"]) > 8:
        e["uas"] = dict(Counter(e["uas"]).most_common(8))


MAX_EVIDENCE = 600          # sources with a full evidence file (a botnet keeps the busiest and most recent)
MAX_SEEN = 5000             # sources with a tiny counter


def prune(st: dict, now: float, keep: float = 86400):
    """Forget sources quiet for a day, and keep memory bounded during a botnet-sized attack."""
    if now - st.get("ev_prune", 0) < 30 and len(st.get("evidence", {})) <= MAX_EVIDENCE and len(st.get("seen", {})) <= MAX_SEEN:
        return
    st["ev_prune"] = now
    ev = {k: v for k, v in st.get("evidence", {}).items() if now - v["last"] <= keep}
    if len(ev) > MAX_EVIDENCE:
        ev = dict(sorted(ev.items(), key=lambda kv: (kv[1]["attacks"] > 20, kv[1]["last"]))[-MAX_EVIDENCE:])
    st["evidence"] = ev
    seen = {k: v for k, v in st.get("seen", {}).items() if now - v["last"] <= keep}
    if len(seen) > MAX_SEEN:
        seen = dict(sorted(seen.items(), key=lambda kv: kv[1]["last"])[-MAX_SEEN:])
    st["seen"] = seen


def pack(st: dict, inc: dict, note: dict, owner_lookup=None) -> dict | None:
    """The evidence pack for one proposal: everything the owner needs to decide."""
    from .collect import mask_ip, plural
    src = next((e["src"] for e in inc.get("_events", []) if e.get("src")), "")
    e = st.get("evidence", {}).get(src)
    if not e:
        return None
    ip = e["ip"]
    owner = ""
    if owner_lookup:
        try:
            owner = owner_lookup(ip)
        except Exception:       # noqa: BLE001 - best effort
            owner = ""
    warnings = []
    if e["pages"]:
        warnings.append(f"This address also viewed {plural(sum(e['pages'].values()), 'page')} the way a real browser does: a person "
                        "may share it.")
    if SHARED_NETWORK.search(owner or ""):
        warnings.append("The network looks like a mobile carrier or shared network: a block can hit other people too.")
    where = e.get("where") or []
    by = {}
    for x in inc["_events"]:
        lib = next((v for entries in L.catalog().values() for v in entries if v["id"] == x["sig"]), {})
        d = by.setdefault(x["sig"], {"id": x["sig"], "name": x["name"], "severity": x["severity"], "owasp": x["owasp"],
                                     "mitre": x["mitre"], "why": x.get("why") or lib.get("why", ""), "count": 0})
        d["count"] += 1
    techniques = sorted(by.values(), key=lambda d: (-L.SEVERITIES.index(d["severity"]), -d["count"]))
    minutes = max(1, round((inc["last"] - inc["opened"]) / 60))
    crit = sum(1 for x in inc["_events"] if x["severity"] == "critical")
    got = inc.get("outcomes", {}).get("reached the app", 0) + inc.get("outcomes", {}).get("server error", 0)
    case_for = [f"{plural(inc['count'], 'attack event')} from this one address in {plural(minutes, 'minute')}, using "
                f"{plural(len(techniques), 'different technique')}{f', {crit} of them critical' if crit else ''}.",
                f"Kill chain reached: {' > '.join(inc.get('tactics') or []) or 'n/a'}.",
                ("Nothing got through: every request was blocked or hit nothing." if not got else
                 f"{plural(got, 'request')} reached the app or caused a server error: look at those lines first."),
                f"Requests seen from this address in the last 24 hours: {e['requests']} ({e['attacks']} matched the attack library)."]
    return {
        "ip": ip, "ip_masked": mask_ip(ip), "network_owner": owner or "unknown",
        "location": ", ".join(x for x in where if x) or "unknown",
        "first_seen": e["first"], "last_seen": e["last"], "requests": e["requests"], "attack_requests": e["attacks"],
        "status_codes": e["statuses"], "user_agents": sorted(e["uas"].items(), key=lambda x: -x[1])[:5],
        "human_pages": e["pages"], "raw_lines": e["lines"][-40:],
        "incident": {k: inc.get(k) for k in ("id", "title", "severity", "count", "layers", "tactics", "owasp", "mitre",
                                                "outcomes", "status", "stages", "opened", "last")},
        "techniques": techniques,
        "events": [{"ts": x["ts"], "sig": x["sig"], "name": x["name"], "severity": x["severity"], "detail": x["detail"],
                    "outcome": x["outcome"], "stage": x.get("stage", "")} for x in inc["_events"][-80:]],
        "case_for": case_for, "case_against": warnings,
        "albert": {k: note.get(k) for k in ("thoughts", "assessment", "next_step", "ai")},
        "warnings": warnings,
        "lookups": {"AbuseIPDB": f"https://www.abuseipdb.com/check/{ip}", "GreyNoise": f"https://viz.greynoise.io/ip/{ip}",
                    "Shodan": f"https://www.shodan.io/host/{ip}", "VirusTotal": f"https://www.virustotal.com/gui/ip-address/{ip}"},
    }


# ---------------------------------------------------------------- proposals
def propose(conn, inc: dict, evidence: dict) -> str:
    """File a block proposal. Returns '' when filed, otherwise why not."""
    why = eligible(evidence["ip"])
    if why:
        return why
    busy = conn.execute("SELECT id FROM ops.soc_actions WHERE kind = 'block_ip' AND target = %s "
                        "AND status IN ('proposed', 'approved', 'active', 'lift_requested')", (evidence["ip"],)).fetchone()
    if busy:
        return f"already proposed or blocked (action #{busy['id']})"
    denied = conn.execute("SELECT id FROM ops.soc_actions WHERE kind = 'block_ip' AND target = %s AND status = 'denied' "
                          "AND decided_at > now() - interval '24 hours'", (evidence["ip"],)).fetchone()
    if denied:
        return f"the owner decided not to block it in the last 24 hours (action #{denied['id']})"
    src = next((e["src"] for e in inc.get("_events", []) if e.get("src")), "")
    conn.execute("INSERT INTO ops.soc_actions (kind, target, target_masked, incident_id, incident_src, title, reason, evidence) "
                 "VALUES ('block_ip', %s, %s, %s, %s, %s, %s, %s)",
                 (evidence["ip"], evidence["ip_masked"], inc["id"], src, inc["title"][:200],
                  (evidence["albert"].get("assessment") or "")[:500], json.dumps(evidence)))
    return ""


# ---------------------------------------------------------------- carrying out decisions (the collector only)
def _cf(method: str, path: str, body: dict | None = None) -> dict:
    token, zone = os.environ.get("CF_BLOCK_TOKEN", ""), os.environ.get("CF_ZONE_ID", "")
    if not token or not zone:
        raise RuntimeError("no block token configured (CF_BLOCK_TOKEN in /etc/tucker/soc-actions.env)")
    req = urllib.request.Request(f"https://api.cloudflare.com/client/v4/zones/{zone}/firewall/access_rules/rules{path}",
                                 method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:
        out = json.loads(e.read() or b"{}")
    if not out.get("success"):
        raise RuntimeError("; ".join(x.get("message", "") for x in out.get("errors", [])) or "Cloudflare refused the request")
    return out.get("result") or {}


def process(conn, emit, alog, now: float, cf=None):
    """Carry out approved blocks, lift requested or expired ones, and report every decision as SOC events.
    `emit(kind, row, detail)` records a feed event; `alog(text, inc)` writes to Albert's activity log."""
    cf = cf or _cf
    for row in conn.execute("SELECT * FROM ops.soc_actions WHERE status = 'approved' ORDER BY id").fetchall():
        # Checked again here, by the collector: a row it didn't write (or one changed since) can't block a
        # Cloudflare address, the owner's route or anything on the never-block list.
        why = eligible(row["target"]) if row["kind"] == "block_ip" else "unknown action"
        if why:
            conn.execute("UPDATE ops.soc_actions SET status = 'failed', error = %s WHERE id = %s", (f"refused: {why}"[:300], row["id"]))
            emit("failed", row, f"Action #{row['id']}: refused by the collector ({why})")
            continue
        emit("approved", row, f"Action #{row['id']}: {row['decided_by'] or 'owner'} approved blocking {row['target_masked']}")
        try:
            res = cf("POST", "", {"mode": "block", "configuration": {"target": "ip6" if ":" in row["target"] else "ip",
                                                                        "value": row["target"]},
                                  "notes": f"TPP SOC for AI action #{row['id']}: proposed by Albert, approved by the owner. "
                                           f"Expires after {BLOCK_DAYS} days."})
            exp = dt.datetime.fromtimestamp(now, dt.timezone.utc) + dt.timedelta(days=BLOCK_DAYS)
            conn.execute("UPDATE ops.soc_actions SET status = 'active', executed_at = now(), expires_at = %s, cf_rule_id = %s "
                         "WHERE id = %s", (exp, res.get("id", ""), row["id"]))
            emit("blocked", row, f"{row['target_masked']} blocked at Cloudflare's edge for {BLOCK_DAYS} days (action #{row['id']})")
            alog(f"A human approved my proposal: {row['target_masked']} is blocked at Cloudflare for {BLOCK_DAYS} days.", row["incident_id"])
        except Exception as e:      # noqa: BLE001 - a failed block is reported, never retried blindly
            # The call may have timed out AFTER Cloudflare created the rule: look for it, so a block never goes
            # untracked (and so never expires).
            rule = _find_rule(cf, row)
            if rule:
                exp = dt.datetime.fromtimestamp(now, dt.timezone.utc) + dt.timedelta(days=BLOCK_DAYS)
                conn.execute("UPDATE ops.soc_actions SET status = 'active', executed_at = now(), expires_at = %s, cf_rule_id = %s "
                             "WHERE id = %s", (exp, rule, row["id"]))
                emit("blocked", row, f"{row['target_masked']} blocked at Cloudflare's edge for {BLOCK_DAYS} days (action #{row['id']})")
                continue
            conn.execute("UPDATE ops.soc_actions SET status = 'failed', error = %s WHERE id = %s", (str(e)[:300], row["id"]))
            emit("failed", row, f"Action #{row['id']}: {str(e)[:120]}")
    for row in conn.execute("SELECT * FROM ops.soc_actions WHERE status = 'denied' AND decided_at > now() - interval '24 hours' "
                            "AND (error IS NULL OR error <> 'reported')").fetchall():
        emit("denied", row, f"Action #{row['id']}: the owner chose not to block {row['target_masked']}"
                            + (f" ({row['decision_note'][:80]})" if row["decision_note"] else ""))
        alog(f"A human reviewed my proposal for {row['target_masked']} and decided not to block. Noted.", row["incident_id"])
        conn.execute("UPDATE ops.soc_actions SET error = 'reported' WHERE id = %s", (row["id"],))
    for row in conn.execute("SELECT * FROM ops.soc_actions WHERE (status = 'lift_requested' OR "
                            "(status = 'active' AND expires_at < now())) AND (retry_at IS NULL OR retry_at < now())").fetchall():
        expired = row["status"] == "active"
        try:
            if row["cf_rule_id"]:
                try:
                    cf("DELETE", f"/{row['cf_rule_id']}")
                except RuntimeError as e:
                    if "not found" not in str(e).lower() and "could not find" not in str(e).lower():
                        raise                                # already gone at Cloudflare: that's what we wanted
            conn.execute("UPDATE ops.soc_actions SET status = %s, error = NULL WHERE id = %s", ("expired" if expired else "removed", row["id"]))
            emit("lifted", row, f"Block on {row['target_masked']} {'expired' if expired else 'lifted by the owner'} (action #{row['id']})")
        except Exception as e:      # noqa: BLE001 - tried again in 5 minutes, not every 5 seconds
            conn.execute("UPDATE ops.soc_actions SET error = %s, retry_at = now() + interval '5 minutes' WHERE id = %s",
                         (str(e)[:300], row["id"]))
    conn.execute("DELETE FROM ops.soc_actions WHERE status IN ('denied', 'removed', 'expired', 'failed') "
                 "AND created_at < now() - interval '30 days'")


def _find_rule(cf, row) -> str:
    """The id of a Cloudflare rule this action already created, or ''."""
    try:
        res = cf("GET", f"?configuration.value={row['target']}&mode=block&per_page=5")
        for r in res if isinstance(res, list) else []:
            if f"action #{row['id']}:" in (r.get("notes") or ""):
                return r.get("id", "")
    except Exception:       # noqa: BLE001 - best effort
        pass
    return ""


def public_summary(conn) -> list:
    """What the public page may show about response actions: masked targets and statuses only."""
    rows = conn.execute("SELECT id, created_at, target_masked, status, title, decided_at, expires_at FROM ops.soc_actions "
                        "ORDER BY (status = 'proposed') DESC, id DESC LIMIT 40").fetchall()
    return [{"id": r["id"], "created": r["created_at"].timestamp(), "target": r["target_masked"], "status": r["status"],
             "title": r["title"], "decided": r["decided_at"].timestamp() if r["decided_at"] else None,
             "expires": r["expires_at"].timestamp() if r["expires_at"] else None} for r in rows]
