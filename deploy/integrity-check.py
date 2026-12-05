#!/usr/bin/env python3
"""
integrity-check.py - the on-server file integrity check (alert-only).

Every 5 minutes (tucker-integrity.timer) it compares, byte for byte, what is actually on the server with the commit
that was deployed:
  1. the web root (/var/www/html) against the repo's site/ folder, file by file, plus any file the deploy never put there
  2. the app's own code and config (/opt/tucker: every tracked file) against that same commit, plus any new file
     dropped into app/, deploy/ or policies/
  3. that the deployed commit is one GitHub published (the commit is on the remote branch as of the last deploy)

It changes nothing. It only reads files and git objects (no fetch, no index writes) and reports to the system journal
as "tucker-integrity", where the SOC for AI picks it up:
  - "INTEGRITY OK: ..."            on the first run, on recovery and once an hour
  - "INTEGRITY MISMATCH ...:"      when a difference is CONFIRMED: seen on two runs in a row, 5 minutes apart
Safeguards against false alarms:
  - a deploy in progress (update.sh holds /run/tucker-deploy.lock) or one finished under 2 minutes ago: the run is
    skipped, so files half-copied by a deploy never count
  - GitHub unreachable: never a mismatch on its own. The comparison is against the deployed commit already on disk;
    GitHub is only asked (ls-remote) whether the server is behind, which is reported as information
Alert-only for now: a check that takes down a healthy site is its own kind of incident. Taking the site offline
behind a maintenance page on a confirmed difference is the planned next step, once this has run clean for a while.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(os.environ.get("TPP_REPO", "/opt/tucker"))
WEBROOT = Path(os.environ.get("TPP_WEBROOT", "/var/www/html"))
STATE = Path(os.environ.get("TPP_INTEGRITY_STATE", "/var/lib/tucker-integrity/state.json"))
LOCK = Path(os.environ.get("TPP_DEPLOY_LOCK", "/run/tucker-deploy.lock"))
LAST_DEPLOY = Path(os.environ.get("TPP_LAST_DEPLOY", "/var/lib/tucker-deploy/last"))
ALLOW = Path(os.environ.get("TPP_INTEGRITY_ALLOW", "/etc/tucker/integrity-allow"))   # extra web-root files that belong
WATCH_NEW = ("app", "deploy", "policies")      # folders where a new, untracked file is suspicious
IGNORE_PARTS = {"__pycache__", ".pytest_cache"}
HEARTBEAT = 3600


def git(*args: str, timeout: int = 20) -> str:
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, check=True, timeout=timeout).stdout


def blob_sha(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()   # noqa: S324 - git's own object id, not security


def say(text: str, priority: str = "info"):
    """One line in the journal as tucker-integrity (the SOC reads it); printed too when run by hand."""
    print(text, flush=True)
    try:
        subprocess.run(["logger", "-t", "tucker-integrity", "-p", f"user.{priority}", text], check=False, timeout=10)
    except OSError:
        pass


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(st: dict):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=1))
    tmp.replace(STATE)


def deploy_busy(now: float) -> bool:
    if LOCK.exists() and now - LOCK.stat().st_mtime < 900:          # a stale lock (crashed deploy) doesn't block forever
        return True
    try:
        return now - float(LAST_DEPLOY.read_text().strip()) < 120
    except (OSError, ValueError):
        return False


def differences() -> tuple:
    """(list of differences, facts). Each difference is a short, path-level description (no file contents)."""
    head = git("rev-parse", "HEAD").strip()
    branch = git("rev-parse", "--abbrev-ref", "HEAD").strip()
    tree = {}
    for line in git("ls-tree", "-r", "HEAD").splitlines():
        meta, path = line.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind == "blob" and mode != "120000":                    # symlinks aren't compared byte for byte
            tree[path] = sha
    diffs = []
    # 1. The web root against site/.
    site = {p[len("site/"):]: s for p, s in tree.items() if p.startswith("site/")}
    for rel, sha in site.items():
        f = WEBROOT / rel
        if not f.is_file():
            diffs.append(f"web root: {rel} is missing")
        elif blob_sha(f) != sha:
            diffs.append(f"web root: {rel} differs from the deployed commit")
    allow = set()
    try:
        allow = {x.strip() for x in ALLOW.read_text().splitlines() if x.strip() and not x.startswith("#")}
    except OSError:
        pass
    for f in WEBROOT.rglob("*"):
        if f.is_file() and not (set(f.relative_to(WEBROOT).parts) & IGNORE_PARTS):
            rel = f.relative_to(WEBROOT).as_posix()
            if rel not in site and rel not in allow and not rel.startswith(".well-known/"):
                diffs.append(f"web root: {rel} is not part of the site")
    # 2. The app's own code and config.
    for path, sha in tree.items():
        if path.startswith("site/"):
            continue
        f = REPO / path
        if not f.is_file():
            diffs.append(f"app code: {path} is missing")
        elif blob_sha(f) != sha:
            diffs.append(f"app code: {path} differs from the deployed commit")
    for top in WATCH_NEW:
        for f in (REPO / top).rglob("*"):
            if f.is_file() and not (set(f.relative_to(REPO).parts) & IGNORE_PARTS):
                rel = f.relative_to(REPO).as_posix()
                if rel not in tree:
                    diffs.append(f"app code: {rel} is a new file the deploy didn't put there")
    # 3. The deployed commit is on GitHub's branch (as fetched by the last deploy's git pull).
    try:
        git("merge-base", "--is-ancestor", "HEAD", f"origin/{branch}")
    except subprocess.CalledProcessError:
        diffs.append(f"commit {head[:7]} is not on GitHub's {branch} branch")
    # GitHub itself, for information only: is there a newer commit not deployed yet?
    try:
        remote = git("ls-remote", "origin", f"refs/heads/{branch}", timeout=15).split()[:1]
        github = "behind GitHub (deploy pending)" if remote and remote[0] != head else "matches GitHub"
    except (subprocess.SubprocessError, OSError):
        github = "GitHub unreachable (compared against the deployed commit on disk)"
    return diffs, {"commit": head[:7], "branch": branch, "site_files": len(site), "app_files": len(tree) - len(site),
                   "github": github}


def main() -> int:
    now = time.time()
    st = load_state()
    if deploy_busy(now):
        print("Deploy in progress or just finished: skipped.")
        return 0
    try:
        diffs, facts = differences()
    except (subprocess.SubprocessError, OSError) as e:
        say(f"INTEGRITY CHECK ERROR: could not read the repo ({type(e).__name__}); no verdict this run", "warning")
        return 0
    key = hashlib.sha256("\n".join(sorted(diffs)).encode()).hexdigest()[:16] if diffs else ""
    summary = f"{facts['site_files']} site files and {facts['app_files']} app files vs commit {facts['commit']} ({facts['branch']}); {facts['github']}"
    if diffs:
        if st.get("pending") == key:                        # the same differences on two runs in a row: confirmed
            if st.get("alerted") != key:
                shown = "; ".join(sorted(diffs)[:5]) + (f"; and {len(diffs) - 5} more" if len(diffs) > 5 else "")
                say(f"INTEGRITY MISMATCH (confirmed, alert-only): {len(diffs)} difference(s): {shown}. {summary}", "crit")
                st["alerted"] = key
        else:
            print(f"{len(diffs)} difference(s) seen once; waiting for the next run to confirm.")
        st["pending"] = key
    else:
        if st.get("alerted") or not st.get("ok_at") or now - st.get("ok_at", 0) >= HEARTBEAT:
            say(f"INTEGRITY OK: {summary}" + (" (recovered)" if st.get("alerted") else ""))
            st["ok_at"] = now
        st.pop("pending", None)
        st.pop("alerted", None)
    st.update(last_run=now, last_result="mismatch" if diffs else "ok", differences=sorted(diffs)[:50], facts=facts)
    save_state(st)
    return 0


if __name__ == "__main__":
    sys.exit(main())
