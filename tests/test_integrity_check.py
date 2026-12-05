"""The on-server integrity check (deploy/integrity-check.py) against a real git clone and web root."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "integrity-check.py"


def _git(cwd, *a):
    return subprocess.run(["git", "-C", str(cwd), *a], capture_output=True, text=True, check=True).stdout


def _setup(tmp_path):
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    (work / "site" / "assets").mkdir(parents=True)
    (work / "site" / "index.html").write_text("<p>hi</p>\n")
    (work / "site" / "assets" / "a.js").write_text("console.log(1)\n")
    (work / "app").mkdir()
    (work / "app" / "main.py").write_text("print('app')\n")
    for k, v in (("user.email", "t@example.com"), ("user.name", "t")):
        _git(work, "config", k, v)
    _git(work, "add", "-A")
    _git(work, "commit", "-qm", "init")
    _git(work, "remote", "add", "origin", str(origin))
    _git(work, "push", "-q", "origin", "main")
    _git(work, "fetch", "-q", "origin")
    web = tmp_path / "www"
    shutil.copytree(work / "site", web)
    env = dict(os.environ, TPP_REPO=str(work), TPP_WEBROOT=str(web), TPP_INTEGRITY_STATE=str(tmp_path / "st" / "state.json"),
               TPP_DEPLOY_LOCK=str(tmp_path / "deploy.lock"), TPP_LAST_DEPLOY=str(tmp_path / "last"),
               TPP_INTEGRITY_ALLOW=str(tmp_path / "allow"), PATH=os.environ["PATH"])
    return work, web, env, tmp_path / "st" / "state.json"


def _run(env):
    return subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, env=env, timeout=60).stdout


def test_clean_tampered_confirmed_and_recovered(tmp_path):
    work, web, env, state = _setup(tmp_path)
    assert "INTEGRITY OK" in _run(env)
    (web / "index.html").write_text("<p>defaced</p>\n")              # a defaced page
    (web / "evil.html").write_text("phish\n")                        # a planted page
    (work / "app" / "backdoor.py").write_text("x\n")                 # a planted app file
    out1 = _run(env)
    assert "MISMATCH" not in out1 and "waiting for the next run" in out1        # seen once: not yet an alert
    out2 = _run(env)
    assert "INTEGRITY MISMATCH (confirmed, alert-only): 3 difference(s)" in out2
    assert "index.html differs" in out2 and "evil.html is not part of the site" in out2 and "backdoor.py is a new file" in out2
    assert "MISMATCH" not in _run(env)                               # alerted once, not every 5 minutes
    shutil.copy(work / "site" / "index.html", web / "index.html")
    (web / "evil.html").unlink()
    (work / "app" / "backdoor.py").unlink()
    out = _run(env)
    assert "INTEGRITY OK" in out and "(recovered)" in out
    assert json.loads(state.read_text())["last_result"] == "ok"


def test_deploy_in_progress_and_github_unreachable_never_alert(tmp_path):
    work, web, env, state = _setup(tmp_path)
    (tmp_path / "deploy.lock").write_text("")
    (web / "index.html").write_text("half-copied\n")
    assert "skipped" in _run(env) and "skipped" in _run(env)
    (tmp_path / "deploy.lock").unlink()
    shutil.copy(work / "site" / "index.html", web / "index.html")
    _git(work, "remote", "set-url", "origin", str(tmp_path / "nowhere.git"))          # GitHub unreachable
    out = _run(env)
    assert "INTEGRITY OK" in out and "GitHub unreachable" in out


def test_a_local_commit_not_on_github_is_a_difference(tmp_path):
    work, web, env, state = _setup(tmp_path)
    (work / "app" / "main.py").write_text("print('changed')\n")
    _git(work, "commit", "-qam", "local change")                   # committed on the server, never pushed
    _run(env)
    out = _run(env)
    assert "is not on GitHub's main branch" in out
