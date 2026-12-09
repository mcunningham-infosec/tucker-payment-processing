#!/usr/bin/env bash
# update.sh - install the latest code from GitHub on the server, in one step. Safe to run any time.
#   sudo git -C /opt/tucker pull -q && sudo bash /opt/tucker/deploy/update.sh
# Every step is idempotent. Apache is reloaded only if its configuration test passes.
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
set -euo pipefail
cd /opt/tucker
# While this runs, the on-server integrity check stands down (files are half-copied); it also waits 2 minutes after.
mkdir -p /var/lib/tucker-deploy
touch /run/tucker-deploy.lock
trap 'rm -f /run/tucker-deploy.lock; date +%s > /var/lib/tucker-deploy/last' EXIT

/opt/tucker-venv/bin/pip install -q -r requirements.txt            # pinned Python dependencies
cp -r site/. /var/www/html/                                         # the static site
# Files retired from the site: copying never deletes, so remove them from the web root explicitly.
rm -f /var/www/html/chat.html /var/www/html/assets/welcome.js /var/www/html/assets/police-hat.svg \
      /var/www/html/assets/lair-sign.svg /var/www/html/assets/squirrel-soc.svg /var/www/html/assets/blackie_avatar_256.png

cp deploy/apache-hardening.conf  /etc/apache2/conf-available/tucker-hardening.conf
cp deploy/apache-cloudflare.conf /etc/apache2/conf-available/tucker-cloudflare.conf
# The /api/ proxy and request size limits: production enables it site-wide; staging includes it in its own site
# (tucker-api.inc, from staging-setup.sh). Refresh whichever this server uses, never enable both.
if [ -f /etc/apache2/conf-available/tucker-api.inc ]; then
  cp deploy/tucker-api.conf /etc/apache2/conf-available/tucker-api.inc
else
  cp deploy/tucker-api.conf /etc/apache2/conf-available/tucker-api.conf
  a2enconf -q tucker-api >/dev/null
fi
a2enmod -q remoteip headers >/dev/null
# The CSP nonce's server-only secret: made once, kept on the server, never in the repo.
if [ ! -s /etc/apache2/conf-available/tucker-csp-salt.conf ]; then
  ( umask 077; echo "SetEnv CSP_SALT $(openssl rand -hex 32)" > /etc/apache2/conf-available/tucker-csp-salt.conf )
fi
a2enmod -q unique_id env >/dev/null
a2enconf -q tucker-hardening tucker-cloudflare tucker-csp-salt >/dev/null
apache2ctl configtest && systemctl reload apache2

# The SOC for AI's collector runs as its own user (not the web app's). The web app joins its group only to read the
# public feed file (/run/tucker-soc/feed.json); the collector's private state stays 0700.
id tucker_soc >/dev/null 2>&1 || useradd --system --home /nonexistent --shell /usr/sbin/nologin tucker_soc
id -nG tucker_app | grep -qw tucker_soc || usermod -aG tucker_soc tucker_app

# Database changes that ship after first setup, all idempotent (safe on every deploy).
sudo -u postgres psql -q -v ON_ERROR_STOP=1 -d tucker -f db/soc_actions.sql
sudo -u postgres psql -q -v ON_ERROR_STOP=1 -d tucker -f db/grc.sql            # the AI GRC Platform's audits

cp deploy/logrotate-apache2 /etc/logrotate.d/apache2                # web logs kept at most two days

# SSH hardening (modern MACs and key exchange only). sshd's own config test must pass before it is reloaded,
# so a bad file can never lock anyone out; on a failed test the new file is removed again.
cp deploy/sshd-hardening.conf /etc/ssh/sshd_config.d/50-tucker-hardening.conf
if sshd -t; then systemctl reload ssh; else rm -f /etc/ssh/sshd_config.d/50-tucker-hardening.conf; echo "sshd config test FAILED: hardening not applied"; fi
cp deploy/tucker-reset.service deploy/tucker-reset.timer deploy/tucker-report.service deploy/tucker-report.timer \
   deploy/tucker-soc.service deploy/tucker-integrity.service deploy/tucker-integrity.timer /etc/systemd/system/
# The SOC collector's limits follow the machine: the unit's defaults fit the 1 GB e2-micro (staging); a bigger server
# (production on e2-medium, 4 GB) gets more room so it keeps up with scanners at full speed. Re-checked every deploy.
mkdir -p /etc/systemd/system/tucker-soc.service.d
MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
if [ "$MEM_MB" -ge 3000 ]; then
  printf '[Service]\nMemoryMax=400M\nCPUQuota=75%%\n' > /etc/systemd/system/tucker-soc.service.d/size.conf
else
  rm -f /etc/systemd/system/tucker-soc.service.d/size.conf
fi
systemctl daemon-reload
systemctl enable tucker-soc >/dev/null                             # SOC for AI collector (started/restarted with the app below)
systemctl enable --now tucker-reset.timer tucker-report.timer tucker-integrity.timer >/dev/null
if [ -e /etc/tucker/STAGING ]; then                                 # staging server: no owner report emails
  systemctl disable --now tucker-report.timer >/dev/null 2>&1 || true
fi

# Restart the app only when its code changed. Cipher's attack runs live in the app's memory, so a restart
# in the middle of one cuts it off: if a run is in progress, wait for it to finish first (a run is capped
# at 5 minutes; we wait up to 7).
APP_REV=$(git rev-parse HEAD:app HEAD:policies HEAD:grc HEAD:requirements.txt | sha1sum | cut -c1-40)
STAMP=/var/lib/tucker-deploy/app.rev
mkdir -p "$(dirname "$STAMP")"
if [ "$APP_REV" != "$(cat "$STAMP" 2>/dev/null || true)" ]; then
  for _ in $(seq 1 84); do
    curl -fsS --max-time 3 http://127.0.0.1:8000/api/health 2>/dev/null | grep -q '"cipher_busy":true' || break
    echo "Waiting for a Cipher attack run to finish before restarting the app..."
    sleep 5
  done
  systemctl restart tucker tucker-soc
  echo "$APP_REV" > "$STAMP"
  sleep 3
else
  echo "App code unchanged: no restart"
fi
systemctl is-active --quiet tucker-soc || systemctl start tucker-soc     # first deploy, or it was stopped
systemctl is-active apache2 tucker tucker-soc
# (no "| head" here: with pipefail, head closing the pipe early made the script report a false failure)
systemctl list-timers tucker-report.timer tucker-reset.timer --no-pager --no-legend
echo "Deploy OK"
