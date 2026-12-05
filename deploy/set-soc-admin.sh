#!/usr/bin/env bash
# set-soc-admin.sh - point the SOC admin console at this server's Cloudflare Access application.
#   sudo bash /opt/tucker/deploy/set-soc-admin.sh <owner-email> <access-team> <access-aud-tag[,more]> <account-id>
# None of these are secrets (the security comes from Cloudflare's signature on each login token), but they live in
# /etc/tucker/tucker.env with the rest of the server's settings. Restarts the app and the collector.
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
set -euo pipefail
EMAIL="${1:?owner email}"; TEAM="${2:?access team}"; AUD="${3:?access aud tag(s)}"; ACCT="${4:?account id}"
[[ "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]] || { echo "Bad email"; exit 1; }
[[ "$TEAM" =~ ^[a-z0-9-]+$ ]] || { echo "Bad team name"; exit 1; }
[[ "$AUD" =~ ^[0-9a-f,]{64,}$ ]] || { echo "Bad AUD tag"; exit 1; }
[[ "$ACCT" =~ ^[0-9a-f]{32}$ ]] || { echo "Bad account id"; exit 1; }
ENV=/etc/tucker/tucker.env
sed -i '/^SOC_ADMIN_EMAILS=/d;/^CF_ACCESS_TEAM=/d;/^CF_ACCESS_AUD=/d;/^CF_ACCOUNT_ID=/d' "$ENV"
printf 'SOC_ADMIN_EMAILS=%s\nCF_ACCESS_TEAM=%s\nCF_ACCESS_AUD=%s\nCF_ACCOUNT_ID=%s\n' "$EMAIL" "$TEAM" "$AUD" "$ACCT" >> "$ENV"
chmod 600 "$ENV"
systemctl restart tucker tucker-soc
sleep 25
curl -s http://127.0.0.1:8000/api/soc/feed | python3 -c 'import json,sys; s=json.load(sys.stdin).get("sources", {}); [print(k + ":", s.get(k)) for k in ("responses", "access_logins", "cloudflare", "cloudflare_dns")]'
