#!/usr/bin/env bash
# set-cloudflare-token.sh - give the SOC for AI's collector read access to Cloudflare's security events.
#   sudo bash /opt/tucker/deploy/set-cloudflare-token.sh <zone-id>
# Asks for the token at a hidden prompt (so it never appears on screen, in a command line or in shell history),
# stores it in /etc/tucker/tucker.env (root-only, mode 600) and restarts the collector.
# The token should have ONE permission: Zone > Analytics > Read, for this site's zone only.
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
set -euo pipefail
ZONE="${1:?usage: set-cloudflare-token.sh <zone-id>}"
[[ "$ZONE" =~ ^[0-9a-f]{32}$ ]] || { echo "That doesn't look like a Cloudflare zone ID."; exit 1; }
read -rsp "Paste the Cloudflare API token, then press Enter: " TOKEN; echo
[[ "$TOKEN" =~ ^[A-Za-z0-9_-]{30,}$ ]] || { echo "That doesn't look like a Cloudflare API token. Nothing changed."; exit 1; }
ENV=/etc/tucker/tucker.env
sed -i '/^CF_API_TOKEN=/d;/^CF_ZONE_ID=/d' "$ENV"
printf 'CF_API_TOKEN=%s\nCF_ZONE_ID=%s\n' "$TOKEN" "$ZONE" >> "$ENV"
chmod 600 "$ENV"
unset TOKEN
systemctl restart tucker-soc
sleep 25
curl -s http://127.0.0.1:8000/api/soc/feed | python3 -c 'import json,sys; print("Cloudflare feed:", json.load(sys.stdin).get("sources", {}).get("cloudflare", "no status yet"))'
