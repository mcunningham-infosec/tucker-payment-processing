#!/usr/bin/env bash
# set-cloudflare-block-token.sh - let the SOC for AI's collector carry out blocks the owner approves.
#   sudo bash /opt/tucker/deploy/set-cloudflare-block-token.sh
# Asks for the token at a hidden prompt and stores it in /etc/tucker/soc-actions.env (root-only, mode 600), which ONLY
# the tucker-soc collector service reads: the public web app never sees it. The token should have ONE permission:
# Zone > Firewall Services > Edit, for this site's zone only.
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
set -euo pipefail
read -rsp "Paste the Cloudflare BLOCK token, then press Enter: " TOKEN; echo
[[ "$TOKEN" =~ ^[A-Za-z0-9_-]{30,}$ ]] || { echo "That doesn't look like a Cloudflare API token. Nothing changed."; exit 1; }
umask 077
printf 'CF_BLOCK_TOKEN=%s\n' "$TOKEN" > /etc/tucker/soc-actions.env
chmod 600 /etc/tucker/soc-actions.env
unset TOKEN
systemctl restart tucker-soc
sleep 8
curl -s http://127.0.0.1:8000/api/soc/feed | python3 -c 'import json,sys; print("Responses:", json.load(sys.stdin).get("sources", {}).get("responses", "no status yet"))'
