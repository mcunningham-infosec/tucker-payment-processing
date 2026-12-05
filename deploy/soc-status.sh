#!/usr/bin/env bash
# soc-status.sh - quick health check of the SOC for AI on this server (short to type in Cloud Shell).
#   sudo bash /opt/tucker/deploy/soc-status.sh
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
set -u
systemctl is-active tucker tucker-soc apache2 | paste -sd' '
systemctl show tucker-soc -p MemoryCurrent -p MemoryMax -p CPUQuotaPerSecUSec | paste -sd' '
free -m | sed -n 2p
curl -s http://127.0.0.1:8000/api/soc/feed | python3 -c 'import json,sys; f=json.load(sys.stdin); print(f.get("sources")); print("events:", len(f.get("events",[])), "| incidents:", len(f.get("incidents",[])), "| stale:", f.get("stale"))'
# The approvals origin check, through Apache: a foreign Origin must be refused (403).
curl -sk -o /dev/null -w 'foreign-origin approve via Apache: %{http_code}\n' -X POST https://127.0.0.1/api/soc/admin/actions/0/approve \
  -H "Host: $(hostname -f)" -H 'Origin: https://evil.example' -H 'Content-Type: application/json' -d '{}'
