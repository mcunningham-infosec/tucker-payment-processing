"""
soc-cf-check.py - check what the SOC's Cloudflare token can read (run on the server as root):
    sudo /opt/tucker-venv/bin/python /opt/tucker/deploy/soc-cf-check.py
Reads CF_API_TOKEN and CF_ZONE_ID from /etc/tucker/tucker.env (never prints them), asks Cloudflare's GraphQL API which
fields its DNS analytics dataset has, then tries one small query. Sample IPs are cut to their first two parts.
Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import datetime as dt
import json
import re
import urllib.request

env = dict(l.split("=", 1) for l in open("/etc/tucker/tucker.env").read().splitlines() if "=" in l and not l.startswith("#"))
TOKEN, ZONE = env["CF_API_TOKEN"].strip(), env["CF_ZONE_ID"].strip()


def gql(query, variables=None):
    req = urllib.request.Request("https://api.cloudflare.com/client/v4/graphql", method="POST",
                                 data=json.dumps({"query": query, "variables": variables or {}}).encode(),
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def mask(text):
    return re.sub(r"\b(\d+)\.(\d+)\.\d+\.\d+\b", r"\1.\2.*.*", text)


for ds in ("dnsAnalyticsAdaptive", "dnsAnalyticsAdaptiveGroups"):
    t = gql('{ __type(name: "ZoneDnsAnalyticsAdaptive") { fields { name } } }' if ds == "dnsAnalyticsAdaptive"
            else '{ __type(name: "ZoneDnsAnalyticsAdaptiveGroupsDimensions") { fields { name } } }')
    f = ((t.get("data") or {}).get("__type") or {}).get("fields") or []
    print(ds, "fields:", ", ".join(x["name"] for x in f) or t.get("errors"))

since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
r = gql("""query($z: String!, $s: Time!) { viewer { zones(filter: {zoneTag: $z}) {
  dnsAnalyticsAdaptive(filter: {datetime_gt: $s}, limit: 10, orderBy: [datetime_DESC]) {
    datetime queryName queryType responseCode sourceIP coloName } } } }""", {"z": ZONE, "s": since})
print("query errors:", [e.get("message") for e in (r.get("errors") or [])])
rows = (((r.get("data") or {}).get("viewer") or {}).get("zones") or [{}])[0].get("dnsAnalyticsAdaptive") or []
print("rows:", len(rows))
for row in rows:
    print(" ", mask(json.dumps(row)))
