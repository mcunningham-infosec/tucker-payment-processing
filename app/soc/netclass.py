"""
netclass.py - what kind of network a source comes from: a cloud or hosting provider, Tor, or an ordinary ISP.

A SOC reads attacks differently by network: scanners and bots mostly rent cloud servers, people mostly come from home
and mobile ISPs, and Tor hides who it is. Cloudflare tells us the source's network number (ASN): through the X-Visitor-ASN
request header (a Cloudflare transform rule sets it from ip.src.asnum on every request, overwriting anything a
visitor sends; Cloudflare reserves cf- names, and Apache logs it) and in its own security
events. Tor shows as Cloudflare's pseudo-country T1.

The list below names well-known cloud and hosting networks only. Anything not on it is shown as "ISP or business",
never guessed as residential. Network numbers are public registry data about organisations, not about a person.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""

CLOUD = {
    16509: "Amazon", 14618: "Amazon", 8987: "Amazon", 15169: "Google", 396982: "Google Cloud", 19527: "Google",
    8075: "Microsoft", 8068: "Microsoft", 14061: "DigitalOcean", 16276: "OVH", 24940: "Hetzner", 213230: "Hetzner",
    63949: "Akamai (Linode)", 20473: "Vultr", 31898: "Oracle", 45102: "Alibaba", 37963: "Alibaba", 132203: "Tencent",
    45090: "Tencent", 51167: "Contabo", 12876: "Scaleway", 60781: "Leaseweb", 28753: "Leaseweb", 9009: "M247",
    13335: "Cloudflare", 36352: "ColoCrossing", 53667: "FranTech", 62240: "Clouvider",
    202425: "IP Volume", 211252: "Delis", 14956: "RouterHosting", 40021: "Contabo", 54290: "Hostwinds",
    46606: "Unified Layer", 26496: "GoDaddy", 398324: "Censys", 398705: "Censys",
    10439: "CariNet", 135377: "UCloud", 55990: "Huawei Cloud", 136907: "Huawei Cloud",
    8100: "QuadraNet", 32613: "iWeb", 36007: "Kamatera", 49981: "WorldStream", 57523: "Chang Way", 211298: "Driftnet",
    396507: "Emerald Onion", 205100: "F3 Netze", 208323: "Applied Privacy",
}
TOR_EXIT_HOSTS = {396507, 205100, 208323}           # networks run mostly as Tor exits


def classify(asn, cc: str = "") -> dict | None:
    """{'net': 'tor' | 'cloud' | 'isp', 'org': name or '', 'asn': number} or None when nothing is known."""
    try:
        n = int(asn) if asn not in (None, "") else 0
    except (TypeError, ValueError):
        n = 0
    if (cc or "").upper() == "T1" or n in TOR_EXIT_HOSTS:
        return {"net": "tor", "org": "Tor", "asn": n or None}
    if not n:
        return None
    if n in CLOUD:
        return {"net": "cloud", "org": CLOUD[n], "asn": n}
    return {"net": "isp", "org": "", "asn": n}


LABEL = {"cloud": "Cloud / hosting", "tor": "Tor", "isp": "ISP or business"}
