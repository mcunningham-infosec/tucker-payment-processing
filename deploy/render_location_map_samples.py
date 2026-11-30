#!/usr/bin/env python3
"""Render the attacker location map for every national capital plus some odd spots, to eyeball before shipping.
Usage: python3 deploy/render_location_map_samples.py <ne_50m_populated_places_simple.geojson> <out_dir>"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.cipher import location_map as m  # noqa: E402

EDGE = [("McMurdo Station, Antarctica", -77.85, 166.67, "AQ", ""), ("Middle of the Pacific", 0.0, -150.0, "", ""),
        ("Trenton, NJ", 40.2171, -74.7429, "US", "New Jersey"), ("Anchorage, AK", 61.2181, -149.9003, "US", "Alaska"),
        ("Honolulu, HI", 21.3069, -157.8583, "US", "Hawaii"), ("Anadyr, Chukotka", 64.73, 177.51, "RU", ""),
        ("Vatican City", 41.9029, 12.4534, "VA", ""), ("Singapore", 1.3521, 103.8198, "SG", ""),
        ("Toronto, ON", 43.6532, -79.3832, "CA", "Ontario"), ("Perth, WA", -31.9523, 115.8613, "AU", ""),
        ("Nuuk, Greenland", 64.1814, -51.6941, "GL", ""), ("Svalbard", 78.22, 15.65, "NO", ""),
        ("No coordinates, US/Texas", None, None, "US", "Texas"), ("No coordinates, Germany", None, None, "DE", "")]


def main(places, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    caps = [f["properties"] for f in json.loads(Path(places).read_text(encoding="utf-8"))["features"]
            if f["properties"].get("featurecla", "").startswith("Admin-0 capital")]
    rows = [(p["name"], p["latitude"], p["longitude"], p.get("iso_a2", ""), "") for p in caps] + EDGE
    for i, (name, lat, lon, cc, reg) in enumerate(rows):
        ip = "2001:db8::%x" % i if i % 3 == 0 else "203.0.113.%d" % (i % 250)
        svg = m.render(ip, lat, lon, cc, reg, name)
        (out / f"{i:03d}.svg").write_text(svg or f"<svg xmlns='http://www.w3.org/2000/svg' width='640' height='300'>"
                                                 f"<text x='20' y='40'>NO MAP: {name}</text></svg>", encoding="utf-8")
    print(len(rows), "maps ->", out)


if __name__ == "__main__":
    main(*sys.argv[1:3])
