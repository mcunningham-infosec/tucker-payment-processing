"""
build_soc_world.py - builds the SOC for AI page's world map (site/assets/soc-world.json) from the same public-domain
Natural Earth data the attacker location map uses (app/cipher/location_map_data.json). Run once; the output is committed.

Output: country (and big-country state/province) outlines as SVG path strings in a 1000 x 470 equirectangular frame (latitudes 84N to 57S), plus one
label point per country (ISO 2-letter code) where the page draws its attack and visitor dots.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
W, H, TOP, BOT = 1000, 470, 84.0, -57.0
TOL = 0.6                               # degrees: Douglas-Peucker tolerance (small file, still recognizable)


def xy(lon, lat):
    return round((lon + 180) / 360 * W), round((TOP - lat) / (TOP - BOT) * H)


def simplify(pts, tol):
    if len(pts) < 4:
        return pts
    keep = [False] * len(pts)
    keep[0] = keep[-1] = True
    stack = [(0, len(pts) - 1)]
    while stack:
        a, b = stack.pop()
        (x1, y1), (x2, y2) = pts[a], pts[b]
        dx, dy = x2 - x1, y2 - y1
        n = (dx * dx + dy * dy) ** 0.5 or 1e-9
        best, idx = 0, None
        for i in range(a + 1, b):
            d = abs(dy * pts[i][0] - dx * pts[i][1] + x2 * y1 - y2 * x1) / n
            if d > best:
                best, idx = d, i
        if idx is not None and best > tol:
            keep[idx] = True
            stack += [(a, idx), (idx, b)]
    return [p for p, k in zip(pts, keep) if k]


def main():
    d = json.loads((ROOT / "app/cipher/location_map_data.json").read_text())
    paths, centers, best = [], {}, {}
    for u in d["units"]:
        parts = []
        for poly in u["polys"]:
            r = poly[0]
            mid = len(r) // 2                       # a closed ring starts and ends on one point: simplify each half
            ring = simplify(r[:mid + 1], TOL)[:-1] + simplify(r[mid:], TOL)
            if len(ring) < 4:
                continue
            pts = [xy(x, y) for x, y in ring if BOT - 5 <= y <= TOP + 5]
            if len(pts) < 3:
                continue
            parts.append("M" + "L".join(f"{x:g},{y:g}" for x, y in pts) + "Z")
        if parts:
            paths.append({"cc": u["iso2"], "d": "".join(parts)})
        iso = u.get("iso2") or ""
        if len(iso) == 2 and u.get("area", 0) > best.get(iso, -1):     # the biggest piece of each country gets the dot
            best[iso] = u.get("area", 0)
            centers[iso] = list(xy(*u["rep"]))
    # Countries split into states/provinces put their dot on the biggest piece, which is the wrong place for the US
    # (Alaska), Canada (Nunavut) and Russia (Sakha). Their dots go where most of their people (and traffic) are.
    for iso, (lon, lat) in {"US": (-98.5, 39.5), "CA": (-100.0, 54.0), "RU": (50.0, 57.0)}.items():
        centers[iso] = list(xy(lon, lat))
    out = {"w": W, "h": H, "countries": paths, "centers": centers,
           "source": "Natural Earth 1:50m (public domain), simplified"}
    p = ROOT / "site/assets/soc-world.json"
    p.write_text(json.dumps(out, separators=(",", ":")))
    print(f"{p}: {p.stat().st_size // 1024} KB, {len(paths)} countries, {len(centers)} centers")


if __name__ == "__main__":
    main()
