#!/usr/bin/env python3
"""
Build app/cipher/location_map_data.json for the attacker location map on the SOC report.

Run once on a dev machine (needs shapely); the server never needs shapely or this script.
Input: Natural Earth 1:50m GeoJSON files (public domain, naturalearthdata.com), in a folder passed as argv[1]:
    ne_50m_admin_0_countries.geojson
    ne_10m_admin_1_states_provinces.geojson   (states and provinces; simplified to the same detail as the rest)
    ne_50m_geography_marine_polys.geojson
    ne_50m_lakes.geojson
    ne_10m_admin_0_countries.geojson   (detail for tiny countries: atolls and micro-states)

Output units:
  - big countries (US, Canada, Mexico, Australia, Brazil, Russia, China, India, Indonesia, South Africa) are split into
    their states or provinces, so a visitor in New Jersey sees New Jersey, not all of the United States
  - every other country is one unit
  - oceans, seas, bays and big lakes are kept only for naming the water in a direction
Geometry is simplified and rounded so the file stays small.
"""
import json
import sys
from pathlib import Path

from shapely.geometry import mapping, shape
from shapely.ops import unary_union

SPLIT = {"USA", "CAN", "MEX", "AUS", "BRA", "RUS", "CHN", "IND", "IDN", "ZAF"}
TOL_LAND = 0.02          # degrees (~2 km) - plenty for a 600 px map
TOL_WATER = 0.05
TINY = 0.5               # square degrees: smaller countries use the 1:10m outline, so their atolls actually show
TOL_TINY = 0.0002
# Extra places only the 1:10m set has. Bases, buffer zones and disputed reefs are left out on purpose: they sit
# on top of real countries (Nicosia would show as "Cyprus U.N. Buffer Zone").
EXTRA_10M = {"GIB", "UMI", "CSI", "CLP"}


def rings(geom, tol, nd=3):
    g = geom.simplify(tol, preserve_topology=True)
    if g.is_empty:
        g = geom
    out = []
    polys = [g] if g.geom_type == "Polygon" else list(getattr(g, "geoms", []))
    for p in polys:
        if p.geom_type != "Polygon" or p.is_empty:
            continue
        r = [[[round(x, nd), round(y, nd)] for x, y in p.exterior.coords]]
        for hole in p.interiors:
            if len(hole.coords) > 3:
                r.append([[round(x, nd), round(y, nd)] for x, y in hole.coords])
        out.append(r)
    return out


def unit(name, country, iso2, kind, geom, tol=TOL_LAND):
    rp = geom.representative_point()
    nd = 5 if tol < TOL_LAND else 3                     # tiny places keep more decimals (Vatican is 0.005 deg)
    return {"name": name, "country": country, "iso2": iso2, "kind": kind,
            "bbox": [round(v, nd) for v in geom.bounds], "rep": [round(rp.x, nd), round(rp.y, nd)],
            "area": round(geom.area, 7), "polys": rings(geom, tol, nd)}


def main(src):
    src = Path(src)
    load = lambda n: json.loads((src / n).read_text(encoding="utf-8"))["features"]
    units = []
    names0 = {}
    detail = {}
    for f in load("ne_10m_admin_0_countries.geojson"):
        detail.setdefault(f["properties"]["ADM0_A3"], shape(f["geometry"]))
    for f in load("ne_50m_admin_0_countries.geojson"):
        p = f["properties"]
        a3 = p["ADM0_A3"]
        iso2 = p["ISO_A2_EH"] if p["ISO_A2_EH"] not in ("-99", None) else p["ISO_A2"]
        names0[a3] = p["NAME"]
        if a3 in SPLIT:
            continue
        g = shape(f["geometry"])
        if g.area < TINY and a3 in detail:
            units.append(unit(p["NAME"], p["NAME"], iso2 if iso2 != "-99" else "", "country", detail[a3], TOL_TINY))
            continue
        units.append(unit(p["NAME"], p["NAME"], iso2 if iso2 != "-99" else "", "country", g))
    for f in load("ne_10m_admin_0_countries.geojson"):        # micro-states the 1:50m set leaves out (Vatican...)
        p = f["properties"]
        g = shape(f["geometry"])
        if p["ADM0_A3"] in EXTRA_10M and p["ADM0_A3"] not in names0:
            iso2 = p["ISO_A2_EH"] if p["ISO_A2_EH"] not in ("-99", None) else ""
            names0[p["ADM0_A3"]] = p["NAME"]
            units.append(unit(p["NAME"], p["NAME"], iso2, "country", g, TOL_TINY))
    for f in load("ne_10m_admin_1_states_provinces.geojson"):     # 1:10m: the 1:50m set mislabels Karelia
        p = f["properties"]
        if p["adm0_a3"] not in SPLIT:
            continue
        units.append(unit(p["name"], names0.get(p["adm0_a3"], p["admin"]), p["iso_a2"], "region",
                          shape(f["geometry"])))
    water = []
    for f in load("ne_50m_geography_marine_polys.geojson"):
        p = f["properties"]
        if not p.get("name"):
            continue
        g = shape(f["geometry"])
        water.append({"name": p["name"].title() if p["name"].isupper() else p["name"], "kind": p["featurecla"],
                      "bbox": [round(v, 3) for v in g.bounds], "area": round(g.area, 3),
                      "polys": rings(g, TOL_WATER)})
    for f in load("ne_50m_lakes.geojson"):
        p = f["properties"]
        g = shape(f["geometry"])
        if not p.get("name") or g.area < 0.5:
            continue
        water.append({"name": p["name"], "kind": "lake", "bbox": [round(v, 3) for v in g.bounds],
                      "area": round(g.area, 3), "polys": rings(g, TOL_WATER)})
    out = Path(__file__).resolve().parent.parent / "app" / "cipher" / "location_map_data.json"
    out.write_text(json.dumps({"source": "Natural Earth 1:50m (public domain)", "units": units, "water": water},
                              separators=(",", ":")), encoding="utf-8")
    print(f"{len(units)} land units, {len(water)} water bodies -> {out} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
