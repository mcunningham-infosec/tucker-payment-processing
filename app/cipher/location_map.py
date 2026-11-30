"""
Attacker location map for the SOC report: a small SVG showing where the visitor who pressed the button is.

- The visitor's state, province or country is filled blue and named (big countries such as the US, Canada and Mexico are
  split into states and provinces; everywhere else is the whole country).
- A yellow bullseye sits on Cloudflare's latitude and longitude for the visitor's IP.
- The nearest neighbor in each direction (north, south, east, west) is named; if that way is open water, the ocean,
  sea, bay or lake is named instead.
- A caption bar carries the location, the IP and the coordinates.

Pure Python, no extra libraries. Map data (Natural Earth 1:50m, public domain) is built once by
deploy/build_location_map_data.py into location_map_data.json next to this file.
Everything here is computed from Cloudflare's location headers by code; none of it goes to the AI.
"""
import itertools
import json
import math
from functools import lru_cache
from html import escape
from pathlib import Path

W, H, CAP = 360, 290, 42            # image size and caption bar height (px); sized for a third of a page
MAP_H = H - CAP
MIN_SPAN, MAX_SPAN = 0.22, 26.0       # degrees of latitude shown, before fitting to the image
LAND, LAND_EDGE, NEAR = "#ece7dc", "#b4ab99", "#e0d8c6"
WATER, WATER_TEXT = "#cfe2f3", "#2a5d8f"
TARGET, TARGET_EDGE = "#2f6fd6", "#173f8f"
FONT = "Helvetica, Arial, sans-serif"


@lru_cache(maxsize=1)
def _data():
    d = json.loads((Path(__file__).with_name("location_map_data.json")).read_text(encoding="utf-8"))
    return d["units"], d["water"]


# ---------------------------------------------------------------- geometry helpers (lon/lat degrees)
def _in_ring(x, y, ring):
    inside = False
    j = len(ring) - 1
    for i in range(len(ring)):
        xi, yi = ring[i]
        xj, yj = ring[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / ((yj - yi) or 1e-12) + xi:
            inside = not inside
        j = i
    return inside


def _in_polys(x, y, polys):
    for p in polys:
        if _in_ring(x, y, p[0]) and not any(_in_ring(x, y, h) for h in p[1:]):
            return True
    return False


def _wrap(lon, lon0):
    """lon moved by 360 so it is within 180 degrees of lon0 (handles the date line: Fiji, Chukotka, Alaska)."""
    while lon - lon0 > 180:
        lon -= 360
    while lon - lon0 < -180:
        lon += 360
    return lon


def _bbox_has(b, x, y, pad=0.0):
    return b[0] - pad <= x <= b[2] + pad and b[1] - pad <= y <= b[3] + pad


def _contains(item, lon, lat):
    for x in (lon, lon - 360, lon + 360):
        if _bbox_has(item["bbox"], x, lat) and _in_polys(x, lat, item["polys"]):
            return True
    return False


def _unit_at(lon, lat, pool):
    """The unit at a point; if two overlap (Vatican City inside Italy's coarser outline), the smaller one."""
    hits = [u for u in pool if _contains(u, lon, lat)]
    return min(hits, key=lambda u: u["area"]) if hits else None


def _dist_to(item, lon, lat):
    """Rough distance in degrees from a point to an item's outline (nearest vertex, lon scaled by latitude)."""
    k = math.cos(math.radians(lat))
    best = 1e9
    for p in item["polys"]:
        for x, y in p[0][::2] or p[0]:
            dx = (_wrap(x, lon) - lon) * k
            best = min(best, dx * dx + (y - lat) ** 2)
    return math.sqrt(best)


def _water_name(lon, lat):
    _, water = _data()
    hits = [w for w in water if w["kind"] != "river" and _contains(w, lon, lat)]   # name the sea, not an estuary
    if hits:
        return min(hits, key=lambda w: w["area"])["name"]
    near = [w for w in water if w["kind"] not in ("lake", "river")            # a lake only counts when the point is in it
            and _bbox_has(w["bbox"], _wrap(lon, (w["bbox"][0] + w["bbox"][2]) / 2), lat, 12)]
    if not near:
        near = [w for w in water if w["kind"] == "ocean"]
    return min(near, key=lambda w: _dist_to(w, lon, lat))["name"] if near else ""


SHORT = {"United States of America": "United States"}


def _label(u, target):
    if u["kind"] == "region" and u["country"] != target["country"]:
        return f'{u["name"]}, {SHORT.get(u["country"], u["country"])}'
    return SHORT.get(u["name"], u["name"])


# ---------------------------------------------------------------- picking the visitor's unit
def find_target(lat=None, lon=None, country="", region=""):
    """(unit, lon, lat, exact) for the visitor: by coordinates first, then by Cloudflare's region and country."""
    units, _ = _data()
    if lat is not None and lon is not None:
        u = _unit_at(lon, lat, units)
        if not u:   # geolocated just offshore: take the nearest land within about 2 degrees
            near = [x for x in units if _bbox_has(x["bbox"], _wrap(lon, (x["bbox"][0] + x["bbox"][2]) / 2), lat, 3)]
            if near:
                cand = min(near, key=lambda x: _dist_to(x, lon, lat))
                if _dist_to(cand, lon, lat) < 2:
                    u = cand
        if u:
            return u, lon, lat, True
    cc = (country or "").upper()
    if cc:
        mine = [u for u in units if (u["iso2"] or "").upper() == cc]
        reg = (region or "").strip().casefold()
        pick = next((u for u in mine if u["kind"] == "region" and u["name"].casefold() == reg), None) if reg else None
        if not pick and mine:
            pick = next((u for u in mine if u["kind"] == "country"), None) or max(mine, key=lambda u: u["area"])
        if pick:
            if lat is not None and lon is not None and _contains(pick, lon, lat):
                return pick, lon, lat, True
            return pick, pick["rep"][0], pick["rep"][1], False
    return None, lon, lat, False


# ---------------------------------------------------------------- the view and the neighbors
def _ring_bbox(ring):
    xs, ys = [x for x, _ in ring], [y for _, y in ring]
    return [min(xs), min(ys), max(xs), max(ys)]


def _local_bbox(t, lon, lat):
    """Bounding box of the piece of the unit the visitor is on, plus pieces within 5 degrees of it. Keeps Norway's
    view on Svalbard or the mainland and France's on Europe rather than spanning the globe to French Guiana.
    Longitudes come back shifted to sit within 180 degrees of the visitor (date line safe)."""
    parts = []
    for p in t["polys"]:
        b = _ring_bbox(p[0])
        sh = _wrap((b[0] + b[2]) / 2, lon) - (b[0] + b[2]) / 2
        parts.append(([b[0] + sh, b[1], b[2] + sh, b[3]], p, sh))
    home = next((b for b, p, sh in parts if _in_polys(lon - sh, lat, [p])), None)
    if home is None:
        # the visitor is just off the coast (Anadyr sits on an estuary): the piece with the nearest shoreline
        home = min(parts, key=lambda q: _dist_to({"polys": [q[1]]}, lon - q[2], lat))[0]
    x0, y0, x1, y1 = home
    # Pull in nearby pieces (Funen and Jutland with Zealand, Maui with Oahu), growing outward one piece at a time,
    # but not far-off territory (Svalbard stays off a map of Oslo): "nearby" scales with the visitor's own piece.
    # Tiny countries (Tuvalu, the Marshall Islands) stay on the visitor's own atoll.
    if t["area"] <= 0.5:
        near = 0.15
    else:
        near = min(5.0, max(0.5, 0.2 * max((x1 - x0) * math.cos(math.radians(lat)), y1 - y0)))
    grew = True
    while grew:
        grew = False
        for b, _, _ in parts:
            inside = x0 <= b[0] and b[2] <= x1 and y0 <= b[1] and b[3] <= y1
            if not inside and b[0] <= x1 + near and b[2] >= x0 - near and b[1] <= y1 + near and b[3] >= y0 - near:
                x0, y0, x1, y1 = min(x0, b[0]), min(y0, b[1]), max(x1, b[2]), max(y1, b[3])
                grew = True
    return [x0, y0, x1, y1]


def _view(t, lon, lat):
    b = _local_bbox(t, lon, lat) if t else [lon - 0.5, lat - 0.5, lon + 0.5, lat + 0.5]
    x0, y0, x1, y1 = b
    size = max(y1 - y0, (x1 - x0) * math.cos(math.radians(lat)))
    # Zoom so the visitor's place fills most of the map whatever its size (at least about a third of it):
    # a tiny country gets a close-up instead of a speck in the sea.
    span_y = max(y1 - y0, 0.001)
    if (y1 - y0) > MAX_SPAN or (x1 - x0) * math.cos(math.radians(lat)) > MAX_SPAN * 2:
        cx, cy, span_y = lon, lat, MAX_SPAN * 0.7          # huge unit: center on the visitor instead
    else:
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        span_y = max(span_y, (x1 - x0) * math.cos(math.radians(cy)) * MAP_H / W)
    span_y *= 1.55                                         # a little of each neighbor or the water around it
    cy = max(min(cy, 84 - span_y / 2), -84 + span_y / 2)
    k = math.cos(math.radians(cy))
    span_x = span_y * W / MAP_H / k
    return cx - span_x / 2, cy - span_y / 2, cx + span_x / 2, cy + span_y / 2


def _neighbors(t, lon, lat, view, pool):
    vx0, vy0, vx1, vy1 = view
    k = math.cos(math.radians((vy0 + vy1) / 2))
    step = (vy1 - vy0) / 90
    gap = (vy1 - vy0) * 0.18          # land across more open water than this doesn't count; the water is named
    # cast from the middle of the unit (the visitor may sit right on a border, e.g. Trenton on the Delaware)
    cx, cy = _wrap((t["bbox"][0] + t["bbox"][2]) / 2, lon), (t["bbox"][1] + t["bbox"][3]) / 2
    if not _contains(t, cx, cy):
        cx, cy = _wrap(t["rep"][0], lon), t["rep"][1]
    if (t["bbox"][3] - t["bbox"][1]) > (vy1 - vy0) or not _contains(t, cx, cy):   # big or spread-out unit
        cx, cy = lon, lat
    base = {"north": 90, "south": 270, "east": 0, "west": 180}
    rays = {}
    for d, a0 in base.items():
        out = []
        for off in (0, 20, -20, 40, -40):
            a = math.radians(a0 + off)
            dx, dy = math.cos(a) * step / k, math.sin(a) * step
            x, y = cx, cy
            left, water_pt, hit = False, None, None
            for _ in range(400):
                x, y = x + dx, y + dy
                if not (vx0 <= x <= vx1 and vy0 <= y <= vy1):
                    break
                if not left:
                    if _contains(t, x, y):
                        continue
                    left = True
                u = _unit_at(x, y, pool)
                if u is t:
                    continue
                if u:
                    hit = (u, x, y)
                    break
                if water_pt is None:
                    water_pt = (x, y)
                elif math.hypot((x - water_pt[0]) * k, y - water_pt[1]) > gap:
                    break
            out.append((off, hit, water_pt))
        rays[d] = out
    # Each direction gets one name. Straight-ahead land scores best, land a little off the line a bit less, open
    # water straight ahead a bit less again; a neighbor is named only once. With at most six choices per direction,
    # trying every combination is cheap and keeps New Jersey as New York north, Pennsylvania west, Delaware south
    # and the Atlantic east.
    options = {}
    for d in base:
        opts = [(0.0, None)]
        for off, hit, _ in rays[d]:
            if hit and all(o[1] is None or o[1][1] is not hit[0] for o in opts):
                opts.append((10 - abs(off) / 10, ("land", hit[0], hit[1], hit[2])))
        off, hit, wp = rays[d][0]
        if wp and not hit:
            opts.append((7.5, ("water", None, wp[0], wp[1])))
        options[d] = opts
    best, best_score = {}, -1.0
    for combo in itertools.product(*options.values()):
        units = [c[1][1] for c in combo if c[1] and c[1][0] == "land"]
        if len({id(u) for u in units}) != len(units):
            continue
        score = sum(c[0] for c in combo)
        if score > best_score:
            best, best_score = dict(zip(options.keys(), combo)), score
    picks = {}
    for d, (_, c) in best.items():
        if not c:
            continue
        kind, u, x, y = c
        if kind == "land":
            picks[d] = ("land", _label(u, t), x, y)
        else:
            name = _water_name(_wrap(x, 0), y)
            if name:
                picks[d] = ("water", name, x, y)
    return picks


# ---------------------------------------------------------------- drawing
def _path(polys, proj, lon0):
    parts = []
    for p in polys:
        mean = sum(x for x, _ in p[0]) / len(p[0])
        shift = _wrap(mean, lon0) - mean
        for ring in p:
            pts = [proj(x + shift, y) for x, y in ring]
            parts.append("M" + "L".join(f"{a:.1f},{b:.1f}" for a, b in pts) + "Z")
    return "".join(parts)


def _width(s, size):
    """Rough rendered width of bold label text, in px."""
    return len(s) * size * 0.58


def _text(x, y, s, size, fill, halo, anchor="middle", weight="normal", style="normal"):
    s = escape(s)
    common = (f'x="{x:.1f}" y="{y:.1f}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" '
              f'font-style="{style}" text-anchor="{anchor}"')
    return (f'<text {common} fill="{halo}" stroke="{halo}" stroke-width="3" stroke-linejoin="round">{s}</text>'
            f'<text {common} fill="{fill}">{s}</text>')


def render(ip="", lat=None, lon=None, country="", region="", city=""):
    """SVG text for the visitor's location, or "" if there is nothing to place."""
    try:
        lat = float(lat) if lat not in (None, "") else None
        lon = float(lon) if lon not in (None, "") else None
    except (TypeError, ValueError):
        lat = lon = None
    if lat is not None and not (-90 <= lat <= 90 and -180 <= lon <= 180):
        lat = lon = None
    t, plon, plat, exact = find_target(lat, lon, country, region)
    if not t and (lat is None or lon is None):
        return ""
    exact = exact or (not t)
    units, water = _data()
    view = _view(t, plon, plat)
    vx0, vy0, vx1, vy1 = view
    sx, sy = W / (vx1 - vx0), MAP_H / (vy1 - vy0)
    proj = lambda x, y: ((x - vx0) * sx, (vy1 - y) * sy)
    lon0 = (vx0 + vx1) / 2

    def in_view(b):
        x0, x1 = _wrap(b[0], lon0), _wrap(b[2], lon0)
        if x1 < x0:
            return b[1] <= vy1 and b[3] >= vy0
        return x0 <= vx1 and x1 >= vx0 and b[1] <= vy1 and b[3] >= vy0

    pool = [u for u in units if in_view(u["bbox"]) or (u["bbox"][2] - u["bbox"][0]) > 300]
    if t:
        picks = _neighbors(t, plon, plat, view, pool)
    else:                                   # out at sea: water every way
        dy = (vy1 - vy0) * 0.4
        dx = (vx1 - vx0) * 0.4
        picks = {d: ("water", _water_name(_wrap(plon + ox, 0), max(min(plat + oy, 89), -89)), plon + ox, plat + oy)
                 for d, ox, oy in (("north", 0, dy), ("south", 0, -dy), ("east", dx, 0), ("west", -dx, 0))}
        picks = {d: v for d, v in picks.items() if v[1]}
    near = {p[1] for p in picks.values() if p[0] == "land"}

    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
           f'<defs><clipPath id="lm-clip"><rect x="0" y="0" width="{W}" height="{MAP_H}"/></clipPath></defs>',
           f'<rect x="0" y="0" width="{W}" height="{H}" fill="{WATER}"/><g clip-path="url(#lm-clip)">']
    for u in pool:
        if u is t:
            continue
        fill = NEAR if t and _label(u, t) in near else LAND
        svg.append(f'<path d="{_path(u["polys"], proj, lon0)}" fill="{fill}" fill-rule="evenodd" '
                   f'stroke="{LAND_EDGE}" stroke-width="0.7"/>')
    if t:
        svg.append(f'<path d="{_path(t["polys"], proj, lon0)}" fill="{TARGET}" fill-rule="evenodd" '
                   f'stroke="{TARGET_EDGE}" stroke-width="1.2"/>')
    here = t["name"] if t else (_water_name(_wrap(plon, 0), plat) or "Open water")
    # Name each body of water once: the straight-ahead direction keeps it (north, south, east, west order)
    seen = {here}
    for d in ("north", "south", "east", "west"):
        if d in picks and picks[d][0] == "water":
            if picks[d][1] in seen:
                del picks[d]
            else:
                seen.add(picks[d][1])
    for w in water:
        # big lakes only (small ones simplify into odd round blobs), and not up close where they're too coarse
        if w["kind"] == "lake" and w["area"] >= 2 and in_view(w["bbox"]) and vy1 - vy0 > 0.6:
            svg.append(f'<path d="{_path(w["polys"], proj, lon0)}" fill="{WATER}" fill-rule="evenodd" '
                       f'stroke="{LAND_EDGE}" stroke-width="0.5"/>')
    svg.append("</g>")

    # Where the bullseye and the visitor's own label go; the neighbor names are then placed so they don't cover them.
    bx, by = proj(_wrap(plon, lon0), plat)
    tsize = 17 if len(here) <= 16 else 15
    tw = _width(here, tsize)
    tx = min(max(bx, tw / 2 + 6), W - tw / 2 - 6)
    ly = by - 20 if by > 50 else by + 33
    taken = [(tx - tw / 2, ly - tsize, tx + tw / 2, ly + 4), (bx - 14, by - 14, bx + 14, by + 14)]

    def free(box):
        return not any(box[0] < o[2] and box[2] > o[0] and box[1] < o[3] and box[3] > o[1] for o in taken)

    # neighbor names along the edges, in the direction they lie
    for d, (kind, name, x, y) in picks.items():
        px, py = proj(_wrap(x, lon0), y)
        fill, style = ("#3b3426", "normal") if kind == "land" else (WATER_TEXT, "italic")
        size = 14
        if _width(name, size) > W * 0.44 and name.endswith(", United States"):
            name = name[: -len("United States")] + "US"     # "Washington, United States" -> "Washington, US"
        if _width(name, size) > W * 0.44 and ", " in name:
            name = name.split(", ")[0]                      # "Chukchi Autonomous Okrug, Russia" -> just the region
        if _width(name, size) > W * 0.44:
            size = 12
        w = _width(name, size)
        if d in ("north", "south"):
            yy = 19 if d == "north" else MAP_H - 9
            spots = [(min(max(px, w / 2 + 7), W - w / 2 - 7), yy), (W / 2, yy), (w / 2 + 7, yy), (W - w / 2 - 7, yy)]
            boxes = [(sx - w / 2, sy - size, sx + w / 2, sy + 4) for sx, sy in spots]
            anchor = "middle"
        else:
            ys = [min(max(py, 42), MAP_H - 30), by + 40, by - 42, 42, MAP_H - 30]
            ys = [min(max(v, 42), MAP_H - 30) for v in ys]
            if d == "east":
                spots, anchor = [(W - 7, v) for v in ys], "end"
                boxes = [(W - 7 - w, v - size, W - 7, v + 4) for v in ys]
            else:
                spots, anchor = [(7, v) for v in ys], "start"
                boxes = [(7, v - size, 7 + w, v + 4) for v in ys]
        i = next((i for i, bxx in enumerate(boxes) if free(bxx)), 0)
        taken.append(boxes[i])
        svg.append(_text(spots[i][0], spots[i][1], name, size, fill, "#ffffff", anchor=anchor, style=style,
                         weight="bold"))

    # the bullseye on the visitor, with the visitor's state, province or country named above it
    k = 1.0
    if t:                                   # a smaller bullseye when the place itself is only a few pixels wide
        tb = _local_bbox(t, plon, plat)
        k = 0.65 if (tb[3] - tb[1]) * sy < 45 else 1.0
    svg.append(f'<g><circle cx="{bx:.1f}" cy="{by:.1f}" r="{12 * k:.1f}" fill="#ffd400" stroke="#1d1d1d" '
               f'stroke-width="1.4"/><circle cx="{bx:.1f}" cy="{by:.1f}" r="{7 * k:.1f}" fill="#1d1d1d"/>'
               f'<circle cx="{bx:.1f}" cy="{by:.1f}" r="{5 * k:.1f}" fill="#ffd400"/>'
               f'<circle cx="{bx:.1f}" cy="{by:.1f}" r="{2 * k:.1f}" fill="#1d1d1d"/></g>')
    svg.append(_text(tx, ly, here, tsize, "#ffffff", TARGET_EDGE, weight="bold"))

    # caption bar: white text on dark navy
    if t:
        bits = []
        for p in (city, t["name"] if t["kind"] == "region" else "", SHORT.get(t["country"], t["country"])):
            if p and p.casefold() not in (b.casefold() for b in bits):
                bits.append(p)
        place = ", ".join(bits)
    else:
        place = here
    coords = f"{plat:.4f}, {plon:.4f}" if exact else "approximate (no coordinates)"
    line2 = f"IP {ip or 'unknown'}   |   {coords}"
    svg.append(f'<rect x="0" y="{MAP_H}" width="{W}" height="{CAP}" fill="#0f1b2d"/>'
               f'<text x="10" y="{MAP_H + 17}" font-family="{FONT}" font-size="{13 if len(place) < 44 else 11}" '
               f'font-weight="bold" fill="#ffffff">{escape(place)}</text>'
               f'<text x="10" y="{MAP_H + 34}" font-family="{FONT}" font-size="{12 if len(line2) < 50 else 10}" '
               f'fill="#ffffff">{escape(line2)}</text>')
    svg.append("</svg>")
    return "".join(svg)
