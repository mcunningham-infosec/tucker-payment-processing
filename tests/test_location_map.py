"""
Tests for the attacker location map on the SOC report (app/cipher/location_map.py): it finds the right state,
province or country, names the neighbors or the water each way, survives odd spots (the date line, open ocean,
missing coordinates) and never lets header text inject markup into the SVG.

Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
"""
import xml.etree.ElementTree as ET

from app.cipher import location_map as m


def _texts(svg):
    root = ET.fromstring(svg)                   # also proves the SVG is well-formed
    return {t.text for t in root.iter("{http://www.w3.org/2000/svg}text")}


def test_new_jersey_is_named_with_its_neighbors_and_the_ocean():
    svg = m.render("203.0.113.7", 40.2171, -74.7429, "US", "New Jersey", "Trenton")
    t = _texts(svg)
    assert "New Jersey" in t
    assert {"Pennsylvania", "New York", "Delaware"} <= t
    assert any("Atlantic" in x for x in t)
    assert any("203.0.113.7" in x and "40.2171, -74.7429" in x for x in t)
    assert "Trenton, New Jersey, United States" in t


def test_small_countries_stay_countries_and_big_ones_split():
    assert m.find_target(50.8503, 4.3517)[0]["name"] == "Belgium"                # small: whole country
    assert m.find_target(48.8566, 2.3522)[0]["name"] == "Île-de-France"         # big: by region
    assert m.find_target(51.5074, -0.1278)[0]["name"] == "England"              # UK councils merged to nations
    assert m.find_target(61.79, 34.35)[0]["name"] == "Karelia"                  # not Murmansk (1:50m data bug)
    assert m.find_target(43.6532, -79.3832)[0]["name"] == "Ontario"
    assert m.find_target(-31.9523, 115.8613)[0]["name"] == "Western Australia"


def test_date_line_open_ocean_and_missing_coordinates():
    assert "Fiji" in _texts(m.render("2001:db8::1", -18.14, 178.44, "FJ"))
    sea = _texts(m.render("192.0.2.1", 0.0, -150.0))
    assert any("Pacific" in x for x in sea)
    no_coords = _texts(m.render("192.0.2.2", None, None, "US", "Texas"))
    assert "Texas" in no_coords and any("approximate" in x for x in no_coords)
    assert m.render("192.0.2.3", "not-a-number", "x") == ""         # nothing to place: no map, no error


def test_header_text_cannot_inject_markup():
    svg = m.render("<script>alert(1)</script>", 40.2171, -74.7429, "US", "New Jersey", '"><img src=x onerror=1>')
    assert "<script>" not in svg and "<img" not in svg
    assert any("<script>" in x for x in _texts(svg))                 # shown as text, escaped


def test_tiny_countries_zoom_in_and_are_found():
    assert m.find_target(41.9029, 12.4534)[0]["name"] == "Vatican"          # not swallowed by Italy
    for lat, lon, name in ((7.1167, 171.3667, "Marshall Is."), (43.7384, 7.4246, "Monaco")):
        t, plon, plat, _ = m.find_target(lat, lon)
        assert t["name"] == name
        v = m._view(t, plon, plat)
        assert v[3] - v[1] < 1.0                                              # zoomed to the atoll, not the ocean
