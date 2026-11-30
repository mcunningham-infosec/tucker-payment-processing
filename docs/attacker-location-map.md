# Attacker location map (Cipher incident report)

Spec agreed with Michael (first discussed in an earlier chat, restated Nov 29, 2026 so it can't get lost again).

## What it is
An image near the top of the SOC incident report (on screen and in the PDF) showing where the person who pressed
"attack" is, based on Cloudflare's visitor location. Cipher's traffic is local to the server; this is the visitor's
own rough location, shown only to that visitor (never stored, never sent to the AI), like the IP line today.

## How it looks
- The visitor's area is filled **blue**: a US state, a Canadian province, an Australian state, etc. for big
  countries; the whole country for small ones (most of Europe). Never a dot on a whole-continent map.
- One neighbor in each direction (north, south, east, west) is shown and labeled. Example, New Jersey: New York
  (north), Pennsylvania (west), Delaware (south), Atlantic Ocean (east).
- If a direction is open water, the ocean or sea is named, and only a little of it is shown.
- A **yellow bullseye** sits on the visitor's latitude/longitude (Cloudflare's cf-iplatitude / cf-iplongitude
  headers; falls back to the center of the area if missing).
- Edge cases: islands and remote places (Antarctica, Pacific islands) show the land plus a little water each way.

## Data and method
- Natural Earth 1:50m (public domain): countries, states/provinces, marine areas.
- Rule: countries above a size threshold that have states/provinces in the data use those; others use the country.
- Rendered server-side as SVG by plain Python from a pre-built, simplified data file (no new runtime libraries).
- Location headers are read in app/cipher/api.py alongside country/region/city, kept in memory only.

## Testing
A script renders a map for every country's capital (about 200 images) plus edge cases, and builds contact
sheets to check by eye that every one looks right before it ships. Built and checked on staging first.

## As built (Nov 29, 2026)

- `deploy/build_location_map_data.py` (dev machine only, needs shapely) turns Natural Earth 1:50m files into
  `app/cipher/location_map_data.json` (about 1.6 MB): 527 land units (US, Canada, Australia, Brazil, Russia,
  China, India, Indonesia and South Africa split into states and provinces; every other country whole) plus
  163 named oceans, seas, bays and big lakes.
- `app/cipher/location_map.py` (pure Python, no new libraries) picks the unit from Cloudflare's latitude and
  longitude (falling back to Cloudflare's region and country), casts rays north, south, east and west to name
  one neighbor or body of water each way, and draws a 640 x 300 SVG: target in blue and named, yellow bullseye on
  the coordinates, neighbors and water named along the edges, caption bar with location, IP and coordinates.
  Handles the date line (Fiji, Chukotka), open ocean (water every way), far-flung territories (Norway's view
  stays on Svalbard or the mainland) and missing coordinates (marked approximate). About 15 ms a map.
- `GET /api/cipher/location-map` returns the map for the visitor's own run only (session cookie), drawn once
  and kept with the run. Never sent to the AI.
- `report.js` shows it under the live banner; `report-pdf.js` fetches the same SVG and puts it in the PDF.
- `deploy/render_location_map_samples.py` renders every national capital plus odd spots for a visual check.
- `tests/test_location_map.py` covers the New Jersey example, unit choice, the date line, open ocean, missing
  coordinates and that header text can't inject markup.
