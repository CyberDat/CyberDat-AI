Natural Earth 1:110m land outlines. Public domain.
Source: https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_land.geojson
Terms: https://www.naturalearthdata.com/about/terms-of-use/
Input SHA-256: 9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9
Derived locally as an equirectangular SVG containing numeric paths only; no tiles, scripts or remote references. Not a claim about political boundaries.

threat-map-countries.json (Global Cyber Threat Map): world-atlas 2.0.2, countries-110m.json (npm package world-atlas,
ISC license, Copyright 2013-2019 Michael Bostock; geometry from Natural Earth 1:110m, public domain).
Source: https://registry.npmjs.org/world-atlas/-/world-atlas-2.0.2.tgz (integrity checked by the build script).
Derived by tools/threat-map/build-geometry.cjs: one numeric SVG path per country, equirectangular, latitude 84..-60,
Antarctica removed, rings across the antimeridian unwrapped. ISO 3166-1 codes and names from iso3166-1.json.
Borders follow UN-recognised boundaries: Crimea is shown as part of Ukraine. Derived from Natural Earth 1:110m.
(Natural Earth draws de facto control; the build script moves the Crimea polygon from Russia to Ukraine, joins
N. Cyprus to Cyprus and Somaliland to Somalia, and keeps Kosovo separate.)

country-points.json (globe in the head of Threat Intelligence): the same package, countries-10m.json (Natural Earth 1:10m, public domain).
Derived by tools/threat-map/build-country-points.cjs: the centre of area of the largest polygon of each country, no borders.
The dots of land in assets/js/section-scenes/intelligence.js (LAND) come from land-110m.json of the same package: the points of a spiral of
15,000 points on the globe that lie on land, south of 60 S left out.

License of world-atlas 2.0.2 (ISC):

Copyright 2013-2019 Michael Bostock

Permission to use, copy, modify, and/or distribute this software for any purpose
with or without fee is hereby granted, provided that the above copyright notice
and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THIS SOFTWARE.
