#!/usr/bin/env node
/*
 * Builds the table of country points for the globe in the head of Threat Intelligence: ISO 3166-1 alpha-2 -> [latitude, longitude].
 *
 * Input:  world-atlas 2.0.2 (npm, ISC license; data from Natural Earth 1:10m, public domain), file countries-10m.json.
 * Output: wp-content/themes/cyberdat/assets/maps/country-points.json
 * Usage:  node tools/threat-map/build-country-points.cjs <world-atlas-2.0.2.tgz> [output.json]
 *         (the same package as for build-geometry.cjs; any other file is refused). No network access, no dependencies.
 *
 * The point of a country is the centre of area of its largest polygon, so the United States do not move towards Alaska and France
 * not towards Guiana. Where that centre lies outside the polygon (Croatia, Vietnam) it is the middle of the widest part of the country at
 * the same latitude. No border is drawn from this table. N. Cyprus counts as Cyprus and Somaliland as Somalia, as on the map of the page;
 * the overseas departments of France, which the sources name with codes of their own, are its polygons in the boxes below.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const INTEGRITY = 'sha512-IXfV0qwlKXpckz1FhwXVwKRjiIhOnWttOskm5CtxMsjgE/MXAYRHWJqgXOpM8IkcPBoXnyTU5lFHcYa5ChG0LQ==';
const MEMBER = 'package/countries-10m.json';
const MAPS = path.join(__dirname, '..', '..', 'wp-content', 'themes', 'cyberdat', 'assets', 'maps');
const OUT = process.argv[3] ? path.resolve(process.argv[3]) : path.join(MAPS, 'country-points.json');
const BY_NAME = { Kosovo: 'XK', 'N. Cyprus': 'CY', Somaliland: 'SO' };
/* Part of France in Natural Earth: [code, west, south, east, north]. */
const OVERSEAS = [['GF', -55, 2, -51, 6], ['GP', -62, 15.8, -60.9, 16.6], ['MQ', -61.3, 14.3, -60.7, 15], ['RE', 55, -21.5, 56, -20.8], ['YT', 44.9, -13.1, 45.4, -12.5]];

function fail(message) { console.error('build-country-points: ' + message); process.exit(1); }

function untar(buffer, member) {
	for (let at = 0; at + 512 <= buffer.length;) {
		const header = buffer.subarray(at, at + 512);
		if (header.every(b => b === 0)) break;
		const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/s, '');
		const size = parseInt(header.subarray(124, 136).toString('utf8').replace(/\0.*$/s, '').trim() || '0', 8);
		if (name === member) return buffer.subarray(at + 512, at + 512 + size);
		at += 512 + Math.ceil(size / 512) * 512;
	}
	return null;
}

/** Outer ring as [longitude, latitude], unwrapped where it crosses the antimeridian. */
function outer(polygon, arcs) {
	const points = [];
	for (const index of polygon[0]) {
		const arc = index < 0 ? arcs[~index].slice().reverse() : arcs[index];
		arc.forEach((p, i) => { if (i || !points.length) points.push(p.slice()); });
	}
	for (let i = 1; i < points.length; i++) {
		while (points[i][0] - points[i - 1][0] > 180) points[i][0] -= 360;
		while (points[i - 1][0] - points[i][0] > 180) points[i][0] += 360;
	}
	return points;
}

/** Area and its centre in an equal-area cylinder (longitude, sine of the latitude). */
function measure(ring) {
	const q = ring.map(([lon, lat]) => [lon, Math.sin(lat * Math.PI / 180)]);
	let area = 0, x = 0, y = 0;
	for (let i = 0, j = q.length - 1; i < q.length; j = i++) {
		const k = q[j][0] * q[i][1] - q[i][0] * q[j][1];
		area += k; x += (q[j][0] + q[i][0]) * k; y += (q[j][1] + q[i][1]) * k;
	}
	if (!area) return null;
	const lat = Math.asin(y / (3 * area)) * 180 / Math.PI;
	let lon = x / (3 * area);
	// The stretches of the country along this latitude; the centre stays when it lies in one of them.
	const cuts = [];
	for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
		if ((ring[i][1] > lat) !== (ring[j][1] > lat)) cuts.push(ring[j][0] + (lat - ring[j][1]) / (ring[i][1] - ring[j][1]) * (ring[i][0] - ring[j][0]));
	}
	cuts.sort((a, b) => a - b);
	const spans = [];
	for (let i = 0; i + 1 < cuts.length; i += 2) spans.push([cuts[i], cuts[i + 1]]);
	if (spans.length && !spans.some(([a, b]) => lon >= a && lon <= b)) {
		const [a, b] = spans.reduce((best, s) => s[1] - s[0] > best[1] - best[0] ? s : best);
		lon = (a + b) / 2;
	}
	return { area: Math.abs(area), lat, lon: ((lon + 540) % 360) - 180 };
}

function main() {
	if (!process.argv[2]) fail('usage: node tools/threat-map/build-country-points.cjs <world-atlas-2.0.2.tgz>');
	const tgz = fs.readFileSync(process.argv[2]);
	if ('sha512-' + crypto.createHash('sha512').update(tgz).digest('base64') !== INTEGRITY) fail('integrity mismatch: not the world-atlas 2.0.2 package from npm');
	const raw = untar(zlib.gunzipSync(tgz), MEMBER);
	if (!raw) fail(MEMBER + ' not found in the package');
	const topology = JSON.parse(raw.toString('utf8'));
	const [sx, sy] = topology.transform.scale, [tx, ty] = topology.transform.translate;
	const arcs = topology.arcs.map(arc => { let x = 0, y = 0; return arc.map(([dx, dy]) => { x += dx; y += dy; return [x * sx + tx, y * sy + ty]; }); });
	const numeric = new Map(JSON.parse(fs.readFileSync(path.join(MAPS, 'iso3166-1.json'), 'utf8')).countries.filter(c => c[1]).map(c => [c[1], c[0]]));
	const best = new Map(), skipped = [];
	const take = (code, m) => { if (m && (!best.has(code) || m.area > best.get(code).area)) best.set(code, m); };
	for (const geometry of topology.objects.countries.geometries) {
		const name = geometry.properties.name, code = geometry.id === undefined ? BY_NAME[name] : numeric.get(String(geometry.id).padStart(3, '0'));
		if (!code) { skipped.push(name); continue; }
		for (const polygon of geometry.type === 'Polygon' ? [geometry.arcs] : geometry.type === 'MultiPolygon' ? geometry.arcs : []) {
			const m = measure(outer(polygon, arcs));
			const own = m && code === 'FR' ? OVERSEAS.find(([, west, south, east, north]) => m.lon > west && m.lon < east && m.lat > south && m.lat < north) : null;
			take(own ? own[0] : code, m);
		}
	}
	const points = {};
	for (const code of [...best.keys()].sort()) points[code] = [Number(best.get(code).lat.toFixed(1)), Number(best.get(code).lon.toFixed(1))];
	const missing = [...numeric.values()].filter(code => !points[code]);
	const head = { schema: 1, source: 'world-atlas 2.0.2, countries-10m.json (npm)', license: 'world-atlas: ISC license (Mike Bostock). Data: Natural Earth, public domain.', input_sha256: crypto.createHash('sha256').update(raw).digest('hex'), note: 'Centre of area of the largest polygon of a country, [latitude, longitude]. Built by tools/threat-map/build-country-points.cjs.' };
	fs.writeFileSync(OUT, JSON.stringify(head).slice(0, -1) + ',"points":' + JSON.stringify(points) + '}\n');
	console.log(Object.keys(points).length + ' points; ISO codes without one: ' + (missing.join(' ') || 'none') + '; areas without a code: ' + skipped.join(', '));
}
main();
