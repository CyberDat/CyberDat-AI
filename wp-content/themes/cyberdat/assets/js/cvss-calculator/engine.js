/*!
 * CyberDat CVSS Calculator — engine: reads vectors, asks the official code for the score, picks ready sentences.
 *
 * No formula of its own. Version 4.0 is scored by cvss40.js (FIRST, Red Hat and contributors, BSD-2-Clause) and
 * version 3.1 by cvsscalc31.js (FIRST.ORG, Inc., BSD-3-Clause); both files are published unmodified beside this one.
 * CVSS is owned by FIRST.Org, Inc. (FIRST) and used by permission.
 */
(function (root, factory) {
	'use strict';
	if (typeof module === 'object' && module.exports) {
		const v4 = require('./cvss40.js');
		module.exports = factory({ CVSS40: v4.CVSS40, CVSS31: require('vm').runInNewContext(require('fs').readFileSync(require('path').join(__dirname, 'cvsscalc31.js'), 'utf8') + ';CVSS31') });
	} else {
		/* global CVSS40, CVSS31 */
		root.CyberDatCVSS = factory({ CVSS40: CVSS40, CVSS31: CVSS31 });
	}
}(typeof self !== 'undefined' ? self : this, function (official) {
	'use strict';

	const VERSION = '1.0.0';
	/** Metrics in the order of the specification: [group, key, values]. */
	const TABLE = {
		'3.1': [
			['base', 'AV', 'N A L P'], ['base', 'AC', 'L H'], ['base', 'PR', 'N L H'], ['base', 'UI', 'N R'], ['base', 'S', 'U C'], ['base', 'C', 'H L N'], ['base', 'I', 'H L N'], ['base', 'A', 'H L N'],
			['temporal', 'E', 'X H F P U'], ['temporal', 'RL', 'X U W T O'], ['temporal', 'RC', 'X C R U'],
			['environmental', 'CR', 'X H M L'], ['environmental', 'IR', 'X H M L'], ['environmental', 'AR', 'X H M L'],
			['environmental', 'MAV', 'X N A L P'], ['environmental', 'MAC', 'X L H'], ['environmental', 'MPR', 'X N L H'], ['environmental', 'MUI', 'X N R'], ['environmental', 'MS', 'X U C'], ['environmental', 'MC', 'X H L N'], ['environmental', 'MI', 'X H L N'], ['environmental', 'MA', 'X H L N']
		],
		'4.0': [
			['base', 'AV', 'N A L P'], ['base', 'AC', 'L H'], ['base', 'AT', 'N P'], ['base', 'PR', 'N L H'], ['base', 'UI', 'N P A'],
			['base', 'VC', 'H L N'], ['base', 'VI', 'H L N'], ['base', 'VA', 'H L N'], ['base', 'SC', 'H L N'], ['base', 'SI', 'H L N'], ['base', 'SA', 'H L N'],
			['threat', 'E', 'X A P U'],
			['environmental', 'CR', 'X H M L'], ['environmental', 'IR', 'X H M L'], ['environmental', 'AR', 'X H M L'],
			['environmental', 'MAV', 'X N A L P'], ['environmental', 'MAC', 'X L H'], ['environmental', 'MAT', 'X N P'], ['environmental', 'MPR', 'X N L H'], ['environmental', 'MUI', 'X N P A'],
			['environmental', 'MVC', 'X H L N'], ['environmental', 'MVI', 'X H L N'], ['environmental', 'MVA', 'X H L N'], ['environmental', 'MSC', 'X H L N'], ['environmental', 'MSI', 'X S H L N'], ['environmental', 'MSA', 'X S H L N'],
			['supplemental', 'S', 'X N P'], ['supplemental', 'AU', 'X N Y'], ['supplemental', 'R', 'X A U I'], ['supplemental', 'V', 'X D C'], ['supplemental', 'RE', 'X L M H'], ['supplemental', 'U', 'X Clear Green Amber Red']
		]
	};
	const METRICS = {};
	Object.keys(TABLE).forEach(v => { METRICS[v] = TABLE[v].map(m => ({ group: m[0], key: m[1], values: m[2].split(' ') })); });
	const find = (version, key) => METRICS[version].find(m => m.key === key) || null;
	const other = version => (version === '3.1' ? '4.0' : '3.1');

	/** Every metric at its start value: optional ones "Not Defined", base ones as easy as possible and without damage. */
	function defaults(version) {
		const out = {};
		METRICS[version].forEach(m => { out[m.key] = m.group !== 'base' ? 'X' : /^(?:C|I|A|[VS][CIA])$/.test(m.key) ? 'N' : m.values[0]; });
		return out;
	}

	function severity(score) { return score === 0 ? 'None' : score < 4 ? 'Low' : score < 7 ? 'Medium' : score < 9 ? 'High' : 'Critical'; }

	function build(version, metrics) {
		return 'CVSS:' + version + METRICS[version].filter(m => m.group === 'base' || (metrics[m.key] && metrics[m.key] !== 'X')).map(m => '/' + m.key + ':' + metrics[m.key]).join('');
	}

	const listed = a => (a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' or ' + a[a.length - 1]);

	/**
	 * Reads a pasted vector. Returns { ok, version, metrics, vector } or { ok: false, parts, errors: [{ part, message }] },
	 * where part is the position in parts (0 is the prefix, -1 the vector as a whole).
	 */
	function parse(raw) {
		let text = String(raw === null || raw === undefined ? '' : raw).trim();
		const fail = (parts, errors) => ({ ok: false, version: null, parts, errors });
		if (!text) { return fail([], [{ part: -1, message: 'Paste a vector first. It looks like CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.' }]); }
		if (text.length > 1000) { return fail([], [{ part: -1, message: 'This text is too long to be a CVSS vector.' }]); }
		// A shared link holds the vector after "#"; quotes and brackets come along when copying from a report.
		const hash = text.indexOf('#');
		if (hash >= 0) { text = text.slice(hash + 1); try { text = decodeURIComponent(text); } catch (e) { /* shown as written below */ } }
		text = text.replace(/^[\s"'“”‘’(<[]+|[\s"'“”‘’)>\],;.]+$/g, '');
		const parts = text.split('/');
		const head = parts[0].trim();
		const prefix = /^CVSS:(\d+\.\d+)$/.exec(head);
		if (!prefix) {
			if (/^CVSS:(\d+\.\d+)$/i.test(head)) { return fail(parts, [{ part: 0, message: '“' + head + '” has to be written in capital letters: ' + head.toUpperCase() + '.' }]); }
			if (/(?:^|\/)Au:[MSN](?:\/|$)/.test(text)) { return fail(parts, [{ part: 0, message: 'This is a version 2.0 vector. The calculator covers versions 3.1 and 4.0. For 2.0, use the score published by the source.' }]); }
			return fail(parts, [{ part: 0, message: 'A vector starts with its version, CVSS:3.1/ or CVSS:4.0/. This one starts with “' + (head || '/') + '”.' }]);
		}
		const version = prefix[1];
		if (!METRICS[version]) {
			return fail(parts, [{ part: 0, message: version === '3.0' ? 'This is a version 3.0 vector. The calculator covers versions 3.1 and 4.0, and 3.0 can give a different score. Use the score published by the source.' : 'Version ' + version + ' is not covered. The calculator reads versions 3.1 and 4.0.' }]);
		}
		const errors = [], metrics = defaults(version), seen = {};
		const add = (part, message) => errors.push({ part, message });
		let last = -1, lastKey = '';
		parts.slice(1).forEach((piece, i) => {
			const at = i + 1;
			if (piece === '') { add(at, at === parts.length - 1 ? 'The vector ends with “/”. Remove the last slash, or add the part that is missing.' : 'There is nothing between two slashes.'); return; }
			const m = /^([^:]*):([^:]*)$/.exec(piece);
			if (!m) { add(at, '“' + piece + '” is not a metric with a value. A part looks like AV:N, with one colon.'); return; }
			const key = m[1], value = m[2], metric = find(version, key);
			if (!metric) {
				const upper = key.trim().toUpperCase();
				if (upper !== key && find(version, upper)) { add(at, '“' + key + '” has to be written as ' + upper + '.'); }
				else if (find(other(version), key)) { add(at, '“' + key + '” does not exist in version ' + version + '. It belongs to version ' + other(version) + '.'); }
				else { add(at, '“' + key + '” is not a metric of version ' + version + '.'); }
				return;
			}
			if (seen[key]) { add(at, key + ' is there twice. Each metric may appear only once.'); return; }
			seen[key] = true;
			const order = METRICS[version].indexOf(metric);
			if (version === '4.0' && order < last) { add(at, key + ' stands after ' + lastKey + '. Version 4.0 has a fixed order, and ' + key + ' comes before ' + lastKey + '.'); }
			else { last = order; lastKey = key; }
			if (metric.values.indexOf(value) < 0) {
				const near = metric.values.find(v => v.toLowerCase() === value.trim().toLowerCase());
				add(at, near ? '“' + piece + '” has to be written as ' + key + ':' + near + '.' : value === '' ? key + ' has no value. It can be ' + listed(metric.values) + '.' : '“' + value + '” is not a value of ' + key + '. It can be ' + listed(metric.values) + '.');
				return;
			}
			metrics[key] = value;
		});
		const missing = METRICS[version].filter(m => m.group === 'base' && !seen[m.key]).map(m => m.key);
		if (missing.length) { add(-1, (missing.length === 1 ? 'The base metric ' + missing[0] + ' is' : 'The base metrics ' + missing.slice(0, -1).join(', ') + ' and ' + missing[missing.length - 1] + ' are') + ' missing. A vector needs all ' + METRICS[version].filter(m => m.group === 'base').length + ' base metrics.'); }
		if (errors.length) { return { ok: false, version, parts, errors }; }
		return { ok: true, version, metrics, vector: build(version, metrics), parts, errors: [] };
	}

	const used = (version, metrics, group) => METRICS[version].some(m => m.group === group && metrics[m.key] !== 'X');

	/** The scores of the official code: { score, name, severity, all: [{ name, score, severity }] }; the first one is the base score. */
	function score(version, metrics) {
		const all = [];
		const push = (name, value) => all.push({ name, score: Number(value), severity: severity(Number(value)) });
		if (version === '4.0') {
			const rate = keep => { const m = Object.assign(defaults('4.0')); METRICS['4.0'].forEach(x => { if (keep.indexOf(x.group) >= 0) { m[x.key] = metrics[x.key]; } }); return new official.CVSS40(build('4.0', m)).score; };
			push('CVSS-B', rate(['base']));
			const threat = used(version, metrics, 'threat'), env = used(version, metrics, 'environmental');
			if (threat || env) { push('CVSS-B' + (threat ? 'T' : '') + (env ? 'E' : ''), rate(['base', 'threat', 'environmental'])); }
		} else {
			const r = official.CVSS31.calculateCVSSFromVector(build('3.1', metrics));
			if (!r.success) { throw new Error('The official 3.1 code refused the vector: ' + r.errorType); }
			push('Base score', r.baseMetricScore);
			if (used(version, metrics, 'temporal')) { push('Temporal score', r.temporalMetricScore); }
			if (used(version, metrics, 'environmental')) { push('Environmental score', r.environmentalMetricScore); }
		}
		const main = all[all.length - 1];
		return { version, name: main.name, score: main.score, severity: main.severity, all };
	}

	const LEVEL = {
		None: 'With these values nothing is harmed, so the score is 0.0. Choose the damage to see a score.',
		Low: 'Low: the damage is small, or the attack is hard to carry out.',
		Medium: 'Medium: the damage is limited, or something stands in the way of the attack.',
		High: 'High: the attack does serious damage or is easy to carry out, often both.',
		Critical: 'Critical, the highest level: the attack is easy to carry out and the damage is serious.'
	};
	const WAY = {
		AV: { N: 'The attacker can work over the network', A: 'The attacker has to be on the same local network', L: 'The attacker works on the machine itself or through a file a user opens', P: 'The attacker has to touch the device' },
		PR: { N: 'needs no account', L: 'needs an ordinary account', H: 'needs an administrator account' },
		UI: { N: 'and no user has to do anything', R: 'and a user has to do something first', P: 'and a user only has to do something ordinary', A: 'and a user has to take a deliberate step' }
	};
	/** One or two ready sentences about the score. The second one reads the values that count, changed ones for your systems included. */
	function meaning(version, metrics, result) {
		const value = k => (metrics['M' + k] && metrics['M' + k] !== 'X' ? metrics['M' + k] : metrics[k]);
		if (result.severity === 'None') { return [LEVEL.None]; }
		return [LEVEL[result.severity], WAY.AV[value('AV')] + ', ' + WAY.PR[value('PR')] + ', ' + WAY.UI[value('UI')] + '.'];
	}

	return { VERSION, METRICS, defaults, parse, build, score, severity, meaning };
}));
