/*!
 * CyberDat CVSS Calculator — user interface.
 *
 * Contract (enforced by tests):
 *  - vectors, source names and messages are written to the DOM only with textContent, never as HTML;
 *  - one network request exists: GET <data-lookup>?cve=CVE-…, on this site, after the number has passed the CVE pattern;
 *  - no storage and no cookies; the vector is kept in the address bar after "#", which browsers never send;
 *  - the scores come from engine.js, that is from the official code of FIRST and Red Hat.
 */
(function () {
	'use strict';

	const root = document.querySelector('[data-cvss]');
	if (!root) { return; }
	const E = window.CyberDatCVSS;
	const $ = s => root.querySelector(s);
	const app = $('[data-cv-app]');
	if (!E || typeof window.fetch !== 'function' || typeof URL !== 'function') { $('[data-cv-unsupported]').hidden = false; return; }

	const el = {
		cveForm: $('[data-cv-cve-form]'), cve: $('[data-cv-cve]'), cveStatus: $('[data-cv-cve-status]'), found: $('[data-cv-found]'), pasteForm: $('[data-cv-paste-form]'), paste: $('[data-cv-paste]'), error: $('[data-cv-error]'),
		calc: $('#cd-cv-calc'), box: $('[data-cv-score]'), number: $('[data-cv-number]'), severity: $('[data-cv-severity]'), name: $('[data-cv-name]'), meaning: $('[data-cv-meaning]'), more: $('[data-cv-more]'), live: $('[data-cv-live]'), vector: $('[data-cv-vector]'), status: $('[data-cv-status]')
	};
	const state = { version: '3.1', metrics: { '3.1': E.defaults('3.1'), '4.0': E.defaults('4.0') }, lookup: 0, live: 0 };
	const LOOKUP_MS = 25000;
	function node(tag, className, text) { const e = document.createElement(tag); if (className) { e.className = className; } if (text !== undefined && text !== null) { e.textContent = String(text); } return e; }
	const fixed = n => Number(n).toFixed(1);
	const form = v => root.querySelector('[data-cv-form="' + v + '"]');

	/** Text and example of the value a metric has now, taken from the list on the page. */
	function explain(field, value) {
		const row = field.querySelector('[data-cv-value="' + value + '"] dd'), now = field.querySelector('[data-cv-now]');
		now.replaceChildren(node('span', '', row.firstElementChild.textContent), ' ', node('span', 'cd-cv-example', row.lastElementChild.textContent));
	}
	/** Puts the state of a version into its radio buttons. */
	function fill(version) {
		form(version).querySelectorAll('[data-cv-metric]').forEach(field => {
			const value = state.metrics[version][field.dataset.cvMetric];
			field.querySelectorAll('input').forEach(i => { i.checked = i.value === value; });
			explain(field, value);
		});
	}
	function show(say) {
		const v = state.version, m = state.metrics[v], r = E.score(v, m), vector = E.build(v, m), told = E.meaning(v, m, r);
		['3.1', '4.0'].forEach(x => { form(x).hidden = x !== v; });
		root.querySelectorAll('input[name="cd-cv-version"]').forEach(i => { i.checked = i.value === v; });
		el.number.textContent = fixed(r.score);
		el.severity.textContent = r.severity;
		el.name.textContent = 'CVSS ' + v + ' · ' + r.name;
		el.box.dataset.severity = r.severity;
		el.meaning.textContent = told.join(' ');
		el.more.hidden = r.all.length < 2;
		el.more.textContent = r.all.length < 2 ? '' : r.all.map(a => a.name + ' ' + fixed(a.score) + ' (' + a.severity + ')').join(' · ');
		el.vector.value = vector;
		form(v).querySelectorAll('details[data-cv-group]').forEach(group => {
			const n = E.METRICS[v].filter(x => x.group === group.dataset.cvGroup && m[x.key] !== 'X').length;
			group.querySelector('[data-cv-set]').textContent = n ? n + ' set' : 'optional';
		});
		window.clearTimeout(state.live);
		if (say) { state.live = window.setTimeout(() => { el.live.textContent = 'Score ' + fixed(r.score) + ', ' + r.severity + '.'; }, 400); }
		return r;
	}
	function address() { window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search + '#' + el.vector.value); }

	function fail(result) {
		el.error.replaceChildren();
		if (!result) { el.error.hidden = true; el.paste.removeAttribute('aria-invalid'); return; }
		el.status.textContent = '';
		const wrong = new Set(result.errors.map(e => e.part));
		el.error.append(node('p', 'cd-cv-wrong', result.errors.length === 1 ? 'This vector cannot be used:' : 'This vector cannot be used, ' + result.errors.length + ' things are wrong:'));
		if (result.parts.length && result.parts.length < 60) {
			const line = node('p', 'cd-cv-parts');
			result.parts.forEach((p, i) => { if (i) { line.append('/'); } line.append(wrong.has(i) ? node('mark', '', p || '␣') : p); });
			el.error.append(line);
		}
		const list = node('ul');
		result.errors.slice(0, 8).forEach(e => list.append(node('li', '', e.message)));
		el.error.append(list);
		el.error.hidden = false;
		el.paste.setAttribute('aria-invalid', 'true');
	}
	/** Loads a vector into the calculator; returns the result of the engine or null. */
	function load(text) {
		const p = E.parse(text);
		if (!p.ok) { fail(p); return null; }
		fail(null);
		state.version = p.version;
		state.metrics[p.version] = p.metrics;
		fill(p.version);
		form(p.version).querySelectorAll('details[data-cv-group]').forEach(g => { if (E.METRICS[p.version].some(x => x.group === g.dataset.cvGroup && p.metrics[x.key] !== 'X')) { g.open = true; } });
		return show(true);
	}
	function toScore() { el.calc.focus({ preventScroll: true }); el.calc.scrollIntoView({ block: 'start' }); }

	const ROLE = { nvd: 'analysis by NVD', cisa: 'added by CISA to the CVE record', cna: 'published the CVE' };
	function row(a) {
		const usable = a.version === '3.1' || a.version === '4.0';
		const e = node(usable ? 'button' : 'div', 'cd-cv-assessment');
		if (usable) { e.type = 'button'; }
		const head = node('span', 'cd-cv-from');
		head.append(node('b', '', a.source), node('small', '', (ROLE[a.role] ? ROLE[a.role] + ' · ' : '') + 'CVSS ' + a.version));
		const score = node('span', 'cd-cv-given', fixed(a.score));
		if (a.severity) { score.dataset.severity = a.severity; score.append(' ', node('small', '', a.severity)); }
		e.append(score, head, node('code', '', a.vector), node('span', 'cd-cv-use', usable ? 'Open in the calculator' : 'Shown as published. The calculator covers 3.1 and 4.0.'));
		if (usable) {
			e.addEventListener('click', () => {
				const r = load(a.vector);
				if (!r) { el.error.scrollIntoView({ block: 'center' }); return; }
				address();
				const same = r.all.some(x => x.score === a.score);
				el.status.textContent = 'Vector from ' + a.source + '.' + (same ? '' : ' The source published ' + fixed(a.score) + ', this calculator gets ' + fixed(r.score) + '.');
				toScore();
			});
		}
		return e;
	}
	function pages(answer) {
		const p = node('p', 'cd-la-help');
		p.append('Look at the record yourself: ');
		(answer.pages || []).forEach((x, i) => {
			let url; try { url = new URL(x.url); } catch (e) { return; }
			if (url.protocol !== 'https:') { return; }
			const link = node('a', '', x.name); link.href = url.href; link.rel = 'noopener noreferrer';
			p.append(i ? ' · ' : '', link);
		});
		return p;
	}
	const SAY = {
		no_score: c => 'No CVSS score has been published for ' + c + ' yet. The CVE exists, but no source has rated it.',
		no_record: c => 'There is no public record for ' + c + '. Check the number. A reserved CVE also has no record until it is published.',
		rejected: c => c + ' has been withdrawn. The CVE Program marks it as rejected, so it has no valid score.',
		unavailable: () => 'The official records did not answer. Please try again in a minute.',
		busy: () => 'Too many searches at the moment. Please try again in a minute.'
	};
	async function find() {
		const typed = el.cve.value.trim().toUpperCase().replace(/[\u2010-\u2015\u2212]/g, '-').replace(/^CVE[\s_:]+/, 'CVE-');
		el.found.hidden = true;
		el.found.replaceChildren();
		if (!/^CVE-(?:1999|2\d{3})-\d{4,12}$/.test(typed)) { el.cve.setAttribute('aria-invalid', 'true'); el.cveStatus.textContent = 'This is not a CVE number. It looks like CVE-2021-44228: the year, then at least four digits.'; el.cve.focus(); return; }
		el.cve.removeAttribute('aria-invalid');
		el.cve.value = typed;
		const id = ++state.lookup, control = new AbortController(), timer = window.setTimeout(() => control.abort(), LOOKUP_MS);
		el.cveStatus.textContent = 'Looking for ' + typed + '…';
		el.cveForm.setAttribute('aria-busy', 'true');
		let answer = null;
		try {
			const url = new URL(root.dataset.lookup, document.baseURI);
			if (url.origin !== window.location.origin) { throw new Error('The lookup must be on this site.'); }
			url.searchParams.set('cve', typed);
			const response = await window.fetch(url.href, { credentials: 'same-origin', referrerPolicy: 'no-referrer', signal: control.signal, headers: { Accept: 'application/json' } });
			answer = await response.json();
			if (!answer || answer.cve !== typed || !Array.isArray(answer.assessments)) { answer = null; }
		} catch (e) { answer = null; }
		window.clearTimeout(timer);
		if (id !== state.lookup) { return; }
		el.cveForm.removeAttribute('aria-busy');
		if (!answer) { el.cveStatus.textContent = 'The search did not work. Please try again in a minute.'; return; }
		const n = answer.assessments.length;
		if (answer.status !== 'found' || !n) { el.cveStatus.textContent = (SAY[answer.status] || SAY.unavailable)(typed); }
		else {
			el.cveStatus.textContent = typed + ': ' + (n === 1 ? 'one published score.' : n + ' published scores. We show all of them and do not choose one.') + (answer.assessments.some(a => a.version === '3.1' || a.version === '4.0') ? ' Select one to open it in the calculator.' : '');
			answer.assessments.forEach(a => el.found.append(row(a)));
		}
		if (answer.checked) {
			const silent = (answer.silent || []).length ? ' ' + answer.silent.join(' and ') + ' did not answer, so scores may be missing.' : '';
			el.found.append(node('p', 'cd-la-help', (answer.from === 'cyberdat' ? 'From our copy of the NVD record, last checked on ' : 'From the CVE Program and NVD, asked on ') + answer.checked + '.' + silent));
		}
		if (answer.status !== 'busy') { el.found.append(pages(answer)); }
		el.found.hidden = !el.found.childElementCount;
	}

	root.addEventListener('change', event => {
		const input = event.target;
		if (!input.matches || !input.matches('input[type="radio"]')) { return; }
		if (input.name === 'cd-cv-version') { state.version = input.value; }
		else {
			const field = input.closest('[data-cv-metric]');
			state.metrics[state.version][field.dataset.cvMetric] = input.value;
			explain(field, input.value);
		}
		el.status.textContent = '';
		show(true);
		address();
	});
	el.pasteForm.addEventListener('submit', event => { event.preventDefault(); if (load(el.paste.value)) { address(); el.status.textContent = 'Your vector is in the calculator.'; toScore(); } });
	el.cveForm.addEventListener('submit', event => { event.preventDefault(); find(); });
	root.querySelectorAll('[data-cv-copy]').forEach(button => button.addEventListener('click', async () => {
		const link = button.dataset.cvCopy === 'link', text = link ? window.location.origin + window.location.pathname + '#' + el.vector.value : el.vector.value;
		try { await navigator.clipboard.writeText(text); el.status.textContent = link ? 'Link copied. It opens the calculator with this vector.' : 'Vector copied.'; }
		catch (e) { el.vector.value = text; el.vector.focus(); el.vector.select(); el.status.textContent = 'Copying is blocked here. The text is selected: press Ctrl+C or Cmd+C.'; }
	}));
	el.vector.addEventListener('blur', () => { el.vector.value = E.build(state.version, state.metrics[state.version]); });
	$('[data-cv-reset]').addEventListener('click', () => {
		state.metrics[state.version] = E.defaults(state.version);
		fill(state.version);
		form(state.version).querySelectorAll('details').forEach(d => { d.open = false; });
		fail(null);
		el.paste.value = '';
		el.status.textContent = 'Everything is back at the start.';
		show(true);
		window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search);
	});
	function shared(first) {
		if (!/^#CVSS(?::|%3A)/i.test(window.location.hash)) { return; }
		if (load(window.location.hash)) { el.status.textContent = 'Opened with the vector of the link.'; }
		else { el.paste.value = window.location.hash.slice(1); }
		if (!first) { toScore(); }
	}
	window.addEventListener('hashchange', () => shared(false));

	fill('3.1');
	fill('4.0');
	show(false);
	app.hidden = false;
	shared(true);
	root.setAttribute('data-ready', '');
}());
