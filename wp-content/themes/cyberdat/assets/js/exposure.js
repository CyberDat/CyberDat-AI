/* "Am I affected?": one parameterless download of the index, then a local search. The query is never sent or stored. */
(function () {
  'use strict';
  const FILLER = new Set(['the', 'a', 'an', 'and', 'or', 'for', 'of', 'on', 'in', 'my', 'is', 'version', 'versions', 'build', 'release', 'v']);
  const LIMIT = 5;
  const fold = (text) => String(text).normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  const words = (text) => fold(text).match(/[a-z0-9]+(?:\.[0-9][a-z0-9]*)*/g) || [];

  /** {cve, terms, version}: versions are kept apart because the KEV catalogue does not contain any. */
  function parse(query) {
    const cve = /\bcve-\d{4}-\d{4,19}\b/i.exec(query);
    if (cve) return { cve: cve[0].toUpperCase(), terms: [], version: '' };
    const all = words(query).filter((word) => !FILLER.has(word));
    const numeric = (word) => /^v?\d/.test(word);
    const terms = all.filter((word) => !numeric(word));
    return { cve: '', terms, version: terms.length ? all.filter(numeric).join(' ') : '' };
  }
  /** Every term starts a word of the text; a term of one or two letters must be the whole word. */
  function matches(text, terms) {
    const tokens = words(text);
    return terms.length > 0 && terms.every((term) => tokens.some((token) => token === term || (term.length > 2 && token.startsWith(term))));
  }
  function search(index, query) {
    const { cve, terms, version } = parse(query);
    const found = { cve, version, searchable: Boolean(cve || terms.length), kev: [], total: 0, stories: [], advisories: [] };
    if (!found.searchable) return found;
    const kev = index.kev.filter((row) => (cve ? row[3] === cve : matches(row[0] + ' ' + row[1], terms) || matches(row[2], terms)));
    kev.sort((a, b) => (a[4] < b[4] ? 1 : a[4] > b[4] ? -1 : a[3] < b[3] ? 1 : -1));
    const byTitle = (row) => (cve ? row[0].toUpperCase().includes(cve) : matches(row[0], terms));
    found.total = kev.length;
    found.kev = kev.slice(0, LIMIT);
    found.stories = index.stories.filter(byTitle).slice(0, 3);
    found.advisories = index.advisories.filter(byTitle).slice(0, 3);
    return found;
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = { parse, search };
  if (typeof document === 'undefined') return;

  const root = document.querySelector('[data-exposure]');
  const form = root && root.querySelector('[data-exposure-form]');
  const results = root && root.querySelector('[data-exposure-results]');
  if (!form || !results) return;
  const input = form.querySelector('input');
  let index = null;
  const load = () => {
    if (!index) {
      index = fetch(root.dataset.exposure, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then((response) => {
        if (!response.ok) throw new Error('unavailable');
        return response.json();
      });
      index.catch(() => { index = null; });
    }
    return index;
  };
  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  };
  const link = (url, text) => {
    const node = el('a', '', text);
    if (/^https?:\/\//i.test(url)) node.href = url;
    return node;
  };
  const row = (badge, alert, url, title, detail) => {
    const node = el('li');
    const body = el('div');
    body.append(link(url, title), el('span', 'cd-meta', detail));
    node.append(el('span', 'cd-badge' + (alert ? ' cd-badge--alert' : ''), badge), body);
    return node;
  };
  const show = (data, found) => {
    const heading = el('p', 'exposure-summary');
    const list = el('ul', 'exposure-list');
    const entries = data.kev.length;
    const catalogue = entries ? `CISA KEV ${data.catalog || ''} (${entries.toLocaleString('en')} entries${data.stale ? ', not updated recently' : ''})` : '';
    if (!found.searchable) heading.textContent = 'Add a product or vendor name: a version alone is not enough.';
    else if (!entries) heading.textContent = 'The CISA KEV catalogue is unavailable right now, so this check cannot tell. Please try again later.';
    else if (found.total) heading.textContent = `${found.total.toLocaleString('en')} known exploited ${found.total === 1 ? 'vulnerability matches' : 'vulnerabilities match'} in ${catalogue}.`;
    else heading.textContent = `No match in ${catalogue}. That does not mean you are safe: the catalogue lists only flaws with confirmed exploitation.`;
    for (const item of found.kev) list.append(row('KEV', true, 'https://nvd.nist.gov/vuln/detail/' + item[3], `${item[0]} ${item[1]}: ${item[3]}`, `${item[2]} · added ${item[4]}${item[5] ? ' · used in ransomware attacks' : ''}`));
    for (const item of found.stories) list.append(row('Story', false, item[1], item[0], item[2]));
    for (const item of found.advisories) list.append(row('Advisory', false, item[1], item[0], item[2]));
    const parts = [heading];
    if (list.childElementCount) parts.push(list);
    if (found.total > found.kev.length) parts.push(el('p', 'exposure-note', `Showing the ${found.kev.length} most recent. Add a product name to narrow it down.`));
    if (found.total) parts.push(el('p', 'exposure-note', (found.version ? `The catalogue has no version numbers, so “${found.version}” was not compared. ` : '') + 'Compare your version with the vendor advisory linked from each CVE.'));
    results.replaceChildren(...parts);
  };
  form.hidden = false;
  input.addEventListener('focus', () => { load().catch(() => {}); }, { once: true });
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const query = input.value.trim();
    if (!query) { input.focus(); return; }
    results.setAttribute('aria-busy', 'true');
    try {
      const data = await load();
      show(data, search(data, query));
    } catch (_) {
      results.replaceChildren(el('p', 'exposure-summary', 'The data could not be loaded. Please try again.'));
    }
    results.removeAttribute('aria-busy');
  });
}());
