/* The search of "Am I affected?": one parameterless download of the index, then a local search. The query is never sent or stored.
   exposure-start.js loads this file when somebody uses the block. */
(function () {
  'use strict';
  const FILLER = new Set(['the', 'a', 'an', 'and', 'or', 'for', 'of', 'on', 'in', 'my', 'is', 'version', 'versions', 'build', 'release', 'v']);
  const FIRST = 5;
  const MORE = 20;
  const fold = (text) => String(text).normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  const words = (text) => fold(text).match(/[a-z0-9]+(?:\.[0-9][a-z0-9]*)*/g) || [];

  /** {cve, terms, version}: versions are kept apart because nothing here compares them. */
  function parse(query) {
    const cve = /\bcve-\d{4}-\d{4,19}\b/i.exec(query);
    if (cve) return { cve: cve[0].toUpperCase(), terms: [], version: '' };
    const all = words(query).filter((word) => !FILLER.has(word));
    const numeric = (word) => /^v?\d/.test(word);
    const terms = all.filter((word) => !numeric(word));
    return { cve: '', terms, version: terms.length ? all.filter(numeric).join(' ') : '' };
  }
  const line = (text) => ' ' + words(text).join(' ') + ' ';
  /** Every term starts a word of the text; a term of one or two letters must be the whole word. */
  const matches = (text, terms) => terms.length > 0 && terms.every((term) => text.includes(' ' + term + (term.length > 2 ? '' : ' ')));

  /** The words of every record, made once for an index. */
  const prepared = new WeakMap();
  function prepare(index) {
    if (!prepared.has(index)) {
      const nvd = index.nvd || [];
      prepared.set(index, {
        nvd, byCve: new Map(nvd.map((row) => [row[0], row])), lines: new Map(nvd.map((row) => [row[0], line(row[1])])),
        kev: index.kev.map((row) => [row, line(row[0] + ' ' + row[1]), line(row[2])]), listed: new Set(index.kev.map((row) => row[3])),
        titles: new Map([...index.stories, ...index.advisories].map((row) => [row, line(row[0])])),
      });
    }
    return prepared.get(index);
  }
  /** Everything that matches. A CVE of the KEV catalogue stands in kev only, with the score NVD has for it. */
  function search(index, query) {
    const { cve, terms, version } = parse(query);
    const found = { cve, version, searchable: Boolean(cve || terms.length), kev: [], nvd: [], stories: [], advisories: [], rating: () => null };
    if (!found.searchable) return found;
    const all = prepare(index);
    found.kev = all.kev.filter(([row, name, title]) => (cve ? row[3] === cve : matches(name, terms) || matches(title, terms) || matches(all.lines.get(row[3]) || '', terms))).map(([row]) => row);
    found.kev.sort((a, b) => (a[4] < b[4] ? 1 : a[4] > b[4] ? -1 : a[3] < b[3] ? 1 : -1));
    found.nvd = all.nvd.filter((row) => !all.listed.has(row[0]) && (cve ? row[0] === cve : matches(all.lines.get(row[0]), terms))); // The index has the newest first.
    const byTitle = (row) => (cve ? row[0].toUpperCase().includes(cve) : matches(all.titles.get(row), terms));
    found.stories = index.stories.filter(byTitle);
    found.advisories = index.advisories.filter(byTitle);
    found.rating = (id) => (index.ratings || [])[(all.byCve.get(id) || [])[3]] || null;
    return found;
  }
  const number = (n) => n.toLocaleString('en');
  const count = (n, one, many) => `${number(n)} ${n === 1 ? one : many}`;
  /** One paragraph about the whole result. Nothing found is never called safe. */
  function summary(index, found) {
    const known = index.kev.length;
    const latest = (index.nvd || []).length;
    const catalogue = `CISA KEV ${index.catalog || ''} (${number(known)} entries${index.stale ? ', not updated recently' : ''})`;
    if (!found.searchable) return 'Add a product or vendor name: a version alone is not enough.';
    const parts = [];
    if (found.kev.length) parts.push(`${number(found.kev.length)} known exploited (CISA KEV)`);
    if (found.nvd.length) parts.push(count(found.nvd.length, found.kev.length ? 'other CVE' : 'CVE', found.kev.length ? 'other CVEs' : 'CVEs'));
    if (parts.length) {
      if (found.stories.length) parts.push(count(found.stories.length, 'article', 'articles'));
      if (found.advisories.length) parts.push(count(found.advisories.length, 'advisory', 'advisories'));
      return `${count(found.kev.length + found.nvd.length + found.stories.length + found.advisories.length, 'match', 'matches')}: ${parts.join(', ')}.`;
    }
    if (!known) return 'The CISA KEV catalogue is unavailable right now, so this check cannot tell. Please try again later.';
    if (!latest) return `No match in ${catalogue}. That does not mean you are safe: the catalogue lists only flaws with confirmed exploitation.`;
    if (found.cve) return `${found.cve} is not in our list of the latest ${number(latest)} CVEs. Look at the official record:`; // The links follow.
    return `No match in CISA KEV or in the latest ${number(latest)} CVEs. That does not mean you are safe: older CVEs are not in this list.`;
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = { parse, search, summary };
  if (typeof document === 'undefined') return;

  const root = document.querySelector('[data-exposure]');
  const input = root.querySelector('#exposure-query');
  const results = root.querySelector('[data-exposure-results]');
  const heading = root.querySelector('[data-exposure-summary]');
  const pages = JSON.parse(root.dataset.pages);
  const page = (entry, cve) => entry.url.replace('{cve}', cve);
  const DAY = 864e5;
  let index = null;
  const load = () => {
    if (!index) {
      index = fetch(root.dataset.exposure, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(async (response) => {
        if (!response.ok) throw new Error('unavailable');
        const data = await response.json();
        const built = Date.parse(response.headers.get('Last-Modified') || '');
        if (Date.now() - built > DAY) data.stale = true;
        return data;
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
  const row = (badge, alert, url, title, detail, meta) => {
    const node = el('li');
    const body = el('div');
    body.append(link(url, title));
    if (detail) body.append(el('p', 'exposure-text', detail));
    const facts = el('span', 'cd-meta');
    for (const fact of meta) {
      if (!fact) continue;
      const part = el('span');
      part.append(fact);
      facts.append(part);
    }
    body.append(facts);
    node.append(el('span', 'cd-badge' + (alert ? ' cd-badge--alert' : ''), badge), body);
    return node;
  };
  const score = (rating) => {
    if (!rating) return null;
    const text = `CVSS ${rating[1]} · ${rating[0]}`;
    if (!root.dataset.calculator || !rating[2]) return text;
    const node = link(root.dataset.calculator + '#' + rating[2], text);
    node.className = 'cd-cvss-link';
    node.title = 'Open this score in the CVSS Calculator';
    return node;
  };
  /** "Cisco Secure Firewall": the vendor only once. */
  const product = ([vendor, name]) => (fold(name).startsWith(fold(vendor)) ? name : `${vendor} ${name}`);
  const nvd = pages.find((entry) => entry.name === 'NVD');
  const articles = (stories) => stories.map((item) => () => row(item[3] ? 'Guide' : 'Story', false, item[1], item[0], '', [item[2]]));
  /** The first five rows and a button for twenty more; the keyboard goes on with the first new row. */
  const listed = (rows) => {
    const list = el('ul', 'exposure-list');
    const note = el('p', 'exposure-note');
    const button = el('button', 'cd-button cd-button--quiet', 'Show more');
    const foot = el('div', 'exposure-more');
    button.type = 'button';
    foot.append(button, note);
    const add = (n) => {
      const from = list.childElementCount;
      list.append(...rows.slice(from, from + n).map((make) => make()));
      note.textContent = `Showing ${number(list.childElementCount)} of ${number(rows.length)}`;
      button.hidden = list.childElementCount >= rows.length;
      return list.children[from];
    };
    button.addEventListener('click', () => add(MORE).querySelector('a').focus());
    add(FIRST);
    return rows.length > FIRST ? [list, foot] : [list];
  };
  const show = (data, found, query) => {
    // The page of search results lists the articles for the words of its address above. The server wants every word in the text, a version too;
    // when it found nothing, the stories with the product in the title stand there instead.
    const section = document.querySelector('[data-search-articles]');
    if (section && query === input.defaultValue.trim()) {
      const empty = section.querySelector('[data-no-articles]');
      if (empty && found.stories.length) empty.replaceWith(...listed(articles(found.stories)));
      found.stories = [];
    }
    const vulnerable = found.kev.length + found.nvd.length;
    heading.textContent = summary(data, found);
    if (heading.textContent.endsWith('record:')) heading.append(...pages.flatMap((entry, i) => [i ? ', ' : ' ', link(page(entry, found.cve), entry.name)]), '.');
    const rows = [
      ...found.kev.map((item) => () => row('KEV', true, page(nvd, item[3]), `${product(item)}: ${item[3]}`, item[2], [score(found.rating(item[3])), 'added ' + item[4], item[5] ? 'used in ransomware attacks' : ''])),
      ...found.nvd.map((item) => () => row('CVE', false, page(nvd, item[0]), item[0], item[1], [score(found.rating(item[0])) || 'No CVSS score', item[2]])),
      ...articles(found.stories),
      ...found.advisories.map((item) => () => row('Advisory', false, item[1], item[0], '', [item[2]])),
    ];
    const parts = [];
    if (rows.length && !vulnerable) parts.push(el('p', 'exposure-note', 'Articles and advisories with these words:'));
    if (rows.length) parts.push(...listed(rows));
    if (found.searchable && data.stale && data.kev.length && data.nvd) parts.push(el('p', 'exposure-note', 'Our copy of the data was not updated recently.'));
    if (vulnerable) {
      if (!data.kev.length) parts.push(el('p', 'exposure-note', 'The CISA KEV catalogue is unavailable right now, so this list cannot say which of them are exploited.'));
      parts.push(el('p', 'exposure-note', (found.version ? `We do not compare versions, so “${found.version}” was not checked. ` : '') + 'Compare your version with the vendor advisory linked from each CVE.'));
    }
    results.replaceChildren(...parts);
  };
  root.exposure = {
    load,
    async ask(query) {
      query = query.trim().slice(0, 200);
      results.setAttribute('aria-busy', 'true');
      try {
        const data = await load();
        show(data, search(data, query), query);
      } catch (_) {
        heading.textContent = 'The data could not be loaded. Please try again.';
        results.replaceChildren();
      }
      results.removeAttribute('aria-busy');
    },
  };
}());
