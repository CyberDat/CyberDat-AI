/*
 * The block "Am I affected?" in a real browser on a page made here: nothing is loaded before somebody uses it, what is typed stays in the page, the
 * order and the numbers of the result, Show more with the keyboard, every text, a failed download, and the page of search results.
 * PLAYWRIGHT_MODULE=<dir with playwright> node tests/site-search-browser.test.cjs
 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE);
const THEME = path.join(__dirname, '../wp-content/themes/cyberdat'), SITE = 'http://127.0.0.1:9/';
const read = f => fs.readFileSync(path.join(THEME, f), 'utf8');
let passed = 0; const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; };
const V31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const INDEX = {
  catalog: '2026.11.06', stale: false,
  kev: [['Quorvex', 'Server', 'Quorvex Server Injection Vulnerability', 'CVE-2026-10001', '2026-11-01', 1], ['Quorvex', 'Quorvex Client', 'Quorvex Client Vulnerability', 'CVE-2026-10002', '2026-11-05', 0]],
  stories: [['Quorvex servers under attack', SITE + 'story/', '2026-11-04', 0], ['Harden a Quorvex server', SITE + 'guides/harden/', '2026-11-03', 1]],
  advisories: [['Quorvex update', 'https://example.org/b', '2026-11-02'], ['Quorvex without a link', 'javascript:alert(1)', '2026-11-02']],
  ratings: [['9.8', '3.1', V31], ['5.0', '2.0', '']],
  nvd: [...Array.from({ length: 30 }, (_, i) => ['CVE-2026-' + (20099 - i), `Quorvex part ${i} <b>reads</b> beyond "a" buffer…`, '2026-10-' + (30 - i % 28), i % 3 - 1]), ['CVE-2026-10001', 'Injection in Quorvex', '2026-10-01', 0]],
};
const block = (query = '', level = 'h2') => `<section class="cd-panel home-exposure" id="am-i-affected" aria-labelledby="exposure-heading" data-exposure="${SITE}wp-json/cyberdat/v1/exposure" data-script="${SITE}assets/js/exposure.js?ver=1"
 data-pages='[{"name":"CVE Program","url":"https://www.cve.org/CVERecord?id={cve}"},{"name":"NVD","url":"https://nvd.nist.gov/vuln/detail/{cve}"}]' data-calculator="${SITE}tools/cvss-calculator/"><div><${level} id="exposure-heading">Am I affected?</${level}></div><div>
 <form class="exposure-form" data-exposure-form hidden><label for="exposure-query">Product, vendor or CVE</label><div class="exposure-field"><input id="exposure-query" type="text" maxlength="80" value="${query}"><button type="submit">Check</button></div></form>
 <p class="exposure-summary" data-exposure-summary role="status" aria-live="polite"></p><div class="exposure-results" data-exposure-results></div></div></section>`;
const results = (query, articles) => `<section data-search-articles><h2>Articles</h2>${articles}</section><section><h2>Vulnerabilities</h2>${block(query, 'h3')}</section>`;
const NONE = '<p class="exposure-none" data-no-articles>No articles about this yet.</p>';
const html = body => `<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1"><title>t</title><style>${['tokens', 'main', 'design', 'exposure'].map(f => read(`assets/css/${f}.css`)).join('\n')}</style><main>${body}</main><script src="${SITE}assets/js/exposure-start.js" defer></script>`;
// The block here is the one of the theme: each name the scripts ask for is in its template.
for (const name of ['data-exposure=', 'data-script=', 'data-pages=', 'data-calculator=', 'data-exposure-form', 'data-exposure-summary role="status"', 'data-exposure-results', 'id="exposure-query"']) same(read('template-parts/home/exposure.php').includes(name) && block().includes(name), true, name);
for (const f of ['exposure', 'exposure-start']) same(/innerHTML|insertAdjacent|\beval\b|XMLHttpRequest|sendBeacon|localStorage|sessionStorage|cookie|history\./.test(read(`assets/js/${f}.js`)), false, f + ': no markup from data, nothing stored');
same(read('assets/js/exposure-start.js').length < 2600, true, 'the script before use is small');
(async () => {
  const browser = await chromium.launch({ args: ['--disable-gpu'] });
  const open = async (body, { index = INDEX, answer = null, ...options } = {}) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ...options }), page = await context.newPage(), asked = [], state = { index, answer }; page.problems = [];
    page.on('pageerror', e => page.problems.push(e.message));
    await context.route('**/*', route => {
      const u = route.request().url(); asked.push(u + ' ' + (route.request().postData() || ''));
      if (u.startsWith(SITE + 'wp-json/')) return state.answer ? route.fulfill(state.answer) : route.fulfill({ contentType: 'application/json', headers: { 'Last-Modified': state.built || new Date().toUTCString() }, body: JSON.stringify(state.index) });
      const f = u.slice(SITE.length).split('?')[0]; if (f === '') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: html(body) });
      const file = path.join(THEME, f); return fs.existsSync(file) && fs.statSync(file).isFile() ? route.fulfill({ path: file }) : route.fulfill({ status: 404, body: '' });
    });
    await page.goto(SITE);
    const ask = async text => { await page.fill('#exposure-query', text); await page.press('#exposure-query', 'Enter'); return settled(); };
    const settled = async () => { await page.waitForFunction(() => { const s = document.querySelector('[data-exposure-summary]').textContent; return s && !s.startsWith('Loading') && !document.querySelector('[data-exposure-results]').hasAttribute('aria-busy'); }); return page.locator('[data-exposure-summary]').innerText(); };
    return { context, page, asked, state, ask, settled, rows: () => page.locator('#am-i-affected .exposure-list > li').evaluateAll(all => all.map(li => [li.querySelector('.cd-badge').textContent, li.querySelector('a').textContent])) };
  };
  const notes = page => page.locator('[data-exposure-results] > .exposure-note').allInnerTexts();

  { // Home and Threat Intelligence
    const { context, page, asked, ask, rows } = await open(block());
    await page.waitForTimeout(200);
    same(asked.filter(u => /exposure\.js|wp-json/.test(u)), [], 'nothing is loaded before somebody uses the block');
    await page.focus('#exposure-query'); await page.waitForFunction(() => document.querySelector('[data-exposure]').exposure);
    await page.waitForTimeout(100); same(asked.filter(u => u.includes('wp-json')).length, 1, 'the index comes with the focus');
    same(await ask('Quorvex 4.2'), '36 matches: 2 known exploited (CISA KEV), 30 other CVEs, 2 articles, 2 advisories.', 'the whole number, each kind');
    same((await rows()).map(r => r.join(' ')), ['KEV Quorvex Client: CVE-2026-10002', 'KEV Quorvex Server: CVE-2026-10001', 'CVE CVE-2026-20099', 'CVE CVE-2026-20098', 'CVE CVE-2026-20097'], 'five rows: KEV, then the newest CVEs');
    same(await notes(page), ['We do not compare versions, so “4.2” was not checked. Compare your version with the vendor advisory linked from each CVE.'], 'the version is openly not compared');
    const facts = await page.locator('.exposure-list li').evaluateAll(all => all.map(li => [li.querySelector('.cd-meta').textContent, li.querySelector('a').href, li.querySelector('.cd-cvss-link')?.href || '']));
    same(facts[1], ['CVSS 3.1 · 9.8added 2026-11-01used in ransomware attacks', 'https://nvd.nist.gov/vuln/detail/CVE-2026-10001', SITE + 'tools/cvss-calculator/#' + V31], 'a KEV row: score of NVD, its page, the calculator');
    same([facts[2][0], facts[3][0], facts[3][2] !== '', facts[4][0], facts[4][2]], ['No CVSS score2026-10-30', 'CVSS 3.1 · 9.82026-10-29', true, 'CVSS 2.0 · 5.02026-10-28', ''], 'no score, a score for the calculator, one it cannot open');
    same([await page.locator('.exposure-list b').count(), (await page.locator('.exposure-text').nth(2).innerText()).includes('<b>reads</b> beyond "a"')], [0, true], 'the text of a record stays text');
    const more = page.locator('.exposure-more button'); same(await page.locator('.exposure-more p').innerText(), 'Showing 5 of 36', 'how many are shown');
    await more.focus(); await page.keyboard.press('Enter');
    same([(await rows()).length, await page.locator('.exposure-more p').innerText(), await page.evaluate(() => [...document.querySelectorAll('.exposure-list li')].findIndex(li => li.contains(document.activeElement)))], [25, 'Showing 25 of 36', 5], 'twenty more, the keyboard goes on at the first of them');
    await more.click(); same([(await rows()).length, await more.isVisible()], [36, false], 'all of them, then no button');
    const all = await rows(); same([all.slice(32).map(r => r[0]), all.filter(r => r[1].includes('CVE-2026-10001')).length], [['Story', 'Guide', 'Advisory', 'Advisory'], 1], 'articles and advisories last; a CVE of both lists once');
    same(await page.locator('.exposure-list a[href^="javascript"]').count(), 0, 'no address but http');
    same([await ask('cve-2026-10001'), (await rows()).length], ['1 match: 1 known exploited (CISA KEV).', 1], 'a number of both lists');
    same([await ask('is CVE-2026-20098 bad?'), (await rows())[0][1]], ['1 match: 1 CVE.', 'CVE-2026-20098'], 'a number in a sentence');
    same(await ask('CVE-2019-0708'), 'CVE-2019-0708 is not in our list of the latest 31 CVEs. Look at the official record: CVE Program, NVD.', 'a number that is not there');
    same(await page.locator('[data-exposure-summary] a').evaluateAll(a => a.map(x => x.href)), ['https://www.cve.org/CVERecord?id=CVE-2019-0708', 'https://nvd.nist.gov/vuln/detail/CVE-2019-0708'], 'its official pages');
    same([await ask('Zzqx Frobnicator'), (await rows()).length], ['No match in CISA KEV or in the latest 31 CVEs. That does not mean you are safe: older CVEs are not in this list.', 0], 'nothing found');
    same([await ask('update'), await notes(page), (await rows())[0][0]], ['No match in CISA KEV or in the latest 31 CVEs. That does not mean you are safe: older CVEs are not in this list.', ['Articles and advisories with these words:'], 'Advisory'], 'only an advisory');
    same(await ask('1.0'), 'Add a product or vendor name: a version alone is not enough.', 'a version alone');
    same([await ask('   '), await page.evaluate(() => document.activeElement.id)], ['Type a product, a vendor or a CVE.', 'exposure-query'], 'an empty question');
    same([await ask('<img src=x onerror=alert(1)> "quorvex\' client'), await page.locator('#am-i-affected img').count()], ['No match in CISA KEV or in the latest 31 CVEs. That does not mean you are safe: older CVEs are not in this list.', 0], 'markup and quotes are words');
    same(asked.filter(u => u.includes('wp-json')), [SITE + 'wp-json/cyberdat/v1/exposure '], 'one download without parameters');
    same(asked.filter(u => /quorvex|frobnicator|0708|onerror|20098/i.test(decodeURIComponent(u))), [], 'no request carries what was typed');
    same([page.url(), await page.evaluate(() => localStorage.length + sessionStorage.length + document.cookie.length)], [SITE, 0], 'nothing in the address, nothing stored');
    same(page.problems, [], 'no script error'); await context.close();
  }
  { // The data
    const { context, page, ask, state, rows } = await open(block(), { answer: { status: 503, body: '' } });
    same(await ask('quorvex'), 'The data could not be loaded. Please try again.', 'a failed download'); state.answer = null;
    same((await ask('quorvex')).startsWith('36 matches'), true, 'the next try loads it'); same(page.problems, [], 'no script error'); await context.close();
    const old = await open(block()); old.state.built = new Date(Date.now() - 2 * 864e5).toUTCString(); await old.ask('quorvex'); same((await notes(old.page))[0], 'Our copy of the data was not updated recently.', 'a copy two days old says so'); await old.context.close();
    const none = await open(block(), { index: { ...INDEX, nvd: [], ratings: [] } });
    same(await none.ask('zzqx'), 'No match in CISA KEV 2026.11.06 (2 entries). That does not mean you are safe: the catalogue lists only flaws with confirmed exploitation.', 'without the Research tables: as before');
    same((await none.ask('CVE-2019-0708')).startsWith('No match in CISA KEV 2026.11.06'), true, 'a number too'); await none.context.close();
    const lost = await open(block(), { index: { ...INDEX, kev: [], catalog: null } });
    same((await lost.ask('zzqx')).includes('cannot tell'), true, 'without KEV there is no verdict'); same([(await lost.ask('injection')), (await notes(lost.page))[0]], ['1 match: 1 CVE.', 'The CISA KEV catalogue is unavailable right now, so this list cannot say which of them are exploited.'], 'and a list says what is missing'); await lost.context.close();
    void rows;
  }
  { // The page of search results
    const { context, page, asked, settled, ask, rows } = await open(results('Quorvex 4.2', NONE));
    same(await settled(), '34 matches: 2 known exploited (CISA KEV), 30 other CVEs, 2 advisories.', 'the words of the address are asked at once');
    same([await page.locator('[data-no-articles]').count(), await page.locator('[data-search-articles] .exposure-list a').allInnerTexts()], [0, ['Quorvex servers under attack', 'Harden a Quorvex server']], 'the server missed them for the version: the stories stand under Articles');
    same((await ask('servers')).startsWith('No match'), true, 'another question'); same([(await rows()).map(r => r[1]), await page.locator('[data-search-articles] .exposure-list li').count()], [['Quorvex servers under attack'], 2], 'its article is in the block, the section above keeps the first ones');
    same(asked.filter(u => u.includes('wp-json')).length, 1, 'one download'); await context.close();
    const found = await open(results('Quorvex', '<h3><a href="/story/">Quorvex servers under attack</a></h3>')); await found.settled();
    same([await found.page.locator('[data-search-articles] li').count(), (await found.rows()).some(r => r[0] === 'Story')], [0, false], 'articles of the server are not listed twice'); await found.context.close();
    const nothing = await open(results('Zzqx', NONE)); await nothing.settled(); same(await nothing.page.locator('[data-no-articles]').innerText(), 'No articles about this yet.', 'no article'); await nothing.context.close();
    const empty = await open(results('', '')); await empty.page.waitForTimeout(200); same([empty.asked.filter(u => /exposure\.js|wp-json/.test(u)), await empty.page.evaluate(() => document.activeElement.tagName)], [[], 'BODY'], 'an empty search loads nothing and takes no focus'); await empty.context.close();
  }
  { // Without JavaScript, and on a phone
    const off = await open(block(), { javaScriptEnabled: false }); same(await off.page.locator('form').isVisible(), false, 'without JavaScript there is no form that does nothing'); await off.context.close();
    const phone = await open(block(), { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }); await phone.ask('quorvex');
    same(await phone.page.evaluate(() => [document.documentElement.scrollWidth <= innerWidth, [...document.querySelectorAll('.exposure-more button, .exposure-field button')].every(b => b.offsetHeight >= 44)]), [true, true], 'a phone: nothing too wide, buttons for a finger'); await phone.context.close();
  }
  await browser.close(); console.log(`PASS: ${passed} checks of the search block in a browser`);
})().catch(e => { console.error(e); process.exit(1); });
