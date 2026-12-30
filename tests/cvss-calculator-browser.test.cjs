/*
 * CVSS Calculator in a browser, on the local stand (preview/local). Not part of the fast tests. The answers of the CVE
 * search are made here, so the test needs no internet.
 *   PLAYWRIGHT=<dir with playwright-core> CHROME=<chrome.exe> [BASE=http://127.0.0.1:8103] [SHOTS=<dir>] [ENGINE=firefox|webkit] node tests/cvss-calculator-browser.test.cjs
 */
'use strict';
const assert = require('assert/strict');
const path = require('path');
const pw = require(process.env.PLAYWRIGHT);
const BASE = process.env.BASE || 'http://127.0.0.1:8103', PAGE = BASE + '/tools/cvss-calculator/', SHOTS = process.env.SHOTS;
let passed = 0;
const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; console.log('PASS: ' + name); };
const check = (ok, name) => same(!!ok, true, name);
const LOG4SHELL = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H';
const ANSWER = {
  cve: 'CVE-2026-10001', status: 'found', from: 'official', checked: '2026-12-30', silent: ['NVD'], pages: [{ name: 'CVE Program', url: 'https://www.cve.org/CVERecord?id=CVE-2026-10001' }, { name: 'bad', url: 'javascript:alert(1)' }],
  assessments: [
    { version: '4.0', score: 9.3, severity: 'Critical', vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', source: 'Example Vendor <img src=x onerror=alert(1)>', role: 'cna' },
    { version: '3.1', score: 9.1, severity: 'Critical', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', source: 'NVD (NIST)', role: 'nvd' },
    { version: '3.0', score: 9.8, severity: 'Critical', vector: 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', source: 'CISA (ADP)', role: 'cisa' },
    { version: '2.0', score: 7.5, severity: 'High', vector: 'AV:N/AC:L/Au:N/C:P/I:P/A:P', source: 'NVD (NIST)', role: 'nvd' }
  ]
};

(async () => {
  const name = process.env.ENGINE || 'chromium';
  const browser = await pw[name].launch(process.env.CHROME && name === 'chromium' ? { executablePath: process.env.CHROME } : {});
  const problems = [], asked = [];
  const open = async (hash = '', options = {}) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, ...options });
    const page = await context.newPage();
    page.on('pageerror', e => problems.push(e.message));
    page.on('console', m => { if (m.type() === 'error') problems.push(m.text()); });
    page.on('dialog', d => { problems.push('dialog'); d.dismiss(); });
    page.on('request', r => { if (!r.url().startsWith(BASE) && !/^(data|blob):/.test(r.url())) problems.push('outside request ' + r.url()); });
    await page.route('**/wp-json/cyberdat/v1/cvss?*', async route => {
      asked.push(route.request().url());
      const cve = new URL(route.request().url()).searchParams.get('cve');
      const status = { 'CVE-2026-10002': 'no_score', 'CVE-2026-10003': 'no_record', 'CVE-2026-10004': 'unavailable', 'CVE-2026-10005': 'busy', 'CVE-2026-10006': 'rejected' }[cve];
      await route.fulfill({ status: status === 'busy' ? 429 : 200, contentType: 'application/json', body: JSON.stringify(status ? { cve, status, from: 'official', checked: null, silent: [], assessments: [], pages: ANSWER.pages } : ANSWER) });
    });
    const answer = await page.goto(PAGE + hash);
    await page.waitForSelector('[data-cvss][data-ready]');
    page.csp = answer.headers()['content-security-policy'] || '';
    return page;
  };
  const read = p => p.evaluate(() => ({ score: document.querySelector('[data-cv-number]').textContent, level: document.querySelector('[data-cv-severity]').textContent, name: document.querySelector('[data-cv-name]').textContent, vector: document.querySelector('[data-cv-vector]').value, hash: location.hash }));
  const pick = (p, metric, value) => p.locator(`[data-cv-form]:not([hidden]) [data-cv-metric="${metric}"] input[value="${value}"]`).check({ force: true });
  const shot = async (p, file, full = true) => { if (SHOTS) await p.screenshot({ path: path.join(SHOTS, file + '.png'), fullPage: full }); };

  const p = await open();
  check(/connect-src 'self'/.test(p.csp) && /default-src 'none'/.test(p.csp), 'the page may talk to its own site only');
  same(await read(p), { score: '0.0', level: 'None', name: 'CVSS 3.1 · Base score', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', hash: '' }, 'a new page starts at 0.0 and says so');
  for (const m of ['C', 'I', 'A']) await pick(p, m, 'H');
  same(await read(p), { score: '9.8', level: 'Critical', name: 'CVSS 3.1 · Base score', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', hash: '#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }, 'three clicks change the score at once and write the vector into the address');
  same(await p.locator('[data-cv-meaning]').textContent(), 'Critical, the highest level: the attack is easy to carry out and the damage is serious. The attacker can work over the network, needs no account, and no user has to do anything.', 'two ready sentences say what the score means');
  check((await p.locator('[data-cv-form="3.1"] [data-cv-metric="C"] [data-cv-now]').textContent()).startsWith('The attacker can read everything there'), 'the chosen value is explained');
  await shot(p, 'calculator-3.1-desktop');
  same(await p.locator('[data-cv-form="3.1"] details[data-cv-group][open]').count(), 0, 'optional groups are closed');
  await p.locator('[data-cv-form="3.1"] details[data-cv-group="temporal"] > summary').click();
  await pick(p, 'E', 'P');
  same((await read(p)).name + ' ' + (await read(p)).score + ' | ' + await p.locator('[data-cv-more]').textContent(), 'CVSS 3.1 · Temporal score 9.3 | Base score 9.8 (Critical) · Temporal score 9.3 (Critical)', 'a temporal value adds its own score');

  await p.locator('input[name="cd-cv-version"][value="4.0"]').check({ force: true });
  check((await read(p)).vector.startsWith('CVSS:4.0/') && await p.locator('[data-cv-form="3.1"]').isHidden(), 'the switch shows the form of 4.0');
  for (const m of ['VC', 'VI', 'VA']) await pick(p, m, 'H');
  same((await read(p)).score + ' ' + (await read(p)).name, '9.3 CVSS 4.0 · CVSS-B', 'version 4.0 has its own score and name');
  await shot(p, 'calculator-4.0-desktop');
  await p.locator('input[name="cd-cv-version"][value="3.1"]').check({ force: true });
  same((await read(p)).score, '9.3', 'the values of 3.1 are still there');

  await p.fill('[data-cv-paste]', 'CVSS:3.1/AV:N/AC:Z/PR:N/UI:N/S:U/C:H/I:H');
  await p.press('[data-cv-paste]', 'Enter');
  same(await p.locator('[data-cv-error] mark').allTextContents(), ['AC:Z'], 'the wrong part of a vector is marked');
  same(await p.locator('[data-cv-error] li').allTextContents(), ['“Z” is not a value of AC. It can be L or H.', 'The base metric A is missing. A vector needs all 8 base metrics.'], 'and each mistake is told');
  same((await read(p)).score, '9.3', 'a wrong vector changes nothing');
  await shot(p, 'wrong-vector-desktop', false);
  await p.fill('[data-cv-paste]', ' "' + LOG4SHELL + '" ');
  await p.press('[data-cv-paste]', 'Enter');
  same((await read(p)).score + ' ' + (await p.locator('[data-cv-error]').isHidden()), '10.0 true', 'a right vector is taken, quotes are ignored');

  await p.fill('[data-cv-cve]', 'https://evil.example/');
  await p.press('[data-cv-cve]', 'Enter');
  same([asked.length, (await p.locator('[data-cv-cve-status]').textContent()).slice(0, 27)], [0, 'This is not a CVE number. I'], 'an address is no CVE number and nothing is sent');
  await p.fill('[data-cv-cve]', ' cve-2026-10001 ');
  await p.press('[data-cv-cve]', 'Enter');
  await p.waitForSelector('.cd-cv-assessment');
  same(asked.map(u => new URL(u).search), ['?cve=CVE-2026-10001'], 'only the CVE number is sent');
  same(await p.locator('.cd-cv-assessment').evaluateAll(all => all.map(e => e.tagName + ' ' + e.querySelector('.cd-cv-given').textContent)), ['BUTTON 9.3 Critical', 'BUTTON 9.1 Critical', 'DIV 9.8 Critical', 'DIV 7.5 High'], 'all scores are shown; 3.0 and 2.0 are not offered to the calculator');
  check((await p.locator('.cd-cv-found').textContent()).includes('NVD did not answer') && await p.locator('.cd-cv-found img').count() === 0 && await p.locator('.cd-cv-found a').count() === 1, 'a silent source is named, names stay text, only https links');
  await shot(p, 'cve-search-desktop', false);
  await p.locator('.cd-cv-assessment').nth(1).click();
  same((await read(p)).score + ' ' + await p.locator('[data-cv-status]').textContent(), '9.8 Vector from NVD (NIST). The source published 9.1, this calculator gets 9.8.', 'a click takes the vector; a difference to the published score is told');
  for (const [cve, text] of [['CVE-2026-10002', 'No CVSS score has been published'], ['CVE-2026-10003', 'There is no public record'], ['CVE-2026-10004', 'The official records did not answer'], ['CVE-2026-10005', 'Too many searches'], ['CVE-2026-10006', 'CVE-2026-10006 has been withdrawn']]) {
    await p.fill('[data-cv-cve]', cve); await p.press('[data-cv-cve]', 'Enter');
    await p.waitForFunction(t => document.querySelector('[data-cv-cve-status]').textContent.startsWith(t), text);
    same(await p.locator('.cd-cv-assessment').count(), 0, cve + ': ' + text);
  }
  await p.locator('[data-cv-reset]').click();
  same([(await read(p)).score, (await read(p)).hash], ['0.0', ''], 'start again clears the vector and the address');

  const s = await open('#CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U');
  same([(await read(s)).score, (await read(s)).name, await s.locator('[data-cv-form="4.0"] details[data-cv-group][open]').count()], ['5.2', 'CVSS 4.0 · CVSS-BT', 1], 'a shared link opens with its vector, and the group it uses is open');
  const wrong = await open('#CVSS:4.0/AV:N');
  check(await wrong.locator('[data-cv-error]').isVisible(), 'a broken link says what is wrong');

  for (const [w, h, file] of [[390, 844, 'phone'], [320, 640, null], [768, 1024, null]]) {
    const m = await open('#' + LOG4SHELL, { viewport: { width: w, height: h }, hasTouch: true });
    same(await m.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, w + ' px wide: nothing sticks out');
    const small = await m.locator('[data-cv-form="3.1"] [data-cv-group="base"] .cd-cv-option span, .cd-cv .cd-la-button').evaluateAll(all => all.filter(e => e.offsetParent && e.getBoundingClientRect().height < 44).length);
    same(small, 0, w + ' px wide: every button is at least 44 px high');
    if (file) {
      await shot(m, 'calculator-3.1-' + file);
      await m.locator('[data-cv-form="3.1"] [data-cv-metric="S"]').scrollIntoViewIfNeeded();
      await m.evaluate(() => document.querySelector('[data-cv-form="3.1"] [data-cv-metric="C"]').scrollIntoView({ block: 'center' }));
      const box = await m.evaluate(() => { const s = document.querySelector('.cd-cv-number').getBoundingClientRect(), t = document.querySelector('.site-header').getBoundingClientRect(); return [Math.round(s.top - t.bottom), s.bottom < innerHeight / 2]; });
      check(box[0] >= 0 && box[0] < 40 && box[1], 'on a phone the score stays in sight below the header: ' + box);
      await shot(m, 'calculator-scrolled-' + file, false);
    }
  }
  // The scores elsewhere on the site: seed-cvss-post.php and the synthetic records of the stand.
  const links = await open();
  await links.goto(BASE + '/cvss-links/');
  same(await links.locator('a.cd-cvss-link').allTextContents(), ['CVSS score of 9.8'], 'in a post the score with a vector is a link, the one without stays text');
  await links.locator('a.cd-cvss-link').click();
  await links.waitForFunction(() => document.querySelector('[data-ready] [data-cv-score], [data-cv-score][data-ready]') && location.hash);
  same((await read(links)).score, '9.8', 'the link of a post opens the calculator with this score');
  await links.goto(BASE + '/');
  await links.locator('button.cd-figure[data-drill-value="critical"]').first().click();
  const inRecord = links.locator('[data-analytics-dialog] a[href*="/tools/cvss-calculator/#CVSS:"]').first();
  await inRecord.waitFor();
  same(await inRecord.textContent(), 'CVSS 3.1 · 9.8', 'in the records window the score is a link');
  await shot(links, 'records-window', false);
  const k = await open();
  await k.locator('[data-cv-form="3.1"] [data-cv-metric="AV"] input[value="N"]').focus();
  await k.keyboard.press('ArrowRight');
  check((await read(k)).vector.includes('AV:A'), 'arrow keys change a value');
  // The refused lookups answer with 429; the browser itself logs that line.
  same(problems.filter(x => !/429/.test(x)), [], 'no script error, no outside request, no dialog');
  await browser.close();
  console.log(name + ': ' + passed + ' checks passed');
})().catch(e => { console.error(e); process.exit(1); });
