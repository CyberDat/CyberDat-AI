/*
 * Browser acceptance of the redesign on the local stand (preview/local, 127.0.0.1:8096). Not part of the fast tests.
 *   PLAYWRIGHT=<dir with playwright-core> AXE=<axe.min.js> CHROME=<chrome.exe> node tests/theme-design-browser.test.cjs
 * State changes ("empty", "stale") go through `docker compose run cli wp option update cd_local_state ...`: pass the
 * state the stand is in as STATE (default full).
 */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const { chromium } = require(process.env.PLAYWRIGHT);
const BASE = 'http://127.0.0.1:8096';
const STATE = process.env.STATE || 'full';
let passed = 0;
const check = (ok, name) => { assert.ok(ok, name); passed++; console.log('PASS: ' + name); };

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const open = async (url, options = {}) => {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, ...options });
    const page = await context.newPage();
    page.problems = [];
    page.on('pageerror', e => page.problems.push(e.message));
    await page.goto(BASE + url);
    return page;
  };
  const story = await (await open('/news/')).locator('.cd-card__title a').first().getAttribute('href').then(h => h.replace(BASE, ''));
  const pages = ['/', '/tools/', story, '/news/', '/?s=test', '/no-such-page/', '/tools/log-anonymizer/', '/threat-intelligence/', '/topics/', '/topics/ai-security/', '/news/page/2/'];
  const c2 = (await (await open('/')).request.get(BASE + '/c2-story/')).status() === 200; // needs preview/local/fetch-c2.sh
  if (c2) pages.splice(3, 0, '/c2-story/', '/c2-group/');

  if (STATE !== 'empty') {
    // The query never leaves the browser.
    let page = await open('/');
    const requests = [];
    page.on('request', r => requests.push(r.url() + ' ' + (r.postData() || '')));
    const ask = async text => { await page.fill('#exposure-query', text); await page.press('#exposure-query', 'Enter'); await page.waitForFunction(() => { const r = document.querySelector('[data-exposure-results]'); return r.childElementCount && !r.hasAttribute('aria-busy'); }); await page.waitForTimeout(50); return page.locator('[data-exposure-results]').innerText(); };
    let text = await ask('Exchange Server 2019');
    check(/known exploited vulnerabilities match in CISA KEV 2026\.11\.06 \(1,769 entries/.test(text) && /Microsoft Exchange Server: CVE-/.test(text), 'a product finds its KEV entries');
    check(text.includes('“2019” was not compared'), 'a version is openly reported as not compared');
    check((await page.locator('.exposure-list .cd-badge--alert').count()) === 5 && text.includes('Showing the 5 most recent'), 'long results are cut and say so');
    text = await ask('cve-2026-19868');
    check(/1 known exploited vulnerability matches/.test(text) && text.includes('SonicWall'), 'a CVE id finds its entry');
    text = await ask('Zzqx Frobnicator');
    check(text.includes('No match') && text.includes('does not mean you are safe'), 'no match is not reported as safe');
    text = await ask('11.4.9');
    check(text.includes('a version alone is not enough'), 'a version alone asks for a product');
    text = await ask('<img src=x onerror=alert(1)> exchange');
    check(!(await page.locator('[data-exposure-results] img').count()), 'typed markup stays text');
    const index = requests.filter(r => r.includes('/cyberdat/v1/exposure'));
    check(index.length === 1 && !/exposure[^ ]*\?/.test(index[0]), 'one index download without parameters');
    check(!requests.some(r => /exchange|frobnicator|19868|11\.4\.9/i.test(decodeURIComponent(r))), 'no request carries what was typed');
    check(page.url() === BASE + '/' && !/exchange|frobnicator|19868|11\.4\.9/i.test(await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]) + document.cookie)), 'nothing typed is put in the address or stored');
    if (STATE === 'stale') { text = await ask('exchange'); check(text.includes('not updated recently'), 'an old catalogue copy is named as such'); }
    check(!page.problems.length, 'home without script errors');
    check(await page.locator('.cd-signal.is-exploited').count() === 2 && await page.locator('.cd-bars i').count() === 14, 'signals and fourteen days from the projection');
  } else {
    const page = await open('/');
    const text = await page.locator('main').innerText();
    check(text.includes('No daily data right now') && text.includes('Verified Research Agent data is unavailable') && text.includes('data is unavailable at the moment'), 'missing data is named in every block');
    check(await page.locator('.cd-bars').count() === 0 && await page.locator('.tp-number').count() === 0, 'no invented chart or number');
    await page.fill('#exposure-query', 'exchange'); await page.press('#exposure-query', 'Enter');
    await page.waitForSelector('.exposure-summary');
    check((await page.locator('.exposure-summary').innerText()).includes('cannot tell'), 'without a catalogue the check gives no verdict');
    check(await page.locator('.cd-badge--alert').count() === 0, 'no exploited badge without the catalogue');
    await browser.close(); console.log(passed + ' checks (empty)'); return;
  }

  // Hub: filters work and keep every link.
  let page = await open('/tools/');
  check(await page.locator('.tools-card-link').count() === 11, 'eleven tool links in the hub');
  // Previews: one window per tool, all of one height, nothing cut off, played once, replayed on hover only.
  const hub = await open('/tools/');
  check(await hub.locator('.tool-term').count() === 11 && await hub.locator('.tools-card-visual img').count() === 0, 'eleven previews, no old drawing left');
  check(await hub.locator('.tool-term + .tool-art[aria-hidden="true"]').count() === 11 && await hub.locator('.tool-art').count() === 11, 'one inline drawing beside every window');
  const state = card => card.evaluate(c => ({ cls: c.className, out: getComputedStyle(c.querySelector('.tool-term__out')).opacity, running: c.getAnimations({ subtree: true }).filter(a => a.playState !== 'finished').length }));
  const last = hub.locator('.tools-roadmap-card').last();
  let s = await state(last);
  check(s.cls.includes('is-waiting') && s.out === '0', 'a card out of sight waits');
  await last.scrollIntoViewIfNeeded(); await hub.waitForTimeout(300);
  s = await state(last);
  check(s.cls.includes('is-seen') && s.running > 0, 'it plays when it comes into view');
  await hub.waitForTimeout(2200);
  s = await state(last);
  check(s.out === '1' && s.running === 0, 'it ends with the finished result and does not repeat');
  await last.hover(); await hub.waitForTimeout(250);
  s = await state(last);
  check(s.running > 0 && s.out === '0', 'hover plays it again');
  await hub.waitForTimeout(2000); await hub.mouse.move(0, 0); await hub.waitForTimeout(250);
  s = await state(last);
  check(s.running === 0 && s.out === '1', 'leaving the card starts nothing');
  for (const options of [{ reducedMotion: 'reduce' }, { javaScriptEnabled: false }]) {
    const p = await open('/tools/', options);
    assert.ok(await p.locator('.tool-term__out').evaluateAll(all => all.length === 11 && all.every(x => getComputedStyle(x).opacity === '1' && x.getAnimations().length === 0)));
    await p.context().close();
  }
  check(true, 'reduced motion and no JavaScript show the finished results');
  for (const width of [320, 360, 390, 640, 768, 1024, 1280, 1440]) {
    const p = await open('/tools/', { viewport: { width, height: 900 }, reducedMotion: 'reduce' });
    const sizes = await p.locator('.tool-term').evaluateAll(all => all.map(x => [Math.round(x.getBoundingClientRect().height), x.scrollHeight <= x.clientHeight, x.parentElement.parentElement.dataset.toolSlug]));
    assert.equal(new Set(sizes.map(x => x[0])).size, 1, width + ': ' + JSON.stringify(sizes));
    assert.deepEqual(sizes.filter(x => !x[1]).map(x => x[2]), [], 'text cut off at ' + width);
    await p.context().close();
  }
  check(true, 'all windows have one height and hold their text from 320 to 1440 px');
  for (const [url, width] of [['/tools/', 320], ['/tools/', 390], ['/tools/', 768], ['/tools/', 1024], ['/tools/', 1280], ['/', 320], ['/', 390], ['/', 1280]]) {
    const p = await open(url, { viewport: { width, height: 900 }, reducedMotion: 'reduce' });
    const bad = await p.locator('.tool-art').evaluateAll(all => all.filter(x => { const a = x.getBoundingClientRect(), c = x.closest('article').getBoundingClientRect(), t = x.previousElementSibling.getBoundingClientRect(); return a.width < 48 || a.height < 48 || a.left < c.left || a.right > c.right || (t.width > 0 && a.left < t.right && a.bottom > t.top); }).length);
    assert.equal(bad, 0, url + ' at ' + width);
    await p.context().close();
  }
  check(true, 'the drawing is visible and clear of the window on the hub and the home page from 320 px');
  // The end of the animation is the plain drawing: the same look as with reduced motion.
  const look = p => p.locator('.tool-art [class]').evaluateAll(all => all.map(x => { const s = getComputedStyle(x); return s.opacity === '0' ? 'hidden' : +(+s.opacity).toFixed(3) + ' ' + (s.transform === 'matrix(1, 0, 0, 1, 0, 0)' ? 'none' : s.transform); }).join('|'));
  const still = await open('/tools/', { reducedMotion: 'reduce' }), played = await open('/tools/', { viewport: { width: 1280, height: 4000 } });
  await played.waitForTimeout(2800);
  assert.equal(await look(played), await look(still));
  check(true, 'every drawing ends as the finished one');

  await page.click('[data-tools-filter="ai-security"]');
  check(await page.locator('.tools-roadmap-card:visible').count() === 6 && (await page.locator('[data-tools-count]').innerText()).startsWith('6 / 11'), 'category filter');
  for (const href of await page.locator('.tools-card-link').evaluateAll(a => a.map(x => x.href))) { const r = await page.request.get(href); assert.equal(r.status(), 200, href); }
  check(true, 'every tool page answers 200');

  // Articles: an ordinary post has the frame of the approved C2 article; a C2 article comes from the plugin's renderer.
  const frame = p => p.evaluate(() => { const r = q => { const b = document.querySelector(q)?.getBoundingClientRect(); return b && [b.left, b.width].map(Math.round).join(); }; const h = getComputedStyle(document.querySelector('h1')), t = getComputedStyle(document.querySelector('.cdca-article-main p, .cdca-story-paragraph')); return { article: r('.cdca-article'), hero: r('.cdca-article-hero'), image: r('.cdca-article-hero img'), main: r('.cdca-article-main'), side: r('.cdca-article-sidebar'), h1: [h.fontSize, h.lineHeight, h.fontWeight, h.letterSpacing].join(), text: [t.fontSize, t.lineHeight, t.color].join(), page: getComputedStyle(document.body).backgroundColor }; });
  page = await open(story);
  check(await page.locator('.cd-contents a').count() > 1 && await page.locator('.cd-contents a').evaluateAll(a => a.every(x => document.getElementById(decodeURIComponent(x.hash.slice(1)))?.tagName === 'H2')), 'the contents lead to the headings of the article');
  check(await page.locator('.cdca-article-sidebar .cd-list li').count() === 5 && await page.locator('.cdca-article-facts').count() === 0, 'latest stories instead of facts');
  if (c2) {
    for (const width of [390, 768, 1024, 1280, 1920]) {
      const viewport = { width, height: 900 }, a = await open(story, { viewport }), b = await open('/c2-story/', { viewport });
      for (const p of [a, b]) await p.evaluate(() => document.fonts.ready);
      assert.deepEqual(await frame(a), await frame(b), 'frame at ' + width);
      await a.context().close(); await b.context().close();
    }
    check(true, 'ordinary post and C2 article: same cover, columns, fonts and text from 390 to 1920 px');
    page = await open('/c2-story/');
    const facts = (await page.locator('.cdca-article-facts dt').allTextContents()).join();
    check(facts === 'CVE,Status,Product,Impact,Fixed in,Weakness' && await page.locator('.cdca-article-hero.has-image img').evaluate(i => i.complete && i.naturalWidth > 0), 'C2 article with cover and facts: ' + facts);
    page = await open('/c2-group/');
    check(await page.evaluate(() => document.body.classList.contains('c2-article-v3')) && (await page.locator('.cdca-article-facts dd').first().textContent()).split(' · ').length === 2, 'a group story (document/6) has the same page and names both CVEs');
  }

  // Sections: five stories as in The Briefing, then the stream; later pages only the stream; every row is full.
  const section = p => p.evaluate(() => { const full = g => { const gap = parseFloat(getComputedStyle(g).columnGap) || 0, G = g.getBoundingClientRect(); return Math.abs([...g.children].reduce((n, x) => { const r = x.getBoundingClientRect(); return n + (r.width + gap) * (r.height + gap); }, 0) / ((G.width + gap) * (G.height + gap)) - 1) < .01; }; return { lead: document.querySelectorAll('.cd-bento > *').length, feed: document.querySelectorAll('.cd-feed > *').length, full: [...document.querySelectorAll('.cd-bento, .cd-feed')].every(full) }; });
  for (const width of [390, 768, 1280]) {
    const viewport = { width, height: 900 };
    assert.deepEqual(await section(await open('/news/', { viewport })), { lead: 5, feed: 5, full: true }, 'news at ' + width);
    const second = await section(await open('/news/page/2/', { viewport }));
    assert.ok(second.lead === 0 && second.feed > 0 && second.full, 'second page at ' + width);
    assert.deepEqual(await section(await open('/topics/', { viewport })), { lead: 5, feed: 9, full: true }, 'topics at ' + width);
  }
  page = await open('/news/');
  const ids = p => p.locator('[data-post-id]').evaluateAll(a => a.map(x => x.dataset.postId));
  const both = [...await ids(page), ...await ids(await open('/news/page/2/'))];
  check(new Set(both).size === both.length && (await page.locator('h1').textContent()).trim() === 'News', 'sections: lead and stream, second page only the stream, no story twice');
  check(!(await page.locator('.cd-card__excerpt').allTextContents()).some(t => /not reviewed|CISA KEVCyber/.test(t)), 'teasers show the text of a story, not its labels');

  // Headings: one colour, letters at their natural distance, not heavier than 600; a link in the text looks different.
  for (const url of ['/', '/news/', '/tools/', '/threat-intelligence/', '/ai-news/']) {
    page = await open(url);
    const wrong = await page.locator('main :is(h1, h2):not(.ai-label)').evaluateAll(all => all.map(h => { const s = getComputedStyle(h.querySelector('a') || h); return [h.textContent.trim().slice(0, 40), s.color, s.letterSpacing, +s.fontWeight]; }).filter(([, color, gap, weight]) => color !== 'rgb(169, 230, 234)' || gap !== 'normal' || weight > 600));
    assert.deepEqual(wrong, [], 'headings of ' + url);
  }
  page = await open('/');
  check(await page.locator('.cd-section-head a').first().evaluate(a => { const s = getComputedStyle(a); return s.color !== 'rgb(169, 230, 234)' && s.textDecorationLine === 'underline'; }), 'headings in one colour, links differ from them');

  // Threat signals: the product, then the danger; what CISA lists is on top; no bare CVE number.
  const signals = await page.locator('.cd-signal').evaluateAll(all => all.map(x => ({ exploited: x.classList.contains('is-exploited'), title: x.querySelector('a').textContent, danger: x.querySelector('.cd-signal__danger')?.textContent || '' })));
  if (STATE !== 'empty') check(signals[0].exploited && signals.findLastIndex(x => x.exploited) < signals.findIndex(x => !x.exploited) && signals.filter(x => x.exploited).every(x => x.danger) && !signals.some(x => /CVE-\d/.test(x.title)) && !/CVE-\d/.test(await page.locator('.tp-signal a').first().textContent()), 'signals: CISA first, product and danger, no CVE without a product');

  // Font, current section, legal links.
  page = await open('/');
  await page.evaluate(() => document.fonts.ready);
  check(await page.evaluate(() => document.fonts.check('16px Inter') && [...document.fonts].some(f => f.family.replace(/"/g, '') === 'Inter' && f.status === 'loaded')), 'Inter is loaded');
  check(await page.evaluate(base => performance.getEntriesByType('resource').filter(r => /font|woff/.test(r.name)).every(r => r.name.startsWith(base)), BASE), 'the font comes from the site itself');
  const current = async url => (await open(url)).locator('.primary-menu [aria-current]').evaluateAll(a => a.map(x => x.textContent.trim() + ' ' + x.getAttribute('aria-current')));
  for (const [url, expected] of [['/', 'Home page'], ['/news/', 'News page'], [story, 'News true'], ['/tools/', 'Tools page'], ['/tools/log-anonymizer/', 'Tools true'], ['/threat-intelligence/', 'Threat Intelligence page']]) assert.deepEqual(await current(url), [expected], url);
  assert.deepEqual(await current('/topics/ai-security/'), [], 'Topics is not in the menu');
  assert.deepEqual(await current('/?s=test'), []);
  check(true, 'the menu marks the page or its section, and nothing on a search');
  const legal = await page.locator('.footer-legal a').evaluateAll(a => a.map(x => [x.textContent, x.href]));
  for (const [, href] of legal) assert.equal((await page.request.get(href)).status(), 200, href);
  check(legal.map(l => l[0]).join() === (process.env.LEGAL || 'Impressum,Privacy,Editorial policy,AI disclosure'), 'footer links only to pages that exist');
  const phone = await open('/', { viewport: { width: 390, height: 844 }, isMobile: true });
  const height = await phone.evaluate(() => document.documentElement.scrollHeight);
  check(height <= 4800 && await phone.locator('.cd-signal:visible').count() === 4 && await phone.locator('.cd-signal.is-exploited:visible').count() === 1, 'the phone page is short (' + height + ' px) and keeps four signals, a KEV one among them');

  // No JavaScript: everything readable.
  page = await open('/', { javaScriptEnabled: false, viewport: { width: 390, height: 844 } });
  check(await page.locator('.primary-menu a').first().isVisible() && await page.locator('.cd-bento .cd-card').count() === 5, 'without JavaScript the menu and the stories are there');
  check(!(await page.locator('[data-exposure-form]').isVisible()) && await page.locator('noscript').count() > 0, 'without JavaScript the check does not pretend to work');

  // Mobile menu.
  page = await open('/', { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });
  check(!(await page.locator('.primary-menu').isVisible()), 'mobile menu starts closed');
  await page.click('[data-menu-toggle]');
  check(await page.locator('.primary-menu').isVisible() && await page.getAttribute('[data-menu-toggle]', 'aria-expanded') === 'true', 'mobile menu opens');
  await page.keyboard.press('Escape');
  check(!(await page.locator('.primary-menu').isVisible()), 'Escape closes it');

  // Reduced motion.
  page = await open('/', { reducedMotion: 'reduce' });
  check(await page.evaluate(() => document.getAnimations().length) === 0, 'no animation with reduced motion');
  page = await open('/');
  check(await page.evaluate(() => document.getAnimations().every(a => a.effect.getTiming().iterations < Infinity)), 'no endless animation');

  // Widths and accessibility.
  for (const width of [320, 360, 640, 768, 960, 1024, 1100, 1280, 1920]) {
    for (const url of pages) {
      const p = await open(url, { viewport: { width, height: 800 } });
      assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), url + ' overflows at ' + width);
      const header = await p.locator('.site-header').boundingBox();
      assert.ok(header.height <= 84, url + ' header ' + header.height + ' at ' + width);
      await p.context().close();
    }
  }
  check(true, 'no horizontal scrolling and a one-line header from 320 to 1920 px on ' + pages.length + ' pages');
  if (process.env.AXE) {
    for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) for (const url of pages) {
      const p = await open(url, { viewport, reducedMotion: 'reduce', bypassCSP: true });
      await p.addScriptTag({ content: fs.readFileSync(process.env.AXE, 'utf8') });
      const found = await p.evaluate(() => axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] }).then(r => r.violations.map(v => v.id + ': ' + v.nodes.slice(0, 3).map(n => n.target.join(' ')).join(', '))));
      assert.deepEqual(found, [], url + ' at ' + viewport.width);
      await p.context().close();
    }
    check(true, 'axe WCAG 2.2 AA without findings on ' + pages.length + ' pages, desktop and mobile');
  }

  // Slow phone: 4x slower CPU, 1.6 Mbit/s, 150 ms.
  for (const url of ['/', '/tools/', story]) {
    const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
    const p = await context.newPage();
    const cdp = await context.newCDPSession(p);
    await cdp.send('Network.enable');
    await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 150, downloadThroughput: 1.6e6 / 8, uploadThroughput: 750e3 / 8 });
    await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 });
    await p.addInitScript(() => {
      window.v = { lcp: 0, cls: 0, inp: 0 };
      new PerformanceObserver(l => { for (const e of l.getEntries()) window.v.lcp = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true });
      new PerformanceObserver(l => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.v.cls += e.value; }).observe({ type: 'layout-shift', buffered: true });
      new PerformanceObserver(l => { for (const e of l.getEntries()) if (e.interactionId) window.v.inp = Math.max(window.v.inp, e.duration); }).observe({ type: 'event', durationThreshold: 16, buffered: true });
    });
    await p.goto(BASE + url, { waitUntil: 'load' });
    await p.waitForTimeout(1500);
    const lcp = await p.evaluate(() => window.v.lcp);
    await p.tap('[data-menu-toggle]'); await p.waitForTimeout(200); await p.tap('[data-menu-toggle]');
    if (url === '/') { await p.tap('#exposure-query'); await p.waitForTimeout(3000); await p.fill('#exposure-query', 'microsoft windows'); await p.tap('.exposure-field button'); await p.waitForSelector('.exposure-list'); await p.tap('[data-pulse-period="30"]'); }
    if (url === '/tools/') await p.tap('[data-tools-filter="ai-security"]');
    await p.waitForTimeout(500);
    const v = await p.evaluate(() => window.v);
    console.log(`slow phone ${url.slice(0, 30)}: LCP ${Math.round(lcp)} ms, INP ${Math.round(v.inp)} ms, CLS ${v.cls.toFixed(3)}`);
    check(lcp > 0 && lcp <= 2500 && v.inp <= 200 && v.cls <= 0.1, 'LCP, INP and CLS within the targets: ' + url.slice(0, 30));
    await context.close();
  }
  await browser.close();
  console.log(passed + ' checks (' + STATE + ')');
})().catch(e => { console.error('FAIL: ' + e.message); process.exit(1); });
