/*
 * Browser acceptance of AI News on the local stand (preview/local). Not part of the fast tests.
 *   PLAYWRIGHT=<dir with playwright-core> AXE=<axe.min.js> CHROME=<chrome.exe> BASE=http://127.0.0.1:8096 STATE=real|full|empty node tests/ai-news-browser.test.cjs
 * real: the five prototype stories (seed-ai-news.php); full, empty: ai-news-states.php full, ai-news-states.php empty.
 */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const { chromium } = require(process.env.PLAYWRIGHT);
const BASE = process.env.BASE || 'http://127.0.0.1:8096';
const STATE = process.env.STATE || 'real', FULL = STATE === 'full';
let passed = 0;
const check = (ok, name) => { assert.ok(ok, name); passed++; console.log('PASS: ' + name); };
const hop = async url => { const r = await fetch(BASE + url, { redirect: 'manual' }); return r.status + ' ' + (r.headers.get('location') || '').replace(BASE, ''); };

(async () => {
  // Addresses.
  assert.equal(await hop('/ai-news/'), '301 /news/ai/');
  if (STATE === 'empty') {
    check(await hop('/news/ai/') === '302 /news/' && await hop('/news/ai/page/2/') === '302 /news/', 'without stories /news/ai/ leads to /news/, for now only');
    const news = await (await fetch(BASE + '/news/')).text();
    check(!/href="[^"]*\/(?:news\/ai|ai-news)\//.test(news), 'and News shows neither the tab nor the door AI');
    return console.log(passed + ' checks (empty)');
  }
  const story = FULL ? '/news/ai/test-story-2/' : '/news/ai/amazon-ergo/', slug = story.split('/')[3];
  for (const [from, to] of [['/ai-news', '301 /news/ai/'], ['/ai-news/page/2/', '301 /news/ai/'], ['/ai-news/topic/models/', '301 /news/ai/'], ['/ai-news/' + slug + '/', '301 ' + story], ['/ai-news/feed/', '301 /news/ai/feed/'], ['/news/ai/feed/', '200 '], ['/news/ai/no-such-story/', '404 '], [story + 'embed/', '200 ']]) assert.equal(await hop(from), to, from);
  check(true, 'the former addresses lead to the new ones for good, an unknown story is 404');

  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const open = async (url, options = {}) => {
    const page = await (await browser.newContext({ viewport: { width: 1280, height: 900 }, ...options })).newPage();
    page.problems = []; page.foreign = [];
    page.on('pageerror', e => page.problems.push(e.message));
    page.on('request', r => { if (!r.url().startsWith(BASE + '/') && !/^(data|blob):/.test(r.url())) page.foreign.push(r.url()); });
    page.status = (await page.goto(BASE + url)).status();
    return page;
  };
  const count = (p, q) => p.locator(q).count();
  const text = async (p, q) => (await p.locator(q).first().textContent()).replace(/\s+/g, ' ').trim();
  const clean = p => p.status === 200 && p.problems.length === 0 && p.foreign.length === 0;
  const YELLOW = 'rgb(255, 210, 74)', WHITE = 'rgb(247, 249, 252)';
  const colour = (p, q) => p.locator(q).first().evaluate(e => getComputedStyle(e).color);

  // The tab AI is a topic of News like the others.
  let page = await open('/news/ai/');
  check(clean(page) && await text(page, 'h1') === 'AI News' && await count(page, '.nl-slide') === (FULL ? 4 : 2) && await count(page, '.nl-beat') === (FULL ? 4 : 2) && await text(page, '.nl-tabs [aria-current="page"]') === 'AI', 'the tab AI has the page of the other topics');
  check(await page.locator('main :is(.nl-slide, .nl-card) a').evaluateAll(a => a.length > 4 && a.every(x => /^\/news\/ai\/[^/]+\/$/.test(x.pathname))) && await count(page, 'link[rel=canonical][href$="/news/ai/"]') === 1, 'its stories stand below /news/ai/, one canonical address');
  let seen = [];
  for (let n = 1; ; n++) { const p = n === 1 ? page : await open('/news/ai/page/' + n + '/'); seen = seen.concat(await p.locator('.nl-slide, .nl-card a').evaluateAll(a => a.map(x => (x.matches('a') ? x : x.querySelector('h2 a')).pathname))); if (!await p.locator('.nl-more a', { hasText: 'Older' }).count()) break; }
  check(new Set(seen).size === seen.length && seen.length === (FULL ? 20 : 5), 'every story once over all pages: ' + seen.length);
  const news = await open('/news/');
  check(await count(news, '.nl-tabs a[href$="/news/ai/"]') === 1 && await count(news, '.nl-door.is-ai a[href$="/news/ai/"]') === 1, 'News has the tab and the door AI');
  const cyber = await open('/news/cybersecurity/');
  check(!(await cyber.locator('main :is(.nl-slide, .nl-card) a').evaluateAll(a => a.some(x => x.pathname.startsWith('/news/ai/')))), 'Cybersecurity stays without AI News');

  // White headlines, the product yellow only in the large ones.
  for (const p of [page, news, cyber]) {
    assert.deepEqual([...new Set(await p.locator('.nl-head h1, .nl-slide h2 a, .nl-h2, .nl-card h3 a, .nl-wire h2').evaluateAll(a => a.map(e => getComputedStyle(e).color)))], [WHITE]);
    assert.equal(await count(p, '.cd-product:not(.nl-slide h2 *)'), 0);
  }
  check(FULL || await colour(page, '.nl-slide h2 .cd-product') === YELLOW, 'white headlines, the product yellow only in the big story');

  // A story.
  page = await open(story);
  check(clean(page), 'the story opens without errors or foreign requests');
  const menu = await page.locator('.primary-menu a').evaluateAll(a => a.map(x => x.textContent.trim() + (x.getAttribute('aria-current') || '')));
  check(menu.includes('Newstrue') && !menu.some(x => x.startsWith('AI News')), 'the menu marks News');
  check(await colour(page, 'h1') === WHITE && (FULL || (await text(page, 'h1 .cd-product') === 'Ergo' && await colour(page, 'h1 .cd-product') === YELLOW)) && await count(page, '.ai-article :is(h2, p, dd) .cd-product') === 0, 'the product is yellow in the headline and nowhere else');
  const heads = await page.locator('.ai-article h2').allTextContents();
  check(heads.slice(0, heads.indexOf('Why it matters') + 1).join() === 'In 30 seconds,' + (FULL ? 'Synthetic term,' : await count(page, '.ai-term') ? await text(page, '.ai-term h2') + ',' : '') + 'What is new,Why it matters' && heads.slice(-2).join() === 'What we don’t know yet,Sources' && await count(page, '.ai-short li') === 3, 'reading order: ' + heads.join(', '));
  check((await text(page, '.ai-article__by')).includes(FULL ? 'AI-assisted, reviewed by a human editor' : 'not reviewed by an editor yet'), 'the editorial line follows the review');
  check(await page.locator('.ai-sources a').evaluateAll(a => a.length > 0 && a.every(x => x.protocol === 'https:')), 'sources are linked');
  if (!FULL) {
    check(await page.locator('.ai-article__cover .cd-cover').evaluate(x => { const r = x.getBoundingClientRect(); return Math.abs(r.width / r.height - 16 / 9) < .02 && x.querySelector('img').naturalWidth >= 1184; }), 'cover 16:9 in full resolution');
    check(await page.locator('.ai-numbers i').evaluateAll(a => a.map(x => [Math.round(100 * parseFloat(getComputedStyle(x, '::before').width) / x.clientWidth), getComputedStyle(x, '::before').backgroundColor].join(' ')).join()) === '18 rgb(127, 107, 214),100 rgb(180, 156, 255)', 'bars in proportion, the largest brighter');
    check(await colour(page, '.ai-facts dd.is-yes') === 'rgb(112, 243, 203)' && (await page.locator('.ai-facts dt').allTextContents()).at(-1) === 'Released', 'facts');
    const card = await open('/news/ai/ep-ai-omnibus/');
    check((await card.locator('.ai-article h2').allTextContents()).join() === 'In 30 seconds,Sources' && await count(card, '.ai-term, .ai-numbers, .ai-unknowns, h1 .cd-product') === 0, 'a short update shows no empty block, a law no yellow word');
    check(await count(await open('/?s=Ergo'), '[data-post-id]') > 0, 'the search finds AI News');
  }
  const place = p => p.evaluate(() => Object.fromEntries(['.ai-short', '.ai-article__side', '.ai-facts', '.ai-article__main'].map(q => { const r = document.querySelector(q).getBoundingClientRect(); return [q, [r.left, r.top, r.right, r.bottom]]; })));
  const wide = await place(page), narrow = await place(await open(story, { viewport: { width: 390, height: 844 } }));
  check(wide['.ai-article__side'][0] > wide['.ai-short'][2] && Math.abs(wide['.ai-article__side'][1] - wide['.ai-short'][1]) < 1 && wide['.ai-article__main'][1] - wide['.ai-short'][3] < 60, 'the facts stand beside the text');
  check(narrow['.ai-facts'][1] > narrow['.ai-short'][3] && narrow['.ai-facts'][1] - narrow['.ai-short'][3] < 60 && narrow['.ai-article__main'][1] > narrow['.ai-article__side'][3], 'on a phone right below "In 30 seconds"');
  page = await open(story, { javaScriptEnabled: false });
  check(await page.locator('.ai-article__main').isVisible(), 'the article needs no JavaScript');

  const pages = ['/news/ai/', story, ...(FULL ? ['/news/ai/page/2/'] : ['/news/ai/ep-ai-omnibus/', '/news/ai/mit-algopilot/', '/news/ai/gemini-caching/', '/news/ai/blaize-x600m/'])];
  await Promise.all([320, 360, 390, 768, 960, 1024, 1440, 1920].map(async width => {
    for (const url of pages) {
      const p = await open(url, { viewport: { width, height: 800 } });
      assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), url + ' overflows at ' + width);
      const out = await p.evaluate(() => [...document.querySelectorAll('.ai-article *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.left < -1 || r.right > innerWidth + 1) && !e.closest('pre'); }).map(e => e.className || e.tagName));
      assert.deepEqual(out, [], url + ' at ' + width);
      assert.ok((await p.locator('.site-header').boundingBox()).height <= 84, 'header at ' + width);
      await p.context().close();
    }
  }));
  check(true, 'nothing leaves the page from 320 to 1920 px, among them 360, 390, 768 and 1440');
  await Promise.all([{ width: 1440, height: 900 }, { width: 390, height: 844 }].map(async viewport => {
    for (const url of pages) {
      const p = await open(url, { viewport, reducedMotion: 'reduce', bypassCSP: true });
      await p.addScriptTag({ content: fs.readFileSync(process.env.AXE, 'utf8') });
      assert.deepEqual(await p.evaluate(() => axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] }).then(r => r.violations.map(v => v.id + ': ' + v.nodes.slice(0, 3).map(n => n.target.join(' ') + ' ' + (n.any[0]?.message || '')).join(', ')))), [], url + ' at ' + viewport.width);
      await p.context().close();
    }
  }));
  check(true, 'axe WCAG 2.2 AA without findings on ' + pages.length + ' pages, desktop and mobile');

  // Slow phone: 4x slower CPU, 1.6 Mbit/s, 150 ms; median of three.
  for (const url of ['/news/ai/', story]) {
    const runs = [];
    for (let i = 0; i < 3; i++) {
      const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true }), p = await context.newPage(), cdp = await context.newCDPSession(p);
      await cdp.send('Network.enable');
      await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 150, downloadThroughput: 1.6e6 / 8, uploadThroughput: 750e3 / 8 });
      await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 });
      await p.addInitScript(() => {
        window.v = { lcp: 0, cls: 0, inp: 0, el: '' };
        new PerformanceObserver(l => { for (const e of l.getEntries()) { v.lcp = e.startTime; v.el = e.element?.tagName; } }).observe({ type: 'largest-contentful-paint', buffered: true });
        new PerformanceObserver(l => { for (const e of l.getEntries()) if (!e.hadRecentInput) v.cls += e.value; }).observe({ type: 'layout-shift', buffered: true });
        new PerformanceObserver(l => { for (const e of l.getEntries()) if (e.interactionId) v.inp = Math.max(v.inp, e.duration); }).observe({ type: 'event', durationThreshold: 16, buffered: true });
      });
      await p.goto(BASE + url, { waitUntil: 'load' }); await p.waitForTimeout(1500);
      for (let y = 0; y < 5; y++) { await p.evaluate(() => scrollBy(0, 700)); await p.waitForTimeout(150); }
      await p.evaluate(() => scrollTo(0, 0));
      await p.tap('[data-menu-toggle]'); await p.waitForTimeout(200); await p.tap('[data-menu-toggle]'); await p.waitForTimeout(400);
      runs.push(await p.evaluate(() => window.v));
      await context.close();
    }
    const mid = k => runs.map(r => r[k]).sort((a, b) => a - b)[1];
    console.log(`slow phone ${url}: LCP ${Math.round(mid('lcp'))} ms (${runs[0].el}), INP ${Math.round(mid('inp'))} ms, CLS ${mid('cls').toFixed(4)}`);
    check(mid('lcp') > 0 && mid('lcp') <= 2500 && mid('inp') <= 200 && mid('cls') <= .1, 'LCP, INP and CLS within the targets: ' + url);
  }
  await browser.close();
  console.log(passed + ' checks (' + STATE + ')');
})().catch(e => { console.error('FAIL: ' + e.message); process.exit(1); });
