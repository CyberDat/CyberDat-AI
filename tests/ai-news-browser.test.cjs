/*
 * Browser acceptance of AI News on the local stand (preview/local, 127.0.0.1:8096). Not part of the fast tests.
 *   PLAYWRIGHT=<dir with playwright-core> AXE=<axe.min.js> CHROME=<chrome.exe> STATE=real|full node tests/ai-news-browser.test.cjs
 * real: the five prototype stories (seed-ai-news.php); full: plus synthetic ones (ai-news-states.php full).
 */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const { chromium } = require(process.env.PLAYWRIGHT);
const BASE = process.env.BASE || 'http://127.0.0.1:8096';
const FULL = process.env.STATE === 'full';
let passed = 0;
const check = (ok, name) => { assert.ok(ok, name); passed++; console.log('PASS: ' + name); };

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const open = async (url, options = {}) => {
    const page = await (await browser.newContext({ viewport: { width: 1280, height: 900 }, ...options })).newPage();
    page.problems = []; page.foreign = [];
    page.on('pageerror', e => page.problems.push(e.message));
    page.on('request', r => { if (!r.url().startsWith(BASE + '/') && !/^(data|blob):/.test(r.url())) page.foreign.push(r.url()); });
    page.status = (await page.goto(BASE + url)).status();
    return page;
  };
  const story = FULL ? '/ai-news/test-story-2/' : '/ai-news/amazon-ergo/';
  const count = (p, q) => p.locator(q).count();
  const text = async (p, q) => (await p.locator(q).first().textContent()).replace(/\s+/g, ' ').trim();

  let page = await open('/ai-news/');
  check(page.status === 200 && page.problems.length === 0 && page.foreign.length === 0, 'the section opens without errors or foreign requests');
  check(await count(page, 'h1') === 1 && await count(page, '.ai-lead') === 1 && await count(page, '.ai-radar tbody tr') > 0, 'lead story and release radar');
  const menu = await page.locator('.primary-menu a').evaluateAll(a => a.map(x => x.textContent.trim() + (x.getAttribute('aria-current') || '')));
  check(menu.includes('Newstrue') && !menu.some(x => x.startsWith('AI News')), 'AI is a topic of News: the menu marks News and has no item of its own');
  const topics = await page.locator('.ai-topics a').evaluateAll(a => a.map(x => x.href));
  for (const href of topics) { const p = await open(href.replace(BASE, '')); assert.ok(p.status === 200 && await count(p, '[data-post-id]') > 0, href); assert.equal(await p.locator('.ai-topics [aria-current="page"]').count(), 1); await p.context().close(); }
  check(topics.length > 1, 'every topic shown has stories: ' + (topics.length - 1));

  // Nothing is claimed that the data does not say.
  const newest = await page.locator('.ai-head__pulse time').getAttribute('datetime'), fresh = Date.now() - Date.parse(newest) < 864e5;
  check((await count(page, '.ai-live') === 1) === fresh && (await text(page, '#ai-wire') === 'Live wire') === fresh && fresh === FULL, 'LIVE only when the newest story is under a day old: ' + newest);
  check(await count(page, '.ai-deep') === (FULL ? 1 : 0) && await count(page, '.ai-newsletter') === (FULL ? 1 : 0), FULL ? 'deep dive and newsletter with data' : 'no deep dive and no newsletter without data');
  check(await text(page, '#ai-top') === (FULL ? 'Top 5' : 'Top stories') && await count(page, '.ai-top li') === (FULL ? 5 : 4), 'the ranking is called Top 5 only with five stories');
  const body = await page.locator('main').innerText();
  check(!/sample data|Coder-32B|Vision-S|Frontier-X|256K context|tokens per second on consumer|calendar invites/i.test(body), 'no figure or event of the mockup');
  const lead = await page.locator('.ai-lead').getAttribute('data-post-id');
  let seen = [lead, ...await page.locator('.cd-feed [data-post-id]').evaluateAll(a => a.map(x => x.dataset.postId))];
  for (let n = 2; await count(page, '.pagination .next') > 0; n++) { page = await open('/ai-news/page/' + n + '/'); assert.ok(await count(page, '.ai-front, .ai-radar, .ai-deep') === 0, 'only the stream'); seen = seen.concat(await page.locator('.cd-feed [data-post-id]').evaluateAll(a => a.map(x => x.dataset.postId))); }
  check(new Set(seen).size === seen.length && seen.length === (FULL ? 20 : 5), 'every story once over all pages: ' + seen.length);

  // A story.
  page = await open(story);
  check(page.status === 200 && page.problems.length === 0 && page.foreign.length === 0, 'the story opens without errors or foreign requests');
  const heads = await page.locator('.ai-article__main h2').allTextContents();
  check(heads[0] === 'The short version' && heads.at(-1) === 'Sources' && heads.at(-2) === 'What we do not know yet' && await count(page, '.ai-short li') === 3, 'reading order: ' + heads.join(', '));
  check(await page.locator('.ai-contents a').evaluateAll(a => a.length > 1 && a.every(x => document.getElementById(x.hash.slice(1))?.tagName === 'H2')), 'the contents lead to their headings');
  check((await count(page, '.ai-reviewed') === 1) === FULL && (await text(page, '.ai-article__meta')).includes(FULL ? 'reviewed by an editor' : 'not reviewed by an editor yet'), 'the review line follows the review');
  check(await page.locator('.ai-sources a').evaluateAll(a => a.length > 0 && a.every(x => x.protocol === 'https:')), 'sources are linked');
  check(await page.locator('.ai-article__cover .cd-cover').evaluate(x => { const r = x.getBoundingClientRect(); return Math.abs(r.width / r.height - 21 / 9) < .02 && x.querySelector('img').naturalWidth >= 1184; }), 'cover 21:9 in full resolution');
  check(await count(page, '.ai-related [data-post-id]') === 3, 'three related stories');
  page = await open(story, { permissions: ['clipboard-read', 'clipboard-write'] });
  await page.click('[data-share-copy]');
  check(await page.evaluate(() => navigator.clipboard.readText()) === BASE + story && await text(page, '[data-share-copy]') === 'Link copied', 'copy link');
  page = await open(story, { javaScriptEnabled: false });
  check(!(await page.locator('.ai-share').isVisible()) && await page.locator('.ai-article__main').isVisible(), 'without JavaScript the text is there and the buttons are not');
  if (!FULL) {
    page = await open('/ai-news/ep-ai-omnibus/');
    check((await page.locator('.ai-article__main h2').allTextContents()).join() === 'The short version,Sources' && await count(page, '.ai-contents') === 0, 'a card shows no empty sections');
    check(await count(await open('/?s=Ergo'), '[data-post-id]') > 0, 'the search finds AI News');
    const other = await open('/news/');
    check(await other.locator('.nl-tabs a[href$="/ai-news/"]').count() === 1, 'the tab AI of News leads here');
    const cyber = await open('/news/cybersecurity/');
    check(!(await cyber.locator('main :is(.nl-slide, .nl-tile) a').evaluateAll(a => a.some(x => x.pathname.startsWith('/ai-news/')))), 'Cybersecurity stays without AI News');
  }

  const pages = ['/ai-news/', story, '/ai-news/topic/hardware/', ...(FULL ? ['/ai-news/page/2/'] : ['/ai-news/ep-ai-omnibus/', '/ai-news/mit-algopilot/', '/ai-news/gemini-caching/', '/ai-news/blaize-x600m/'])];
  for (const width of [320, 390, 768, 1024, 1100, 1280, 1920]) for (const url of pages) {
    const p = await open(url, { viewport: { width, height: 800 } });
    assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), url + ' overflows at ' + width);
    assert.ok((await p.locator('.site-header').boundingBox()).height <= 84, 'header at ' + width);
    assert.ok(await p.evaluate(() => [...document.querySelectorAll('.ai-radar table')].every(t => t.getBoundingClientRect().width <= t.parentElement.clientWidth + 1)), 'table cut off at ' + width);
    await p.context().close();
  }
  check(true, 'no horizontal scrolling, a one-line header and the whole table from 320 to 1920 px');
  for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) for (const url of pages) {
    const p = await open(url, { viewport, reducedMotion: 'reduce', bypassCSP: true });
    await p.addScriptTag({ content: fs.readFileSync(process.env.AXE, 'utf8') });
    assert.deepEqual(await p.evaluate(() => axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] }).then(r => r.violations.map(v => v.id + ': ' + v.nodes.slice(0, 3).map(n => n.target.join(' ') + ' ' + (n.any[0]?.message || '')).join(', ')))), [], url + ' at ' + viewport.width);
    await p.context().close();
  }
  check(true, 'axe WCAG 2.2 AA without findings on ' + pages.length + ' pages, desktop and mobile');

  // Slow phone: 4x slower CPU, 1.6 Mbit/s, 150 ms; median of three.
  for (const url of ['/ai-news/', story]) {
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
  console.log(passed + ' checks (' + (FULL ? 'full' : 'real') + ')');
})().catch(e => { console.error('FAIL: ' + e.message); process.exit(1); });
