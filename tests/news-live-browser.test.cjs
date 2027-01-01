/*
 * News, the live lists and the figures that open their records, on the local stand (preview/local). Not part of the fast tests.
 *   PLAYWRIGHT=<dir with playwright-core> CHROME=<chrome.exe> [BASE=http://127.0.0.1:8097] node tests/news-live-browser.test.cjs
 */
'use strict';
const assert = require('assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT);
const BASE = process.env.BASE || 'http://127.0.0.1:8097';
let passed = 0;
const check = (ok, name) => { assert.ok(ok, name); passed++; console.log('PASS: ' + name); };
const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; console.log('PASS: ' + name); };

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const open = async (url, options = {}, before) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, ...options });
    const page = await context.newPage();
    page.problems = [];
    page.on('pageerror', e => page.problems.push(e.message));
    page.on('request', r => { if (!r.url().startsWith(BASE) && !/^(data|blob):/.test(r.url())) page.problems.push('outside request ' + r.url()); });
    if (before) await before(page);
    await page.goto(BASE + url);
    return page;
  };
  const story = p => p.locator('.nl-slide').evaluateAll(all => all.findIndex(x => x.classList.contains('is-on')));
  const rows = p => p.locator('.cd-live__row:visible').evaluateAll(all => all.map(x => [Number(x.querySelector('time').dataset.time), x.dataset.id]));
  const feedMoves = p => p.evaluate(() => document.getAnimations().filter(a => a.playState === 'running' && !a.effect.target.closest('header.site-header, .site-header')).map(a => a.animationName));

  const parts = {
    async news() {
      const p = await open('/news/');
      check(await story(p) === 0 && await p.locator('.nl-slide:visible').count() === 1, 'the newest story is seen first, and only one');
      const beats = await p.locator('.nl-beat').evaluateAll(all => all.map(x => [Number(x.dataset.story), x.querySelector('time').dateTime]));
      check(beats.length === 4 && beats.every((b, i) => !i || b[1] >= beats[i - 1][1]), 'a beat per story, the newest on the right');
      const loaded = await p.locator('.nl-cover img').evaluateAll(all => all.filter(x => x.getAttribute('src')).length);
      check(loaded === 1, 'only the first cover is loaded at once');
      const start = Date.now();
      await p.waitForFunction(() => document.querySelectorAll('.nl-slide')[1].classList.contains('is-on'), null, { timeout: 9000 });
      check(Date.now() - start > 5500, 'the next story comes after about seven seconds (' + ((Date.now() - start) / 1000).toFixed(1) + ' s after the start of the check)');
      await p.locator('.nl-beat[data-story="2"]').click();
      check(p.url() === BASE + '/news/' && await story(p) === 2 && await p.locator('.nl-beat[data-story="2"]').getAttribute('aria-current') === 'true', 'a beat opens its story above');
      check(await p.locator('[data-news-live]').evaluate(x => x.classList.contains('is-paused')) && (await p.locator('.nl-pause').innerText()) === 'Play', 'and stops the change');
      await p.waitForTimeout(8000);
      check(await story(p) === 2, 'it stays there');
      same(await feedMoves(p), [], 'Pause stops everything in the block');
      await p.locator('.nl-pause').click();
      await p.waitForFunction(() => document.querySelectorAll('.nl-slide')[3].classList.contains('is-on'), null, { timeout: 9000 });
      check(true, 'Play goes on from there');
      await p.locator('.nl-beat[data-story="0"]').focus(); await p.keyboard.press('Enter');
      check(await story(p) === 0, 'the same with the keyboard');
      same(p.problems, [], 'News without script errors and outside requests');
    },
    async offscreen() {
      const p = await open('/news/', { viewport: { width: 1440, height: 700 } });
      const ids = await p.locator('[data-post-id]').evaluateAll(a => a.map(x => x.dataset.postId));
      const links = await p.locator('.nl-slide h2 a, .nl-card h3 a').evaluateAll(a => a.map(x => x.href));
      check(new Set(ids).size === ids.length && new Set(links).size === links.length && links.length === ids.length + 8, 'no story of the big block again below');
      await p.evaluate(() => scrollTo(0, document.body.scrollHeight)); await p.waitForTimeout(1500); // the scenes of the tiles have come in by then, once
      check(await p.locator('[data-news-live].is-still').count() === 1 && !(await feedMoves(p)).length, 'off screen nothing moves');
      const at = await story(p); await p.waitForTimeout(7600);
      check(await story(p) === at, 'and nothing changes there');
    },
    async still() {
      const p = await open('/news/', { reducedMotion: 'reduce' });
      await p.waitForTimeout(8200);
      check(await story(p) === 0 && !(await feedMoves(p)).length && !(await p.locator('.nl-pause').isVisible()), 'reduced motion: nothing moves, no Pause needed');
      await p.locator('.nl-beat[data-story="2"]').click();
      check(await story(p) === 2, 'the beats still open their stories');
      check((await p.locator('.cd-live').first().evaluate(x => x.scrollHeight > x.clientHeight && getComputedStyle(x).overflowY)) === 'auto', 'the list can be scrolled instead');
    },
    async plain() {
      const p = await open('/news/', { javaScriptEnabled: false });
      check(await p.locator('.nl-slide:visible').count() >= 1 && await p.locator('.cd-live__row').count() > 5, 'without JavaScript the story and the list are there');
      const want = await p.locator('.nl-beat[data-story="3"]').getAttribute('formaction');
      await p.locator('.nl-beat[data-story="3"]').click();
      check(p.url().replace(/\?$/, '') === want, 'a beat then opens the article');
      for (const [tab, path, title] of [['Cybersecurity', '/news/cybersecurity/', 'Cybersecurity News'], ['AI', '/news/ai/', 'AI News'], ['All news', '/news/', 'News']]) {
        const q = await open(tab === 'All news' ? '/news/cybersecurity/' : '/news/', { javaScriptEnabled: false });
        await q.locator('.nl-tabs a', { hasText: new RegExp('^' + tab + '$') }).click();
        assert.equal(q.url(), BASE + path);
        if (title) assert.equal((await q.locator('h1').first().innerText()).trim(), title);
        same(await q.locator('.primary-menu [aria-current]').allTextContents().then(a => a.map(x => x.trim())), ['News'], tab + ': a plain link, News is marked in the menu');
        await q.context().close();
      }
      check(!(await p.locator('.primary-menu').innerText()).includes('AI News'), 'AI News is not in the menu any more');
    },
    async topics() {
      const p = await open('/news/cybersecurity/'), get = u => p.request.get(BASE + u, { maxRedirects: 0 });
      check(await p.locator('link[rel=canonical]').getAttribute('href') === BASE + '/news/cybersecurity/' && (await p.title()).startsWith('Cybersecurity News'), 'the topic has its own address and title');
      for (const a of await p.locator('.nl-views a').all()) assert.equal((await p.request.get(await a.getAttribute('href'))).status(), 200);
      same([(await get('/news/crypto-security/')).status(), (await get('/news/page/2/')).status(), (await get('/news/page/99/')).status()], [404, 200, 404], 'an empty topic has no page, the old second page works');
      check(!(await p.locator('.nl-tabs').innerText()).includes('Crypto'), 'and no tab');
    },
    async feed() {
      let answer = null;
      const p = await open('/', {}, async page => {
        await page.clock.install();
        await page.route('**/wp-json/cyberdat/v1/signals', async route => { if (answer) await route.fulfill({ json: answer }); else await route.continue(); });
      });
      const list = p.locator('.cd-live');
      await list.scrollIntoViewIfNeeded(); await p.waitForTimeout(300);
      const height = await list.evaluate(x => x.offsetHeight), first = await rows(p);
      check(first.every((r, i) => !i || r[0] <= first[i - 1][0]), 'home: newest first');
      const seen = new Set(), heights = new Set();
      for (let n = 0; n < 24; n++) { // the window walks through the whole list
        await p.clock.runFor(4000);
        const now = await rows(p); now.forEach(r => seen.add(r[1]));
        assert.ok(now.every((r, i) => !i || r[0] <= now[i - 1][0]), 'order at step ' + n);
        heights.add(await list.evaluate(x => x.offsetHeight));
      }
      check(seen.size === await p.locator('.cd-live__row').count() && heights.size === 1 && heights.has(height), 'every record comes by, always in order, the box keeps its height (' + seen.size + ' records)');
      const items = (await (await p.request.get(BASE + '/wp-json/cyberdat/v1/signals')).json()).items;
      const now = await p.evaluate(() => Math.floor(Date.now() / 1000));
      answer = { items: [{ ...items[0], id: 'nvd:TEST', title: '<img src=x onerror=alert(1)> Router', text: 'allows a test', time: now - 120, dated: false }, ...items].slice(0, 20), fresh: true };
      for (let n = 0; n < 20 && !(await p.locator('.cd-live__row[data-id="nvd:TEST"]:visible').count()); n++) { await p.clock.runFor(4000); await p.waitForTimeout(60); }
      const top = p.locator('.cd-live__row:visible').first();
      check(await top.getAttribute('data-id') === 'nvd:TEST' && /^\d min ago$/.test(await top.locator('time').innerText()), 'a new record comes in at the top without a reload, with its real time');
      check(!(await p.locator('.cd-live img').count()) && (await top.innerText()).includes('<img src=x'), 'its text stays text');
      await p.locator('.home-signals [data-live-pause], [data-live-scope]:has(.cd-live) [data-live-pause]').first().click(); await p.mouse.move(0, 0);
      const held = await rows(p); await p.clock.runFor(20000);
      same(await rows(p), held, 'home: Pause holds the list');
      same(p.problems, [], 'home without script errors and outside requests');
    },
    async figures() {
      const p = await open('/', { hasTouch: true });
      check(await p.locator('[data-analytics-dialog]').count() === 1, 'one window on the page');
      const total = async () => { await p.waitForFunction(() => /matching records/.test(document.querySelector('[data-ta-status]').textContent)); return Number((await p.locator('[data-ta-status]').innerText()).match(/^([\d,]+)/)[1].replace(/,/g, '')); };
      const close = async () => { await p.keyboard.press('Escape'); await p.waitForFunction(() => !document.querySelector('[data-analytics-dialog]').open); };
      for (const days of ['7', '30', '90']) {
        await p.locator(`[data-pulse-period="${days}"]`).click();
        for (const card of await p.locator('[data-pulse-kpi]').all()) {
          const want = Number((await card.locator('[data-pulse-number]').innerText()).replace(/\D/g, ''));
          await card.locator('.cd-figure').click();
          assert.equal(await total(), want, days + ' days ' + await card.getAttribute('data-pulse-kpi'));
          assert.ok((await p.locator('[data-ta-title]').innerText()).includes('last ' + days + ' days'));
          await close();
        }
      }
      check(true, 'Threat Pulse: twelve figures, each opens a list of the same length');
      const card = p.locator('[data-pulse-kpi=kev] .cd-figure');
      await card.focus(); await p.keyboard.press('Enter'); await total(); await close();
      check(await card.evaluate(x => x === document.activeElement), 'with the keyboard, and the focus comes back');
      let days = 0, both = 0;
      for (const bar of await p.locator('button.cd-bars__day').all()) {
        const [, nvd, kev] = (await bar.getAttribute('title')).match(/: ([\d,]+) CVEs, ([\d,]+) KEV/).map(x => Number(String(x).replace(/,/g, '')));
        const box = await bar.boundingBox(); assert.ok(box.height >= 60, 'full height');
        await bar.tap({ position: { x: box.width / 2, y: 4 } }); // the empty top of the column
        assert.equal(await total(), kev || nvd);
        if (kev && nvd) { both++; assert.ok(/CISA KEV/.test(await p.locator('[data-ta-title]').innerText())); await p.locator('[data-ta-switch] button', { hasText: 'NVD' }).click(); await p.waitForFunction(() => /CVEs published/.test(document.querySelector('[data-ta-title]').textContent)); assert.equal(await total(), nvd); }
        days++; await close();
      }
      check(days > 7 && both > 0, `last 14 days: ${days} days open at the full height, ${both} with KEV first and the switch to NVD`);
      same(p.problems, [], 'figures without script errors');
    },
    async cards() {
      const p = await open('/threat-intelligence/');
      const got = [];
      for (const card of await p.locator('[data-kpi]').all()) {
        const want = Number(await card.getAttribute('data-value'));
        await card.locator('.cd-figure').click();
        await p.waitForFunction(() => /matching records/.test(document.querySelector('[data-ta-status]').textContent));
        assert.equal(Number((await p.locator('[data-ta-status]').innerText()).match(/^([\d,]+)/)[1].replace(/,/g, '')), want);
        got.push(await card.getAttribute('data-kpi'));
        await p.keyboard.press('Escape');
      }
      check(got.length === 6, 'Threat Intelligence: six cards, each opens a list of the same length (' + got.join(', ') + ')');
      const outside = await p.locator('.td-kpis').innerText();
      check(!/checkpoint|frontier|projection|\d\d:\d\d:\d\d/i.test(outside) && outside.includes('Latest NVD CVEs') && /\+[\d,]+ in the last 7 days/.test(outside), 'service words are under Details, NVD has its name and its week');
      await p.locator('.td-kpis details summary').first().click();
      check(await p.locator('.td-kpis details[open]').count() === 1, 'Details opens');
      // A refresh of the open page keeps what the reader opened.
      same(p.problems, [], 'Threat Intelligence without script errors');
    },
    async start() {
      for (const [url, width] of [['/', 1440], ['/', 390], ['/news/', 1440], ['/news/', 390]]) {
        const p = await open(url, { viewport: { width, height: width < 700 ? 844 : 1000 } });
        const list = p.locator('.cd-live').first();
        await list.evaluate(x => scrollTo(0, x.getBoundingClientRect().top + scrollY - 200));
        const height = await list.evaluate(x => x.offsetHeight), first = (await rows(p))[0][1];
        await p.waitForFunction(id => { const row = [...document.querySelectorAll('.cd-live__row')].find(x => !x.hidden); return row && row.dataset.id !== id; }, first, { timeout: 4500 });
        const ms = await p.evaluate(() => performance.now() - performance.getEntriesByType('navigation')[0].loadEventEnd);
        assert.ok(ms <= 4000, url + ' ' + width + ': ' + Math.round(ms) + ' ms');
        await p.waitForFunction(id => [...document.querySelectorAll('.cd-live__row')].find(x => !x.hidden).dataset.id === id, first, { timeout: 14000 });
        const now = await rows(p);
        assert.ok(now.every((r, i) => !i || r[0] <= now[i - 1][0]) && await list.evaluate(x => x.offsetHeight) === height);
        check(true, `${url} at ${width}: the list moves ${(ms / 1000).toFixed(1)} s after load, the newest are back at the top soon, order and height stay`);
        await p.context().close();
      }
    },
    async words() {
      const p = await open('/');
      const title = (await p.locator('.home-lead h2').innerText()).trim(), text = (await p.locator('.home-lead .cd-card__excerpt').innerText()).trim();
      check(text.length > 40 && !text.startsWith(title), 'the text of the lead story does not repeat its headline');
      const loaded = () => p.waitForFunction(() => document.querySelector('.ta-record') && /matching records/.test(document.querySelector('[data-ta-status]').textContent));
      await p.locator('[data-pulse-period="90"]').click();
      await p.locator('[data-pulse-kpi=kev] .cd-figure').click(); await loaded();
      const records = await p.locator('.ta-results').innerText();
      check(!/Unrated|dateAdded/.test(records) && /Added to CISA KEV: [A-Z][a-z]{2} \d{1,2}, \d{4}/.test(records), 'KEV records: no score is claimed missing, the date is in words');
      check(!(await p.locator('.ta-scope').isVisible()), 'the note about the partial index waits under Details');
      await p.locator('.ta-more summary').click();
      check(await p.locator('.ta-scope').isVisible(), 'and opens there');
      await p.keyboard.press('Escape');
      await p.locator('[data-pulse-kpi=critical] .cd-figure').click(); await loaded();
      check(/CVSS/.test(await p.locator('.ta-results').innerText()), 'NVD records keep their score');
    },
    async refresh() {
      // An older revision on the page: the next check gets the block anew from live.php of the plugin.
      for (const [url, view, figure] of [['/', 'pulse', '[data-pulse-kpi=nvd]'], ['/threat-intelligence/', 'overview', '[data-kpi=kev]']]) for (const width of [1440, 390]) {
        const p = await open(url, { viewport: { width, height: 844 }, hasTouch: width < 700 }, page => page.clock.install());
        const block = p.locator(`[data-intelligence-live="${view}"]`), before = await block.getAttribute('data-live-revision');
        assert.match(before, /^[a-f0-9]{64}$/);
        await block.evaluate(x => { x.dataset.liveRevision = '0'.repeat(64); x.dataset.old = '1'; });
        await block.locator('details summary').first().click();
        const answer = p.waitForResponse(r => r.url().includes('/cyberdat-analytics/v1/live?view=' + view));
        await p.clock.runFor(61000);
        const data = await (await answer).json();
        assert.ok(data.changed && data.revision === before && data.html.includes('data-drill-group'), 'live.php sends the block with its figures');
        await p.waitForFunction(v => !document.querySelector(`[data-intelligence-live="${v}"]`).dataset.old, view);
        assert.equal(await block.getAttribute('data-live-revision'), before);
        assert.ok(await block.locator('details').first().evaluate(x => x.open), 'what was open stays open');
        const card = p.locator(figure), want = Number(await card.getAttribute('data-value'));
        await card.locator('.cd-figure').click();
        await p.waitForFunction(() => /matching records/.test(document.querySelector('[data-ta-status]').textContent));
        assert.equal(Number((await p.locator('[data-ta-status]').innerText()).match(/^([\d,]+)/)[1].replace(/,/g, '')), want);
        same(p.problems, [], `${view} at ${width}: refreshed through live.php, the figures still open their list`);
        await p.context().close();
      }
    },
    async map() {
      for (const width of [1440, 390]) {
        const p = await open('/threat-intelligence/', { viewport: { width, height: 844 }, hasTouch: width < 700 });
        const map = p.locator('[data-threat-map]');
        if (!(await map.locator('[data-cdtm-top] button').count())) { console.log('SKIP: the stand has no data for the map'); return; }
        await map.scrollIntoViewIfNeeded();
        if (width > 640) await p.waitForFunction(() => document.querySelectorAll('[data-cdtm-map] path').length > 150);
        await p.waitForFunction(() => { const all = [...document.querySelectorAll('[data-cdtm-top] img.cdtm-flag')]; all.forEach(i => { i.loading = 'eager'; }); return all.length > 5 && all.every(i => i.complete && i.naturalWidth); });
        const second = map.locator('[data-cdtm-tab]').nth(1);
        await second.click();
        assert.equal(await second.getAttribute('aria-selected'), 'true');
        await map.locator('[data-cdtm-period="30d"]').click();
        await map.locator('[data-cdtm-top] button').first().click();
        const country = await map.locator('[data-cdtm-country]').innerText();
        assert.ok(!/Select a country/.test(country) && await map.locator('[data-cdtm-country] img.cdtm-flag').count() === 1);
        await p.locator('[data-kpi=critical] .cd-figure').click();
        await p.waitForFunction(() => /matching records/.test(document.querySelector('[data-ta-status]').textContent));
        await p.keyboard.press('Escape');
        assert.equal(await map.locator('[data-cdtm-country]').innerText(), country);
        assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
        same(p.problems, [], `the map at ${width}: layers, periods, flags and a country work beside the figures`);
        await p.context().close();
      }
    },
  };
  const only = process.env.ONLY ? process.env.ONLY.split(',') : Object.keys(parts);
  const results = await Promise.allSettled(only.map(name => parts[name]().catch(e => { throw Error(name + ': ' + e.message); })));
  await browser.close();
  const failed = results.filter(r => r.status === 'rejected');
  for (const f of failed) console.log('FAIL ' + f.reason.message.slice(0, 700));
  console.log(passed + ' checks, ' + failed.length + ' parts failed');
  process.exitCode = failed.length ? 1 : 0;
})();
