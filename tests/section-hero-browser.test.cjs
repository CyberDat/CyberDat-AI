/*
 * The heads of the sections and the topic tiles in every state, on the stand of preview/queue/seed-section-headers.php. Not part of the fast tests.
 *   STAND=<web container> PLAYWRIGHT=<dir with playwright> [ENGINE=firefox|webkit] [BASE=…] [SHOTS=<dir>] [ONLY=0,1] node tests/section-hero-browser.test.cjs
 */
'use strict';
const assert = require('assert/strict'), { execFileSync } = require('child_process'), path = require('path');
const BASE = process.env.BASE || 'http://127.0.0.1:8111', ENGINE = process.env.ENGINE || 'chromium', SHOTS = process.env.SHOTS;
const PAGES = { home: '/', news: '/news/', cyber: '/news/cybersecurity/', ai: '/news/ai/', tools: '/tools/', intelligence: '/threat-intelligence/' };
let passed = 0;
const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; };
const ok = (value, name) => { assert.ok(value, name); passed++; };
/** What is out on the stand; everything not named is as at its start. */
const stand = (state = {}) => execFileSync('docker', ['exec', '-u', 'www-data', '-e', 'CHANGE=1', ...Object.entries(state).flatMap(([k, v]) => ['-e', k + '=' + v]), process.env.STAND, 'php', '/repo/preview/queue/seed-section-headers.php'], { env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).toString();

(async () => {
  const browser = await require(process.env.PLAYWRIGHT)[ENGINE].launch({ chromium: { args: ['--disable-gpu'] }, firefox: { firefoxUserPrefs: { 'gfx.webrender.software': true, 'layers.acceleration.disabled': true, 'gfx.canvas.accelerated': false } } }[ENGINE] || {});
  const open = async (url, { width = 1440, wait = 1500, init, ...more } = {}) => {
    const context = await browser.newContext({ viewport: { width, height: width < 700 ? 844 : 1000 }, ...more });
    await context.addCookies([{ name: 'stand_visitor', value: '1', url: BASE }]);
    const page = await context.newPage(), problems = [], at = url + ' at ' + width + ': ';
    if (init) await page.addInitScript(init);
    page.on('pageerror', e => problems.push(e.message));
    page.on('console', m => { if (m.type() === 'error') problems.push(m.text()); });
    page.on('request', r => { if (!r.url().startsWith(BASE) && !/^(data|blob):/.test(r.url())) problems.push('outside request ' + r.url()); });
    same((await page.goto(BASE + url)).status(), 200, at + 'opens');
    await page.waitForTimeout(wait);
    same(problems, [], at + 'no error, no request to another site');
    if (more.javaScriptEnabled !== false) {
      same(await page.evaluate(() => [document.querySelectorAll('h1').length, Math.max(0, document.documentElement.scrollWidth - innerWidth)]), [1, 0], at + 'one h1, no sideways scrolling');
      // Every line of the head lies inside it, and on a wide screen left of the place where the scene is drawn fully.
      same(await page.evaluate(() => { const h = document.querySelector('.sh'); if (!h) return []; const b = h.getBoundingClientRect(); return [...h.querySelectorAll('.sh__text *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.right > Math.min(innerWidth, b.right) || r.bottom > b.bottom || r.top < b.top); }).map(e => e.className); }), [], at + 'the text fits');
    }
    return page;
  };
  const shot = async (page, name) => { if (SHOTS) await page.locator('.sh').first().screenshot({ path: path.join(SHOTS, name + '.png') }); };
  const facts = page => page.locator('.sh__meta span').allTextContents();
  const data = page => page.evaluate(() => JSON.parse(document.querySelector('.sh [data-scene-data]').textContent));
  const on = page => page.evaluate(() => !!document.querySelector('.sh__scene.is-on'));
  const tiles = page => page.locator('.nl-topic h3').allTextContents();
  const frame = page => page.evaluate(() => { const c = document.querySelector('.sh__scene'), d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let h = 0, ink = 0; for (let i = 0; i < d.length; i += 4) { h = (h * 31 + d[i] + d[i + 1] * 3 + d[i + 3] * 7) | 0; if (d[i + 3] > 40) ink++; } return { h, ink }; });
  const done = page => page.context().close();

  const parts = [
    async () => { // As the site is
      stand();
      for (const [key, url] of Object.entries(PAGES)) {
        for (const width of [390, 768, 1024, 1440]) {
          const page = await open(url, { width, wait: 700 });
          ok(await on(page) && (await frame(page)).ink > 2000, key + ' draws at ' + width);
          same(Math.round(await page.evaluate(() => document.querySelector('.sh__in').getBoundingClientRect().height)) >= (width > 860 ? 360 : 300), true, key + ' keeps its height');
          same(await page.locator('.sh canvas').getAttribute('aria-hidden'), 'true', 'the picture says nothing');
          same(await page.evaluate(() => getComputedStyle(document.querySelector('.sh canvas')).pointerEvents), 'none', 'and takes no click');
          await done(page);
        }
      }
      const page = await open('/news/page/2/'); same(await page.locator('.sh').count(), 0, 'a later page has no head'); same(await page.locator('.nl-head h1').count(), 1, 'its heading is where it was'); same(await page.evaluate(() => typeof CyberDatScene), 'undefined', 'and no script of the scenes'); await done(page);
      const show = await open('/news/cybersecurity/?show=investigations'); same(await show.locator('.sh h1').textContent(), 'Cybersecurity News', 'a view of Cybersecurity has its head'); await done(show);
    },
    async () => { // Numbers of stories
      for (const [state, want] of [[{ STORIES: 0 }, ['', '', '']], [{ STORIES: 1 }, ['1 story', '1 story', '']], [{ STORIES: 3 }, ['3 stories', '', '']], [{ STORIES: 13 }, ['13 stories', '', '']]]) {
        stand(state);
        const news = await open('/news/'), home = await open('/', { wait: 500 }), n = state.STORIES;
        same([(await facts(news))[0] || '', (await facts(home))[0]], [want[0], want[0] || '12 free tools'], n + ' stories: the number, none for zero');
        same((await facts(news)).length, n ? 2 : 0, n + ' stories: the time of the newest');
        same((await data(news)).stories.length, Math.min(12, n), n + ' stories on the wall');
        ok(await on(news) && (await frame(news)).ink > 2000, n + ' stories: the wall is drawn');
        same((await tiles(news)).length, n === 0 || n === 1 ? 0 : (await tiles(news)).length, 'less than two topics: no tiles');
        await shot(news, 'news-stories-' + n); await shot(home, 'home-stories-' + n);
        await done(news); await done(home);
      }
      stand({ STORIES: 1 }); const cyber = await open('/news/cybersecurity/', { wait: 500 }), ai = await open('/news/ai/', { wait: 500 });
      same([await facts(cyber), await facts(ai)].sort((a, b) => a.length - b.length), [[], ['1 story']], 'one story: singular in its topic, nothing in the other'); await done(cyber); await done(ai);
    },
    async () => { // What is missing
      stand({ AI: 0 }); let page = await open('/news/'); same(await tiles(page), ['Vulnerabilities', 'Investigations'], 'no AI: no tile'); await shot(page, 'news-no-ai'); await done(page);
      stand({ AI: 0, INVESTIGATION: 0 }); page = await open('/news/', { wait: 300 }); same(await page.locator('.nl-topics, [data-scene-tile]').count(), 0, 'one topic alone: no block'); await done(page);
      stand(); page = await open('/news/cybersecurity/', { wait: 4500 }); same((await data(page)).cve, 'CVE-2030-20127', 'the number of the exploited story'); await done(page);
      stand({ KEV: 0 }); page = await open('/news/cybersecurity/', { wait: 4500 }); same((await data(page)).cve, '', 'nothing exploited: no number'); await shot(page, 'cyber-no-exploited'); await done(page);
      stand(); page = await open('/threat-intelligence/', { wait: 4500 }); same((await data(page)).places.map(p => p.share), await page.evaluate(() => { const map = JSON.parse(document.querySelector('[data-cdtm-data]').textContent).layers.radar.periods['7d'].countries; return Object.values(map).map(r => r.n).sort((a, b) => b - a).slice(0, 4).map(n => Math.round(n * 10) / 10); }), 'the first four countries of the map, with its numbers'); same((await data(page)).places.length, 4, 'four places'); await shot(page, 'intelligence-ok'); await done(page);
      for (const RADAR of ['none', 'old']) { stand({ RADAR }); page = await open('/threat-intelligence/', { wait: 3000 }); same([(await data(page)).places, await facts(page)], [[], []], RADAR + ' data of Radar: no beacon, no per cent, no source'); ok((await frame(page)).ink > 2000, 'the globe stays'); await shot(page, 'intelligence-radar-' + RADAR); await done(page); }
      stand();
    },
    async () => { // Headlines
      const long = 'A very long headline about a login bypass in the management interface of a product whose name alone takes half of the line and which is used in many companies around the world';
      stand({ TITLE: long }); let page = await open('/news/', { wait: 2500 }); same((await data(page)).stories[0].title, long, 'the long headline is whole in the data'); await shot(page, 'news-long-title'); await done(page);
      const bad = '"Quotes" & <script>window.bad=1</script><img src=x onerror="window.bad=2"> </script> it\'s \u2028 fine, &lt;script&gt; as a word';
      stand({ TITLE: bad });
      for (const url of ['/news/', '/news/cybersecurity/', '/']) {
        page = await open(url, { wait: 2500 }); same(await page.evaluate(() => [window.bad, document.querySelectorAll('.sh script').length, document.querySelectorAll('.sh img').length]), [undefined, 1, 0], url + ': nothing of a headline runs');
        if (url === '/news/') { const raw = await page.evaluate(() => document.querySelector('.sh [data-scene-data]').textContent); ok(!/[<>&']/.test(raw), 'no character that could end the element'); ok(/^.Quotes. & .*fine, <script> as a word$/s.test((await data(page)).stories[0].title), 'the words arrive as written: ' + (await data(page)).stories[0].title); await shot(page, 'news-escaped-title'); }
        await done(page);
      }
      stand();
    },
    async () => { // Movement
      for (const [key, url] of Object.entries(PAGES)) {
        const page = await open(url, { wait: 1200 }), button = page.locator(['news', 'cyber', 'ai'].includes(key) ? '.nl-pause' : '.sh__pause');
        same(await page.locator('.sh__pause').count(), ['news', 'cyber', 'ai'].includes(key) ? 0 : 1, key + ': one button');
        const a = await frame(page); await page.waitForTimeout(250); ok(a.h !== (await frame(page)).h, key + ' moves');
        await button.focus(); await page.keyboard.press('Enter'); same(await button.textContent(), 'Play', key + ': Pause by keyboard'); await page.waitForTimeout(80);
        const b = await frame(page); await page.waitForTimeout(300); same((await frame(page)).h, b.h, key + ' stands'); ok((await button.getAttribute('aria-label') || await button.textContent()).length > 3, 'the button has a name');
        if (key === 'home') same(await page.locator('.home-hero, main').first().evaluate(e => !!e.querySelector('.is-paused')), false, 'the threat feed goes on');
        await page.keyboard.press('Enter'); await page.waitForTimeout(150); ok((await frame(page)).h !== b.h, key + ' moves again');
        await page.evaluate(() => scrollTo(0, document.body.scrollHeight)); await page.waitForTimeout(250); const c = await frame(page); await page.waitForTimeout(250); if (await page.evaluate(() => document.querySelector('.sh').getBoundingClientRect().bottom < 0)) same((await frame(page)).h, c.h, key + ' stands while nobody sees it');
        await done(page);
        const still = await open(url, { wait: 1200, reducedMotion: 'reduce' }), d = await frame(still); await still.waitForTimeout(300); same((await frame(still)).h, d.h, key + ': one picture for reduced motion'); ok(d.ink > 2000 && await on(still), 'and it is drawn'); if (await still.locator('.sh__pause').count()) same(await still.locator('.sh__pause').isVisible(), false, 'nothing to pause'); await shot(still, key + '-reduced-motion'); await done(still);
      }
      const saving = await open('/news/', { wait: 1200, init: () => Object.defineProperty(navigator, 'connection', { value: { saveData: true } }) }), e = await frame(saving); await saving.waitForTimeout(300); same((await frame(saving)).h, e.h, 'one picture for Save-Data'); await done(saving);
    },
    async () => { // Without the drawing
      for (const [key, url] of Object.entries(PAGES)) {
        const page = await open(url, { wait: 200, javaScriptEnabled: false }); ok(await page.locator('.sh h1').isVisible() && await page.locator('.sh__say').isVisible(), key + ' without JavaScript: the text'); if (await page.locator('.sh__pause').count()) same(await page.locator('.sh__pause').isVisible(), false, 'and no button that does nothing'); await shot(page, key + '-no-javascript'); await done(page);
        const broken = await open(url, { wait: 900, init: () => { const real = HTMLCanvasElement.prototype.getContext; HTMLCanvasElement.prototype.getContext = function (...a) { return this.className.includes('sh__scene') ? null : real.apply(this, a); }; } }); ok(await broken.locator('.sh h1').isVisible() && !(await on(broken)), key + ' without canvas: background and text'); await done(broken);
      }
      const late = await open('/news/', { wait: 1500, init: () => { const draw = CanvasRenderingContext2D.prototype.clearRect; let n = 0; CanvasRenderingContext2D.prototype.clearRect = function (...a) { if (this.canvas.className.includes('sh__scene') && ++n > 20) throw new Error('lost'); return draw.apply(this, a); }; } }); same(await on(late), false, 'an error in the middle: the picture goes, the page stays'); await done(late);
      if (ENGINE === 'chromium') { const page = await open('/news/', { wait: 100, deviceScaleFactor: 2, init: () => { const draw = CanvasRenderingContext2D.prototype.clearRect; CanvasRenderingContext2D.prototype.clearRect = function (...a) { if (this.canvas.className.includes('sh__scene')) { const t = performance.now(); while (performance.now() - t < 14); } return draw.apply(this, a); }; } }); const before = await page.evaluate(() => document.querySelector('.sh__scene').width); await page.waitForTimeout(3200); same([before, await page.evaluate(() => [document.querySelector('.sh__scene').width, [...CyberDatScene.stages][0].slow])], [2880, [1440, true]], 'a slow computer: plain resolution, half the pictures'); await done(page); }
    },
  ];
  const only = (process.env.ONLY || Object.keys(parts).join()).split(',').map(Number);
  for (const i of only) { await parts[i](); console.log('part ' + i + ' ok, ' + passed + ' checks'); }
  await browser.close();
  console.log(JSON.stringify({ status: 'PASS', engine: ENGINE, checks: passed }));
})().catch(e => { console.error(e.message.slice(0, 900)); process.exit(1); });
