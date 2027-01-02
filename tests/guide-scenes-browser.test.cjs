/*
 * Every picture of the guides in a real browser on a page made here, in a guide and as a card, on a phone and on a desk, from the first second to the
 * fortieth; then Pause, a reader who wants no movement, a missing file, the cards under a mouse and on a phone, and the Copy button.
 * PLAYWRIGHT_MODULE=<dir with playwright> [SHOTS=<dir>]
 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE);
const THEME = path.join(__dirname, '../wp-content/themes/cyberdat'), SITE = 'http://127.0.0.1:9/';
const read = f => fs.readFileSync(path.join(THEME, f), 'utf8'), DIR = 'assets/js/guide-scenes/';
const book = JSON.parse(read('inc/guides.json')), guides = book.guides, files = fs.readdirSync(path.join(THEME, DIR));
let passed = 0; const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; };
for (const f of files) {
  const s = read(DIR + f);
  same([/innerHTML|insertAdjacent|document\.|\beval\b|\bfetch\(|XMLHttpRequest|sendBeacon/.test(s), /https?:\/\//.test(s), s.length < 26000], [false, false, true], f + ': only draws, no request, a small file');
}
same(files.sort(), ['guide-parts.js', ...new Set(guides.map(g => g.scene_file))].sort(), 'a file for each guide and one they share');
const box = (kind, p, file) => `<div class="${kind === 'card' ? 'gc__pic' : 'pic'}" data-scene-${kind}="${p.name}" data-parts="${SITE}${DIR}guide-parts.js" data-src="${SITE}${DIR}${file}" data-still="${p.still || 8}"><img src="${SITE}assets/guides/stills/${p.name}.webp" width="1200" height="675" alt="a"></div>`;
const figure = (p, file) => `<figure>${box('fig', p, file)}<figcaption><span>c</span><button class="pause" type="button" data-fig-pause data-label-pause="Pause" data-label-play="Play" data-name-pause="Pause the pictures" data-name-play="Play the pictures" hidden>Pause</button></figcaption></figure>`;
const html = body => `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>t</title><style>*{box-sizing:border-box}body{margin:0;color:#fff;background:#06101d}${read('assets/css/guides.css')}</style>${body}<script src="${SITE}assets/js/section-scenes/engine.js"></script><script src="${SITE}assets/js/guides.js"></script>`;
(async () => {
  const browser = await chromium.launch({ args: ['--disable-gpu'] });
  const open = async (body, options = {}, missing = '') => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ...options }), page = await context.newPage(), problems = [], asked = [];
    page.on('pageerror', e => problems.push(e.message));
    await context.route('**/*', route => {
      const u = route.request().url(); if (!u.startsWith(SITE)) { problems.push(u); return route.abort(); }
      const f = u.slice(SITE.length); asked.push(f); if (f === '') return route.fulfill({ contentType: 'text/html', body: html(body) });
      const file = path.join(THEME, f); return fs.existsSync(file) && f !== missing ? route.fulfill({ path: file }) : route.fulfill({ status: 404, body: '' });
    });
    await page.addInitScript(() => { // Every place of a canvas gets real numbers; __at: the second the test asks for; __draws: how often a picture was drawn.
      window.__broken = 0; window.__draws = {}; window.__errors = []; const p = CanvasRenderingContext2D.prototype;
      for (const f of ['moveTo', 'lineTo', 'arc', 'ellipse', 'rect', 'roundRect', 'fillText', 'drawImage', 'transform', 'setTransform', 'translate', 'quadraticCurveTo', 'bezierCurveTo']) { const real = p[f]; p[f] = function (...a) { if (a.some(v => typeof v === 'number' && !Number.isFinite(v))) window.__broken++; return real.apply(this, a); }; }
      let own; Object.defineProperty(self, 'CyberDatScene', { configurable: true, get: () => own, set: value => {
        own = value; own.scenes = new Proxy({}, { set(all, name, make) { all[name] = (...a) => { const draw = make(...a); return Object.assign((g, t) => { window.__draws[name] = (window.__draws[name] || 0) + 1; window.__times = { ...window.__times, [name]: t }; try { draw(g, window.__at || t); } catch (e) { window.__errors.push(name + ': ' + e); throw e; } }, draw); }; return true; } });
      } });
    });
    await page.goto(SITE); return { context, page, problems, asked };
  };
  const pictures = guides.flatMap(g => g.pictures.map(p => ({ ...p, file: g.scene_file })));
  const jobs = [];
  for (const [width, height] of [[390, 844], [1440, 900]]) for (const kind of ['fig', 'card']) for (const p of pictures) {
    if (kind === 'card' && !guides.some(g => g.hero === p.name)) continue;
    jobs.push(async () => {
      const name = `${p.name} as ${kind} at ${width}`, { context, page, problems } = await open(kind === 'fig' ? `<article class="cg" style="width:min(1180px,100% - 32px);margin:auto">${figure(p, p.file)}</article>` : `<div class="gl"><article class="gc"><a href="#x">${box('card', p, p.file)}</a></article></div>`, { viewport: { width, height } });
      await page.waitForSelector('canvas.is-on');
      if (kind === 'card') await page.focus('a');
      const got = await page.evaluate(async () => {
        const canvas = document.querySelector('canvas'), ink = []; window.dispatchEvent(new Event('x'));
        for (const at of [0.01, 0.5, 1.5, 3, 4.5, 6, 8, 11, 14, 18, 24, 31, 40]) {
          window.__at = at; const before = Object.values(window.__draws)[0]; for (let i = 0; i < 200 && Object.values(window.__draws)[0] < before + 1; i++) await new Promise(r => requestAnimationFrame(r));
          if ([3, 8, 24].includes(at)) { const d = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data; let n = 0; for (let i = 3; i < d.length; i += 4) if (d[i] > 40) n++; ink.push(n > 1500); }
        }
        return { on: canvas.classList.contains('is-on'), hidden: canvas.getAttribute('aria-hidden'), ink, broken: window.__broken, errors: window.__errors };
      });
      if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, `guide-${p.name}-${kind}-${width}.png`) });
      same([got, problems], [{ on: true, hidden: 'true', ink: [true, true, true], broken: 0, errors: [] }, []], name); await context.close();
    });
  }
  const g = guides[0], article = `<article class="cg">${g.pictures.map(p => figure(p, g.scene_file)).join('<div style="height:1500px"></div>')}</article>`, pause = (p) => p.locator('[data-fig-pause]');
  const count = async (page, ms = 350) => page.evaluate(async ms => { const a = { ...window.__draws }; await new Promise(r => setTimeout(r, ms)); return Object.entries(window.__draws).filter(([k, v]) => v > (a[k] || 0)).map(([k]) => k); }, ms);
  const cards = `<div class="gl">${guides.map(x => `<article class="gc"><a href="#${x.slug}">${box('card', { name: x.hero }, x.scene_file)}<div class="gc__in"><h2>T</h2></div></a></article>`).join('')}</div>`;
  jobs.push(async () => { // Pause
    const { context, page, asked } = await open(article); await page.waitForSelector('canvas.is-on');
    same([await count(page), asked.filter(f => f.startsWith(DIR)).sort()], [[g.pictures[0].name], [DIR + g.scene_file, DIR + 'guide-parts.js'].sort()], 'only the picture on the screen moves, two files were fetched once');
    same(await page.locator('canvas').count(), 1, 'the pictures further down wait');
    await pause(page).first().focus(); await page.keyboard.press('Enter');
    same([await pause(page).allTextContents(), await pause(page).first().getAttribute('aria-label')], [g.pictures.map(() => 'Play'), 'Play the pictures'], 'Pause by keyboard, on every button');
    await page.waitForTimeout(80); same(await count(page), [], 'nothing moves'); await pause(page).last().scrollIntoViewIfNeeded(); await page.waitForFunction(() => document.querySelectorAll('canvas.is-on').length > 1); await page.waitForTimeout(150);
    same(await count(page), [], 'a picture that comes later stands still too'); await pause(page).last().click(); same((await count(page)).length > 0, true, 'Play'); await context.close();
  });
  jobs.push(async () => { // No movement wanted
    const { context, page } = await open(article, { reducedMotion: 'reduce' }); await page.waitForSelector('canvas.is-on'); await page.waitForTimeout(150);
    same([await count(page), await page.evaluate(() => Object.values(window.__times)[0]), await pause(page).first().isHidden()], [[], g.pictures[0].still || 8, true], 'without movement: the still second, no button'); await context.close();
  });
  jobs.push(async () => { // A file is missing
    const { context, page, problems } = await open(article, {}, DIR + g.scene_file); await page.waitForTimeout(600);
    same([await page.locator('canvas').count(), problems, await page.locator('img').first().evaluate(i => i.naturalWidth)], [0, [], 1200], 'without the file the still picture stays, no error'); await context.close();
  });
  jobs.push(async () => { // Cards, mouse and keyboard
    const { context, page } = await open(cards, { viewport: { width: 1440, height: 1100 } }); await page.waitForFunction(n => document.querySelectorAll('canvas.is-on').length === n, guides.length); await page.waitForTimeout(150);
    same(await count(page), [], 'the cards stand still'); await page.locator('.gc a').nth(3).hover(); same(await count(page), [guides[3].hero], 'the one under the mouse moves');
    await page.locator('.gc a').nth(1).hover(); await page.waitForTimeout(80); same(await count(page), [guides[1].hero], 'and only this one'); await page.mouse.move(5, 1090); await page.waitForTimeout(80); same(await count(page), [], 'still again');
    await page.locator('.gc a').nth(2).focus(); same(await count(page), [guides[2].hero], 'the one with the focus of the keyboard'); await context.close();
  });
  jobs.push(async () => { // Cards on a phone
    const { context, page } = await open('<div style="height:500px"></div>' + cards + '<div style="height:900px"></div>', { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true, deviceScaleFactor: 2 }); await page.waitForTimeout(500); let most = 0; const seen = new Set();
    for (let i = 0; i < guides.length; i++) { await page.locator('.gc__pic').nth(i).evaluate(e => scrollTo(0, e.getBoundingClientRect().top + scrollY - 422 + e.offsetHeight / 2)); await page.waitForTimeout(350); const now = await count(page, 250); most = Math.max(most, now.length); now.forEach(x => seen.add(x)); }
    same([most, [...seen]], [1, guides.map(x => x.hero)], 'on a phone the one in the middle moves, never two'); await context.close();
  });
  jobs.push(async () => { // Copy
    const code = '<article class="cg"><div class="code"><pre><code>index=main EventCode=4625\n| stats count&nbsp;by "user" &lt;x&gt;</code></pre></div><div class="code hash"><pre><code>ab12</code></pre></div></article>';
    const { context, page, problems } = await open(code, {}); // no safe origin for the clipboard: the old way
    await page.evaluate(() => { window.__copied = []; Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async t => { if (window.__no) throw new Error('no'); window.__copied.push(t); } } }); document.execCommand = () => false; });
    const b = page.locator('.code button'); same(await b.allTextContents(), ['Copy', 'Copy'], 'a button at each command'); await b.first().focus(); await page.keyboard.press('Enter');
    same([await b.allTextContents(), await page.evaluate(() => window.__copied)], [['Copied', 'Copy'], ['index=main EventCode=4625\n| stats count by "user" <x>']], 'the command as it is, with plain spaces');
    await page.evaluate(() => { window.__no = true; }); await b.last().click(); same([await b.last().textContent(), await page.evaluate(() => getSelection().toString()), await page.locator('textarea').count()], ['Press Ctrl+C', 'ab12', 0], 'refused: the command is selected, and the button says what to do');
    await page.waitForTimeout(2100); same([await b.allTextContents(), problems], [['Copy', 'Copy'], []], 'back again'); await context.close();
  });
  jobs.push(async () => { // Without JavaScript
    const { context, page } = await open(article + '<article class="cg"><div class="code"><pre><code>x</code></pre></div></article>', { javaScriptEnabled: false }); same([await page.locator('button:visible').count(), await page.locator('canvas').count(), await page.locator('img').count()], [0, 0, g.pictures.length], 'without JavaScript: pictures, no button that does nothing'); await context.close();
  });
  await Promise.all(Array.from({ length: 4 }, async () => { for (let job; (job = jobs.shift());) await job(); }));
  await browser.close(); console.log(JSON.stringify({ status: 'PASS', checks: passed }));
})().catch(e => { console.error(String(e.message).slice(0, 1500)); process.exit(1); });
