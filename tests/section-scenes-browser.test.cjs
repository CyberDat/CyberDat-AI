/*
 * Every scene of the section heads and tiles in a real browser on a page made here: full, scarce and strange data, three widths, from the first second to
 * the thirtieth. It draws, no number is broken, words stay words, nothing is fetched from elsewhere. PLAYWRIGHT_MODULE=<dir with playwright> [SHOTS=<dir>]
 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE);
const THEME = path.join(__dirname, '../wp-content/themes/cyberdat'), DIR = path.join(THEME, 'assets/js/section-scenes'), SITE = 'http://127.0.0.1:9/';
const read = f => fs.readFileSync(path.join(DIR, f), 'utf8'), names = fs.readdirSync(DIR).map(f => f.replace(/\.js$/, ''));
let passed = 0; const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; };
for (const n of names) {
  const s = read(n + '.js'), own = s.replace(/http:\/\/www\.w3\.org\/\S+/g, '');
  same([/innerHTML|insertAdjacent|document\.write|\beval\b|\bfetch\(|XMLHttpRequest|sendBeacon/.test(own), /https?:\/\//.test(own), s.length < 20000], [false, false, true], n + ': no markup from text, no request, no other site, a small file');
}
const story = (title, i = 0, over = {}) => ({ title, art: ['code', 'chip', 'key', 'net', 'tree', 'chart', 'rack', 'bars'][i % 8], tone: ['cyber', 'ai', 'exploited'][i % 3], seed: i * 977, time: Math.floor(Date.now() / 1000) - i * 7200, ...over });
const art = fs.readFileSync(path.join(THEME, 'template-parts/tool-art/cvss-calculator.svg'), 'utf8');
const place = (name, share, lat, lon) => ({ name, share, lat, lon });
const cases = {
  home: [{ logo: SITE + 'theme/branding/3b/cyberdat-3b-horizontal-dark-bg.svg' }, { logo: SITE + 'theme/missing.svg' }],
  news: [{ stories: Array.from({ length: 12 }, (_, i) => story('Story number ' + i + ' about a product', i)) }, { stories: [story('One')] }, { stories: [] }, { stories: [story('Unbreakable'.repeat(30)), story('<b>"A" & \'b\'</b> \u2028', 1), story('', 2)] }],
  cyber: [{ cve: 'CVE-2030-20127' }, { cve: '' }, { cve: 'CVE-2030-1234567890123456789' }],
  ai: [{}], spread: [{}],
  tools: [{ tools: Array.from({ length: 12 }, (_, i) => ({ name: 'Tool ' + i, art: 'art-cvss-calculator-e' })) }, { tools: [{ name: 'A tool whose name is far too long for a card of this size', art: 'none' }] }, { tools: [] }],
  guides: [0, 1, 3, 6, 12].map(n => ({ guides: Array.from({ length: n }, (_, i) => i === 2 ? 'A name that is far too long for a small label ' + i : 'Guide ' + i) })),
  intelligence: [{ places: [place('United States', 48.3, 38.9, -99), place('United Kingdom', 13.2, 53.8, -2.5), place('Cyprus', 10.1, 35, 33), place('Canada', 8.5, 60, -100)] },
    { places: [place('New Zealand', 40, -44, 170), place('Fiji', 9.9, -17.8, 178), place('Samoa', 5, -13.6, -172.4)] }, { places: [place('United States', 30, 38.9, -99), place('Brazil', 20, -10, -53), place('Germany', 9, 51, 10)] }, { places: [place('Indonesia', 30, -2.5, 118), place('Australia', 20, -25, 134), place('Vietnam', 9, 16, 107), place('Japan', 8, 36, 138)] }, { places: [place('Germany', 20, 51, 10), place('Netherlands', 15, 52, 5), place('Belgium', 9, 50.6, 4.6), place('Luxembourg', 7, 49.8, 6.1)] }, { places: [] }],
};
same(names.sort(), [...Object.keys(cases), 'engine'].sort(), 'every scene is tested');
(async () => {
  const browser = await chromium.launch({ args: ['--disable-gpu'] });
  for (const width of [390, 1440, 3440]) {
    const context = await browser.newContext({ viewport: { width, height: 700 } });
    await context.route('**/*', route => { const u = route.request().url(); if (!u.startsWith(SITE)) return route.abort(); const f = u.slice(SITE.length).replace('theme/', ''); if (f === '') return route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>t</title>' }); const file = path.join(THEME, 'assets', f); return fs.existsSync(file) ? route.fulfill({ path: file }) : route.fulfill({ status: 404, body: '' }); });
    await Promise.all(Object.entries(cases).flatMap(([scene, all]) => all.map(async (data, n) => {
      const page = await context.newPage(), problems = [], name = scene + ' ' + n + ' at ' + width; page.on('pageerror', e => problems.push(e.message)); page.on('request', r => { if (!/^(http:\/\/127\.0\.0\.1:9\/|data:|blob:)/.test(r.url())) problems.push(r.url()); });
      await page.goto(SITE);
      await page.evaluate(() => { // Every place of the canvas gets real numbers.
        window.broken = 0; const p = CanvasRenderingContext2D.prototype;
        for (const f of ['moveTo', 'lineTo', 'arc', 'ellipse', 'rect', 'roundRect', 'fillText', 'drawImage', 'transform', 'setTransform', 'translate', 'quadraticCurveTo', 'bezierCurveTo']) { const real = p[f]; if (real) p[f] = function (...a) { if (a.some(v => typeof v === 'number' && !Number.isFinite(v))) window.broken++; return real.apply(this, a); }; }
      });
      const got = await page.evaluate(async ({ scene, data, css, files, art }) => {
        const style = document.createElement('style'); style.textContent = css; document.head.append(style);
        document.body.style.margin = 0;
        document.body.insertAdjacentHTML('beforeend', `<header class="sh"><canvas class="sh__scene"></canvas><div class="sh__in"><div class="sh__text"><h1>Head</h1></div></div></header><div hidden>${art}</div>`);
        for (const f of files) { const s = document.createElement('script'); s.textContent = f; document.head.append(s); }
        const S = CyberDatScene, canvas = document.querySelector('canvas'), draws = [], errors = [];
        // The engine keeps the clock; here a scene is asked for the seconds the test wants.
        const real = S.scenes[scene]; let at = 0; S.scenes[scene] = (...a) => { const draw = real(...a), out = (g, t) => { try { draw(g, at || t); } catch (e) { errors.push(String(e)); } }; return Object.assign(out, draw); };
        const head = document.querySelector('.sh'); head.dataset.scene = scene; const json = document.createElement('script'); json.type = 'application/json'; json.dataset.sceneData = ''; json.textContent = JSON.stringify(data); head.append(json);
        const again = document.createElement('script'); again.textContent = files[0].replace("scenes: {}, stages", "scenes: self.CyberDatScene.scenes, stages"); document.head.append(again); // starts now, with the scene there
        for (let i = 0; i < 60 && !canvas.classList.contains('is-on'); i++) await new Promise(r => setTimeout(r, 40));
        const c = canvas.getContext('2d', { willReadFrequently: false });
        for (at of [0.01, 0.5, 1.5, 3, 4.5, 6, 9, 12, 17, 23, 30]) { await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); draws.push(at); }
        const d = c.getImageData(0, 0, canvas.width, canvas.height).data; let ink = 0; for (let i = 3; i < d.length; i += 4) if (d[i] > 40) ink++;
        return { on: canvas.classList.contains('is-on'), ink: ink > 1500, broken: window.broken, errors, running: self.CyberDatScene.stages.size };
      }, { scene, data, art, css: fs.readFileSync(path.join(THEME, 'assets/css/section-hero.css'), 'utf8').replace(/@font-face[^}]*}/g, '') + ':root{--cd-gutter:16px;--cd-wide:1184px}', files: [read('engine.js'), read(scene + '.js')] });
      if (process.env.SHOTS) await page.locator('.sh').screenshot({ path: path.join(process.env.SHOTS, `scene-${scene}-${n}-${width}.png`) });
      same([got, problems], [{ on: true, ink: true, broken: 0, errors: [], running: 1 }, []], name); await page.close();
    })));
    await context.close();
  }
  // A new size empties a canvas. When the scene turns slow or the window changes, the visitor must never get the empty one.
  const context = await browser.newContext({ viewport: { width: 1440, height: 700 }, deviceScaleFactor: 2 });
  await context.route('**/*', route => route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>t</title>' }));
  for (const scene of Object.keys(cases)) {
    const page = await context.newPage(); await page.goto(SITE);
    const got = await page.evaluate(async ({ scene, data, css, files }) => {
      const style = document.createElement('style'); style.textContent = css; document.head.append(style);
      document.body.innerHTML = '<header class="sh"><canvas class="sh__scene"></canvas><div class="sh__in"><div class="sh__text"><h1>Head</h1></div></div></header>';
      const head = document.querySelector('.sh'), canvas = head.querySelector('canvas'), json = document.createElement('script'), wait = ms => new Promise(r => setTimeout(r, ms));
      json.type = 'application/json'; json.dataset.sceneData = ''; json.textContent = JSON.stringify(data); head.append(json);
      const width = Object.getOwnPropertyDescriptor(HTMLCanvasElement.prototype, 'width'), seen = [];
      Object.defineProperty(canvas, 'width', { get() { return width.get.call(this); }, set(v) { width.set.call(this, v); if (!this.classList.contains('is-on')) return; queueMicrotask(() => { const d = this.getContext('2d').getImageData(0, 0, this.width, this.height).data; seen.push([v, d.some((x, i) => i % 4 === 3 && x > 40)]); }); } });
      for (const f of files) { const s = document.createElement('script'); s.textContent = f; document.head.append(s); }
      head.dataset.scene = scene; const again = document.createElement('script'); again.textContent = files[0].replace('scenes: {}, stages', 'scenes: self.CyberDatScene.scenes, stages'); document.head.append(again);
      while (!canvas.classList.contains('is-on')) await wait(20);
      await wait(200); const quick = canvas.width; let heavy = true; const load = () => { const end = performance.now() + 60; while (performance.now() < end); if (heavy) requestAnimationFrame(load); }; load();
      for (let i = 0; i < 100 && canvas.width === quick; i++) await wait(100); heavy = false;
      const slow = canvas.width; head.style.width = '1000px'; await wait(300);
      return { halved: slow * 2 === quick, narrow: canvas.width === 1000, sizes: seen.length >= 2, never_empty: seen.every(x => x[1]) };
    }, { scene, data: cases[scene][0], css: fs.readFileSync(path.join(THEME, 'assets/css/section-hero.css'), 'utf8').replace(/@font-face[^}]*}/g, '') + ':root{--cd-gutter:16px;--cd-wide:1184px}', files: [read('engine.js'), read(scene + '.js')] });
    same(got, { halved: true, narrow: true, sizes: true, never_empty: true }, scene + ' does not blink on a new size'); await page.close();
  }
  await context.close();
  await browser.close(); console.log(JSON.stringify({ status: 'PASS', checks: passed }));
})().catch(e => { console.error(e.message.slice(0, 1200)); process.exit(1); });
