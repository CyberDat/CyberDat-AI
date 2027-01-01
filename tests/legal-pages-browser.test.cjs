/*
 * Legal pages, contact form and footer in a browser, on the local stand (preview/local). Not part of the fast tests.
 *   PLAYWRIGHT=<dir with playwright> BASE=http://127.0.0.1:8113 [SHOTS=<dir>] [COOKIE="name=value; name=value"] node tests/legal-pages-browser.test.cjs
 * The stand holds made-up data under Settings > Legal pages and delivers only letters with the words "please deliver".
 * With the COOKIE of an administrator the form in the admin is looked at as well.
 */
'use strict';
const assert = require('assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT);
const BASE = process.env.BASE, SHOTS = process.env.SHOTS;
const PAGES = ['/impressum/', '/privacy-policy/', '/disclaimer/', '/editorial-policy/', '/sources/', '/contact/'];
const PROMISE = 'No cookies. No tracking. Just read.';
let n = 0;
const ok = (v, label, seen) => { n++; assert.ok(v, label + (seen === undefined ? '' : ': ' + JSON.stringify(seen))); };

(async () => {
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});
  const open = async (url, width = 1440, more = {}) => {
    const context = await browser.newContext({ viewport: { width, height: 900 }, ...more }), page = await context.newPage();
    page.away = []; page.wrong = [];
    page.on('request', r => { if (!r.url().startsWith(BASE) && !/^(data|blob):/.test(r.url())) page.away.push(r.url()); });
    page.on('pageerror', e => page.wrong.push(e.message)); page.on('console', m => { if (m.type() === 'error' && !/404/.test(m.text())) page.wrong.push(m.text()); });
    await page.goto(BASE + url, { waitUntil: 'load' });
    return page;
  };
  const shot = async (page, name, target) => { if (!SHOTS) return; if (!target) { await page.evaluate(() => scrollTo({ top: 0, behavior: 'instant' })).catch(() => page.keyboard.press('Control+Home')); await page.waitForTimeout(300); } await (target || page).screenshot({ path: SHOTS + '/' + name + '.png', ...(target ? {} : { fullPage: true }) }); };
  const wide = page => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

  await Promise.all([390, 1440, 3440].map(async width => {
    for (const url of [...PAGES, '/', '/c2-story/?approved=1', '/news/', '/news/ai/']) {
      const page = await open(url, width), where = url + ' at ' + width;
      ok(await wide(page) <= 0, 'no sideways scroll: ' + where, await wide(page));
      const outside = await page.evaluate(() => [...document.querySelectorAll('main h1, main h2, main p, main li, main input, main textarea, main button, .site-footer a')].filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.right > innerWidth + 1 || r.left < -1) && !e.closest('[tabindex="0"], .nl-rail, .skip-link'); }).map(e => e.outerHTML.slice(0, 120)));
      if (PAGES.includes(url)) ok(!outside.length, 'nothing cut off: ' + where, outside);
      const foot = await page.evaluate(words => {
        const box = e => { const r = document.createRange(); r.selectNodeContents(e); const b = r.getBoundingClientRect(); return [b.top, b.bottom, r.getClientRects().length]; };
        const a = document.querySelector('.footer-promise'), p = a.closest('p'), nav = document.querySelector('.footer-legal'), last = document.createRange(); last.setStart(a.nextSibling, 0); last.setEndAfter(p.lastChild);
        const s = e => { const c = getComputedStyle(e); return [c.color, c.fontSize, c.fontFamily, c.fontWeight]; };
        return { words: a.textContent === words, href: new URL(a.href).pathname, line: box(a)[2], above: nav.getBoundingClientRect().bottom <= box(a)[0] + 1, below: last.getBoundingClientRect().bottom > box(a)[1], same: JSON.stringify(s(a)) === JSON.stringify(s(p)) };
      }, PROMISE);
      ok(foot.words && foot.href === '/privacy-policy/' && foot.line === 1 && foot.above && foot.below && foot.same, 'the line of the footer: ' + where, foot);
      ok(!page.away.length && !page.wrong.length, 'nothing from elsewhere, no error: ' + where, [page.away, page.wrong]);
      ok(!(await page.context().cookies()).length, 'no cookie: ' + where);
      if (PAGES.includes(url)) ok(await page.locator('h1').count() === 1 && await page.evaluate(() => [...document.querySelectorAll('main p')].every(p => p.getBoundingClientRect().width <= 900)), 'the column of an article: ' + where);
      const name = url.replace(/\W+/g, '-').replace(/^-|-$/g, '') || 'home';
      if (PAGES.includes(url)) await shot(page, name + '-' + width);
      if (url === '/disclaimer/') await shot(page, 'footer-' + width, page.locator('.site-footer'));
      if (url.startsWith('/c2-story')) await shot(page, 'article-line-' + width, page.locator('.cdca-article-review').first().locator('xpath=..'));
      await page.context().close();
    }
  }));

  // What a search engine reads, with the real Rank Math on the stand.
  const about = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, 'fixtures/legal-pages/descriptions.json'), 'utf8'));
  const get = async url => (await (await browser.newContext()).request.get(BASE + url)).text(), map = await get('/page-sitemap.xml');
  for (const url of PAGES) {
    const key = url.slice(1, -1), page = await open(url), want = about[key];
    const head = await page.evaluate(() => { const all = s => [...document.head.querySelectorAll(s)].map(e => e.content || e.href); return { h1: document.querySelectorAll('h1').length, text: all('meta[name="description"]'), og: all('meta[property="og:description"]'), title: all('meta[property="og:title"]'), at: all('link[rel="canonical"]'), name: document.title }; });
    ok(head.h1 === 1 && head.title.length === 1 && head.title[0] === head.name, 'one h1, title and og:title: ' + url, head);
    if (want) ok(String([head.text, head.og, head.at]) === String([[want], [want], [BASE + url]]) && map.includes('<loc>' + BASE + url + '</loc>'), 'description, og:description, canonical, sitemap: ' + url, head);
    else ok(!head.text.length && !head.og.length && !map.includes(url), 'the Impressum has no description and is in no sitemap', head);
    await page.context().close();
  }

  // Without JavaScript and with the keyboard only.
  const form = await open('/contact/', 1440, { javaScriptEnabled: false }), order = [];
  await form.locator('#cd_name, [name=cd_name]').first().focus();
  for (let i = 0; i < 4; i++) { order.push(await form.evaluate(() => document.activeElement.name || document.activeElement.textContent.trim()).catch(() => null) || await form.locator(':focus').evaluate(e => e.name || e.textContent.trim())); if (i < 3) await form.keyboard.press('Tab'); }
  ok(JSON.stringify(order) === '["cd_name","cd_email","cd_message","Send message"]', 'the order of the keyboard, the trap is not in it', order);
  ok(await form.locator(':focus').evaluate(e => { const c = getComputedStyle(e); return c.outlineStyle !== 'none' || c.boxShadow !== 'none'; }), 'the focus is seen');
  const fill = async (page, text) => { await page.locator('[name=cd_name]').fill('Ada Example'); await page.locator('[name=cd_email]').fill('ada@example.org'); await page.locator('[name=cd_message]').fill(text); await page.waitForTimeout(3200); await page.locator('[name=cd_message]').press('Tab'); await Promise.all([page.waitForNavigation(), page.keyboard.press('Enter')]); };
  await fill(form, 'This letter stays where it is, because the stand delivers nothing.');
  const said = page => page.locator('main').innerText();
  ok((await said(form)).includes('Your message was not sent. Please write to info@cyberdat.eu.') && await form.locator('[name=cd_message]').inputValue() === 'This letter stays where it is, because the stand delivers nothing.', 'not sent: said so, the text is kept', await said(form));
  await shot(form, 'contact-error-1440');
  await fill(form, 'There is a mistake in the article about the portal, please deliver this note.');
  ok((await said(form)).includes('Your message was sent.') && !(await said(form)).includes('not sent'), 'sent', await said(form)); await shot(form, 'contact-sent-1440');
  ok(!(await form.context().cookies()).length, 'no cookie after a letter');
  const small = await open('/contact/', 390); await fill(small, 'This letter stays where it is, because the stand delivers nothing.'); ok(await wide(small) <= 0, 'the answer fits a phone'); await shot(small, 'contact-error-390');

  if (process.env.COOKIE) {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } }), page = await context.newPage();
    await context.addCookies(process.env.COOKIE.split('; ').map(c => ({ name: c.slice(0, c.indexOf('=')), value: c.slice(c.indexOf('=') + 1), url: BASE })));
    await page.goto(BASE + '/wp-admin/options-general.php?page=cyberdat-legal'); ok(await page.locator('input[name^="cyberdat_legal["]').count() === 7, 'seven fields in the admin', page.url()); await shot(page, 'admin-form');
    for (const width of [390, 1440]) { await page.setViewportSize({ width, height: 900 }); ok(await wide(page) <= 0, 'the form in the admin at ' + width); }
  }
  await browser.close();
  console.log('PASS: ' + n + ' checks');
})().catch(e => { console.error(e); process.exit(1); });
