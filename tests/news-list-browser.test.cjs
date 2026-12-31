/*
 * The first page of News with a known number of stories, on the local stand (preview/local). Not part of the fast tests.
 *   wp eval-file /preview/local/news-states.php 4        (or: 1, 2, "4 long", "4 nocover", list)
 *   STORIES=4 PLAYWRIGHT=<dir with playwright> [ENGINE=firefox|webkit] [BASE=…] [SHOTS=<dir>] [NAME=four] node tests/news-list-browser.test.cjs
 * Every picture is compared with the file the browser really loaded: none is drawn larger than it is.
 */
'use strict';
const assert = require('assert/strict');
const path = require('path');
const BASE = process.env.BASE || 'http://127.0.0.1:8103', total = Number(process.env.STORIES), SHOTS = process.env.SHOTS;
const top = Math.min(total, Math.max(1, Math.min(4, total - 3))), cards = Math.min(8, total - top);
let passed = 0;
const same = (got, want, name) => { assert.deepEqual(got, want, name); passed++; };

(async () => {
  assert.ok(total > 0, 'STORIES');
  const browser = await require(process.env.PLAYWRIGHT)[process.env.ENGINE || 'chromium'].launch();
  const look = async (url, width, count = true) => {
    const context = await browser.newContext({ viewport: { width, height: width < 700 ? 844 : 1290 }, reducedMotion: 'reduce' }), page = await context.newPage(), problems = [], at = url + ' at ' + width + ': ';
    page.on('pageerror', e => problems.push(e.message));
    page.on('request', r => { if (!r.url().startsWith(BASE) && !/^(data|blob):/.test(r.url())) problems.push('outside request ' + r.url()); });
    same((await page.goto(BASE + url)).status(), 200, at + 'opens');
    await page.evaluate(async () => { for (let y = 0; y < document.body.scrollHeight; y += 700) { scrollTo(0, y); await new Promise(r => setTimeout(r, 40)); } scrollTo(0, 0); });
    await page.waitForLoadState('networkidle');
    const got = await page.evaluate(async () => {
      const all = q => [...document.querySelectorAll(q)], box = q => document.querySelector(q)?.getBoundingClientRect(), large = [];
      for (const beat of all('.nl-beat')) beat.click(); // loads every cover
      await new Promise(r => setTimeout(r, 500));
      for (const image of all('main img')) {
        if (!image.currentSrc || /\.svg|^data:/.test(image.currentSrc)) continue;
        const file = new Image(), r = image.getBoundingClientRect(); file.src = image.currentSrc; await file.decode();
        const scale = Math.max(r.width / file.naturalWidth, r.height / file.naturalHeight);
        if (scale > 1.005) large.push([image.currentSrc.split('/').pop(), Math.round(r.width) + 'x' + Math.round(r.height), scale.toFixed(2)]);
      }
      const lead = box('.nl-lead'), wire = box('.nl-wire'), picture = box('.nl-back'), words = box('.nl-slides'), card = box('.nl-card'), cover = box('.nl-card__picture'), text = box('.nl-card__text');
      const order = ['.nl-pulse', '.nl-beats', '.nl-cards', '.nl-topics', '.nl-more'].map(q => box(q)?.top).filter(v => v !== undefined);
      return {
        top: all('.nl-slide').length, beats: all('.nl-beat').length, cards: all('.nl-card').length, large, over: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        links: all('.nl-slide h2 a, .nl-card h3 a').map(a => a.href), beatLinks: all('.nl-beat').map(b => b.formAction).sort(), topLinks: all('.nl-slide h2 a').map(a => a.href).sort(),
        heading: document.querySelector('#nl-list')?.textContent, ordered: order.every((v, i) => !i || v >= order[i - 1]),
        side: wire && lead ? (wire.left >= lead.right ? 'beside' : wire.top >= lead.bottom ? 'below' : 'over') : null, sameHeight: wire && lead ? Math.abs(wire.height - lead.height) < 1 : null,
        leadWidth: lead?.width, textBelowPicture: words && picture ? words.top >= picture.bottom - 1 : null, wordsInside: words && lead ? words.bottom <= lead.bottom + 1 && words.top >= lead.top - 1 : null,
        rows: all('.nl-wire .cd-live__row').filter(r => r.getBoundingClientRect().height > 40).length,
        card: card ? (text.left >= cover.right - 1 ? 'left' : text.top >= cover.bottom - 1 ? 'top' : 'over') : null, cut: all('.nl-card h3, .nl-slide.is-on h2, .nl-slide.is-on .nl-read').filter(e => e.scrollWidth > e.clientWidth + 1).length,
      };
    });
    const phone = width <= 640, wide = width > 960;
    if (count) same([got.top, got.beats, got.cards], [top, top, cards], at + 'stories at the top, beats, cards');
    same(got.beatLinks, got.topLinks, at + 'the pulse shows exactly the stories at the top');
    same(new Set(got.links).size, got.links.length, at + 'no story twice');
    if (got.cards) same([got.heading, got.card], [/\/page\//.test(url) ? 'Older stories' : 'Latest stories', phone ? 'left' : 'top'], at + 'the list and its cards');
    same([got.large, got.over, got.cut, got.ordered], [[], 0, 0, true], at + 'no picture larger than its file, nothing sticks out, the order of the blocks');
    if (got.leadWidth) {
      assert.ok(got.leadWidth <= 1184, at + 'the frame is as wide as the page, not as the screen: ' + got.leadWidth);
      same([got.wordsInside, got.textBelowPicture], [true, phone], at + 'the words are in the frame, on a phone below the picture');
      if (got.side) same([got.side, wide ? got.sameHeight : true, got.rows >= 5], [wide ? 'beside' : 'below', true, true], at + 'the live wire');
    }
    same(problems, [], at + 'no script error, no outside request');
    if (SHOTS && url === '/news/') { await context.close(); const c = await browser.newContext({ viewport: { width, height: width < 700 ? 844 : 1290 } }), p = await c.newPage(); await p.goto(BASE + url); await p.evaluate(async () => { for (let y = 0; y < document.body.scrollHeight; y += 700) { scrollTo(0, y); await new Promise(r => setTimeout(r, 60)); } scrollTo(0, 0); }); await p.waitForTimeout(700); await p.screenshot({ path: path.join(SHOTS, 'news-' + (process.env.NAME || total) + '-' + width + '.png'), fullPage: width < 3000 }); return c.close(); }
    await context.close();
  };
  await Promise.all([390, 768, 1440, 1920, 3440].map(w => look('/news/', w)));
  if (process.env.TOPICS) { // tabs, filters and later pages follow the same rules; their numbers are not known here
    for (const url of ['/news/cybersecurity/', '/news/ai/', '/news/cybersecurity/?show=exploited', '/news/page/2/', '/news/cybersecurity/page/2/']) await Promise.all([390, 1440, 3440].map(w => look(url, w, false)));
  }
  await browser.close();
  console.log('PASS ' + (process.env.ENGINE || 'chromium') + ', ' + total + ' stories (' + top + ' at the top, ' + cards + ' cards): ' + passed + ' checks');
})().catch(e => { console.error(e.message.slice(0, 900)); process.exit(1); });
