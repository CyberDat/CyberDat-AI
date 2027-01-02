/*
 * The look of AI News: the files the package must not touch, and the colours. Installation and rollback: tests/ai-news-full-package.test.py.
 * node tests/ai-news-look.test.cjs
 */
'use strict';
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..'), theme = 'wp-content/themes/cyberdat/', plugin = 'wp-content/plugins/cyberdat-ai-news/';
const text = f => fs.readFileSync(path.join(root, f), 'utf8').replace(/\r\n/g, '\n');
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const manifest = JSON.parse(text('deploy/ai-news-full/manifest.json'));
// The next packages start from the files of this one; what they change has their checksum.
const next = ['calculator-and-news', 'cover-logos', 'source-changed', 'one-button', 'telegram-approval', 'small-fixes', 'news-logos', 'section-headers', 'queue-order', 'clean-telegram', 'tools-check', 'legal-pages', 'topic-identity'].map(p => new Map(JSON.parse(text('deploy/' + p + '/manifest.json')).files.map(f => [f.path, f])));
const now = f => next.reduce((sum, files) => (files.has(f.path) && files.get(f.path).known.includes(sum) ? files.get(f.path).sha256 : sum), f.sha256);

for (const f of manifest.files) assert.equal(fs.existsSync(path.join(root, f.path)) ? sha(text(f.path)) : null, now(f), f.path + ' is the file of the manifest');
for (const f of manifest.untouched) assert.equal(sha(text(f.path)), now(f), f.path + ' stays as it is');
assert.ok(['header.php', 'footer.php', 'template-parts/components/logo.php'].every(f => manifest.untouched.some(x => x.path === theme + f)), 'header, footer and logo');
assert.ok(manifest.files.every(f => [theme, plugin, 'wp-content/plugins/cyberdat-content/'].some(p => f.path.startsWith(p))), 'only the theme and two plugins');
assert.ok(['header.php', 'template-parts/components/logo.php'].every(f => !next.some(files => files.has(theme + f))), 'the next packages leave header and logo too');
// The footer got one line with the package legal-pages (owner, 2027-01-01); tests/legal-pages-package.test.py checks that it is only this line.
assert.deepEqual(next.flatMap((files, i) => (files.has(theme + 'footer.php') ? [i] : [])), [next.length - 2], 'the other packages leave the footer too');
console.log('PASS: ' + manifest.files.length + ' files of the package, ' + manifest.files.filter(f => !f.sha256).length + ' of them removed; header, footer and logo untouched');

// Contrast after WCAG 2.2: the white and the yellow headline on every ground they stand on, and the labels of the article.
const light = hex => { const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4); return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]; };
const contrast = (a, b) => { const [x, y] = [light(a), light(b)].sort((p, q) => q - p); return (x + .05) / (y + .05); };
const css = text(theme + 'assets/css/ai-news.css'), design = text(theme + 'assets/css/design.css');
assert.match(design, /--cd-heading: #f7f9fc;/); assert.match(design, /--cd-product: #ffd24a;/); assert.match(design, /\n\.cd-product \{ color: var\(--cd-product\); \}/);
let low = 99;
for (const [front, back] of [['#f7f9fc', '#07111f'], ['#ffd24a', '#07111f'], ['#f7f9fc', '#071018'], ['#ffd24a', '#071018'], ['#f7f9fc', '#0d2034'], ['#d5e4f3', '#07111f'], ['#d5e4f3', '#0d2034'], ['#a6bdd5', '#07111f'], ['#a6bdd5', '#0d2034'], ['#a6bdd5', '#0b1728'], ['#d6c9ff', '#2d2550'], ['#d6c9ff', '#0d2034'], ['#d5e4f3', '#1b3049'], ['#8eeefb', '#07111f'], ['#70f3cb', '#0d2034']]) {
  const c = contrast(front, back); low = Math.min(low, c); assert.ok(c >= 4.5, front + ' on ' + back + ' ' + c.toFixed(2));
}
console.log('PASS: contrast at least ' + low.toFixed(1) + ' : 1 (needed 4.5), headline white ' + contrast('#f7f9fc', '#07111f').toFixed(1) + ', yellow ' + contrast('#ffd24a', '#07111f').toFixed(1));
assert.ok(!/https?:/.test(css), 'fonts of this server');
assert.ok(!/ai-(lead|wire|top|radar|deep|newsletter|front|crumbs|share|contents)\b/.test(css + text(theme + 'single-ai_news.php') + text(theme + 'inc/ai-news.php')), 'nothing of the former section page');
