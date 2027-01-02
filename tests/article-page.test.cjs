/*
 * Every theme file is the one of its package: theme-redesign, theme-article-page on top of it, news-live, then ai-news-full; the article
 * page has its fonts on this server and its styles stay in one file.
 * node tests/article-page.test.cjs   (needs php for the unit test of inc/article.php; without it that part is skipped)
 */
'use strict';
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), theme = path.join(root, 'wp-content/themes/cyberdat');
const text = f => fs.readFileSync(path.join(theme, f), 'utf8').replace(/\r\n/g, '\n');
const read = text;
const manifest = name => JSON.parse(fs.readFileSync(path.join(root, 'deploy', name, 'manifest.json'), 'utf8'));
const old = manifest('theme-redesign'), page = manifest('theme-article-page');
const want = new Map([...old.module.files, ...old.files].map(f => [f.path, f]));
for (const f of page.files) {
  if (want.has(f.path)) assert.equal(f.base_sha256, want.get(f.path).sha256, f.path + ' builds on the installed file');
  want.set(f.path, f);
}
// The News package is the next layer; tests/news-live.test.cjs checks all of its files.
const NAME = 'wp-content/themes/cyberdat/';
const originalNews = JSON.parse(fs.readFileSync(path.join(root, 'deploy/news-live/manifest-1.7.0.json'), 'utf8'));
for (const f of [...originalNews.files, ...JSON.parse(fs.readFileSync(path.join(root, 'deploy/news-live/manifest-1.7.1.json'), 'utf8')).files, ...JSON.parse(fs.readFileSync(path.join(root, 'deploy/news-live/manifest-1.7.2.json'), 'utf8')).files, ...JSON.parse(fs.readFileSync(path.join(root, 'deploy/news-live/manifest-1.7.3.json'), 'utf8')).files, ...manifest('news-live').files].filter(f => f.path.startsWith(NAME))) {
  const file = f.path.slice(NAME.length);
  if (want.has(file)) assert.equal(f.base_sha256, want.get(file).sha256, file + ' builds on the installed file');
  want.set(file, { path: file, sha256: f.sha256 });
}
// The look of AI News is the newest layer; it also removes files.
for (const f of manifest('ai-news-full').files.filter(f => f.path.startsWith(NAME))) {
  const file = f.path.slice(NAME.length);
  if (want.has(file)) assert.ok(f.known.includes(want.get(file).sha256), file + ' builds on the installed file');
  if (f.sha256) want.set(file, { path: file, sha256: f.sha256 }); else { want.delete(file); assert.ok(!fs.existsSync(path.join(theme, file)), file + ' is removed'); }
}
// The CVSS Calculator is the newest layer.
let functions = '';
for (const f of manifest('calculator-and-news').files.filter(f => f.path.startsWith(NAME))) {
  const file = f.path.slice(NAME.length);
  if (file === 'functions.php') { functions = "require_once __DIR__ . '/inc/tool-cvss-calculator.php';\n"; continue; }
  if (want.has(file)) assert.ok(f.known.includes(want.get(file).sha256), file + ' builds on the installed file');
  want.set(file, { path: file, sha256: f.sha256 });
}
// Later packages of the whole site take a file as it is and say so.
for (const name of ['news-list', 'cover-logos', 'small-fixes', 'news-logos', 'section-headers', 'clean-telegram', 'tools-check', 'legal-pages', 'guides', 'site-search'].filter(name => fs.existsSync(path.join(root, 'deploy', name, 'manifest.json')))) {
  for (const f of manifest(name).files.filter(f => f.path.startsWith(NAME))) {
    const file = f.path.slice(NAME.length);
    if (want.has(file) && f.known.includes(want.get(file).sha256)) want.set(file, { path: file, sha256: f.sha256 });
  }
}
want.delete('template-parts/home/ai-security.php'); // The package news-logos leaves it on the server without a caller; the theme has it no more.
want.delete('template-parts/components/tools-hero.php'); // The same for the package section-headers.
for (const f of want.values()) {
  let data = /\.(woff2|png|webp|ico|jpe?g)$/.test(f.path) ? fs.readFileSync(path.join(theme, f.path)) : text(f.path);
  if (f.path === 'functions.php') { // the threat map (1c4b6ca) and the calculator add exactly one line each, the rest is the file of the package
    for (const line of ["require_once __DIR__ . '/inc/threat-map.php';\n", functions]) {
      assert.equal(data.split(line).length, 2, 'functions.php has once: ' + line);
      data = data.replace(line, '');
    }
  }
  assert.equal(crypto.createHash('sha256').update(data).digest('hex'), f.sha256, f.path + ' is the file of its package');
}
console.log('PASS: ' + want.size + ' theme files are those of the packages, ' + page.files.length + ' of them of the article page');

const article = read('assets/css/article-v3.css');
for (const name of ['Space Grotesk', 'JetBrains Mono']) assert.match(article, new RegExp('font-family: "' + name + '"; src: url\\("\\.\\./fonts/'), name + ' is served from the theme');
assert.ok(!/https?:\/\/(?!www\.w3\.org\/2000\/svg)/.test(article), 'no address of another server');
assert.match(read('assets/css/design.css'), /--cd-heading: #f7f9fc;[\s\S]*:is\(h1, h2, h3, h4, h5, h6\) \{ color: var\(--cd-heading\); font-weight: 600; letter-spacing: normal; \}/);
for (const file of ['design.css', 'editor.css', 'news.css', 'ai-news.css', 'article-v3.css', 'home.css']) assert.ok(!/#(a9e6ea|c4f1f3)/i.test(read('assets/css/' + file)), file + ' has the former heading colour');
for (const file of ['design.css', 'home.css', 'tool-card.css', 'tools-hub.css', 'home-pulse.css']) {
  for (const [, selectors, rules] of read('assets/css/' + file).matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (/\bh[1-6]\b|__title/.test(selectors)) assert.ok(!/letter-spacing:\s*-/.test(rules), file + ' squeezes a heading: ' + selectors.trim());
  }
}
assert.ok(!/topics/i.test(read('inc/navigation.php')), 'Topics does not come back into the menu');
console.log('PASS: fonts of this server, one heading colour, no squeezed letters, no Topics in the menu');

for (const file of ['design.css', 'home.css', 'tool-card.css']) {
  const css = read('assets/css/' + file).replace(/\/\*[\s\S]*?\*\//g, '');
  for (const [, selectors] of css.matchAll(/([^{};]+)\{/g)) {
    if (/cdca-|c2-article/.test(selectors)) for (const s of selectors.split(',\n')) assert.match(s.trim(), /^\.cd-article /, file + ' touches the C2 article: ' + s.trim());
  }
}
console.log('PASS: no rule of the redesign reaches into a C2 article');

const php = spawnSync('php', [path.join(__dirname, 'article-contents.test.php')], { encoding: 'utf8' });
if (php.error && php.error.code === 'ENOENT') console.log('SKIP: php is not installed here');
else { assert.equal(php.status, 0, php.stderr || php.stdout); process.stdout.write(php.stdout); }
