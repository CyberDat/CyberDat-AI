/*
 * The approved C2 article module (feat/content-agent-c2-identity-flow @ d699415) stays as it is and out of the package.
 * node tests/article-page.test.cjs   (needs php for the unit test of inc/article.php; without it that part is skipped)
 */
'use strict';
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), theme = path.join(root, 'wp-content/themes/cyberdat');
const read = f => fs.readFileSync(path.join(theme, f), 'utf8').replace(/\r\n/g, '\n');
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'deploy/theme-redesign/manifest.json'), 'utf8'));

assert.deepEqual(manifest.module.files.map(f => f.path), ['assets/css/article-v3.css', 'inc/article-v3.php', 'single-c2-article.php']);
for (const f of manifest.module.files) {
  assert.equal(crypto.createHash('sha256').update(read(f.path)).digest('hex'), f.sha256, f.path + ' is the approved file');
  assert.ok(!manifest.files.some(x => x.path === f.path), f.path + ' is not in the package');
}
console.log('PASS: the three module files equal d699415 and are never installed by the package');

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
