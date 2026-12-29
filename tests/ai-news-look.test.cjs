/*
 * The package of the look of AI News: its files, those it must not touch, the colours, and installation with rollback on a copy.
 * node tests/ai-news-look.test.cjs   (python3 and the base commit are used where they exist)
 */
'use strict';
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), theme = 'wp-content/themes/cyberdat/', plugin = 'wp-content/plugins/cyberdat-ai-news/';
const text = f => fs.readFileSync(path.join(root, f), 'utf8').replace(/\r\n/g, '\n');
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const manifest = JSON.parse(text('deploy/ai-news-look/manifest.json'));

for (const f of manifest.files) assert.equal(fs.existsSync(path.join(root, f.path)) ? sha(text(f.path)) : null, f.sha256, f.path + ' is the file of the manifest');
for (const f of manifest.untouched) assert.equal(sha(text(f.path)), f.sha256, f.path + ' stays as it is');
assert.ok(['header.php', 'footer.php', 'template-parts/components/logo.php'].every(f => manifest.untouched.some(x => x.path === theme + f)), 'header, footer and logo');
assert.ok(manifest.files.every(f => f.path.startsWith(theme) || f.path.startsWith(plugin)), 'only the theme and the plugin cyberdat-ai-news');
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

const python = [process.env.PYTHON, 'python3', 'python'].filter(Boolean).find(p => /^Python 3/.test(spawnSync(p, ['--version'], { encoding: 'utf8' }).stdout || ''));
const git = (...a) => { const r = spawnSync('git', ['-C', root, ...a], { maxBuffer: 1 << 26 }); return r.status ? null : r.stdout; };
const BASE = manifest.base_commits[0];
if (!python || !git('cat-file', '-e', BASE)) console.log('SKIP: installation on a copy needs python3 and the base commit');
else {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-ai-look-')), site = path.join(dir, 'site');
  const put = (f, data) => { fs.mkdirSync(path.dirname(path.join(site, f)), { recursive: true }); fs.writeFileSync(path.join(site, f), data); };
  const all = () => fs.readdirSync(site, { recursive: true, withFileTypes: true }).map(e => { const p = path.join(e.parentPath || e.path, e.name); return path.relative(site, p) + ' ' + (e.isFile() ? sha(fs.readFileSync(p)) + ' ' + fs.statSync(p).mode : 'dir'); }).sort();
  const run = (command, ...more) => spawnSync(python, [path.join(root, 'deploy/ai-news-look/look_package.py'), command, '--site', site, ...more], { encoding: 'utf8' });
  const names = String(git('ls-tree', '-r', '--name-only', BASE, '--', theme, plugin)).trim().split('\n').filter(f => /\.(php|css|js|json)$/.test(f) && !/threat-map\/|tools\//.test(f) || manifest.files.some(x => x.path === f));
  const step = (r, status, why) => assert.equal(r.status, status, why + '\n' + r.stdout + r.stderr);
  try {
    for (const f of names) put(f, git('show', BASE + ':' + f));
    const before = all();
    step(run('check'), 0, 'the base is recognised');
    step(run('apply', '--backup', path.join(dir, 'b1')), 0, 'installed');
    for (const f of manifest.files) assert.equal(fs.existsSync(path.join(site, f.path)) ? sha(fs.readFileSync(path.join(site, f.path))) : null, f.sha256, f.path);
    assert.match(run('check').stdout, /\d+ files: \d+ installed\r?\n/);
    step(run('apply', '--backup', path.join(dir, 'b1')), 1, 'an old backup is never overwritten');
    const some = theme + 'inc/news.php', data = fs.readFileSync(path.join(site, some));
    put(some, data + '// edited'); step(run('rollback', '--backup', path.join(dir, 'b1')), 1, 'a later edit stops the rollback'); put(some, data);
    step(run('rollback', '--backup', path.join(dir, 'b1')), 0, 'rolled back');
    assert.deepEqual(all(), before, 'the rollback leaves exactly what was there, byte for byte');
    // A server without the plugin gets it, and loses it again.
    fs.rmSync(path.join(site, plugin), { recursive: true });
    const without = all();
    step(run('apply', '--backup', path.join(dir, 'b2')), 0, 'installed without the plugin');
    assert.ok(fs.existsSync(path.join(site, plugin, 'cyberdat-ai-news.php')));
    step(run('rollback', '--backup', path.join(dir, 'b2')), 0, 'rolled back');
    assert.deepEqual(all(), without);
    // Drift stops everything before the first write, also in a file that only goes away.
    for (const f of [some, theme + 'archive-ai_news.php']) {
      const was = fs.readFileSync(path.join(site, f)); put(f, 'edited'); const edited = all();
      step(run('apply', '--backup', path.join(dir, 'b3')), 1, 'drift'); assert.deepEqual(all(), edited); put(f, was);
    }
    console.log('PASS: check, apply, rollback byte for byte (' + names.length + ' files), with and without the plugin, and the refusals');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
