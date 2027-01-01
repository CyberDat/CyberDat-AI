/*
 * The News package: its files and those it must not touch, installation and rollback on a copy, the script of the live lists, and
 * the PHP tests of the parts it changes. node tests/news-live.test.cjs   (php and python3 are used where they exist)
 */
'use strict';
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), theme = 'wp-content/themes/cyberdat/';
const text = f => fs.readFileSync(path.join(root, f), 'utf8').replace(/\r\n/g, '\n');
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const manifest = JSON.parse(text('deploy/news-live/manifest.json'));

// A file that a later package (deploy/ai-news-full, then deploy/calculator-and-news) changes is one of the states that package starts from.
const later = name => JSON.parse(text('deploy/' + name + '/manifest.json')).files.map(f => [f.path, f.known]);
const next = new Map([...later('legal-pages').filter(([file]) => file.endsWith('/footer.php')), ...later('calculator-and-news'), ...later('ai-news-full')]);
for (const f of [...manifest.files, ...manifest.untouched]) assert.ok((next.get(f.path) || [sha(text(f.path))]).includes(f.sha256), f.path + ' is the file of the manifest');
for (const f of ['header.php', 'footer.php', 'template-parts/components/logo.php', 'assets/css/design.css']) {
  assert.ok(manifest.untouched.some(x => x.path === theme + f) && !manifest.files.some(x => x.path === theme + f), f + ' stays as it is');
}
assert.ok(manifest.files.every(f => f.path.startsWith(theme)), 'only the theme and the analytics plugin');
console.log('PASS: ' + manifest.files.length + ' files of the package; header, footer, logo and its styles untouched');

const { showCve } = require('../' + theme + 'assets/js/threat-analytics.js');
assert.equal(showCve({ id:'CVE-2026-1234', title:'CVE-2026-1234' }),false);
assert.equal(showCve({ id:'CVE-2026-1234', title:'Details for cve-2026-1234: flaw' }),false);
assert.equal(showCve({ id:'CVE-2026-1234', title:'A router flaw' }),true);
assert.equal(showCve({ id:'CVE-2026-1234', title:'CVE-2026-12345 is another CVE' }),true);

// The script of the live lists.
const { ago, next: step, clean, row } = require('../' + theme + 'assets/js/live-feed.js');
const now = Date.UTC(2026, 11, 27, 12) / 1000;
for (const [age, dated, want] of [[20, false, 'just now'], [725, false, '12 min ago'], [10860, false, '3 h ago'], [86399, false, '23 h ago'], [86400, false, 'Dec 26'], [43200, true, 'Dec 27'], [-60, false, 'Dec 27']]) assert.equal(ago(now - age, dated, now), want);
assert.deepEqual([step(0, 20, 5), step(15, 20, 5), step(1, 20, 5), step(0, 5, 5), step(0, 3, 5)], [{ top: 15, jump: true }, { top: 14, jump: false }, { top: 0, jump: false }, { top: 0, jump: false }, { top: 0, jump: false }]);
const good = { id: 'nvd:1', tone: 'cve', source: 'NVD', title: '<b>x</b>', text: 'y', url: 'https://example.org/', time: now, dated: false };
assert.deepEqual(clean([good, { ...good, url: 'javascript:alert(1)' }, { ...good, title: '' }, { ...good, tone: 'x" onload' }, { ...good, time: '1' }, null, 'x']), [good]);
assert.deepEqual([clean(null), clean({}), clean(Array(50).fill(good)).length], [[], [], 20]);
const doc = { createElement: tag => ({ tag, dataset: {}, children: [], setAttribute() {}, append(...n) { this.children.push(...n); } }) };
const a = row(doc, good).children[0];
assert.ok(a.children[1].children[0].textContent === '<b>x</b>' && a.href === good.url && a.children[2].dateTime === '2026-12-27T12:00:00Z');
assert.equal(row(doc, { ...good, dated: true }).children[0].children[2].dateTime, '2026-12-27');
assert.ok(manifest.untouched.some(x => x.path === 'wp-content/plugins/cyberdat-threat-analytics/live.php'), 'live.php of staging stays as it is');
assert.ok(!manifest.files.some(x => /threat-map|flags|maps\/|\/tools\/|tool-|owasp|functions\.php/.test(x.path)), 'map, flags and tools are not part of the package');
for (const f of ['live-feed.js', 'news.js', 'threat-analytics.js']) assert.ok(!/innerHTML|insertAdjacentHTML|document\.write/.test(text(theme + 'assets/js/' + f)), f + ' inserts text only');
console.log('PASS: times, the walk of the window, rejected records, text only');

const php = f => {
  const r = spawnSync('php', [path.join(__dirname, f)], { encoding: 'utf8', maxBuffer: 1 << 26 });
  if (r.error && r.error.code === 'ENOENT') return console.log('SKIP: php is not installed here, ' + f);
  assert.equal(r.status, 0, f + '\n' + (r.stderr + r.stdout).slice(-1500));
  console.log(r.stdout.trim().split('\n').pop());
};
['live-feed-fresh.test.php', 'live-feed-no-plugin.test.php', 'news-address.test.php', 'theme-news.test.php', 'theme-signals.test.php', 'analytics-query.test.php', 'threat-pulse.test.php', 'threat-page.test.php', 'threat-dashboard.test.php'].forEach(php);

for (const scenario of ['mix','fill-nvd','fill-other','kev','stale']) {
  const r = spawnSync('php', [path.join(__dirname, 'live-feed-mix.test.php'), scenario], {encoding:'utf8'});
  assert.equal(r.status, 0, r.stderr + r.stdout);
  console.log(r.stdout.trim());
}

// Installation and rollback on a copy of the server state: theme 6011d9d, plugin 2.1.1, threat map and tools (base_commits). A shallow
// checkout does not have these commits.
const python = [process.env.PYTHON, 'python3', 'python'].filter(Boolean).find(p => /^Python 3/.test(spawnSync(p, ['--version'], { encoding: 'utf8' }).stdout || ''));
const git = (...a) => { const r = spawnSync('git', ['-C', root, ...a], { maxBuffer: 1 << 26 }); return r.status ? null : r.stdout; };
const tree = String((manifest.base_commits.length === 1 ? git('rev-parse', manifest.base_commits[0] + '^{tree}') : git('merge-tree', '--write-tree', ...manifest.base_commits)) || '').trim();
const old = f => git('show', tree + ':' + f);
const AFTER = '4d205b8c3ebbbb8ebff516ffa43828c3457ad1c9'; // the commit of this package: its files, before later packages
if (!python || !/^[0-9a-f]{40}$/.test(tree) || !git('cat-file', '-e', AFTER)) console.log('SKIP: installation on a copy needs python3 and the base commits');
else {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-news-')), site = path.join(dir, 'site'), backup = path.join(dir, 'backup');
  const put = (f, data) => { fs.mkdirSync(path.dirname(path.join(site, f)), { recursive: true }); fs.writeFileSync(path.join(site, f), data); };
  const all = () => fs.readdirSync(site, { recursive: true, withFileTypes: true }).filter(e => e.isFile()).map(e => { const p = path.join(e.parentPath || e.path, e.name); return path.relative(site, p) + ' ' + sha(fs.readFileSync(p)); }).sort();
  const source = path.join(dir, 'source');
  for (const f of manifest.files) { fs.mkdirSync(path.dirname(path.join(source, f.path)), { recursive: true }); fs.writeFileSync(path.join(source, f.path), git('show', AFTER + ':' + f.path)); }
  const run = (command, ...more) => spawnSync(python, [path.join(root, 'deploy/news-live/news_package.py'), command, '--site', site, '--source', source, ...more], { encoding: 'utf8' });
  try {
    for (const f of [...manifest.files.filter(x => x.base_sha256), ...manifest.untouched, ...['functions.php', 'inc/threat-map.php', 'template-parts/threat-map.php'].map(f => ({ path: theme + f }))]) put(f.path, old(f.path));
    const before = all();
    assert.equal(run('check').status, 0);
    let r = run('apply', '--backup', backup);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    for (const f of manifest.files) assert.equal(sha(fs.readFileSync(path.join(site, f.path))), f.sha256);
    assert.equal(run('apply', '--backup', backup).status, 1, 'an old backup is never overwritten');
    const some = manifest.files.find(f => f.base_sha256).path, data = fs.readFileSync(path.join(site, some));
    put(some, data + '// edited'); assert.equal(run('rollback', '--backup', backup).status, 1, 'a later edit stops the rollback'); put(some, data);
    r = run('rollback', '--backup', backup);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual(all(), before, 'the rollback leaves exactly what was there');
    put(manifest.files.find(x => x.base_sha256).path, 'edited');
    const edited = all();
    assert.equal(run('apply', '--backup', backup + '2').status, 1);
    assert.deepEqual(all(), edited, 'a file edited on the server stops the installation before anything is written');
    console.log('PASS: check, apply, rollback and both refusals on a copy');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
