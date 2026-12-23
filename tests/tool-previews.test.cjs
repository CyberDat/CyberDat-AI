/* The three tool card previews show what the engines really return: node tests/tool-previews.test.cjs */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const theme = path.join(__dirname, '../wp-content/themes/cyberdat');
const php = fs.readFileSync(path.join(theme, 'inc/tool-previews.php'), 'utf8');
const catalog = JSON.parse(fs.readFileSync(path.join(theme, 'inc/tools-catalog.json'), 'utf8'));
const engine = name => require(path.join(theme, 'assets/js', name, 'engine.js'));
const preview = slug => {
  const block = php.slice(php.indexOf('$previews')).match(new RegExp(`'${slug}'\\s*=> array\\(\\s*'input'\\s*=> array\\((.*)\\),\\s*'result' => '([^']*)',\\s*'note'\\s*=> (?:__\\( )?'([^']*)'`));
  assert.ok(block, slug + ': preview found');
  const parts = [...block[1].matchAll(/array\( '([^']*)' \)|'([^']*)'/g)];
  return { input: parts.map(p => p[1] ?? p[2]).join(''), marked: parts.filter(p => p[1] !== undefined).map(p => p[1]), result: block[2], note: block[3] };
};
const run = {
  'log-anonymizer': p => {
    const e = engine('log-anonymizer'), r = e.anonymize(p.input, e.defaultOptions());
    assert.equal(r.output, p.result);
    for (const value of p.marked) assert.ok(!r.output.includes(value));
    assert.equal(Object.values(r.stats).reduce((n, s) => n + s.replacements, 0) + ' values replaced', p.note);
  },
  'prompt-injection-detector': p => {
    const e = engine('prompt-injection-detector'), found = e.analyze(p.input, e.defaultOptions()).findings;
    assert.deepEqual(found.map(f => f.excerpt.match), p.marked);
    assert.equal(found[0].ruleId + ' · ' + found[0].severity, p.result);
    assert.equal(found[0].title, p.note);
  },
  'lotl-command-analyzer': p => {
    const binary = engine('lotl-analyzer').analyze(p.input).commands[0].binaries[0];
    assert.equal(binary.name.toLowerCase(), p.marked[0]);
    const m = binary.matches[0];
    assert.equal([m.mitre, m.category, m.severity].join(' · '), p.result);
  },
};
for (const [slug, test] of Object.entries(run)) { test(preview(slug)); console.log('PASS: ' + slug + ' preview equals the engine output'); }
for (const tool of catalog) assert.match(php, new RegExp(`'${tool.slug}'\\s*=> __\\( '[^']+\\?'`), tool.slug + ': has a question');
console.log('PASS: every catalogue tool has its question');
