/*
 * The PHP and Python tests behind the CVSS Calculator, so that the fast tests run them too, and the words of the tool pages.
 * node tests/cvss-calculator-site.test.cjs
 */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..');
const json = file => JSON.parse(fs.readFileSync(path.join(root, file), 'utf8'));
for (const [program, file] of [['php', 'cvss-calculator.test.php'], ['php', 'tools-catalog.test.php'], ['php', 'tools-staging-canonical-catalog.test.php'], ['python3', 'cvss-calculator-package.test.py']]) {
  const r = spawnSync(program, [path.join(__dirname, file)], { cwd: root, encoding: 'utf8' });
  if (r.error || r.status === 9009 || r.status === 49) { console.log('SKIP: ' + program + ' is not installed here, ' + file); continue; }
  assert.equal(r.status, 0, file + '\n' + r.stdout.slice(-1500) + r.stderr.slice(-1500));
  console.log('PASS: ' + file);
}

const catalog = json('wp-content/themes/cyberdat/inc/tools-catalog.json').map(t => t.slug);
const texts = json('wp-content/themes/cyberdat/inc/tool-search-texts.json'), pages = json('deploy/calculator-and-news/pages.json');
const old = catalog.filter(slug => slug !== 'cvss-calculator').sort();
assert.deepEqual(Object.keys(texts).filter(k => k !== '_note').sort(), old, 'a few lines for each of the 11 older tools');
assert.deepEqual(Object.keys(pages.seo).sort(), old, 'a title and a description for each of the 11 older tools');
// The words the owner asked for, only where the tool does it.
const WORDS = {
  'email-header-analyzer': ['email header analyzer', 'email header checker', 'message header analyzer', 'eml analyzer'], 'mitre-atlas-mapper': ['mitre atlas', 'mitre atlas matrix'],
  'lotl-command-analyzer': ['lolbas', 'living off the land binaries', 'powershell decoder'], 'mcp-security-checker': ['mcp security', 'mcp scanner', 'mcp server security'],
  'prompt-injection-test-bench': ['prompt injection test', 'prompt injection testing'], 'prompt-injection-detector': ['prompt injection detector', 'prompt injection scanner'],
  'agent-leak-inspector': ['system prompt leak', 'system prompt leakage', 'ai agent security'], 'ai-model-bom': ['ai bom', 'ai bill of materials', 'ai sbom'],
  'container-hardening-audit': ['container hardening', 'dockerfile linter', 'docker security scanner'], 'yara-sigma-validator': ['sigma rule converter', 'yara validator'], 'log-anonymizer': ['log sanitizer', 'log scrubber', 'pii redactor']
};
for (const slug of old) {
  const seo = pages.seo[slug], all = [seo.title, seo.description, texts[slug].heading, texts[slug].text].join('\n').toLowerCase();
  for (const word of WORDS[slug]) { assert.ok(all.includes(word), slug + ': ' + word); assert.ok(all.split(word).length - 1 <= 6, slug + ': "' + word + '" is not stuffed'); }
  assert.ok(texts[slug].text.split(/\s+/).length <= 90, slug + ': a few lines');
}
for (const [slug, seo] of Object.entries({ ...pages.seo, 'cvss-calculator': pages.page.seo })) {
  assert.ok(seo.title.length <= 60 && seo.title.endsWith(' | CyberDat'), slug + ': title of at most 60 characters');
  assert.ok(seo.description.length >= 120 && seo.description.length <= 160, slug + ': description of 120 to 160 characters');
}
assert.equal(new Set(Object.values(pages.seo).map(s => s.title)).size, 11, 'every title is its own');
console.log('PASS: search words, titles and descriptions of ' + catalog.length + ' tools');

const engine = require(path.join(root, 'wp-content/themes/cyberdat/assets/js/cvss-calculator/engine.js'));
let shown = 0;
for (const [, vector, score, level] of pages.page.examples.matchAll(/(CVSS:\S+)\s+([\d.]+) (\w+)/g)) {
  const p = engine.parse(vector), r = engine.score(p.version, p.metrics);
  assert.deepEqual([r.score.toFixed(1), r.severity], [score, level], vector); shown++;
}
assert.equal(shown, 4);
for (const q of pages.page.questions) { assert.ok(pages.page.faq.includes('<h3>' + q.question + '</h3><p>' + q.answer + '</p>'), 'the FAQ of the page and of its schema are the same'); }
console.log('PASS: the examples of the page have the scores of the calculator');

const { calculator } = require(path.join(root, 'wp-content/themes/cyberdat/assets/js/threat-analytics.js'));
const V = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
assert.equal(calculator('https://site.example/tools/cvss-calculator/', V), 'https://site.example/tools/cvss-calculator/#' + V);
for (const [page, vector] of [['', V], [undefined, V], ['/x/', null], ['/x/', undefined], ['/x/', V.replace('3.1', '3.0')], ['/x/', 'AV:N/AC:L/Au:N/C:P/I:P/A:P'], ['/x/', V + '"onclick=']]) { assert.equal(calculator(page, vector), ''); }
console.log('PASS: a record without a readable vector keeps its score as text');
