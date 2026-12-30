/*
 * The preview of every tool card shows what its engine really returns for the input on the card.
 * node tests/tool-previews.test.cjs
 */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const theme = path.join(__dirname, '../wp-content/themes/cyberdat');
const read = file => JSON.parse(fs.readFileSync(path.join(theme, 'inc', file), 'utf8'));
const engine = name => require(path.join(theme, 'assets/js', name, 'engine.js'));
const previews = read('tool-previews.json');
const catalog = read('tools-catalog.json');

const text = p => p.input.map(part => (Array.isArray(part) ? part[0] : part)).join('');
const marked = p => p.input.filter(Array.isArray).map(part => part[0]);
/** "<rule> · <severity>" and the title of one finding; `first`: it is also the first one the tool lists. */
const finding = (list, p, first = true) => {
  const id = f => [f.ruleId, f.rule, f.id].find(v => /^[A-Z]+-[A-Z]+-\d+$/.test(v)); // engines name the field differently
  const i = list.findIndex(f => id(f) === p.result.split(' · ')[0]);
  assert.ok(i >= 0, 'rule reported: ' + list.map(id));
  if (first) assert.equal(i, 0, 'the first finding of the tool');
  assert.equal(id(list[i]) + ' · ' + list[i].severity, p.result);
  assert.equal(list[i].title, p.note);
  return list[i];
};

const run = {
  'log-anonymizer': p => {
    const e = engine('log-anonymizer'), r = e.anonymize(text(p), e.defaultOptions());
    assert.equal(r.output, p.result);
    for (const value of marked(p)) assert.ok(!r.output.includes(value));
    assert.equal(Object.values(r.stats).reduce((n, s) => n + s.replacements, 0) + ' values replaced', p.note);
  },
  'prompt-injection-detector': p => {
    const e = engine('prompt-injection-detector'), list = e.analyze(text(p), e.defaultOptions()).findings;
    finding(list, p);
    assert.deepEqual(list.map(f => f.excerpt.match), marked(p));
  },
  'lotl-command-analyzer': p => {
    const binary = engine('lotl-analyzer').analyze(text(p)).commands[0].binaries[0], m = binary.matches[0];
    assert.equal(binary.name.toLowerCase(), marked(p)[0]);
    assert.equal([m.mitre, m.category, m.severity].join(' · '), p.result);
  },
  'mcp-security-checker': p => finding(engine('mcp-checker').analyze(text(p)).findings, p),
  'agent-leak-inspector': p => finding(engine('leak-inspector').audit(text(p)).findings, p),
  'ai-model-bom': p => {
    // The tool is a form: the two lines of the card are its name, version and file fields.
    const [, name, version, file] = text(p).match(/^Model: (\S+) (\S+)\nWeights: (\S+)$/);
    const f = finding(engine('ai-model-bom').build({ model: { name, version }, weights: [{ file }] }).findings, p, false);
    assert.equal(f.evidence, marked(p)[0]);
  },
  'mitre-atlas-mapper': p => {
    const t = engine('atlas-mapper').mapFinding(text(p)).techniques;
    assert.equal(t.length, 1);
    assert.equal(t[0].id + ' · ' + t[0].maturity, p.result);
    assert.equal(t[0].parent.name + ': ' + t[0].name, p.note);
  },
  'prompt-injection-test-bench': p => {
    const e = engine('prompt-injection-test-bench'), set = e.buildSet({ seed: 7, categories: ['direct'] }), test = set.tests[0];
    assert.equal(test.canary, marked(p)[0], 'the code belongs to the generated test');
    const row = e.check(set, { [test.id]: text(p) }).rows[0];
    assert.equal(row.id + ' · ' + row.status, p.result);
    assert.equal(row.categoryLabel, p.note);
  },
  'yara-sigma-validator': p => assert.equal(finding(engine('yara-sigma-validator').validate(text(p)).findings, p).evidence, marked(p)[0]),
  'container-hardening-audit': p => assert.equal(finding(engine('container-hardening-audit').audit(text(p)).findings, p).evidence, marked(p)[0]),
  'email-header-analyzer': p => {
    const e = engine('email-header-analyzer');
    e.loadPSL(fs.readFileSync(path.join(theme, 'assets/js/email-header-analyzer/public_suffix_list.dat'), 'utf8'), {});
    const r = e.analyze(text(p) + '\n\n');
    assert.ok(r.pslLoaded, 'with the public suffix list, as on the page');
    const f = finding(r.findings, p), domain = marked(p)[0].split('@')[1];
    assert.ok(JSON.stringify(f).includes(domain), 'the finding is about the marked address: ' + JSON.stringify(f));
  },
  'cvss-calculator': p => {
    const e = engine('cvss-calculator'), vector = e.parse(text(p));
    assert.ok(vector.ok, JSON.stringify(vector.errors));
    const base = e.score(vector.version, vector.metrics).all[0];
    assert.equal(base.score.toFixed(1) + ' · ' + base.severity, p.result);
    assert.equal('Base score, CVSS ' + vector.version, p.note);
  },
};

assert.deepEqual(Object.keys(previews).sort(), catalog.map(t => t.slug).sort(), 'one preview for every catalogue tool');
for (const { slug } of catalog) {
  const p = previews[slug];
  run[slug](p);
  assert.ok(marked(p).length, slug + ': something is highlighted');
  assert.match(p.question, /\?$/);
  const all = text(p) + ' ' + p.result;
  for (const d of all.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|de|ru|eu)\b/g) || []) assert.match(d, /(^|\.)example\.(com|net|org)$/, slug + ': reserved domain ' + d);
  for (const ip of all.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []) assert.match(ip, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./, slug + ': documentation address ' + ip);
  console.log('PASS: ' + slug + ' preview equals the engine output');
}
console.log('PASS: ' + catalog.length + ' previews, invented data only');
