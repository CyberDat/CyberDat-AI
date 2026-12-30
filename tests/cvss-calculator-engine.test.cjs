/*
 * CVSS Calculator engine: the official examples of FIRST, the published tables, wrong vectors, ready sentences.
 * node tests/cvss-calculator-engine.test.cjs
 */
'use strict';
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const theme = path.join(__dirname, '../wp-content/themes/cyberdat');
const dir = path.join(theme, 'assets/js/cvss-calculator');
const e = require(path.join(dir, 'engine.js'));
const official = require(path.join(dir, 'cvss40.js'));
const examples = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/cvss/first-examples.json'), 'utf8'));
let passed = 0;
const pass = name => { passed++; console.log('PASS: ' + name); };
const base = vector => { const p = e.parse(vector); assert.ok(p.ok, vector + ' ' + JSON.stringify(p.errors)); return e.score(p.version, p.metrics); };

// The official code is published as it came. Compared with LF line ends, as git stores it.
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, file), 'utf8').replace(/\r\n/g, '\n')).digest('hex');
const FROZEN = { 'cvss40.js': 'f37de2e2f2714df37bf6e9122a7137b8b8d8350028bb3fd76f83fb9fceb5be4e', 'cvsscalc31.js': '0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb', 'LICENSE-cvss40-BSD-2-Clause.txt': '5d672639189da9bda914dd8c847069cc6959135000b17c45262bb742e5d3b392' };
for (const [file, want] of Object.entries(FROZEN)) { assert.equal(hash(file), want, file + ' is the unmodified official file'); }
pass('the official code and its license are unmodified');

for (const [vector, score] of examples.v31) { assert.equal(base(vector).all[0].score, score, vector); }
pass(examples.v31.length + ' official examples of version 3.1 give the base score of FIRST');
// The page of version 4.0 sets old 3.1 vectors beside the new ones; for those it prints the base score.
const four = examples.v40.filter(x => x[0].startsWith('CVSS:4.0')), three = examples.v40.filter(x => !x[0].startsWith('CVSS:4.0'));
for (const [vector, score] of four) { const all = base(vector).all; assert.equal(all[all.length - 1].score, score, vector); }
for (const [vector, score] of three) { assert.equal(base(vector).all[0].score, score, vector); }
pass(four.length + ' official examples of version 4.0 give the score in the table of FIRST, and so do its ' + three.length + ' vectors of 3.1');

// Our page explains exactly the metrics and values the engine knows.
const metrics = JSON.parse(fs.readFileSync(path.join(theme, 'inc/cvss-metrics.json'), 'utf8'));
for (const version of ['3.1', '4.0']) {
  const known = {}, told = {}, values = {};
  e.METRICS[version].forEach(m => { known[m.key] = m.values.slice().sort().join(); });
  metrics[version].forEach(group => group.parts.forEach(part => part.metrics.forEach(m => {
    values[m.key] = m.same ? Object.assign({ X: m.none }, m.extra, values[m.same]) : m.values;
    told[m.key] = Object.keys(values[m.key]).sort().join();
    assert.ok(m.name && /\?$/.test(m.ask), version + ' ' + m.key + ' has a name and a question');
    for (const [value, text] of Object.entries(values[m.key])) {
      assert.ok(Array.isArray(text) && text.length === 3 && text.every(t => typeof t === 'string' && t.length > 1), `${version} ${m.key}:${value} has a name, a meaning and an example`);
      assert.doesNotMatch(text.join(' '), /[\u0400-\u04FF]/, 'English only');
    }
  })));
  assert.deepEqual(told, known, version + ': every metric and value is explained, and no other');
}
pass('every metric and value of both versions has a meaning and an example');
const table = Object.keys(new official.Vector().metrics ? new official.Vector().metrics : {});
if (table.length) { assert.deepEqual(e.METRICS['4.0'].map(m => m.key), table); pass('metrics of 4.0 stand in the order of the official code'); }

const LOG4SHELL = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H';
for (const raw of [LOG4SHELL, '  "' + LOG4SHELL + '". ', '(' + LOG4SHELL + ')', 'https://example.com/tools/cvss-calculator/#' + LOG4SHELL, 'https://example.com/#' + encodeURIComponent(LOG4SHELL), LOG4SHELL + '/E:X']) { assert.equal(e.parse(raw).vector, LOG4SHELL, raw); }
pass('quotes, brackets, a shared link and metrics that are not defined are read');
const wrong = [
  ['', -1, /Paste a vector first/], ['x'.repeat(1001), -1, /too long/], ['hello', 0, /starts with its version/], ['cvss:3.1/AV:N', 0, /capital letters/],
  ['AV:N/AC:L/Au:N/C:P/I:P/A:P', 0, /version 2\.0/], ['CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 0, /version 3\.0/], ['CVSS:5.0/AV:N', 0, /not covered/],
  [LOG4SHELL.replace('AC:L', 'AC:X'), 2, /not a value of AC\. It can be L or H/], [LOG4SHELL.replace('AV:N', 'AV:n'), 1, /written as AV:N/], [LOG4SHELL.replace('AV:N', 'av:N'), 1, /written as AV/],
  [LOG4SHELL.replace('PR:N', 'PRN'), 3, /one colon/], [LOG4SHELL.replace('PR:N', 'PR:'), 3, /no value/], [LOG4SHELL + '/C:H', 9, /there twice/], [LOG4SHELL + '/', 9, /ends with/], [LOG4SHELL.replace('/PR', '//PR'), 3, /between two slashes/],
  [LOG4SHELL + '/AT:N', 9, /belongs to version 4\.0/], [LOG4SHELL + '/QQ:N', 9, /not a metric of version 3\.1/], [LOG4SHELL.replace('/A:H', ''), -1, /base metric A is missing/], ['CVSS:3.1/AV:N', -1, /AC, PR, UI, S, C, I and A are missing/],
  ['CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 2, /fixed order/]
];
for (const [raw, part, message] of wrong) { const r = e.parse(raw); assert.equal(r.ok, false, raw); assert.ok(r.errors.some(x => x.part === part && message.test(x.message)), raw + ' ' + JSON.stringify(r.errors)); }
pass(wrong.length + ' wrong vectors: the error names the place and what is wrong');

for (const [score, level] of [[0, 'None'], [0.1, 'Low'], [3.9, 'Low'], [4, 'Medium'], [6.9, 'Medium'], [7, 'High'], [8.9, 'High'], [9, 'Critical'], [10, 'Critical']]) { assert.equal(e.severity(score), level); }
pass('levels of the specification');
let sentences = 0;
for (const version of ['3.1', '4.0']) {
  // Every base value once, on top of a flaw with damage and of one without.
  for (const start of [{}, version === '3.1' ? { C: 'H' } : { VC: 'H' }, version === '3.1' ? { C: 'H', I: 'H', A: 'H' } : { VC: 'H', VI: 'H', VA: 'H', SC: 'H', SI: 'H', SA: 'H' }]) for (const m of e.METRICS[version]) for (const v of m.values) {
    const chosen = Object.assign(e.defaults(version), start, { [m.key]: v }), again = e.parse(e.build(version, chosen));
    assert.deepEqual(again.metrics, chosen, 'build and parse agree');
    const r = e.score(version, chosen), said = e.meaning(version, chosen, r), text = said.join(' ');
    assert.ok(r.all.every(x => Number.isFinite(x.score) && x.score >= 0 && x.score <= 10 && x.severity === e.severity(x.score)), e.build(version, chosen));
    assert.ok(said.length <= 2 && said.every(x => /^[A-Z][^{}]*\.$/.test(x)) && !/undefined|null|NaN/.test(text), text); sentences++;
  }
}
pass(sentences + ' vectors: the score is a number from 0 to 10 and has its sentences');
console.log('PASS: CVSS Calculator engine, ' + passed + ' groups');
