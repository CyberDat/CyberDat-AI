/* "Am I affected?" search logic without a browser: node tests/exposure-search.test.cjs */
'use strict';
const assert = require('assert/strict');
const { parse, search, summary } = require('../wp-content/themes/cyberdat/assets/js/exposure.js');
const index = {
  catalog: '2026.11.06', stale: false,
  kev: [
    ['Microsoft', 'Exchange Server', 'Microsoft Exchange Server Remote Code Execution Vulnerability', 'CVE-2026-10001', '2026-11-01', 1],
    ['Microsoft', 'Windows', 'Microsoft Windows Privilege Escalation Vulnerability', 'CVE-2026-10002', '2026-11-05', 0],
    ['Drupal', 'Core', 'Drupal Core Installer Vulnerability', 'CVE-2026-10003', '2026-11-03', 0],
    ['Zoho', 'ManageEngine', 'Zoho ManageEngine Vulnerability', 'CVE-2025-10004', '2025-01-01', 0],
  ],
  stories: [['Drupal sites can be taken over', 'https://example.org/a', '2026-11-04']],
  advisories: [['Exchange Server update', 'https://example.org/b', '2026-11-02']],
};
const ids = query => search(index, query).kev.map(row => row[3]);
const cases = [
  ['product and version', () => { assert.deepEqual(ids('Drupal 11.4.9'), ['CVE-2026-10003']); assert.equal(search(index, 'Drupal 11.4.9').version, '11.4.9'); assert.equal(search(index, 'Drupal 11.4.9').stories.length, 1); }],
  ['all words must match', () => { assert.deepEqual(ids('microsoft exchange server 2019'), ['CVE-2026-10001']); assert.deepEqual(ids('drupal exchange'), []); }],
  ['newest first', () => assert.deepEqual(ids('microsoft'), ['CVE-2026-10002', 'CVE-2026-10001'])],
  ['a word matches only from its start', () => { assert.deepEqual(ids('change'), []); assert.deepEqual(ids('exch'), ['CVE-2026-10001']); assert.deepEqual(ids('ex'), []); }],
  ['CVE id in any case, inside a sentence', () => assert.deepEqual(ids('is cve-2025-10004 bad?'), ['CVE-2025-10004'])],
  ['a version or filler alone is not searchable', () => { for (const q of ['11.4.9', 'v2', 'the version', '...']) assert.equal(search(index, q).searchable, false, q); }],
  ['accents and case do not matter', () => assert.deepEqual(parse('DRÚPAL').terms, ['drupal'])],
  ['the NVD records: every word, the newest first', () => { assert.deepEqual(nvd('bouncy castle'), ['CVE-2026-20005', 'CVE-2026-20002']); assert.deepEqual(nvd('Smart Gallery 1.0'), ['CVE-2026-20004']); assert.equal(search(full, 'Smart Gallery 1.0').version, '1.0'); }],
  ['a number is found as it is, and no other', () => { assert.deepEqual(nvd('cve-2026-20004'), ['CVE-2026-20004']); assert.deepEqual(nvd('CVE-2026-2000'), []); }],
  ['a CVE of both lists stands once, in KEV, with the score of NVD', () => {
    const found = search(full, 'CVE-2026-10001'); assert.deepEqual([found.kev.length, found.nvd.length, found.rating('CVE-2026-10001')], [1, 0, ['9.8', '3.1', 'CVSS:3.1/x']]);
    const words = search(full, 'deserialization'); assert.deepEqual([words.kev.map(row => row[3]), words.nvd], [['CVE-2026-10001'], []], 'found by the words of its NVD description');
    assert.equal(found.rating('CVE-2026-10002'), null);
  }],
  ['what is said: a number for everything, the kinds in the order of the list', () => {
    assert.equal(summary(full, search(full, 'server')), '4 matches: 1 known exploited (CISA KEV), 1 other CVE, 1 article, 1 advisory.');
    assert.equal(summary(full, search(full, 'bouncy castle')), '2 matches: 2 CVEs.');
    assert.equal(summary(full, search(full, 'CVE-2026-20004')), '1 match: 1 CVE.');
  }],
  ['nothing found is never called safe', () => {
    assert.equal(summary(full, search(full, 'Zzqx Frobnicator')), 'No match in CISA KEV or in the latest 4 CVEs. That does not mean you are safe: older CVEs are not in this list.');
    assert.equal(summary(full, search(full, 'CVE-2019-0708')), 'CVE-2019-0708 is not in our list of the latest 4 CVEs. Look at the official record:');
    assert.equal(summary(full, search(full, '1.0')), 'Add a product or vendor name: a version alone is not enough.');
    assert.match(summary({ ...full, kev: [] }, search({ ...full, kev: [] }, 'zzqx')), /cannot tell/);
  }],
  ['without the Research tables it works as before', () => {
    assert.match(summary(index, search(index, 'zzqx')), /^No match in CISA KEV 2026\.11\.06 \(4 entries\)\. That does not mean you are safe: the catalogue lists only flaws with confirmed exploitation\.$/);
    assert.match(summary({ ...index, stale: true }, search(index, 'zzqx')), /not updated recently/);
    assert.equal(search({ ...index, nvd: [], ratings: [] }, 'drupal').kev.length, 1);
  }],
  ['ten thousand records: the first search under half a second', () => {
    const big = { ...full, nvd: Array.from({ length: 10000 }, (_, i) => ['CVE-2026-' + (30000 + i), `Product ${i} before 1.${i} allows remote attackers to run code by a crafted request to the management interface of the device, as exploited`, '2026-11-01', 0]) };
    const start = performance.now(); assert.equal(search(big, 'crafted management').nvd.length, 10000); const first = performance.now() - start; assert.ok(first < 500, String(first));
  }],
];
const full = { ...index, kev: index.kev, stories: [...index.stories, ['Our server room', 'https://example.org/c', '2026-11-04']], ratings: [['5.3', '4.0', ''], ['9.8', '3.1', 'CVSS:3.1/x']], nvd: [
  ['CVE-2026-20005', 'Bouncy Castle for Java accepts a wrong signature', '2026-11-05', 0], ['CVE-2026-20004', 'A flaw in Smart Gallery 1.0 on any server…', '2026-11-04', -1],
  ['CVE-2026-20002', 'The library Bouncy Castle reads beyond a buffer', '2026-11-02', 1], ['CVE-2026-10001', 'Deserialization of untrusted data', '2026-11-01', 1] ] };
const nvd = query => search(full, query).nvd.map(row => row[0]);
for (const [name, run] of cases) { run(); console.log('PASS: ' + name); }
