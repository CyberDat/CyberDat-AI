/* "Am I affected?" search logic without a browser: node tests/exposure-search.test.cjs */
'use strict';
const assert = require('assert/strict');
const { parse, search } = require('../wp-content/themes/cyberdat/assets/js/exposure.js');
const index = {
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
];
for (const [name, run] of cases) { run(); console.log('PASS: ' + name); }
