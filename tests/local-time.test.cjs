/* The time of a story on the reader's clock. node tests/local-time.test.cjs starts itself again in the time zones it needs. */
'use strict';
const assert = require('assert/strict'), fs = require('fs'), path = require('path');
const { spawnSync } = require('child_process');
const file = path.join(__dirname, '../wp-content/themes/cyberdat/assets/js/local-time.js');
const zones = {
  'Europe/Berlin': ['Today 17:20', 'Today 00:30', 'Yesterday 23:59', 'Dec 29', 'Jan 1'],
  UTC: ['Today 16:20', 'Yesterday 23:30', 'Yesterday 22:59', 'Dec 29', 'Dec 31, 2025'],
  'Asia/Tokyo': ['Today 01:20', 'Yesterday 08:30', 'Yesterday 07:59', 'Dec 30, 2026', 'Jan 1, 2026'],
};
if (!process.env.ZONE) {
  for (const zone of Object.keys(zones)) {
    const r = spawnSync(process.execPath, [__filename], { env: { ...process.env, TZ: zone, ZONE: zone }, encoding: 'utf8' });
    assert.equal(r.status, 0, zone + '\n' + r.stderr);
  }
  console.log('PASS local-time: Berlin, UTC and Tokyo; a translated page is left alone');
  return;
}
const { words, start } = require(file);
const now = new Date('2026-12-31T16:30:00Z');
const times = ['2026-12-31T16:20:00Z', '2026-12-30T23:30:00Z', '2026-12-30T22:59:00Z', '2026-12-29T15:00:00Z', '2025-12-31T23:30:00Z'];
assert.deepEqual(times.map(t => words(new Date(t), now)), zones[process.env.ZONE]);
// The script writes once; what a translator makes of it stays as long as the words are the same.
let tick; const intervals = global.setInterval; global.setInterval = f => { tick = f; };
const element = { dateTime: '2025-06-01T16:20:00Z', textContent: 'Jun 1, 2025' }, broken = { dateTime: 'x', textContent: 'as it was' };
start({ hidden: false, querySelectorAll: () => [element, broken], addEventListener() {} });
global.setInterval = intervals;
assert.match(element.textContent, /^Jun \d, 2025$/);
element.textContent = 'translated'; tick();
assert.equal(element.textContent, 'translated');
assert.equal(broken.textContent, 'as it was');
assert.ok(!/innerHTML/.test(fs.readFileSync(file, 'utf8')));
