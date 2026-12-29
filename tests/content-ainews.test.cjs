/* AI News on the server: the checks of tests/content-ainews.test.php, and what the installed files may not do by themselves. */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path'), { spawnSync } = require('node:child_process');
const root = path.join(__dirname, '..'), dir = path.join(root, 'wp-content/plugins/cyberdat-content/includes/ainews');
const read = f => fs.readFileSync(path.join(root, f), 'utf8'), php = fs.readdirSync(dir).map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
assert.ok(!/wp_schedule|register_rest_route|wp_ajax_|wp_publish_post|\beval\s*\(|shell_exec|curl_|wp_remote_|sslverify|SSL_VERIFY/i.test(php), 'no timer, no address and no request besides the client of C2');
assert.ok(/class CDCA_AI_HTTP extends CDCA_C2_Vendor_HTTP/.test(php) && !/CyberDat-C2|User-Agent/i.test(php), 'the client keeps its name and its rules');
console.log('PASS: AI News has no way out of its own');
for (const f of ['wp-content/themes/cyberdat/inc/components.php', 'wp-content/themes/cyberdat/inc/news.php']) assert.match(read(f), /cyberdat_clean_picture\(/, f);
assert.match(read('wp-content/themes/cyberdat/single-ai_news.php'), /'words' => true/);
console.log('PASS: lists show the picture without words, the page of the story keeps its cover');
const r = spawnSync('php', [path.join(__dirname, 'content-ainews.test.php')], { encoding: 'utf8' });
if (r.error && r.error.code === 'ENOENT') console.log('SKIP: php is not installed here');
else { assert.equal(r.status, 0, r.stderr || r.stdout); process.stdout.write(r.stdout); }
