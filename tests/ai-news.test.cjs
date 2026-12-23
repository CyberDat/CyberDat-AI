/* AI News plugin: package manifest, document rules, and no way to publish or fetch by itself. node tests/ai-news.test.cjs */
'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), dir = path.join(root, 'wp-content/plugins/cyberdat-ai-news');
for (const build of ['deploy/ai-news', 'deploy/theme-redesign']) {
  const r = spawnSync(process.execPath, [path.join(root, build, 'build-manifest.cjs'), '--check'], { encoding: 'utf8' });
  // The theme manifest compares with an old commit, which a shallow checkout does not have.
  if (build === 'deploy/theme-redesign' && /bad object|unknown revision|bad revision/.test(r.stderr)) { console.log('SKIP: ' + build + ' needs the full history'); continue; }
  assert.equal(r.status, 0, build + ': ' + r.stderr); console.log(build + ' ' + r.stdout.trim());
}
const php = fs.readdirSync(dir, { recursive: true }).filter(f => f.endsWith('.php')).map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
assert.ok(!/wp_remote_|curl_|file_get_contents|fsockopen|wp_schedule|register_rest_route|wp_ajax_|wp_publish_post|\beval\s*\(|shell_exec|\$wpdb/.test(php), 'no requests, jobs, routes or direct queries');
console.log('PASS: the plugin has no network access, cron job, route or publishing call');
const theme = ['archive-ai_news.php', 'taxonomy-ai_topic.php', 'single-ai_news.php', 'inc/ai-news.php', ...fs.readdirSync(path.join(root, 'wp-content/themes/cyberdat/template-parts/ai-news')).map(f => 'template-parts/ai-news/' + f)].map(f => fs.readFileSync(path.join(root, 'wp-content/themes/cyberdat', f), 'utf8')).join('\n');
assert.ok(!/Coder-32B|Vision-S|Frontier-X|Speech-2|Embed-Large|sample data|09:42|14 stories/i.test(theme), 'nothing of the mockup');
console.log('PASS: no figure or event of the mockup in the templates');
const unit = spawnSync('php', [path.join(__dirname, 'ai-news.test.php')], { encoding: 'utf8' });
if (unit.error && unit.error.code === 'ENOENT') console.log('SKIP: php is not installed here');
else { assert.equal(unit.status, 0, unit.stderr || unit.stdout); process.stdout.write(unit.stdout); }

// Install and roll back in a temporary plugins directory.
const os = require('os');
const python = [process.env.PYTHON, 'python3'].filter(Boolean).find(p => spawnSync(p, ['--version']).status === 0);
if (!python) console.log('SKIP: python3 is not installed here');
else {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-ai-news-')), plugins = path.join(tmp, 'plugins'), target = path.join(plugins, 'cyberdat-ai-news');
  const run = (command, backup) => spawnSync(python, [path.join(root, 'deploy/ai-news/plugin_package.py'), command, '--plugins', plugins, ...(backup ? ['--backup', path.join(tmp, backup)] : [])], { encoding: 'utf8' });
  fs.mkdirSync(plugins);
  assert.equal(run('apply', 'b1').status, 0);
  assert.match(run('check').stdout, /: installed/);
  assert.equal(fs.readdirSync(target, { recursive: true }).filter(f => f.endsWith('.php')).length, 4);
  assert.equal(run('rollback', 'b1').status, 0);
  assert.deepEqual(fs.readdirSync(plugins), []);
  fs.mkdirSync(target); fs.writeFileSync(path.join(target, 'old.php'), 'old');
  assert.equal(run('apply', 'b2').status, 0);
  fs.appendFileSync(path.join(target, 'cyberdat-ai-news.php'), '// edit');
  assert.equal(run('rollback', 'b2').status, 1, 'an edited plugin stops the rollback');
  fs.copyFileSync(path.join(dir, 'cyberdat-ai-news.php'), path.join(target, 'cyberdat-ai-news.php'));
  fs.writeFileSync(path.join(target, 'cyberdat-ai-news.php'), fs.readFileSync(path.join(target, 'cyberdat-ai-news.php'), 'utf8').replace(/\r\n/g, '\n'));
  assert.equal(run('rollback', 'b2').status, 0);
  assert.deepEqual([fs.readdirSync(plugins), fs.readFileSync(path.join(target, 'old.php'), 'utf8')], [['cyberdat-ai-news'], 'old']);
  fs.rmSync(tmp, { recursive: true });
  console.log('PASS: package installed and rolled back, new and over an older version (' + process.platform + ')');
}
