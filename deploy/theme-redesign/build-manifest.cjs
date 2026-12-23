/* manifest.json: every theme file the redesign adds or changes, with the SHA-256 of the original and of the new version
 * (LF bytes as stored in git). node build-manifest.cjs [--check] */
'use strict';
const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const ROOT = path.join(__dirname, '../..');
const THEME = 'wp-content/themes/cyberdat';
const BASE = 'e7810914ee46946cab3a1dc5c636c2b3ea1e0b1f';
const git = (...args) => execFileSync('git', args, { cwd: ROOT, maxBuffer: 1 << 26 });
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const binary = file => /\.(png|ico|webp|jpe?g|woff2)$/.test(file);
const lf = data => Buffer.from(data.toString('latin1').replace(/\r\n/g, '\n'), 'latin1');

const names = git('diff', '--name-status', '--no-renames', BASE, '--', THEME).toString().trim().split('\n').map(l => l.split('\t'));
const untracked = git('ls-files', '--others', '--exclude-standard', '--', THEME).toString().trim().split('\n').filter(Boolean).map(f => ['A', f]);
const files = [...names, ...untracked].map(([status, file]) => {
  if (!['A', 'M'].includes(status)) throw new Error('unexpected ' + status + ' ' + file);
  const data = fs.readFileSync(path.join(ROOT, file));
  return { path: file.slice(THEME.length + 1), status: status === 'A' ? 'added' : 'modified', base_sha256: status === 'A' ? null : sha(git('show', BASE + ':' + file)), sha256: sha(binary(file) ? data : lf(data)), text: !binary(file) };
}).sort((a, b) => (a.path < b.path ? -1 : 1));
const manifest = { package: 'theme-redesign/4', theme: THEME, base_commit: BASE, base_branch: 'snapshot/staging-theme-20261124', functions_line: "require_once __DIR__ . '/inc/redesign.php';", files };
const text = JSON.stringify(manifest, null, 1) + '\n';
const out = path.join(__dirname, 'manifest.json');
if (process.argv.includes('--check')) {
  if (fs.readFileSync(out, 'utf8').replace(/\r\n/g, '\n') !== text) { console.error('manifest.json is out of date'); process.exit(1); }
  console.log('PASS: manifest matches ' + files.length + ' files');
} else { fs.writeFileSync(out, text); console.log(files.length + ' files, ' + files.filter(f => f.status === 'added').length + ' added'); }
