/* manifest.json: every file of the plugin with its SHA-256 (LF bytes as stored in git). node build-manifest.cjs [--check] */
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const PLUGIN = 'wp-content/plugins/cyberdat-ai-news';
const dir = path.join(__dirname, '../..', PLUGIN);
const files = fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter(e => e.isFile()).map(e => path.relative(dir, path.join(e.parentPath || e.path, e.name)).replace(/\\/g, '/')).sort()
  .map(file => ({ path: file, sha256: crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, file), 'utf8').replace(/\r\n/g, '\n')).digest('hex') }));
const version = fs.readFileSync(path.join(dir, 'cyberdat-ai-news.php'), 'utf8').match(/^ \* Version: (\S+)/m)[1];
const text = JSON.stringify({ package: 'cyberdat-ai-news/' + version, plugin: PLUGIN, files }, null, 1) + '\n';
const out = path.join(__dirname, 'manifest.json');
if (process.argv.includes('--check')) {
  if (fs.readFileSync(out, 'utf8').replace(/\r\n/g, '\n') !== text) { console.error('manifest.json is out of date'); process.exit(1); }
  console.log('PASS: manifest matches ' + files.length + ' files');
} else { fs.writeFileSync(out, text); console.log(files.length + ' files'); }
