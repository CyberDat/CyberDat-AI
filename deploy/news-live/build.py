#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git.

  build.py [--check]     every file of the theme and of the analytics plugin that differs from BASE, with both SHA-256 (LF as in git)
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PARTS = ('wp-content/plugins/cyberdat-threat-analytics', 'wp-content/themes/cyberdat')
BASE = '6011d9d0c8ba9609a397ef06054102f4eeb2668b'
# the owner's header, animated logo (its styles are in design.css) and footer
SAME = ['header.php', 'footer.php', 'template-parts/components/logo.php', 'assets/css/design.css']


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest():
    rows = [line.split('\t') for line in git('diff', '--name-status', '--no-renames', BASE, '--', *PARTS).decode().splitlines()]
    rows += [['A', p] for p in git('ls-files', '--others', '--exclude-standard', '--', *PARTS).decode().splitlines()]
    files = []
    for status, path in sorted(rows, key=lambda r: r[1]):
        assert status in 'AM', 'a removed file is not supported: ' + path
        assert not path.endswith(('.woff2', '.png', '.webp', '.ico', '.jpg')), 'text files only: ' + path
        files.append({'path': path, 'base_sha256': None if status == 'A' else sha(git('show', BASE + ':' + path)), 'sha256': sha((ROOT / path).read_bytes().replace(b'\r\n', b'\n'))})
    same = [{'path': PARTS[1] + '/' + p, 'sha256': sha(git('show', BASE + ':' + PARTS[1] + '/' + p))} for p in SAME if git('ls-tree', BASE, '--', PARTS[1] + '/' + p)]
    return json.dumps({'package': 'news-live-20261227', 'base_commit': BASE, 'files': files, 'untouched': same}, indent=1) + '\n'


text = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == text, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(text.encode())
print('%d files, %d untouched' % (len(json.loads(text)['files']), len(json.loads(text)['untouched'])))
