#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git. build.py [--check]

Every file of the theme and of the plugin cyberdat-threat-analytics that differs from the base, the accepted state after the package
ai-news-full, with the SHA-256 it has on the server now and the one it gets (LF as in git).
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = '49da31a758a6c4af5c8c48ecbf3d91f7a9625254'
PARTS = ['wp-content/themes/cyberdat', 'wp-content/plugins/cyberdat-threat-analytics']
# Not changed here; if one of them differs, the package ai-news-full is not on the server yet.
SAME = ['wp-content/themes/cyberdat/inc/news.php', 'wp-content/themes/cyberdat/inc/ai-news.php', 'wp-content/themes/cyberdat/single-post.php']


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text(data):
    """A Windows checkout may hold CRLF; binary files stay as they are."""
    return data if b'\0' in data else data.replace(b'\r\n', b'\n')


def manifest():
    base = set(git('ls-tree', '-r', '--name-only', BASE, *(p + '/' for p in PARTS)).decode().splitlines())
    now = {p for p in git('ls-files', '--cached', '--others', '--exclude-standard', *PARTS).decode().splitlines() if (ROOT / p).is_file()}
    changed = set(git('diff', '--name-only', BASE, '--', *PARTS).decode().splitlines()) | (now - base)
    files = []
    for path in sorted(changed):
        assert path in now, 'this package removes nothing: ' + path
        old, new = sha(git('show', BASE + ':' + path)) if path in base else None, sha(text((ROOT / path).read_bytes()))
        if old != new:
            files.append({'path': path, 'known': [old], 'sha256': new})
    return json.dumps({'package': 'cvss-calculator-20261230', 'base': BASE, 'files': files,
                       'same': [{'path': p, 'sha256': sha(git('show', BASE + ':' + p))} for p in SAME if p in base], 'untouched': []}, indent=1) + '\n'


out = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == out, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(out.encode())
print('%d files' % len(json.loads(out)['files']))
