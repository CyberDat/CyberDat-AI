#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git. build.py [--check]

Every file of the plugin cyberdat-content that differs from the base, the state on staging after the package calculator-and-news, with
the SHA-256 it may have on the server now and the one it gets (LF as in git, pictures byte for byte).
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASES = ['9e72a3fd979c7d691e8bc378cc115ba8b4c18341']
PARTS = ['wp-content/plugins/cyberdat-content']
# Not changed here; if one of them differs, the package ai-news-full is not on the server yet.
SAME = ['wp-content/plugins/cyberdat-content/includes/ainews/store.php', 'wp-content/plugins/cyberdat-content/includes/c2/bootstrap.php']


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text(data):
    """A Windows checkout may hold CRLF; binary files stay as they are."""
    return data if b'\0' in data else data.replace(b'\r\n', b'\n')


def manifest():
    trees = [set(git('ls-tree', '-r', '--name-only', base, *(p + '/' for p in PARTS)).decode().splitlines()) for base in BASES]
    now = {p for p in git('ls-files', '--cached', '--others', '--exclude-standard', *PARTS).decode().splitlines() if (ROOT / p).is_file()}
    changed = {p for base in BASES for p in git('diff', '--name-only', base, '--', *PARTS).decode().splitlines()} | (now - trees[0])
    files = []
    for path in sorted(changed):
        assert path in now, 'this package removes nothing: ' + path
        known = [sha(git('show', base + ':' + path)) if path in tree else None for base, tree in zip(BASES, trees)]
        files.append({'path': path, 'known': list(dict.fromkeys(known)), 'sha256': sha(text((ROOT / path).read_bytes()))})
    return json.dumps({'package': 'cover-logos-20261230', 'base': BASES[0], 'bases': BASES, 'files': files,
                       'same': [{'path': p, 'sha256': sha(git('show', BASES[0] + ':' + p))} for p in SAME], 'untouched': []}, indent=1) + '\n'


out = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == out, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(out.encode())
print('%d files' % len(json.loads(out)['files']))
