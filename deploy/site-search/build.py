#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git. build.py [--check]

Every file of the theme that differs from the base, the state after the package guides, with
the SHA-256 it may have on the server now and the one it gets (LF as in git, pictures byte for byte).
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASES = ['71ab32197120f01fa5d6a934c0416408bf55069a']
PARTS = ['wp-content/themes/cyberdat']
# Not changed here; if one of them differs, the package guides is not on the server yet.
SAME = ['wp-content/themes/cyberdat/header.php', 'wp-content/themes/cyberdat/footer.php', 'wp-content/themes/cyberdat/template-parts/components/logo.php', 'wp-content/themes/cyberdat/inc/tools.php', 'wp-content/themes/cyberdat/inc/legal.php', 'wp-content/themes/cyberdat/inc/visitors.php', 'wp-content/themes/cyberdat/inc/news.php', 'wp-content/themes/cyberdat/inc/sections.php', 'wp-content/themes/cyberdat/inc/guides.php', 'wp-content/themes/cyberdat/inc/preview-guard.php', 'wp-content/themes/cyberdat/inc/cvss-lookup.php', 'wp-content/themes/cyberdat/inc/tool-cvss-calculator.php']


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
    return json.dumps({'package': 'site-search-20270102', 'base': BASES[0], 'bases': BASES, 'files': files,
                       'same': [{'path': p, 'sha256': sha(git('show', BASES[0] + ':' + p))} for p in SAME], 'untouched': []}, indent=1) + '\n'


out = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == out, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(out.encode())
print('%d files' % len(json.loads(out)['files']))
