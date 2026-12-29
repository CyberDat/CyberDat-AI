#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git.

  build.py [--check]     every file of the theme and of the analytics plugin that this package changes, with both SHA-256 (LF as in git)

The base is what stands on staging: the merge of SERVER[0] (theme 6011d9d and the plugin 2.1.1 of staging) with SERVER[1] (threat map
and tools). Git writes that merge as a tree, without a commit; the files that came with the two commits are not part of the package.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PARTS = ('wp-content/plugins/cyberdat-threat-analytics', 'wp-content/themes/cyberdat')
SERVER = ('165c7e436faed55b00ea26c53f8453bb9b6a6849', '1c4b6caecc9da2cb2b2858091be586672ae41928')
# the owner's header, animated logo (its styles are in design.css) and footer
SAME = [PARTS[1] + '/' + p for p in ('header.php', 'footer.php', 'template-parts/components/logo.php', 'assets/css/design.css')]
# the route /live of staging
SAME.append(PARTS[0] + '/live.php')


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest():
    base = git('merge-tree', '--write-tree', *SERVER).decode().split()[0]
    rows = [line.split('\t') for line in git('diff', '--name-status', '--no-renames', base, '--', *PARTS).decode().splitlines()]
    rows += [['A', p] for p in git('ls-files', '--others', '--exclude-standard', '--', *PARTS).decode().splitlines()]
    files = []
    for status, path in sorted(rows, key=lambda r: r[1]):
        assert status in 'AM', 'a removed file is not supported: ' + path
        assert not path.endswith(('.woff2', '.png', '.webp', '.ico', '.jpg')), 'text files only: ' + path
        files.append({'path': path, 'base_sha256': None if status == 'A' else sha(git('show', base + ':' + path)), 'sha256': sha((ROOT / path).read_bytes().replace(b'\r\n', b'\n'))})
    assert not {f['path'] for f in files} & set(SAME), 'an untouched file is changed'
    same = [{'path': p, 'sha256': sha(git('show', base + ':' + p))} for p in SAME]
    return json.dumps({'package': 'news-live-20261227', 'base_commits': SERVER, 'files': files, 'untouched': same}, indent=1) + '\n'


text = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == text, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(text.encode())
print('%d files, %d untouched' % (len(json.loads(text)['files']), len(json.loads(text)['untouched'])))
