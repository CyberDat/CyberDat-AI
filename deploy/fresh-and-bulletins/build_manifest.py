#!/usr/bin/env python3
"""Write manifest.json from git: the base commit against the files of the working tree. --check compares only."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLUGIN = 'wp-content/plugins/cyberdat-content'


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text(data):
    """A Windows checkout may hold CRLF; binary files stay as they are."""
    return data if b'\0' in data else data.replace(b'\r\n', b'\n')


base = git('rev-parse', '75a5d5709560bacc87539c0851c2c12286e0b0ca').decode().strip()
old = {}
for line in git('ls-tree', '-r', base, PLUGIN + '/').decode().splitlines():
    meta, path = line.split('\t')
    old[path[len(PLUGIN) + 1:]] = sha(git('cat-file', 'blob', meta.split()[2]))
paths = git('ls-files', '--cached', '--others', '--exclude-standard', PLUGIN).decode().splitlines()
new = {p[len(PLUGIN) + 1:]: sha(text((ROOT / p).read_bytes())) for p in paths}
assert not set(old) - set(new), 'a removed file is not supported'
files = [{'path': p, 'before': old.get(p), 'after': new[p]} for p in sorted(new) if old.get(p) != new[p]]
out = json.dumps({'package': 'fresh-and-bulletins-20261229.2', 'base': base, 'plugin': PLUGIN, 'files': files, 'unchanged': [{'path': p, 'sha256': new[p]} for p in sorted(new) if old.get(p) == new[p]]}, indent=1) + '\n'
target = HERE / 'manifest.json'
if '--check' in sys.argv:
    assert target.read_text(encoding='utf-8') == out, 'manifest.json is stale'
else:
    target.write_bytes(out.encode())
print('%d changed, %d unchanged' % (len(files), len(new) - len(files)))
