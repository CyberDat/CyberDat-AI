#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git. build.py [--check]

Every file of the theme and of the plugins cyberdat-content and cyberdat-ai-news that differs from one of the known releases, with the
SHA-256 it may have on the server now and the one it gets (LF as in git). The known releases are the ones on staging and the two
packages this one replaces, so it does not matter whether one of them was installed in between.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
THEME = 'wp-content/themes/cyberdat'
CONTENT = 'wp-content/plugins/cyberdat-content'
NEWS = 'wp-content/plugins/cyberdat-ai-news'
LOOK = ['4d205b8c3ebbbb8ebff516ffa43828c3457ad1c9', 'cc67480f22bfc12865e629d15e53ad06317a4286']
BASES = {CONTENT: ['75a5d5709560bacc87539c0851c2c12286e0b0ca', '3ca7f66bb04aebd980b20fea6d4c7f29bee46fe5'], NEWS: LOOK, THEME: LOOK}
SAME = [THEME + '/' + p for p in ('header.php', 'footer.php', 'template-parts/components/logo.php', 'functions.php')]


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text(data):
    """A Windows checkout may hold CRLF; binary files stay as they are."""
    return data if b'\0' in data else data.replace(b'\r\n', b'\n')


def blobs(ids):
    """{blob: SHA-256 of its bytes}, all in one call of git."""
    ids = sorted(ids)
    raw = subprocess.run(['git', '-C', str(ROOT), 'cat-file', '--batch'], input='\n'.join(ids).encode() + b'\n', capture_output=True, check=True).stdout
    out, at = {}, 0
    for blob in ids:
        end = raw.index(b'\n', at)
        size = int(raw[at:end].split()[2])
        out[blob] = sha(raw[end + 1:end + 1 + size])
        at = end + size + 2
    return out


def tree(commit, part):
    """{path: blob} of one release."""
    rows = (line.split('\t') for line in git('ls-tree', '-r', commit, part + '/').decode().splitlines())
    return {path: meta.split()[2] for meta, path in rows}


def manifest():
    files, same = [], []
    edited = set(git('diff', '--name-only').decode().splitlines())
    index = {line.split('\t')[1]: line.split()[1] for part in BASES for line in git('ls-files', '-s', part).decode().splitlines()}

    trees = {part: [tree(b, part) for b in bases] for part, bases in BASES.items()}
    hashes = blobs({b for ts in trees.values() for t in ts for b in t.values()} | set(index.values()))

    def current(path):
        """The file as the commit holds it; one that is still being edited, as it will be there."""
        return hashes[index[path]] if path in index and path not in edited else sha(text((ROOT / path).read_bytes()))

    for part in BASES:
        now = {p for p in git('ls-files', '--cached', '--others', '--exclude-standard', part).decode().splitlines() if (ROOT / p).is_file()}
        for path in sorted(now.union(*trees[part])):
            new = current(path) if path in now else None
            known = [hashes[t[path]] if path in t else None for t in trees[part]]
            if set(known) == {new}:
                if part == CONTENT:
                    same.append({'path': path, 'sha256': new})
                continue
            assert path.endswith(('.php', '.css', '.js', '.json')), 'text files only: ' + path
            files.append({'path': path, 'known': sorted(set(known) - {new}, key=lambda k: (k is not None, k)), 'sha256': new})
    assert not {f['path'] for f in files} & set(SAME), 'an untouched file is changed'
    return json.dumps({'package': 'ai-news-full-20261229', 'bases': BASES, 'files': files, 'same': same,
                       'untouched': [{'path': p, 'sha256': sha(git('show', LOOK[0] + ':' + p))} for p in SAME]}, indent=1) + '\n'


out = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == out, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(out.encode())
print('%d files' % len(json.loads(out)['files']))
