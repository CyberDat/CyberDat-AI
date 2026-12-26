#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git, and the archive for the installation.

  build.py manifest [--check]     every theme file that differs from BASE, with the SHA-256 of both versions (LF as in git)
  build.py zip --out FILE.zip     the archive, from the committed files only; the same commit gives the same archive

The installer theme_package.py is the one of ../theme-redesign. It reads the manifest beside it, so it stands here as well: the
package can be installed from the archive and from a checkout of this commit.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
THEME = 'wp-content/themes/cyberdat'
BASE = '4a5d8c0'
NAME = 'theme-article-page-20261226'


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest():
    base = git('rev-parse', BASE + '^{commit}').decode().strip()
    rows = [line.split('\t') for line in git('diff', '--name-status', '--no-renames', base, '--', THEME).decode().splitlines()]
    rows += [['A', p] for p in git('ls-files', '--others', '--exclude-standard', '--', THEME).decode().splitlines()]
    files = []
    for status, path in sorted(rows, key=lambda r: r[1]):
        assert status in 'AM', 'a removed file is not supported: ' + path
        data = (ROOT / path).read_bytes()
        text = not path.endswith(('.woff2', '.png', '.webp', '.ico', '.jpg'))
        files.append({'path': path[len(THEME) + 1:], 'status': 'added' if status == 'A' else 'modified', 'base_sha256': None if status == 'A' else sha(git('show', base + ':' + path)),
                      'sha256': sha(data.replace(b'\r\n', b'\n') if text else data), 'text': text})
    return json.dumps({'package': NAME, 'theme': THEME, 'base_commit': base, 'functions_line': "require_once __DIR__ . '/inc/redesign.php';", 'module': {'files': []}, 'files': files}, indent=1) + '\n'


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('manifest', 'zip'))
    a.add_argument('--check', action='store_true')
    a.add_argument('--out', type=Path)
    o = a.parse_args()
    if o.command == 'manifest':
        text = manifest()
        if o.check:
            assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == text, 'manifest.json is stale'
        else:
            (HERE / 'manifest.json').write_bytes(text.encode())
        assert (HERE / 'theme_package.py').read_bytes() == (HERE.parent / 'theme-redesign/theme_package.py').read_bytes(), 'another installer'
        print('%d files' % len(json.loads(text)['files']))
        return 0
    if git('status', '--porcelain', '--untracked-files=no').strip() or o.out is None or o.out.exists():
        print('STOP: uncommitted changes, no --out, or the archive exists already')
        return 1
    show = lambda p: git('show', 'HEAD:' + p)                                                                     # noqa: E731
    here = HERE.relative_to(ROOT).as_posix()
    m = json.loads(show(here + '/manifest.json'))
    files = {here + '/' + n: show(here + '/' + n) for n in ('README.md', 'manifest.json', 'theme_package.py')}
    for f in m['files']:
        files[THEME + '/' + f['path']] = show(THEME + '/' + f['path'])
        assert sha(files[THEME + '/' + f['path']]) == f['sha256'], f['path']
    files['RELEASE.json'] = (json.dumps({'package': NAME, 'theme_commit': git('rev-parse', 'HEAD').decode().strip(), 'theme_base': m['base_commit']}, indent=1) + '\n').encode()
    files['SHA256SUMS'] = ''.join('%s  %s\n' % (sha(files[p]), p) for p in sorted(files)).encode()
    with zipfile.ZipFile(o.out, 'w', zipfile.ZIP_DEFLATED) as z:
        for p in sorted(files):
            z.writestr(zipfile.ZipInfo(NAME + '/' + p, (2026, 12, 26, 0, 0, 0)), files[p], zipfile.ZIP_DEFLATED)
    print('%s\n%d files, sha256 %s' % (o.out, len(files), sha(o.out.read_bytes())))
    return 0


if __name__ == '__main__':
    sys.exit(main())
