#!/usr/bin/env python3
"""Developer tool: manifest.json of this package from git.

  build.py [--check]     every file of the theme and of the plugin cyberdat-ai-news that this package changes, adds or removes,
                         with SHA-256 before and after (LF as in git)

The base is theme 1.7.4 with the plugin cyberdat-ai-news 1.0.0.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
THEME = 'wp-content/themes/cyberdat'
PARTS = ('wp-content/plugins/cyberdat-ai-news', THEME)
BASE = '4d205b8c3ebbbb8ebff516ffa43828c3457ad1c9'
SAME = [THEME + '/' + p for p in ('header.php', 'footer.php', 'template-parts/components/logo.php', 'functions.php')]


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def logo_styles(css):
    """The rules of the logo in design.css: they stay as they are although the file changes."""
    text = css.decode().replace('\r\n', '\n')
    return text[text.index('/* Logo:'):text.index('/*', text.index('/* Logo:') + 5)]


def manifest():
    rows = [line.split('\t') for line in git('diff', '--name-status', '--no-renames', BASE, '--', *PARTS).decode().splitlines()]
    rows += [['A', p] for p in git('ls-files', '--others', '--exclude-standard', '--', *PARTS).decode().splitlines()]
    files = []
    for status, path in sorted(rows, key=lambda r: r[1]):
        assert status in 'AMD' and path.endswith(('.php', '.css', '.js')), 'text files only: ' + path
        files.append({'path': path, 'base_sha256': None if status == 'A' else sha(git('show', BASE + ':' + path)),
                      'sha256': None if status == 'D' else sha((ROOT / path).read_bytes().replace(b'\r\n', b'\n'))})
    assert not {f['path'] for f in files} & set(SAME), 'an untouched file is changed'
    design = THEME + '/assets/css/design.css'
    assert logo_styles(git('show', BASE + ':' + design)) == logo_styles((ROOT / design).read_bytes()), 'the styles of the logo are changed'
    plugin = [{'path': p, 'base_sha256': sha(git('show', BASE + ':' + p))} for p in git('ls-tree', '-r', '--name-only', BASE, '--', PARTS[0]).decode().splitlines()]
    assert {p['path'] for p in plugin} == {f['path'] for f in files if f['path'].startswith(PARTS[0])}, 'the package brings the whole plugin'
    return json.dumps({'package': 'ai-news-look-20261229', 'base_commits': [BASE], 'files': files,
                       'untouched': [{'path': p, 'sha256': sha(git('show', BASE + ':' + p))} for p in SAME]}, indent=1) + '\n'


text = manifest()
if '--check' in sys.argv:
    assert (HERE / 'manifest.json').read_text(encoding='utf-8').replace('\r\n', '\n') == text, 'manifest.json is stale'
else:
    (HERE / 'manifest.json').write_bytes(text.encode())
print('%d files' % len(json.loads(text)['files']))
