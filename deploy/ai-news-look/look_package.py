#!/usr/bin/env python3
"""Install or roll back the look of AI News: theme and plugin cyberdat-ai-news together. Standard library only, no network, no database.

  look_package.py check    --site DIR                      compare the live files with manifest.json, change nothing
  look_package.py apply    --site DIR --backup NEW_DIR     check, back up, write, remove the old pages, verify
  look_package.py rollback --site DIR --backup DIR         put back exactly what apply replaced or removed, remove what it added

DIR is the WordPress directory, the one with wp-content in it. --source (default: this checkout) holds the new files. A live file that
is neither the known original nor the new version stops everything before anything is written. The plugin may be missing: then it is
added. A file is copied, written and restored byte for byte. The new addresses need no "wp rewrite flush".
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = json.loads((HERE / 'manifest.json').read_text(encoding='utf-8'))
FILES = {item['path']: item for item in MANIFEST['files']}
THEME = 'wp-content/themes/cyberdat/'
PLUGIN = 'wp-content/plugins/cyberdat-ai-news/'


def order(path):
    """No request may meet a call to code that is not there: the new functions, the addresses and lists of News, the templates that use
    them, then the parts of AI News, the removed old pages (nothing leads to them any more) and the plugin. Rollback goes the other way."""
    if path.startswith(PLUGIN):
        return (6, path)
    if FILES[path]['sha256'] is None:
        return (5, path)
    return ({THEME + 'inc/components.php': 0, THEME + 'inc/news.php': 1, THEME + 'inc/ai-news.php': 3, THEME + 'single-ai_news.php': 4}.get(path, 2), path)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lf(data):
    return data.replace(b'\r\n', b'\n')


def states(site):
    """{path: original | installed | missing | CHANGED} for every file of the package."""
    out = {}
    plugin = (site / PLUGIN).exists()
    for path, item in FILES.items():
        p = site / path
        have = digest(p.read_bytes()) if p.is_file() and not p.is_symlink() else None
        if p.is_symlink() or p.is_dir():
            out[path] = 'CHANGED'
        elif have is None:
            out[path] = 'installed' if item['sha256'] is None else 'missing' if item['base_sha256'] is None or (path.startswith(PLUGIN) and not plugin) else 'CHANGED'
        else:
            out[path] = 'installed' if have == item['sha256'] else 'original' if have == item['base_sha256'] else 'CHANGED'
    return out


def write(path, data, like):
    """Atomic replace; mode and owner as the file it replaces, else as `like`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    ref = (path if path.exists() else like).stat()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.cd-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.chmod(tmp, ref.st_mode & 0o777)
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            os.chown(tmp, ref.st_uid, ref.st_gid)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def remove(site, path):
    (site / path).unlink()
    parent = (site / path).parent
    while len(parent.relative_to(site).parts) > 2 and not any(parent.iterdir()):     # a directory that only held files of this package
        parent.rmdir()
        parent = parent.parent


def check(site):
    got = states(site)
    for item in MANIFEST['untouched']:
        p = site / item['path']
        print('not touched: %-8s%s' % ('same' if p.is_file() and digest(lf(p.read_bytes())) == item['sha256'] else 'DIFFERS', item['path']))
    for path, state in got.items():
        if state == 'CHANGED':
            print('%-10s %s' % (state, path))
    print('%d files: %s' % (len(got), ', '.join('%d %s' % (list(got.values()).count(s), s) for s in sorted(set(got.values())))))
    if 'CHANGED' in got.values():
        print('STOP: merge these files by hand first; nothing was changed.')
    return got, 'CHANGED' not in got.values()


def apply(site, source, backup):
    got, ok = check(site)
    if not ok:
        return 1
    if backup.exists():
        print('STOP: the backup directory exists already: %s' % backup)
        return 1
    new = {}
    for path, item in FILES.items():
        data = None if item['sha256'] is None else lf((source / path).read_bytes())
        if data is not None and digest(data) != item['sha256']:
            print('STOP: the package file is not the one of the manifest: %s' % path)
            return 1
        if got[path] != 'installed':
            new[path] = data
    old = [p for p in new if (site / p).is_file()]
    record = {'package': MANIFEST['package'], 'written': {p: None if d is None else digest(d) for p, d in new.items()}, 'saved': old}
    backup.mkdir(parents=True)
    for path in old:
        (backup / 'files' / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(site / path, backup / 'files' / path)
    (backup / 'record.json').write_text(json.dumps(record, indent=1), encoding='utf-8')
    for path in sorted(new, key=order):
        if new[path] is None:
            remove(site, path)
        else:
            write(site / path, new[path], site / THEME / 'functions.php')
    bad = [p for p, s in states(site).items() if s != 'installed']
    if bad:
        print('VERIFY FAILED, run rollback: %s' % ', '.join(bad))
        return 1
    gone = [p for p in new if new[p] is None]
    print('Installed: %d files written (%d new), %d removed. Backup: %s' % (len(new) - len(gone), len(new) - len(old), len(gone), backup))
    return 0


def rollback(site, backup):
    record = json.loads((backup / 'record.json').read_text(encoding='utf-8'))
    old = {p: (backup / 'files' / p).read_bytes() for p in record['saved']}
    touched = []
    for path, new in record['written'].items():
        have = digest((site / path).read_bytes()) if (site / path).is_file() else None
        if have not in (new, digest(old[path]) if path in old else None):
            touched.append(path)
    if touched:
        print('STOP: changed after the installation, look at them first: %s' % ', '.join(touched))
        return 1
    for path in sorted(record['written'], key=order, reverse=True):
        if path in old:
            write(site / path, old[path], backup / 'files' / path)
            os.chmod(site / path, (backup / 'files' / path).stat().st_mode & 0o777)
        elif (site / path).is_file():
            remove(site, path)
    print('Restored %d files, removed %d.' % (len(old), len(record['written']) - len(old)))
    return 0


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'apply', 'rollback'))
    a.add_argument('--site', required=True, type=Path)
    a.add_argument('--backup', type=Path)
    a.add_argument('--source', type=Path, default=HERE.parents[1])
    o = a.parse_args()
    style = o.site / THEME / 'style.css'
    if not style.is_file() or b'Theme Name: CyberDat' not in style.read_bytes():
        a.error('--site is not the WordPress directory with the CyberDat theme')
    if o.command == 'check':
        return 0 if check(o.site)[1] else 1
    if not o.backup:
        a.error('--backup is required')
    return apply(o.site, o.source, o.backup) if o.command == 'apply' else rollback(o.site, o.backup)


if __name__ == '__main__':
    sys.exit(main())
