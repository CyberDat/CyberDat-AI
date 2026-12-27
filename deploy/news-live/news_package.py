#!/usr/bin/env python3
"""Install or roll back the News package: theme and plugin cyberdat-threat-analytics together. Standard library only, no network, no database.

  news_package.py check    --site DIR                      compare the live files with manifest.json, change nothing
  news_package.py apply    --site DIR --backup NEW_DIR     check, back up, write, verify
  news_package.py rollback --site DIR --backup DIR         restore exactly what apply replaced, remove what it added

DIR is the WordPress directory, the one with wp-content in it. --source (default: this checkout) holds the new files. A live file
that is neither the known original nor the new version stops everything: it has to be merged by hand first.
The addresses of News need no "wp rewrite flush": the theme adds them while WordPress reads its rules.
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
THEME = 'wp-content/themes/cyberdat/'
PLUGIN = 'wp-content/plugins/cyberdat-threat-analytics/'
NEW = {item['path'] for item in MANIFEST['files'] if item['base_sha256'] is None}


def order(path):
    """No request may meet a call to code that is not there: the plugin, the new files, their loader, the templates, and last the
    file that loses an old function. Rollback goes the other way round."""
    return (0 if path.startswith(PLUGIN) else 1 if path in NEW else 2 if path == THEME + 'inc/redesign.php' else 4 if path == THEME + 'inc/home-signals.php' else 3, path)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lf(data):
    return data.replace(b'\r\n', b'\n')


def states(site):
    """{path: original | installed | missing | CHANGED} for every file of the package."""
    out = {}
    for item in MANIFEST['files']:
        p = site / item['path']
        have = digest(p.read_bytes()) if p.is_file() and not p.is_symlink() else None
        if p.is_symlink() or (have is None and item['base_sha256']):
            out[item['path']] = 'CHANGED'
        else:
            out[item['path']] = 'missing' if have is None else 'installed' if have == item['sha256'] else 'original' if have == item['base_sha256'] else 'CHANGED'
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


def check(site):
    got = states(site)
    for item in MANIFEST['untouched']:
        p = site / item['path']
        print('not touched: %-8s%s' % ('same' if p.is_file() and digest(lf(p.read_bytes())) == item['sha256'] else 'DIFFERS', item['path']))
    for path, state in got.items():
        if state not in ('original', 'missing'):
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
    for item in MANIFEST['files']:
        data = lf((source / item['path']).read_bytes())
        if digest(data) != item['sha256']:
            print('STOP: the package file is not the one of the manifest: %s' % item['path'])
            return 1
        if got[item['path']] != 'installed':
            new[item['path']] = data
    record = {'package': MANIFEST['package'], 'written': {p: digest(d) for p, d in new.items()}, 'added': [p for p in new if not (site / p).is_file()]}
    backup.mkdir(parents=True)
    for path in new:
        if path not in record['added']:
            (backup / 'files' / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(site / path, backup / 'files' / path)
    (backup / 'record.json').write_text(json.dumps(record, indent=1), encoding='utf-8')
    for path in sorted(new, key=order):
        write(site / path, new[path], site / THEME / 'functions.php')
    bad = [p for p, h in record['written'].items() if digest((site / p).read_bytes()) != h]
    if bad:
        print('VERIFY FAILED, run rollback: %s' % ', '.join(bad))
        return 1
    print('Installed %d files (%d new). Backup: %s' % (len(new), len(record['added']), backup))
    return 0


def rollback(site, backup):
    record = json.loads((backup / 'record.json').read_text(encoding='utf-8'))
    old = {p: (backup / 'files' / p).read_bytes() for p in record['written'] if p not in record['added']}
    touched = []
    for path, new in record['written'].items():
        have = digest((site / path).read_bytes()) if (site / path).is_file() else None
        if have not in ((new, digest(old[path])) if path in old else (new, None)):
            touched.append(path)
    if touched:
        print('STOP: changed after the installation, look at them first: %s' % ', '.join(touched))
        return 1
    for path in sorted(record['written'], key=order, reverse=True):
        if path in old:
            write(site / path, old[path], site / THEME / 'functions.php')
        elif (site / path).is_file():
            (site / path).unlink()
            try:
                (site / path).parent.rmdir()        # only a directory the package itself made is empty now
            except OSError:
                pass
    print('Restored %d files, removed %d.' % (len(old), len(record['added'])))
    return 0


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'apply', 'rollback'))
    a.add_argument('--site', required=True, type=Path)
    a.add_argument('--backup', type=Path)
    a.add_argument('--source', type=Path, default=HERE.parents[1])
    o = a.parse_args()
    style = o.site / THEME / 'style.css'
    if not style.is_file() or b'Theme Name: CyberDat' not in style.read_bytes() or not (o.site / PLUGIN).is_dir():
        a.error('--site is not the WordPress directory with the CyberDat theme and the plugin cyberdat-threat-analytics')
    if o.command == 'check':
        return 0 if check(o.site)[1] else 1
    if not o.backup:
        a.error('--backup is required')
    return apply(o.site, o.source, o.backup) if o.command == 'apply' else rollback(o.site, o.backup)


if __name__ == '__main__':
    sys.exit(main())
