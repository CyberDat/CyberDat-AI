#!/usr/bin/env python3
"""Install or roll back AI News in one step: the theme and the plugins cyberdat-content and cyberdat-ai-news. Standard library only,
no network, no database.

  package.py check    --site DIR                      compare the live files with manifest.json, change nothing
  package.py apply    --site DIR --backup NEW_DIR     check, back up, write, remove the old pages, verify; a failure puts the old files back
  package.py rollback --site DIR --backup DIR         put back exactly what apply replaced or removed, remove what it added

DIR is the WordPress directory, the one with wp-content in it. --source (default: this checkout) holds the new files. A live file that is
neither a known release nor the new version stops everything before anything is written. The plugin cyberdat-ai-news may be missing: then
it is added. A file is copied, written and restored byte for byte.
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
CONTENT = 'wp-content/plugins/cyberdat-content/'
NEWS = 'wp-content/plugins/cyberdat-ai-news/'


def order(path):
    """No request may meet a call to code that is not there: first the files that are new, then the functions of the theme before the
    templates that use them, the plugins with the file that loads the new parts at the end, and the removed old pages last."""
    item = FILES[path]
    if item['sha256'] is None:
        return (6, path)
    if item['known'] == [None]:
        return (0, path)
    if path.startswith(THEME):
        return ({THEME + 'inc/components.php': 1, THEME + 'inc/news.php': 2}.get(path, 3), path)
    return (5 if path == CONTENT + 'includes/c2/bootstrap.php' else 4, path)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lf(data):
    return data if b'\0' in data else data.replace(b'\r\n', b'\n')


def have(path):
    return digest(path.read_bytes()) if path.is_file() and not path.is_symlink() else None


def states(site):
    """{path: known | installed | missing | CHANGED} for every file of the package."""
    out, news = {}, (site / NEWS).exists()
    for path, item in FILES.items():
        p = site / path
        now = have(p)
        if p.is_symlink() or p.is_dir():
            out[path] = 'CHANGED'
        elif now == item['sha256']:
            out[path] = 'installed'
        elif now is None:
            out[path] = 'missing' if None in item['known'] or (path.startswith(NEWS) and not news) else 'CHANGED'
        else:
            out[path] = 'known' if now in item['known'] else 'CHANGED'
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
    bad = [p for p, s in got.items() if s == 'CHANGED'] + [i['path'] for i in MANIFEST['same'] if have(site / i['path']) != i['sha256']]
    for path in bad:
        print('CHANGED    %s' % path)
    print('%d files: %s' % (len(got), ', '.join('%d %s' % (list(got.values()).count(s), s) for s in sorted(set(got.values())))))
    if bad:
        print('STOP: these files are neither a known release nor this package. Compare them first; nothing was changed.')
    return got, not bad


def put_back(site, backup, record):
    for path in sorted(record['written'], key=order, reverse=True):
        old = backup / 'files' / path
        if path in record['saved']:
            write(site / path, old.read_bytes(), old)
            os.chmod(site / path, old.stat().st_mode & 0o777)
        elif (site / path).is_file():
            remove(site, path)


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
    if not new:
        print('Already installed.')
        return 0
    old = [p for p in new if (site / p).is_file()]
    record = {'package': MANIFEST['package'], 'written': {p: None if d is None else digest(d) for p, d in new.items()}, 'saved': {p: have(site / p) for p in old}}
    backup.mkdir(parents=True, mode=0o700)
    for path in old:
        (backup / 'files' / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(site / path, backup / 'files' / path)
        if have(backup / 'files' / path) != record['saved'][path]:
            print('STOP: the backup differs from the site, nothing was changed: %s' % path)
            return 1
    (backup / 'record.json').write_text(json.dumps(record, indent=1), encoding='utf-8')
    try:
        for path in sorted(new, key=order):
            if new[path] is None:
                remove(site, path)
            else:
                write(site / path, new[path], site / THEME / 'functions.php')
        bad = [p for p, s in states(site).items() if s != 'installed']
        if bad:
            raise OSError('verification failed: ' + ', '.join(bad))
    except OSError as error:
        put_back(site, backup, record)
        print('FAILED (%s); the old files are back.' % error)
        return 1
    gone = [p for p in new if new[p] is None]
    print('Installed: %d files written (%d new), %d removed. Backup: %s' % (len(new) - len(gone), len(new) - len(old), len(gone), backup))
    return 0


def rollback(site, backup):
    record = json.loads((backup / 'record.json').read_text(encoding='utf-8'))
    touched = [p for p, new in record['written'].items() if have(site / p) not in (new, record['saved'].get(p))]
    damaged = [p for p, want in record['saved'].items() if have(backup / 'files' / p) != want]
    if touched or damaged:
        print('STOP: changed after the installation, look at them first: %s' % ', '.join(touched or damaged))
        return 1
    put_back(site, backup, record)
    print('Restored %d files, removed %d.' % (len(record['saved']), len(record['written']) - len(record['saved'])))
    return 0


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'apply', 'rollback'))
    a.add_argument('--site', required=True, type=Path)
    a.add_argument('--backup', type=Path)
    a.add_argument('--source', type=Path, default=HERE.parents[1])
    o = a.parse_args()
    style = o.site / THEME / 'style.css'
    if not style.is_file() or b'Theme Name: CyberDat' not in style.read_bytes() or not (o.site / CONTENT / 'cyberdat-content.php').is_file():
        a.error('--site is not the WordPress directory with the CyberDat theme and the plugin cyberdat-content')
    if o.command == 'check':
        return 0 if check(o.site)[1] else 1
    if not o.backup:
        a.error('--backup is required')
    return apply(o.site, o.source, o.backup) if o.command == 'apply' else rollback(o.site, o.backup)


if __name__ == '__main__':
    sys.exit(main())
