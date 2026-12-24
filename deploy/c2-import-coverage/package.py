#!/usr/bin/env python3
"""Install or roll back the changed files of the plugin cyberdat-content. Standard library only, no network, no database.

  package.py check    --plugins DIR                      compare DIR/cyberdat-content with manifest.json, change nothing
  package.py apply    --plugins DIR --backup NEW_DIR     check, back up, install, verify; any failure restores the backup
  package.py rollback --plugins DIR --backup DIR         put the old files back and remove the new ones

Every tracked file of the plugin must be exactly the base release or exactly this package. Anything else stops the run, so a
manual change on the server is never overwritten. New files are written before the changed ones. Editor decisions, jobs and
frozen inputs live in the database and are never touched here.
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
NAME = 'cyberdat-content'


def digest(path):
    if path.is_symlink():
        return 'link'
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def state(target, m):
    """base | installed | the list of files that are neither."""
    if target.is_symlink() or not target.is_dir():
        return ['the plugin directory is missing or a link']
    wrong = [f['path'] for f in m['unchanged'] if digest(target / f['path']) != f['sha256']]
    have = {f['path']: digest(target / f['path']) for f in m['files']}
    if not wrong and all(have[f['path']] == f['before'] for f in m['files']):
        return 'base'
    if not wrong and all(have[f['path']] == f['after'] for f in m['files']):
        return 'installed'
    return wrong + [f['path'] for f in m['files'] if have[f['path']] not in (f['before'], f['after'])] or ['a mix of the base and of this package']


def put(path, data, ref):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '-', dir=path.parent)
    with os.fdopen(fd, 'wb') as out:
        out.write(data)
    os.chmod(tmp, ref.st_mode & 0o777)
    if hasattr(os, 'geteuid') and os.geteuid() == 0:
        os.chown(tmp, ref.st_uid, ref.st_gid)
    os.replace(tmp, path)


def restore(target, backup, m):
    ref = (target / 'cyberdat-content.php').stat()
    for f in m['files']:
        if f['before'] is not None:
            put(target / f['path'], (backup / NAME / f['path']).read_bytes(), ref)
    for f in m['files']:
        if f['before'] is None and (target / f['path']).exists():
            (target / f['path']).unlink()


def apply(target, source, backup, m):
    have = state(target, m)
    if have == 'installed':
        print('Already installed.')
        return 0
    if have != 'base':
        print('STOP, not the expected base:', *have[:20], sep='\n  ')
        return 1
    if backup.exists():
        print('STOP: the backup directory exists already')
        return 1
    new = {}
    for f in m['files']:
        data = (source / m['plugin'] / f['path']).read_bytes().replace(b'\r\n', b'\n')
        if hashlib.sha256(data).hexdigest() != f['after']:
            print('STOP: the package file is not the one of the manifest: %s' % f['path'])
            return 1
        new[f['path']] = data
    backup.mkdir(parents=True, mode=0o700)
    shutil.copytree(target, backup / NAME)
    if state(backup / NAME, m) != 'base':
        print('STOP: the backup differs from the plugin, nothing was changed')
        return 1
    ref = (target / 'cyberdat-content.php').stat()
    try:
        for f in sorted(m['files'], key=lambda f: f['before'] is not None):
            put(target / f['path'], new[f['path']], ref)
        if state(target, m) != 'installed':
            raise OSError('verification failed')
    except OSError as error:
        restore(target, backup, m)
        print('FAILED (%s); the old files are back: %s' % (error, state(target, m)))
        return 1
    print('Installed %s: %d files. Backup: %s' % (m['package'], len(new), backup))
    return 0


def rollback(target, backup, m):
    have = state(target, m)
    if have == 'base':
        print('Already the base release.')
        return 0
    if have != 'installed' or state(backup / NAME, m) != 'base':
        print('STOP: the plugin or the backup is not what this package left, look at it first')
        return 1
    restore(target, backup, m)
    if state(target, m) != 'base':
        print('VERIFY FAILED')
        return 1
    print('Restored the base release.')
    return 0


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'apply', 'rollback'))
    a.add_argument('--plugins', required=True, type=Path)
    a.add_argument('--backup', type=Path)
    a.add_argument('--source', type=Path, default=HERE.parents[1])
    a.add_argument('--manifest', type=Path, default=HERE / 'manifest.json')
    o = a.parse_args(argv)
    m = json.loads(o.manifest.read_text(encoding='utf-8'))
    target = o.plugins / NAME
    if o.command == 'check':
        have = state(target, m)
        print(have if isinstance(have, str) else 'STOP, not the expected base:\n  ' + '\n  '.join(have[:20]))
        return 0 if isinstance(have, str) else 1
    if not o.backup:
        a.error('--backup is required')
    return apply(target, o.source, o.backup, m) if o.command == 'apply' else rollback(target, o.backup, m)


if __name__ == '__main__':
    sys.exit(main())
