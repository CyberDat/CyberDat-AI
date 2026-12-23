#!/usr/bin/env python3
"""Install or roll back the plugin cyberdat-ai-news as one directory. Standard library only, no network, no database.

  plugin_package.py check    --plugins DIR                      compare DIR/cyberdat-ai-news with manifest.json, change nothing
  plugin_package.py apply    --plugins DIR --backup NEW_DIR     check, move an older version to the backup, install, verify
  plugin_package.py rollback --plugins DIR --backup DIR         remove what apply installed, put the older version back

The new directory is written beside the plugins and then renamed, so WordPress never sees half of it. A plugin directory
that was changed after the installation stops the rollback. Stories live in the database and are never touched here.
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
NAME = Path(MANIFEST['plugin']).name


def digest(data):
    return hashlib.sha256(data).hexdigest()


def listing(root):
    """{path: sha256} of a directory; a symbolic link is never equal to anything."""
    return {p.relative_to(root).as_posix(): 'link' if p.is_symlink() else digest(p.read_bytes()) for p in sorted(root.rglob('*')) if p.is_symlink() or p.is_file()}


WANTED = {f['path']: f['sha256'] for f in MANIFEST['files']}


def state(target):
    if target.is_symlink():
        return 'LINK'
    if not target.exists():
        return 'missing'
    return 'installed' if listing(target) == WANTED else 'other version'


def apply(plugins, source, backup):
    target = plugins / NAME
    have = state(target)
    print('%s: %s' % (NAME, have))
    if have == 'installed':
        return 0
    if have == 'LINK' or backup.exists():
        print('STOP: %s' % ('the plugin directory is a link' if have == 'LINK' else 'the backup directory exists already'))
        return 1
    ref = plugins.stat()
    tmp = Path(tempfile.mkdtemp(prefix='.%s-' % NAME, dir=plugins))
    try:
        for path, sha in WANTED.items():
            data = (source / MANIFEST['plugin'] / path).read_bytes().replace(b'\r\n', b'\n')
            if digest(data) != sha:
                print('STOP: the package file is not the one of the manifest: %s' % path)
                return 1
            (tmp / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp / path).write_bytes(data)
        for p in [tmp, *tmp.rglob('*')]:
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
            if hasattr(os, 'geteuid') and os.geteuid() == 0:
                os.chown(p, ref.st_uid, ref.st_gid)
        backup.mkdir(parents=True)
        if target.exists():
            shutil.copytree(target, backup / NAME)
            old = tmp.with_name(tmp.name + '-old')
            os.rename(target, old)
            os.rename(tmp, target)
            shutil.rmtree(old)
        else:
            os.rename(tmp, target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    if state(target) != 'installed':
        print('VERIFY FAILED, run rollback')
        return 1
    print('Installed %s, %d files. Backup: %s' % (MANIFEST['package'], len(WANTED), backup))
    return 0


def rollback(plugins, backup):
    target = plugins / NAME
    if not backup.is_dir():
        print('STOP: no such backup: %s' % backup)
        return 1
    if state(target) != 'installed':
        print('STOP: %s is not the installed package any more, look at it first' % target)
        return 1
    gone = plugins / ('.%s-removed' % NAME)
    os.rename(target, gone)
    if (backup / NAME).is_dir():
        shutil.copytree(backup / NAME, target)
    shutil.rmtree(gone)
    print('Restored the older version.' if target.exists() else 'Removed %s.' % NAME)
    return 0


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'apply', 'rollback'))
    a.add_argument('--plugins', required=True, type=Path)
    a.add_argument('--backup', type=Path)
    a.add_argument('--source', type=Path, default=HERE.parents[1])
    o = a.parse_args()
    if o.plugins.name != 'plugins' or not o.plugins.is_dir():
        a.error('--plugins is not a plugins directory')
    if o.command == 'check':
        have = state(o.plugins / NAME)
        print('%s: %s' % (NAME, have))
        return 0 if have in ('installed', 'missing') else 1
    if not o.backup:
        a.error('--backup is required')
    return apply(o.plugins, o.source, o.backup) if o.command == 'apply' else rollback(o.plugins, o.backup)


if __name__ == '__main__':
    sys.exit(main())
