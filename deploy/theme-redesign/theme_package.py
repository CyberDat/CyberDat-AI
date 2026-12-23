#!/usr/bin/env python3
"""Install or roll back the redesign on an existing theme directory. Standard library only, no network, no database.

  theme_package.py check    --theme DIR                      compare the live theme with manifest.json, change nothing
  theme_package.py apply    --theme DIR --backup NEW_DIR     check, back up, write, verify
  theme_package.py rollback --theme DIR --backup DIR         restore exactly what apply replaced, remove what it added

--source (default: this checkout) holds the new files. A live file that is neither the known original nor the new version
stops everything: somebody changed it after 2026-11-24, and it has to be merged by hand first. functions.php is the one
exception. The redesign needs a single line there, so a changed functions.php keeps its content and gets that line.
The article template of the content plugin (manifest "module") is only looked at: it must be there, it is never written.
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
THEME = MANIFEST['theme']
LINE = MANIFEST['functions_line']


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lf(data):
    return data.replace(b'\r\n', b'\n')


def states(theme):
    """{path: original | installed | missing | append | CHANGED} for every file of the package."""
    out = {}
    for item in MANIFEST['files']:
        p = theme / item['path']
        if p.is_symlink():
            out[item['path']] = 'CHANGED'
            continue
        have = digest(p.read_bytes()) if p.is_file() else None
        if have is None:
            state = 'missing' if item['base_sha256'] is None else 'CHANGED'
        elif have == item['sha256']:
            state = 'installed'
        elif have == item['base_sha256']:
            state = 'original'
        elif item['path'] == 'functions.php':
            state = 'installed' if LINE.encode() in p.read_bytes() else 'append'
        else:
            state = 'CHANGED'
        out[item['path']] = state
    return out


def write(path, data, like):
    """Atomic replace; mode and owner as the file it replaces, else as functions.php next to it."""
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


def module_state(theme):
    """{path: same | DIFFERS | MISSING} for the C2 article files, which this package reads and never writes."""
    out = {}
    for item in MANIFEST['module']['files']:
        p = theme / item['path']
        out[item['path']] = 'MISSING' if not p.is_file() else 'same' if digest(lf(p.read_bytes())) == item['sha256'] else 'DIFFERS'
    return out


def check(theme):
    got = states(theme)
    module = module_state(theme)
    for path, state in module.items():
        print('article module, not touched: %-8s%s' % (state, path))
    for path, state in got.items():
        if state != 'original' and state != 'missing':
            print('%-10s %s' % (state, path))
    changed = [p for p, s in got.items() if s == 'CHANGED']
    print('%d files: %s' % (len(got), ', '.join('%d %s' % (list(got.values()).count(s), s) for s in sorted(set(got.values())))))
    if changed:
        print('STOP: merge these files by hand first; nothing was changed.')
    if 'MISSING' in module.values():
        print('STOP: install the article module of the content plugin first; ordinary posts use its stylesheet.')
    return got, not changed and 'MISSING' not in module.values()


def apply(theme, source, backup):
    got, ok = check(theme)
    if not ok:
        return 1
    if backup.exists():
        print('STOP: the backup directory exists already: %s' % backup)
        return 1
    new = {}
    for item in MANIFEST['files']:
        data = lf((source / THEME / item['path']).read_bytes()) if item['text'] else (source / THEME / item['path']).read_bytes()
        if digest(data) != item['sha256']:
            print('STOP: the package file is not the one of the manifest: %s' % item['path'])
            return 1
        if got[item['path']] == 'append':
            old = (theme / item['path']).read_bytes()
            nl = b'\r\n' if b'\r\n' in old else b'\n'
            data = old + (b'' if old.endswith(b'\n') else nl) + nl + LINE.encode() + nl
        if got[item['path']] != 'installed':
            new[item['path']] = data
    record = {'package': MANIFEST['package'], 'written': {}, 'added': []}
    backup.mkdir(parents=True)
    for path, data in new.items():
        live = theme / path
        if live.is_file():
            (backup / 'files' / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(live, backup / 'files' / path)
        else:
            record['added'].append(path)
        record['written'][path] = digest(data)
    (backup / 'record.json').write_text(json.dumps(record, indent=1), encoding='utf-8')
    # functions.php goes last: until then nothing loads the new files
    for path in sorted(new, key=lambda p: (p == 'functions.php', p)):
        write(theme / path, new[path], theme / 'functions.php')
    bad = [p for p, h in record['written'].items() if digest((theme / p).read_bytes()) != h]
    if bad:
        print('VERIFY FAILED, run rollback: %s' % ', '.join(bad))
        return 1
    print('Installed %d files (%d new). Backup: %s' % (len(new), len(record['added']), backup))
    return 0


def rollback(theme, backup):
    record = json.loads((backup / 'record.json').read_text(encoding='utf-8'))
    touched = [p for p, h in record['written'].items()
               if not (theme / p).is_file() or digest((theme / p).read_bytes()) not in (h, _saved(backup, p))]
    if touched:
        print('STOP: changed after the installation, look at them first: %s' % ', '.join(touched))
        return 1
    # functions.php first: it stops loading the new files before they go
    for path in sorted(record['written'], key=lambda p: (p != 'functions.php', p)):
        if path not in record['added']:
            write(theme / path, (backup / 'files' / path).read_bytes(), theme / 'functions.php')
    for path in record['added']:
        (theme / path).unlink()
        try:
            (theme / path).parent.rmdir()       # only a directory the package itself made is empty now
        except OSError:
            pass
    print('Restored %d files, removed %d.' % (len(record['written']) - len(record['added']), len(record['added'])))
    return 0


def _saved(backup, path):
    p = backup / 'files' / path
    return digest(p.read_bytes()) if p.is_file() else None


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'apply', 'rollback'))
    a.add_argument('--theme', required=True, type=Path)
    a.add_argument('--backup', type=Path)
    a.add_argument('--source', type=Path, default=HERE.parents[1])
    o = a.parse_args()
    if not (o.theme / 'style.css').is_file() or b'Theme Name: CyberDat' not in (o.theme / 'style.css').read_bytes():
        a.error('--theme is not the CyberDat theme')
    if o.command == 'check':
        return 0 if check(o.theme)[1] else 1
    if not o.backup:
        a.error('--backup is required')
    return apply(o.theme, o.source, o.backup) if o.command == 'apply' else rollback(o.theme, o.backup)


if __name__ == '__main__':
    sys.exit(main())
