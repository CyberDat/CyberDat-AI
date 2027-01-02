#!/usr/bin/env python3
"""Install or roll back the files of this package, the section Guides: files of the theme cyberdat only. The guides themselves: guides.php.
Standard library only, no network, no database.

  package.py check    --site DIR                      compare the live files with manifest.json, change nothing
  package.py apply    --site DIR --backup NEW_DIR     check, back up, write, verify; a failure puts the old files back
  package.py rollback --site DIR --backup DIR         put back exactly what apply replaced, remove what it added

DIR is the WordPress directory. The work is done by the installer of deploy/ai-news-full, with the manifest of this package.
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('installer', HERE.parent / 'ai-news-full/package.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
installer.__doc__ = __doc__
installer.MANIFEST = json.loads((HERE / 'manifest.json').read_text(encoding='utf-8'))
installer.FILES = {item['path']: item for item in installer.MANIFEST['files']}


def order(path):
    """No request may meet a call to code that is not there: the new files, then the file that loads them, then the rest, the new pages last but one."""
    if path.endswith(('/single-guide.php', '/taxonomy-editorial_format-guides.php')):
        return (8, path)
    return (0 if None in installer.FILES[path]['known'] else 1 if path.endswith('/inc/redesign.php') else 9 if path.endswith('/style.css') else 5, path)


installer.order = order
if __name__ == '__main__':
    sys.exit(installer.main())
