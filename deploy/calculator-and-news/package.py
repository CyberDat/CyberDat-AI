#!/usr/bin/env python3
"""Install or roll back the files of this package, the CVSS Calculator and the News page: the theme and one file of cyberdat-threat-analytics.
Standard library only, no network, no database. The page and the search titles are a second step: pages.php. The files may be those after
ai-news-full or those of the CVSS Calculator package that this one replaces.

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
    """No request may meet a call to code that is not there: new files, then the functions, then the templates that use them."""
    if None in installer.FILES[path]['known']:
        return (0, path)
    part = path.removeprefix(installer.THEME)
    return ({True: 1}.get(part.startswith('inc/'), 2 if part == 'functions.php' else 3), path)


installer.order = order
if __name__ == '__main__':
    sys.exit(installer.main())
