#!/usr/bin/env python3
"""Install or roll back the files of this package, logos in News, names on covers and the home page: the plugin cyberdat-content and the theme cyberdat.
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
    """No request may meet a call to code that is not there: new files, what is asked, then those who ask. The marks of the translator
    go when no page asks for them any more; the page of the home gives its blocks their stories before they expect them."""
    first = {'home/ai-news.php': 1, 'cover/policy.php': 1, 'cover/brands.php': 1, 'cover/render.php': 2, 'cover/glass.php': 2, 'cover/service.php': 3,
             'cover/bootstrap.php': 4, 'includes/publication.php': 4, 'inc/news.php': 5, 'inc/editorial-lead.php': 6, 'inc/components.php': 6,
             'home/briefing.php': 8, 'home/reading.php': 8, 'inc/translate.php': 8, 'cyberdat/style.css': 9}
    return (next((n for name, n in first.items() if path.endswith('/' + name)), 7), path)


installer.order = order
if __name__ == '__main__':
    sys.exit(installer.main())
