#!/usr/bin/env python3
"""Install or roll back the files of this package, the approval in Telegram: the plugin cyberdat-content only.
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
    """No request may meet a call to code that is not there: new files, what loads them, then what asks them."""
    if None in installer.FILES[path]['known']:
        return (0, path)
    name = path.removeprefix(installer.CONTENT)
    # The door asks the new part by name: it comes after the file that loads that part.
    return ({'includes/c2/bootstrap.php': 2, 'includes/c2/api.php': 3}.get(name, 1), path)


installer.order = order
if __name__ == '__main__':
    sys.exit(installer.main())
