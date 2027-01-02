#!/usr/bin/env python3
"""Install or roll back the files of this package, fresh KEV topics: files of the plugin cyberdat-content only.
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
    """No request may meet a call to code that is not there: what the others call first, the tables with their manifest last."""
    name = path.rsplit('/', 1)[-1]
    first = ['cna.php', 'editorial-data.php', 'bulletin-text.php', 'investigation-publishers.php', 'identity-runtime.php']
    return (first.index(name) if name in first else 9 if '/resources/' in path else 7, name == 'manifest.json', path)


installer.order = order
if __name__ == '__main__':
    sys.exit(installer.main())
