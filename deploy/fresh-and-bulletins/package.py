#!/usr/bin/env python3
"""Install or roll back fresh topics, whole vendor bulletins and plain covers in one step: only files of the plugin cyberdat-content.

  package.py check    --plugins DIR                      compare DIR/cyberdat-content with manifest.json, change nothing
  package.py apply    --plugins DIR --backup NEW_DIR     check, back up, install, verify; any failure restores the backup
  package.py rollback --plugins DIR --backup DIR         put the old files back and remove the new ones

No network, no database, no theme. The work is done by the package script that installed the release before this one, with the
manifest of this directory. Articles written since stay in the database after a rollback; README.md says what the older plugin does with them.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'c2-import-coverage'))
import package  # noqa: E402

if __name__ == '__main__':
    package.__doc__ = __doc__
    sys.exit(package.main(sys.argv[1:] + ([] if '-h' in sys.argv or '--help' in sys.argv else ['--manifest', str(HERE / 'manifest.json')])))
