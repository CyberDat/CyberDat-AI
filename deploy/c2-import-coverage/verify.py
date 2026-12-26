#!/usr/bin/env python3
"""Look after the installation whether every part is the one of this package. Changes nothing, needs no network.

  verify.py plugin --plugins DIR              the installed plugin is exactly this package
  verify.py worker --repo DIR --sha SHA       the worker repository stands at this commit, without local changes
  verify.py gate   --file GATE.php            the network gate knows the addresses of this package
  verify.py package                           the files of this package are complete: by git in a checkout, by SHA256SUMS in the archive

"plugin" and "worker" both print the fingerprint of the contract. The two have to be equal: a worker with another contract
refuses every new job.
"""
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FILES = ('story-rules.json', 'snapshot.schema.json', 'article-support.schema.json', 'document.schema.json', 'error.schema.json',
         'story-support.schema.json', 'result.schema.json', 'job.schema.json', 'worker-input-policy.json',
         'investigation.schema.json', 'investigation-policy.json', 'page.schema.json', 'page-checks.json')


def fingerprint(folder):
    h = hashlib.sha256()
    for name in FILES:
        h.update(name.encode() + b'\0' + hashlib.sha256((folder / name).read_bytes().replace(b'\r\n', b'\n')).digest())
    return h.hexdigest()[:16]


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def plugin(o):
    m = json.loads((HERE / 'manifest.json').read_text(encoding='utf-8'))
    have = load('package').state(o.plugins / 'cyberdat-content', m)
    if have != 'installed':
        print('STOP: the plugin is not this package: %s' % (have if isinstance(have, str) else ', '.join(have[:10])))
        return 1
    print('plugin   %s, %d changed files in place' % (m['package'], len(m['files'])))
    print('contract %s' % fingerprint(o.plugins / 'cyberdat-content/resources/c2/group'))
    return 0


def worker(o):
    git = lambda *a: subprocess.run(['git', '-C', str(o.repo), *a], capture_output=True, text=True, check=True).stdout.strip()    # noqa: E731
    head, dirty = git('rev-parse', 'HEAD'), git('status', '--porcelain', '--untracked-files=no')
    if not head.startswith(o.sha) or len(o.sha) < 12 or dirty:
        print('STOP: HEAD is %s%s' % (head, ', with local changes' if dirty else ''))
        return 1
    print('worker   %s' % head)
    print('contract %s' % fingerprint(o.repo / 'schemas/content-agent-c2/v2.5'))
    return 0


def gate(o):
    text, clause = o.file.read_text(encoding='utf-8'), load('egress_patch').clause()
    if clause not in text:
        print('STOP: the clause of this package is not in the gate')
        return 1
    print('gate     %d hosts of this package' % len(load('egress_patch').addresses()))
    return 0


def package(_o):
    sums = ROOT / 'SHA256SUMS'
    if not sums.is_file():                               # a checkout from GitHub: git compares every file with the commit
        git = lambda *a: subprocess.run(['git', '-C', str(ROOT), *a], capture_output=True, text=True, check=True).stdout.strip()    # noqa: E731
        changed = git('status', '--porcelain', '--untracked-files=no')
        print('STOP: changed files\n' + changed if changed else 'checkout  %s' % git('rev-parse', 'HEAD'))
        return 1 if changed else 0
    wrong = [p for h, p in (line.split('  ', 1) for line in sums.read_text(encoding='utf-8').splitlines()) if
             not (ROOT / p).is_file() or hashlib.sha256((ROOT / p).read_bytes()).hexdigest() != h]
    print('STOP: %s' % ', '.join(wrong[:10]) if wrong else 'archive  complete')
    return 1 if wrong else 0


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = a.add_subparsers(dest='command', required=True)
    s.add_parser('plugin').add_argument('--plugins', required=True, type=Path)
    w = s.add_parser('worker')
    w.add_argument('--repo', required=True, type=Path)
    w.add_argument('--sha', required=True)
    s.add_parser('gate').add_argument('--file', required=True, type=Path)
    s.add_parser('package')
    o = a.parse_args()
    return {'plugin': plugin, 'worker': worker, 'gate': gate, 'package': package}[o.command](o)


if __name__ == '__main__':
    sys.exit(main())
