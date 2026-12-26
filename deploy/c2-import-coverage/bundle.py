#!/usr/bin/env python3
"""Put everything of this release into ONE archive for the installation (developer tool, runs on the PC with both branches).

  bundle.py --worker-repo DIR --worker-sha SHA --theme-zip THEME.zip --out FILE.zip
            [--package NAME --plugin-commit SHA]      only the worker changes: the plugin stays the one of that commit

The archive holds the theme package (unpacked, in theme/), the changed plugin files, the scripts of this directory, the network clause with its three inputs and the
worker commits as a git bundle on top of the commit that is live now. It is built from the committed files only; the same
commits give the same archive.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORKER_BASE = '6591277d02dcb910c079bd40ed8e09e94576643b'
OWN = ['README.md', 'INVESTIGATION-ADDRESSES.md', 'package.py', 'manifest.json', 'egress_patch.py', 'verify.py']
EXTRA = ['ops/content-c2/staging_egress_patch.py', 'schemas/content-agent-c2/identity/source-domains.json',
         'schemas/content-agent-c2/v2.5/investigation-policy.json']


def git(repo, *args, text=False):
    return subprocess.run(['git', '-C', str(repo), *args], capture_output=True, check=True, text=text).stdout


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--worker-repo', required=True, type=Path)
    a.add_argument('--worker-sha', required=True)
    a.add_argument('--theme-zip', required=True, type=Path)
    a.add_argument('--out', required=True, type=Path)
    a.add_argument('--package')
    a.add_argument('--plugin-commit')
    o = a.parse_args()
    if git(ROOT, 'status', '--porcelain', '--untracked-files=no', text=True).strip() or o.out.exists():
        print('STOP: uncommitted changes, or the archive exists already')
        return 1
    head = git(ROOT, 'rev-parse', (o.plugin_commit or 'HEAD') + '^{commit}', text=True).strip()
    sha = git(o.worker_repo, 'rev-parse', o.worker_sha + '^{commit}', text=True).strip()
    m = json.loads(git(ROOT, 'show', 'HEAD:deploy/c2-import-coverage/manifest.json'))
    name = o.package or m['package']
    changed = git(ROOT, 'diff', '--name-only', head, 'HEAD', '--', m['plugin'], 'schemas', 'ops', *(HERE.relative_to(ROOT).as_posix() + '/' + n for n in OWN if n != 'README.md'), text=True)
    assert not changed, 'the plugin is not the one of ' + head + ': ' + changed
    here = HERE.relative_to(ROOT).as_posix()
    files = {p: git(ROOT, 'show', 'HEAD:' + p) for p in [here + '/' + n for n in OWN] + EXTRA + [m['plugin'] + '/' + f['path'] for f in m['files']]}
    for f in m['files']:
        assert hashlib.sha256(files[m['plugin'] + '/' + f['path']]).hexdigest() == f['after'], f['path']
    with zipfile.ZipFile(o.theme_zip) as z:
        theme = {n.split('/', 1)[1]: z.read(n) for n in z.namelist()}
    sums = dict(reversed(line.split('  ')) for line in theme['SHA256SUMS'].decode().splitlines())
    assert set(sums) == set(theme) - {'SHA256SUMS'} and all(hashlib.sha256(theme[p]).hexdigest() == v for p, v in sums.items()), 'the theme package is damaged'
    files.update({'theme/' + p: b for p, b in theme.items()})
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / 'worker.bundle'
        git(o.worker_repo, 'update-ref', 'refs/c2-package/worker', sha)
        try:
            git(o.worker_repo, '-c', 'pack.threads=1', 'bundle', 'create', str(path), WORKER_BASE + '..refs/c2-package/worker')
        finally:
            git(o.worker_repo, 'update-ref', '-d', 'refs/c2-package/worker')
        files['worker/c2-worker.bundle'] = path.read_bytes()
    files['RELEASE.json'] = (json.dumps({'package': name, 'plugin_package': m['package'], 'plugin_commit': head, 'plugin_base': m['base'], 'worker_commit': sha, 'worker_base': WORKER_BASE, 'theme': json.loads(theme['RELEASE.json']),
                                         'worker_ref': 'refs/c2-package/worker'}, indent=1) + '\n').encode()
    files['SHA256SUMS'] = ''.join('%s  %s\n' % (hashlib.sha256(files[p]).hexdigest(), p) for p in sorted(files)).encode()
    with zipfile.ZipFile(o.out, 'w', zipfile.ZIP_DEFLATED) as z:
        for p in sorted(files):
            z.writestr(zipfile.ZipInfo(name + '/' + p, (2026, 12, 26, 0, 0, 0)), files[p], zipfile.ZIP_DEFLATED)
    print('%s\n%d files, sha256 %s' % (o.out, len(files), hashlib.sha256(o.out.read_bytes()).hexdigest()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
