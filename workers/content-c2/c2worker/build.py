"""The build this worker process runs, sent as claim worker_version (contract WORKER-INPUT-UNREADABLE.md, 23.12):
the full commit SHA of the checkout; with uncommitted changes in the worker or the contract files, the SHA plus a hash of
the files that run ("<sha>.d<8 hex>"), so that a changed worker never keeps the id of the commit; without git,
"src-<16 hex>" of the same files. Computed once per process (the VPS keys its exclusion of an unreadable input on this
value, and the value of a claim must come back unchanged in its fail). Letters, digits, "." and "-" only, 7-64 characters."""
import functools
import hashlib
import re
import subprocess
from pathlib import Path

PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{6,63}')
ROOT = Path(__file__).resolve().parents[3]
PATHS = ('workers/content-c2/c2worker', 'schemas/content-agent-c2')


def _git(root, *args):
    r = subprocess.run(['git', '-C', str(root)] + list(args), capture_output=True, text=True, timeout=15,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if r.returncode != 0:
        raise OSError('git')
    return r.stdout.strip()


def source_hash(root=ROOT):
    """sha256 of the worker's Python / JSON files and the contract JSON files (LF), by path."""
    h = hashlib.sha256()
    for base in PATHS:
        for p in sorted(Path(root, base).rglob('*')):
            if p.is_file() and p.suffix in ('.py', '.json') and '__pycache__' not in p.parts:
                h.update(p.relative_to(root).as_posix().encode('utf-8') + b'\0')
                h.update(hashlib.sha256(p.read_bytes().replace(b'\r\n', b'\n')).digest())
    return h.hexdigest()


def compute(root=ROOT):
    try:
        sha = _git(root, 'rev-parse', 'HEAD')
        if not re.fullmatch(r'[0-9a-f]{40,64}', sha):
            raise OSError('git')
        dirty = _git(root, 'status', '--porcelain', '--', *PATHS)
    except (OSError, subprocess.SubprocessError):
        return 'src-' + source_hash(root)[:16]
    return (sha[:40] + '.d' + source_hash(root)[:8]) if dirty else sha


@functools.lru_cache(maxsize=1)
def build_id():
    return compute()
