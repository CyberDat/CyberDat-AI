"""One-time work for the archive (lab.py): what the worker holds now, before it is old enough to be deleted, and the material
of the first months. Everything is only read where it is. It can be repeated: what is already there stays as it is."""
import bisect
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path

from . import vault
from .lab import Lab, cut_secrets, cut_text, labels
from .storage import _ENTROPY_JOURNAL, _ENTROPY_SPOOL, DpapiCipher, WindowsAcl, _atomic_write

# the pilot jobs: Claude and Codex read and judged these drafts while the worker was built
JUDGED = {**{j: ('claude', 'codex') for j in range(1, 20)}, 236: ('claude', 'codex'), 237: ('claude', 'codex')}
TEXT = ('.md', '.json', '.csv', '.log', '.txt', '.out', '.py', '.cjs', '.php', '.jsonl')


def versions(serve_log, repo):
    """when -> commit the worker ran: the checkout at the last start of serve before that time."""
    if not serve_log or not repo:
        return lambda when: None
    raw = Path(serve_log).read_bytes().decode('utf-8', 'replace')
    starts = sorted(int(time.mktime(time.strptime(s, '%Y-%m-%dT%H:%M:%S')))
                    for s in re.findall(r'=== start (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)', raw))
    out = subprocess.run(['git', '-C', str(repo), 'reflog', 'show', '--format=%H %gd', '--date=unix', 'HEAD'],
                         capture_output=True, text=True, check=True).stdout
    moves = sorted((int(t), sha) for sha, t in re.findall(r'^([0-9a-f]{40}) HEAD@\{(\d+)\}', out, re.M))

    def at(when):
        i = bisect.bisect_right(starts, when)
        if not i:
            return None
        k = bisect.bisect_right([t for t, _ in moves], starts[i - 1])
        return moves[k - 1][1] if k else None
    return at


def _open(cipher, path):
    data = Path(path).read_bytes()
    for purpose in (_ENTROPY_JOURNAL, _ENTROPY_SPOOL):
        try:
            return json.loads(cipher.open(data, purpose).decode('utf-8'))
        except (ValueError, vault.VaultError):
            continue
    raise ValueError('not a record of this Windows')


def _who(rel):
    """(author, judged by) of a file of the old material. All of it was read and judged while the worker was built."""
    name = rel.name.lower()
    if 'responses' in rel.parts:
        return ('gemma' if name.startswith('gemma') else 'unknown'), ('claude',)
    if 'drafts' in rel.parts or '-drafts-' in name and name.endswith('.md'):
        return 'gemma', ('claude', 'codex')
    if name.endswith('.md') or name.endswith('.zip') or rel.parts[0].startswith('c2-install'):
        return 'claude', ('claude', 'codex')
    if name.endswith(('.csv', '.json', '.log')):
        return 'code', ('claude', 'codex')
    return 'unknown', ('claude', 'codex')


def collect(root, records, material=(), sealed=(), serve_log=None, live_repo=None, cipher=None, acl=None):
    cipher, records = cipher or DpapiCipher(), Path(records)
    lab = Lab(records, lambda p: json.loads(cipher.open(p.read_bytes(), _ENTROPY_JOURNAL).decode('utf-8')), acl or WindowsAcl(), root)
    lab.ready()
    _atomic_write(lab.root / 'README.md', Path(__file__).resolve().parents[1].joinpath('AI-LAB.md').read_bytes())
    when, done, bad = versions(serve_log, live_repo), 0, []
    found = [*(('journal', p) for p in sorted((records / 'journal').glob('*.bin'))),
             *(('rejected', p) for p in sorted((records / 'rejected').glob('[0-9]*.json'))),
             *(('spool', p) for p in sorted((records / 'spool').glob('refused-*.bin')))]
    for kind, p in found:
        try:
            m = re.match(r'(\d{10})-(\d+)-', p.name)
            lab.keep(kind, p, json.loads(p.read_text('utf-8')) if p.suffix == '.json' else _open(cipher, p),
                     JUDGED.get(int(m[2]), ()) if m else (), when(int(m[1])) if m else None)
            done += 1
        except Exception as e:                           # noqa: BLE001 - told below, the others go on
            bad.append('%s: %s' % (p.name, getattr(e, 'code', None) or type(e).__name__))
    yield 'records of the worker: %d of %d' % (done, len(found))
    if material:
        yield 'old material: %d files' % _material(lab, cipher, material)
    if sealed:
        lines = [json.dumps({'path': str(p), 'opened': False, 'exam': True, 'training': False, 'why_not': 'sealed'}, ensure_ascii=False)
                 for p in sealed]
        _atomic_write(lab.root / 'sealed.jsonl', ('\n'.join(lines) + '\n').encode('utf-8'))
    for b in bad:
        yield 'NOT WRITTEN ' + b


def _material(lab, cipher, material):
    out = []
    for top in map(Path, material):
        for p in sorted(top.rglob('*')) if top.is_dir() else [top]:
            if not p.is_file():
                continue
            rel = p.relative_to(top.parent)
            data, name, note = p.read_bytes(), rel, None
            author, judged = _who(rel)
            model = None
            if p.suffix == '.bin':
                record = _open(cipher, p)
                name, model = rel.with_name(rel.name + '.json'), record.get('model')
                author = 'gemma' if str(model).startswith('gemma') else 'code' if model is None else 'unknown'
                data = json.dumps(cut_secrets(record), ensure_ascii=False, indent=1).encode('utf-8')
                note = 'decrypted'
            elif p.suffix.lower() in TEXT:
                try:
                    text = data.decode('utf-8')
                    clean = cut_text(text)
                    if clean != text:
                        data, note = clean.encode('utf-8'), 'secrets cut'
                except UnicodeDecodeError:
                    pass
            to = lab.root / 'materials' / name
            to.parent.mkdir(parents=True, exist_ok=True)
            if not to.exists() or to.read_bytes() != data:
                _atomic_write(to, data)
            out.append(dict(path=name.as_posix(), original=str(p), sha256=hashlib.sha256(data).hexdigest(), note=note,
                            labels=labels(author, (), model, judged)))
    _atomic_write(lab.root / 'materials' / 'labels.jsonl', ('\n'.join(json.dumps(x, ensure_ascii=False) for x in out) + '\n').encode('utf-8'))
    return len(out)
