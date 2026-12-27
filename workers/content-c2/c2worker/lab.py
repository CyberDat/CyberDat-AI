"""The AI lab: a private archive of everything the worker would otherwise delete, as readable JSON with labels.

The worker keeps its journal 30 days and refused drafts 7 days. Before a record is deleted it goes here; a record that could
not be archived is not deleted. The journal is encrypted with a key of this Windows and cannot be read after a new
installation, so the archive holds it decrypted, in a folder only the owner can open. Lease tokens, keys and passwords are
cut out. Nothing here trains a model: the labels only say what a later training may use.

Labels: job and version, hash of the source, version of the writer, who wrote the text, may it be used for training.
* A text that Claude, Codex or GPT wrote or judged is never for training, and neither are the instructions in `messages`.
* One source in ten, picked by the hash of the source, is an exam source for good: its records are never for training. The
  group depends on nothing but the source, so every version of an article stays on the same side.
"""
import hashlib
import json
import logging
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger('c2worker')

FOLDER = 'CyberDat AI Lab'
SCHEMA = 'cyberdat-ai-lab-record/1'
AUTHORS = ('gemma', 'code', 'owner', 'claude', 'codex', 'unknown')
OURS = ('gemma', 'code', 'owner')               # whose texts a model of ours may learn from
CUT = '[cut]'
_CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}', re.I)
_SECRET_KEY = re.compile(r'(?:^|[_-])(?:token|secret|password|passwd|authorization|api_?key|private_?key|cookie)$', re.I)
_SECRET_TEXT = re.compile(
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)'
    r'|\b(?:Bearer|Basic)\s+[A-Za-z0-9+/._~-]{16,}=*'
    r'|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b'
    r'|\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}', re.S)
_SECRET_FIELD = re.compile(        # "token": "..." inside a text, whatever the prefix of its name
    r'((?:token|secret|password|authorization|api_?key)\\?"?\s*[:=]\s*\\?"?)[A-Za-z0-9+/_.~-]{20,}=*', re.I)


class LabError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def default_dir(worker_root):
    """The owner's folder for the real worker; next to the records for a worker with a folder of its own (tests)."""
    from .storage import default_data_dir
    return Path.home() / FOLDER if Path(worker_root) == default_data_dir() else Path(worker_root) / 'lab'


# ---------------------------------------------------------------- secrets
def cut_text(text):
    return _SECRET_FIELD.sub(lambda m: m[1] + CUT, _SECRET_TEXT.sub(CUT, text))


def cut_secrets(value):
    """The same value without lease tokens, keys and passwords. Counters such as input_tokens stay."""
    if isinstance(value, dict):
        return {k: CUT if _SECRET_KEY.search(k) and isinstance(v, str) and v else cut_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [cut_secrets(v) for v in value]
    return cut_text(value) if isinstance(value, str) else value


# ---------------------------------------------------------------- sources and the exam
def source_key(url):
    """What a source is, whatever its version: the CVE for the page of one CVE, wherever it is published, else the address."""
    cves = {c.upper() for c in _CVE.findall(url)}
    if len(cves) == 1:
        return 'cve:' + cves.pop()
    u = urlsplit(url.strip())
    host = (u.hostname or '').lower().removeprefix('www.')
    query = '&'.join(sorted(q for q in u.query.split('&') if q and not q.lower().startswith('utm_')))
    return 'url:' + host + (u.path.rstrip('/') or '/') + ('?' + query if query else '')


def source_hash(key):
    return hashlib.sha256(key.encode('utf-8')).hexdigest()


def is_exam(digest):
    return int(digest[:16], 16) % 10 == 0


def sources_of(inp):
    """Every source of a claimed input, the main one first. Our own background texts are no sources."""
    snap = inp.get('evidence_snapshot') or {}
    keys = []
    subject = str((snap.get('topic') or {}).get('subject_key') or '')
    if _CVE.fullmatch(subject):
        keys.append('cve:' + subject.upper())
    keys += [source_key(s['url']) for s in snap.get('sources') or []
             if isinstance(s.get('url'), str) and s.get('role') != 'cyberdat_context']
    keys += ['cve:' + c.upper() for c in (inp.get('brief') or {}).get('covered_cves') or [] if isinstance(c, str)]
    return list(dict.fromkeys(keys))


# ---------------------------------------------------------------- labels
def author_of(model):
    return 'gemma' if str(model or '').lower().startswith('gemma') else 'unknown'


def labels(author, sources=(), model=None, judged_by=(), **about):
    """about: job_id, version, attempt, writer_version, ... as far as known (None: not known)."""
    if author not in AUTHORS:
        raise LabError('AUTHOR')
    hashes = [source_hash(k) for k in sources]
    exam = any(is_exam(x) for x in hashes)
    why = ('written by ' + author if author not in OURS else 'judged by ' + ', '.join(judged_by) if judged_by else
           'source not known' if not hashes else 'exam source' if exam else None)
    return dict(about, source=sources[0] if hashes else None, source_sha256=hashes[0] if hashes else None,
                sources=[{'key': k, 'sha256': x, 'exam': is_exam(x)} for k, x in zip(sources, hashes)],
                exam=exam, author=author, model=model, judged_by=list(judged_by), training=why is None, why_not=why)


class Lab:
    """root: the archive. worker_root: where the worker keeps its records. read_journal(path) -> the decrypted record."""

    def __init__(self, worker_root, read_journal, acl, root=None):
        self.worker_root = Path(worker_root)
        self.root = Path(root) if root else default_dir(worker_root)
        self.read_journal = read_journal
        self.acl = acl
        self.open = False
        self.told = None                                 # the trouble that is already in the log

    def ready(self):
        """The folder exists, is private, and is neither in a git repository nor in OneDrive."""
        if self.open and self.root.exists():
            return
        if any((p / '.git').exists() for p in (self.root, *self.root.parents)):
            raise LabError('LAB_IN_GIT')
        if any(p.name.lower().startswith('onedrive') for p in (self.root, *self.root.parents)):
            raise LabError('LAB_IN_ONEDRIVE')
        if not self.root.exists():
            self.root.mkdir(parents=True)
            self.acl.make_private(self.root)
        self.acl.verify_private(self.root)
        self.open = True

    # ------------------------------------------------------------ one record
    def put(self, path, record, label, **more):
        """Write one record and read it back. A record that is already there stays as it is, with its labels."""
        from .storage import _atomic_write
        self.ready()
        path = self.root / path
        body = json.loads(json.dumps(cut_secrets(record)))
        n = 1
        while path.exists():
            if json.loads(path.read_text('utf-8')).get('record') == body:
                return path
            n += 1                                       # the same name with another content: both stay
            path = path.with_name('%s~%d.json' % (path.name.split('~')[0].removesuffix('.json'), n))
        path.parent.mkdir(parents=True, exist_ok=True)
        whole = dict(more, schema=SCHEMA, labels=label, record=body)
        _atomic_write(path, json.dumps(whole, ensure_ascii=False, indent=1).encode('utf-8'))
        if json.loads(path.read_text('utf-8')) != json.loads(json.dumps(whole)):
            raise LabError('LAB_WRITE')
        return path

    def keep(self, kind, path, record, judged_by=(), writer_version=None):
        """A record of the worker (kind: journal, rejected, spool), before the worker deletes it."""
        path = Path(path)
        m = re.match(r'([0-9]{10})-([0-9]+)-a([0-9]+)-', path.name)
        created = int(m[1]) if m else int(path.stat().st_mtime)
        inner = record.get('body') if isinstance(record.get('body'), dict) else {}      # a request the server refused
        identity = inner.get('identity') or {}
        job = record.get('job_id') or identity.get('job_id') or (int(m[2]) if m else None)
        attempt = record.get('attempt') or identity.get('attempt') or (int(m[3]) if m else None)
        sha = record.get('input_sha256') or identity.get('input_sha256')
        if path.name.startswith('answers-'):             # the answers of an article that was never finished, named after its input
            sha = path.stem[8:]
        given = (record.get('job') or {}).get('input')
        inp = given or self._input(job, attempt, sha, created) or {}
        ended = self._ended(job, attempt, created)
        model = record.get('model') or ended.get('model')
        text = [record.get(k) for k in ('raw_response', 'answers', 'document', 'result', 'body')]
        author = 'code' if given is not None else author_of(model)
        label = labels(author, sources_of(inp), model, judged_by, job_id=job, version=record.get('version') or ended.get('version'),
                       attempt=attempt, created_at=created, stage=record.get('stage'),
                       writer_version=record.get('worker_version') or writer_version)
        if label['training'] and given is None and path.suffix != '.json' and not path.name.startswith('answers-') and not any(text):
            label.update(training=False, why_not='no text')
        if record.get('messages'):
            label['not_for_training'] = ['messages']     # the instructions were written by Claude and Codex
        return self.put(Path('worker', kind, path.name.rsplit('.', 1)[0] + '.json'), record, label, original=path.name)

    def _input(self, job, attempt, sha, created):
        """The claimed input a record belongs to: from the journal, or from the archive when the journal has let it go."""
        found = []
        for p in [*(self.worker_root / 'journal').glob('*-%s-a*-c0-job.bin' % (job or '*')),
                  *(self.root / 'worker' / 'journal').glob('*-%s-a*-c0-job*.json' % (job or '*'))]:
            try:
                got = self.read_journal(p) if p.suffix == '.bin' else json.loads(p.read_text('utf-8'))['record']
                j = got['job']
                at = int(p.name[:10])
                if j['input_sha256'].split(':')[-1].startswith(sha.split(':')[-1]) if sha else j['lease']['attempt'] == attempt and at <= created:
                    found.append((at, j['input']))
            except Exception:                            # noqa: BLE001 - one damaged input must not stop the others
                continue
        return max(found, key=lambda f: f[0])[1] if found else None

    def _ended(self, job, attempt, created):
        """{model, version} of the attempt, from the statistics of the worker."""
        out = {}
        try:
            for line in (self.worker_root / 'job-stats.jsonl').read_text('utf-8').splitlines():
                e = json.loads(line)
                if e.get('job') == job and e.get('attempt') == attempt and e.get('at', 0) >= created - 3600 and \
                        e.get('at', 0) <= created + 3 * 3600:
                    out.update({k: e[k] for k in ('model', 'version') if e.get(k)})
        except (OSError, ValueError):
            pass
        return out

    # ------------------------------------------------------------ before the worker deletes
    def let_go(self, expired):
        """expired: [(kind, path, read)]. Archives each record, then deletes it; one that could not be archived stays.
        Returns the number deleted. Never raises: the work on articles goes on, and the log gets one line."""
        gone, kept, why = 0, 0, ''
        for kind, path, read in expired:
            try:
                self.keep(kind, path, read(path))
                path.unlink()
                gone += 1
            except Exception as e:                       # noqa: BLE001
                kept += 1
                why = getattr(e, 'code', None) or type(e).__name__
        if kept and self.told != (kept, why):
            log.warning('ai_lab_not_written kept=%d code=%s: nothing of it is deleted', kept, why)
        self.told = (kept, why) if kept else None
        return gone


# ---------------------------------------------------------------- how much there is
def summary(root):
    root = Path(root)
    out = {'records': 0, 'training': 0, 'exam': 0, 'kinds': {}, 'authors': {}, 'jobs': set(), 'exam_sources': set(),
           'sources': set(), 'materials': 0, 'files': 0, 'bytes': 0, 'sealed': 0, 'damaged': 0}
    for p in root.rglob('*'):
        if p.is_file():
            out['files'] += 1
            out['bytes'] += p.stat().st_size
    for p in sorted((root / 'worker').rglob('*.json')):
        try:
            got = json.loads(p.read_text('utf-8'))['labels']
        except (ValueError, KeyError, OSError):
            out['damaged'] += 1
            continue
        kind = p.parent.name
        out['records'] += 1
        out['kinds'][kind] = out['kinds'].get(kind, 0) + 1
        out['authors'][got['author']] = out['authors'].get(got['author'], 0) + 1
        out['training'] += bool(got['training'])
        out['exam'] += bool(got['exam'])
        out['jobs'].add(got.get('job_id'))
        for s in got['sources']:
            out['sources'].add(s['sha256'])
            if s['exam']:
                out['exam_sources'].add(s['sha256'])
    for name, key in (('materials/labels.jsonl', 'materials'), ('sealed.jsonl', 'sealed')):
        if (root / name).exists():
            out[key] = sum(1 for line in (root / name).read_text('utf-8').splitlines() if line.strip())
    return out


def report(root):
    s = summary(root)
    pairs = lambda d: ', '.join('%s %d' % kv for kv in sorted(d.items())) or '-'      # noqa: E731
    return '\n'.join([
        'Архив: %s' % root,
        'Записей воркера: %d (%s), заданий: %d' % (s['records'], pairs(s['kinds']), len(s['jobs'])),
        'Кто написал: %s' % pairs(s['authors']),
        'Можно в обучение: %d' % s['training'],
        'Экзамен: записей %d, источников %d из %d' % (s['exam'], len(s['exam_sources']), len(s['sources'])),
        'Старые материалы: %d файлов (в обучение нельзя)' % s['materials'],
        'Запечатано, не открыто: %d путей' % s['sealed'],
        *(['Повреждено: %d' % s['damaged']] if s['damaged'] else []),
        'Занято: %.1f МБ, файлов: %d' % (s['bytes'] / 1e6, s['files'])])
