"""Local record of every local FAIL: which field, which rule, what the validator said, and the rejected draft.

* The log line names the field path, the rule (schema keyword or contract code) and a bounded validator message.
* The rejected draft (document + problems, never provenance secrets or the lease) is kept as JSON in the worker's private
  data directory (<data>/rejected, owner-only ACL inherited from the data directory) for REJECT_RETENTION_S (7 days),
  then it goes to the archive of the owner (lab.py) and is deleted here. It never goes to git or to the VPS.
"""
import json
import re
import time
from pathlib import Path

from . import build

REJECT_RETENTION_S = 7 * 86400
MESSAGE_MAX = 240
_NAME = re.compile(r'^(\d{10})-\d+-a\d+-[a-z_]+\.json$')


def pointer(path):
    """jsonschema deque path -> JSON pointer."""
    return '/' + '/'.join(str(p).replace('~', '~0').replace('/', '~1') for p in path) if path else ''


def _bounded(text):
    text = re.sub(r'\s+', ' ', str(text)).strip()
    return text if len(text) <= MESSAGE_MAX else text[:MESSAGE_MAX - 1] + '…'


def schema_problems(validator, instance, prefix=''):
    """Every schema error of instance: [{field, rule, message}] (field relative to the document when prefix is given)."""
    out = []
    for e in sorted(validator.iter_errors(instance), key=lambda e: list(map(str, e.absolute_path))):
        field = pointer(e.absolute_path)
        if prefix and field.startswith(prefix):
            field = field[len(prefix):] or '/'
        out.append({'field': field or '/', 'rule': 'schema:' + str(e.validator), 'message': _bounded(e.message)})
    return out[:20]


def problem(field, rule, message=''):
    return {'field': field, 'rule': rule, 'message': _bounded(message)}


def log_line(job_id, code, stage, problems):
    """One line per problem, for serve.log; the message is bounded."""
    if not problems:
        return ['local_fail job_id=%s code=%s stage=%s field=- rule=- message=-' % (job_id, code, stage)]
    return ['local_fail job_id=%s code=%s stage=%s field=%s rule=%s message=%s'
            % (job_id, code, stage, p.get('field') or '-', p.get('rule') or '-', json.dumps(p.get('message') or '', ensure_ascii=False))
            for p in problems]


class RejectStore:
    """<data>/rejected/<created>-<job>-a<attempt>-<stage>.json; cleaned on every save and on serve start.
    lab: the archive (storage.Store.lab) an old record goes to first. Without it nothing is deleted."""

    def __init__(self, root, clock=time.time, lab=None):
        self.dir = Path(root, 'rejected')
        self.lab = lab
        self.clock = clock

    def save(self, job_id, attempt, stage, code, problems, document, extra=None):
        self.dir.mkdir(exist_ok=True)
        self.cleanup()
        created = int(self.clock())
        name = '%010d-%d-a%d-%s.json' % (created, job_id, attempt, re.sub(r'[^a-z_]', '_', stage.lower()))
        record = {'schema': 'cyberdat-c2-rejected-draft/1', 'job_id': job_id, 'attempt': attempt, 'stage': stage,
                  'code': code, 'created_at': created, 'delete_after': created + REJECT_RETENTION_S,
                  'problems': problems, 'document': document, 'worker_version': build.build_id()}
        if extra:
            record.update(extra)
        tmp = self.dir / ('.tmp-' + name)
        tmp.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding='utf-8')
        tmp.replace(self.dir / name)
        return self.dir / name

    def cleanup(self):
        if not self.dir.exists():
            return 0
        now, removed, expired = self.clock(), 0, []
        for p in sorted(self.dir.iterdir()):
            m = _NAME.fullmatch(p.name)
            if m and now - int(m[1]) >= REJECT_RETENTION_S:
                expired.append(('rejected', p, lambda p: json.loads(p.read_text('utf-8'))))
            elif p.name.startswith('.tmp-'):
                p.unlink()
                removed += 1
        return removed + (self.lab.let_go(expired) if self.lab is not None else 0)

    def list(self):
        return sorted(p.name for p in self.dir.iterdir() if _NAME.fullmatch(p.name)) if self.dir.exists() else []
