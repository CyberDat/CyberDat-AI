"""Shared test fixtures: mock VPS on 127.0.0.1, fake Ollama, synthetic credentials generated at runtime."""
import copy
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from c2mock.server import MockVPS  # noqa: E402
from c2worker import facts, storage  # noqa: E402
from c2worker.contexts import Contexts, ContextsV1  # noqa: E402
from c2worker.ollama import CallFailed  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402
from c2worker.transport import Transport  # noqa: E402
from c2worker.vault import Secret  # noqa: E402
from c2worker.worker import Worker  # noqa: E402

SCHEMAS = Schemas()                       # protocol 2.3 (document/4): the wire protocol
SCHEMAS22 = Schemas(revision='2.2')       # historical 2.2 / document 3 vectors
SCHEMAS21 = Schemas(revision='2.1')       # historical 2.1 vectors
CAPS = facts.load_caps(SCHEMAS.root)
SCANNER = facts.Scanner(CAPS)
CONTEXTS = Contexts(SCHEMAS.root)         # c2-context/2 release c2-context/2@2026-12-12.1
CONTEXTS22 = ContextsV1(SCHEMAS.root)     # historical c2-context/1 (release bf540272)
# The contract's v2.3 cycles (approved release c2-context/2@2026-12-12.1) drive every worker test.
CYCLE = json.loads(Path(SCHEMAS.dir, 'example.explained-cycle.json').read_text(encoding='utf-8'))
BRIEF_CYCLE = json.loads(Path(SCHEMAS.dir, 'example.brief-cycle.json').read_text(encoding='utf-8'))
CYCLE_CONTRACT, BRIEF_CYCLE_CONTRACT = CYCLE, BRIEF_CYCLE
# historical 2.2 cycles (corrected to the approved c2-context/1 release bf540272 in contract 6398b73)
CYCLE22 = json.loads(Path(SCHEMAS22.dir, 'example.explained-cycle.json').read_text(encoding='utf-8'))
BRIEF_CYCLE22 = json.loads(Path(SCHEMAS22.dir, 'example.brief-cycle.json').read_text(encoding='utf-8'))
CYCLE21 = json.loads(Path(SCHEMAS21.dir, 'examples.cycle.json').read_text(encoding='utf-8'))
WINDOWS = os.name == 'nt'
MARK = re.compile(r' ?(\[[0-9]+\])+')


def cycle_input(job_id=1, cycle=None):
    inp = copy.deepcopy((cycle or CYCLE)['claim_response']['job']['input'])
    inp['job_id'] = job_id
    return inp


def cycle_input21(job_id=1):
    return cycle_input(job_id, CYCLE21)


class FakeCipher:
    def seal(self, data, purpose):
        return b'FAKE' + purpose + b'|' + data[::-1]

    def open(self, data, purpose):
        head = b'FAKE' + purpose + b'|'
        assert data.startswith(head)
        return data[len(head):][::-1]


def make_store(root=None, clock=time.time):
    root = root or Path(tempfile.mkdtemp(prefix='c2-test-'), 'data')
    if WINDOWS:
        return storage.Store(root, clock=clock)  # real DPAPI + owner-only ACL
    return storage.Store(root, cipher=FakeCipher(), acl=storage.NoAcl(), clock=clock)


DOC = CYCLE['complete']['result']['document']


def plain(text):
    return MARK.sub('', text)


def stage_of(schema):
    props = schema['properties']
    return 'plan' if 'headline_hook' in props else ('draft' if 'about_product' in props else 'verify')


class FakeOllama:
    """Deterministic stand-in for loopback Ollama (document/4 stages). It answers with the texts of the contract's
    example document (markers removed), so the worker's own assembly + checks run on real contract data.
    verify_text: {field: text} replacements returned by the verify call. Digests equal the fixture's synthetic pins."""

    def __init__(self, digests=None, delay=0.0, fail=None, verify_text=None, doc=None):
        pins = {m['name']: m['digest'] for m in CYCLE['claim_response']['job']['input']['generation']['allowed_models']}
        self._digests = digests or pins
        self.delay = delay
        self.fail = dict(fail or {})   # {(model, stage): outcome}
        self.calls = []
        self.loaded_model = None
        self.verify_text = verify_text
        self.doc = doc or DOC

    def version(self):
        return 'fake-0.0'

    def digests(self):
        return dict(self._digests)

    def only(self, model):
        self.loaded_model = model

    def unload(self, model):
        self.loaded_model = None

    def loaded(self):
        return [self.loaded_model] if self.loaded_model else []

    def warm(self, model, timeout_s=600, num_ctx=None, cancel=None):
        self.warms = getattr(self, 'warms', []) + [model]
        self.warm_ctx = getattr(self, 'warm_ctx', []) + [num_ctx]
        wf = getattr(self, 'warm_fail', None)          # outcome for every model, or {model: outcome}
        wf = wf.get(model) if isinstance(wf, dict) else wf
        if wf:
            raise CallFailed(wf, 1, load='http_5xx')
        time.sleep(getattr(self, 'warm_delay', 0))
        self.loaded_model = model
        return 1

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        stage = stage_of(schema)
        self.calls.append((model, stage))
        t0 = time.monotonic()
        while time.monotonic() - t0 < self.delay:
            if cancel is not None and cancel.is_set():
                raise CallFailed('cancelled', 1)
            time.sleep(0.01)
        outcome = self.fail.get((model, stage))
        if outcome:
            raise CallFailed(outcome, 5)
        value = getattr(self, '_' + stage)(schema['properties'])
        raw = json.dumps(value)
        return value, raw, {'duration_ms': 5, 'input_tokens': 100, 'output_tokens': 50, 'done_reason': 'stop'}

    def _plan(self, props):
        d = self.doc
        keys = props['headline_hook']['properties']['basis']['items']['enum']
        para = [k for k in keys if k.startswith('para')]
        whys = [k for k in keys if k.startswith('why')] or (['context'] if 'context' in keys else [])
        b = [para[0]] if para else [keys[0]]
        n_why = props['why_it_matters']['maxItems']
        v = {'headline_hook': {'text': plain(d['headline_hook']), 'basis': b}, 'dek': {'text': plain(d['dek']), 'basis': b},
             'tldr': [{'text': plain(t), 'basis': b} for t in d['tldr']],
             'what_happened': [{'text': plain(t), 'basis': ([para[i]] + para[1:2] * (i == 0)) if i < len(para) else b}
                               for i, t in enumerate(d['what_happened'])],
             'why_it_matters': [{'text': plain(t), 'basis': whys[:1] or b} for t in d.get('why_it_matters', [])[:n_why]],
             'cover': dict(d['cover'], basis=b)}
        if 'impact' in props:
            v['impact'] = d['key_facts']['impact']
        return v

    def _draft(self, props):
        d = self.doc
        v = {'about_product': plain(d['about_product'])}
        if 'attack_steps' in props:
            ids = props['attack_steps']['items']['properties']['support_id']['enum']
            v['attack_steps'] = [{'support_id': i, 'title': plain(s['title']), 'text': plain(s['text'])} for i, s in zip(ids, d['attack_steps'])]
        for name in ('how_to_check', 'what_to_do', 'unknowns'):
            if name in props:
                ids = props[name]['items']['properties']['support_id']['enum']
                v[name] = [{'support_id': i, 'text': plain(x['text'] if isinstance(x, dict) else x)} for i, x in zip(ids, d[name])]
        if 'lead_fixes' in props:
            v['lead_fixes'] = []
        return v

    def _verify(self, props):
        return {'fixes': [{'field': f, 'text': t} for f, t in (self.verify_text or {}).items()]}


def doc_with(**fields):
    """The example document with some top-level text fields replaced (a model answer the checks must refuse)."""
    d = copy.deepcopy(DOC)
    d.update(fields)
    return d


class Env:
    """Mock VPS + worker wired through real HTTP on 127.0.0.1."""

    def __init__(self, jobs=(1,), ollama=None, heartbeat_interval=0.2, store=None, job_inputs=None):
        self.worker_id = 'pc-test'
        self.key_id = str(uuid.uuid4())
        self.token = secrets.token_hex(32)
        self.basic_user = 'c2-worker-test'
        self.basic_secret = secrets.token_urlsafe(18)
        self.mock = MockVPS(SCHEMAS, SCANNER, self.worker_id, self.key_id, self.token, self.basic_user, self.basic_secret, CONTEXTS)
        for jid in jobs:
            self.mock.add_job(cycle_input(jid))
        for inp in job_inputs or []:
            self.mock.add_job(inp)
        self.origin = self.mock.serve()
        self.sleeps = []
        self.ollama = ollama or FakeOllama()
        self.store = store or make_store()
        self.transport = self.make_transport()
        self.worker = Worker(self.transport, self.store, SCHEMAS, SCANNER, CAPS, self.ollama, CONTEXTS,
                             sleep=self.fake_sleep, heartbeat_interval=heartbeat_interval, idle_status_seconds=0)

    def make_transport(self, token=None):
        return Transport('local-mock', self.origin, self.worker_id, self.key_id, Secret(token or self.token),
                         self.basic_user, Secret(self.basic_secret), SCHEMAS, sleep=self.fake_sleep)

    def fake_sleep(self, seconds):
        self.sleeps.append(seconds)

    def new_worker(self, **kw):
        return Worker(self.transport, self.store, SCHEMAS, SCANNER, CAPS, kw.pop('ollama', self.ollama), CONTEXTS,
                      sleep=self.fake_sleep, heartbeat_interval=kw.pop('heartbeat_interval', 0.2), idle_status_seconds=0, **kw)

    def close(self):
        self.mock.shutdown()


def run_until_stop(worker, iterations=10):
    from c2worker.worker import Stop
    try:
        worker.run(max_iterations=iterations, idle_stop=True)
    except Stop as e:
        return e.reason
    return 'ITERATIONS'
