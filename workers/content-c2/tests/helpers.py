"""Shared test fixtures: mock VPS on 127.0.0.1, fake Ollama, synthetic credentials generated at runtime."""
import copy
import json
import os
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
from c2worker.ollama import CallFailed  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402
from c2worker.transport import Transport  # noqa: E402
from c2worker.vault import Secret  # noqa: E402
from c2worker.worker import Worker  # noqa: E402

SCHEMAS = Schemas()
CAPS = facts.load_caps(SCHEMAS.dir)
SCANNER = facts.Scanner(CAPS)
CYCLE = json.loads(Path(SCHEMAS.dir, 'examples.cycle.json').read_text(encoding='utf-8'))
WINDOWS = os.name == 'nt'


def cycle_input(job_id=1):
    inp = copy.deepcopy(CYCLE['claim_response']['job']['input'])
    inp['job_id'] = job_id
    return inp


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


class FakeOllama:
    """Deterministic stand-in for loopback Ollama. Digests equal the fixture's synthetic pins."""

    def __init__(self, digests=None, delay=0.0, fail=None, verify_text=None):
        pins = {m['name']: m['digest'] for m in CYCLE['claim_response']['job']['input']['generation']['allowed_models']}
        self._digests = digests or pins
        self.delay = delay
        self.fail = dict(fail or {})   # {(model, stage): outcome}
        self.calls = []
        self.loaded_model = None
        self.verify_text = verify_text

    def version(self):
        return 'fake-0.0'

    def digests(self):
        return dict(self._digests)

    def only(self, model):
        self.loaded_model = model

    def unload(self, model):
        self.loaded_model = None

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        stage = 'plan' if 'title_idea' in schema['properties'] else ('verify' if 'CHECKER FINDINGS' in messages[1]['content'] else 'draft')
        self.calls.append((model, stage))
        t0 = time.monotonic()
        while time.monotonic() - t0 < self.delay:
            if cancel is not None and cancel.is_set():
                raise CallFailed('cancelled', 1)
            time.sleep(0.01)
        outcome = self.fail.get((model, stage))
        if outcome:
            raise CallFailed(outcome, 5)
        if stage == 'plan':
            value = {'title_idea': 'advisory', 'points': [{'section': 'confirmed_facts', 'point': 'release', 'fragment_ids': ['E1']}]}
        else:
            s = {sec['id']: sec['body'] for sec in DOC['sections']}
            value = {'title': DOC['title'], 'summary': DOC['summary'], **s, 'fragment_ids': ['E1']}
            if stage == 'verify' and self.verify_text:
                value.update(self.verify_text)
        raw = json.dumps(value)
        return value, raw, {'duration_ms': 5, 'input_tokens': 100, 'output_tokens': 50, 'done_reason': 'stop'}


class Env:
    """Mock VPS + worker wired through real HTTP on 127.0.0.1."""

    def __init__(self, jobs=(1,), ollama=None, heartbeat_interval=0.2, store=None, job_inputs=None):
        self.worker_id = 'pc-test'
        self.key_id = str(uuid.uuid4())
        self.token = secrets.token_hex(32)
        self.basic_user = 'c2-worker-test'
        self.basic_secret = secrets.token_urlsafe(18)
        self.mock = MockVPS(SCHEMAS, SCANNER, self.worker_id, self.key_id, self.token, self.basic_user, self.basic_secret)
        for jid in jobs:
            self.mock.add_job(cycle_input(jid))
        for inp in job_inputs or []:
            self.mock.add_job(inp)
        self.origin = self.mock.serve()
        self.sleeps = []
        self.ollama = ollama or FakeOllama()
        self.store = store or make_store()
        self.transport = self.make_transport()
        self.worker = Worker(self.transport, self.store, SCHEMAS, SCANNER, CAPS, self.ollama,
                             sleep=self.fake_sleep, heartbeat_interval=heartbeat_interval, idle_status_seconds=0)

    def make_transport(self, token=None):
        return Transport('local-mock', self.origin, self.worker_id, self.key_id, Secret(token or self.token),
                         self.basic_user, Secret(self.basic_secret), SCHEMAS, sleep=self.fake_sleep)

    def fake_sleep(self, seconds):
        self.sleeps.append(seconds)

    def new_worker(self, **kw):
        return Worker(self.transport, self.store, SCHEMAS, SCANNER, CAPS, kw.pop('ollama', self.ollama),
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
