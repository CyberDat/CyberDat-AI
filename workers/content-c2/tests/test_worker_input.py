"""Contract 0f575e1 (owner 23.12), the wire: the build and the group_cve_facts extension in the claim, and
WORKER_INPUT_UNREADABLE reported before any model work. Synthetic inputs only."""
import copy
import json
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as h
import group_facts_reference as F
import group_fixtures as G
from c2worker import build, story_check, telegram
from c2worker.jsonutil import sha256_jcs
from c2worker.schemas import Schemas
from c2worker.stepapi import StepRunner, claims_paused
from c2worker.story_contract import Contract
from c2worker.transport import InputUnreadable, Transport, TransportError
from c2worker.validate import Invalid
from c2worker.worker import INPUT_UNREADABLE, Worker

C25 = Contract(group=True)
S25 = Schemas(revision='2.5')
CONTROL = {'mode': 'running', 'poll_after_seconds': 45, 'stop_after_current': False}


def job_of(inp, facts=True):
    inp = F.extend(inp) if facts else inp
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
            'lease': copy.deepcopy(G.LEASE)}


def live(job):
    job = copy.deepcopy(job)
    job['lease'].update(expires_at='2099-01-01T00:00:00Z', attempt_deadline='2099-01-01T00:00:00Z', lease_token='0' * 64)
    return job


class Wire25:
    """A 2.5 VPS as the worker sees it: checks every request against the pinned schema; claims go through the real
    response check of transport.py."""
    protocol = '2.5'
    image_policy = 'c2-illustrations/1'

    def __init__(self, jobs=(), disposition='worker_incompatible'):
        self.jobs, self.log, self.disposition = list(jobs), [], disposition

    def secrets(self):
        return []

    def call(self, route, body, budget_seconds=None):
        assert S25.is_valid(route + '.schema.json#/$defs/request', body), (route, body)
        self.log.append((route, copy.deepcopy(body)))
        if route == 'status':
            now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            return {'server_time': now, 'current_lease': None, 'control': CONTROL}
        if route == 'claim':
            value = {'schema': 'cyberdat-content-claim-response/2.5', 'protocol': '2.5', 'request_id': body['request_id'],
                     'control': CONTROL, 'job': self.jobs.pop(0) if self.jobs else None}
            t = object.__new__(Transport)
            t.protocol, t.wire, t.schemas = '2.5', {'protocol': '2.5'}, S25
            with mock.patch('c2worker.transport.profile_echo_ok', return_value=True):
                return t._accept('claim', body, {'X-CyberDat-Protocol': '2.5', 'Content-Type': 'application/json'},
                                 json.dumps(value).encode('utf-8'), self.image_policy)
        if route == 'heartbeat':
            return {'lease_id': body['identity']['lease_id'], 'expires_at': '2099-01-01T00:00:00Z', 'control': CONTROL}
        if route == 'fail':
            return {'job_id': body['identity']['job_id'], 'state': 'queued', 'attempts_used': 0,
                    'disposition': self.disposition, 'next_attempt_at': None, 'idempotent': False}
        raise AssertionError(route)

    def sent(self, route):
        return [b for r, b in self.log if r == route]


def make_worker(wire):
    return Worker(wire, h.make_store(), S25, h.SCANNER, h.CAPS, h.FakeOllama(), h.CONTEXTS, heartbeat_interval=60)


class ClaimBuild(unittest.TestCase):
    def test_claim_carries_the_build_and_the_extension(self):
        wire = Wire25()
        w = make_worker(wire)
        self.assertIsNone(w.claim())
        body = wire.sent('claim')[0]
        self.assertEqual(body['worker_version'], build.build_id())
        self.assertEqual(body['capabilities']['extensions'], ['group_cve_facts', 'vendor_investigation'])
        w.status()
        self.assertNotIn('extensions', wire.sent('status')[0]['capabilities'])      # claim only

    def test_older_protocol_claims_are_unchanged(self):
        env = h.Env()
        self.addCleanup(env.close)
        seen, call = [], env.transport.call

        def spy(route, body, **kw):
            seen.append((route, copy.deepcopy(body)))
            return call(route, body, **kw)
        env.transport.call = spy
        env.worker.claim()
        body = dict(seen)['claim']
        self.assertNotIn('worker_version', body)
        self.assertNotIn('extensions', body['capabilities'])

    def test_build_id_is_a_commit_or_a_hash_of_the_files_that_run(self):
        self.assertRegex(build.build_id(), r'^[A-Za-z0-9][A-Za-z0-9._+-]{6,63}$')
        with mock.patch.object(build, '_git', side_effect=['a' * 40, '']):
            self.assertEqual(build.compute(), 'a' * 40)
        with mock.patch.object(build, '_git', side_effect=['a' * 40, ' M story.py']):
            self.assertRegex(build.compute(), r'^a{40}\.d[0-9a-f]{8}$')
        with mock.patch.object(build, '_git', side_effect=OSError('no git')):
            self.assertRegex(build.compute(), r'^src-[0-9a-f]{16}$')


class UnreadableInput(unittest.TestCase):
    def check_reported(self, job):
        """The n8n steps on an input the worker cannot read: claim -> generate -> verify -> fail."""
        wire = Wire25([live(job)])
        w = make_worker(wire)
        r = StepRunner(w, presubmit=False)
        self.addCleanup(lambda: r.hb and r.hb.stop())
        jid = job['input']['job_id']
        c = r.step_claim({})
        gen = r.step_generate({'job_id': jid})
        ver = r.step_verify({'job_id': jid})
        f = r.step_fail({'job_id': jid, 'code': INPUT_UNREADABLE})
        self.assertEqual((c['status'], c['precheck']), ('claimed', INPUT_UNREADABLE))
        self.assertEqual((gen['status'], ver['verdict']), ('not_run', 'FAIL'))
        self.assertEqual(w.ollama.calls, [])                                         # no generation
        body, = wire.sent('fail')
        self.assertEqual(body['failure'], {'code': INPUT_UNREADABLE, 'stage': 'claim', 'retryable': False,
                                           'worker_version': wire.sent('claim')[0]['worker_version']})
        self.assertEqual(body['identity']['input_sha256'], job['input_sha256'])
        self.assertEqual((f['route'], f['disposition'], f['attempts_used']), ('fail', 'worker_incompatible', 0))
        self.assertIsNone(claims_paused(w.store.root))                               # other jobs go on
        self.assertIsNone(w.store.pending())
        return wire, r

    def test_input_outside_the_schema(self):
        job = job_of(G.group_input(7, C25))
        job['input']['brief']['per_cve_facts'][0]['new_field'] = 1
        job['input_sha256'] = sha256_jcs(job['input'])
        wire, r = self.check_reported(job)
        self.assertEqual(r.step_claim({})['reason'], 'queue_empty')                  # it polls on, with a new claim id
        first, second = wire.sent('claim')
        self.assertNotEqual(first['claim_id'], second['claim_id'])

    def test_input_without_evidence(self):
        job = job_of(G.group_input(7, C25))
        del job['input']['evidence_snapshot']
        self.check_reported(job)

    def test_input_that_fails_a_contract_predicate(self):
        job = job_of(G.group_input(7, C25))
        job['input']['evidence_sha256'] = 'f' * 64
        job['input_sha256'] = sha256_jcs(job['input'])
        self.check_reported(job)

    def test_a_refused_or_crashing_check(self):
        job = job_of(G.group_input(1, C25))
        for boom, reason in ((Invalid('SOURCE_ORIGIN_INVALID'), 'SOURCE_ORIGIN_INVALID'),
                             (KeyError('x'), 'CHECK_CRASHED_KeyError')):
            with self.subTest(reason=reason), mock.patch.object(story_check, 'validate_job25', side_effect=boom):
                w = make_worker(Wire25())
                kind, body = w.check_job(job, w.identity_of(job))
                self.assertEqual((kind, body['failure']['code'], w.last_invalid_code), ('fail', INPUT_UNREADABLE, reason))

    def test_a_refusal_of_a_readable_input_keeps_its_code(self):
        job = job_of(G.group_input(1, C25))
        for code in ('KEV_CVE_MISMATCH', 'EVIDENCE_INSUFFICIENT'):
            with self.subTest(code=code), mock.patch.object(story_check, 'validate_job25', side_effect=Invalid(code)):
                w = make_worker(Wire25())
                failure = w.check_job(job, w.identity_of(job))[1]['failure']
                self.assertNotEqual(failure['code'], INPUT_UNREADABLE)
                self.assertNotIn('worker_version', failure)

    def test_no_identity_no_fail(self):
        """The lease envelope itself is broken: a transport error, no invented identity."""
        for change in (lambda j: j['lease'].pop('lease_token'), lambda j: j['input'].pop('job_id'),
                       lambda j: j.update(input_sha256='x')):
            job = live(job_of(G.group_input(1, C25)))
            change(job)
            with self.assertRaises(TransportError) as e:
                make_worker(Wire25([job])).claim()
            self.assertNotIsInstance(e.exception, InputUnreadable)

    def test_the_saved_fail_is_resent_unchanged(self):
        wire = Wire25()
        w = make_worker(wire)
        body = w._fail_body(w.identity_of(live(job_of(G.group_input(1, C25)))), INPUT_UNREADABLE, 'claim', False)
        w.store.put_pending('fail', body)
        w.build = 'b' * 40                                       # a newer build after a restart: the claim's build stays
        w.flush_pending()
        self.assertEqual(wire.sent('fail'), [body])

    def test_contract_vectors(self):
        w = make_worker(Wire25())
        body = w._fail_body(w.identity_of(live(job_of(G.group_input(1, C25)))), INPUT_UNREADABLE, 'claim', False)
        cases = json.loads(Path(S25.dir, 'examples.worker-input.json').read_text(encoding='utf-8'))['cases']
        for case in cases:
            b = copy.deepcopy(body)
            for k, v in case['patch'].items():
                if v is None:
                    b['failure'].pop(k, None)
                else:
                    b['failure'][k] = v
            self.assertEqual(S25.is_valid('fail.schema.json#/$defs/request', b), case['valid'], case['id'])

    def test_messages(self):
        again = telegram.input_unreadable_message(7, 'INVALID_SCHEMA', 'worker_incompatible', 'a' * 40, 'https://example.invalid')
        hold = telegram.input_unreadable_message(7, 'INVALID_SCHEMA', 'hold', 'a' * 40, 'https://example.invalid')
        self.assertNotIn('HOLD', again)
        self.assertIn('HOLD', hold)


if __name__ == '__main__':
    unittest.main()
