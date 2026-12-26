"""Protocol 2.5: one bulletin with several CVEs or one investigation, one article. Synthetic inputs only (group_fixtures.py and
fixtures/investigation.synthetic.json): what a job has to be, which article belongs to it, and every request on the wire."""
import copy
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

import helpers as h
import group_fixtures as G
from c2worker import GROUP_RELEASE_ID, WIRE, daystats, story_check, telegram
from c2worker.jsonutil import sha256_jcs
from c2worker.schemas import Schemas
from c2worker.story_contract import GROUP_RELEASE, Contract
from c2worker.transport import ApiError
from c2worker.validate import Invalid
from c2worker.worker import CLAIM_EXTENSIONS, OLD_EXTENSIONS, WORKER_VERSION, Worker, rid, wire_stage

C, S = Contract(), Schemas(revision='2.5')
PIN = json.loads(Path(__file__).resolve().parents[1].joinpath('c2worker', 'contract-pin.json').read_text())
REPORT = json.loads((Path(__file__).parent / 'fixtures' / 'investigation.synthetic.json').read_text(encoding='utf-8'))['input']


def code(fn, *a):
    try:
        fn(*a)
    except Invalid as e:
        return str(e)
    return 'PASS'


def job_code(job):
    return code(story_check.validate_job25, job, S, C)


def result_code(result, job):
    return code(story_check.validate_result25, result, job, S, C)


def report_job(change=None):
    inp = copy.deepcopy(REPORT)
    if change:
        change(inp['evidence_snapshot'])
        inp['evidence_sha256'] = sha256_jcs(inp['evidence_snapshot'])
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': copy.deepcopy(G.LEASE)}


class Release(unittest.TestCase):
    def test_pin_and_wire(self):
        self.assertEqual((PIN['release'] if 'release' in PIN else GROUP_RELEASE, GROUP_RELEASE_ID), (GROUP_RELEASE, GROUP_RELEASE))
        self.assertEqual(WIRE['2.5'], {'protocol': '2.5', 'facts_policy': 'c2-facts/14', 'document_revision': '6'})
        self.assertEqual((S.revision, C.registry['policy']), ('2.5', 'c2-source-domains/5'))      # pinned: every v2.5 file hash verified
        self.assertEqual(set(WIRE), {'2.3', '2.5'})

    def test_a_contract_of_another_release_does_not_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            for part in ('v2.5', 'identity'):
                (Path(tmp) / part).mkdir()
            profile = json.loads((G.ROOT / 'v2.5' / 'profile.json').read_text(encoding='utf-8'))
            (Path(tmp) / 'v2.5' / 'profile.json').write_text(json.dumps(dict(profile, release='c2-other')), encoding='utf-8')
            with self.assertRaises(RuntimeError):
                Contract(tmp)


class Job(unittest.TestCase):
    def test_group_sizes(self):
        for n in (1, 2, 7, 8):
            job = G.group_job(n)
            self.assertEqual((job_code(job), result_code(G.group_result(job), job), job['input']['brief']['covered_cves']), ('PASS', 'PASS', G.cves(n)))

    def test_brief_and_group_must_list_the_same_cves(self):
        job = G.group_job(7)
        job['input']['brief']['covered_cves'].pop()
        job['input_sha256'] = sha256_jcs(job['input'])
        self.assertNotEqual(job_code(job), 'PASS')

    def test_member_without_verified_pair_is_refused(self):
        job = G.group_job(7)
        job['input']['evidence_snapshot']['bulletin_group']['verified_pairs'].pop()
        self.assertNotEqual(job_code(G.rehash(job)), 'PASS')

    def test_bulletin_that_does_not_name_a_member_is_refused(self):
        self.assertNotEqual(job_code(G.group_job(7, text=G.passage('Xen Orchestra', G.cves(7)[:-1]))), 'PASS')

    def test_a_product_family_must_be_proven_by_the_bulletin(self):
        for bulletin in (None, 'Qups 8 and Quos 8'):
            self.assertEqual(job_code(G.family_job(bulletin=bulletin)), 'PASS')
        self.assertEqual(job_code(G.family_job(bulletin='Quos 8')), 'SOURCE_ORIGIN_INVALID')
        for members in (['Quos', 'Qutv'], ['Qups', 'Quos'], ['Quos']):
            self.assertEqual(job_code(G.family_job(members=members)), 'TARGET_MISMATCH', members)
        for bad in (None, {}, {'literal': 'Quos and Qups'}, {'literal': 'Quos and Qups', 'members': [], 'x': 1}):
            job = G.family_job()
            job['input']['evidence_snapshot']['bulletin_group']['product_family'] = bad
            self.assertNotEqual(job_code(G.rehash(job)), 'PASS', bad)

    def test_both_registry_revisions_are_read(self):
        for policy, want in (('c2-source-domains/4', True), ('c2-source-domains/5', True), ('c2-source-domains/3', False)):
            job = G.group_job(2)
            for src in job['input']['evidence_snapshot']['sources']:
                if src.get('vendor_bulletin'):
                    src['vendor_bulletin']['domain_policy_revision'] = policy
            self.assertEqual(job_code(G.rehash(job)) == 'PASS', want, policy)

    def test_a_job_of_another_protocol_or_a_changed_one(self):
        old = json.loads((G.ROOT / 'v2.4' / 'example.story-cycle.json').read_text(encoding='utf-8'))['claim_response']['job']
        self.assertEqual((job_code(old), job_code(dict(G.group_job(7), protocol='2.4'))), ('INVALID_SCHEMA', 'INVALID_SCHEMA'))
        self.assertEqual(job_code(dict(G.group_job(7), input_sha256='0' * 64)), 'INPUT_CHANGED')

    def test_an_investigation(self):
        job = report_job()
        self.assertEqual((job_code(job), story_check.is_investigation(job['input']), story_check.is_investigation(G.group_job(1)['input'])), ('PASS', True, False))
        self.assertEqual(job_code(report_job(lambda s: s['topic'].update(mentioned_cves=['CVE-2026-1234']))), 'INPUT_CHANGED')


class Result(unittest.TestCase):
    def test_the_article_covers_exactly_the_cves_of_its_job(self):
        job = G.group_job(7)
        for change in (lambda x: x.pop(), lambda x: x.pop(3), lambda x: x.append('CVE-2026-99999'), lambda x: x.reverse()):
            r = G.group_result(job)
            change(r['document']['covered_cves'])
            self.assertEqual(result_code(r, job), 'TARGET_MISMATCH')

    def test_an_article_of_the_old_writer_is_not_sent(self):
        job = G.group_job(1)
        r = dict(copy.deepcopy(G.EXAMPLE['result']), input_sha256=job['input_sha256'], evidence_sha256=job['input']['evidence_sha256'])
        self.assertEqual(result_code(r, job), 'INVALID_SCHEMA')


class Wire(unittest.TestCase):
    """Every request the worker builds matches the v2.5 schemas (claim asks only for 2.5 + c2-facts/14)."""

    def test_claim_status_fail_heartbeat(self):
        w = type('W', (), {'wire': WIRE['2.5'], 'protocol': '2.5', 'transport': object()})()
        w.image_policy = lambda: Worker.image_policy(w)
        caps = Worker.capabilities(w)
        self.assertEqual((caps['protocols'], caps['facts_policies']), (['2.5'], ['c2-facts/14']))
        self.assertTrue(S.is_valid('claim.schema.json#/$defs/request', {'schema': 'cyberdat-content-claim-request/2.5', 'protocol': '2.5', 'request_id': rid(), 'claim_id': rid(), 'capabilities': caps}))
        self.assertTrue(S.is_valid('status.schema.json#/$defs/request', {'schema': 'cyberdat-content-status-request/2.5', 'protocol': '2.5', 'request_id': rid(), 'worker_version': WORKER_VERSION, 'capabilities': caps, 'current_job_id': None, 'wake': {'enabled': True}}))
        identity = Worker.identity_of(G.group_job(7))
        for stage in ('claim', 'draft', 'verify', 'submitting'):
            self.assertTrue(S.is_valid('fail.schema.json#/$defs/request', Worker._fail_body(w, identity, 'LOCAL_SCHEMA_FAILED', stage, False)), stage)
            self.assertTrue(S.is_valid('heartbeat.schema.json#/$defs/request', {'schema': 'cyberdat-content-heartbeat-request/2.5', 'protocol': '2.5', 'request_id': rid(), 'identity': identity, 'phase': wire_stage(stage)}), stage)

    def test_complete_and_validate(self):
        job = G.group_job(7)
        complete = {'schema': 'cyberdat-content-complete-request/2.5', 'protocol': '2.5', 'request_id': rid(), 'identity': Worker.identity_of(job), 'submission_id': rid(), 'result': G.group_result(job)}
        self.assertTrue(S.is_valid('complete.schema.json#/$defs/request', complete))
        body = Worker.precheck(SimpleNamespace(protocol='2.5', transport=SimpleNamespace(call=lambda r, b: b)), complete)
        self.assertEqual((body['schema'], S.is_valid('validate.schema.json', body)), ('cyberdat-content-validate-request/2.5', True))

    def test_an_older_plugin_is_asked_as_before(self):
        class Transport:
            bodies = []

            def call(self, action, body):
                self.bodies.append(copy.deepcopy(body))
                if body['capabilities']['extensions'] != OLD_EXTENSIONS:
                    raise ApiError(400, 'INVALID_SCHEMA')
                return {'control': {'mode': 'running', 'poll_after_seconds': 45, 'stop_after_current': False}, 'job': None}

        class Asking(Worker):
            protocol = '2.5'
        w = Asking.__new__(Asking)
        w.claim_id, w.build, w.extensions, w.transport, w.events = None, 'test', list(CLAIM_EXTENSIONS), Transport(), []
        w.capabilities, w.event, w.observe_control = (lambda: {}), (lambda *a, **k: None), (lambda c: None)
        for _twice in range(2):
            w.claim()
        self.assertEqual([b['capabilities']['extensions'] for b in w.transport.bodies], [CLAIM_EXTENSIONS, OLD_EXTENSIONS] * 2)      # asked anew every time: one refusal does not switch investigations off
        self.assertEqual(len({b['claim_id'] for b in w.transport.bodies}), 4)


class Message(unittest.TestCase):
    """What the owner reads about a job."""

    def message(self, facts):
        return telegram.draft_message(18, 1, 'Xen Orchestra flaws', facts, 'gemma4:31b', 1000, 'https://example.invalid/x')

    def test_every_covered_cve_or_the_publisher(self):
        facts = telegram.job_facts(G.group_job(7))
        self.assertEqual(facts['cve'], G.cves(7))
        self.assertIn('CVE (7): ' + ', '.join(G.cves(7)), self.message(facts))
        self.assertIn('CVE: CVE-2026-12345 ·', self.message(telegram.job_facts(G.group_job(1))))
        facts = telegram.job_facts(report_job())
        self.assertEqual((facts['cve'], facts['vendor']), ([], ['Fernwood Labs']))

    def test_the_marker_of_an_automatic_assessment(self):
        job, line = G.group_job(1), 'Оценка темы: автоматическая (auto-assessed, c2-auto-import/1)'
        for verification, want in (('human_reviewed', 'manual'), ('source_reported', 'automatic')):
            for src in job['input']['evidence_snapshot']['sources']:
                for fr in src['fragments'] if src['role'] != 'cyberdat_context' else ():
                    fr['verification'] = verification
            facts = telegram.job_facts(job)
            self.assertEqual((facts['assessment'], line in self.message(facts)), (want, want == 'automatic'))
        self.assertIsNone(telegram.assessment({'sources': []}))

    def test_the_statistics_of_the_day_count_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = 1_800_000_000
            for i, kind in enumerate(('automatic', 'manual')):
                daystats.record(Path(tmp), 'claim', 200, {'status': 'claimed', 'job_id': 20 + i, 'attempt': 1, 'assessment': kind}, now=now + 60 * i)
            s = daystats.summary(daystats.load(Path(tmp)), daystats.day_of(now))
        self.assertEqual((s['claimed'], s['auto']), (2, 1))
        self.assertIn('auto-assessed): 1 из 2', daystats.report(s))
        self.assertIn('авто-оценка (auto-assessed): 1 из 2', daystats.telegram_text(s))


if __name__ == '__main__':
    unittest.main()
