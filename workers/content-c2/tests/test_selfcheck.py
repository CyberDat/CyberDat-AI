"""Contract self-check at serve start (owner 21.12): a worker whose own contract view disagrees with the contract it
claims under pauses claims before any job is taken. Synthetic: the public contract examples only."""
import json
import tempfile
import unittest
from types import SimpleNamespace

import helpers  # noqa: F401
from c2worker import selfcheck, stepapi, telegram
from c2worker.schemas import Schemas
from c2worker.story_contract import Contract

S24, S25 = Schemas(revision='2.4'), Schemas(revision='2.5')
C24, C25 = Contract(), Contract(group=True)


def registry_24_in_25():
    """The 20.12 bug (#236): the 2.5 worker kept the 2.4 source registry."""
    c = Contract(group=True)
    c.registry = json.loads((c.dir / 'source-domains.json').read_text(encoding='utf-8'))
    return c


class Run(unittest.TestCase):
    def test_both_story_protocols_pass(self):
        for p, s, c in (('2.4', S24, C24), ('2.5', S25, C25)):
            ok, code, lines = selfcheck.run(p, s, lambda c=c: c)
            self.assertTrue(ok, (p, code, lines))
            self.assertIn('example job and document pass', lines[-1])

    def test_registry_of_another_protocol_is_caught(self):
        ok, code, lines = selfcheck.run('2.5', S25, registry_24_in_25)
        self.assertFalse(ok)
        self.assertEqual(code, 'SOURCE_POLICY')
        self.assertIn('c2-source-domains/5', lines[-1])
        self.assertIn('c2-source-domains/2', lines[-1])

    def test_registry_revision_the_worker_does_not_know_is_caught(self):
        """The 2.5 schema allows /4 and /5 (jobs frozen before 24.12): a worker that reads only one of them must not claim."""
        c = Contract(group=True)
        c.older_source_policies = ()
        ok, code, lines = selfcheck.run('2.5', S25, lambda: c)
        self.assertEqual((ok, code), (False, 'SOURCE_POLICY'))
        self.assertIn('c2-source-domains/4,c2-source-domains/5', lines[-1])
        c = Contract(group=True)
        c.registry = dict(c.registry, policy='c2-source-domains/4')      # the worker before this release
        self.assertEqual(selfcheck.run('2.5', S25, lambda: c)[:2], (False, 'SOURCE_POLICY'))

    def test_story_release_mismatch_is_caught(self):
        c = Contract(group=True)
        c.release = 'c2-story-other'
        ok, code, _ = selfcheck.run('2.5', S25, lambda: c)
        self.assertEqual((ok, code), (False, 'STORY_RELEASE'))

    def test_contract_that_does_not_load(self):
        def boom():
            raise RuntimeError('pin')
        self.assertEqual(selfcheck.run('2.5', S25, boom)[:2], (False, 'CONTRACT_LOAD'))

    def test_example_job_refused_by_the_worker_check(self):
        ok, code, _ = selfcheck.run('2.5', S24, lambda: C25)   # 2.4 schemas cannot read a 2.5 job
        self.assertFalse(ok)
        self.assertTrue(code.startswith('EXAMPLE_JOB:'), code)

    def test_old_protocol_is_skipped(self):
        self.assertTrue(selfcheck.run('2.3', None, None)[0])


class AtStart(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.events = []
        self.w = SimpleNamespace(protocol='2.5', schemas=S25, contract=lambda: C25, clock=lambda: 1797800000,
                                 store=SimpleNamespace(root=self.tmp.name),
                                 event=lambda kind, **kw: self.events.append(kind))
        self.sent = []
        self.notifier = SimpleNamespace(send=self.sent.append)

    def tearDown(self):
        self.tmp.cleanup()

    def test_failure_pauses_claims_and_tells_telegram(self):
        ok = stepapi.selfcheck_at_start(self.w, self.notifier, 'https://q.invalid',
                                        run=lambda: selfcheck.run('2.5', S25, registry_24_in_25))
        self.assertFalse(ok)
        pause = stepapi.claims_paused(self.tmp.name)
        self.assertEqual(pause['reason'], 'SELF_CHECK:SOURCE_POLICY')
        self.assertIsNone(pause['job_id'])
        self.assertIn('self_check_failed', self.events)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('SOURCE_POLICY', self.sent[0])
        self.assertIn('попытки не потрачены', self.sent[0])

    def test_pass_removes_only_its_own_pause(self):
        stepapi.pause_claims(self.tmp.name, None, 'SELF_CHECK:SOURCE_POLICY', 1)
        self.assertTrue(stepapi.selfcheck_at_start(self.w, self.notifier, 'q'))
        self.assertIsNone(stepapi.claims_paused(self.tmp.name))
        self.assertIn('self_check_pause_removed', self.events)

    def test_pass_keeps_a_claim_hold_pause(self):
        stepapi.pause_claims(self.tmp.name, 236, 'SOURCE_ORIGIN_INVALID', 1)
        self.assertTrue(stepapi.selfcheck_at_start(self.w, self.notifier, 'q'))
        self.assertEqual(stepapi.claims_paused(self.tmp.name)['job_id'], 236)
        self.assertEqual(self.sent, [])

    def test_message_is_bounded(self):
        text = telegram.self_check_message('2.5', 'X' * 500, 'y' * 900, 'q')
        self.assertLess(len(text), 600)


if __name__ == '__main__':
    unittest.main()
