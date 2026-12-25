"""Contract release .9 (f1b5743d, c2-story-validation-20261219.9, server-only automatic assessment c2-auto-import/1):
the pin, the nullable target CVE for a non-CVE topic (as the VPS bb8d49ab story-input.php) and the owner-facing
auto-assessed marker (fragment verification source_reported, never used for a decision). Synthetic data only."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

import helpers as h
import story_fixtures as F
from c2worker import daystats, story_input, telegram
from c2worker.story_contract import VALIDATION_RELEASE, Contract
from c2worker.validate import Invalid, check_kev_binding

C = Contract()
CONTRACT = Path(h.ROOT).parent.parent / 'schemas' / 'content-agent-c2'


def example_job():
    d = json.loads((CONTRACT / 'v2.4' / 'example.story-cycle.json').read_text(encoding='utf-8'))
    return d['claim_response']['job']


def non_cve(snap):
    s = copy.deepcopy(snap)
    s['scope']['target']['cve'] = None
    return s


def automatic(snap):
    s = copy.deepcopy(snap)
    for src in s['sources']:
        if src['role'] != 'cyberdat_context':
            for fr in src['fragments']:
                fr['verification'] = 'source_reported'
    return s


class Pin(unittest.TestCase):
    def test_contract_release_9(self):
        pin = json.loads(Path(h.ROOT, 'c2worker', 'contract-pin.json').read_text())
        self.assertEqual(pin['contract_commit'][:8], 'cb10b951')
        self.assertEqual(VALIDATION_RELEASE, 'c2-story-validation-20261219.9')
        rules = json.loads((CONTRACT / 'v2.4' / 'validation-rules.json').read_text(encoding='utf-8'))
        self.assertEqual(rules['release'], VALIDATION_RELEASE)

    def test_evidence_schema_allows_null_target_cve(self):
        ev = json.loads((CONTRACT / 'v2.4' / 'evidence.schema.json').read_text(encoding='utf-8'))
        self.assertIn('null', json.dumps(ev))


class NonCveTopic(unittest.TestCase):
    def setUp(self):
        self.snap = example_job()['input']['evidence_snapshot']

    def test_identifiers_skip_the_bulletin_id_without_a_target_cve(self):
        drupal = dict(F.contract_inputs(C))['drupal']['input']['evidence_snapshot']
        with_cve = story_input.identifiers(drupal, C)
        without = story_input.identifiers(non_cve(drupal), C)
        bulletin = lambda xs: [e for e in xs if any(l['pointer'].endswith('/vendor_bulletin/advisory_id') for l in e['locations'])]
        self.assertTrue(bulletin(with_cve))          # the synthetic Drupal input: SA-CORE id bound to the target CVE
        self.assertEqual(bulletin(without), [])      # VPS: target cve null -> continue

    def test_support_has_no_cve_origins(self):
        sup = story_input.support(non_cve(self.snap), C)
        self.assertIsNone(sup['facts']['cve'])

    def test_kev_record_needs_a_target_cve(self):
        check_kev_binding(self.snap)
        with self.assertRaises(Invalid) as e:
            check_kev_binding(non_cve(self.snap))
        self.assertEqual(e.exception.code, 'KEV_CVE_MISMATCH')
        s = non_cve(self.snap)
        s['sources'] = [x for x in s['sources'] if x['role'] != 'cisa_kev']
        check_kev_binding(s)                         # no KEV source: nothing to bind

    def test_brief_target_without_cve_in_the_message(self):
        job = example_job()
        job['input']['brief'] = {'target': {'cve': None, 'vendor': 'Vates', 'product': 'Xen Orchestra'},
                                 'allowed_format': 'news_story'}
        facts = telegram.job_facts(job)
        self.assertEqual(facts['cve'], [])
        self.assertIn('CVE: —', telegram.draft_message(19, 1, 'T', facts, 'gemma4:31b', 1000, 'https://x/'))


class AutoAssessed(unittest.TestCase):
    def test_marker_from_fragment_verification(self):
        snap = example_job()['input']['evidence_snapshot']
        self.assertEqual(telegram.assessment(snap), 'manual')
        self.assertEqual(telegram.assessment(automatic(snap)), 'automatic')
        self.assertIsNone(telegram.assessment({'sources': []}))
        ctx_only = copy.deepcopy(automatic(snap))      # CyberDat context stays human_reviewed: not a manual plan
        self.assertTrue(any(s['role'] == 'cyberdat_context' for s in ctx_only['sources']))
        self.assertEqual(telegram.assessment(ctx_only), 'automatic')

    def test_draft_message_line(self):
        job = example_job()
        manual = telegram.job_facts(job)
        job['input']['evidence_snapshot'] = automatic(job['input']['evidence_snapshot'])
        auto = telegram.job_facts(job)
        self.assertEqual((manual['assessment'], auto['assessment']), ('manual', 'automatic'))
        line = 'Оценка темы: автоматическая (auto-assessed, c2-auto-import/1)'
        self.assertIn(line, telegram.draft_message(20, 1, 'T', auto, 'gemma4:31b', 1000, 'https://x/'))
        self.assertNotIn(line, telegram.draft_message(19, 1, 'T', manual, 'gemma4:31b', 1000, 'https://x/'))

    def test_daily_stats_count_auto_assessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            now = 1_800_000_000
            daystats.record(root, 'claim', 200, {'status': 'claimed', 'job_id': 20, 'attempt': 1, 'assessment': 'automatic'}, now=now)
            daystats.record(root, 'claim', 200, {'status': 'claimed', 'job_id': 21, 'attempt': 1, 'assessment': 'manual'}, now=now + 60)
            day = daystats.day_of(now)
            s = daystats.summary(daystats.load(root), day)
        self.assertEqual((s['claimed'], s['auto']), (2, 1))
        self.assertIn('auto-assessed): 1 из 2', daystats.report(s))
        self.assertIn('[auto-assessed]', daystats.report(s))
        self.assertIn('авто-оценка (auto-assessed): 1 из 2', daystats.telegram_text(s))


if __name__ == '__main__':
    unittest.main()
