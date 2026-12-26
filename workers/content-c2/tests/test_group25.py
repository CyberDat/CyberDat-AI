"""Protocol 2.5 (contract release c2-bulletin-identity-20261226.11): one bulletin, several CVEs, one article.

Synthetic inputs only (tests/group_fixtures.py, built from the public contract example). Covers the owner's list:
a 7-CVE group (Mitel-sized) keeps every CVE and none extra, different fixed versions stay paired with their
component, a single CVE still works, an old-protocol job is refused with a reason code, and a group CVE missing from
the document is a check error."""
import copy
import json
import re
import threading
import time
import unittest
from pathlib import Path

import helpers  # noqa: F401  (puts the worker on sys.path)
import group_fixtures as G
import test_story as TS
from c2worker import GROUP_RELEASE_ID, STORY_PROTOCOLS, WIRE, story_check
from c2worker.schemas import Schemas
from c2worker.story import StoryPipeline
from c2worker.story_contract import Contract
from c2worker.validate import Invalid

C25 = Contract(group=True)
S25 = Schemas(revision='2.5')
PIN = json.loads(Path(__file__).resolve().parents[1].joinpath('c2worker', 'contract-pin.json').read_text())
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}')


def code(fn, *a):
    try:
        fn(*a)
    except Invalid as e:
        return str(e)
    return 'PASS'


def doc_code(result, job):
    try:
        C25.validate_document(result, job['input'])
    except ValueError as e:
        return getattr(e, 'code', None) or str(e)
    return 'PASS'


def prose(doc):
    return json.dumps({k: v for k, v in doc.items() if k != 'covered_cves'}, ensure_ascii=False)


def generate(job, calls=None):
    pipe = StoryPipeline(TS.ReplayOllama(calls), TS.Journal(), C25, 'x/test', 'fake')
    return pipe.run(copy.deepcopy(job), time.monotonic() + 600, lambda p: None, threading.Event())


class Release(unittest.TestCase):
    def test_pin_and_wire(self):
        self.assertEqual(PIN['contract_commit'][:8], 'ccbcc360')
        self.assertEqual(WIRE['2.5'], {'protocol': '2.5', 'facts_policy': 'c2-facts/14', 'document_revision': '6'})
        self.assertEqual(STORY_PROTOCOLS, ('2.4', '2.5'))
        self.assertEqual(GROUP_RELEASE_ID, 'c2-bulletin-identity-20261226.11')
        self.assertEqual(C25.document_schema, 'cyberdat-content-document/6')
        self.assertEqual(S25.revision, '2.5')            # pinned: every v2.5 file hash verified

    def test_contract_example_passes(self):
        ex = G.EXAMPLE
        self.assertEqual(doc_code(ex['result'], {'input': ex['input']}), 'PASS')


class SevenCveGroup(unittest.TestCase):
    """Mitel-sized: one bulletin, one product, seven CVEs."""

    @classmethod
    def setUpClass(cls):
        cls.job = G.group_job(7, C25)
        cls.ids = G.cves(7)

    def test_job_is_valid(self):
        self.assertEqual(code(story_check.validate_job25, self.job, S25, C25), 'PASS')
        self.assertEqual(self.job['input']['brief']['covered_cves'], self.ids)

    def test_generated_document_covers_all_seven_and_nothing_else(self):
        doc, prov, diag = generate(self.job)
        self.assertEqual(doc['schema'], 'cyberdat-content-document/6')
        self.assertEqual(doc['covered_cves'], self.ids)
        self.assertEqual(CVE_RE.findall(prose(doc)), [])      # ids come from code (covered_cves), never model prose
        r = story_check.result25(self.job, doc, prov, diag.get('warnings_out') or ())
        self.assertTrue(story_check.validate_result25(r, self.job, S25, C25))

    def test_missing_cve_is_a_check_error(self):
        for drop in (0, 3, 6):
            r = G.group_result(self.job)
            del r['document']['covered_cves'][drop]
            self.assertEqual(code(story_check.validate_result25, r, self.job, S25, C25), 'TARGET_MISMATCH', drop)
            self.assertEqual(doc_code(r, self.job), 'TARGET_MISMATCH')

    def test_extra_cve_is_a_check_error(self):
        r = G.group_result(self.job)
        r['document']['covered_cves'] = sorted(r['document']['covered_cves'] + ['CVE-2026-99999'])
        self.assertEqual(code(story_check.validate_result25, r, self.job, S25, C25), 'TARGET_MISMATCH')

    def test_reordered_or_duplicated_cves_are_refused(self):
        r = G.group_result(self.job)
        r['document']['covered_cves'] = list(reversed(self.ids))
        self.assertNotEqual(code(story_check.validate_result25, r, self.job, S25, C25), 'PASS')
        r['document']['covered_cves'] = self.ids[:-1] + [self.ids[0]]
        self.assertNotEqual(code(story_check.validate_result25, r, self.job, S25, C25), 'PASS')

    def test_count_in_headline_is_refused_by_contract(self):
        r = G.group_result(self.job)
        r['document']['hook'] = 'Xen Orchestra: 7 vulnerabilities fixed [1]'
        self.assertNotEqual(doc_code(r, self.job), 'PASS')

    def test_group_rule_reaches_the_prompt(self):
        from c2worker.story import GROUP_RULE, StoryPlan
        plan = StoryPlan(copy.deepcopy(self.job), C25)
        self.assertEqual(plan.covered, self.ids)
        self.assertIn('ONE BULLETIN, SEVERAL VULNERABILITIES', GROUP_RULE)


class SourceRegistry(unittest.TestCase):
    """20.12 #236 (Mitel): 2.5 checks source origins against the 2.5 registry (now c2-source-domains/5, identity/source-domains.json), which
    adds the official vendor bulletin registries; the 2.4 registry (c2-source-domains/2) lacks them and refused the
    real job with SOURCE_ORIGIN_INVALID at claim."""

    def snapshot_with(self, entry):
        s = copy.deepcopy(G.group_input(7, C25)['evidence_snapshot'])
        vendor = next(x for x in s['sources'] if x['role'] == 'vendor_advisory')
        vendor['origin']['registry_entry'] = entry
        vendor['origin']['independence_group'] = next(e for e in C25.registry['entries'] if e['id'] == entry)['independence_group']
        return s

    def test_25_uses_its_own_registry(self):
        from c2worker import story_input
        self.assertEqual(C25.registry['policy'], 'c2-source-domains/5')
        self.assertEqual(TS.C.registry['policy'], 'c2-source-domains/2')
        for entry in ('mitel', 'barracuda', 'acronis', 'ping', 'vercel-nextjs', 'liferay'):
            story_input.reports(self.snapshot_with(entry), C25.registry)          # no SOURCE_ORIGIN_INVALID
            with self.assertRaises(Exception):
                story_input.reports(self.snapshot_with(entry), TS.C.registry)   # the d4a49a9 defect


class ImportCoverage(unittest.TestCase):
    """Contract ccbcc36 (24.12): product families, registry /5 beside /4, an empty check list."""

    def job_code(self, job):
        return code(story_check.validate_job25, G.rehash(job, C25), S25, C25)

    def test_family_job_passes_and_generates(self):
        for bulletin in (None, 'Qups 8 and Quos 8'):
            job = G.family_job(C25, bulletin=bulletin)
            self.assertEqual(self.job_code(job), 'PASS')
            self.assertEqual(job['input']['evidence_snapshot']['scope']['target']['product'], 'Quos and Qups')
        job = G.family_job(C25)
        calls = json.loads(json.dumps(TS.REPLAY['calls']).replace('Xen Orchestra', 'Quos and Qups'))
        doc, prov, _ = generate(job, calls)
        self.assertEqual(doc_code(story_check.result25(job, doc, prov, ()), job), 'PASS')
        self.assertIn('Quos and Qups', doc['hook'])

    def test_family_must_be_proven_by_the_bulletin(self):
        self.assertEqual(self.job_code(G.family_job(C25, bulletin='Quos 8')), 'SOURCE_ORIGIN_INVALID')
        for members in (['Quos', 'Qutv'], ['Qups', 'Quos'], ['Quos']):
            self.assertEqual(self.job_code(G.family_job(C25, members=members)), 'TARGET_MISMATCH', members)
        for bad in (None, {}, {'literal': 'Quos and Qups'}, {'literal': 'Quos and Qups', 'members': [], 'x': 1}):
            job = G.family_job(C25)
            job['input']['evidence_snapshot']['bulletin_group']['product_family'] = bad
            self.assertNotEqual(self.job_code(job), 'PASS', bad)

    def test_both_registry_revisions_are_read(self):
        for policy, want in (('c2-source-domains/4', True), ('c2-source-domains/5', True), ('c2-source-domains/3', False)):
            job = G.group_job(2, C25)
            hit = 0
            for src in job['input']['evidence_snapshot']['sources']:
                if src.get('vendor_bulletin'):
                    src['vendor_bulletin']['domain_policy_revision'] = policy
                    hit += 1
            self.assertGreater(hit, 0)
            self.assertEqual(self.job_code(job) == 'PASS', want, policy)

    def test_empty_check_list_is_allowed(self):
        """The vendor often gives no way to check; the article then says nothing instead of inventing one."""
        job = G.group_job(2, C25)
        job['input']['evidence_snapshot']['article_support']['how_to_check_support'] = []
        self.assertEqual(self.job_code(job), 'PASS')
        generate(job)


class StoryRules3(unittest.TestCase):
    """c2-story-derivation/7 (24.12): the server freezes the passages, CISA KEV may carry the action, a vendor's own CVE
    record is a vendor source. Jobs without the marker keep the old rules in the same process."""

    def job(self, change=None):
        job = G.group_job(1, C25)
        s = job['input']['evidence_snapshot']
        s['derivation_policy'] = 'c2-story-derivation/7'
        kev = next(x for x in s['sources'] if x['role'] == 'cisa_kev')
        kev['fragments'].append({**copy.deepcopy(kev['fragments'][0]), 'id': 'E11', 'locator': 'research.payload.cisa_original.requiredAction#cp=0:90',
                                 'text': 'Apply mitigations in accordance with vendor instructions and install the documented update.'})
        s['article_support']['attack_step_support'] = [{'id': 'AS1', 'source_id': 'S2', 'fragment_ids': ['E20'], 'text': 'x'}]
        s['article_support']['action_support'] = [{'id': 'AC1', 'source_id': kev['id'], 'fragment_ids': ['E11'], 'text': 'x'}]
        if change:
            change(s, kev)
        return G.rehash(job, C25)

    def test_frozen_passages_replace_the_phrase_list(self):
        job = self.job()
        ss = job['input']['evidence_snapshot']['story_support']
        self.assertEqual(ss['mechanism_origins'], [{'source_id': 'S2', 'fragment_ids': ['E20']}])
        self.assertIn({'source_id': 'S1', 'fragment_ids': ['E11']}, ss['action_origins'])
        self.assertEqual(code(story_check.validate_job25, job, S25, C25), 'PASS')
        self.assertIn('cisa_kev', C25.claim_roles('fix'))
        self.assertEqual(code(story_check.validate_job25, G.group_job(1, C25), S25, C25), 'PASS')      # an older job next
        self.assertNotIn('cisa_kev', C25.claim_roles('fix'))

    def test_only_the_required_action_of_kev_is_an_action(self):
        with self.assertRaises(Exception):
            self.job(lambda s, kev: s['article_support']['action_support'][0].update(fragment_ids=['E10']))

    def test_one_sentence_means_undisclosed_details(self):
        def one(s, kev):
            f = next(x for x in next(q for q in s['sources'] if q['id'] == 'S2')['fragments'] if x['id'] == 'E999')
            s['article_support']['attack_step_support'][0]['fragment_ids'] = [f['id']]
        keys = lambda job: [u['fact_key'] for u in job['input']['evidence_snapshot']['story_support']['omissions']]   # noqa: E731
        self.assertEqual(keys(self.job(one))[0], 'attack_details')
        self.assertNotIn('attack_details', keys(self.job()))

    def test_record_of_a_third_party_is_refused(self):
        def record(s, kev):
            src = next(x for x in s['sources'] if x['id'] == 'S2')
            src['cna_record'] = {'cve': 'CVE-2026-12345', 'org_id': '8254265b-2729-46b6-b9e3-3dfca2d5bfca', 'short_name': 'mitre', 'date_updated': '2026-12-01'}
        self.assertEqual(code(story_check.validate_job25, self.job(record), S25, C25), 'SOURCE_ORIGIN_INVALID')


class Membership(unittest.TestCase):
    def test_group_sizes(self):
        for n in (1, 2, 7, 8):
            job = G.group_job(n, C25)
            self.assertEqual(code(story_check.validate_job25, job, S25, C25), 'PASS', n)
            self.assertEqual(doc_code(G.group_result(job), job), 'PASS', n)

    def test_brief_and_group_must_list_the_same_cves(self):
        job = G.group_job(7, C25)
        job['input']['brief']['covered_cves'] = job['input']['brief']['covered_cves'][:-1]
        job['input_sha256'] = G.sha256_jcs(job['input'])
        self.assertNotEqual(code(story_check.validate_job25, job, S25, C25), 'PASS')

    def test_member_without_verified_pair_is_refused(self):
        inp = G.group_input(7, C25)
        g = inp['evidence_snapshot']['bulletin_group']
        g['verified_pairs'] = g['verified_pairs'][:-1]
        inp['evidence_sha256'] = G.sha256_jcs(inp['evidence_snapshot'])
        job = {**G.group_job(7, C25), 'input': inp, 'input_sha256': G.sha256_jcs(inp)}
        self.assertNotEqual(code(story_check.validate_job25, job, S25, C25), 'PASS')

    def test_bulletin_that_does_not_name_a_member_is_refused(self):
        ids = G.cves(7)
        job = G.group_job(7, C25, text=G.passage('Xen Orchestra', ids[:-1]))
        self.assertNotEqual(code(story_check.validate_job25, job, S25, C25), 'PASS')


class DifferentFixedVersions(unittest.TestCase):
    """Fixed versions differ per release channel (stable 6.9.2, latest 6.10.1): the server renders the vendor rows
    literally from story_support; nothing is averaged and model prose can never write a version."""

    @classmethod
    def setUpClass(cls):
        cls.job = G.group_job(7, C25)

    def test_rows_keep_component_and_fixed_paired(self):
        rows = self.job['input']['evidence_snapshot']['story_support']['facts']['affected_table']
        self.assertEqual({r['component']: r['fixed'] for r in rows},
                         {'Xen Orchestra (stable)': '6.9.2', 'Xen Orchestra (latest)': '6.10.1'})
        self.assertEqual({r['component']: r['vulnerable'] for r in rows},
                         {'Xen Orchestra (stable)': 'before 6.9.2', 'Xen Orchestra (latest)': 'before 6.10.1'})

    def test_generated_document_keeps_versions_out_of_prose(self):
        doc, _, _ = generate(self.job)
        text = prose(doc)
        self.assertNotIn('6.9.2', text)
        self.assertNotIn('6.10.1', text)

    def test_model_written_version_is_refused(self):
        r = G.group_result(self.job)
        step = r['document']['what_to_do'][0]
        step['text'] = step['text'] + ' Upgrade the stable channel to 6.10.1.'
        self.assertNotEqual(doc_code(r, self.job), 'PASS')


class SingleCve(unittest.TestCase):
    def test_protocol_24_contract_unchanged(self):
        """The 2.4 worker path keeps the 2.4 contract (test_story replays the v2.4 example end to end)."""
        self.assertFalse(TS.C.group)
        self.assertEqual(TS.C.document_schema, 'cyberdat-content-document/5')

    def test_single_cve_group_in_25(self):
        job = G.group_job(1, C25)
        doc, prov, diag = generate(job)
        self.assertEqual(doc['covered_cves'], G.cves(1))
        r = story_check.result25(job, doc, prov, diag.get('warnings_out') or ())
        self.assertTrue(story_check.validate_result25(r, job, S25, C25))


class Presubmit(unittest.TestCase):
    """The VPS validate dry run stays: the complete and validate bodies of a 2.5 group result are valid v2.5 requests."""

    def test_complete_and_validate_bodies(self):
        from c2worker.worker import Worker, rid
        job = G.group_job(7, C25)
        doc, prov, diag = generate(job)
        result = story_check.result25(job, doc, prov, diag.get('warnings_out') or ())
        identity = Worker.identity_of(job)
        complete = {'schema': 'cyberdat-content-complete-request/2.5', 'protocol': '2.5', 'request_id': rid(),
                    'identity': identity, 'submission_id': rid(), 'result': result}
        self.assertTrue(S25.is_valid('complete.schema.json#/$defs/request', complete))
        fake = type('W', (), {'protocol': '2.5', 'transport': type('T', (), {'call': staticmethod(lambda r, b: b)})()})()
        body = Worker.precheck(fake, complete)
        self.assertEqual(body['schema'], 'cyberdat-content-validate-request/2.5')
        self.assertTrue(S25.is_valid('validate.schema.json', body))


class Wire(unittest.TestCase):
    """Every request the worker builds in 2.5 mode matches the v2.5 schemas (claim asks only for 2.5 + c2-facts/14)."""

    def fake(self, p):
        from c2worker.worker import Worker
        w = type('W', (), {'wire': WIRE[p], 'protocol': p, 'transport': object()})()
        w.image_policy = lambda: Worker.image_policy(w)
        return w

    def test_claim_status_fail_heartbeat(self):
        from c2worker.worker import WORKER_VERSION, Worker, rid, wire_stage
        for p, s in (('2.4', TS.S24), ('2.5', S25)):
            w = self.fake(p)
            caps = Worker.capabilities(w)
            self.assertEqual((caps['protocols'], caps['facts_policies']), ([p], [WIRE[p]['facts_policy']]))
            claim = {'schema': 'cyberdat-content-claim-request/' + p, 'protocol': p, 'request_id': rid(), 'claim_id': rid(),
                     'capabilities': caps}
            self.assertTrue(s.is_valid('claim.schema.json#/$defs/request', claim), p)
            status = {'schema': 'cyberdat-content-status-request/' + p, 'protocol': p, 'request_id': rid(),
                      'worker_version': WORKER_VERSION, 'capabilities': caps, 'current_job_id': None, 'wake': {'enabled': True}}
            self.assertTrue(s.is_valid('status.schema.json#/$defs/request', status), p)
        w = self.fake('2.5')
        identity = Worker.identity_of(G.group_job(7, C25))
        for stage in ('draft', 'scenario', 'verify', 'repair', 'submitting'):
            self.assertTrue(S25.is_valid('fail.schema.json#/$defs/request',
                                         Worker._fail_body(w, identity, 'LOCAL_SCHEMA_FAILED', stage, False)), stage)
            hb = {'schema': 'cyberdat-content-heartbeat-request/2.5', 'protocol': '2.5', 'request_id': rid(),
                  'identity': identity, 'phase': wire_stage(stage)}
            self.assertTrue(S25.is_valid('heartbeat.schema.json#/$defs/request', hb), stage)


class Notification(unittest.TestCase):
    def test_draft_message_names_every_covered_cve(self):
        from c2worker import telegram
        facts = telegram.job_facts(G.group_job(7, C25))
        self.assertEqual(facts['cve'], G.cves(7))
        text = telegram.draft_message(18, 1, 'Xen Orchestra flaws', facts, 'gemma4:31b', 1000, 'https://example.invalid/x')
        self.assertIn('CVE (7): ' + ', '.join(G.cves(7)), text)
        one = telegram.job_facts(G.group_job(1, C25))
        self.assertIn('CVE: CVE-2026-12345 ·', telegram.draft_message(18, 1, 't', one, 'm', 1, 'u'))


class OldProtocol(unittest.TestCase):
    """The 2.5 claim asks only for 2.5, so the VPS never hands a 2.5 worker an older job (profile no_worker_downgrade);
    if one arrives anyway it is a clear refusal with a reason code, not a crash."""

    def test_24_job_given_to_25_worker(self):
        self.assertIn(code(story_check.validate_job25, copy.deepcopy(TS.EXAMPLE_JOB), S25, C25),
                      ('INVALID_SCHEMA', 'UNSUPPORTED_PROTOCOL'))

    def test_wrong_protocol_field(self):
        job = G.group_job(7, C25)
        job['protocol'] = '2.4'
        self.assertIn(code(story_check.validate_job25, job, S25, C25), ('INVALID_SCHEMA', 'UNSUPPORTED_PROTOCOL'))

    def test_25_job_given_to_24_worker(self):
        self.assertEqual(code(story_check.validate_job24, G.group_job(7, C25), TS.S24, TS.C), 'INVALID_SCHEMA')


if __name__ == '__main__':
    unittest.main()
