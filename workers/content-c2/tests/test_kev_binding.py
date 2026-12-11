"""Worker-local guard: a CISA KEV record is used only for the job's target CVE (KEV_CVE_MISMATCH, nothing generated).

Not a contract rule: the VPS binds KEV records by cveID (evidence.php cdca_kev_official_fields); the worker refuses a
job whose cisa_kev source names any other CVE, or none, before a single model call.
"""
import copy
import json
import unittest
from pathlib import Path

from helpers import CONTEXTS, CYCLE, SCANNER, SCHEMAS, Env, run_until_stop
from c2worker import validate
from c2worker.jsonutil import sha256_jcs

FIXTURES = Path(__file__).resolve().parents[1] / 'e2e' / 'fixtures'
OTHER = 'CVE-2026-139934'


def kev_source(snap):
    return next(s for s in snap['sources'] if s['role'] == 'cisa_kev')


def append_fragment(job, kind, text):
    """Append a fragment to the KEV source (existing ledger pointers stay valid) and recompute both hashes."""
    bad = copy.deepcopy(job)
    snap = bad['input']['evidence_snapshot']
    ids = [int(f['id'][1:]) for s in snap['sources'] for f in s['fragments']]
    src = kev_source(snap)
    frag = copy.deepcopy(src['fragments'][0])
    frag.update(id='E%d' % (max(ids) + 1), kind=kind, text=text, locator='research.payload.synthetic/kev-substitution')
    src['fragments'].append(frag)
    bad['input']['evidence_sha256'] = sha256_jcs(snap)
    bad['input_sha256'] = sha256_jcs(bad['input'])
    return bad


class Unit(unittest.TestCase):
    def setUp(self):
        self.snap = copy.deepcopy(CYCLE['claim_response']['job']['input']['evidence_snapshot'])
        self.target = self.snap['scope']['target']['cve']

    def test_contract_example_is_bound_to_its_target(self):
        self.assertEqual(validate.kev_cves(kev_source(self.snap)), {self.target})
        validate.check_kev_binding(self.snap)

    def refused(self, snap):
        with self.assertRaises(validate.Invalid) as cm:
            validate.check_kev_binding(snap)
        self.assertEqual(cm.exception.code, 'KEV_CVE_MISMATCH')

    def test_record_of_another_cve_is_refused(self):
        for f in kev_source(self.snap)['fragments']:
            f['text'] = f['text'].replace(self.target, OTHER)
        self.refused(self.snap)

    def test_record_naming_two_cves_is_refused(self):
        kev_source(self.snap)['fragments'].append({'id': 'E900', 'kind': 'cve_metadata', 'locator': 'x',
                                                   'text': json.dumps({'cves': [self.target, OTHER]}), 'verification': 'source_reported'})
        self.refused(self.snap)

    def test_cve_id_field_of_another_cve_is_refused(self):
        kev_source(self.snap)['fragments'].append({'id': 'E900', 'kind': 'cve_metadata', 'locator': 'x',
                                                   'text': json.dumps({'cveID': OTHER}), 'verification': 'source_reported'})
        self.refused(self.snap)

    def test_unbound_record_is_refused(self):
        for f in kev_source(self.snap)['fragments']:
            f['text'] = f['text'].replace(self.target, 'this vulnerability')
        self.refused(self.snap)

    def test_unparsable_metadata_is_refused(self):
        kev_source(self.snap)['fragments'].append({'id': 'E900', 'kind': 'cve_metadata', 'locator': 'x',
                                                   'text': '{"cves": [', 'verification': 'source_reported'})
        self.refused(self.snap)

    def test_case_of_the_id_does_not_matter(self):
        kev_source(self.snap)['fragments'].append({'id': 'E900', 'kind': 'cve_metadata', 'locator': 'x',
                                                   'text': json.dumps({'cves': [self.target.lower()]}), 'verification': 'source_reported'})
        validate.check_kev_binding(self.snap)

    def test_fail_code(self):
        self.assertEqual(validate.to_fail_code('KEV_CVE_MISMATCH'), 'LOCAL_FACT_CHECK_FAILED')


class Job(unittest.TestCase):
    def test_validate_job_refuses_a_substituted_record(self):
        job = CYCLE['claim_response']['job']
        bad = append_fragment(job, 'cve_metadata', json.dumps({'cves': [OTHER]}))
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_job(bad, SCHEMAS, SCANNER, CONTEXTS)
        self.assertEqual(cm.exception.code, 'KEV_CVE_MISMATCH')

    def test_worker_fails_the_job_before_any_model_call(self):
        inp = copy.deepcopy(CYCLE['claim_response']['job']['input'])
        inp['job_id'] = 7
        src = kev_source(inp['evidence_snapshot'])
        ids = [int(f['id'][1:]) for s in inp['evidence_snapshot']['sources'] for f in s['fragments']]
        src['fragments'].append({**copy.deepcopy(src['fragments'][0]), 'id': 'E%d' % (max(ids) + 1),
                                 'kind': 'official_excerpt', 'locator': 'research.payload.synthetic/kev-substitution',
                                 'text': OTHER + ' was added to the Known Exploited Vulnerabilities catalog on 2026-12-04.'})
        inp['evidence_sha256'] = sha256_jcs(inp['evidence_snapshot'])
        env = Env(jobs=(), job_inputs=[inp])
        try:
            run_until_stop(env.worker)
            j = env.mock.jobs[7]
            self.assertEqual(env.ollama.calls, [])
            self.assertEqual(j['versions'], [])
            self.assertEqual(j['fails'], ['LOCAL_FACT_CHECK_FAILED'])
            self.assertEqual(env.worker.last_invalid_code, 'KEV_CVE_MISMATCH')
        finally:
            env.close()


class Fixtures(unittest.TestCase):
    """The saved e2e fixtures carry the verbatim KEV entry of each target (not one shared synthetic record)."""

    def test_each_fixture_has_its_own_kev_entry(self):
        kev = json.loads((FIXTURES / 'cisa-kev-targets.json').read_text(encoding='utf-8'))['entries']
        inputs = json.loads((FIXTURES / 'vps21-78a5f08-inputs.json').read_text(encoding='utf-8'))['inputs']
        seen = set()
        for name, inp in inputs.items():
            snap = inp['evidence_snapshot']
            target = snap['scope']['target']['cve']
            entry = kev[name]
            self.assertEqual(entry['cveID'], target)
            validate.check_kev_binding(snap)
            texts = [f['text'] for f in kev_source(snap)['fragments']]
            self.assertIn(entry['shortDescription'], texts)
            self.assertIn('Added to the Known Exploited Vulnerabilities catalog on %s.' % entry['dateAdded'], texts)
            seen.add(entry['shortDescription'])
        self.assertEqual(len(seen), 3)
        self.assertEqual({n: kev[n]['dateAdded'] for n in kev},
                         {'drupal': '2026-11-27', 'vates': '2026-11-25', 'msrc-rss': '2026-12-04'})


if __name__ == '__main__':
    unittest.main()
