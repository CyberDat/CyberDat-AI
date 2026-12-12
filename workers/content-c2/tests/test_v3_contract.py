"""Historical protocol 2.2 / document 3 contract vectors in the worker (immutable since bf540272; the v2.2 examples carry
the approved c2-context/1 release bf540272 since contract 6398b73, historical-migration.json). The worker no longer
speaks 2.2 on the wire; these validators stay for the immutable vectors:
107 v2.2 schema vectors, 106 policy vectors (82 document + 24 role) with the expected verdict AND code, both 8-message
example cycles (schemas, hashes, byte limits, worker job + result checks) and job-level context negatives.
The cross-check against the contract's reference implementation (incl. mutation fuzz) is tools/xcheck_contract_v3.py,
run in CI on an LF checkout."""
import copy
import json
import unittest
from pathlib import Path

from helpers import CONTEXTS22 as CONTEXTS, SCANNER, SCHEMAS22 as SCHEMAS
from contract_examples import SYNTHETIC_TEST_COMMIT, approve, with_release

from c2worker import document3, validate
from c2worker.jsonutil import jcs_bytes, sha256_jcs

N = Path(SCHEMAS.dir)
# As published (synthetic context release) and moved onto the approved release (what the worker runtime accepts).
EXAMPLES_CONTRACT = {n: json.loads((N / ('example.%s.json' % n)).read_text(encoding='utf-8')) for n in ('explained', 'brief')}
CYCLES_CONTRACT = {n: json.loads((N / ('example.%s-cycle.json' % n)).read_text(encoding='utf-8')) for n in ('explained', 'brief')}
EXAMPLES = {n: approve(v) for n, v in EXAMPLES_CONTRACT.items()}
CYCLES = {n: approve(v) for n, v in CYCLES_CONTRACT.items()}
CYCLE_REFS = {'status': 'status.schema.json#/$defs/request', 'status_response': 'status.schema.json#/$defs/response',
              'claim': 'claim.schema.json#/$defs/request', 'claim_response': 'claim.schema.json#/$defs/response',
              'heartbeat': 'heartbeat.schema.json#/$defs/request', 'heartbeat_response': 'heartbeat.schema.json#/$defs/response',
              'complete': 'complete.schema.json#/$defs/request', 'complete_response': 'complete.schema.json#/$defs/response'}


def pointer(v, p):
    for t in p.split('/')[1:]:
        v = v[int(t)] if isinstance(v, list) else v[t.replace('~1', '/').replace('~0', '~')]
    return v


def patch(root, path, value):
    bits = path.split('/')[1:]
    v = root
    for b in bits[:-1]:
        v = v[int(b)] if isinstance(v, list) else v[b]
    if isinstance(v, list):
        v[int(bits[-1])] = value
    else:
        v[bits[-1]] = value


def instantiate(case):
    file, _, ptr = case['base_ref'].partition('#')
    v = copy.deepcopy(json.loads((N / file).read_text(encoding='utf-8')))
    v = pointer(v, ptr) if ptr else v
    for op in case['patch']:
        if op.get('op') == 'remove':
            bits = op['path'].split('/')[1:]
            parent = v
            for b in bits[:-1]:
                parent = parent[int(b)] if isinstance(parent, list) else parent[b]
            if isinstance(parent, list):
                del parent[int(bits[-1])]
            else:
                del parent[bits[-1]]
        else:
            patch(v, op['path'], copy.deepcopy(op['value']))
    return v


class SchemaVectors(unittest.TestCase):
    def test_107_schema_vectors(self):
        cases = json.loads((N / 'examples.schema-cases.json').read_text(encoding='utf-8'))['cases']
        self.assertEqual(len(cases), 107)
        bad = [c['id'] for c in cases if SCHEMAS.is_valid(c['schema'], instantiate(c)) != c['valid']]
        self.assertEqual(bad, [])
        self.assertEqual(sum(c['valid'] for c in cases), 56)


class PolicyVectors(unittest.TestCase):
    def test_106_policy_vectors_verdict_and_code(self):
        cases = json.loads((N / 'examples.policy-cases.json').read_text(encoding='utf-8'))['cases']
        self.assertEqual((len(cases), sum(c['kind'] == 'document' for c in cases), sum(c['kind'] == 'role' for c in cases)),
                         (106, 82, 24))
        wrong = []
        for c in cases:
            if c['kind'] == 'role':
                ok = document3.role_ok(c['role'], c['field'], c['claim'], c.get('context_field'), c.get('fact_kind'))
                got = ('PASS', None) if ok else ('REJECT', 'CONTEXT_SCOPE_DENIED' if c['role'] == 'cyberdat_context' else 'ATTRIBUTION_ROLE')
            else:
                v = copy.deepcopy(EXAMPLES[c['base']])
                for p in c['patch']:
                    patch(v, p['path'], p['value'])
                # semantic vectors are structurally valid, so a schema failure cannot hide a semantic gap
                self.assertTrue(SCHEMAS.is_valid('document.schema.json', v['document']), c['id'])
                self.assertTrue(SCHEMAS.is_valid('snapshot.schema.json', v['snapshot']), c['id'])
                try:
                    document3.check(v['document'], v['snapshot'], SCANNER, CONTEXTS)
                    got = ('PASS', None)
                except document3.Rejected as e:
                    got = ('REJECT', e.code)
            if got != (c['expect'], c['code']):
                wrong.append((c['id'], (c['expect'], c['code']), got))
        self.assertEqual(wrong, [])


class Cycles(unittest.TestCase):
    def test_contract_cycles_as_published(self):
        # the contract's own messages and hashes, unchanged (synthetic context release identifier)
        for name, cyc in CYCLES_CONTRACT.items():
            self.assertEqual(sum(SCHEMAS.is_valid(ref, cyc[k]) for k, ref in CYCLE_REFS.items()), 8, name)
            job = cyc['claim_response']['job']
            self.assertEqual(sha256_jcs(job['input']['evidence_snapshot']), job['input']['evidence_sha256'], name)
            self.assertEqual(sha256_jcs(job['input']), job['input_sha256'], name)
            self.assertEqual(sha256_jcs(cyc['complete']['result']), cyc['hashes']['result_sha256'], name)

    def test_both_cycles_8_of_8_and_worker_checks(self):
        for name, cyc in CYCLES.items():
            self.assertEqual(sum(SCHEMAS.is_valid(ref, cyc[k]) for k, ref in CYCLE_REFS.items()), 8, name)
            job = cyc['claim_response']['job']
            inp = job['input']
            self.assertEqual(sha256_jcs(inp['evidence_snapshot']), inp['evidence_sha256'], name)
            self.assertEqual(sha256_jcs(inp), job['input_sha256'], name)
            self.assertEqual(sha256_jcs(cyc['complete']['result']), cyc['hashes']['result_sha256'], name)
            self.assertLessEqual(len(jcs_bytes(job)), 240000, name)
            self.assertLessEqual(len(jcs_bytes(cyc['complete'])), 65000, name)
            self.assertTrue(validate.validate_job_22(job, SCHEMAS, SCANNER, CONTEXTS), name)
            self.assertTrue(validate.validate_result_22(cyc['complete']['result'], job, SCHEMAS, SCANNER, CONTEXTS,
                                                     [job['lease']['lease_token']]), name)


class ContextRelease(unittest.TestCase):
    """Runtime accepts exactly the owner-approved context release (the pinned contract commit, the same as the VPS) and
    refuses the contract examples' synthetic identifier (a test fixture only)."""

    def test_release_is_the_pinned_contract_commit(self):
        from c2worker.contexts import RELEASE
        from c2worker.schemas import PIN
        self.assertEqual(RELEASE, 'bf540272c1c20e094d8923f37c9ec7536e9f833b')
        self.assertEqual(PIN['legacy_context_release_commit'], RELEASE)
        self.assertNotEqual(RELEASE, SYNTHETIC_TEST_COMMIT)

    def test_contract_examples_carry_the_approved_release(self):
        # contract 6398b73 corrected the four v2.2 example files (provenance + dependent hashes only)
        for name, cyc in CYCLES_CONTRACT.items():
            job = cyc['claim_response']['job']
            ctx = next(s for s in job['input']['evidence_snapshot']['sources'] if s['role'] == 'cyberdat_context')
            self.assertEqual(ctx['context_provenance']['git_commit'], 'bf540272c1c20e094d8923f37c9ec7536e9f833b', name)

    def test_approved_release_job_and_document_pass(self):
        for name, cyc in CYCLES.items():
            job = cyc['claim_response']['job']
            ctx = next(s for s in job['input']['evidence_snapshot']['sources'] if s['role'] == 'cyberdat_context')
            self.assertEqual(ctx['context_provenance']['git_commit'], 'bf540272c1c20e094d8923f37c9ec7536e9f833b')
            self.assertTrue(validate.validate_job_22(job, SCHEMAS, SCANNER, CONTEXTS), name)
            document3.check(cyc['complete']['result']['document'], job['input']['evidence_snapshot'], SCANNER, CONTEXTS)

    def test_synthetic_release_job_and_document_are_refused(self):
        for name, cyc0 in CYCLES_CONTRACT.items():
            cyc = with_release(cyc0, SYNTHETIC_TEST_COMMIT, replace=None)
            job = cyc['claim_response']['job']
            ctx = next(s for s in job['input']['evidence_snapshot']['sources'] if s['role'] == 'cyberdat_context')
            self.assertEqual(ctx['context_provenance']['git_commit'], SYNTHETIC_TEST_COMMIT)
            with self.assertRaises(validate.Invalid) as cm:
                validate.validate_job_22(job, SCHEMAS, SCANNER, CONTEXTS)
            self.assertEqual(cm.exception.code, 'CONTEXT_INTEGRITY', name)
            with self.assertRaises(document3.Rejected) as cm:
                document3.check(cyc['complete']['result']['document'], job['input']['evidence_snapshot'], SCANNER, CONTEXTS)
            self.assertEqual(cm.exception.code, 'CONTEXT_INTEGRITY', name)
            with self.assertRaises(validate.Invalid) as cm:
                validate.validate_result_22(cyc['complete']['result'], job, SCHEMAS, SCANNER, CONTEXTS, [job['lease']['lease_token']])
            self.assertEqual(cm.exception.code, 'CONTEXT_INTEGRITY', name)

    def test_synthetic_release_with_consistent_hashes_is_refused(self):
        # the synthetic identifier on an otherwise approved, correctly hashed job: still CONTEXT_INTEGRITY
        job = with_release(CYCLES['explained'], SYNTHETIC_TEST_COMMIT, replace=None)['claim_response']['job']
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_job_22(job, SCHEMAS, SCANNER, CONTEXTS)
        self.assertEqual(cm.exception.code, 'CONTEXT_INTEGRITY')


class ContextNegatives(unittest.TestCase):
    """The approved product context is verified before generation (CONTEXT-v1)."""

    def job(self):
        return copy.deepcopy(CYCLES['explained']['claim_response']['job'])

    def reseal(self, job):
        job['input']['evidence_sha256'] = sha256_jcs(job['input']['evidence_snapshot'])
        job['input_sha256'] = sha256_jcs(job['input'])
        return job

    def code(self, job):
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_job_22(self.reseal(job), SCHEMAS, SCANNER, CONTEXTS)
        return cm.exception.code

    def context(self, job):
        return next(s for s in job['input']['evidence_snapshot']['sources'] if s['role'] == 'cyberdat_context')

    def test_unknown_release_commit(self):
        job = self.job()
        self.context(job)['context_provenance']['git_commit'] = 'f' * 40
        self.assertEqual(self.code(job), 'CONTEXT_INTEGRITY')

    def test_changed_context_record_hashes(self):
        # text and ledger stay consistent; only the approved-record provenance differs from the pinned release
        for field in ('file_sha256', 'content_sha256', 'annotations_sha256'):
            job = self.job()
            prov = self.context(job)['context_provenance']
            prov[field] = ('0' if prov[field][0] != '0' else '1') + prov[field][1:]
            self.assertEqual(self.code(job), 'CONTEXT_INTEGRITY', field)

    def test_other_product_record(self):
        job = self.job()
        self.context(job)['context_provenance']['key'] = 'drupal-core'
        self.assertEqual(self.code(job), 'CONTEXT_PRODUCT_MISMATCH')

    def test_without_context_source(self):
        # the ledger still points into the removed context: the snapshot no longer matches itself
        job = self.job()
        snap = job['input']['evidence_snapshot']
        snap['sources'] = [s for s in snap['sources'] if s['role'] != 'cyberdat_context']
        self.assertEqual(self.code(job), 'INPUT_CHANGED')

    def test_fail_code_mapping(self):
        for code in ('CONTEXT_REQUIRED', 'CONTEXT_INTEGRITY', 'CONTEXT_PRODUCT_MISMATCH'):
            self.assertEqual(validate.to_fail_code(code), 'LOCAL_SCHEMA_FAILED')


if __name__ == '__main__':
    unittest.main()
