"""Historical protocol 2.1 regression (WORK-SPLIT v2.1; kept unchanged under the 2.2 worker): 79 schema cases, both 8-message cycles with their hashes,
semantic negatives, 290 fact vectors (c2-facts/5) against the FACTS5-REVIEW reference, attribution decision vectors."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import CAPS, CYCLE21 as CYCLE, SCANNER, SCHEMAS21 as SCHEMAS, cycle_input21 as cycle_input  # noqa: F401

from c2worker import attribution, facts, validate, vectors
from c2worker.jsonutil import JSONRejected, jcs, loads_strict, sha256_jcs

REPO = Path(__file__).resolve().parents[3]
REFERENCE_SHA256 = '01cdca48bb8227a402deb393344f13a0e6bab3a01d3c96bafb4cc146eca79e2c'      # reference-facts5.py
EVIDENCE_REFERENCE_SHA256 = 'bcefc7347f59f5e44856b1f9230c8093052c4ce03423022de4971d4e24c206c4'  # DOMAINS2-REVIEW decisions
MSRC_REFERENCE_SHA256 = 'ec1663ef38ba98ae48307dc1ed2c80ad9e56e4037c578cdb05187ae23ee88cf3'      # DOMAINS2-REVIEW msrc()
EXPLAINED = json.loads(Path(SCHEMAS.dir, 'examples.explained-cycle.json').read_text(encoding='utf-8'))
CYCLE_REFS = {'status': 'status.schema.json#/$defs/request', 'status_response': 'status.schema.json#/$defs/response',
              'claim': 'claim.schema.json#/$defs/request', 'claim_response': 'claim.schema.json#/$defs/response',
              'heartbeat': 'heartbeat.schema.json#/$defs/request', 'heartbeat_response': 'heartbeat.schema.json#/$defs/response',
              'complete': 'complete.schema.json#/$defs/request', 'complete_response': 'complete.schema.json#/$defs/response'}


def reference_blocks(name='FACTS5-REVIEW.md'):
    doc = (REPO / 'docs/content-agent-c2' / name).read_text(encoding='utf-8').replace('\r\n', '\n')
    return [b.split('\n```', 1)[0] + '\n' for b in doc.split('```python\n')[1:]]


def reference_output():
    code = reference_blocks()[0]
    assert hashlib.sha256(code.encode('utf-8')).hexdigest() == REFERENCE_SHA256, 'reference script changed'
    with tempfile.TemporaryDirectory() as d:
        p = Path(d, 'reference.py')
        p.write_text(code, encoding='utf-8', newline='\n')
        out = subprocess.run([sys.executable, '-X', 'utf8', str(p), str(REPO)], capture_output=True, check=True)
    return json.loads(out.stdout.decode('utf-8'))


class SchemaCases(unittest.TestCase):
    def test_79_schema_cases(self):
        cases = json.loads(Path(SCHEMAS.dir, 'examples.schema-cases.json').read_text(encoding='utf-8'))['cases']
        valid = [c for c in cases if c['valid']]
        invalid = [c for c in cases if not c['valid']]
        self.assertEqual((len(valid), len(invalid)), (23, 56))
        self.assertEqual([c['id'] for c in valid if not SCHEMAS.is_valid(c['schema'], c['instance'])], [])
        self.assertEqual([c['id'] for c in invalid if SCHEMAS.is_valid(c['schema'], c['instance'])], [])

    def _cycle(self, cycle, hashes):
        self.assertEqual(sum(SCHEMAS.is_valid(ref, cycle[k]) for k, ref in CYCLE_REFS.items()), 8)
        job = cycle['claim_response']['job']
        got = (sha256_jcs(job['input']['evidence_snapshot']), sha256_jcs(job['input']), sha256_jcs(cycle['complete']['result']))
        self.assertEqual(got, hashes)
        # the hashes stored inside the messages agree with the recomputation
        self.assertEqual((job['input']['evidence_sha256'], job['input_sha256'], cycle['complete_response']['result_sha256']), got)
        self.assertTrue(validate.validate_job_21(job, SCHEMAS, SCANNER))
        self.assertTrue(validate.validate_result_21(cycle['complete']['result'], job, SCHEMAS, SCANNER))

    def test_cycle_8_messages_and_hashes(self):
        self._cycle(CYCLE, ('3a89d0d019657210fb0dd018033d03586be73e164610619d69c417b2d12222fc', '05448fe5e3ff0a89044298cceb680a2c8a3b9d71fe0ca90f82a43b60d76ca76c',
                                    'e89c1f156a5812df642895fb6779255112cf960c10d4dddfe94a21532e9c215b'))

    def test_explained_cycle_8_messages_and_hashes(self):
        self._cycle(EXPLAINED, ('2bbfe2611734c50e106e7d71866bdb8012326a4165f14308638f1e24b578553b', '451f26c28baea17a13174e808c9c2795900013a60eddd7aacfbf3f13c11ba17e',
                                       'e2628123911ece92fa1119cb760772bb57cddd30d9f90285bdce9f2c8efcd362'))

    def test_six_semantic_negatives_keep_their_codes(self):
        data = json.loads(Path(SCHEMAS.dir, 'examples.schema-cases.json').read_text(encoding='utf-8'))
        job = CYCLE['claim_response']['job']
        got = {}
        for c in data['semantic_cases']:
            self.assertTrue(SCHEMAS.is_valid(c['schema'], c['instance']), c['id'])
            with self.assertRaises(validate.Invalid) as cm:
                if c['schema'] == 'job.schema.json':
                    validate.validate_job_21(c['instance'], SCHEMAS, SCANNER)
                else:
                    # contract ae67f89: the result instances carry the current cycle's own input/evidence hashes (no rebinding)
                    self.assertEqual((c['instance']['input_sha256'], c['instance']['evidence_sha256']),
                                     (job['input_sha256'], job['input']['evidence_sha256']), c['id'])
                    validate.validate_result_21(c['instance'], job, SCHEMAS, SCANNER)
            got[c['id']] = cm.exception.code
        self.assertEqual(got, {c['id']: c['semantic_code'] for c in data['semantic_cases']})

    def test_pin_rejects_changed_schema(self):
        # the pin covers the 2.1 root files, the v2.2 schemas and the approved context records (50 files)
        import shutil
        from c2worker import schemas as S
        for rel, old, new in (('caps.json', b'"CPU"', b'"CPU", "SOC"'),
                              ('v2.2/document.schema.json', b'"maxLength"', b'"minLength"'),
                              ('contexts/registry.json', b'"display_name"', b'"display_name" ')):
            with tempfile.TemporaryDirectory() as d:
                root = Path(d, 'c2')
                shutil.copytree(SCHEMAS.root, root)
                S.verify_pin(root)                       # an unchanged copy passes
                f = root / rel
                data = f.read_bytes()
                self.assertIn(old, data, rel)
                f.write_bytes(data.replace(old, new, 1))
                with self.assertRaises(S.ContractMismatch, msg=rel):
                    S.verify_pin(root)


class FactVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = reference_output()

    def test_reference_itself(self):
        self.assertEqual(self.ref['Unicode'], '15.1.0')
        self.assertEqual(self.ref['vector_matches'], 290)
        self.assertEqual(self.ref['FAIL'], [])

    def test_290_equal_to_reference(self):
        mine = {r['id']: (r['actual'], r['code']) for r in vectors.evaluate_all(SCHEMAS.dir)}
        ref = {r['id']: (r['actual'], r['code']) for r in self.ref['vectors']}
        self.assertEqual(len(mine), 290)
        self.assertEqual(mine, ref)
        expected = {r['id']: r['expected'] for r in self.ref['vectors']}
        self.assertEqual({k: v[0] for k, v in mine.items()}, expected)

    def test_cycle_fields_and_positive_documents(self):
        ref = {c['field']: c['protected_atoms'] for c in self.ref['cycle_fields']}
        ledger = CYCLE['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        doc = CYCLE['complete']['result']['document']
        counts = {f: len(SCANNER.check_field(t, ledger, doc['fact_bindings'], f)) for f, t in facts.article_fields(doc)}
        self.assertEqual(counts, ref)
        cases = json.loads(Path(SCHEMAS.dir, 'examples.schema-cases.json').read_text(encoding='utf-8'))['cases']
        explained_ledger = EXPLAINED['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        checked = {}
        for c in cases:
            if not c['valid']:
                continue
            inst = c['instance']
            d = inst if c['schema'] == 'document.schema.json' else inst.get('result', inst).get('document')
            if d is None:
                continue
            facts.check_document(SCANNER, d, explained_ledger if c['id'] == 'v21-explained-document' else ledger)
            checked[c['id']] = len(facts.article_fields(d))
        self.assertEqual(checked, {r['id']: r['fields'] for r in self.ref['schema_positive_documents']})
        self.assertEqual(sum(checked.values()), 37)

    def test_frozen_guidance_lines_pass(self):
        from c2worker import prompts
        ledger = CYCLE['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        doc = (REPO / 'docs/content-agent-c2/NEWS-FORMATS-v2.1.md').read_text(encoding='utf-8')
        lines = [ln[2:] for ln in doc.split('## Frozen-guidance wording', 1)[1].splitlines() if ln.startswith('- ')]
        self.assertEqual(lines, prompts.FROZEN_GUIDANCE)
        for ln in lines:
            SCANNER.check_field(ln, ledger)

    def test_caps_130_checks(self):
        ledger = CYCLE['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        n = 0
        for cap in sorted(CAPS):
            SCANNER.check_field('The ' + cap + ' requires review.', ledger)
            n += 1
            with self.assertRaises(facts.FactRejected) as cm:
                SCANNER.check_field('The vendor ' + cap + ' requires review.', ledger)
            self.assertEqual(cm.exception.code, 'UNKNOWN_NAME')
            n += 1
        self.assertEqual(n, 130)


class AttributionVectors(unittest.TestCase):
    """examples.evidence-cases.json (c2-vendor-domains/2: 54 cases) against the DOMAINS2-REVIEW reference (FACTS5 is
    historical for these); its 18 attribution vectors have the worker's role table and outcome. MSRC JSON 15 cases."""

    def test_role_table_and_18_vectors(self):
        code = reference_blocks('DOMAINS2-REVIEW.md')[0]
        self.assertEqual(hashlib.sha256(code.encode('utf-8')).hexdigest(), EVIDENCE_REFERENCE_SHA256)
        ns = {}
        exec(compile(code, 'reference-evidence21.py', 'exec'), ns)
        cases = json.loads(Path(SCHEMAS.dir, 'examples.evidence-cases.json').read_text(encoding='utf-8'))['cases']
        self.assertEqual(sum(ns['evaluate'](c) == c['expected'] for c in cases), 54)
        self.assertEqual(len(cases), 54)
        att = [c for c in cases if c['operation'] == 'attribution']
        self.assertEqual(len(att), 18)
        for c in att:
            v = c['input']
            mine = 'PASS' if (v['source_in_snapshot'] and v['fragment_cited'] and v['target_scope']
                              and v['role'] in attribution.ROLES[v['claim']]
                              and (v['role'] != 'cisa_kev' or v['active_kev'])
                              and (v['role'] != 'vendor_advisory' or v['vendor_text_received'])
                              and v['explicit_passage']) else 'REJECT'
            self.assertEqual(mine, c['expected'], c['id'])

    def test_msrc_15_cases(self):
        code = reference_blocks('DOMAINS2-REVIEW.md')[1]
        self.assertEqual(hashlib.sha256(code.encode('utf-8')).hexdigest(), MSRC_REFERENCE_SHA256)
        ns = {}
        exec(compile(code, 'reference-msrc.py', 'exec'), ns)
        cases = json.loads(Path(SCHEMAS.dir, 'examples.msrc-cases.json').read_text(encoding='utf-8'))['cases']
        self.assertEqual(len(cases), 15)
        for c in cases:
            self.assertEqual(ns['msrc'](c['document'], c['target_cve'], c['target_product']), c['expected'], c['id'])

    def test_explicit_passage_rules_as_vps(self):
        """Same lexical explicit-passage test as VPS Result::validate (feat/content-agent-c2-vps-21)."""
        inp = EXPLAINED['claim_response']['job']['input']
        snap = inp['evidence_snapshot']
        doc = EXPLAINED['complete']['result']['document']
        # a KEV record whose text does not state exploitation supports no exploitation sentence
        kev = json.loads(json.dumps(snap))
        kev['sources'].append({**json.loads(json.dumps(snap['sources'][0])), 'id': 'S2', 'role': 'cisa_kev', 'vendor_bulletin': None,
                               'fragments': [{**snap['sources'][0]['fragments'][0], 'id': 'E2', 'locator': 'research.payload.summary',
                                              'text': 'VectorGate contains an input validation flaw.'}]})
        d = json.loads(json.dumps(doc))
        d['sections'][0]['body'] = 'The bulletin describes an issue in VectorGate that is exploited.'
        with self.assertRaises(attribution.AttributionRejected) as cm:
            attribution.build(d, kev)
        self.assertEqual(cm.exception.code, 'EXPLOITATION_WITHOUT_KEV')
        kev['sources'][1]['fragments'][0]['text'] = 'VectorGate is listed as known exploited.'
        entries, _cite = attribution.build(d, kev)
        self.assertIn(('/sections/0/body', 'exploitation', 'S2'), [(a['field'], a['claim'], a['source_id']) for a in entries])
        # an entry whose cited passage does not state its claim is rejected (E1 says nothing about a workaround)
        bad = json.loads(json.dumps(doc))
        bad['attributions'].append({'field': '/sections/3/body', 'claim': 'workaround', 'source_id': 'S1', 'fragment_ids': ['E1']})
        with self.assertRaises(attribution.AttributionRejected) as cm:
            attribution.check(bad, snap)
        self.assertEqual(cm.exception.code, 'ATTRIBUTION_PASSAGE')
        # news_explained needs what_happened / who_is_affected / what_to_do entries
        bad = json.loads(json.dumps(doc))
        bad['attributions'] = [a for a in bad['attributions'] if a['field'] != '/sections/3/body']
        with self.assertRaises(attribution.AttributionRejected) as cm:
            attribution.check(bad, snap)
        self.assertEqual(cm.exception.code, 'ATTRIBUTION_SECTION_MISSING')

    def test_explained_bindings_must_be_in_start_order(self):
        inp = EXPLAINED['claim_response']['job']['input']
        doc = EXPLAINED['complete']['result']['document']
        ledger = inp['evidence_snapshot']['fact_ledger']
        field = '/sections/2/body'
        text = doc['sections'][2]['body']
        SCANNER.check_field(text, ledger, doc['fact_bindings'], field)
        swapped = [b for b in doc['fact_bindings'] if b['field'] != field] + \
            list(reversed([b for b in doc['fact_bindings'] if b['field'] == field]))
        with self.assertRaises(facts.FactRejected) as cm:
            SCANNER.check_field(text, ledger, swapped, field)
        self.assertEqual(cm.exception.code, 'UNBOUND_FACT')

    def test_explained_cycle_attributions_check(self):
        inp = EXPLAINED['claim_response']['job']['input']
        doc = EXPLAINED['complete']['result']['document']
        self.assertTrue(attribution.check(doc, inp['evidence_snapshot']))
        bad = json.loads(json.dumps(doc))
        bad['attributions'][0]['claim'] = 'exploitation'      # a vendor bulletin cannot carry exploitation
        with self.assertRaises(attribution.AttributionRejected):
            attribution.check(bad, inp['evidence_snapshot'])


class JsonRules(unittest.TestCase):
    def test_jcs(self):
        self.assertEqual(jcs(json.loads('{"z":1,"a":[2,1]}')), '{"a":[2,1],"z":1}')
        self.assertEqual(jcs({'t': 0.3, 'u': 'é\n'}), '{"t":0.3,"u":"é\\n"}')
        self.assertEqual(jcs({'€': 1, '\U0001F600': 2, 'a': 3}), '{"a":3,"€":1,"\U0001F600":2}')

    def test_strict_parser(self):
        for bad in [b'{"a":1,"a":2}', b'\xef\xbb\xbf{}', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":"\\ud800"}',
                    b'[' * 33 + b']' * 33, b'{"a":\xff}']:
            with self.assertRaises(JSONRejected):
                loads_strict(bad)
        self.assertEqual(loads_strict(b'[' * 32 + b']' * 32), [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]])


if __name__ == '__main__':
    unittest.main()
