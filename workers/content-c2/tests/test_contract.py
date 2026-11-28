"""Shared mandatory contract vectors (WORK-SPLIT): schema cases, cycle, hashes, semantic negatives, 114 fact vectors."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import CAPS, CYCLE, SCANNER, SCHEMAS, cycle_input  # noqa: F401

from c2worker import facts, validate, vectors
from c2worker.jsonutil import JSONRejected, jcs, loads_strict, sha256_jcs

REPO = Path(__file__).resolve().parents[3]
REFERENCE_SHA256 = 'f3dd7272b153460e0fde3235c9272b6b1aadb04f7ccae3861e81c690da578b86'
CYCLE_REFS = {'status': 'status.schema.json#/$defs/request', 'status_response': 'status.schema.json#/$defs/response',
              'claim': 'claim.schema.json#/$defs/request', 'claim_response': 'claim.schema.json#/$defs/response',
              'heartbeat': 'heartbeat.schema.json#/$defs/request', 'heartbeat_response': 'heartbeat.schema.json#/$defs/response',
              'complete': 'complete.schema.json#/$defs/request', 'complete_response': 'complete.schema.json#/$defs/response'}


def reference_output():
    doc = (REPO / 'docs/content-agent-c2/FACTS2-REVIEW.md').read_text(encoding='utf-8').replace('\r\n', '\n')
    code = doc.split('```python\n', 1)[1].split('\n```', 1)[0] + '\n'
    assert hashlib.sha256(code.encode('utf-8')).hexdigest() == REFERENCE_SHA256, 'reference script changed'
    with tempfile.TemporaryDirectory() as d:
        p = Path(d, 'reference.py')
        p.write_text(code, encoding='utf-8', newline='\n')
        out = subprocess.run([sys.executable, '-X', 'utf8', str(p), str(REPO)], capture_output=True, check=True)
    return json.loads(out.stdout.decode('utf-8'))


class SchemaCases(unittest.TestCase):
    def test_65_schema_cases(self):
        cases = json.loads(Path(SCHEMAS.dir, 'examples.schema-cases.json').read_text(encoding='utf-8'))['cases']
        valid = [c for c in cases if c['valid']]
        invalid = [c for c in cases if not c['valid']]
        self.assertEqual((len(valid), len(invalid)), (20, 45))
        self.assertEqual(sum(SCHEMAS.is_valid(c['schema'], c['instance']) for c in valid), 20)
        self.assertEqual(sum(not SCHEMAS.is_valid(c['schema'], c['instance']) for c in invalid), 45)

    def test_cycle_8_messages_and_hashes(self):
        self.assertEqual(sum(SCHEMAS.is_valid(ref, CYCLE[k]) for k, ref in CYCLE_REFS.items()), 8)
        job = CYCLE['claim_response']['job']
        self.assertEqual(sha256_jcs(job['input']['evidence_snapshot']), '3f5c4bf55dc81a199041fd53f4fb9ee3d283a715d77bbc27bd3a89d3066a6874')
        self.assertEqual(sha256_jcs(job['input']), '788d9d0fa72252b1aa6d246e9b327d070c39876335f41bedf2d10d07fff39b0c')
        self.assertEqual(sha256_jcs(CYCLE['complete']['result']), '4613a18807f3c136f27d55dd825302c6a87eca116954f385766dd6b7f52524c5')
        self.assertTrue(validate.validate_job(job, SCHEMAS, SCANNER))
        self.assertTrue(validate.validate_result(CYCLE['complete']['result'], job, SCHEMAS, SCANNER))

    def test_six_semantic_negatives_keep_their_codes(self):
        data = json.loads(Path(SCHEMAS.dir, 'examples.schema-cases.json').read_text(encoding='utf-8'))
        job = CYCLE['claim_response']['job']
        got = {}
        for c in data['semantic_cases']:
            self.assertTrue(SCHEMAS.is_valid(c['schema'], c['instance']), c['id'])
            with self.assertRaises(validate.Invalid) as cm:
                if c['schema'] == 'job.schema.json':
                    validate.validate_job(c['instance'], SCHEMAS, SCANNER)
                else:
                    validate.validate_result(c['instance'], job, SCHEMAS, SCANNER)
            got[c['id']] = cm.exception.code
        self.assertEqual(got, {c['id']: c['semantic_code'] for c in data['semantic_cases']})

    def test_pin_rejects_changed_schema(self):
        from c2worker import schemas as S
        with tempfile.TemporaryDirectory() as d:
            for p in Path(SCHEMAS.dir).iterdir():
                Path(d, p.name).write_bytes(p.read_bytes())
            Path(d, 'caps.json').write_bytes(Path(d, 'caps.json').read_bytes().replace(b'"CISA"', b'"CISA", "SOC"'))
            with self.assertRaises(S.ContractMismatch):
                S.verify_pin(d)


class FactVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = reference_output()

    def test_reference_itself(self):
        self.assertEqual(self.ref['Unicode'], '15.1.0')
        self.assertEqual(self.ref['vector_matches'], 114)

    def test_114_equal_to_reference(self):
        mine = {r['id']: (r['actual'], r['code']) for r in vectors.evaluate_all(SCHEMAS.dir)}
        ref = {r['id']: (r['actual'], r['code']) for r in self.ref['vectors']}
        self.assertEqual(len(mine), 114)
        self.assertEqual(mine, ref)
        expected = {r['id']: r['expected'] for r in self.ref['vectors']}
        self.assertEqual({k: v[0] for k, v in mine.items()}, expected)

    def test_cycle_fields_and_positive_documents(self):
        ledger = CYCLE['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        doc = CYCLE['complete']['result']['document']
        counts = [len(SCANNER.check_field(t, ledger, doc['fact_bindings'], f)) for f, t in facts.article_fields(doc)]
        self.assertEqual(counts, [1, 4, 6, 0, 0, 0])
        cases = json.loads(Path(SCHEMAS.dir, 'examples.schema-cases.json').read_text(encoding='utf-8'))['cases']
        checked = 0
        for c in cases:
            if not c['valid']:
                continue
            inst = c['instance']
            d = inst if c['schema'] == 'document.schema.json' else inst.get('result', inst).get('document')
            if d is None:
                continue
            facts.check_document(SCANNER, d, ledger)
            checked += len(facts.article_fields(d))
        self.assertEqual(checked, 30)

    def test_caps_94_checks(self):
        ledger = CYCLE['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        n = 0
        for cap in sorted(CAPS):
            SCANNER.check_field('The ' + cap + ' requires review.', ledger)
            n += 1
            with self.assertRaises(facts.FactRejected) as cm:
                SCANNER.check_field('The vendor ' + cap + ' requires review.', ledger)
            self.assertEqual(cm.exception.code, 'UNKNOWN_NAME')
            n += 1
        self.assertEqual(n, 94)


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
