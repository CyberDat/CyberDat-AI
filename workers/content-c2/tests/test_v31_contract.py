"""Contract v3.1 (6398b73: protocol 2.3, document/4, c2-facts/7, c2-context/2, c2-illustrations/1): every schema and
policy vector against the worker's own code (not the reference), the example cycles and the illustration cycle."""
import base64
import copy
import json
import unittest
from pathlib import Path

from helpers import BRIEF_CYCLE, CONTEXTS, CYCLE, SCANNER, SCHEMAS

from c2worker import (CONTEXT_REVISION, CONTEXT_RELEASE_ID, CONTEXT_RELEASE_SHA256, CONTRACT_RELEASE_ID, DOCUMENT_REVISION, FACTS_POLICY,
                      ILLUSTRATIONS_LIMITS, ILLUSTRATIONS_POLICY,
                      PROTOCOL, document4, facts, illustrate, images, policy31, validate)
from c2worker.contexts import ContextRejected, SourceRegistry
from c2worker.jsonutil import sha256_jcs
from c2worker.transport import IMAGE_ROUTES, ROUTES

N = Path(SCHEMAS.dir)
SCHEMA_CASES = json.loads((N / 'examples.schema-cases.json').read_text(encoding='utf-8'))['cases']
POLICY = json.loads((N / 'examples.policy-cases.json').read_text(encoding='utf-8'))['cases']
FIXTURES = json.loads((N / 'image-fixtures.json').read_text(encoding='utf-8'))['base64']
EXAMPLES = {n: json.loads((N / ('example.%s.json' % n)).read_text(encoding='utf-8')) for n in ('explained', 'brief')}
IMAGE_CYCLE = json.loads((N / 'example.illustration-cycle.json').read_text(encoding='utf-8'))
VERSIONS = json.loads((N / 'versions.json').read_text(encoding='utf-8'))
REGISTRY = SourceRegistry(SCHEMAS.root)
PRODUCTS = policy31.load_products(SCHEMAS.root)


def patch(root, path, value):
    bits = path.split('/')[1:]
    v = root
    for b in bits[:-1]:
        v = v[int(b)] if isinstance(v, list) else v[b]
    if isinstance(v, list):
        v[int(bits[-1])] = value
    else:
        v[bits[-1]] = value


def run_policy(c):
    """(actual, code) of one policy vector through the worker's code."""
    x = copy.deepcopy(c['instance'])
    k = c['kind']
    try:
        if k == 'admission':
            return policy31.admission(x, REGISTRY, PRODUCTS)['decision'], None
        if k == 'role':
            return ('PASS', None) if document4.role_allowed(**x) else ('REJECT', 'ATTRIBUTION_ROLE')
        if k == 'url':
            policy31.url_entry(x['url'], x['id'], REGISTRY)
            return 'PASS', None
        if k == 'image':
            images.check(base64.b64decode(FIXTURES[x.pop('fixture')]), x['mime'], x['width'], x['height'], x['sha256'])
            return 'PASS', None
        if k == 'lifecycle':
            policy31.upload_allowed(x)
            return 'PASS', None
        if k == 'context':
            CONTEXTS.verify(x, lambda t: facts.canonical('name', t))
            return 'PASS', None
        if k == 'document':
            v = copy.deepcopy(EXAMPLES[x['base']])
            for p in x['patch']:
                patch(v, p['path'], p['value'])
            document4.contract_check(v['document'], v['snapshot'], SCANNER, CONTEXTS, REGISTRY)
            return 'PASS', None
    except (policy31.PolicyRejected, images.ImageRejected, document4.Rejected, ContextRejected) as e:
        return 'REJECT', e.code
    raise ValueError(k)


class Versions(unittest.TestCase):
    def test_pinned_tuple_equals_contract(self):
        self.assertEqual(PROTOCOL, VERSIONS['protocol'])
        self.assertEqual(DOCUMENT_REVISION, VERSIONS['document'])
        self.assertEqual(FACTS_POLICY, VERSIONS['facts_policy'])
        self.assertEqual(CONTEXT_REVISION, VERSIONS['context_revision'])
        self.assertEqual(ILLUSTRATIONS_POLICY, VERSIONS['illustrations_policy'])
        self.assertEqual(CONTEXT_RELEASE_ID, VERSIONS['context_release_id'])
        self.assertEqual(CONTEXT_RELEASE_SHA256, VERSIONS['context_release_sha256'])
        self.assertNotRegex(CONTEXT_RELEASE_ID, r'^[0-9a-f]{40}$')        # a release id, not a commit SHA
        self.assertTrue(CONTEXTS.ok)


class RuntimePolicy(unittest.TestCase):
    """runtime-policy.json (c2-runtime/1) is normative for limits and image profiles: the worker's constants equal it."""

    def test_worker_limits_equal_runtime_policy(self):
        import json as _json
        from c2worker import ATTRIBUTION_ROLES_POLICY, ILLUSTRATIONS_LIMITS, RUNTIME_POLICY, images, transport
        from c2worker import validate as v
        rt = _json.loads(Path(SCHEMAS.root, 'runtime-policy.json').read_text(encoding='utf-8'))
        self.assertEqual((rt['revision'], VERSIONS['runtime_policy']), (RUNTIME_POLICY, RUNTIME_POLICY))
        self.assertEqual(VERSIONS['attribution_roles_policy'], ATTRIBUTION_ROLES_POLICY)
        lim = rt['limits']
        self.assertEqual((transport.MAX_BODY, transport.MAX_RESPONSE), (lim['request_bytes'], lim['response_bytes']))
        self.assertEqual((v.BODY_LIMIT, v.JOB_LIMIT, v.DOCUMENT_LIMIT), (lim['request_bytes'], lim['job_bytes'], lim['document_bytes']))
        self.assertEqual(ILLUSTRATIONS_LIMITS, {k: x['max_file_bytes'] for k, x in rt['illustrations_policies'].items()})
        self.assertEqual((images.HERO, images.SOCIAL), tuple((rt['renditions'][k]['width'], rt['renditions'][k]['height'])
                                                             for k in ('hero', 'social')))
        self.assertIn('SYSTEM_ERROR', rt['errors']['503'])
        self.assertEqual(transport.SYSTEM_ERROR, 'SYSTEM_ERROR')


class SchemaVectors(unittest.TestCase):
    def test_all_79_schema_vectors(self):
        self.assertEqual(len(SCHEMA_CASES), 79)                 # release.4: + validate, error claim/role, SYSTEM_ERROR
        self.assertEqual(sum(1 for c in SCHEMA_CASES if c['valid']), 53)
        for c in SCHEMA_CASES:
            with self.subTest(c['id']):
                self.assertEqual(SCHEMAS.is_valid(c['schema'], c['instance']), c['valid'])


class PolicyVectors(unittest.TestCase):
    def test_counts(self):
        from collections import Counter
        self.assertEqual(len(POLICY), 2819)
        self.assertEqual(Counter(c['kind'] for c in POLICY), Counter(      # release.4: exhaustive claim x role x field
            url=39, role=2709, admission=25, document=16, image=13, approve=8, lifecycle=7, context=2))

    def test_every_worker_side_vector(self):
        done = 0
        for c in POLICY:
            if c['kind'] == 'approve':
                continue
            with self.subTest(c['id']):
                self.assertEqual(run_policy(c), (c['expect'], c['code']))
            done += 1
        self.assertEqual(done, 2811)

    def test_approve_vectors_are_editor_only(self):
        """The 8 approve vectors describe the editor's action. The worker has no route to select or approve."""
        self.assertEqual(sum(1 for c in POLICY if c['kind'] == 'approve'), 8)
        for route in list(ROUTES) + list(IMAGE_ROUTES):
            self.assertNotRegex(route, r'approv|select|publish')
        src = ''.join(p.read_text(encoding='utf-8') for p in Path(validate.__file__).parent.glob('*.py'))
        self.assertNotIn('illustration-selection', src)


class ExampleCycles(unittest.TestCase):
    def test_both_examples_pass_contract_and_worker_rules(self):
        for name, v in EXAMPLES.items():
            with self.subTest(name):
                document4.check(v['document'], v['snapshot'], SCANNER, CONTEXTS, REGISTRY)

    def test_cycles_validate_job_and_result(self):
        for cyc in (CYCLE, BRIEF_CYCLE):
            job = cyc['claim_response']['job']
            validate.validate_job(job, SCHEMAS, SCANNER, CONTEXTS)
            validate.validate_result(cyc['complete']['result'], job, SCHEMAS, SCANNER, CONTEXTS, ['not-a-secret-at-all'])

    def test_cycle_messages_match_schemas(self):
        names = {'status_request': 'status.schema.json#/$defs/request', 'status_response': 'status.schema.json#/$defs/response',
                 'claim_request': 'claim.schema.json#/$defs/request', 'claim_response': 'claim.schema.json#/$defs/response',
                 'heartbeat_request': 'heartbeat.schema.json#/$defs/request',
                 'heartbeat_response': 'heartbeat.schema.json#/$defs/response',
                 'complete': 'complete.schema.json#/$defs/request', 'complete_response': 'complete.schema.json#/$defs/response'}
        for cyc in (CYCLE, BRIEF_CYCLE):
            for k, ref in names.items():
                if k in cyc:
                    with self.subTest(k):
                        self.assertTrue(SCHEMAS.is_valid(ref, cyc[k]))


class IllustrationCycle(unittest.TestCase):
    def test_cycle_messages_and_document_binding(self):
        c = IMAGE_CYCLE
        for k, ref in (('prepare', 'illustration-prepare.schema.json'), ('prepared', 'illustration-prepared.schema.json'),
                       ('commit', 'illustration-command.schema.json'), ('status', 'illustration-status.schema.json')):
            self.assertTrue(SCHEMAS.is_valid(ref, c[k]), k)
        self.assertEqual(c['commit']['document_sha256'], sha256_jcs(EXAMPLES['explained']['document']))
        self.assertEqual(len(c['status']['receipts']), 2 * len(c['prepare']['variants']))

    def test_fixture_bytes_match_declared_slots(self):
        v = IMAGE_CYCLE['prepare']['variants'][0]
        for name, fx in (('hero', 'png1600'), ('social', 'png1200')):
            data = base64.b64decode(FIXTURES[fx])
            r = v[name]
            images.check(data, r['mime'], r['width'], r['height'], r['sha256'])
            self.assertEqual(len(data), r['bytes'])

    def test_worker_alt_and_caption_equal_contract_lists(self):
        schema = json.loads((N / 'illustration-prepare.schema.json').read_text(encoding='utf-8'))
        item = schema['properties']['variants']['items']['properties']
        self.assertEqual(list(illustrate.ALTS), item['alt']['enum'])
        self.assertEqual(illustrate.CAPTION, item['caption']['const'])
        self.assertEqual(images.MAX_BYTES, schema['allOf'][0]['then']['properties']['variants']['items']['properties']['hero']['properties']['bytes']['maximum'])
        self.assertEqual(max(ILLUSTRATIONS_LIMITS.values()), item['hero']['properties']['bytes']['maximum'])
        self.assertEqual({k: v['max_file_bytes'] for k, v in VERSIONS['illustrations_policies'].items()}, ILLUSTRATIONS_LIMITS)
        self.assertEqual(CONTRACT_RELEASE_ID, VERSIONS['contract_release_id'])


class ReleaseAndAdmissionNegatives(unittest.TestCase):
    def job(self, cyc=CYCLE):
        return copy.deepcopy(cyc['claim_response']['job'])

    def expect(self, job, code):
        with self.assertRaises(validate.Invalid) as c:
            validate.validate_job(job, SCHEMAS, SCANNER, CONTEXTS)
        self.assertEqual(c.exception.code, code)

    def test_wrong_release_id_or_hash_in_snapshot(self):
        """The wire schema already pins the release (const); the worker's own context check refuses it too."""
        for field, value in (('context_release_id', 'c2-context/2@2026-01-01.1'), ('context_release_sha256', 'ab' * 32)):
            job = self.job()
            job['input']['evidence_snapshot'][field] = value
            job['input_sha256'] = sha256_jcs(job['input'])
            with self.subTest(field):
                self.expect(job, 'INVALID_SCHEMA')
                with self.assertRaises(ContextRejected) as c:
                    CONTEXTS.verify(job['input']['evidence_snapshot'], lambda t: facts.canonical('name', t))
                self.assertEqual(c.exception.code, 'CONTEXT_INTEGRITY')

    def test_admission_consistency(self):
        """The frozen admission is a server output; the worker refuses an inconsistent one (worker-local)."""
        def run(mutate):
            job = self.job()
            snap, brief = job['input']['evidence_snapshot'], job['input']['brief']
            mutate(snap, brief)
            brief['admission'] = snap['admission']
            with self.assertRaises(validate.Invalid) as c:
                validate.check_admission(snap, brief, REGISTRY)
            return c.exception.code
        validate.check_admission(self.job()['input']['evidence_snapshot'], self.job()['input']['brief'], REGISTRY)
        self.assertEqual(run(lambda s, b: s['admission'].update(decision='card')), 'FORMAT_GATE')
        self.assertEqual(run(lambda s, b: s['admission'].update(downgrade_codes=['EDITOR_REVIEW_REQUIRED'],
                                                                decision='editor_review')), 'EDITOR_REVIEW_REQUIRED')
        self.assertEqual(run(lambda s, b: s['admission'].update(independent_report_ids=['S9'])), 'SOURCE_ORIGIN_INVALID')
        self.assertEqual(run(lambda s, b: s['admission'].update(why_support=['W99'])), 'SUPPORT_UNKNOWN')

if __name__ == '__main__':
    unittest.main()
