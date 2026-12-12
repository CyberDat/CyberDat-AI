"""VPS pre-submit check (provisional route validate, flag presubmit_validate): pass, repair of a refused attribution
(at most 2 rounds), unrepairable refusal -> ordinary fail, VPS system error -> article not failed, flag off -> no call."""
import unittest

from helpers import Env, CONTEXTS, SCANNER, CAPS  # noqa: F401
import test_stepapi as ts

from c2worker import document4
from c2worker.transport import provisional_validate_ok

# VPS 0a3febe1 role table (pilot 4 #14): stricter than the contract for source_limit (and a few other claims)
VPS_0A3FEBE1 = {'exploitation': ('cisa_kev', 'vendor_advisory', 'cert_advisory'), 'affected_versions': ('vendor_advisory',),
                'fix': ('vendor_advisory',), 'workaround': ('vendor_advisory',), 'vulnerability_description': ('nvd', 'vendor_advisory'),
                'impact': ('nvd', 'vendor_advisory'), 'attack_mechanism': ('researcher',),
                'cve_identity': ('nvd', 'vendor_advisory', 'cisa_kev', 'other_official'), 'cwe_identity': ('nvd', 'cisa_kev'),
                'product_context': ('nvd', 'vendor_advisory'), 'how_to_check': ('vendor_advisory',),
                'source_limit': ('cisa_kev', 'nvd', 'vendor_advisory', 'other_official')}


def without(table, claim, role):
    return dict(table, **{claim: tuple(r for r in table[claim] if r != role)})


class Presubmit(unittest.TestCase):
    def make(self, presubmit=True, **kw):
        from c2worker.telegram import Telegram
        from c2worker.vault import Secret
        self.env = Env(**kw)
        self.tg = ts.FakeTelegram()
        self.s = ts.Steps(self.env)
        self.s.runner.notifier = Telegram(Secret(ts.TOKEN), 6522563059, base=self.tg.base, timeout=2)
        self.s.runner.queue_link = 'https://staging.example/wp-admin/admin.php?page=cyberdat-content'
        self.s.runner.presubmit = presubmit
        self.env.mock.validate_enabled = True
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()
        self.tg.close()

    def run_job(self):
        self.s('claim')
        self.s('generate', job_id=1)
        st, v = self.s('verify', job_id=1)
        self.assertEqual(st, 200)
        return v

    def sent_routes(self):
        return [x[0] for x in self.env.mock.log if x[0] in ('validate', 'complete', 'fail')]

    def test_flag_off_never_calls_validate(self):
        self.make(presubmit=False)
        v = self.run_job()
        self.assertEqual((v['verdict'], 'precheck' in v), ('PASS', False))
        self.s('submit', job_id=1)
        self.assertEqual(self.sent_routes(), ['complete'])

    def test_pass_then_submit(self):
        self.make()
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['state'], v['precheck']['repairs']), ('PASS', 'pass', 0))
        st, a = self.s('submit', job_id=1)
        self.assertEqual((a['route'], a['version']), ('complete', 1))
        self.assertEqual(self.sent_routes(), ['validate', 'complete'])

    def test_refused_attribution_is_removed_and_the_repaired_document_is_accepted(self):
        # the pilot 4 #14 case: a source_limit attribution on a role the VPS does not allow; the section stays valid
        self.make()
        self.env.mock.vps_role_claims = without(VPS_0A3FEBE1, 'source_limit', 'nvd')
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['state'], v['precheck']['repairs']), ('PASS', 'pass', 1))
        self.assertEqual(v['precheck']['repaired'], [{'field': '/unknowns/0', 'claim': 'source_limit', 'role': 'nvd'}])
        rec = self.s.runner.store.step()
        doc = rec['outcome'][1]['result']['document']
        roles = {s['id']: s['role'] for s in rec['job']['input']['evidence_snapshot']['sources']}
        self.assertFalse([a for a in doc['attributions'] if a['field'] == '/unknowns/0' and roles[a['source_id']] == 'nvd'])
        document4.check(doc, rec['job']['input']['evidence_snapshot'], SCANNER, CONTEXTS)   # still the full contract check
        st, a = self.s('submit', job_id=1)
        self.assertEqual((a['route'], a['version']), ('complete', 1))     # the VPS (same table) accepts it
        self.assertEqual(self.sent_routes(), ['validate', 'validate', 'complete'])
        self.s('notify', job_id=1)
        self.assertIn('Пробная проверка VPS: исправлено атрибуций 1', self.tg.sent[0]['text'])

    def test_two_repairs_then_ordinary_failure(self):
        self.make()
        # three refusals on three different removable attributions: two repairs, the third refusal fails the job
        self.env.mock.validate_script = [
            {'verdict': 'reject', 'violation': {'code': 'ATTRIBUTION_ROLE', 'field': '/unknowns/0', 'claim': 'source_limit', 'role': r}}
            for r in ('nvd', 'cisa_kev', 'vendor_advisory')]
        v = self.run_job()
        self.assertEqual((v['verdict'], v['code'], v['stage']), ('FAIL', 'LOCAL_FACT_CHECK_FAILED', 'vps_precheck'))
        self.assertEqual((v['precheck']['state'], v['precheck']['repairs'], v['precheck']['role']), ('reject', 2, 'vendor_advisory'))
        st, a = self.s('submit', job_id=1)
        self.assertEqual(a['error']['code'], 'VERDICT_MISMATCH')            # n8n takes the fail branch
        st, a = self.s('fail', job_id=1)
        self.assertEqual((st, a['route']), (200, 'fail'))
        self.assertEqual(self.sent_routes(), ['validate'] * 3 + ['fail'])   # never a complete
        self.s('notify', job_id=1)
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('❌ Отказ'))
        self.assertIn('отказ ATTRIBUTION_ROLE, поле /unknowns/0, claim source_limit, роль vendor_advisory; исправлений 2', text)

    def test_section_invalid_without_the_attribution_fails_without_complete(self):
        self.make()
        self.env.mock.validate_script = [{'verdict': 'reject', 'violation': {
            'code': 'ATTRIBUTION_ROLE', 'field': '/what_happened/1', 'claim': 'vulnerability_description', 'role': 'vendor_advisory'}}]
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['why'], v['precheck']['repairs']),
                         ('FAIL', 'section_invalid_without_attribution', 0))
        self.assertEqual(self.sent_routes(), ['validate'])

    def test_refusal_without_field_or_role_is_not_guessed(self):
        self.make()
        self.env.mock.validate_script = [{'verdict': 'reject', 'violation': {'code': 'FACT_NOT_IN_EVIDENCE', 'field': '/dek'}}]
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['code'], v['precheck']['repairs']), ('FAIL', 'FACT_NOT_IN_EVIDENCE', 0))

    def test_role_from_source_id_when_the_vps_names_the_source(self):
        self.make()
        self.s('claim')
        snap = self.s.runner.store.step()['job']['input']['evidence_snapshot']
        nvd = next(x['id'] for x in snap['sources'] if x['role'] == 'nvd')
        self.env.mock.validate_script = [{'verdict': 'reject', 'violation': {
            'code': 'ATTRIBUTION_ROLE', 'field': '/unknowns/0', 'claim': 'source_limit', 'source_id': nvd}}]
        self.s('generate', job_id=1)
        st, v = self.s('verify', job_id=1)
        self.assertEqual((v['verdict'], v['precheck']['repaired']),
                         ('PASS', [{'field': '/unknowns/0', 'claim': 'source_limit', 'role': 'nvd'}]))

    def test_system_error_verdict_does_not_fail_the_article(self):
        self.make()
        self.env.mock.validate_script = [{'verdict': 'system_error', 'reason': 'database unavailable'}]
        calls = len(self.env.ollama.calls)
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['state'], v['precheck']['reason']), ('PASS', 'system_error', 'database unavailable'))
        self.assertEqual(len(self.env.ollama.calls) - calls, 3)         # generated once, never regenerated
        st, a = self.s('submit', job_id=1)
        self.assertEqual((a['route'], a['version']), ('complete', 1))
        self.s('notify', job_id=1)
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('✅ Черновик готов'))
        self.assertIn('⚠️ Системная ошибка VPS: database unavailable', text)

    def test_http_error_of_the_endpoint_is_a_system_error(self):
        self.make()
        self.env.mock.validate_enabled = False                           # VPS without the endpoint yet: 404
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['state']), ('PASS', 'system_error'))
        self.assertIn('404', v['precheck']['reason'])
        self.assertEqual(self.sent_routes(), [])                          # 404 is not logged as a route by the mock
        st, a = self.s('submit', job_id=1)
        self.assertEqual(a['route'], 'complete')

    def test_vps_5xx_on_validate_is_a_system_error(self):
        self.make()
        self.env.mock.validate_script = [('http', 500, 'INTERNAL_ERROR')] * 5
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['state']), ('PASS', 'system_error'))
        self.assertIn('INTERNAL_ERROR', v['precheck']['reason'])


class ProvisionalShape(unittest.TestCase):
    def ok(self, **kw):
        v = {'schema': 'cyberdat-content-validate-response/2.3', 'protocol': '2.3', 'request_id': 'r', 'verdict': 'pass',
             'violation': None, 'reason': None}
        v.update(kw)
        return provisional_validate_ok(v)

    def test_shape(self):
        self.assertTrue(self.ok())
        self.assertTrue(self.ok(verdict='system_error', reason='db'))
        self.assertTrue(self.ok(verdict='reject', violation={'code': 'ATTRIBUTION_ROLE', 'field': '/unknowns/0', 'claim': 'source_limit',
                                                             'role': 'cert_advisory', 'source_id': 'S3'}))
        self.assertFalse(self.ok(verdict='reject'))                       # a refusal names at least its code
        self.assertFalse(self.ok(violation={'code': 'X'}))                # a violation only with reject
        self.assertFalse(self.ok(verdict='maybe'))
        self.assertFalse(self.ok(extra=1))
        self.assertFalse(self.ok(verdict='reject', violation={'code': 'X', 'text': 'article text'}))


if __name__ == '__main__':
    unittest.main()
