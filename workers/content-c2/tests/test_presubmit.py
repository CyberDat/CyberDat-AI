"""VPS pre-submit dry run (route validate, validate.schema.json of release c2-v3.1@2026-12-12.4; flag presubmit_validate):
pass, repair of a refused attribution (at most 2 rounds), unrepairable refusal -> ordinary fail, refused final result kept
locally; no content verdict (SYSTEM_ERROR, 404, 5xx after 3 calls) -> HOLD, nothing sent (pilot 5). complete SYSTEM_ERROR."""
import unittest

from helpers import Env, CONTEXTS, SCANNER, CAPS, SCHEMAS  # noqa: F401
import test_stepapi as ts

from c2mock.server import Refuse
from c2worker import document4

# VPS 0a3febe1 role table (pilot 4 #14): stricter than the contract for source_limit (and a few other claims)
VPS_0A3FEBE1 = {'exploitation': ('cisa_kev', 'vendor_advisory', 'cert_advisory'), 'affected_versions': ('vendor_advisory',),
                'fix': ('vendor_advisory',), 'workaround': ('vendor_advisory',), 'vulnerability_description': ('nvd', 'vendor_advisory'),
                'impact': ('nvd', 'vendor_advisory'), 'attack_mechanism': ('researcher',),
                'cve_identity': ('nvd', 'vendor_advisory', 'cisa_kev', 'other_official'), 'cwe_identity': ('nvd', 'cisa_kev'),
                'product_context': ('nvd', 'vendor_advisory'), 'how_to_check': ('vendor_advisory',),
                'source_limit': ('cisa_kev', 'nvd', 'vendor_advisory', 'other_official')}


def without(table, claim, role):
    return dict(table, **{claim: tuple(r for r in table[claim] if r != role)})


class Base(unittest.TestCase):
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


class Presubmit(Base):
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
        self.env.mock.validate_script = [Refuse('ATTRIBUTION_ROLE', '/unknowns/0', 'source_limit', r)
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
        self.env.mock.validate_script = [Refuse('ATTRIBUTION_ROLE', '/what_happened/1', 'vulnerability_description', 'vendor_advisory')]
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['why'], v['precheck']['repairs']),
                         ('FAIL', 'section_invalid_without_attribution', 0))
        self.assertEqual(self.sent_routes(), ['validate'])

    def test_refusal_without_field_or_role_is_not_guessed(self):
        self.make()
        self.env.mock.validate_script = [Refuse('FACT_NOT_IN_EVIDENCE', '/dek')]            # claim and role null
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['code'], v['precheck']['repairs']), ('FAIL', 'FACT_NOT_IN_EVIDENCE', 0))

    def test_validate_request_carries_the_complete_submission(self):
        self.make()
        seen = []
        orig = self.s.runner.w.precheck
        self.s.runner.w.precheck = lambda req: seen.append(req) or orig(req)
        self.run_job()
        self.s('submit', job_id=1)
        rec_body = seen[0]
        self.assertEqual(self.sent_routes(), ['validate', 'complete'])
        # the mock validates the request against validate.schema.json#/$defs/request; same submission as complete
        self.assertTrue(SCHEMAS.is_valid('complete.schema.json#/$defs/request', rec_body))
        self.assertTrue(SCHEMAS.is_valid('validate.schema.json#/$defs/response', {
            'schema': 'cyberdat-content-validate-response/2.3', 'protocol': '2.3', 'request_id': rec_body['request_id'],
            'job_id': 1, 'valid': True, 'server_checks': {'policy': 'c2-facts/7', 'schema_valid': True,
                                                          'input_hash_match': True, 'facts_valid': True,
                                                          'no_active_content': True, 'credentials_absent': True,
                                                          'violations': []}}))

    def held(self, v, reason_part):
        self.assertEqual((v['verdict'], v['code'], v['precheck']['state']), ('HOLD', 'VPS_VALIDATE_UNAVAILABLE', 'unavailable'))
        self.assertIn(reason_part, v['precheck']['reason'])
        st, a = self.s('submit', job_id=1)
        self.assertEqual(a['error']['code'], 'VERDICT_MISMATCH')            # never a complete without a verdict
        st, a = self.s('fail', job_id=1, code='VPS_VALIDATE_UNAVAILABLE')  # the n8n fail branch
        self.assertEqual((st, a['route'], a['disposition'], a['server_code']),
                         (200, 'system_error', 'not_sent', 'VPS_VALIDATE_UNAVAILABLE'))
        self.assertNotIn('complete', self.sent_routes())
        self.assertNotIn('fail', self.sent_routes())                       # nothing reached the VPS
        self.assertIsNone(self.s.runner.store.pending())
        self.assertIsNone(self.s.runner.store.active())
        st, again = self.s('fail', job_id=1, code='VPS_VALIDATE_UNAVAILABLE')
        self.assertEqual((again['route'], again['repeated']), ('system_error', True))
        st, il = self.s('illustrate', job_id=1)
        self.assertEqual(il['status'], 'skipped')
        self.s('notify', job_id=1)
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('⚠️ Задание #1 не отправлено: пробная проверка VPS недоступна'))
        self.assertNotIn('Черновик готов', text)
        self.assertNotIn('вернул попытку', text)

    def test_system_error_on_validate_holds_without_sending(self):
        self.make()
        self.env.mock.validate_script = [Refuse('SYSTEM_ERROR')]
        calls = len(self.env.ollama.calls)
        v = self.run_job()
        self.assertEqual(len(self.env.ollama.calls) - calls, 3)         # generated once, never regenerated
        self.assertEqual(self.sent_routes(), ['validate'])               # SYSTEM_ERROR is never repeated
        self.held(v, 'SYSTEM_ERROR')

    def test_endpoint_missing_is_tried_three_times_then_held(self):
        self.make()
        self.env.mock.validate_enabled = False                           # a VPS without the route: 404
        v = self.run_job()
        self.assertEqual(v['precheck']['tries'], 3)
        self.assertEqual(self.sent_routes(), [])                         # 404 never reached the validate handler
        self.assertEqual([s for s in self.env.sleeps if s in (5, 15)][-2:], [5, 15])
        self.held(v, '404')

    def test_vps_5xx_once_is_retried_and_passes(self):
        self.make()
        self.env.mock.validate_script = [Refuse('INTERNAL_ERROR')]       # one 5xx, then a normal answer
        v = self.run_job()
        self.assertEqual((v['verdict'], v['precheck']['state']), ('PASS', 'pass'))
        self.assertEqual(self.sent_routes(), ['validate', 'validate'])
        st, a = self.s('submit', job_id=1)
        self.assertEqual((a['route'], a['version']), ('complete', 1))

    def test_vps_5xx_three_times_is_held(self):
        self.make()
        self.env.mock.validate_script = [Refuse('INTERNAL_ERROR')] * 3
        v = self.run_job()
        self.assertEqual(self.sent_routes(), ['validate'] * 3)
        self.held(v, 'INTERNAL_ERROR')

    def test_refused_final_result_is_kept_locally(self):
        from c2worker import rejects
        import json as _json
        self.make()
        self.env.mock.validate_script = [Refuse('FACT_NOT_IN_EVIDENCE', '/dek')]
        sent = []
        orig = self.s.runner.w.precheck
        self.s.runner.w.precheck = lambda req: sent.append(req) or orig(req)
        self.run_job()
        rs = rejects.RejectStore(self.s.runner.store.root)
        names = rs.list()
        self.assertEqual(len(names), 1)
        self.assertTrue(names[0].endswith('-1-a1-vps_validate.json'))
        rec = _json.loads((rs.dir / names[0]).read_text(encoding='utf-8'))
        self.assertEqual(rec['result'], sent[0]['result'])                # exactly what went to the VPS
        self.assertEqual(rec['document'], sent[0]['result']['document'])
        self.assertEqual((rec['vps']['code'], rec['vps']['field']), ('FACT_NOT_IN_EVIDENCE', '/dek'))
        self.assertEqual(rec['delete_after'] - rec['created_at'], 7 * 86400)
        self.assertNotIn('lease_token', _json.dumps(rec))


class CompleteRefused(Base):
    def test_complete_422_keeps_the_sent_result(self):
        from c2worker import rejects
        import json as _json
        self.make(presubmit=False)
        self.env.mock.vps_role_claims = without(VPS_0A3FEBE1, 'source_limit', 'nvd')   # complete refuses (422)
        self.run_job()
        st, a = self.s('submit', job_id=1)
        self.assertEqual(a['route'], 'fail')
        rs = rejects.RejectStore(self.s.runner.store.root)
        names = [n for n in rs.list() if n.endswith('vps_complete.json')]
        self.assertEqual(len(names), 1)
        rec = _json.loads((rs.dir / names[0]).read_text(encoding='utf-8'))
        self.assertEqual(rec['vps']['code'], 'ATTRIBUTION_ROLE')
        self.assertIn('fact_bindings', rec['result']['document'])


class CompleteSystemError(Base):
    """complete answers SYSTEM_ERROR (GUARDRAILS release.4): the VPS rolled back and refunded the attempt."""

    def test_complete_system_error_is_neither_draft_nor_failure(self):
        self.make(presubmit=False)
        self.env.mock.complete_system_error = 1
        calls = len(self.env.ollama.calls)
        self.run_job()
        st, a = self.s('submit', job_id=1)
        self.assertEqual((st, a['route'], a['server_code'], a['version']), (200, 'system_error', 'SYSTEM_ERROR', None))
        self.assertEqual(self.sent_routes(), ['complete'])               # not retried, no fail sent
        self.assertIsNone(self.s.runner.store.pending())
        st, again = self.s('submit', job_id=1)                            # a repeat from n8n changes nothing
        self.assertEqual((again['route'], again['repeated']), ('system_error', True))
        st, il = self.s('illustrate', job_id=1)
        self.assertEqual((il['status'], il['reason'], il['server_code']), ('skipped', 'vps_system_error', 'SYSTEM_ERROR'))
        self.s('notify', job_id=1)
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('⚠️ Системная ошибка VPS: задание #1 (SYSTEM_ERROR)'))
        self.assertIn('не засчитана как неудача', text)
        self.assertNotIn('Черновик готов', text)
        self.assertEqual(len(self.env.ollama.calls) - calls, 3)
        self.assertEqual(self.sent_routes(), ['complete'])



if __name__ == '__main__':
    unittest.main()
