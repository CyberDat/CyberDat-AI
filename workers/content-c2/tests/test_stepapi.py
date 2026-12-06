"""Step mode (stepapi.py): the n8n-facing steps call the worker phases; repeats never duplicate; summaries hold no text."""
import json
import secrets
import threading
import unittest
import urllib.error
import urllib.request

from helpers import CYCLE, SCHEMAS, SCANNER, CAPS, Env, FakeOllama  # noqa: F401

from c2worker.stepapi import StepRunner, StepServer
from c2worker.vault import MemoryVault
from c2worker.worker import Worker

DOC = CYCLE['complete']['result']['document']


class Steps:
    def __init__(self, env, store=None):
        self.env = env
        self.secret = secrets.token_urlsafe(36)
        _u, s = MemoryVault({'step': ('n8n', self.secret)}).read('step')
        self.runner = StepRunner(env.new_worker() if store is None else
                                 Worker(env.transport, store, SCHEMAS, SCANNER, CAPS, env.ollama, sleep=env.fake_sleep,
                                        heartbeat_interval=0.2, idle_status_seconds=0))
        self.server = StepServer(self.runner, s, port=0)
        self.base = self.server.serve(block=False)

    def raw(self, path, body=b'{}', headers=None, method='POST'):
        h = {'Authorization': 'Bearer ' + self.secret, 'Content-Type': 'application/json'}
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, data=body if method == 'POST' else None, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def __call__(self, step, **body):
        return self.raw('/v1/' + step, json.dumps(body).encode())

    def close(self):
        self.server.shutdown()
        if self.runner.hb is not None:
            self.runner.hb.stop()


def text_free(resp):
    s = json.dumps(resp, ensure_ascii=False)
    return all(t not in s for t in [DOC['title'], DOC['summary'][:40]] + [sec['body'][:40] for sec in DOC['sections']])


class StepCycle(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.s = Steps(self.env)
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()

    def test_success_cycle_and_repeats_do_not_duplicate(self):
        st, r = self.s('status')
        self.assertEqual((st, r['status'], r['mode']), (200, 'ok', 'running'))
        st, c = self.s('claim')
        self.assertEqual((st, c['status'], c['job_id'], c['attempt'], c['repeated']), (200, 'claimed', 1, 1, False))
        self.assertEqual(self.s('claim')[1]['repeated'], True)            # no second claim
        self.assertEqual(sum(1 for x in self.env.mock.log if x[0] == 'claim'), 1)
        st, g = self.s('generate', job_id=1)
        self.assertEqual((st, g['status'], g['model'], g['calls']), (200, 'generated', 'gemma4:31b', 3))
        self.assertGreater(g['fact_bindings'], 0)
        calls = len(self.env.ollama.calls)
        st, g2 = self.s('generate', job_id=1)
        self.assertEqual((st, g2['repeated'], len(self.env.ollama.calls)), (200, True, calls))  # cached, no regeneration
        st, v = self.s('verify', job_id=1)
        self.assertEqual((st, v['verdict'], v['code']), (200, 'PASS', None))
        self.assertEqual(self.s('fail', job_id=1)[1]['error']['code'], 'VERDICT_MISMATCH')
        st, a = self.s('submit', job_id=1)
        self.assertEqual((st, a['status'], a['version'], a['server_state'], a['repeated']), (200, 'sent', 1, 'draft_ready', False))
        st, a2 = self.s('submit', job_id=1)
        self.assertEqual((st, a2['repeated'], a2['version']), (200, True, 1))
        self.assertEqual(len(self.env.mock.jobs[1]['versions']), 1)
        self.assertEqual(self.env.mock.jobs[1]['state'], 'draft_ready')
        for resp in (c, g, v, a):
            self.assertTrue(text_free(resp))
            self.assertNotIn('lease_token', json.dumps(resp))
        self.assertIsNone(self.env.store.active())

    def test_steps_out_of_order_and_wrong_job(self):
        self.assertEqual(self.s('generate', job_id=1)[1]['error']['code'], 'NO_JOB')
        self.s('claim')
        self.assertEqual(self.s('verify', job_id=1)[1]['error']['code'], 'STEP_ORDER')
        self.assertEqual(self.s('submit', job_id=1)[1]['error']['code'], 'STEP_ORDER')
        self.assertEqual(self.s('generate', job_id=99)[1]['error']['code'], 'JOB_MISMATCH')

    def test_local_auth_host_origin_and_request_shape(self):
        st, r = self.s.raw('/v1/status', headers={'Authorization': 'Bearer wrong'})
        self.assertEqual((st, r['error']['code']), (401, 'LOCAL_AUTH_REQUIRED'))
        self.assertTrue(r['message'].startswith('LOCAL_AUTH_REQUIRED: '))
        self.assertEqual(self.s.raw('/v1/status', headers={'Authorization': ''})[0], 401)
        self.assertEqual(self.s.raw('/v1/status', headers={'Origin': 'http://evil.example'})[0], 403)
        self.assertEqual(self.s.raw('/v1/status', headers={'Host': 'evil.example:8765'})[0], 403)
        self.assertEqual(self.s.raw('/v1/status', method='GET')[0], 405)
        self.assertEqual(self.s.raw('/v1/nope')[0], 404)
        self.assertEqual(self.s.raw('/v1/claim', body=b'{"job_id":1,"job_id":2}')[1]['error']['code'], 'INVALID_JSON')
        self.assertEqual(self.s.raw('/v1/claim', body=b'{"evidence":"x"}')[1]['error']['code'], 'INVALID_REQUEST')
        self.assertEqual(self.s.raw('/v1/generate', body=b'{}')[1]['error']['code'], 'JOB_ID_REQUIRED')
        self.assertEqual(self.s.raw('/v1/claim', body=b'x' * 5000)[0], 413)
        self.assertEqual(self.s.server.httpd.server_address[0], '127.0.0.1')
        with self.assertRaises(ValueError):
            StepServer(self.s.runner, MemoryVault({'t': ('n8n', 'short')}).read('t')[1])

    def test_concurrent_generate_repeat_joins_the_running_one(self):
        self.env.ollama.delay = 0.4
        self.s('claim')
        out = []
        ts = [threading.Thread(target=lambda: out.append(self.s('generate', job_id=1))) for _ in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual([o[0] for o in out], [200, 200])
        self.assertEqual(sorted(o[1]['repeated'] for o in out), [False, True])
        self.assertEqual(len(self.env.ollama.calls), 3)


class StepFailures(unittest.TestCase):
    def make(self, **kw):
        self.env = Env(**kw)
        self.s = Steps(self.env)
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()

    def test_fact_check_failure_goes_to_fail_with_code(self):
        self.make(ollama=FakeOllama(verify_text={'title': 'Quillstack 9.9.9 fixes 77 flaws'}))
        self.s('claim')
        st, g = self.s('generate', job_id=1)
        self.assertEqual((st, g['status'], g['code']), (200, 'failed', 'LOCAL_FACT_CHECK_FAILED'))
        self.assertTrue(g['codes_final'])
        st, v = self.s('verify', job_id=1)
        self.assertEqual((v['verdict'], v['code']), ('FAIL', 'LOCAL_FACT_CHECK_FAILED'))
        self.assertEqual(self.s('submit', job_id=1)[1]['error']['code'], 'VERDICT_MISMATCH')
        self.assertEqual(self.s('fail', job_id=1, code='MODEL_TIMEOUT')[1]['error']['code'], 'FAIL_CODE_MISMATCH')
        st, f = self.s('fail', job_id=1, code='LOCAL_FACT_CHECK_FAILED')
        self.assertEqual((st, f['status'], f['code'], f['disposition']), (200, 'sent', 'LOCAL_FACT_CHECK_FAILED', 'needs_human_review'))
        self.assertEqual(self.s('fail', job_id=1)[1]['repeated'], True)
        self.assertEqual(self.env.mock.jobs[1]['fails'], ['LOCAL_FACT_CHECK_FAILED'])
        self.assertEqual(self.env.mock.jobs[1]['versions'], [])
        self.assertTrue(text_free(g))
        self.assertNotIn('9.9.9', json.dumps(g))

    def test_paused_queue_claims_nothing(self):
        self.make()
        self.env.mock.control['mode'] = 'paused'
        st, c = self.s('claim')
        self.assertEqual((st, c['status'], c['reason']), (200, 'no_job', 'paused'))
        self.assertFalse([x for x in self.env.mock.log if x[0] == 'claim'])
        self.env.mock.control['mode'] = 'running'
        self.env.mock.jobs.clear()
        self.assertEqual(self.s('claim')[1]['reason'], 'queue_empty')

    def test_revoked_key_halts_until_restart(self):
        self.make()
        self.env.mock.revoked = True
        st, c = self.s('claim')
        self.assertEqual((st, c['error']['code']), (502, 'VPS_KEY_REVOKED'))
        self.assertTrue(c['message'].startswith('VPS_KEY_REVOKED: VPS отказал в доступе (403)'))
        st, c = self.s('claim')
        self.assertEqual((st, c['error']['code'], c['error']['detail']['why']), (503, 'WORKER_HALTED', 'AUTH_KEY_REVOKED'))

    def test_edge_401(self):
        self.make()
        self.env.mock.inject.append(('status', 401))
        st, c = self.s('claim')
        self.assertEqual((st, c['error']['code']), (502, 'VPS_HTTP_401'))

    def test_lost_ack_then_repeat_is_idempotent(self):
        self.make()
        self.env.mock.drop_ack['complete'] = 3      # committed on the server, the ack never arrives (3 transport tries)
        self.s('claim')
        self.s('generate', job_id=1)
        self.s('verify', job_id=1)
        st, a = self.s('submit', job_id=1)
        self.assertEqual((st, a['error']['code'], a['error']['detail']['pending_kept']), (504, 'VPS_UNREACHABLE', True))
        st, a = self.s('submit', job_id=1)
        self.assertEqual((st, a['status'], a['idempotent'], a['version'], a['repeated']), (200, 'sent', True, 1, True))
        self.assertEqual(len(self.env.mock.jobs[1]['versions']), 1)
        self.assertIsNone(self.env.store.pending())

    def test_restart_with_saved_result_continues(self):
        self.make()
        self.s('claim')
        self.s('generate', job_id=1)
        self.s.runner.hb.stop()             # the process dies after generate (its heartbeat with it)
        self.s.server.shutdown()
        s2 = Steps(self.env, store=self.env.store)
        try:
            s2.runner.startup()
            self.assertIsNotNone(s2.runner.hb)
            self.assertEqual(s2('verify', job_id=1)[1]['verdict'], 'PASS')
            st, a = s2('submit', job_id=1)
            self.assertEqual((st, a['version']), (200, 1))
            self.assertEqual(sum(1 for x in self.env.mock.log if x[0] == 'claim'), 1)
        finally:
            s2.close()

    def test_restart_without_result_is_not_regenerated(self):
        self.make()
        self.s('claim')
        self.s.runner.hb.stop()             # crash during generation: no saved result
        self.s.server.shutdown()
        s2 = Steps(self.env, store=self.env.store)
        try:
            s2.runner.startup()
            self.assertEqual(s2('generate', job_id=1)[1]['error']['code'], 'LEASE_ABANDONED_AFTER_RESTART')
            self.assertEqual(s2('claim')[1]['error']['code'], 'LEASE_ABANDONED_AFTER_RESTART')
            self.assertEqual(self.env.ollama.calls, [])
            self.env.mock.jobs[1]['lease']['expires'] = self.env.mock.now() - 1   # the server lease (180 s) expired
            self.env.mock._recover()
            self.env.mock.jobs[1]['next_attempt_at'] = 0
            st, c = s2('claim')
            self.assertEqual((st, c['status'], c['job_id'], c['attempt']), (200, 'claimed', 1, 2))
        finally:
            s2.close()

    def test_lease_lost_between_steps_discards_work(self):
        self.make()
        self.s('claim')
        self.s('generate', job_id=1)
        self.env.mock.jobs[1]['lease']['expires'] = self.env.mock.now() - 1
        for _ in range(100):
            if self.s.runner.hb.cancel.is_set():
                break
            self.s.runner.hb.cancel.wait(0.05)
        st, v = self.s('verify', job_id=1)
        self.assertEqual((st, v['error']['code']), (409, 'LEASE_LOST'))
        self.assertEqual([x for x in self.env.mock.log if x[0] == 'complete'], [])

    def test_model_digest_mismatch_fails_at_claim(self):
        self.make(ollama=FakeOllama(digests={'gemma4:31b': 'sha256:' + '0' * 64, 'qwen3.8:27b': 'sha256:' + '1' * 64}))
        st, c = self.s('claim')
        self.assertEqual(c['precheck'], 'MODEL_UNAVAILABLE')
        self.assertEqual(self.s('generate', job_id=1)[1]['status'], 'not_run')
        self.assertEqual(self.s('verify', job_id=1)[1]['verdict'], 'FAIL')
        self.assertEqual(self.s('fail', job_id=1)[1]['code'], 'MODEL_UNAVAILABLE')
        self.assertEqual(self.env.ollama.calls, [])


if __name__ == '__main__':
    unittest.main()


class N8nWorkflow(unittest.TestCase):
    """The importable scenario only calls the local step API; it holds no secret and keeps the FLUX stub disabled."""

    def test_workflow_file(self):
        from pathlib import Path
        wf = json.loads(Path(__file__).resolve().parents[1].joinpath('n8n', 'content-c2.workflow.json').read_text(encoding='utf-8'))
        by = {n['name']: n for n in wf['nodes']}
        http = [n for n in wf['nodes'] if n['type'] == 'n8n-nodes-base.httpRequest']
        self.assertEqual(sorted(n['parameters']['url'].rsplit('/', 1)[1] for n in http),
                         sorted(StepRunner.STEPS))
        for n in http:
            self.assertTrue(n['parameters']['url'].startswith('http://host.docker.internal:8765/v1/'))
            self.assertEqual(n['parameters']['authentication'], 'genericCredentialType')
            self.assertEqual(n['credentials']['httpHeaderAuth']['name'], 'C2 worker — локальный ключ')
        self.assertTrue(by['Иллюстрация FLUX (заглушка)']['disabled'])
        self.assertFalse(wf['active'])
        c = wf['connections']
        self.assertEqual([x['node'] for x in c['Есть задание?']['main'][0]], ['3. Генерация (Ollama)'])
        self.assertEqual([x['node'] for x in c['Есть задание?']['main'][1]], ['Нет задания — стоп'])
        self.assertEqual([x['node'] for x in c['Проверка пройдена?']['main'][0]], ['Иллюстрация FLUX (заглушка)'])
        self.assertEqual([x['node'] for x in c['Проверка пройдена?']['main'][1]], ['5b. Сообщить об отказе (fail)'])
        raw = json.dumps(wf, ensure_ascii=False)
        for bad in ('X-CyberDat-Worker-Token', 'staging.cyberdat.eu', 'executeCommand'):
            self.assertNotIn(bad, raw)
        import re
        self.assertIsNone(re.search(r'(Bearer|Basic) [A-Za-z0-9+/=_-]{16,}', raw))   # no credential value
