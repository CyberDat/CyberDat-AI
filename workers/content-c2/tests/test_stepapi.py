"""Step mode (stepapi.py): the n8n-facing steps call the worker phases; repeats never duplicate; summaries hold no text."""
import json
import secrets
from pathlib import Path
import threading
import time
import unittest
import urllib.error
import urllib.request

from helpers import BRIEF_CYCLE, CONTEXTS, CYCLE, CYCLE21, cycle_input, DOC, SCHEMAS, SCANNER, CAPS, Env, FakeOllama, doc_with, plain  # noqa: F401

from c2worker import facts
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
                                 Worker(env.transport, store, SCHEMAS, SCANNER, CAPS, env.ollama, CONTEXTS, sleep=env.fake_sleep,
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
    texts = [plain(DOC['headline_hook']), plain(DOC['dek'])[:40], plain(DOC['about_product'])[:40]] + [plain(t)[:40] for t in DOC['tldr']]
    return all(t not in s for t in texts)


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
        self.make(ollama=FakeOllama(doc=doc_with(headline_hook='Quillstack 9.9.9 fixes 77 flaws')))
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

    def test_revoked_key_is_asked_again_with_the_next_claim(self):
        self.make()
        self.env.mock.revoked = True
        st, c = self.s('claim')
        self.assertEqual((st, c['error']['code']), (502, 'VPS_KEY_REVOKED'))
        self.assertTrue(c['message'].startswith('VPS_KEY_REVOKED: VPS отказал в доступе (403)'))
        st, c = self.s('generate', job_id=1)
        self.assertEqual((st, c['error']['code'], c['error']['detail']['why']), (503, 'WORKER_HALTED', 'AUTH_KEY_REVOKED'))
        self.assertEqual(self.s('claim')[1]['error']['code'], 'VPS_KEY_REVOKED')
        self.env.mock.revoked = False                    # the owner has put it right: no restart needed
        self.assertEqual(self.s('claim')[1]['status'], 'claimed')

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

    def test_restart_without_result_goes_on(self):
        self.make()
        self.s('claim')
        self.s.runner.hb.stop()             # crash during generation: no saved result
        self.s.server.shutdown()
        s2 = Steps(self.env, store=self.env.store)
        try:
            s2.runner.startup()             # the lease is still ours: the same attempt goes on
            c = s2('claim')[1]
            self.assertEqual((c['repeated'], c['attempt']), (True, 1))
            g = s2('generate', job_id=1)[1]
            self.assertEqual((g['status'], g['attempt']), ('generated', 1))
        finally:
            s2.close()

    def test_restart_after_the_lease_ended_claims_again(self):
        self.make()
        self.s('claim')
        self.s.runner.hb.stop()
        self.s.server.shutdown()
        self.env.mock.jobs[1]['lease']['expires'] = self.env.mock.now() - 1   # the server lease (180 s) expired
        self.env.mock._recover()
        self.env.mock.jobs[1]['next_attempt_at'] = 0
        s2 = Steps(self.env, store=self.env.store)
        try:
            s2.runner.startup()
            self.assertEqual(s2('generate', job_id=1)[1]['error']['code'], 'JOB_CLOSED')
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

    def test_model_digest_mismatch_is_held_at_claim(self):
        """owner 20.12: a claim-stage refusal is an infrastructure fault - nothing to the VPS, claims paused."""
        from c2worker.stepapi import claims_paused, resume_claims
        self.make(ollama=FakeOllama(digests={'gemma4:31b': 'sha256:' + '0' * 64, 'qwen3.8:27b': 'sha256:' + '1' * 64}))
        st, c = self.s('claim')
        self.assertEqual(c['precheck'], 'MODEL_UNAVAILABLE')
        self.assertEqual(self.s('generate', job_id=1)[1]['status'], 'not_run')
        self.assertEqual(self.s('verify', job_id=1)[1]['verdict'], 'FAIL')
        st, f = self.s('fail', job_id=1)
        self.assertEqual((f['route'], f['disposition']), ('system_error', 'not_sent'))
        self.assertEqual(self.env.mock.jobs[1]['fails'], [])                 # no fail -> no needs_human_review
        self.assertEqual(self.env.ollama.calls, [])
        root = self.s.runner.store.root
        self.assertEqual(claims_paused(root)['job_id'], 1)
        st, c2 = self.s('claim')
        self.assertEqual((c2['status'], c2['reason']), ('no_job', 'claims_paused'))
        self.assertEqual(resume_claims(root)['reason'], 'MODEL_UNAVAILABLE')
        self.assertIsNone(claims_paused(root))

    def test_schema_refusal_is_held_at_claim(self):
        """#236: the job fails the worker's own job check (schema / contract input predicates)."""
        from unittest import mock
        from c2worker import story_check, validate
        from c2worker.stepapi import claims_paused
        self.make()
        boom = mock.Mock(side_effect=validate.Invalid('SOURCE_ORIGIN_INVALID'))
        with mock.patch.object(validate, 'validate_job', boom), mock.patch.object(story_check, 'validate_job24', boom), \
                mock.patch.object(story_check, 'validate_job25', boom):
            st, c = self.s('claim')
        self.assertEqual(c['precheck'], 'LOCAL_SCHEMA_FAILED')
        st, f = self.s('fail', job_id=1)
        self.assertEqual((f['route'], f['disposition']), ('system_error', 'not_sent'))
        self.assertEqual(self.env.mock.jobs[1]['fails'], [])
        self.assertEqual(claims_paused(self.s.runner.store.root)['reason'], 'SOURCE_ORIGIN_INVALID')

    def test_kev_mismatch_at_claim_is_still_a_fail(self):
        """A content refusal at claim (KEV source of another CVE) stays an ordinary fail; no pause."""
        from unittest import mock
        from c2worker import story_check, validate
        from c2worker.stepapi import claims_paused
        self.make()
        boom = mock.Mock(side_effect=validate.Invalid('KEV_CVE_MISMATCH'))
        with mock.patch.object(validate, 'validate_job', boom), mock.patch.object(story_check, 'validate_job24', boom), \
                mock.patch.object(story_check, 'validate_job25', boom):
            self.s('claim')
        st, f = self.s('fail', job_id=1)
        self.assertEqual(f['route'], 'fail')
        self.assertIsNone(claims_paused(self.s.runner.store.root))

    def test_claimed_job_is_kept_in_the_journal(self):
        self.make()
        self.s('claim')
        names = [p.name for p in (self.s.runner.store.root / 'journal').iterdir() if p.name.endswith('-c0-job.bin')]
        self.assertEqual(len(names), 1)
        rec = self.s.runner.store.read_journal(names[0])
        self.assertEqual(rec['job']['input']['job_id'], 1)
        self.assertFalse([k for k in rec['job']['lease'] if 'token' in k])



class N8nWorkflow(unittest.TestCase):
    """The importable scenario only calls the local step API and holds no secret; illustrations run after complete."""

    def test_workflow_file(self):
        from pathlib import Path
        wf = json.loads(Path(__file__).resolve().parents[1].joinpath('n8n', 'content-c2.workflow.json').read_text(encoding='utf-8'))
        by = {n['name']: n for n in wf['nodes']}
        http = [n for n in wf['nodes'] if n['type'] == 'n8n-nodes-base.httpRequest']
        self.assertEqual(sorted(n['parameters']['url'].rsplit('/', 1)[1] for n in http),
                         sorted(StepRunner.STEPS + ('notify',)))       # notify twice: after submit and after fail
        for n in http:
            self.assertTrue(n['parameters']['url'].startswith('http://host.docker.internal:8765/v1/'))
            self.assertEqual(n['parameters']['authentication'], 'genericCredentialType')
            self.assertEqual(n['credentials']['httpHeaderAuth']['name'], 'C2 worker — локальный ключ')
        ill = '5c. Иллюстрации (FLUX 3 Klein)'
        self.assertEqual(by[ill]['onError'], 'continueRegularOutput')        # pictures never block the draft message
        self.assertEqual(by[ill]['parameters']['options']['timeout'], 1500000)
        self.assertFalse(wf['active'])
        c = wf['connections']
        self.assertEqual([x['node'] for x in c['Есть задание?']['main'][0]], ['3. Генерация (Ollama)'])
        self.assertEqual([x['node'] for x in c['Есть задание?']['main'][1]], ['Нет задания — стоп'])
        self.assertEqual([x['node'] for x in c['Проверка пройдена?']['main'][0]], ['5a. Отправить статью (complete)'])
        self.assertEqual([x['node'] for x in c['Проверка пройдена?']['main'][1]], ['5b. Сообщить об отказе (fail)'])
        self.assertEqual([x['node'] for x in c['5a. Отправить статью (complete)']['main'][0]], [ill])
        self.assertEqual([x['node'] for x in c[ill]['main'][0]], ['6a. Уведомление в Telegram (готово)'])
        self.assertEqual([x['node'] for x in c['5b. Сообщить об отказе (fail)']['main'][0]], ['6b. Уведомление в Telegram (отказ)'])
        for n in ('6a. Уведомление в Telegram (готово)', '6b. Уведомление в Telegram (отказ)', '7. Уведомление об ошибке (Telegram)'):
            self.assertEqual(by[n]['onError'], 'continueRegularOutput')
        # every ending: success -> 6a, fact-check failure -> 6b, an error in any step 1-5b -> 7 -> Stop and Error (red)
        for n in ('1. Статус очереди', '2. Взять задание (claim)', '3. Генерация (Ollama)', '4. Проверка фактов',
                  '5a. Отправить статью (complete)', '5b. Сообщить об отказе (fail)'):
            self.assertEqual(by[n]['onError'], 'continueErrorOutput', n)
            self.assertEqual([x['node'] for x in c[n]['main'][1]], ['7. Уведомление об ошибке (Telegram)'], n)
        self.assertEqual(by['7. Уведомление об ошибке (Telegram)']['parameters']['jsonBody'], '{}')   # nothing from n8n
        self.assertEqual([x['node'] for x in c['7. Уведомление об ошибке (Telegram)']['main'][0]], ['Стоп: ошибка шага'])
        self.assertEqual(by['Стоп: ошибка шага']['type'], 'n8n-nodes-base.stopAndError')
        targets = {x['node'] for v in c.values() for outs in v['main'] for x in outs}
        self.assertEqual(set(by) - targets, {'Запуск вручную', 'По расписанию (каждые 30 мин)', 'Инструкция'})
        self.assertFalse([n for n in wf['nodes'] if 'telegram' in n['type'].lower()])   # no n8n Telegram node/trigger
        raw = json.dumps(wf, ensure_ascii=False)
        for bad in ('X-CyberDat-Worker-Token', 'staging.cyberdat.eu', 'executeCommand'):
            self.assertNotIn(bad, raw)
        import re
        self.assertIsNone(re.search(r'(Bearer|Basic) [A-Za-z0-9+/=_-]{16,}', raw))   # no credential value


class FakeTelegram:
    """Bot API stand-in on 127.0.0.1: records sendMessage calls; can answer with an error."""

    def __init__(self):
        import http.server
        self.sent, self.paths, self.fail = [], [], None
        tg = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                tg.paths.append(self.path)
                if tg.fail:
                    data, code = json.dumps({'ok': False, 'error_code': tg.fail, 'description': 'x'}).encode(), tg.fail
                else:
                    tg.sent.append(body)
                    data, code = json.dumps({'ok': True, 'result': {'message_id': len(tg.sent)}}).encode(), 200
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass
        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = 'http://127.0.0.1:%d' % self.httpd.server_address[1]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


TOKEN = '123456789:' + 'A' * 35


def closed_port_base():
    import socket
    with socket.socket() as so:            # a port that was free a moment ago: nothing listens there
        so.bind(('127.0.0.1', 0))
        return 'http://127.0.0.1:%d' % so.getsockname()[1]


class Notify(unittest.TestCase):
    def make(self, telegram_up=True, **kw):
        from c2worker.telegram import Telegram
        from c2worker.vault import Secret
        self.env = Env(**kw)
        self.tg = FakeTelegram()
        base = self.tg.base if telegram_up else closed_port_base()
        self.s = Steps(self.env)
        self.s.runner.notifier = Telegram(Secret(TOKEN), 6522563059, base=base, timeout=2)
        self.s.runner.queue_link = 'https://staging.example/wp-admin/admin.php?page=cyberdat-content'
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()
        self.tg.close()

    def cycle(self, route):
        self.s('claim')
        self.s('generate', job_id=1)
        self.s('verify', job_id=1)
        return self.s(route, job_id=1)

    def test_draft_message(self):
        self.make()
        self.assertEqual(self.s('notify', job_id=1)[1]['error']['code'], 'NO_JOB')
        self.s('claim')
        self.assertEqual(self.s('notify', job_id=1)[1]['error']['code'], 'STEP_ORDER')   # only after the ack
        self.s('generate', job_id=1)
        self.s('verify', job_id=1)
        self.s('submit', job_id=1)
        st, r = self.s('notify', job_id=1)
        self.assertEqual((st, r['status'], r['kind']), (200, 'sent', 'draft'))
        self.assertEqual(len(self.tg.sent), 1)
        msg = self.tg.sent[0]
        self.assertEqual(msg['chat_id'], 6522563059)
        self.assertNotIn('parse_mode', msg)
        text = msg['text']
        self.assertTrue(text.startswith('✅ Черновик готов: ' + plain(DOC['headline_hook'])))
        for part in ('CVE: CVE-2026-12345', 'Вендор: Vates', 'Продукт: Xen Orchestra', 'Проверка фактов: PASS',
                     'Модель: gemma4:31b', 'Задание #1 · версия 1', 'admin.php?page=cyberdat-content'):
            self.assertIn(part, text)
        for t in [DOC['dek'], DOC['about_product']] + DOC['tldr'] + DOC['what_happened']:
            self.assertNotIn(plain(t)[:40], text)                      # no article text beyond the headline
        st, r = self.s('notify', job_id=1)
        self.assertEqual((r['status'], len(self.tg.sent)), ('already_sent', 1))   # a repeat sends nothing

    def test_failure_message(self):
        self.make(ollama=FakeOllama(doc=doc_with(headline_hook='Quillstack 9.9.9 fixes 77 flaws')))
        self.cycle('fail')
        st, r = self.s('notify', job_id=1)
        self.assertEqual((st, r['status'], r['kind']), (200, 'sent', 'failure'))
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('❌ Отказ: задание #1'))
        self.assertIn('Код: LOCAL_FACT_CHECK_FAILED (этап verify)', text)    # the model stage, not the step name
        self.assertIn('needs_human_review', text)
        self.assertNotIn('9.9.9', text)

    def test_vps_refused_article_is_reported_as_failure_not_draft(self):
        # pilot 4 #14: the VPS answered 422 ATTRIBUTION_ROLE to complete; the worker sent a fail instead. The steps after
        # submit must say so: no "draft ready" message, illustrate skipped (not 409 NO_DRAFT)
        from c2mock.server import Refuse
        self.make()

        def refuse(body):
            raise Refuse('ATTRIBUTION_ROLE')
        self.env.mock.route_complete = refuse
        st, a = self.cycle('submit')
        self.assertEqual((st, a['status'], a['route'], a['code'], a['server_code']),
                         (200, 'sent', 'fail', 'LOCAL_FACT_CHECK_FAILED', 'ATTRIBUTION_ROLE'))
        st, i = self.s('illustrate', job_id=1)
        self.assertEqual((st, i['status'], i['reason']), (200, 'skipped', 'no_accepted_draft'))
        st, r = self.s('notify', job_id=1)
        self.assertEqual((st, r['status'], r['kind']), (200, 'sent', 'failure'))
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('❌ Отказ: задание #1'))
        self.assertIn('Код: LOCAL_FACT_CHECK_FAILED (этап submitting)', text)
        self.assertIn('VPS отклонил статью: ATTRIBUTION_ROLE', text)
        self.assertNotIn('Черновик готов', text)
        self.assertEqual([x[0] for x in self.env.mock.log if x[0] in ('complete', 'fail')], ['complete', 'fail'])

    def test_complete_ack_without_version_is_never_a_draft_message(self):
        self.make()
        self.cycle('submit')
        rec = self.s.runner.store.step()
        rec['ack']['version'] = None                       # e.g. an ack restored after a restart without the version
        self.s.runner.store.put_step(rec)
        st, r = self.s('notify', job_id=1)
        self.assertEqual((st, r['kind']), (200, 'failure'))
        self.assertNotIn('Черновик готов', self.tg.sent[0]['text'])

    def test_telegram_unreachable_does_not_break_the_job(self):
        self.make(telegram_up=False)
        st, a = self.cycle('submit')
        self.assertEqual((st, a['status']), (200, 'sent'))
        st, r = self.s('notify', job_id=1)
        self.assertEqual((st, r['status'], r['code']), (200, 'notify_failed', 'UNREACHABLE'))
        self.assertEqual(self.env.mock.jobs[1]['state'], 'draft_ready')
        self.assertIn('notify_failed', [e['kind'] for e in self.s.runner.w.events])

    def test_telegram_api_error_and_token_never_leaks(self):
        self.make()
        self.tg.fail = 401
        self.cycle('submit')
        st, r = self.s('notify', job_id=1)
        self.assertEqual((st, r['status'], r['code']), (200, 'notify_failed', 'API_401'))
        self.assertNotIn(TOKEN, json.dumps(r))
        self.assertNotIn(TOKEN, json.dumps(self.s.runner.w.events))
        self.tg.fail = None
        self.assertEqual(self.s('notify', job_id=1)[1]['status'], 'sent')    # retry after a failure is allowed

    def test_not_configured_is_skipped(self):
        self.make()
        self.s.runner.notifier = None
        self.cycle('submit')
        self.assertEqual(self.s('notify', job_id=1)[1]['status'], 'skipped')
        self.env.mock.revoked = True
        self.s('status')
        self.assertEqual(self.s('notify_error')[1]['status'], 'skipped')

    # ---- n8n error branch: any step 1-5b ended with an error
    def test_error_403_then_halted_then_repeat_is_suppressed(self):
        self.make()
        self.env.mock.revoked = True
        self.assertEqual(self.s('claim')[0], 502)
        st, r = self.s('notify_error')
        self.assertEqual((st, r['status'], r['kind'], r['error_step'], r['error_code']), (200, 'sent', 'error', 'claim', 'VPS_KEY_REVOKED'))
        text = self.tg.sent[0]['text']
        self.assertTrue(text.startswith('⚠️ Ошибка шага claim'))
        self.assertIn('Код: VPS_KEY_REVOKED', text)
        self.assertIn('VPS отказал в доступе (403)', text)
        self.assertIn('admin.php?page=cyberdat-content', text)
        self.assertEqual(self.s('notify_error')[1]['status'], 'already_sent')          # same run, no second message
        self.assertEqual(self.s('claim')[1]['error']['code'], 'VPS_KEY_REVOKED')        # next scheduled run
        self.assertEqual(self.s('notify_error')[1]['status'], 'suppressed_repeat')
        self.assertEqual(self.s('verify', job_id=1)[1]['error']['code'], 'WORKER_HALTED')
        self.assertEqual(self.s('notify_error')[1]['status'], 'sent')                  # halted: notify still allowed
        self.assertIn('Код: WORKER_HALTED', self.tg.sent[1]['text'])
        self.assertEqual(len(self.tg.sent), 2)
        self.s.runner.w.clock = lambda t=time.time() + 6 * 3600 + 5: t                 # 6 h later it is sent again
        self.s('claim')
        self.assertEqual(self.s('notify_error')[1]['status'], 'sent')
        self.assertEqual(len(self.tg.sent), 3)

    def test_error_401_and_unreachable_in_a_job(self):
        self.make()
        self.env.mock.inject.append(('status', 401))
        self.s('status')
        st, r = self.s('notify_error')
        self.assertEqual((r['error_step'], r['error_code'], r['job_id']), ('status', 'VPS_HTTP_401', None))
        self.assertIn('(401)', self.tg.sent[0]['text'])
        self.s.runner.halted = None
        self.env.mock.drop_ack['complete'] = 3
        self.cycle('submit')                                                           # VPS_UNREACHABLE on submit
        st, r = self.s('notify_error')
        self.assertEqual((r['status'], r['error_step'], r['error_code'], r['job_id']), ('sent', 'submit', 'VPS_UNREACHABLE', 1))
        self.assertTrue(self.tg.sent[1]['text'].startswith('⚠️ Ошибка шага submit · задание #1'))
        for m in self.tg.sent:
            self.assertNotIn(TOKEN, m['text'])
            self.assertNotIn('parse_mode', m)

    def test_error_without_worker_code_and_telegram_down(self):
        self.make()
        st, r = self.s.raw('/v1/claim', headers={'Authorization': 'Bearer wrong'})
        self.assertEqual(st, 401)                     # unauthenticated requests never become the reported error
        st, r = self.s('notify_error')
        self.assertEqual((st, r['status'], r['error_code']), (200, 'sent', 'NO_WORKER_CODE'))
        self.assertIn('Executions', self.tg.sent[0]['text'])
        self.assertEqual(self.s('notify_error')[1]['status'], 'suppressed_repeat')
        self.env.mock.inject.append(('status', 401))
        self.s('status')
        self.s.runner.notifier.base = closed_port_base()
        st, r = self.s('notify_error')
        self.assertEqual((st, r['status'], r['code']), (200, 'notify_failed', 'UNREACHABLE'))


class TelegramClient(unittest.TestCase):
    def test_rules(self):
        from c2worker import telegram
        from c2worker.vault import Secret
        for bad in ('nope', '123:short', TOKEN + ' '):
            with self.assertRaises(telegram.TelegramError):
                telegram.Telegram(Secret(bad))
        with self.assertRaises(telegram.TelegramError) as cm:
            telegram.Telegram(Secret(TOKEN), base='https://evil.example')
        self.assertEqual(cm.exception.code, 'BASE_NOT_ALLOWED')
        t = telegram.Telegram(Secret(TOKEN), 1, base=closed_port_base(), timeout=1)
        self.assertNotIn(TOKEN, repr(t))
        with self.assertRaises(telegram.TelegramError) as cm:
            t.send('x')
        self.assertEqual(cm.exception.code, 'UNREACHABLE')
        self.assertIsNone(cm.exception.__cause__)
        self.assertNotIn(TOKEN, str(cm.exception))
        self.assertEqual(telegram.clean('a‮b\nc\x00d'), 'ab cd')
        with self.assertRaises(telegram.TelegramError):
            telegram.Telegram(Secret(TOKEN)).send('x')                       # no chat id configured


def digest_input(job_id=1, subject='CVE-2099-55502'):
    """The protocol 2.1 example job plus a catalog-style digest fragment naming three CVEs with three suppliers/products;
    the job's subject is one of them (as a VPS digest job for a single CVE). 2.1 input: in 2.2 brief.target is mandatory
    and must match the approved context, so job_facts always takes the target there."""
    import copy
    from c2worker.jsonutil import sha256_jcs
    inp = copy.deepcopy(CYCLE21['claim_response']['job']['input'])
    inp['job_id'] = job_id
    inp['brief']['subject'] = subject
    snap = inp['evidence_snapshot']
    lines = [('CVE-2099-55501', 'Corvid Networks', 'Brightlane R7'), ('CVE-2099-55502', 'Acmeflow Systems', 'Acmeflow Gateway'),
             ('CVE-2099-55503', 'Quillstack Labs', 'Quillstack Forms')]
    text = '\n'.join('%s %s %s flaw' % x for x in lines)
    snap['sources'][0]['fragments'].append({'id': 'E2', 'kind': 'source_claim', 'locator': 'synthetic digest',
                                            'verification': 'human_reviewed', 'text': text})
    ptr = '/sources/0/fragments/1/text'
    n = len(snap['fact_ledger'])
    for cve, vendor, product in lines:
        for raw, kind, ntype in ((cve, 'cve', None), (vendor, 'name', 'company'), (product, 'name', 'product')):
            a = text.index(raw)
            n += 1
            snap['fact_ledger'].append({'id': 'F%d' % n, 'kind': kind, 'canonical': cve if kind == 'cve' else facts.alias_key(raw),
                                        'aliases': [raw], 'name_type': ntype,
                                        'locations': [{'source_id': 'S1', 'pointer': ptr, 'start': a, 'end': a + len(raw)}]})
    if subject.startswith('CVE-'):
        # v2.1: the reviewed target of the job (brief.target == snapshot.scope.target)
        target = {'cve': subject, 'product': 'Acmeflow Gateway', 'vendor': 'Acmeflow Systems'}
        inp['brief']['target'] = snap['scope']['target'] = target
    inp['evidence_sha256'] = sha256_jcs(snap)
    return inp


class NotifyMainCve(unittest.TestCase):
    """A digest snapshot (several CVEs and suppliers): the message names only the job's main CVE, vendor and product."""

    def test_digest_job_message_shows_only_the_main_cve(self):
        from c2worker import telegram
        from c2worker.telegram import Telegram
        from c2worker.vault import Secret
        inp = digest_input(1)
        self.assertEqual(telegram.job_facts({'input': inp}),
                         {'cve': ['CVE-2099-55502'], 'vendor': ['Acmeflow Systems'], 'product': ['Acmeflow Gateway'],
                          'format': 'news_brief', 'link_only': 0, 'assessment': 'manual'})
        env = Env()   # the full step flow runs on the protocol 2.2 job: its message names brief.target only
        tg = FakeTelegram()
        s = Steps(env)
        try:
            s.runner.notifier = Telegram(Secret(TOKEN), 6522563059, base=tg.base, timeout=2)
            s.runner.queue_link = 'https://staging.example/wp-admin/admin.php?page=cyberdat-content'
            s.runner.startup()
            self.assertEqual(s('claim')[1]['job_id'], 1)
            s('generate', job_id=1)
            self.assertEqual(s('verify', job_id=1)[1]['verdict'], 'PASS')
            self.assertEqual(s('submit', job_id=1)[1]['status'], 'sent')
            self.assertEqual(s('notify', job_id=1)[1]['status'], 'sent')
        finally:
            s.close()
            env.close()
            tg.close()
        text = tg.sent[0]['text']
        self.assertIn('CVE: CVE-2026-12345 · Вендор: Vates · Продукт: Xen Orchestra', text)

    def test_main_cve_without_subject_is_the_most_cited(self):
        from c2worker import telegram
        inp = digest_input(1, subject='VectorGate advisory')
        inp['brief']['target'] = None      # a job without a v2.1 target (older contract): ledger fallback
        self.assertEqual(telegram.job_facts({'input': inp}),
                         {'cve': ['CVE-2026-12345'], 'vendor': ['Northstar Labs'], 'product': ['VectorGate'],
                      'assessment': 'manual'})


if __name__ == '__main__':
    unittest.main()


BRIEF_DOC = BRIEF_CYCLE['complete']['result']['document']


class StepFormats(unittest.TestCase):
    """The step summary on both document/3 formats: news_brief has no attack_steps / affected_table (job #13, pilot 3)."""

    def run_cycle(self, env):
        s = Steps(env)
        try:
            s.runner.startup()
            self.assertEqual(s('claim')[0], 200)
            st, g = s('generate', job_id=1)
            self.assertEqual((st, g['status']), (200, 'generated'), g)
            st, v = s('verify', job_id=1)
            self.assertEqual((st, v['verdict']), (200, 'PASS'), v)
            st, a = s('submit', job_id=1)
            self.assertEqual((st, a['status'], a['server_state']), (200, 'sent', 'draft_ready'))
            return g
        finally:
            s.close()
            env.close()

    def test_news_explained(self):
        g = self.run_cycle(Env())
        self.assertEqual(g['format'], 'news_explained')
        # the v2.3 example article has no researcher units: no attack steps (optional), literal vendor rows
        self.assertNotIn('attack_steps', DOC)
        self.assertEqual((g['attack_steps'], g['affected_rows']), (0, len(DOC['affected_table'])))
        self.assertGreater(g['affected_rows'], 0)
        self.assertEqual((g['why_it_matters'], g['related_cve']), (len(DOC['why_it_matters']), 1))
        self.assertTrue(text_free(g))

    def test_news_brief(self):
        self.assertNotIn('attack_steps', BRIEF_DOC)
        self.assertNotIn('affected_table', BRIEF_DOC)
        g = self.run_cycle(Env(jobs=(), job_inputs=[cycle_input(1, BRIEF_CYCLE)], ollama=FakeOllama(doc=BRIEF_DOC)))
        self.assertEqual((g['format'], g['attack_steps'], g['affected_rows']), ('news_brief', 0, 0))
        self.assertEqual(g['fact_bindings'], len(BRIEF_DOC['fact_bindings']))
        s = json.dumps(g, ensure_ascii=False)
        for t in [BRIEF_DOC['headline_hook'], BRIEF_DOC['dek']] + BRIEF_DOC['tldr']:
            self.assertNotIn(plain(t)[:40], s)


class GenerationErrorReason(unittest.TestCase):
    """A defect after the model calls: code GENERATION_ERROR plus a one-line reason (type, field name, place) in n8n and
    Telegram; never the exception message; the job stays claimed and a repeated generate starts again."""

    def setUp(self):
        from c2worker.telegram import Telegram
        from c2worker.vault import Secret
        self.env = Env(jobs=(), job_inputs=[cycle_input(1, BRIEF_CYCLE)], ollama=FakeOllama(doc=BRIEF_DOC))
        self.tg = FakeTelegram()
        self.s = Steps(self.env)
        self.s.runner.notifier = Telegram(Secret(TOKEN), 6522563059, base=self.tg.base, timeout=2)
        self.s.runner.queue_link = 'https://staging.example/wp-admin/admin.php?page=cyberdat-content'
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()
        self.tg.close()

    def test_summary_defect_is_reported_with_reason_and_repeat_works(self):
        from unittest import mock
        from c2worker import stepapi

        def broken(doc):
            return {'attack_steps': len(doc['attack_steps'])}          # the 4912398 defect on a news_brief document
        self.s('claim')
        with mock.patch.object(stepapi, 'doc_summary', broken):
            st, g = self.s('generate', job_id=1)
        self.assertEqual((st, g['error']['code']), (500, 'GENERATION_ERROR'))
        self.assertIn("причина: KeyError 'attack_steps' в stepapi.py:", g['message'])
        st, r = self.s('notify_error')
        self.assertEqual((st, r['status'], r['error_step'], r['error_code'], r['job_id']), (200, 'sent', 'generate', 'GENERATION_ERROR', 1))
        text = self.tg.sent[0]['text']
        lines = text.split('\n')
        self.assertEqual(lines[0], '⚠️ Ошибка шага generate · задание #1')
        self.assertEqual(lines[1], 'Код: GENERATION_ERROR')
        self.assertTrue(lines[2].startswith('внутренняя ошибка worker при генерации'), lines[2])
        self.assertIn("причина: KeyError 'attack_steps' в stepapi.py:", lines[2])
        self.assertEqual(text.count('GENERATION_ERROR'), 1)
        self.assertEqual([x[0] for x in self.env.mock.log if x[0] in ('complete', 'fail')], [])   # nothing sent to the VPS
        self.assertEqual(self.s('verify', job_id=1)[1]['error']['code'], 'STEP_ORDER')
        st, g = self.s('generate', job_id=1)                             # fixed code: the same job generates again
        self.assertEqual((st, g['status'], g['format'], g['attack_steps']), (200, 'generated', 'news_brief', 0))
        self.assertEqual(self.s('verify', job_id=1)[1]['verdict'], 'PASS')

    def test_exception_message_never_reaches_n8n_or_telegram(self):
        from unittest import mock
        quote = plain(BRIEF_DOC['dek'])[:60]
        self.s('claim')
        with mock.patch.object(Worker, 'generate', side_effect=ValueError('evidence says: ' + quote)):
            st, g = self.s('generate', job_id=1)
        self.assertEqual((st, g['error']['code']), (500, 'GENERATION_ERROR'))
        self.assertIn('причина: ValueError', g['message'])
        self.s('notify_error')
        for s in (json.dumps(g, ensure_ascii=False), self.tg.sent[0]['text']):
            self.assertNotIn(quote, s)
            self.assertNotIn('evidence says', s)


class ClaimWarmUp(unittest.TestCase):
    """No job is claimed before the main model is in video memory (pilot 3, 2026-12-12)."""

    def make(self, **attrs):
        self.env = Env()
        for k, v in attrs.items():
            setattr(self.env.ollama, k, v)
        self.s = Steps(self.env)
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()

    def claims(self):
        return sum(1 for x in self.env.mock.log if x[0] == 'claim')

    def test_fallback_in_memory_main_model_is_loaded_before_the_claim(self):
        self.make(loaded_model='qwen3.8:27b')
        st, c = self.s('claim')
        self.assertEqual((st, c['status'], c['job_id']), (200, 'claimed', 1))
        self.assertEqual((self.env.ollama.warms, self.env.ollama.loaded_model), (['gemma4:31b'], 'gemma4:31b'))

    def test_main_model_loaded_no_warm_up(self):
        self.make(loaded_model='gemma4:31b')
        self.assertEqual(self.s('claim')[1]['status'], 'claimed')
        self.assertEqual(getattr(self.env.ollama, 'warms', []), [])

    def test_still_loading_takes_no_job_then_claims_once_loaded(self):
        from unittest import mock
        from c2worker import stepapi
        self.make(warm_delay=1.0)
        with mock.patch.object(stepapi, 'CLAIM_WARM_WAIT', 0.2):
            st, r = self.s('claim')
        self.assertEqual((st, r['error']['code']), (503, 'MODEL_WARMING'))
        self.assertEqual(self.claims(), 0)
        self.s.runner.warm_thread.join(5)
        st, c = self.s('claim')
        self.assertEqual((st, c['status']), (200, 'claimed'))
        self.assertEqual(self.env.ollama.warms, ['gemma4:31b'])            # one load, joined, not repeated

    def test_warm_up_failure_takes_no_job(self):
        self.make(warm_fail='unavailable')
        st, r = self.s('claim')
        self.assertEqual((st, r['error']['code'], r['error']['detail']['outcome']), (503, 'MODEL_WARMUP_FAILED', 'unavailable'))
        self.assertIn('Ollama не загрузила основную модель', r['message'])
        self.assertEqual(self.claims(), 0)


class ModelLoadFailures(unittest.TestCase):
    """17.12 (#18): Ollama failed to load gemma4:31b (CUDA error) in about half of the loads. Before a claim the main
    model and then the backup are warmed with the job context; neither loaded: no claim (no attempt used). During the
    job: both models unavailable after the load retries -> HOLD, nothing sent to the VPS, a Telegram notice."""

    def make(self, telegram=False, **kw):
        self.env = Env(**kw)
        self.s = Steps(self.env)
        self.tg = None
        if telegram:
            from c2worker.telegram import Telegram
            from c2worker.vault import Secret
            self.tg = FakeTelegram()
            self.s.runner.notifier = Telegram(Secret(TOKEN), 6522563059, base=self.tg.base, timeout=2)
            self.s.runner.queue_link = 'https://staging.example/wp-admin/admin.php?page=cyberdat-content'
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()
        if self.tg:
            self.tg.close()

    def claims(self):
        return sum(1 for x in self.env.mock.log if x[0] == 'claim')

    def test_warm_up_uses_the_contract_context(self):
        from c2worker import stepapi
        self.make()
        self.assertEqual(self.s('claim')[1]['status'], 'claimed')
        self.assertEqual(self.env.ollama.warm_ctx, [stepapi.NUM_CTX])
        common = json.loads((Path(SCHEMAS.dir) / 'common.schema.json').read_text(encoding='utf-8'))
        self.assertIn('"num_ctx": {"const": %d}' % stepapi.NUM_CTX, json.dumps(common))

    def test_main_model_not_loadable_claims_on_the_backup(self):
        self.make()
        self.env.ollama.warm_fail = {'gemma4:31b': 'unavailable'}
        st, c = self.s('claim')
        self.assertEqual((st, c['status']), (200, 'claimed'))
        self.assertEqual(self.env.ollama.warms, ['gemma4:31b', 'qwen3.8:27b'])
        self.assertEqual(self.s.runner.warm_result[2], 'qwen3.8:27b')

    def test_no_model_loadable_no_claim_attempt_kept(self):
        self.make()
        self.env.ollama.warm_fail = 'unavailable'
        st, r = self.s('claim')
        self.assertEqual((st, r['error']['code']), (503, 'MODEL_WARMUP_FAILED'))
        self.assertEqual(r['error']['detail']['tried'], ['gemma4:31b', 'qwen3.8:27b'])
        self.assertIn('попытка не потрачена', r['message'])
        self.assertEqual(self.claims(), 0)
        self.assertEqual(self.env.mock.jobs[1]['attempts'], 0)

    def test_models_lost_during_the_job_hold_nothing_sent(self):
        self.make(telegram=True, ollama=FakeOllama(fail={('gemma4:31b', 'plan'): 'unavailable',
                                                         ('qwen3.8:27b', 'plan'): 'unavailable'}))
        self.s('claim')
        g = self.s('generate', job_id=1)[1]
        self.assertEqual((g['status'], g['code']), ('failed', 'MODEL_UNAVAILABLE'))
        v = self.s('verify', job_id=1)[1]
        self.assertEqual((v['verdict'], v['code']), ('HOLD', 'MODEL_UNAVAILABLE'))   # n8n: not PASS -> fail branch
        st, f = self.s('fail', job_id=1)
        self.assertEqual((st, f['route'], f['disposition']), (200, 'system_error', 'not_sent'))
        self.assertEqual([x[0] for x in self.env.mock.log if x[0] in ('complete', 'fail')], [])
        self.assertEqual(self.s('submit', job_id=1)[1]['error']['code'], 'ALREADY_SENT_OTHER')
        n = self.s('notify', job_id=1)[1]
        self.assertEqual((n['status'], n['kind']), ('sent', 'failure'))
        text = self.tg.sent[0]['text']
        self.assertIn('Ollama не смогла загрузить модели (gemma4:31b, qwen3.8:27b)', text)
        self.assertIn('истёкшая попытка засчитывается', text)


class StopFlag(unittest.TestCase):
    """Owner request after release .8: a graceful stop of serve that works from any Windows session (serve runs in
    session 0 since the start-without-sign-in tasks): `c2worker serve-stop` writes serve.stop in the data directory;
    serve takes no new job, finishes the held one (or only the step in flight with --now) and exits."""

    def setUp(self):
        self.env = Env()
        self.s = Steps(self.env)
        self.s.runner.startup()
        self.root = self.s.runner.store.root

    def tearDown(self):
        self.s.close()
        self.env.close()

    def test_flag_refuses_claim_and_finishes_the_held_job(self):
        from c2worker.stepapi import request_stop, read_stop
        self.assertFalse(self.s.runner.ready_to_exit())                       # no flag: keeps serving
        self.assertEqual(self.s('claim')[0], 200)
        self.assertEqual(self.s('generate', job_id=1)[0], 200)
        request_stop(self.root, reason='test')
        self.assertEqual(read_stop(self.root)['mode'], 'after_job')
        st, r = self.s('claim')
        self.assertEqual((st, r['error']['code']), (503, 'WORKER_STOPPING'))
        self.assertFalse(self.s.runner.ready_to_exit())                       # the held job comes first
        self.assertEqual(self.s('verify', job_id=1)[1]['verdict'], 'PASS')    # its steps still run
        self.assertEqual(self.s('submit', job_id=1)[1]['status'], 'sent')
        self.assertTrue(self.s.runner.ready_to_exit())
        self.assertEqual(sum(1 for x in self.env.mock.log if x[0] == 'claim'), 1)

    def test_now_mode_exits_with_a_held_job(self):
        from c2worker.stepapi import request_stop
        self.assertEqual(self.s('claim')[0], 200)
        request_stop(self.root, now=True)
        self.assertTrue(self.s.runner.ready_to_exit())

    def test_server_shuts_down_and_refuses_steps_while_closing(self):
        from c2worker.stepapi import request_stop
        request_stop(self.root)
        self.s.server.watch_stop(interval=0.05)
        self.s.server.thread.join(10)
        self.assertFalse(self.s.server.thread.is_alive())                     # serve() returns in the main thread
        self.assertTrue(self.s.runner.closing)
        st, out = self.s.runner.run_step('status', {})
        self.assertEqual((st, out['error']['code']), (503, 'WORKER_STOPPING'))
        self.assertEqual(self.s.runner.inflight, 0)

    def test_step_in_flight_is_answered_before_exit(self):
        from c2worker.stepapi import request_stop
        self.s.runner.inflight = 1                                            # a step is being answered
        request_stop(self.root, now=True)
        self.assertFalse(self.s.runner.ready_to_exit())
        self.s.runner.inflight = 0
        self.assertTrue(self.s.runner.ready_to_exit())

    def test_unreadable_flag_still_stops_and_stale_check_uses_its_time(self):
        from c2worker.stepapi import STOP_FILE, clear_stop, read_stop, request_stop
        (Path(self.root) / STOP_FILE).write_text('not json', encoding='utf-8')
        self.assertEqual(read_stop(self.root), {'mode': 'after_job', 'reason': '', 'at': None})
        clear_stop(self.root)
        self.assertIsNone(read_stop(self.root))
        clear_stop(self.root)                                                 # no flag: nothing to do
        data = request_stop(self.root, now=True, reason='x' * 500, clock=lambda: 1234)
        self.assertEqual((data['mode'], len(data['reason']), read_stop(self.root)['at']), ('now', 200, 1234))
        self.assertFalse((Path(self.root) / (STOP_FILE + '.tmp')).exists())


class StopFlagCli(unittest.TestCase):
    """serve-stop writes the flag into the configured data directory; --wait returns once serve removed it."""

    def test_serve_stop_command(self):
        import tempfile
        from unittest import mock
        from c2worker import __main__ as cli
        from c2worker.stepapi import read_stop, clear_stop
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(cli, 'load_config', return_value={'data_dir': d}):
                self.assertEqual(cli.main(['serve-stop', '--config', 'x', '--reason', 'maintenance']), 0)
                self.assertEqual(read_stop(d)['mode'], 'after_job')
                threading.Timer(0.5, clear_stop, args=(d,)).start()           # serve exits and removes the flag
                self.assertEqual(cli.main(['serve-stop', '--config', 'x', '--now', '--wait', '10']), 0)
                self.assertIsNone(read_stop(d))
                self.assertEqual(cli.main(['serve-stop', '--config', 'x', '--wait', '1']), 3)   # nobody removes it
