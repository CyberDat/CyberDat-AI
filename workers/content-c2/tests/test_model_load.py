"""Model load failures (17.12, #18): Ollama 0.40.22/0.40.23 failed to start gemma4:31b in about half of the loads
(llama-server exits with "CUDA error: shared object initialization failed", Ollama answers HTTP 500). The adapter
retries such a load failure (LOAD_RETRIES after LOAD_PAUSE_S) before it reports 'unavailable'; a failure after the
first answer bytes is never retried. serve records every load failure for the watchdog, which raises
model_load_failing (emergency) and later says when loads work again."""
import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sys.path, as in the other tests)
from c2worker import watchdog
from c2worker.ollama import CallFailed, Ollama

SCHEMA = {'type': 'object', 'properties': {'a': {'type': 'string'}}, 'required': ['a']}
PARAMS = {'num_ctx': 16384, 'temperature': 0.2, 'max_output_tokens': 64}
LOAD_ERROR = {'error': 'llama-server process has terminated: exit status 0xc0000409'}


class LoadServer:
    """The first `fail_loads` model starts (chat or warm-up) answer HTTP 500; mid_error: the stream breaks after the
    first chunk with an error line."""

    def __init__(self, fail_loads=0, mid_error=False):
        self.fail_loads, self.mid_error = fail_loads, mid_error
        self.requests = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *a):
                pass

            def _json(self, obj, status=200):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._json({'models': []})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                fake.requests.append((self.path, body))
                if self.path == '/api/generate' and body.get('keep_alive') == 0:
                    return self._json({'done': True})
                if fake.fail_loads > 0:
                    fake.fail_loads -= 1
                    return self._json(LOAD_ERROR, 500)
                if self.path == '/api/generate':
                    return self._json({'model': body['model'], 'done': True})
                self.send_response(200)
                self.send_header('Content-Type', 'application/x-ndjson')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                second = ({'error': 'runner stopped'} if fake.mid_error else
                          {'message': {'content': '"ok"}'}, 'done': True, 'done_reason': 'stop',
                           'prompt_eval_count': 10, 'eval_count': 3})
                for line in ({'message': {'content': '{"a": '}, 'done': False}, second):
                    data = (json.dumps(line) + '\n').encode()
                    self.wfile.write(b'%x\r\n%s\r\n' % (len(data), data))
                    self.wfile.flush()
                self.wfile.write(b'0\r\n\r\n')

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda *a: None          # the client closing mid-answer is a tested case
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def chats(self):
        return [b for p, b in self.requests if p == '/api/chat']

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Adapter(unittest.TestCase):
    def setUp(self):
        self.pauses, self.told = [], []

    def client(self, server, **kw):
        o = Ollama(port=server.port, sleep=lambda s, cancel: self.pauses.append(s), **kw)
        o.on_load = lambda model, ok, why: self.told.append((model, ok, why))
        return o

    def test_two_load_failures_then_the_call_succeeds(self):
        srv = LoadServer(fail_loads=2)
        try:
            value, _raw, meta = self.client(srv).chat('gemma4:31b', [{'role': 'user', 'content': 'x'}], PARAMS, SCHEMA, 120)
        finally:
            srv.close()
        self.assertEqual(value, {'a': 'ok'})
        self.assertEqual(len(srv.chats()), 3)
        self.assertEqual((meta['load_retries'], self.pauses), (2, [10, 10]))
        self.assertEqual(self.told, [('gemma4:31b', False, 'http_5xx')] * 2 + [('gemma4:31b', True, None)])

    def test_three_load_failures_report_unavailable(self):
        srv = LoadServer(fail_loads=5)
        try:
            with self.assertRaises(CallFailed) as cm:
                self.client(srv).chat('gemma4:31b', [{'role': 'user', 'content': 'x'}], PARAMS, SCHEMA, 120)
        finally:
            srv.close()
        e = cm.exception
        self.assertEqual((e.outcome, e.load, e.meta['load_retries']), ('unavailable', 'http_5xx', 2))
        self.assertEqual(len(srv.chats()), 3)

    def test_no_retry_without_budget(self):
        srv = LoadServer(fail_loads=5)
        try:
            with self.assertRaises(CallFailed):
                self.client(srv).chat('gemma4:31b', [{'role': 'user', 'content': 'x'}], PARAMS, SCHEMA, 20)
        finally:
            srv.close()
        self.assertEqual((len(srv.chats()), self.pauses), (1, []))      # 20 s < pause + 30 s left

    def test_failure_after_the_first_bytes_is_not_retried(self):
        srv = LoadServer(mid_error=True)
        try:
            with self.assertRaises(CallFailed) as cm:
                self.client(srv).chat('gemma4:31b', [{'role': 'user', 'content': 'x'}], PARAMS, SCHEMA, 120)
        finally:
            srv.close()
        self.assertEqual((cm.exception.outcome, cm.exception.load), ('unavailable', None))
        self.assertEqual((len(srv.chats()), self.told), (1, []))

    def test_warm_up_sends_the_context_and_retries(self):
        srv = LoadServer(fail_loads=1)
        try:
            self.client(srv).warm('gemma4:31b', num_ctx=16384)
        finally:
            srv.close()
        loads = [b for p, b in srv.requests if p == '/api/generate' and b.get('keep_alive') != 0]
        self.assertEqual([b['options'] for b in loads], [{'num_ctx': 16384}] * 2)
        self.assertEqual([t[1] for t in self.told], [False, True])

    def test_warm_up_gives_up_after_the_retries(self):
        srv = LoadServer(fail_loads=9)
        try:
            with self.assertRaises(CallFailed) as cm:
                self.client(srv).warm('gemma4:31b', num_ctx=16384)
        finally:
            srv.close()
        self.assertEqual(cm.exception.load, 'http_5xx')
        self.assertEqual(len([1 for p, b in srv.requests if p == '/api/generate' and b.get('keep_alive') != 0]), 3)


class Probes:
    step_port = 8765

    def docker_ok(self):
        return True

    def n8n_ok(self):
        return True

    def n8n_workflow(self):
        return (False, True)

    def ollama_ok(self):
        return True

    def comfy_missing(self):
        return None

    def serve_ok(self):
        return True


class WatchdogAlarm(unittest.TestCase):
    NOW = 1_800_000_000      # 2027-01-15, a weekday; 09:20 local in the tests' time zone does not matter (localtime fixed)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        watchdog._atomic_json(self.root / watchdog.SCHEDULE_FILE, {'state': 'off', 'at': self.NOW - 100})
        self.sent = []

    def tearDown(self):
        self.tmp.cleanup()

    def run_pass(self, now):
        lt = lambda ts: __import__('time').gmtime(ts + 12 * 3600)     # noon: never quiet hours
        return watchdog.run(self.root, Probes(), self.sent.append, now=now, illustrations_on=False,
                            log=lambda *_: None, localtime=lt)

    def test_repeated_load_failures_raise_an_alarm_then_recover(self):
        for i in range(3):
            watchdog.record_model_load(self.root, 'gemma4:31b', False, 'http_5xx', now=self.NOW + i * 20)
        r = self.run_pass(self.NOW + 100)
        self.assertIn('model_load_failing', r['sent'])
        self.assertIn('Ollama не может загрузить модель: 3 сбоев загрузки за 2 ч (gemma4:31b', self.sent[-1])
        watchdog.record_model_load(self.root, 'gemma4:31b', True, now=self.NOW + 200)
        r = self.run_pass(self.NOW + 300)
        self.assertIn('model_load_failing', r['recovered'])
        self.assertIn('восстановлено: модели снова загружаются (gemma4:31b', self.sent[-1])

    def test_one_failed_call_with_a_later_success_is_no_alarm(self):
        watchdog.record_model_load(self.root, 'gemma4:31b', False, 'http_5xx', now=self.NOW)
        watchdog.record_model_load(self.root, 'gemma4:31b', False, 'http_5xx', now=self.NOW + 20)
        watchdog.record_model_load(self.root, 'gemma4:31b', True, now=self.NOW + 40)
        self.assertNotIn('model_load_failing', self.run_pass(self.NOW + 100)['found'])

    def test_old_failures_age_out(self):
        for i in range(4):
            watchdog.record_model_load(self.root, 'qwen3.8:27b', False, 'no_connection', now=self.NOW + i)
        self.assertNotIn('model_load_failing', self.run_pass(self.NOW + watchdog.MODEL_FAIL_WINDOW_S + 10)['found'])

    def test_watch_file_holds_no_text(self):
        watchdog.record_model_load(self.root, 'gemma4:31b', False, 'http_5xx', now=self.NOW)
        w = json.loads((self.root / watchdog.WATCH_FILE).read_text(encoding='utf-8'))
        self.assertEqual(w['model_load_failures'], [{'at': self.NOW, 'model': 'gemma4:31b', 'why': 'http_5xx'}])

    def test_alarm_is_an_emergency(self):
        self.assertIn('model_load_failing', watchdog.EMERGENCY)


if __name__ == '__main__':
    unittest.main()
