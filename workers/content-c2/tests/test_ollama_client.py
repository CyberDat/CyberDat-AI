"""The real Ollama adapter against a stand-in server on 127.0.0.1 (pilot 3, #13 attempt 2, 2026-12-12: after power-on
gemma4:31b took more than 30 s to load, the adapter closed the socket at 30 s and the job failed MODEL_UNAVAILABLE).
Until the first bytes the whole call budget applies; afterwards a stall between chunks may not exceed chunk_timeout."""
import http.server
import json
import threading
import time
import unittest

import helpers  # noqa: F401  (sys.path, as in the other tests)
from c2worker.ollama import CallFailed, Ollama

SCHEMA = {'type': 'object', 'properties': {'a': {'type': 'string'}}, 'required': ['a']}
PARAMS = {'num_ctx': 16384, 'temperature': 0.2, 'max_output_tokens': 64}


class FakeServer:
    """load_s: silence before the response (cold model load); stall_s: silence between the first and second chunk."""

    def __init__(self, load_s=0.0, stall_s=0.0, loaded=('qwen3.8:27b',)):
        self.load_s, self.stall_s, self.models = load_s, stall_s, list(loaded)
        self.requests = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *a):
                pass

            def _json(self, obj):
                data = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._json({'models': [{'name': m} for m in fake.models]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                fake.requests.append((self.path, body))
                if self.path == '/api/generate':
                    if body.get('keep_alive') == 0:
                        fake.models = [m for m in fake.models if m != body['model']]
                    else:
                        time.sleep(fake.load_s)
                        fake.models.append(body['model'])
                    return self._json({'model': body['model'], 'done': True})
                time.sleep(fake.load_s)
                self.send_response(200)
                self.send_header('Content-Type', 'application/x-ndjson')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                lines = [{'message': {'content': '{"a": '}, 'done': False},
                         {'message': {'content': '"ok"}'}, 'done': True, 'done_reason': 'stop', 'prompt_eval_count': 10, 'eval_count': 3}]
                for i, line in enumerate(lines):
                    if i == 1:
                        time.sleep(fake.stall_s)
                    data = (json.dumps(line) + '\n').encode()
                    try:
                        self.wfile.write(b'%x\r\n%s\r\n' % (len(data), data))
                        self.wfile.flush()
                    except OSError:
                        return
                try:
                    self.wfile.write(b'0\r\n\r\n')
                except OSError:
                    pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda *a: None          # the client closing mid-answer is the tested case
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Chat(unittest.TestCase):
    def call(self, srv, budget, chunk_timeout):
        o = Ollama(port=srv.port, chunk_timeout=chunk_timeout)
        try:
            return o.chat('gemma4:31b', [{'role': 'user', 'content': 'x'}], PARAMS, SCHEMA, budget)
        finally:
            srv.close()

    def test_cold_load_longer_than_chunk_timeout_is_waited_for(self):
        t0 = time.monotonic()
        value, raw, meta = self.call(FakeServer(load_s=1.5), budget=6, chunk_timeout=0.5)
        self.assertEqual(value, {'a': 'ok'})
        self.assertGreaterEqual(time.monotonic() - t0, 1.5)
        self.assertEqual(meta['output_tokens'], 3)

    def test_load_beyond_the_budget_is_a_timeout(self):
        with self.assertRaises(CallFailed) as e:
            self.call(FakeServer(load_s=3.0), budget=1.2, chunk_timeout=5)
        self.assertEqual(e.exception.outcome, 'timeout')
        self.assertLess(e.exception.duration_ms, 2500)

    def test_stall_between_chunks_uses_chunk_timeout(self):
        with self.assertRaises(CallFailed) as e:
            self.call(FakeServer(stall_s=2.0), budget=10, chunk_timeout=0.5)
        self.assertEqual(e.exception.outcome, 'unavailable')
        self.assertLess(e.exception.duration_ms, 1800)


class Warm(unittest.TestCase):
    def test_warm_unloads_the_fallback_and_keeps_the_main_model(self):
        srv = FakeServer(load_s=0.3, loaded=('qwen3.8:27b',))
        try:
            o = Ollama(keep_alive='30m', port=srv.port)
            ms = o.warm('gemma4:31b')
            self.assertGreaterEqual(ms, 300)
            self.assertEqual(o.loaded(), ['gemma4:31b'])
            self.assertEqual(srv.requests, [('/api/generate', {'model': 'qwen3.8:27b', 'keep_alive': 0}),
                                            ('/api/generate', {'model': 'gemma4:31b', 'keep_alive': '30m'})])
        finally:
            srv.close()

    def test_warm_without_ollama_is_unavailable(self):
        srv = FakeServer()
        port = srv.port
        srv.close()
        with self.assertRaises(CallFailed) as e:
            Ollama(port=port).warm('gemma4:31b', timeout_s=2)
        self.assertEqual(e.exception.outcome, 'unavailable')


if __name__ == '__main__':
    unittest.main()
