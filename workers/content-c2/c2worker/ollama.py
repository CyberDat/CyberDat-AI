"""Loopback-only Ollama adapter. Never pulls, never uses OLLAMA_HOST, never exposes a port.

Exactly one model in video memory: other loaded models are unloaded (keep_alive 0) before a model is used.

Timeouts of one chat call: until the first bytes of the answer the whole call budget (timeout_s) applies, because a
cold model load sends nothing (pilot 3, #13 attempt 2: gemma4:31b needed more than 30 s after power-on); after the first
bytes a gap between two stream chunks may not exceed chunk_timeout (still bounded by the budget).
"""
import http.client
import json
import threading
import time

HOST, PORT = '127.0.0.1', 11434


class CallFailed(Exception):
    """outcome: unavailable | timeout | invalid_json | cancelled"""

    def __init__(self, outcome, duration_ms=0, raw=None, meta=None):
        super().__init__(outcome)
        self.outcome = outcome
        self.duration_ms = duration_ms
        self.raw = raw
        self.meta = meta


class Ollama:
    def __init__(self, keep_alive='30m', monotonic=time.monotonic, port=PORT, chunk_timeout=30.0):
        self.keep_alive = keep_alive
        self.monotonic = monotonic
        self.port = port                    # the host is always 127.0.0.1; the port is a parameter for tests only
        self.chunk_timeout = chunk_timeout

    def _request(self, method, path, body=None, timeout=10):
        conn = http.client.HTTPConnection(HOST, self.port, timeout=timeout)
        try:
            conn.request(method, path, body=None if body is None else json.dumps(body).encode('utf-8'),
                         headers={'Content-Type': 'application/json'})
            resp = conn.getresponse()
            data = resp.read(4 * 1024 * 1024)
            return resp.status, data
        finally:
            conn.close()

    def version(self):
        status, data = self._request('GET', '/api/version')
        if status != 200:
            raise CallFailed('unavailable')
        return json.loads(data)['version']

    def digests(self):
        """{model name: 'sha256:<64 hex>'} of installed models (manifest digests, as in `ollama list`)."""
        status, data = self._request('GET', '/api/tags')
        if status != 200:
            raise CallFailed('unavailable')
        out = {}
        for m in json.loads(data).get('models', []):
            d = m.get('digest', '')
            out[m['name']] = d if d.startswith('sha256:') else 'sha256:' + d
        return out

    def loaded(self):
        status, data = self._request('GET', '/api/ps')
        return [m['name'] for m in json.loads(data).get('models', [])] if status == 200 else []

    def unload(self, model):
        self._request('POST', '/api/generate', {'model': model, 'keep_alive': 0}, timeout=60)

    def only(self, model):
        for name in self.loaded():
            if name != model:
                self.unload(name)

    def warm(self, model, timeout_s=600):
        """Load model into video memory ahead of a job (other models are unloaded first), kept for self.keep_alive.
        Returns the wall time in ms. CallFailed('unavailable') when Ollama refuses or does not answer in timeout_s."""
        t0 = self.monotonic()
        try:
            self.only(model)
            status, data = self._request('POST', '/api/generate', {'model': model, 'keep_alive': self.keep_alive},
                                         timeout=timeout_s)
        except (OSError, http.client.HTTPException, ValueError):
            raise CallFailed('unavailable', int((self.monotonic() - t0) * 1000))
        if status != 200:
            raise CallFailed('unavailable', int((self.monotonic() - t0) * 1000))
        return int((self.monotonic() - t0) * 1000)

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        """One structured-JSON call. Returns (parsed_json, raw_text, meta). Streams so that timeout/cancel are exact."""
        cancel = cancel or threading.Event()
        body = {'model': model, 'messages': messages, 'stream': True, 'format': schema, 'think': False,
                'keep_alive': self.keep_alive,
                'options': {'num_ctx': parameters['num_ctx'], 'temperature': parameters['temperature'],
                            'num_predict': parameters['max_output_tokens']}}
        t0 = self.monotonic()
        deadline = t0 + timeout_s
        conn = http.client.HTTPConnection(HOST, self.port, timeout=max(timeout_s, 0.1))   # first answer: whole budget
        content, final = [], None
        got_data = False

        def elapsed():
            return int((self.monotonic() - t0) * 1000)

        def late():
            return self.monotonic() > deadline - 1
        try:
            try:
                conn.request('POST', '/api/chat', body=json.dumps(body).encode('utf-8'), headers={'Content-Type': 'application/json'})
                sock = conn.sock
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException):
                raise CallFailed('timeout' if late() else 'unavailable', elapsed())
            if resp.status != 200:
                resp.read(65536)
                raise CallFailed('unavailable', elapsed())
            buf = b''
            while True:
                if cancel.is_set():
                    raise CallFailed('cancelled', elapsed())
                remaining = deadline - self.monotonic()
                if remaining <= 0:
                    raise CallFailed('timeout', elapsed())
                if sock is not None:
                    sock.settimeout(min(self.chunk_timeout, remaining) if got_data else remaining)
                try:
                    chunk = resp.read1(65536) if hasattr(resp, 'read1') else resp.read(65536)
                except (TimeoutError, OSError):
                    raise CallFailed('timeout' if late() else 'unavailable', elapsed())
                if not chunk:
                    break
                got_data = True
                buf += chunk
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    if not line.strip():
                        continue
                    msg = json.loads(line)
                    if 'error' in msg:
                        raise CallFailed('unavailable', elapsed())
                    content.append((msg.get('message') or {}).get('content') or '')
                    if msg.get('done'):
                        final = msg
            if self.monotonic() > deadline:
                raise CallFailed('timeout', elapsed())
        finally:
            conn.close()
        duration = elapsed()
        raw = ''.join(content)
        if final is None:
            raise CallFailed('unavailable', duration)
        meta = {'duration_ms': duration, 'done_reason': final.get('done_reason'),
                'input_tokens': final.get('prompt_eval_count'), 'output_tokens': final.get('eval_count'),
                'load_ms': int(final.get('load_duration', 0) / 1e6), 'total_ms_ollama': int(final.get('total_duration', 0) / 1e6)}
        try:
            parsed = json.loads(raw)
        except ValueError:
            raise CallFailed('invalid_json', duration, raw, meta)
        if final.get('done_reason') == 'length':
            raise CallFailed('invalid_json', duration, raw, meta)
        return parsed, raw, meta
