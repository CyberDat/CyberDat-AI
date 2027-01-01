"""Loopback-only Ollama adapter. Never pulls, never uses OLLAMA_HOST, never exposes a port.

Exactly one model in video memory: other loaded models are unloaded (keep_alive 0) before a model is used.

Timeouts of one chat call: until the first bytes of the answer the whole call budget (timeout_s) applies, because a
cold model load sends nothing (pilot 3, #13 attempt 2: gemma4:31b needed more than 30 s after power-on); after the first
bytes a gap between two stream chunks may not exceed chunk_timeout (still bounded by the budget).

Load failures (17.12, #18): Ollama itself can fail to start a model (llama-server exits with a CUDA error; HTTP 500, or
no connection while Ollama restarts) before the model has seen the request. Such a failure is retried up to
LOAD_RETRIES times after LOAD_PAUSE_S, inside the same call budget, and only then reported as 'unavailable' (the caller
then moves to the backup model). A failure after the first answer bytes is never retried. on_load(model, ok, reason)
is told about every load failure and every success (serve records them for the watchdog).
"""
import http.client
import json
import threading
import time

HOST, PORT = '127.0.0.1', 11434
LOAD_RETRIES = 2            # extra tries after a load failure, then the caller falls back
LOAD_PAUSE_S = 10           # pause between two tries (the failed load itself takes about 10 s)
LOAD_MIN_LEFT_S = 30        # a retry needs this much of the call budget left after the pause


def per_second(final, what):
    """Tokens a second of one part of the work, 0 when Ollama gives no time."""
    n, ns = final.get(what + '_count'), final.get(what + '_duration')
    return n / ns * 1e9 if n and ns else 0


class CallFailed(Exception):
    """outcome: unavailable | timeout | invalid_json | cancelled"""

    def __init__(self, outcome, duration_ms=0, raw=None, meta=None, load=None):
        super().__init__(outcome)
        self.outcome = outcome
        self.duration_ms = duration_ms
        self.raw = raw
        self.meta = meta
        self.load = load            # 'http_5xx' | 'no_connection': Ollama could not start the model (retryable)


class Ollama:
    def __init__(self, keep_alive='30m', monotonic=time.monotonic, port=PORT, chunk_timeout=30.0,
                 load_retries=LOAD_RETRIES, load_pause_s=LOAD_PAUSE_S, sleep=None):
        self.keep_alive = keep_alive
        self.monotonic = monotonic
        self.port = port                    # the host is always 127.0.0.1; the port is a parameter for tests only
        self.chunk_timeout = chunk_timeout
        self.load_retries, self.load_pause_s = load_retries, load_pause_s
        self.sleep = sleep                  # tests: sleep(seconds, cancel); default waits on the cancel event
        self.on_load = None                 # on_load(model, ok, reason); errors in it are ignored

    def _told(self, model, ok, reason=None):
        if self.on_load is not None:
            try:
                self.on_load(model, ok, reason)
            except Exception:  # noqa: BLE001 - reporting never breaks a call
                pass

    def _pause(self, cancel):
        if self.sleep is not None:
            self.sleep(self.load_pause_s, cancel)
        else:
            (cancel or threading.Event()).wait(self.load_pause_s)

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
        return list(self.loaded_contexts())

    def loaded_contexts(self):
        """{name: context_length} of the models in video memory (context_length None when Ollama does not say)."""
        status, data = self._request('GET', '/api/ps')
        return {m['name']: m.get('context_length') for m in json.loads(data).get('models', [])} if status == 200 else {}

    def unload(self, model):
        self._request('POST', '/api/generate', {'model': model, 'keep_alive': 0}, timeout=60)

    def only(self, model):
        for name in self.loaded():
            if name != model:
                self.unload(name)

    def warm(self, model, timeout_s=600, num_ctx=None, cancel=None):
        """Load model into video memory ahead of a job (other models are unloaded first), kept for self.keep_alive.
        num_ctx: the context of the job calls, so that the first call does not reload the model with other options.
        A load failure is retried like a call (LOAD_RETRIES after LOAD_PAUSE_S). Returns the wall time in ms.
        CallFailed('unavailable', load=...) when Ollama still cannot load it or does not answer in timeout_s."""
        t0 = self.monotonic()
        body = {'model': model, 'keep_alive': self.keep_alive}
        if num_ctx:
            body['options'] = {'num_ctx': num_ctx}
        tries = 0
        while True:
            load = None
            try:
                self.only(model)
                status, _data = self._request('POST', '/api/generate', body, timeout=timeout_s)
                if status != 200:
                    load = 'http_5xx' if status >= 500 else 'http_%d' % status
            except (OSError, http.client.HTTPException, ValueError):
                load = 'no_connection'
            if load is None:
                self._told(model, True)
                return int((self.monotonic() - t0) * 1000)
            self._told(model, False, load)
            if not load.startswith(('http_5', 'no_conn')) or tries >= self.load_retries:
                raise CallFailed('unavailable', int((self.monotonic() - t0) * 1000), load=load)
            tries += 1
            self._pause(cancel)
            if cancel is not None and cancel.is_set():
                raise CallFailed('cancelled', int((self.monotonic() - t0) * 1000))

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        """One structured-JSON call. Returns (parsed_json, raw_text, meta). Streams so that timeout/cancel are exact.
        A load failure (no answer byte yet) is retried up to load_retries times within timeout_s; meta['load_retries']
        and the duration cover every try."""
        cancel = cancel or threading.Event()
        t0, tries = self.monotonic(), 0
        while True:
            left = timeout_s - (self.monotonic() - t0)
            try:
                parsed, raw, meta = self._chat_once(model, messages, parameters, schema, left, cancel)
            except CallFailed as e:
                total = int((self.monotonic() - t0) * 1000)
                if e.load is None:
                    if tries:
                        e.duration_ms = total
                        e.meta = dict(e.meta or {}, duration_ms=total, load_retries=tries)
                    raise
                self._told(model, False, e.load)
                left = timeout_s - (self.monotonic() - t0)
                if tries >= self.load_retries or left < self.load_pause_s + LOAD_MIN_LEFT_S or cancel.is_set():
                    e.duration_ms = total
                    e.meta = dict(e.meta or {}, duration_ms=total, load_retries=tries, load=e.load)
                    raise
                tries += 1
                self._pause(cancel)
                if cancel.is_set():
                    raise CallFailed('cancelled', int((self.monotonic() - t0) * 1000))
                continue
            self._told(model, True)
            if tries:
                meta = dict(meta, duration_ms=int((self.monotonic() - t0) * 1000), load_retries=tries)
            return parsed, raw, meta

    def say(self, model, messages, options, schema=None, timeout_s=90, cancel=None, logprobs=0):
        """One question, one try: (the answer as text, meta). meta['first'] = {word: log probability} of the first word
        when logprobs is given. Whether and when to ask again is up to the caller (writer.py)."""
        body = {'model': model, 'messages': messages, 'stream': True, 'think': False, 'keep_alive': self.keep_alive, 'options': options}
        body.update(({'format': schema} if schema else {}), **({'logprobs': True, 'top_logprobs': logprobs} if logprobs else {}))
        raw, meta = self._stream(body, timeout_s, cancel or threading.Event())
        self._told(model, True)
        return raw, meta

    def _chat_once(self, model, messages, parameters, schema, timeout_s, cancel):
        body = {'model': model, 'messages': messages, 'stream': True, 'format': schema, 'think': False,
                'keep_alive': self.keep_alive,
                'options': {'num_ctx': parameters['num_ctx'], 'temperature': parameters['temperature'],
                            'num_predict': parameters['max_output_tokens']}}
        raw, meta = self._stream(body, timeout_s, cancel)
        try:
            parsed = json.loads(raw)
        except ValueError:
            raise CallFailed('invalid_json', meta['duration_ms'], raw, meta)
        if meta['done_reason'] == 'length':
            raise CallFailed('invalid_json', meta['duration_ms'], raw, meta)
        return parsed, raw, meta

    def _stream(self, body, timeout_s, cancel):
        """(text, meta) of one streamed answer. CallFailed for everything that is not a whole answer: no connection, an
        HTTP error, silence, a line that is no JSON, an end without the last line."""
        t0 = self.monotonic()
        deadline = t0 + timeout_s
        conn = http.client.HTTPConnection(HOST, self.port, timeout=max(timeout_s, 0.1))   # first answer: whole budget
        content, final, first = [], None, None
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
                if late():
                    raise CallFailed('timeout', elapsed())
                raise CallFailed('unavailable', elapsed(), load='no_connection')
            if resp.status != 200:
                resp.read(65536)
                raise CallFailed('unavailable', elapsed(), load='http_5xx' if resp.status >= 500 else None)
            buf = b''
            while True:
                if cancel.is_set():
                    raise CallFailed('cancelled', elapsed())
                remaining = deadline - self.monotonic()
                if remaining <= 0:
                    raise CallFailed('timeout', elapsed())
                try:
                    sock.settimeout(min(self.chunk_timeout, remaining) if got_data else remaining)
                except (OSError, AttributeError):        # handed over to the answer ("Connection: close"): the budget of the call holds
                    pass
                try:
                    chunk = resp.read1(65536) if hasattr(resp, 'read1') else resp.read(65536)
                except (TimeoutError, OSError, http.client.HTTPException):      # HTTPException: the answer broke off in the middle
                    raise CallFailed('timeout' if late() else 'unavailable', elapsed())
                if not chunk:
                    break
                got_data = True
                buf += chunk
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    if not line.strip():
                        continue
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        msg = None
                    if not isinstance(msg, dict) or 'error' in msg:
                        raise CallFailed('unavailable', elapsed())
                    said = msg.get('message')
                    content.append(str((said.get('content') if isinstance(said, dict) else '') or ''))
                    if first is None and isinstance(msg.get('logprobs'), list) and msg['logprobs'] and isinstance(msg['logprobs'][0], dict):
                        first = {x['token']: x['logprob'] for x in msg['logprobs'][0].get('top_logprobs') or [] if isinstance(x, dict) and 'token' in x}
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
        meta = {'duration_ms': duration, 'done_reason': final.get('done_reason'), 'first': first,
                'input_tokens': final.get('prompt_eval_count'), 'output_tokens': final.get('eval_count'),
                'load_ms': int((final.get('load_duration') or 0) / 1e6), 'total_ms_ollama': int((final.get('total_duration') or 0) / 1e6),
                'read_tps': per_second(final, 'prompt_eval'), 'told_tps': per_second(final, 'eval')}
        return raw, meta
