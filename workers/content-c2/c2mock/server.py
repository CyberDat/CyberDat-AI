"""Local mock of the five v2 VPS routes (protocol 2.2 / document 3) for full-cycle tests. Binds 127.0.0.1 only; synthetic data only.

Implements the PROTOCOL-v2 behaviour the worker depends on: Basic + worker token auth, revoke/expiry/KEY_EXPIRING,
426 negotiation, strict JSON + request schemas, 20/min rate with 429 + Retry-After, one active lease per worker,
180/45/900 s lease, attempt fences and max 3 attempts with 120/240 s backoff, expiry recovery at claim, claim_id /
submission_id / failure_id / heartbeat request_id idempotency, pause/drain control and an independent result check.
It is a test double, not the VPS implementation (that is Codex's feat/content-agent-c2-vps).
"""
import base64
import datetime
import hashlib
import hmac
import http.server
import secrets as pysecrets
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from c2worker import validate  # noqa: E402
from c2worker.jsonutil import JSONRejected, dumps_wire, loads_strict, sha256_jcs  # noqa: E402

PREFIX = '/wp-json/cyberdat-content/v2/'
MESSAGES = {400: None, 'INVALID_JSON': 'Invalid JSON.', 'INVALID_SCHEMA': 'Request does not match schema.',
            'AUTH_REQUIRED': 'Authentication required.', 'WORKER_FORBIDDEN': 'Worker access denied.',
            'KEY_EXPIRED': 'Worker access denied.', 'KEY_REVOKED': 'Worker access denied.', 'KEY_EXPIRING': 'Worker access denied.',
            'METHOD_NOT_ALLOWED': 'POST required.', 'STALE_LEASE': 'Job identity or state conflict.',
            'INPUT_CHANGED': 'Job identity or state conflict.', 'IDEMPOTENCY_CONFLICT': 'Job identity or state conflict.',
            'ACTIVE_JOB_EXISTS': 'Job identity or state conflict.', 'REQUEST_TOO_LARGE': 'Payload exceeds limit.',
            'UNSUPPORTED_MEDIA_TYPE': 'UTF-8 JSON required.', 'UNSUPPORTED_PROTOCOL': 'Unsupported protocol revision.',
            'RATE_LIMITED': 'Request rate limit reached.', 'CAPACITY_UNAVAILABLE': 'Service temporarily unavailable.',
            'INTERNAL_ERROR': 'Internal operation failed.'}
STATUS = {'INVALID_JSON': 400, 'INVALID_SCHEMA': 400, 'AUTH_REQUIRED': 401, 'WORKER_FORBIDDEN': 403, 'KEY_EXPIRED': 403,
          'KEY_REVOKED': 403, 'KEY_EXPIRING': 403, 'METHOD_NOT_ALLOWED': 405, 'STALE_LEASE': 409, 'INPUT_CHANGED': 409,
          'IDEMPOTENCY_CONFLICT': 409, 'ACTIVE_JOB_EXISTS': 409, 'REQUEST_TOO_LARGE': 413, 'UNSUPPORTED_MEDIA_TYPE': 415,
          'UNSUPPORTED_PROTOCOL': 426, 'RATE_LIMITED': 429, 'CAPACITY_UNAVAILABLE': 503, 'INTERNAL_ERROR': 500}
CONTENT_CODES = {'FACT_NOT_IN_EVIDENCE', 'FACT_AMBIGUOUS', 'UNSUPPORTED_FACT_FORMAT', 'UNBOUND_FACT', 'UNKNOWN_NAME',
                 'ILLUSTRATION_DISABLED', 'MODEL_NOT_ALLOWED', 'INVALID_PROVENANCE', 'ACTIVE_CONTENT', 'CREDENTIAL_LIKE_TEXT',
                 'EVIDENCE_INSUFFICIENT'}
RETRYABLE_FAIL = {'MODEL_UNAVAILABLE', 'MODEL_TIMEOUT', 'INVALID_MODEL_JSON'}


def utc(ts):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class Refuse(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class MockVPS:
    def __init__(self, schemas, scanner, worker_id, key_id, token, basic_user, basic_secret, contexts, clock=time.time):
        self.schemas = schemas
        self.scanner = scanner
        self.contexts = contexts
        self.error_codes = set(schemas.docs['error.schema.json']['properties']['error']['properties']['code']['enum'])
        self.status_override = {}  # tests: a VPS that answers status with another revision tuple
        self.worker_id, self.key_id = worker_id, key_id
        self._token_hash = hashlib.sha256(token.encode()).hexdigest()
        self._token = token
        self._basic = 'Basic ' + base64.b64encode((basic_user + ':' + basic_secret).encode()).decode()
        self.base_clock = clock
        self.offset = 0
        self.control = {'mode': 'running', 'poll_after_seconds': 30, 'stop_after_current': False}
        self.key_expires = self.now() + 90 * 86400
        self.revoked = False
        self.inject = []           # list of (route or '*', status) to answer before normal processing
        self.drop_ack = {}         # {route: n}: the next n successful acks are committed but never delivered
        self.jobs = {}
        self.claims = {}
        self.hb_receipts = {}
        self.log = []
        self.rate = []
        self.lock = threading.RLock()
        self.server = None

    def now(self):
        return self.base_clock() + self.offset

    # ---------------------------------------------------------------- jobs
    def add_job(self, job_input):
        jid = job_input['job_id']
        self.jobs[jid] = {'input': job_input, 'input_sha256': sha256_jcs(job_input), 'state': 'queued', 'attempts': 0,
                          'next_attempt_at': 0, 'disposition': None, 'lease': None, 'versions': [], 'submissions': {},
                          'failures': {}, 'fails': []}
        return jid

    def _recover(self):
        now = self.now()
        for j in self.jobs.values():
            ls = j['lease']
            if j['state'] == 'processing' and ls and now >= ls['expires']:
                j['attempts'] = ls['attempt']
                j['lease'] = None
                j['state'] = 'queued'
                if j['attempts'] >= 3:
                    j['disposition'], j['next_attempt_at'] = 'needs_human_review', None
                else:
                    j['disposition'], j['next_attempt_at'] = None, now + min(3600, 60 * 2 ** j['attempts'])
                self.log.append(('recovered', j['input']['job_id'], j['attempts']))

    def _active(self):
        for j in self.jobs.values():
            if j['lease'] and j['state'] == 'processing' and self.now() < j['lease']['expires']:
                return j
        return None

    def _identity_job(self, ident, need_live=True):
        j = self.jobs.get(ident['job_id'])
        if not j or not j['lease']:
            raise Refuse('STALE_LEASE')
        ls = j['lease']
        if not (ident['lease_id'] == ls['lease_id'] and hmac.compare_digest(ident['lease_token'], ls['token']) and ident['attempt'] == ls['attempt']):
            raise Refuse('STALE_LEASE')
        if ident['input_sha256'] != j['input_sha256']:
            raise Refuse('INPUT_CHANGED')
        if need_live and self.now() >= ls['expires']:
            raise Refuse('STALE_LEASE')
        return j

    # ---------------------------------------------------------------- routes
    def route_status(self, body):
        a = self._active()
        return {'schema': 'cyberdat-content-status-response/2.2', 'protocol': '2.2', 'request_id': body['request_id'],
                'server_time': utc(self.now()), 'supported_protocols': ['2.2'], 'facts_policy': 'c2-facts/6',
                'control': dict(self.control), 'worker_last_seen': utc(self.now()), 'key_expires_at': utc(self.key_expires),
                'current_lease': None if a is None else {'job_id': a['input']['job_id'], 'lease_id': a['lease']['lease_id'], 'expires_at': utc(a['lease']['expires'])},
                'context_revision': 'c2-context/1', 'document_revision': '3', 'caps_revision': 'c2-caps/2'} | self.status_override

    def route_claim(self, body):
        h = sha256_jcs({k: v for k, v in body.items() if k != 'request_id'})
        cached = self.claims.get(body['claim_id'])
        if cached:
            if cached['hash'] != h:
                raise Refuse('IDEMPOTENCY_CONFLICT')
            j = cached.get('job')
            if j is not None and (j['lease'] is None or j['lease']['lease_id'] != cached['lease_id'] or self.now() >= j['lease']['expires']):
                raise Refuse('STALE_LEASE')
            return dict(cached['response'], request_id=body['request_id'])
        if self.key_expires - self.now() <= 900:
            raise Refuse('KEY_EXPIRING')
        if sorted(body['capabilities']['models']) != ['gemma4:31b', 'qwen3.8:27b']:
            raise Refuse('MODEL_NOT_ALLOWED')
        self._recover()
        if self._active():
            raise Refuse('ACTIVE_JOB_EXISTS')
        resp = {'schema': 'cyberdat-content-claim-response/2.2', 'protocol': '2.2', 'request_id': body['request_id'],
                'control': dict(self.control), 'job': None}
        chosen = None
        if self.control['mode'] == 'running':
            for jid in sorted(self.jobs):
                j = self.jobs[jid]
                if j['state'] == 'queued' and j['disposition'] is None and j['attempts'] < 3 and (j['next_attempt_at'] or 0) <= self.now():
                    chosen = j
                    break
        if chosen:
            now = self.now()
            lease = {'lease_id': str(__import__('uuid').uuid4()), 'token': pysecrets.token_hex(32), 'attempt': chosen['attempts'] + 1,
                     'issued': now, 'expires': now + 180, 'deadline': now + 900}
            chosen['lease'], chosen['state'] = lease, 'processing'
            resp['job'] = {'schema': 'cyberdat-content-job/2.2', 'protocol': '2.2', 'input': chosen['input'],
                           'input_sha256': chosen['input_sha256'],
                           'lease': {'lease_id': lease['lease_id'], 'lease_token': lease['token'], 'attempt': lease['attempt'],
                                     'issued_at': utc(now), 'expires_at': utc(lease['expires']),
                                     'attempt_deadline': utc(lease['deadline']), 'heartbeat_seconds': 45}}
        self.claims[body['claim_id']] = {'hash': h, 'response': resp, 'job': chosen, 'lease_id': chosen['lease']['lease_id'] if chosen else None}
        return resp

    def route_heartbeat(self, body):
        if body['request_id'] in self.hb_receipts:
            return self.hb_receipts[body['request_id']]
        j = self._identity_job(body['identity'])
        ls = j['lease']
        ls['expires'] = min(self.now() + 180, ls['deadline'])
        resp = {'schema': 'cyberdat-content-heartbeat-response/2.2', 'protocol': '2.2', 'request_id': body['request_id'],
                'lease_id': ls['lease_id'], 'expires_at': utc(ls['expires']), 'attempt_deadline': utc(ls['deadline']),
                'control': dict(self.control)}
        self.hb_receipts[body['request_id']] = resp
        return resp

    def route_complete(self, body):
        ident, sub = body['identity'], body['submission_id']
        rhash = sha256_jcs(body['result'])
        j = self.jobs.get(ident['job_id'])
        if j and sub in j['submissions']:
            prev = j['submissions'][sub]
            if prev['result_sha256'] != rhash or prev['identity'] != ident:
                raise Refuse('IDEMPOTENCY_CONFLICT')
            return dict(prev['ack'], request_id=body['request_id'], idempotent=True)
        j = self._identity_job(ident)
        job = {'input': j['input'], 'input_sha256': j['input_sha256']}
        try:
            validate.validate_result(body['result'], job, self.schemas, self.scanner, self.contexts, [self._token, j['lease']['token']])
        except validate.Invalid as e:
            code = validate.wire_code(e.code)
            raise Refuse(code if code in self.error_codes or code in STATUS else 'INVALID_SCHEMA')
        received = self.now()
        if abs(validate.parse_utc(body['result']['provenance']['completed_at']).timestamp() - received) > 300:
            raise Refuse('INVALID_PROVENANCE')
        if len(j['versions']) >= 10:
            raise Refuse('CAPACITY_UNAVAILABLE')
        j['versions'].append({'result_sha256': rhash, 'document': body['result']['document'], 'provenance': body['result']['provenance'],
                            'result': body['result']})
        j['state'], j['lease'], j['attempts'] = 'draft_ready', None, ident['attempt']
        ack = {'schema': 'cyberdat-content-complete-response/2.2', 'protocol': '2.2', 'request_id': body['request_id'],
               'job_id': ident['job_id'], 'submission_id': sub, 'version': len(j['versions']), 'result_sha256': rhash,
               'state': 'draft_ready', 'idempotent': False,
               'server_checks': {'policy': 'c2-facts/6', 'schema_valid': True, 'input_hash_match': True, 'facts_valid': True,
                                 'no_active_content': True, 'credentials_absent': True, 'violations': []}}
        j['submissions'][sub] = {'result_sha256': rhash, 'identity': ident, 'ack': ack}
        return ack

    def route_fail(self, body):
        ident, fid = body['identity'], body['failure_id']
        fhash = sha256_jcs({'identity': ident, 'failure': body['failure']})
        j = self.jobs.get(ident['job_id'])
        if j and fid in j['failures']:
            prev = j['failures'][fid]
            if prev['hash'] != fhash:
                raise Refuse('IDEMPOTENCY_CONFLICT')
            return dict(prev['ack'], request_id=body['request_id'], idempotent=True)
        j = self._identity_job(ident)
        n = ident['attempt']
        j['attempts'], j['lease'], j['state'] = n, None, 'queued'
        j['fails'].append(body['failure']['code'])
        if body['failure']['code'] in RETRYABLE_FAIL and n < 3:
            j['disposition'], j['next_attempt_at'] = None, self.now() + min(3600, 60 * 2 ** n)
            disp, nxt = 'retry_scheduled', utc(j['next_attempt_at'])
        else:
            j['disposition'], j['next_attempt_at'] = 'needs_human_review', None
            disp, nxt = 'needs_human_review', None
        ack = {'schema': 'cyberdat-content-fail-response/2.2', 'protocol': '2.2', 'request_id': body['request_id'],
               'job_id': ident['job_id'], 'state': 'queued', 'attempts_used': n, 'disposition': disp,
               'next_attempt_at': nxt, 'idempotent': False}
        j['failures'][fid] = {'hash': fhash, 'ack': ack}
        return ack

    # ---------------------------------------------------------------- HTTP
    def handle(self, method, path, headers, raw):
        """Returns (status, headers dict, body bytes)."""
        with self.lock:
            route = path[len(PREFIX):] if path.startswith(PREFIX) else None
            for k, (r, st) in enumerate(list(self.inject)):
                if r in ('*', route):
                    del self.inject[k]
                    if st == 401:
                        return self._edge401()
                    code = {429: 'RATE_LIMITED', 503: 'CAPACITY_UNAVAILABLE', 500: 'INTERNAL_ERROR'}.get(st, 'INTERNAL_ERROR')
                    return self._error(code, None)
            if route not in ('status', 'claim', 'heartbeat', 'complete', 'fail') or '?' in path:
                return 404, {'Content-Type': 'text/plain'}, b'not found'
            if method != 'POST':
                return self._error('METHOD_NOT_ALLOWED', None, extra={'Allow': 'POST'})
            if not hmac.compare_digest(headers.get('Authorization', ''), self._basic):
                return self._edge401()
            if headers.get('X-CyberDat-Worker-Id') != self.worker_id or headers.get('X-CyberDat-Key-Id') != self.key_id or \
                    not hmac.compare_digest(hashlib.sha256(headers.get('X-CyberDat-Worker-Token', '').encode()).hexdigest(), self._token_hash):
                return self._error('WORKER_FORBIDDEN', None)
            if self.revoked:
                return self._error('KEY_REVOKED', None)
            if self.now() >= self.key_expires:
                return self._error('KEY_EXPIRED', None)
            now = self.now()
            self.rate = [t for t in self.rate if now - t < 60] + [now]
            if len(self.rate) > 20:
                return self._error('RATE_LIMITED', None)
            if len(raw) > 65000:
                return self._error('REQUEST_TOO_LARGE', None)
            if headers.get('X-CyberDat-Protocol') != '2.2':
                return self._error('UNSUPPORTED_PROTOCOL', None)
            ctype = (headers.get('Content-Type') or '').lower().replace(' ', '')
            if ctype not in ('application/json', 'application/json;charset=utf-8'):
                return self._error('UNSUPPORTED_MEDIA_TYPE', None)
            try:
                body = loads_strict(raw)
            except JSONRejected:
                return self._error('INVALID_JSON', None)
            req_id = body.get('request_id') if isinstance(body, dict) and isinstance(body.get('request_id'), str) else None
            if isinstance(body, dict) and body.get('protocol') != '2.2':
                return self._error('UNSUPPORTED_PROTOCOL', None)
            if not self.schemas.is_valid(route + '.schema.json#/$defs/request', body):
                return self._error('INVALID_SCHEMA', None)
            try:
                resp = getattr(self, 'route_' + route)(body)
            except Refuse as e:
                self.log.append((route, STATUS.get(e.code, 422), e.code))
                return self._error(e.code, req_id)
            self.log.append((route, 200, None))
            if self.drop_ack.get(route):
                self.drop_ack[route] -= 1
                return None  # committed, but the connection is dropped before the ack arrives
            return 200, self._headers(), dumps_wire(resp)

    def _headers(self):
        return {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
                'X-Robots-Tag': 'noindex, nofollow', 'X-CyberDat-Protocol': '2.2'}

    def _edge401(self):
        self.log.append(('edge', 401, 'AUTH_REQUIRED'))
        return 401, {'Content-Type': 'text/html', 'WWW-Authenticate': 'Basic realm="staging"'}, b'<html>401 Authorization Required</html>'

    def _error(self, code, req_id, extra=None):
        st = STATUS.get(code, 422)
        retry = 60 if code in ('RATE_LIMITED', 'CAPACITY_UNAVAILABLE', 'DATABASE_UNAVAILABLE') else None
        body = {'schema': 'cyberdat-content-error/2.2', 'protocol': '2.2', 'request_id': req_id,
                'error': {'code': code, 'message': MESSAGES.get(code, 'Content validation failed.'),
                          'retryable': retry is not None, 'retry_after_seconds': retry, 'field': None, 'offset': None}}
        h = self._headers()
        if retry:
            h['Retry-After'] = str(retry)
        if code == 'UNSUPPORTED_PROTOCOL':
            h['X-CyberDat-Supported-Protocols'] = '2.2'
            h['X-CyberDat-Supported-Facts-Policies'] = 'c2-facts/6'
        h.update(extra or {})
        self.log.append(('error', st, code))
        return st, h, dumps_wire(body)

    def serve(self, port=0):
        mock = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _go(self):
                n = int(self.headers.get('Content-Length') or 0)
                raw = self.rfile.read(n) if n else b''
                out = mock.handle(self.command, self.path, self.headers, raw)
                if out is None:
                    self.close_connection = True
                    self.connection.shutdown(2)
                    return
                st, hdrs, data = out
                self.send_response(st)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = _go
            do_GET = _go

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return 'http://127.0.0.1:%d' % self.server.server_address[1]

    def shutdown(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
