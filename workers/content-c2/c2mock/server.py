"""Local mock of the five v2 VPS routes (protocol 2.3 / document 4) for full-cycle tests. Binds 127.0.0.1 only; synthetic data only.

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

from c2worker import images, validate  # noqa: E402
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
          'UNSUPPORTED_PROTOCOL': 426, 'RATE_LIMITED': 429, 'CAPACITY_UNAVAILABLE': 503, 'SYSTEM_ERROR': 503, 'INTERNAL_ERROR': 500,
          'IMAGE_BATCH_EXPIRED': 410, 'IMAGE_SLOT_CONFLICT': 409, 'DRAFT_NOT_READY': 409, 'IMAGE_SIZE': 413,
          'IMAGE_MIME': 415, 'IMAGE_STORAGE_CAPACITY': 507, 'ILLUSTRATION_DISABLED': 403, 'NOT_FOUND': 404}
CONTENT_CODES = {'FACT_NOT_IN_EVIDENCE', 'FACT_AMBIGUOUS', 'UNSUPPORTED_FACT_FORMAT', 'UNBOUND_FACT', 'UNKNOWN_NAME',
                 'ILLUSTRATION_DISABLED', 'MODEL_NOT_ALLOWED', 'INVALID_PROVENANCE', 'ACTIVE_CONTENT', 'CREDENTIAL_LIKE_TEXT',
                 'EVIDENCE_INSUFFICIENT'}
RETRYABLE_FAIL = {'MODEL_UNAVAILABLE', 'MODEL_TIMEOUT', 'INVALID_MODEL_JSON'}


def utc(ts):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class Refuse(Exception):
    def __init__(self, code, field=None, claim=None, role=None):
        super().__init__(code)
        self.code = code
        self.diag = {'field': field, 'claim': claim, 'role': role}


class MockVPS:
    def __init__(self, schemas, scanner, worker_id, key_id, token, basic_user, basic_secret, contexts, clock=time.time):
        self.schemas = schemas
        self.scanner = scanner
        self.contexts = contexts
        self.error_codes = set(schemas.docs['error.schema.json']['properties']['error']['properties']['code']['enum'])
        self.status_override = {}  # tests: a VPS that answers status with another revision tuple
        # pre-submit dry run (validate.schema.json, release.4); validate_enabled=False = 404 as a VPS without the route.
        # validate_script: queued answers ('ok', or a Refuse to raise); vps_role_claims: a VPS role table that differs
        # from the contract (as VPS 0a3febe1), applied by validate AND complete; complete_system_error: how many
        # complete calls answer SYSTEM_ERROR (rolled back, nothing committed)
        self.validate_enabled = True
        self.validate_script = []
        self.vps_role_claims = None
        self.complete_system_error = 0
        # image profiles as VPS 4d3e9b93 (release c2-v3.1@2026-12-12.2): X-CyberDat-Illustrations-Policy per request,
        # default c2-illustrations/1, echo headers; legacy_image_vps = a VPS before profile 2 (ignores the header,
        # no echo, capabilities must contain c2-illustrations/1)
        self.image_profiles = ('c2-illustrations/1', 'c2-illustrations/2')
        self.legacy_image_vps = False
        self.req_policy = 'c2-illustrations/1'
        self.policy_log = []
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
        # illustrations (c2-illustrations/1)
        self.illustrations_enabled = True
        self.batches = {}          # batch_id -> batch
        self.prepare_keys = {}     # idempotency_key -> (body hash, batch_id)
        self.image_inject = []     # list of (kind: prepare|put|commit|status, code) answered once before processing
        self.image_log = []
        self.batch_ttl = 1800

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
        return {'schema': 'cyberdat-content-status-response/2.3', 'protocol': '2.3', 'request_id': body['request_id'],
                'server_time': utc(self.now()), 'supported_protocols': ['2.3'], 'facts_policy': 'c2-facts/7',
                'control': dict(self.control), 'worker_last_seen': utc(self.now()), 'key_expires_at': utc(self.key_expires),
                'current_lease': None if a is None else {'job_id': a['input']['job_id'], 'lease_id': a['lease']['lease_id'], 'expires_at': utc(a['lease']['expires'])},
                'context_revision': 'c2-context/2', 'document_revision': '4', 'caps_revision': 'c2-caps/2',
                'context_release_id': 'c2-context/2@2026-12-12.1',
                'context_release_sha256': '6498eb749ce4dd203831350c215984b52506cc99a00301c34fbe8d7046d5cd82',
                'illustrations_policy': self.req_policy} | self.status_override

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
        resp = {'schema': 'cyberdat-content-claim-response/2.3', 'protocol': '2.3', 'request_id': body['request_id'],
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
            resp['job'] = {'schema': 'cyberdat-content-job/2.3', 'protocol': '2.3', 'input': chosen['input'],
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
        resp = {'schema': 'cyberdat-content-heartbeat-response/2.3', 'protocol': '2.3', 'request_id': body['request_id'],
                'lease_id': ls['lease_id'], 'expires_at': utc(ls['expires']), 'attempt_deadline': utc(ls['deadline']),
                'control': dict(self.control)}
        self.hb_receipts[body['request_id']] = resp
        return resp

    def _vps_role_violation(self, result, job_input):
        if self.vps_role_claims is None:
            return None
        roles = {s['id']: s['role'] for s in job_input['evidence_snapshot']['sources']}
        for a in result['document']['attributions']:
            role = roles[a['source_id']]
            if role != 'cyberdat_context' and role not in self.vps_role_claims.get(a['claim'], ()):
                return Refuse('ATTRIBUTION_ROLE', a['field'], a['claim'], role)
        return None

    def route_validate(self, body):
        """Same checks as complete, nothing committed: valid:true + server_checks, or the 422 complete would give."""
        self.validate_log = getattr(self, 'validate_log', []) + [body['result']['document']]
        if self.validate_script:
            nxt = self.validate_script.pop(0)
            if isinstance(nxt, Refuse):
                raise nxt
        else:
            j = self._identity_job(body['identity'])
            vio = self._vps_role_violation(body['result'], j['input'])
            if vio is not None:
                raise vio
            try:
                validate.validate_result(body['result'], {'input': j['input'], 'input_sha256': j['input_sha256']}, self.schemas,
                                         self.scanner, self.contexts, [self._token, j['lease']['token']])
            except validate.Invalid as e:
                code = validate.wire_code(e.code)
                raise Refuse(code if code in self.error_codes or code in STATUS else 'INVALID_SCHEMA', getattr(e, 'field', None))
        return {'schema': 'cyberdat-content-validate-response/2.3', 'protocol': '2.3', 'request_id': body['request_id'],
                'job_id': body['identity']['job_id'], 'valid': True,
                'server_checks': {'policy': 'c2-facts/7', 'schema_valid': True, 'input_hash_match': True, 'facts_valid': True,
                                  'no_active_content': True, 'credentials_absent': True, 'violations': []}}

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
        if self.complete_system_error:
            self.complete_system_error -= 1
            raise Refuse('SYSTEM_ERROR')          # VPS: rolled back, attempt refunded, item held
        vio = self._vps_role_violation(body['result'], j['input'])
        if vio is not None:
            raise vio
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
        ack = {'schema': 'cyberdat-content-complete-response/2.3', 'protocol': '2.3', 'request_id': body['request_id'],
               'job_id': ident['job_id'], 'submission_id': sub, 'version': len(j['versions']), 'result_sha256': rhash,
               'state': 'draft_ready', 'idempotent': False,
               'server_checks': {'policy': 'c2-facts/7', 'schema_valid': True, 'input_hash_match': True, 'facts_valid': True,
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
        ack = {'schema': 'cyberdat-content-fail-response/2.3', 'protocol': '2.3', 'request_id': body['request_id'],
               'job_id': ident['job_id'], 'state': 'queued', 'attempts_used': n, 'disposition': disp,
               'next_attempt_at': nxt, 'idempotent': False}
        j['failures'][fid] = {'hash': fhash, 'ack': ack}
        return ack

    # ---------------------------------------------------------------- illustrations (c2-illustrations/1)
    def _auth(self, headers):
        if not hmac.compare_digest(headers.get('Authorization', ''), self._basic):
            return self._edge401()
        if headers.get('X-CyberDat-Worker-Id') != self.worker_id or headers.get('X-CyberDat-Key-Id') != self.key_id or \
                not hmac.compare_digest(hashlib.sha256(headers.get('X-CyberDat-Worker-Token', '').encode()).hexdigest(), self._token_hash):
            return self._error('WORKER_FORBIDDEN', None)
        if self.revoked:
            return self._error('KEY_REVOKED', None)
        if headers.get('X-CyberDat-Protocol') != '2.3':
            return self._error('UNSUPPORTED_PROTOCOL', None)
        return None

    def _batch_for(self, batch_id, headers):
        b = self.batches.get(batch_id)
        if b is not None and b.get('policy') != self.req_policy:
            raise Refuse('UNSUPPORTED_PROTOCOL')         # a batch cannot be reopened through the other profile
        if b is None:
            raise Refuse('WORKER_FORBIDDEN')
        tok = headers.get('X-C2-Image-Batch-Token', '')
        if not hmac.compare_digest(hashlib.sha256(tok.encode()).hexdigest(), b['token_hash']):
            raise Refuse('WORKER_FORBIDDEN')
        if self.now() >= b['expires']:
            b['state'] = 'expired'
            raise Refuse('IMAGE_BATCH_EXPIRED')
        return b

    def _status_body(self, b, req_id):
        return {'schema': 'cyberdat-content-illustration-status/1', 'protocol': '2.3', 'request_id': req_id,
                'batch_id': b['batch_id'], 'state': b['state'], 'receipts': [b['receipts'][k] for k in sorted(b['receipts'])],
                'selected_variant_id': None, 'private': True, 'error_code': None}

    def handle_image(self, method, route, headers, raw):
        denied = self._auth(headers)
        if denied:
            return denied
        parts = route.split('/')
        kind = 'put' if parts[1] == 'blob' else parts[1]
        for k, (kd, code) in enumerate(list(self.image_inject)):
            if kd == kind:
                del self.image_inject[k]
                self.image_log.append((kind, code))
                return self._error(code, None)
        if not self.illustrations_enabled:
            return self._error('ILLUSTRATION_DISABLED', None)
        if kind == 'put':
            if method != 'PUT' or len(parts) != 5:
                return self._error('METHOD_NOT_ALLOWED', None, extra={'Allow': 'PUT'})
            try:
                resp, st = self._image_put(parts[2], parts[3], parts[4], headers, raw)
            except Refuse as e:
                self.image_log.append((kind, e.code))
                return self._error(e.code, None)
            self.image_log.append((kind, st))
            return st, self._headers(), dumps_wire(resp)
        if method != 'POST' or kind not in ('prepare', 'commit', 'status') or len(parts) != 2:
            return self._error('METHOD_NOT_ALLOWED', None, extra={'Allow': 'POST'})
        if len(raw) > 32768:
            return self._error('REQUEST_TOO_LARGE', None)
        try:
            body = loads_strict(raw)
        except JSONRejected:
            return self._error('INVALID_JSON', None)
        req_id = body.get('request_id') if isinstance(body, dict) and isinstance(body.get('request_id'), str) else None
        schema = 'illustration-prepare.schema.json' if kind == 'prepare' else 'illustration-command.schema.json'
        if not self.schemas.is_valid(schema, body):
            return self._error('ALT_UNSUPPORTED' if kind == 'prepare' and self._alt_bad(body) else 'INVALID_SCHEMA', req_id)
        try:
            resp, st = getattr(self, '_image_' + kind)(body, headers)
        except Refuse as e:
            self.image_log.append((kind, e.code))
            return self._error(e.code, req_id)
        self.image_log.append((kind, st))
        return st, self._headers(), dumps_wire(resp)

    @staticmethod
    def _alt_bad(body):
        alts = {'AI-generated illustration of a server room.', 'AI-generated illustration of a network.',
                'AI-generated illustration of a computer chip.', 'AI-generated illustration of a terminal.',
                'AI-generated abstract illustration.'}
        return any(isinstance(v, dict) and v.get('alt') not in alts for v in body.get('variants') or [])

    def _image_prepare(self, body, headers):
        if body.get('policy') != self.req_policy:
            raise Refuse('UNSUPPORTED_PROTOCOL')
        key = body['idempotency_key']
        bhash = sha256_jcs(body)
        if key in self.prepare_keys:
            prev_hash, batch_id = self.prepare_keys[key]
            if prev_hash != bhash:
                raise Refuse('IDEMPOTENCY_CONFLICT')
            b = self.batches[batch_id]
            token = pysecrets.token_hex(32)          # deterministic reissue: same batch, rotated token
            b['token_hash'] = hashlib.sha256(token.encode()).hexdigest()
            return self._prepared(b, body['request_id'], token), 200
        j = self.jobs.get(body['job_id'])
        if j is None or j['state'] not in ('draft_ready', 'in_review') or not j['versions']:
            raise Refuse('DRAFT_NOT_READY')
        if body['draft_version'] != len(j['versions']):
            raise Refuse('INPUT_CHANGED')
        if body['document_sha256'] != sha256_jcs(j['versions'][-1]['document']):
            raise Refuse('INPUT_CHANGED')
        same = [b for b in self.batches.values() if b['job_id'] == body['job_id'] and b['version'] == body['draft_version']]
        if len(same) >= 3:
            raise Refuse('IDEMPOTENCY_CONFLICT')
        token = pysecrets.token_hex(32)
        batch_id = '%08x-0000-4000-8000-%012x' % (len(self.batches) + 1, int(self.now()) % (1 << 48))
        slots = {}
        for v in body['variants']:
            for r in ('hero', 'social'):
                slots[(v['variant_id'], r)] = v[r]
        b = {'policy': self.req_policy, 'batch_id': batch_id, 'job_id': body['job_id'], 'version': body['draft_version'],
             'document_sha256': body['document_sha256'], 'slots': slots, 'receipts': {}, 'state': 'prepared',
             'token_hash': hashlib.sha256(token.encode()).hexdigest(), 'expires': self.now() + self.batch_ttl,
             'variants': body['variants']}
        self.batches[batch_id] = b
        self.prepare_keys[key] = (bhash, batch_id)
        return self._prepared(b, body['request_id'], token), 201

    def _prepared(self, b, req_id, token):
        return {'schema': 'cyberdat-content-illustration-prepared/1', 'protocol': '2.3', 'request_id': req_id,
                'batch_id': b['batch_id'], 'batch_token': token, 'expires_at': utc(b['expires']),
                'upload_path_template': '/wp-json/cyberdat-content/v2/illustrations/blob/{batch_id}/{variant_id}/{rendition}',
                'state': 'prepared'}

    def _image_put(self, batch_id, variant_id, rendition, headers, raw):
        b = self._batch_for(batch_id, headers)
        slot = b['slots'].get((variant_id, rendition))
        if slot is None:
            raise Refuse('WORKER_FORBIDDEN')
        if int(headers.get('Content-Length') or -1) != len(raw) or len(raw) > images.limit(self.req_policy):
            raise Refuse('IMAGE_SIZE')
        if headers.get('X-Content-SHA256') != slot['sha256']:
            raise Refuse('IMAGE_HASH')
        prev = b['receipts'].get((variant_id, rendition))
        sha = hashlib.sha256(raw).hexdigest()
        if prev is not None:
            if prev['original_sha256'] != sha:
                raise Refuse('IMAGE_SLOT_CONFLICT')
            return prev, 200
        try:
            images.check(raw, headers.get('Content-Type'), slot['width'], slot['height'], slot['sha256'], self.req_policy)
        except images.ImageRejected as e:
            raise Refuse(e.code)
        receipt = {'variant_id': variant_id, 'rendition': rendition, 'original_sha256': sha, 'sanitized_sha256': sha,
                   'mime': slot['mime'], 'width': slot['width'], 'height': slot['height'], 'sanitized_bytes': len(raw),
                   'metadata_removed': True}
        b['receipts'][(variant_id, rendition)] = receipt
        b['state'] = 'uploading'
        return receipt, 201

    def _image_commit(self, body, headers):
        b = self._batch_for(body['batch_id'], headers)
        if body['document_sha256'] != b['document_sha256']:
            raise Refuse('INPUT_CHANGED')
        if set(b['receipts']) != set(b['slots']):
            raise Refuse('ILLUSTRATION_NOT_READY')
        b['state'] = 'ready'
        return self._status_body(b, body['request_id']), 200

    def _image_status(self, body, headers):
        b = self._batch_for(body['batch_id'], headers)
        return self._status_body(b, body['request_id']), 200

    # ---------------------------------------------------------------- HTTP
    def handle(self, method, path, headers, raw):
        """Returns (status, headers dict, body bytes)."""
        with self.lock:
            route = path[len(PREFIX):] if path.startswith(PREFIX) else None
            asked = headers.get('X-CyberDat-Illustrations-Policy')
            self.req_policy = 'c2-illustrations/1' if self.legacy_image_vps else (asked or 'c2-illustrations/1')
            self.policy_log.append((route, asked))
            if self.req_policy not in self.image_profiles:
                self.req_policy = 'c2-illustrations/1'
                return self._error('UNSUPPORTED_PROTOCOL', None)
            for k, (r, st) in enumerate(list(self.inject)):
                if r in ('*', route):
                    del self.inject[k]
                    if st == 401:
                        return self._edge401()
                    code = {429: 'RATE_LIMITED', 503: 'CAPACITY_UNAVAILABLE', 500: 'INTERNAL_ERROR'}.get(st, 'INTERNAL_ERROR')
                    return self._error(code, None)
            if route is not None and route.startswith('illustrations/') and '?' not in path:
                return self.handle_image(method, route, headers, raw)
            if route not in ('status', 'claim', 'heartbeat', 'complete', 'fail') + (('validate',) if self.validate_enabled else ()) \
                    or '?' in path:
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
            if headers.get('X-CyberDat-Protocol') != '2.3':
                return self._error('UNSUPPORTED_PROTOCOL', None)
            ctype = (headers.get('Content-Type') or '').lower().replace(' ', '')
            if ctype not in ('application/json', 'application/json;charset=utf-8'):
                return self._error('UNSUPPORTED_MEDIA_TYPE', None)
            try:
                body = loads_strict(raw)
            except JSONRejected:
                return self._error('INVALID_JSON', None)
            req_id = body.get('request_id') if isinstance(body, dict) and isinstance(body.get('request_id'), str) else None
            if isinstance(body, dict) and body.get('protocol') != '2.3':
                return self._error('UNSUPPORTED_PROTOCOL', None)
            caps = body.get('capabilities') if isinstance(body, dict) else None
            if isinstance(caps, dict) and self.req_policy not in (caps.get('illustrations_policies') or []):
                return self._error('UNSUPPORTED_PROTOCOL', req_id)    # as the VPS: before the schema
            if not self.schemas.is_valid(route + '.schema.json#/$defs/request', body):
                return self._error('INVALID_SCHEMA', None)
            try:
                resp = getattr(self, 'route_' + route)(body)
            except Refuse as e:
                self.log.append((route, STATUS.get(e.code, 422), e.code))
                return self._error(e.code, req_id, diag=e.diag)
            self.log.append((route, 200, None))
            if self.drop_ack.get(route):
                self.drop_ack[route] -= 1
                return None  # committed, but the connection is dropped before the ack arrives
            return 200, self._headers(), dumps_wire(resp)

    def _headers(self):
        h = {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
             'X-Robots-Tag': 'noindex, nofollow', 'X-CyberDat-Protocol': '2.3'}
        if not self.legacy_image_vps:
            h['X-CyberDat-Illustrations-Policy'] = self.req_policy
            h['X-CyberDat-Image-Max-Bytes'] = str(images.limit(self.req_policy))
        return h

    def _edge401(self):
        self.log.append(('edge', 401, 'AUTH_REQUIRED'))
        return 401, {'Content-Type': 'text/html', 'WWW-Authenticate': 'Basic realm="staging"'}, b'<html>401 Authorization Required</html>'

    def _error(self, code, req_id, extra=None, diag=None):
        st = STATUS.get(code, 422)
        retry = 60 if code in ('RATE_LIMITED', 'CAPACITY_UNAVAILABLE', 'DATABASE_UNAVAILABLE', 'SYSTEM_ERROR') else None
        diag = diag or {}
        err = {'code': code, 'message': MESSAGES.get(code, 'Content validation failed.'),
               'retryable': retry is not None, 'retry_after_seconds': retry, 'field': diag.get('field'), 'offset': None}
        if diag.get('claim') or diag.get('role'):
            err.update(claim=diag.get('claim'), role=diag.get('role'))
        body = {'schema': 'cyberdat-content-error/2.3', 'protocol': '2.3', 'request_id': req_id, 'error': err}
        h = self._headers()
        if retry:
            h['Retry-After'] = str(retry)
        if code == 'UNSUPPORTED_PROTOCOL':
            h['X-CyberDat-Supported-Protocols'] = '2.3'
            h['X-CyberDat-Supported-Facts-Policies'] = 'c2-facts/7'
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
            do_PUT = _go

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return 'http://127.0.0.1:%d' % self.server.server_address[1]

    def shutdown(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
