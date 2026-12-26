"""Outbound-only HTTPS client for the five v2 routes (PROTOCOL-v2 sections 1, 3, 8, 9).

* exact origin; staging profile = https://staging.cyberdat.eu with CA + hostname verification, TLS >= 1.2
* no proxy from the environment, no redirects (3xx = transport failure), Accept-Encoding identity
* Basic (worker-only account) + X-CyberDat-Worker-Token from the Windows vault, never logged
* one request at a time (lock), <= 20 requests/min client-side budget, 3 transport attempts x 20 s,
  429/503 obey Retry-After: up to MAX_WAIT it is waited for, a longer one is told to the caller, who comes back later;
  same body + request_id on retries
* responses: size <= 256000, strict JSON, schema of the route, request_id echo, protocol header
* status: the VPS must offer exactly the configured wire profile (2.3 / c2-facts/7 / document 4, or 2.4 / c2-facts/12 /
  document 5) with c2-context/2 (release c2-context/2@2026-12-12.1 and
  its manifest SHA256) / c2-caps/2 and the selected image profile; any other tuple is answered like a 426
  (UNSUPPORTED_PROTOCOL: the worker waits and claims nothing)
* image profile (release c2-v3.1@2026-12-12.2): every request carries X-CyberDat-Illustrations-Policy (image_policy,
  c2-illustrations/2 by default; an upload batch passes its own). A response must echo the same profile and
  X-CyberDat-Image-Max-Bytes; a VPS without the echo headers is accepted only for c2-illustrations/1 (the contract
  default, i.e. a VPS that predates profile 2). A mismatch is a version mismatch (426), never a silent downgrade.
"""
import base64
import http.client
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque

from . import (CAPS_REVISION, CONTEXT_RELEASE_ID, CONTEXT_RELEASE_SHA256, CONTEXT_REVISION, DOCUMENT_REVISION, FACTS_POLICY,
               ILLUSTRATIONS_LIMITS, ILLUSTRATIONS_POLICY, ILLUSTRATIONS_POLICY_V2, PROTOCOL, WIRE)
from .jsonutil import JSONRejected, dumps_wire, loads_strict

PREFIX = '/wp-json/cyberdat-content/v2'
ROUTES = ('status', 'claim', 'heartbeat', 'complete', 'fail')
# Pre-submit dry run (release c2-v3.1@2026-12-12.4, validate.schema.json): same identity, submission_id and result as
# complete; success = valid:true + server_checks, a refusal = the 422 error of complete (code, field, claim, role). It
# commits nothing and costs no attempt. Called only when the config flag presubmit_validate is on.
VALIDATE_ROUTES = ('validate',)
SYSTEM_ERROR = 'SYSTEM_ERROR'      # confirmed VPS fault: the VPS rolled back and holds the item; never retried by the worker
# ILLUSTRATIONS-v3.1: separate image phase, scope illustrations.upload, own per-route budgets (prepare <= 3/min,
# upload <= 8/min, commit/status <= 12/min), one in-flight PUT, 32 KiB JSON bodies, 30 s network budget per upload
IMAGE_ROUTES = {'illustrations/prepare': ('illustration-prepared.schema.json', (200, 201), 3),
                'illustrations/commit': ('illustration-status.schema.json', (200,), 12),
                'illustrations/status': ('illustration-status.schema.json', (200,), 12)}
IMAGE_UPLOAD_PER_MINUTE = 8
IMAGE_JSON_BODY = 32768
IMAGE_UPLOAD_SECONDS = 30
RENDITIONS = ('hero', 'social')
STAGING_ORIGIN = 'https://staging.cyberdat.eu'
MAX_BODY = 65000
MAX_WAIT = 60                      # seconds a call may sleep between two tries
MAX_RESPONSE = 256000
AUTH_CODES = {'AUTH_REQUIRED', 'WORKER_FORBIDDEN', 'KEY_EXPIRED', 'KEY_REVOKED'}


class TransportError(Exception):
    """Network/transport failure after bounded retries, or a 3xx. Retry later with the same body."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class ApiError(Exception):
    """Application (or edge) refusal with a safe code. Never contains a body excerpt."""

    def __init__(self, status, code, retry_after=None, field=None, claim=None, role=None):
        super().__init__('%s %s' % (status, code))
        self.status = status
        self.code = code
        self.retry_after = retry_after
        # bounded diagnostics of a 422 (error.schema.json): the document field, and for ATTRIBUTION_ROLE the claim + role
        self.field, self.claim, self.role = field, claim, role


class InputUnreadable(TransportError):
    """Protocol 2.5: a claim was answered with a lease, but its job input does not pass the pinned schema. The lease
    envelope itself is valid (value: the whole answer), so the worker reports WORKER_INPUT_UNREADABLE for it."""

    def __init__(self, value):
        super().__init__('INPUT_UNREADABLE')
        self.value = value


class AuthFailure(ApiError):
    """401/403 credential problems: stop the worker, keep the spool, tell the operator."""


def profile_echo_ok(headers, policy):
    """The response belongs to the requested image profile: same X-CyberDat-Illustrations-Policy and the profile's
    X-CyberDat-Image-Max-Bytes; no echo at all only from a VPS that predates profile 2, i.e. only for profile 1."""
    echo = headers.get('X-CyberDat-Illustrations-Policy') if headers is not None else None
    cap = headers.get('X-CyberDat-Image-Max-Bytes') if headers is not None else None
    if echo is None and cap is None:
        return policy == ILLUSTRATIONS_POLICY
    return echo == policy and cap == str(ILLUSTRATIONS_LIMITS[policy])


def tuple_matches(value, policy=ILLUSTRATIONS_POLICY, wire=None):
    """The negotiated tuple of a status response, checked before its schema (a different revision is a version
    mismatch, not a malformed response)."""
    if not isinstance(value, dict):
        return True   # left to the schema check
    wire = wire or WIRE[PROTOCOL]
    return (value.get('protocol') == wire['protocol'] and value.get('supported_protocols') == [wire['protocol']]
            and value.get('facts_policy') == wire['facts_policy'] and value.get('context_revision') == CONTEXT_REVISION
            and value.get('document_revision') == wire['document_revision'] and value.get('caps_revision') == CAPS_REVISION
            and value.get('context_release_id') == CONTEXT_RELEASE_ID
            and value.get('context_release_sha256') == CONTEXT_RELEASE_SHA256
            and value.get('illustrations_policy') == policy)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise TransportError('REDIRECT_REFUSED')


def check_origin(profile, origin):
    if profile == 'staging':
        if origin != STAGING_ORIGIN:
            raise TransportError('ORIGIN_NOT_ALLOWED')
    elif profile == 'local-mock':
        if not re.fullmatch(r'http://127\.0\.0\.1:[0-9]{2,5}', origin):
            raise TransportError('ORIGIN_NOT_ALLOWED')
    else:
        raise TransportError('PROFILE_NOT_ALLOWED')


class Transport:
    def __init__(self, profile, origin, worker_id, key_id, token, basic_user, basic_secret, schemas,
                 sleep=time.sleep, monotonic=time.monotonic, timeout=20, max_attempts=3, rate_per_minute=20,
                 image_policy=ILLUSTRATIONS_POLICY_V2, protocol=PROTOCOL):
        check_origin(profile, origin)
        if protocol not in WIRE:
            raise TransportError('PROTOCOL')
        self.wire = WIRE[protocol]
        self.protocol = protocol
        if image_policy not in ILLUSTRATIONS_LIMITS:
            raise TransportError('IMAGE_POLICY')
        self.image_policy = image_policy
        if not re.fullmatch(r'[a-z0-9-]{1,32}', worker_id):
            raise TransportError('WORKER_ID')
        if not re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', key_id):
            raise TransportError('KEY_ID')
        if not re.fullmatch(r'[a-f0-9]{64}', token.reveal()):
            raise TransportError('TOKEN_FORMAT')
        self.origin = origin
        self.worker_id = worker_id
        self.key_id = key_id
        self._token = token
        self._basic = 'Basic ' + base64.b64encode((basic_user + ':' + basic_secret.reveal()).encode('utf-8')).decode('ascii')
        self.schemas = schemas
        self.sleep = sleep
        self.monotonic = monotonic
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.rate = rate_per_minute
        self._sent = deque()
        self._route_sent = {}
        self._lock = threading.Lock()
        handlers = [urllib.request.ProxyHandler({}), _NoRedirect()]
        if origin.startswith('https://'):
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)
        self.last_status = None

    def secrets(self):
        """Exact secret strings for the credential scan of a proposed result (never logged)."""
        return [self._token.reveal(), self._basic[6:]]

    def _rate_gate(self):
        now = self.monotonic()
        while self._sent and now - self._sent[0] >= 60:
            self._sent.popleft()
        if len(self._sent) >= self.rate:
            self.sleep(60 - (now - self._sent[0]) + 0.05)
            return self._rate_gate()
        self._sent.append(self.monotonic())

    def _route_gate(self, key, per_minute):
        q = self._route_sent.setdefault(key, deque())
        now = self.monotonic()
        while q and now - q[0] >= 60:
            q.popleft()
        if len(q) >= per_minute:
            self.sleep(60 - (now - q[0]) + 0.05)
            return self._route_gate(key, per_minute)
        q.append(self.monotonic())

    def call(self, route, body, budget_seconds=None):
        """POST body to the route. Returns the parsed, schema-valid response. Same body/request_id on every retry."""
        if route not in ROUTES + VALIDATE_ROUTES:
            raise TransportError('ROUTE')
        raw = dumps_wire(body)
        if len(raw) > MAX_BODY:
            raise ApiError(413, 'REQUEST_TOO_LARGE')
        policy = self.image_policy
        return self._send('POST', route, raw, 'application/json; charset=utf-8', {}, (200,),
                          lambda headers, data: self._accept(route, body, headers, data, policy), budget_seconds,
                          policy=policy)

    def image_call(self, route, body, batch_token=None, budget_seconds=None, policy=None):
        """POST an illustration command (prepare / commit / status). The batch token (commit, status) is sent only in
        X-C2-Image-Batch-Token and never logged. policy: the batch's image profile (default image_policy).
        Returns (http_status, schema-valid response)."""
        policy = policy or self.image_policy
        if route not in IMAGE_ROUTES:
            raise TransportError('ROUTE')
        schema, ok, per_minute = IMAGE_ROUTES[route]
        raw = dumps_wire(body)
        if len(raw) > IMAGE_JSON_BODY:
            raise ApiError(413, 'REQUEST_TOO_LARGE')
        extra = {} if batch_token is None else {'X-C2-Image-Batch-Token': batch_token}
        got = {}

        def accept(headers, data):
            value = self._accept_image(schema, headers, data, policy)
            if value.get('request_id') != body['request_id']:
                raise TransportError('RESPONSE_REQUEST_ID')
            return value
        value = self._send('POST', route, raw, 'application/json; charset=utf-8', extra, ok, accept, budget_seconds,
                           gate=(route, per_minute), status_out=got, policy=policy)
        return got.get('status'), value

    def image_put(self, batch_id, variant_id, rendition, data, mime, sha256_hex, batch_token, policy=None):
        """PUT one raw image file (Content-Length, X-Content-SHA256, X-C2-Image-Batch-Token). Returns (status, receipt)."""
        if rendition not in RENDITIONS or mime not in ('image/png', 'image/webp'):
            raise TransportError('ROUTE')
        for part in (batch_id, variant_id):
            if not re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', part):
                raise TransportError('ROUTE')
        policy = policy or self.image_policy
        if not 0 < len(data) <= ILLUSTRATIONS_LIMITS[policy]:
            raise ApiError(413, 'IMAGE_SIZE')
        route = 'illustrations/blob/%s/%s/%s' % (batch_id, variant_id, rendition)
        extra = {'X-Content-SHA256': sha256_hex, 'X-C2-Image-Batch-Token': batch_token, 'Content-Length': str(len(data))}
        got = {}
        value = self._send('PUT', route, data, mime, extra, (200, 201),
                           lambda headers, body: self._accept_image('illustration-receipt.schema.json', headers, body, policy),
                           None, gate=('illustrations/upload', IMAGE_UPLOAD_PER_MINUTE), status_out=got,
                           timeout=IMAGE_UPLOAD_SECONDS, policy=policy)
        return got.get('status'), value

    def _accept_image(self, schema, headers, data, policy):
        if len(data) > MAX_RESPONSE:
            raise TransportError('RESPONSE_TOO_LARGE')
        if headers.get('X-CyberDat-Protocol') != self.protocol:
            raise TransportError('RESPONSE_PROTOCOL')
        if not profile_echo_ok(headers, policy):
            raise ApiError(426, 'UNSUPPORTED_PROTOCOL')
        if not (headers.get('Content-Type') or '').lower().startswith('application/json'):
            raise TransportError('RESPONSE_TYPE')
        try:
            value = loads_strict(data)
        except JSONRejected:
            raise TransportError('RESPONSE_JSON')
        if not self.schemas.is_valid(schema, value):
            raise TransportError('RESPONSE_SCHEMA')
        return value

    def _send(self, method, route, raw, content_type, extra_headers, ok_statuses, accept, budget_seconds, gate=None,
              status_out=None, timeout=None, policy=ILLUSTRATIONS_POLICY):
        deadline = None if budget_seconds is None else self.monotonic() + budget_seconds
        last = 'TRANSPORT'
        for attempt in range(self.max_attempts):
            more = attempt + 1 < self.max_attempts
            with self._lock:                             # one request at a time; a pause between two tries leaves the way free for the heartbeat
                status, answer, data = self._once(method, route, raw, content_type, extra_headers, gate, timeout, policy)
            if status is None:
                last = 'TRANSPORT'
                if more:
                    self._wait(2 ** (attempt + 1), deadline)
                continue
            if 300 <= status < 400:
                raise TransportError('REDIRECT_REFUSED')
            if status in ok_statuses:
                if status_out is not None:
                    status_out['status'] = status
                return accept(answer, data)
            code, retry_after, diag = self._error(status, answer, data)
            if code == SYSTEM_ERROR:
                raise ApiError(status, code, None)
            if status in (429, 503):
                last = code
                wait = 2 ** (attempt + 1) if retry_after is None else retry_after
                if more and wait <= MAX_WAIT:
                    self._wait(wait, deadline)
                    continue
                raise ApiError(status, code, retry_after)
            if status in (502, 504) or (status >= 500 and code == 'HTTP_%d' % status):
                last = code
                if more:
                    self._wait(2 ** (attempt + 1), deadline)
                    continue
                raise TransportError(code)
            if status in (401, 403) and (code in AUTH_CODES or code.startswith('HTTP_')):
                raise AuthFailure(status, code)
            raise ApiError(status, code, retry_after, **diag)
        raise TransportError(last)

    def _once(self, method, route, raw, content_type, extra_headers, gate, timeout, policy):
        """(status, headers, body) of one try; (None, None, None) when there was no whole answer."""
        self._rate_gate()
        if gate is not None:
            self._route_gate(*gate)
        headers = {
            'Content-Type': content_type, 'Accept': 'application/json',
            'Accept-Encoding': 'identity', 'X-CyberDat-Protocol': self.protocol,
            'X-CyberDat-Worker-Id': self.worker_id, 'X-CyberDat-Key-Id': self.key_id,
            'X-CyberDat-Worker-Token': self._token.reveal(), 'Authorization': self._basic,
            'X-CyberDat-Illustrations-Policy': policy, 'User-Agent': 'cyberdat-c2-worker'}
        headers.update(extra_headers)
        req = urllib.request.Request(self.origin + PREFIX + '/' + route, data=raw, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                return resp.status, resp.headers, resp.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            try:
                data = e.read(MAX_RESPONSE + 1)
            except Exception:
                data = b''
            return e.code, e.headers, data
        except TransportError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ssl.SSLError):
            return None, None, None

    def _wait(self, seconds, deadline):
        if deadline is not None and self.monotonic() + seconds > deadline:
            raise TransportError('RETRY_BUDGET')
        self.sleep(seconds)

    def _accept(self, route, body, headers, data, policy):
        if len(data) > MAX_RESPONSE:
            raise TransportError('RESPONSE_TOO_LARGE')
        if headers.get('X-CyberDat-Protocol') != self.protocol:
            raise TransportError('RESPONSE_PROTOCOL')
        if not profile_echo_ok(headers, policy):
            raise ApiError(426, 'UNSUPPORTED_PROTOCOL')
        if not (headers.get('Content-Type') or '').lower().startswith('application/json'):
            raise TransportError('RESPONSE_TYPE')
        try:
            value = loads_strict(data)
        except JSONRejected:
            raise TransportError('RESPONSE_JSON')
        if route == 'status' and not tuple_matches(value, policy, self.wire):
            raise ApiError(426, 'UNSUPPORTED_PROTOCOL')
        if not self.schemas.is_valid(route + '.schema.json#/$defs/response', value):
            if route == 'claim' and self.wire['protocol'] == '2.5' and self._lease_readable(value, body):
                raise InputUnreadable(value)
            raise TransportError('RESPONSE_SCHEMA')
        if value['request_id'] != body['request_id']:
            raise TransportError('RESPONSE_REQUEST_ID')
        return value

    def _lease_readable(self, value, body):
        """A claim answer that fails the schema only inside job.input: the envelope around it is valid (the same answer
        without a job passes) and the job carries a valid lease, input hash and job id - the identity a fail needs."""
        job = value.get('job') if isinstance(value, dict) else None
        if not isinstance(job, dict) or not isinstance(job.get('input'), dict):
            return False
        jid = job['input'].get('job_id')
        return (self.schemas.is_valid('claim.schema.json#/$defs/response', dict(value, job=None))
                and value['request_id'] == body['request_id']
                and self.schemas.is_valid('job.schema.json#/properties/lease', job.get('lease'))
                and self.schemas.is_valid('common.schema.json#/$defs/sha256', job.get('input_sha256'))
                and isinstance(jid, int) and not isinstance(jid, bool) and jid >= 1)

    def _error(self, status, headers, data):
        """Safe code from an application error body; an edge/non-JSON body gives HTTP_<status>. Body never logged."""
        retry = headers.get('Retry-After') if headers is not None else None
        retry_after = int(retry) if retry and retry.isdigit() and 1 <= int(retry) <= 86400 else None
        code = 'HTTP_%d' % status
        diag = {}
        if len(data) <= MAX_RESPONSE and headers is not None and (headers.get('Content-Type') or '').lower().startswith('application/json'):
            try:
                value = loads_strict(data)
                if self.schemas.is_valid('error.schema.json', value):
                    code = value['error']['code']
                    diag = {k: value['error'].get(k) for k in ('field', 'claim', 'role')}
                    if value['error']['retry_after_seconds'] is not None:
                        retry_after = max(retry_after or 0, value['error']['retry_after_seconds'])
            except JSONRejected:
                pass
        if status == 426:
            code = 'UNSUPPORTED_PROTOCOL'
        return code, retry_after, diag
