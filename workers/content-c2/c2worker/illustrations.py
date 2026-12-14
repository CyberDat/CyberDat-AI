"""Upload step of c2-illustrations/1 and /2: prepare -> PUT every rendition (sha256) -> commit -> status.

Image profile: the batch takes the transport's negotiated profile once (prepare.policy and the
X-CyberDat-Illustrations-Policy header of every prepare / PUT / commit / status of that batch); a file above that
profile's cap is refused locally (IMAGE_PROFILE_LIMIT) before any request, so the step can redraw for the profile.

The worker never selects or approves a variant. The batch token lives only in memory, is sent only in
X-C2-Image-Batch-Token and is never logged or stored. Scenes go only into the private prepare body.

Recovery (ILLUSTRATIONS-v3.1.md):
  * a lost prepare answer or a refused token (403 WORKER_FORBIDDEN on PUT / commit / status): prepare again with the
    SAME body (same idempotency key) -> same batch, rotated token; identical slots answer 200; at most once per batch;
  * 410 IMAGE_BATCH_EXPIRED, 409 IMAGE_SLOT_CONFLICT or an expiry that would fall inside the next upload: a NEW batch
    (new idempotency key, new variant ids) from the same local files, at most 3 batches per draft version;
  * text is never regenerated and no picture is redrawn by this module.
"""
import calendar
import hashlib
import time
import uuid

from . import ILLUSTRATIONS_LIMITS, ILLUSTRATIONS_POLICY, PROTOCOL
from .transport import ApiError, AuthFailure, TransportError

MAX_BATCHES = 3
EXPIRY_MARGIN_S = 120          # never start a PUT that could end after expires_at
RENDITIONS = ('hero', 'social')
FINAL_CODES = {'DRAFT_NOT_READY', 'INPUT_CHANGED', 'ILLUSTRATION_DISABLED', 'ALT_UNSUPPORTED', 'IDEMPOTENCY_CONFLICT',
               'IMAGE_HASH', 'IMAGE_DIMENSIONS', 'IMAGE_METADATA', 'IMAGE_ANIMATION', 'IMAGE_DECODE', 'IMAGE_MIME',
               'IMAGE_SIZE', 'IMAGE_STORAGE_CAPACITY', 'RATE_LIMITED'}


class UploadFailed(Exception):
    def __init__(self, code, batches=0):
        super().__init__(code)
        self.code = code
        self.batches = batches


class _NewBatch(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _TokenRefused(Exception):
    pass


def utc_seconds(stamp):
    return calendar.timegm(time.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ'))


class Uploader:
    def __init__(self, transport, schemas, clock=time.time, new_id=None, log=None):
        self.t = transport
        self.policy = getattr(transport, 'image_policy', ILLUSTRATIONS_POLICY)
        self.protocol = getattr(transport, 'protocol', PROTOCOL)
        self.schemas = schemas
        self.clock = clock
        self.new_id = new_id or (lambda: str(uuid.uuid4()))
        self.log = log or (lambda event, **kw: None)

    # ------------------------------------------------------------------ bodies
    def prepare_body(self, job_id, draft_version, document_sha256, variants, policy=ILLUSTRATIONS_POLICY):
        body = {'schema': 'cyberdat-content-illustration-prepare/1', 'protocol': self.protocol, 'request_id': self.new_id(),
                'idempotency_key': self.new_id(), 'job_id': job_id, 'draft_version': draft_version,
                'document_sha256': document_sha256, 'policy': policy,
                'variants': [{'variant_id': v['variant_id'], 'section_style': v['section_style'], 'scene': v['scene'],
                              'alt': v['alt'], 'caption': v['caption'],
                              'hero': {k: v['hero'][k] for k in ('mime', 'width', 'height', 'bytes', 'sha256')},
                              'social': {k: v['social'][k] for k in ('mime', 'width', 'height', 'bytes', 'sha256')}}
                             for v in variants]}
        if not self.schemas.is_valid('illustration-prepare.schema.json', body):
            raise UploadFailed('PREPARE_SCHEMA')
        return body

    def command_body(self, batch_id, document_sha256):
        return {'schema': 'cyberdat-content-illustration-command/1', 'protocol': self.protocol, 'request_id': self.new_id(),
                'idempotency_key': self.new_id(), 'batch_id': batch_id, 'document_sha256': document_sha256}

    # ------------------------------------------------------------------ steps
    def _prepare(self, body):
        try:
            _status, prepared = self.t.image_call('illustrations/prepare', body, policy=body['policy'])
        except TransportError:
            # outcome unknown: the identical body is an idempotent retry (same batch, rotated token)
            _status, prepared = self.t.image_call('illustrations/prepare', body, policy=body['policy'])
        return prepared

    def _put(self, prepared, token, v, rendition):
        r = v[rendition]
        if hashlib.sha256(r['data']).hexdigest() != r['sha256'] or len(r['data']) != r['bytes']:
            raise UploadFailed('LOCAL_FILE_CHANGED')
        if self.clock() + EXPIRY_MARGIN_S >= utc_seconds(prepared['expires_at']):
            raise _NewBatch('IMAGE_BATCH_EXPIRED')
        try:
            _status, receipt = self.t.image_put(prepared['batch_id'], v['variant_id'], rendition, r['data'], r['mime'],
                                                r['sha256'], token, policy=self.policy)
        except AuthFailure as e:
            if e.code == 'WORKER_FORBIDDEN':
                raise _TokenRefused()
            raise
        except ApiError as e:
            if e.code in ('IMAGE_BATCH_EXPIRED', 'IMAGE_SLOT_CONFLICT'):
                raise _NewBatch(e.code)
            raise
        if (receipt['variant_id'] != v['variant_id'] or receipt['rendition'] != rendition
                or receipt['original_sha256'] != r['sha256'] or receipt['mime'] != r['mime']
                or (receipt['width'], receipt['height']) != (r['width'], r['height'])):
            raise UploadFailed('RECEIPT_MISMATCH')
        return receipt

    def _command(self, route, prepared, token, document_sha256):
        body = self.command_body(prepared['batch_id'], document_sha256)
        try:
            _status, value = self.t.image_call(route, body, batch_token=token, policy=self.policy)
        except AuthFailure as e:
            if e.code == 'WORKER_FORBIDDEN':
                raise _TokenRefused()
            raise
        except ApiError as e:
            if e.code in ('IMAGE_BATCH_EXPIRED', 'IMAGE_SLOT_CONFLICT'):
                raise _NewBatch(e.code)
            raise
        if value['batch_id'] != prepared['batch_id']:
            raise UploadFailed('STATUS_MISMATCH')
        return value

    def _verify_ready(self, status, variants):
        if status['state'] != 'ready' or status['private'] is not True:
            return False
        want = {(v['variant_id'], r): v[r]['sha256'] for v in variants for r in RENDITIONS}
        got = {(x['variant_id'], x['rendition']): x['original_sha256'] for x in status['receipts']}
        if got != want or any(x['metadata_removed'] is not True for x in status['receipts']):
            raise UploadFailed('RECEIPT_MISMATCH')
        return True

    # ------------------------------------------------------------------ whole upload
    def upload(self, job_id, draft_version, document_sha256, variants):
        """Returns {'batch_id', 'state', 'batches', 'puts', 'receipts', 'reprepared', 'seconds'}; UploadFailed(code)
        when the server refuses for good (local files stay for the editor / a later explicit retry)."""
        t0 = self.clock()
        self.policy = getattr(self.t, 'image_policy', ILLUSTRATIONS_POLICY)
        cap = ILLUSTRATIONS_LIMITS[self.policy]
        if any(not 0 < v[r]['bytes'] <= cap for v in variants for r in RENDITIONS):
            raise UploadFailed('IMAGE_PROFILE_LIMIT', 0)
        batches, puts, reprepared = 0, 0, 0
        current = [dict(v) for v in variants]
        while batches < MAX_BATCHES:
            if batches:                                  # new batch: new variant ids, same local files
                current = [dict(v, variant_id=self.new_id()) for v in variants]
            batches += 1
            body = self.prepare_body(job_id, draft_version, document_sha256, current, self.policy)
            try:
                prepared = self._prepare(body)
            except ApiError as e:
                raise UploadFailed(e.code, batches)
            token = prepared['batch_token']
            rotated = False
            self.log('illustrations_prepared', batch=prepared['batch_id'], batch_number=batches)
            done = set()
            while True:
                try:
                    for v in current:
                        for rendition in RENDITIONS:
                            if (v['variant_id'], rendition) in done:
                                continue
                            self._put(prepared, token, v, rendition)
                            done.add((v['variant_id'], rendition))
                            puts += 1
                    status = self._command('illustrations/commit', prepared, token, document_sha256)
                    if not self._verify_ready(status, current):
                        status = self._command('illustrations/status', prepared, token, document_sha256)
                        if not self._verify_ready(status, current):
                            raise UploadFailed(status.get('error_code') or 'ILLUSTRATION_NOT_READY', batches)
                    return {'batch_id': prepared['batch_id'], 'state': 'ready', 'batches': batches, 'puts': puts,
                            'reprepared': reprepared, 'receipts': status['receipts'],
                            'variant_ids': [v['variant_id'] for v in current],
                            'seconds': round(self.clock() - t0, 1)}
                except _TokenRefused:
                    if rotated:
                        raise UploadFailed('WORKER_FORBIDDEN', batches)
                    rotated = True
                    reprepared += 1
                    try:
                        again = self.t.image_call('illustrations/prepare', body, policy=self.policy)[1]
                    except ApiError as e:
                        raise UploadFailed(e.code, batches)
                    if again['batch_id'] != prepared['batch_id']:
                        raise UploadFailed('BATCH_MISMATCH', batches)
                    prepared, token = again, again['batch_token']
                    self.log('illustrations_token_rotated', batch=prepared['batch_id'])
                except _NewBatch as e:
                    self.log('illustrations_new_batch', reason=e.code, batch_number=batches)
                    break
                except ApiError as e:
                    raise UploadFailed(e.code, batches)
        raise UploadFailed('IMAGE_BATCH_LIMIT', batches)
