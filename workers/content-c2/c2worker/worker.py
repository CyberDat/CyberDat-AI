"""Worker loop for protocol 2.3 (PROTOCOL-v2 sections 3-5, 8, 10; CONTRACT-v3.1: document/4, c2-facts/7, c2-context/2)
or, with config protocol "2.4", protocol 2.4 / document 5 / c2-facts/12 (STORY-v4: news_story, story.StoryPipeline).

startup: journal cleanup -> spool reconciliation (resend the saved complete/fail, never regenerate) -> status
idle: claim (fresh claim_id per logical claim) with a status at least every 60 s; obey control.mode and poll_after_seconds
job: validate job + local model digests -> heartbeat thread every 45 s during all work -> plan/draft/verify ->
     local checks (schemas + c2-facts/7 + c2-caps/2 + document/4 + context + provenance + credentials) -> spool ->
     complete (or fail)
"""
import datetime
import logging
import threading
import time
import uuid

from . import (CONTEXT_REVISION, ILLUSTRATIONS_POLICY, ILLUSTRATIONS_POLICY_V2, PROTOCOL, STORY_PROTOCOLS, WIRE,
               WORKER_VERSION, story_check, validate)
from .transport import ApiError
from . import build, checklevels, document4, rejects
from .article import Pipeline, PipelineFailed
from .storage import StorageError
from .transport import SYSTEM_ERROR, ApiError, AuthFailure, InputUnreadable, TransportError

log = logging.getLogger('c2worker')
MODELS = ['gemma4:31b', 'qwen3.8:27b']
DEFINITIVE_STALE = {'STALE_LEASE', 'INPUT_CHANGED', 'IDEMPOTENCY_CONFLICT'}
# fail.schema.json (2.2-2.4) knows four stages; the story pipeline also reports 'scenario' (part of drafting) and 'repair'
# (part of checking). Pilot 7: a repair-stage fail was refused by the VPS as INVALID_SCHEMA.
WIRE_STAGES = ('plan', 'draft', 'verify', 'submitting')
STAGE_ON_WIRE = {'scenario': 'draft', 'repair': 'verify'}
# protocol 2.5 (contract 0f575e1, WORKER-INPUT-UNREADABLE.md): the job input does not decode or fails the worker's own
# schema / contract check before any model work. The VPS refunds the attempt and never gives this input to this build again.
INPUT_UNREADABLE = 'WORKER_INPUT_UNREADABLE'
CLAIM_EXTENSIONS = ['group_cve_facts', 'vendor_investigation']      # brief.per_cve_facts + brief.group_headline_facts (GROUP-CVE-FACTS.md); investigations of a publisher (INVESTIGATIONS.md)
OLD_EXTENSIONS = ['group_cve_facts']               # what a plugin before release .8 knows
# refusals of a readable input: they keep their old codes
READABLE_REFUSALS = ('KEV_CVE_MISMATCH', 'EVIDENCE_INSUFFICIENT')


def wire_stage(stage):
    stage = STAGE_ON_WIRE.get(stage, stage)
    return stage if stage in WIRE_STAGES else 'verify'
LOCAL_CHECK_TRUE = validate.LOCAL_CHECKS
SUBMIT_RESERVE = 45  # seconds kept before attempt_deadline for local checks and delivery
CLAIM_AGAIN = 4             # new claims behind one the server refused because of the job, not because of this worker
MODEL_PAUSES = (3, 5, 10, 15, 15)      # seconds between two questions to an Ollama that does not answer after a claim


class Stop(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def rid():
    return str(uuid.uuid4())


def parse_utc(s):
    return datetime.datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc).timestamp()


class Heartbeat(threading.Thread):
    """Renews the lease every 45 s while work runs. Any refusal or a missed renewal before expiry cancels the work."""
    # The phase leaves as a heartbeat.schema.json value (plan/draft/verify/submitting): pilot 7 attempt 2 (#18) lost its
    # lease when a tick fell into the story 'scenario' stage and the VPS refused the heartbeat as INVALID_SCHEMA.

    def __init__(self, worker, identity, expires_at, interval=45):
        super().__init__(daemon=True)
        self.w = worker
        self.identity = identity
        self.expires_local = worker.server_to_local(expires_at)
        self.interval = interval
        self.phase = 'plan'
        self.stop_event = threading.Event()
        self.cancel = threading.Event()
        self.reason = None
        self.count = 0

    def run(self):
        while not self.stop_event.wait(self.interval):
            if self.w.clock() >= self.expires_local - 2:
                self._abort('LEASE_EXPIRED_LOCALLY')
                return
            body = {'schema': 'cyberdat-content-heartbeat-request/' + self.w.protocol, 'protocol': self.w.protocol, 'request_id': rid(),
                    'identity': self.identity, 'phase': wire_stage(self.phase)}
            try:
                r = self.w.transport.call('heartbeat', body, budget_seconds=max(1, self.expires_local - self.w.clock() - 2))
            except (ApiError, TransportError) as e:
                if (isinstance(e, TransportError) or e.status == 429 or e.status >= 500) and self.w.clock() < self.expires_local - 5:
                    continue  # try again on the next tick while the lease is still valid
                self._abort(getattr(e, 'code', 'HEARTBEAT'), auth=isinstance(e, AuthFailure))
                return
            if r['lease_id'] != self.identity['lease_id']:
                self._abort('LEASE_MISMATCH')
                return
            self.count += 1
            self.expires_local = self.w.server_to_local(r['expires_at'])
            self.w.observe_control(r['control'])

    def _abort(self, reason, auth=False):
        self.reason = reason
        self.auth = auth
        self.cancel.set()

    def stop(self):
        self.stop_event.set()
        self.join(timeout=30)


class Worker:
    def __init__(self, transport, store, schemas, scanner, caps, ollama, contexts, clock=time.time, sleep=time.sleep,
                 monotonic=time.monotonic, heartbeat_interval=45, idle_status_seconds=60):
        self.transport = transport
        self.store = store
        self.schemas = schemas
        self.scanner = scanner
        self.caps = caps
        self.ollama = ollama
        self.contexts = contexts
        self.clock = clock
        self.sleep = sleep
        self.monotonic = monotonic
        self.heartbeat_interval = heartbeat_interval
        self.idle_status_seconds = idle_status_seconds
        self.control = {'mode': 'running', 'poll_after_seconds': 45, 'stop_after_current': False}
        self.skew = 0.0
        self.last_status = None
        self.server_lease = None
        self.events = []
        self.claim_id = None
        self.extensions = list(CLAIM_EXTENSIONS)
        self.soft_unknown_names = False     # config soft_unknown_names (2.4: warnings in the contract format)
        self.story_writer = 'old'           # config story_writer: 'simple' = writer.py, document 8 (comparison of 26.12: more serious errors than the old one, so not the default)
        self.story_scenario = 'model'       # release .2: the model writes the scenario (template only as the fallback)
        self.wake_state = None              # config wake_status: callable -> True/False/None (None: wake left out)
        self._levels = None
        self._contract = None
        self.build = build.build_id()       # claim worker_version (2.5): the commit this process runs
        self.unreadable = None              # why the last claimed input could not be read (a code, no text)

    @property
    def protocol(self):
        p = getattr(self.transport, 'protocol', PROTOCOL)
        return p if p in WIRE else PROTOCOL

    @property
    def wire(self):
        return WIRE[self.protocol]

    def contract(self):
        if self._contract is None:
            from .story_contract import Contract
            self._contract = Contract(group=self.protocol == '2.5')
        return self._contract

    # ---------------------------------------------------------------- helpers
    def event(self, kind, **kw):
        rec = dict(kind=kind, **kw)
        self.events.append(rec)
        log.info('%s %s', kind, ' '.join('%s=%s' % kv for kv in sorted(kw.items())))

    def levels(self, job):
        if self._levels is None:
            self._levels = checklevels.load_terms()
        popular = getattr(self.contexts, 'popular', None) or _popular(self.schemas)
        return checklevels.Levels(self._levels, checklevels.foreign_names(job['input']['evidence_snapshot'], popular))

    def keep_refused(self, job_or_identity, stage, vio, result):
        """The final result the VPS refused (validate 422 or complete 422): kept as sent, 7 days, private data directory
        (rejected/), never in git or on the VPS; one log line with code and field. Never raises."""
        ident = job_or_identity if 'lease_id' in job_or_identity else self.identity_of(job_or_identity)
        jid, att = ident['job_id'], ident['attempt']
        prob = rejects.problem(vio.get('field'), vio.get('code'), 'VPS %s: claim=%s role=%s' % (stage, vio.get('claim'), vio.get('role')))
        for line in rejects.log_line(jid, 'VPS_REFUSED', stage, [prob]):
            log.info(line)
        root = getattr(self.store, 'root', None)
        if root is None:
            return None
        try:
            return rejects.RejectStore(root, self.clock).save(jid, att, stage, vio.get('code') or 'VPS_REFUSED', [prob],
                                                              result.get('document'), {'result': result, 'vps': vio})
        except (OSError, TypeError, ValueError) as e:
            log.warning('refused result not saved: %s', type(e).__name__)
            return None

    def record_local_fail(self, job, code, stage, problems, document, events=()):
        """Every local FAIL: one log line per problem (field, rule, bounded message), the rejected draft kept 7 days in
        the private data directory, the weekly statistics. Never raises (a full disk must not hide the failure)."""
        jid, att = job['input']['job_id'], job['lease']['attempt']
        for line in rejects.log_line(jid, code, stage, problems):
            log.info(line)
        root = getattr(self.store, 'root', None)
        if root is None:
            return None
        try:
            path = rejects.RejectStore(root, self.clock).save(jid, att, stage, code, problems, document) if document is not None else None
        except OSError as e:
            log.warning('rejected draft not saved: %s', type(e).__name__)
            path = None
        try:
            checklevels.CheckStats(root, self.clock).record(list(events) + [(p.get('rule') or code, 'block', p.get('word'))
                                                                            for p in (problems or [{'rule': code}])])
        except OSError:
            pass
        return path

    def record_check_events(self, events):
        root = getattr(self.store, 'root', None)
        if root is not None and events:
            try:
                checklevels.CheckStats(root, self.clock).record(events)
            except OSError:
                pass

    def server_to_local(self, utc):
        return parse_utc(utc) + self.skew                # skew: this clock minus the clock of the server

    def observe_control(self, control):
        if control != self.control:
            self.event('control', mode=control['mode'])
        self.control = control

    def capabilities(self):
        w = self.wire
        return {'protocols': [w['protocol']], 'facts_policies': [w['facts_policy']], 'models': MODELS,
                'context_revisions': [CONTEXT_REVISION], 'document_revisions': [w['document_revision']],
                'illustrations_policies': [self.image_policy()]}

    def image_policy(self):
        return getattr(self.transport, 'image_policy', ILLUSTRATIONS_POLICY)

    # ---------------------------------------------------------------- routes
    def status(self, current_job_id=None):
        try:
            r = self._status_call(current_job_id)
        except ApiError as e:
            # image profile negotiation (release c2-v3.1@2026-12-12.2): profile 2 (2 MiB) when the VPS offers it, the
            # contract default profile 1 (1.5 MiB) while the VPS offers only that one; one switch per refusal
            if e.status != 426 or not hasattr(self.transport, 'image_policy'):
                raise
            before = self.transport.image_policy
            self.transport.image_policy = ILLUSTRATIONS_POLICY if before == ILLUSTRATIONS_POLICY_V2 else ILLUSTRATIONS_POLICY_V2
            try:
                r = self._status_call(current_job_id)
            except ApiError:
                self.transport.image_policy = before
                raise
            self.event('illustrations_policy', policy=self.transport.image_policy, previous=before)
        return self._observe_status(r)

    def _status_call(self, current_job_id):
        body = {'schema': 'cyberdat-content-status-request/' + self.protocol, 'protocol': self.protocol, 'request_id': rid(),
                'worker_version': WORKER_VERSION, 'capabilities': self.capabilities(), 'current_job_id': current_job_id}
        if self.wake_state is not None:
            # WAKE-WATCH c2-wake/1 (release c2-story-20261214.2 onward): additive wake.enabled for 2.3 and 2.4; left out when unknown
            enabled = self.wake_state()
            if isinstance(enabled, bool):
                body['wake'] = {'enabled': enabled}
        return self.transport.call('status', body)

    def _observe_status(self, r):
        self.skew = self.clock() - parse_utc(r['server_time'])
        self.last_status = self.monotonic()
        self.server_lease = r['current_lease']
        self.status_tuple = {k: r.get(k) for k in ('protocol', 'facts_policy', 'document_revision', 'context_release_id',
                                                   'caps_revision', 'illustrations_policy')}
        self.observe_control(r['control'])
        if abs(self.skew) > 120:
            raise Stop('CLOCK_SKEW')
        return r

    def claim(self):
        """One job, or None. A claim without an answer is asked again under the same claim_id, so a lost answer costs
        nothing. A claim the server has closed meanwhile, or a job it set aside while it was asked (a damaged input),
        is followed by a new one at once: one bad job does not stop the others."""
        for left in range(CLAIM_AGAIN, -1, -1):
            try:
                return self._claim()
            except AuthFailure:
                raise
            except ApiError as e:
                self.claim_id = None                     # answered: the next question is a new one
                if not left or e.status not in (404, 409, 422) or e.code in ('ACTIVE_JOB_EXISTS', 'KEY_EXPIRING', 'MODEL_NOT_ALLOWED'):
                    raise
                self.event('claim_again', code=e.code)

    def _claim(self):
        if self.claim_id is None:
            self.claim_id = rid()
            self._claim_request_id = rid()
            self.extensions = list(CLAIM_EXTENSIONS)
        body = {'schema': 'cyberdat-content-claim-request/' + self.protocol, 'protocol': self.protocol, 'request_id': self._claim_request_id,
                'claim_id': self.claim_id, 'capabilities': self.capabilities()}
        if self.protocol == '2.5':
            body['worker_version'] = self.build
            body['capabilities']['extensions'] = list(self.extensions)
        self.unreadable = None
        try:
            try:
                r = self.transport.call('claim', body)
            except ApiError as e:                    # a plugin that does not know investigations yet refuses the new word: ask as before
                if e.status != 400 or self.protocol != '2.5' or self.extensions == OLD_EXTENSIONS:
                    raise
                self.extensions = list(OLD_EXTENSIONS)
                self.event('claim_extension_unknown', kept=','.join(self.extensions))
                self.claim_id, self._claim_request_id = rid(), rid()
                body.update(claim_id=self.claim_id, request_id=self._claim_request_id)
                body['capabilities']['extensions'] = list(self.extensions)
                r = self.transport.call('claim', body)
        except InputUnreadable as e:
            r = e.value                     # the lease is ours: check_job() reports the input before any model work
            self.unreadable = 'INVALID_SCHEMA'
            self.event('claim_input_unreadable', job_id=r['job']['input']['job_id'], build=self.build)
        self.claim_id = None  # the logical claim is answered; the next poll uses a new claim_id
        self.observe_control(r['control'])
        return r['job']

    def submit(self, route, body):
        """Spool first, then send. Resend the identical body until an ack or a definitive answer."""
        self.store.put_pending(route, body)
        return self.flush_pending()

    def flush_pending(self):
        pending = self.store.pending()
        if pending is None:
            return None
        route, body = pending['route'], pending['body']
        if route == 'fail' and body['failure']['stage'] not in WIRE_STAGES and body['failure']['code'] != INPUT_UNREADABLE:
            # saved by an older build: same request_id, the VPS refused it on the schema and stored nothing
            body = dict(body, failure=dict(body['failure'], stage=wire_stage(body['failure']['stage'])))
            self.store.put_pending(route, body)
        try:
            ack = self.transport.call(route, body)
        except AuthFailure:
            raise
        except ApiError as e:
            if e.code in DEFINITIVE_STALE:
                self.store.clear_pending()
                self.event('pending_discarded', route=route, code=e.code)
                return {'discarded': e.code}
            if e.code == SYSTEM_ERROR and route == 'complete':
                # confirmed VPS fault (GUARDRAILS release.4): the VPS rolled the submit back, refunded this attempt and holds
                # the item until a fixed build requeues it. Not a failure of the article: no fail is sent, nothing is
                # resent, no generation is repeated.
                self.store.clear_pending()
                self.event('server_system_error', route=route, code=e.code)
                return {'sent_route': 'none', 'system_error': True, 'server_code': e.code}
            if e.status in (400, 413, 415) or e.status == 422 and route == 'fail':
                self.store.set_pending_aside()
                self.event('pending_set_aside', route=route, code=e.code, http=e.status)
                return {'discarded': e.code}
            if e.status == 422 and route == 'complete':
                # the server rejected content the worker accepted: never resend it; report a bounded fail instead
                self.store.clear_pending()
                self.event('server_rejected_complete', code=e.code)
                self.keep_refused(body['identity'], 'vps_complete', {'code': e.code, 'field': getattr(e, 'field', None),
                                                                     'claim': getattr(e, 'claim', None),
                                                                     'role': getattr(e, 'role', None)}, body['result'])
                fail = self._fail_body(body['identity'], 'LOCAL_FACT_CHECK_FAILED', 'submitting', False)
                self.store.put_pending('fail', fail)
                ack = self.flush_pending()
                if isinstance(ack, dict) and 'discarded' not in ack:
                    # the caller asked for complete but a fail was sent: say so (route, codes) so that nobody reports a draft
                    ack = dict(ack, sent_route='fail', fail_code='LOCAL_FACT_CHECK_FAILED', server_code=e.code)
                return ack
            raise
        self.store.clear_pending()
        self.store.drop_answers(body['identity']['input_sha256'])      # finished: the next time this input comes, it is written anew
        self.event('ack', route=route, idempotent=ack.get('idempotent'), version=ack.get('version'),
                   disposition=ack.get('disposition'))
        return ack

    def _fail_body(self, identity, code, stage, retryable):
        failure = {'code': code, 'stage': wire_stage(stage), 'retryable': retryable}
        if code == INPUT_UNREADABLE:        # the build of the claim, stage claim, never retryable (contract)
            failure = {'code': code, 'stage': 'claim', 'retryable': False, 'worker_version': self.build}
        return {'schema': 'cyberdat-content-fail-request/' + self.protocol, 'protocol': self.protocol, 'request_id': rid(),
                'identity': identity, 'failure_id': rid(), 'failure': failure}

    # ---------------------------------------------------------------- job phases
    # run_job() chains these phases in one call; the step mode (stepapi.py) calls the same phases one HTTP step at a time.
    @staticmethod
    def identity_of(job):
        lease = job['lease']
        return {'job_id': job['input']['job_id'], 'lease_id': lease['lease_id'], 'lease_token': lease['lease_token'],
                'attempt': lease['attempt'], 'input_sha256': job['input_sha256']}

    def begin_job(self, job, expires_at=None):
        """Record the active job and start the heartbeat thread. Returns (identity, heartbeat)."""
        identity = self.identity_of(job)
        self.store.put_active({'job_id': identity['job_id'], 'lease_id': identity['lease_id'],
                               'attempt': identity['attempt'], 'claimed_at': int(self.clock())})
        hb = Heartbeat(self, identity, expires_at or job['lease']['expires_at'], self.heartbeat_interval)
        hb.start()
        return identity, hb

    def check_job(self, job, identity):
        """Job validation and local model digests. Returns a ('fail', body) outcome or None when the job is usable.
        2.5: an input that does not pass the schema, the contract predicates or crashes the check is reported as
        WORKER_INPUT_UNREADABLE (the VPS refunds the attempt); no model is called."""
        self.last_invalid_code = None
        try:
            if self.unreadable:
                raise validate.Invalid(self.unreadable)
            if self.protocol == '2.5':
                story_check.validate_job25(job, self.schemas, self.contract(), self.story_writer == 'simple')
            elif self.protocol == '2.4':
                story_check.validate_job24(job, self.schemas, self.contract())
            else:
                validate.validate_job(job, self.schemas, self.scanner, self.contexts)
        except validate.Invalid as e:
            self.event('job_invalid', code=e.code)
            self.last_invalid_code = e.code
            if self.protocol == '2.5' and e.code not in READABLE_REFUSALS:
                return ('fail', self._fail_body(identity, INPUT_UNREADABLE, 'claim', False))
            fail_code = validate.to_fail_code(e.code) if e.code == 'KEV_CVE_MISMATCH' else 'LOCAL_SCHEMA_FAILED'
            return ('fail', self._fail_body(identity, fail_code, 'plan', False))
        except Exception as e:  # noqa: BLE001 - a check that crashes on the input could not read it
            if self.protocol != '2.5':
                raise
            self.last_invalid_code = 'CHECK_CRASHED_' + type(e).__name__
            self.event('job_invalid', code=self.last_invalid_code)
            return ('fail', self._fail_body(identity, INPUT_UNREADABLE, 'claim', False))
        for pause in (*MODEL_PAUSES, None):
            try:
                have = self.ollama.digests()
                break
            except Exception as e:  # noqa: BLE001 - Ollama is away for a moment: the job waits, it is not given back at once
                self.event('model_list_unavailable', code=type(e).__name__)
                if pause is None:
                    return ('hold', self._fail_body(identity, 'MODEL_UNAVAILABLE', 'plan', True))
                self.sleep(pause)
        try:
            validate.check_local_digests(job, have)
        except validate.Invalid as e:
            self.event('model_digest_mismatch', code=e.code)
            return ('fail', self._fail_body(identity, 'MODEL_UNAVAILABLE', 'plan', False))
        return None

    def ollama_version(self):
        """The version for the provenance; the last one known while Ollama does not answer."""
        try:
            self._ollama_version = self.ollama.version()
        except Exception as e:  # noqa: BLE001
            self.event('model_version_unavailable', code=type(e).__name__)
        return getattr(self, '_ollama_version', 'unknown')

    def generate(self, job, identity, hb):
        """plan -> draft -> verify. Returns ('generated', (doc, provenance, diagnostics)) or a ('fail', body) outcome.
        Raises _LeaseLost (or Stop for a credential refusal) when the heartbeat lost the lease."""
        deadline_local = self.server_to_local(job['lease']['attempt_deadline']) - SUBMIT_RESERVE
        deadline_mono = self.monotonic() + (deadline_local - self.clock())
        if self.protocol == '2.5' and self.story_writer == 'simple':
            from .writer import Pipeline as Writer
            pipe = Writer(self.ollama, self.store, self.contract(), WORKER_VERSION, self.ollama_version(), clock=self.clock, monotonic=self.monotonic)
        elif self.protocol in STORY_PROTOCOLS:
            from .story import StoryPipeline
            pipe = StoryPipeline(self.ollama, self.store, self.contract(), WORKER_VERSION, self.ollama.version(),
                                 clock=self.clock, monotonic=self.monotonic, soft_unknown_names=self.soft_unknown_names,
                                 scenario_mode=self.story_scenario)
        else:
            pipe = Pipeline(self.ollama, self.store, self.scanner, self.caps, self.contexts, WORKER_VERSION, self.ollama.version(),
                            clock=self.clock, monotonic=self.monotonic, levels=self.levels(job),
                            soft_unknown_names=self.soft_unknown_names)

        def set_phase(p):
            hb.phase = p
        try:
            self.last_assembly = None
            doc, prov, diag = pipe.run(job, deadline_mono, set_phase, hb.cancel)
            self.last_assembly = getattr(pipe, 'assembly', None)
        except PipelineFailed as e:
            if hb.cancel.is_set():
                raise Stop('LEASE_LOST_' + str(hb.reason)) if getattr(hb, 'auth', False) else _LeaseLost(hb.reason)
            self.event('generation_failed', code=e.code, stage=e.stage, detail=_safe_detail(e.detail))
            self.last_failure = e
            fc = (e.detail.get('diagnostics') or {}).get('final_code')
            fc = fc if isinstance(fc, (list, tuple)) and len(fc) == 2 else None
            problems = pipe.problems or ([rejects.problem(fc[1], fc[0])] if fc else [rejects.problem(None, e.code)])
            if e.code == 'MODEL_UNAVAILABLE':
                # Ollama could not load the models even after the load retries (17.12, #18): not a verdict on the
                # article. Nothing is sent (no fail to human review); the lease runs out. GUARDRAILS: the VPS refunds
                # only its own faults, so the attempt still counts; attempts are saved by the warm-up before a claim.
                self.event('model_unavailable_hold', job_id=job['input']['job_id'], stage=e.stage,
                           models=sorted({c['model'] for c in (e.detail or {}).get('calls', [])}))
                return ('hold', self._fail_body(identity, e.code, e.stage, e.retryable))
            self.record_local_fail(job, e.code, e.stage, problems, pipe.rejected, pipe.events)
            return ('fail', self._fail_body(identity, e.code, e.stage, e.retryable))
        if hb.cancel.is_set():
            raise _LeaseLost(hb.reason)
        self.record_check_events(pipe.events)
        return ('generated', (doc, prov, diag))

    def local_checks(self, job, identity, doc, prov, diag):
        """Schemas + c2-facts/7 + document/4 + provenance + credentials on the proposed result. Returns ('complete'|'fail', body)."""
        story = self.protocol in STORY_PROTOCOLS
        if story:
            make = story_check.result25 if self.protocol == '2.5' else story_check.result24
            result = make(job, doc, prov, diag.get('warnings_out') or ())
        else:
            result = {'schema': 'cyberdat-content-result/2.3', 'input_sha256': job['input_sha256'],
                      'evidence_sha256': job['input']['evidence_sha256'], 'document': doc, 'provenance': prov,
                      'local_checks': dict(LOCAL_CHECK_TRUE)}
        secrets = self.transport.secrets() + [job['lease']['lease_token']]
        try:
            if story:
                check = story_check.validate_result25 if self.protocol == '2.5' else story_check.validate_result24
                check(result, job, self.schemas, self.contract(), secrets)
            else:
                validate.validate_result(result, job, self.schemas, self.scanner, self.contexts, secrets)
        except validate.Invalid as e:
            self.event('local_check_failed', code=e.code)
            fail_code = validate.to_fail_code(e.code)
            problems = [rejects.problem(None, e.code)] if story else self.explain_invalid(result, job, e.code)
            self.record_local_fail(job, fail_code, 'submitting', problems, doc)
            return ('fail', self._fail_body(identity, fail_code, 'submitting', False))
        body = {'schema': 'cyberdat-content-complete-request/' + self.protocol, 'protocol': self.protocol, 'request_id': rid(),
                'identity': identity, 'submission_id': rid(), 'result': result}
        if not self.schemas.is_valid('complete.schema.json#/$defs/request', body):
            return ('fail', self._fail_body(identity, 'LOCAL_SCHEMA_FAILED', 'submitting', False))
        said = diag.pop('told', None)                  # the next articles may not repeat these sentences (rules /4)
        if said:
            self.store.told_sentences().add(said, job['input']['brief'].get('covered_cves') or story_check.topic_keys(job['input']))
        self.last_result = {'diagnostics': diag, 'provenance': prov}
        return ('complete', body)

    def explain_invalid(self, result, job, code):
        """Field, rule and message of a refused result: the schema errors, else the first document/4 rule."""
        try:
            probs = rejects.schema_problems(self.schemas.validator('result.schema.json'), result)
            if probs:
                return [dict(p, field=p['field'].replace('/document', '', 1) if p['field'].startswith('/document/') else p['field'])
                        for p in probs]
            document4.check(result['document'], job['input']['evidence_snapshot'], self.scanner, self.contexts)
        except document4.Rejected as r:
            return [rejects.problem(r.field, r.code)]
        except Exception:  # noqa: BLE001 - diagnostics only; the refusal itself stands
            pass
        return [rejects.problem(None, code)]

    def precheck(self, complete_body):
        """VPS dry run of a prepared complete body (validate.schema.json: same identity, submission_id and result as
        complete; costs no attempt, commits nothing). Returns valid:true or raises ApiError (422 with field/claim/role,
        or SYSTEM_ERROR)."""
        body = {'schema': 'cyberdat-content-validate-request/' + self.protocol, 'protocol': self.protocol, 'request_id': rid(),
                'identity': complete_body['identity'], 'submission_id': complete_body['submission_id'],
                'result': complete_body['result']}
        return self.transport.call('validate', body)

    def finish_job(self, identity, hb, outcome):
        """Stop the heartbeat, then spool + send the outcome (or discard the work if the lease was lost)."""
        hb.stop()
        if outcome is not None and outcome[0] == 'hold':
            self.store.clear_active()
            self.event('held_not_sent', code=outcome[1]['failure']['code'])
            return {'route': 'system_error', 'disposition': 'not_sent', 'server_code': outcome[1]['failure']['code']}
        if outcome is not None and not hb.cancel.is_set():
            try:
                return self.submit(*outcome)
            except StorageError as e:
                if e.code == 'LOCAL_STORAGE_FULL':
                    self.transport.call('fail', self._fail_body(identity, 'LOCAL_STORAGE_FULL', 'submitting', False))
                raise Stop(e.code)
            finally:
                if self.store.pending() is None:
                    self.store.clear_active()
        elif hb.cancel.is_set():
            self.store.clear_active()
            self.event('work_discarded', reason=hb.reason)
        return None

    def run_job(self, job):
        identity, hb = self.begin_job(job)
        outcome = None
        try:
            outcome = self.check_job(job, identity)
            if outcome is None:
                outcome = self.generate(job, identity, hb)
                if outcome[0] == 'generated':
                    outcome = self.local_checks(job, identity, *outcome[1])
        finally:
            self.finish_job(identity, hb, outcome)

    # ---------------------------------------------------------------- loop
    def startup(self):
        removed = self.store.cleanup_journal()
        self.event('journal_cleanup', removed=removed)
        active = self.store.active()
        self.status(active['job_id'] if active else None)
        if self.store.pending() is not None:
            self.event('spool_replay')
            self.flush_pending()
        if self.store.pending() is None:
            self.store.clear_active()

    def run(self, max_iterations=None, idle_stop=False):
        self.startup()
        it = 0
        while max_iterations is None or it < max_iterations:
            it += 1
            self.store.cleanup_journal()
            if self.store.pending() is not None:
                try:
                    self.flush_pending()
                except TransportError:
                    self.sleep(self.control['poll_after_seconds'])
                    continue
            mode = self.control['mode']
            if mode == 'draining':
                self.status(None)
                raise Stop('DRAINED')
            if self.server_lease is not None:
                # a lease from before a restart that has no saved result: never regenerate it; wait for server expiry
                self.sleep(self.control['poll_after_seconds'])
                self.status(None)
                continue
            if mode == 'paused' or self.monotonic() - (self.last_status or 0) >= self.idle_status_seconds:
                self.sleep(self.control['poll_after_seconds']) if mode == 'paused' else None
                self.status(None)
                if self.control['mode'] != 'running' or self.server_lease is not None:
                    continue
            try:
                job = self.claim()
            except ApiError as e:
                if isinstance(e, AuthFailure):
                    raise Stop('AUTH_' + e.code)
                if e.code == 'KEY_EXPIRING':
                    raise Stop('KEY_EXPIRING')
                if e.code in ('RATE_LIMITED', 'CAPACITY_UNAVAILABLE', 'DATABASE_UNAVAILABLE'):
                    self.sleep(e.retry_after or 60)
                    continue
                if e.code == 'ACTIVE_JOB_EXISTS':
                    self.status(None)
                    continue
                raise Stop('CLAIM_' + e.code)
            except TransportError:
                self.sleep(self.control['poll_after_seconds'])
                continue
            if job is None:
                if self.control['mode'] == 'draining':
                    continue
                if idle_stop:
                    raise Stop('IDLE')
                self.sleep(self.control['poll_after_seconds'])
                continue
            try:
                self.run_job(job)
            except _LeaseLost as e:
                self.event('lease_lost', reason=str(e))
            if self.control['mode'] == 'draining':
                self.status(None)
                raise Stop('DRAINED')


class _LeaseLost(Exception):
    pass


_POPULAR = []


def _popular(schemas):
    if not _POPULAR:
        import json
        from pathlib import Path
        try:
            _POPULAR.append(json.loads(Path(schemas.dir, 'popular-products.json').read_text(encoding='utf-8')))
        except (OSError, ValueError, AttributeError):
            _POPULAR.append({})
    return _POPULAR[0]


def _safe_detail(detail):
    """Only codes/fields for the local event log; no text."""
    out = {}
    diag = detail.get('diagnostics') or {}
    if diag.get('final_code'):
        out['final_code'] = list(diag['final_code'])
    if diag.get('final'):
        out['fields'] = sorted({f for f, _m in diag['final']})
    if 'calls' in detail:
        out['calls'] = [(c['stage'], c['model'], c['outcome']) for c in detail['calls']]
    return out
