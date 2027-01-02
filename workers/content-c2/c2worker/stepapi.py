"""Step mode for n8n: a local HTTP interface (127.0.0.1 only) that runs one worker phase per request.

  POST /v1/status | /v1/claim | /v1/generate | /v1/verify | /v1/submit | /v1/fail      body: {"job_id": N} (JSON)
  POST /v1/notify {"job_id": N} (after the ack) | /v1/notify_error {} (n8n error branch)   Telegram, outbound only
  Authorization: Bearer <local secret, read from the Windows Credential Manager at start>

Every step calls the existing Worker phases (worker.py: status, claim, begin_job, check_job, generate, local_checks,
finish_job/flush_pending); nothing of the protocol, the fact checker, the keys or the spool is copied here.
The job between steps lives in the encrypted spool (spool/step.bin beside pending.bin and active.bin), so any step
can be repeated after a failure without a duplicate:
  * claim while a job is held returns that job (no second claim);
  * generate / verify after they finished return the saved summary; a repeat while generate runs waits for that run;
  * submit / fail resend the saved request byte-identically (same submission_id / failure_id) until an ack.
After a restart of this process a job goes on while its server lease is live: the heartbeat resumes, a saved result is
sent, and an unfinished article continues behind the last answer of the model (storage.answers). When the lease is gone
the next claim of the same input does the same. Work nobody asks for any more is finished by Finisher (below).
Responses carry a summary only: status, duration, job id, attempt, model, fact counts and codes. Never evidence or text.
"""
import hashlib
import hmac
import http.server
import json
import logging
import os
import re
import threading
import time
from pathlib import Path

from . import article, card, daystats, story_check, watchdog
from .jsonutil import JSONRejected, loads_strict, sha256_jcs
from .storage import StorageError
from .transport import SYSTEM_ERROR, ApiError, AuthFailure, TransportError
from . import telegram
from .illustrations import UploadFailed
from .ainews.steps import Steps as AINews
from .russian import Russian
from .worker import DEFINITIVE_STALE, INPUT_UNREADABLE, MODELS, Heartbeat, Stop, Worker, _LeaseLost

log = logging.getLogger('c2worker.step')
LIVE = ('claimed', 'generating', 'generated', 'checked', 'submitting')
MAX_REQUEST = 4096
DEFAULT_PORT = 8765
ERROR_FRESH_SECONDS = 600           # notify_error uses a step error recorded at most this long ago
ERROR_REPEAT_SECONDS = 6 * 3600     # the same step+code+job is sent to Telegram at most once in this time
MAX_REPAIRS = 2                     # VPS pre-check refusals repaired before an ordinary failure
VALIDATE_TRIES = 3                  # validate calls when the VPS gives no content verdict (5xx, 429, 404, unreachable)
VALIDATE_BACKOFF = (5, 15)          # seconds before the 2nd and 3rd call (the heartbeat keeps the lease meanwhile)
HOLD_CODE = 'VPS_VALIDATE_UNAVAILABLE'
CHECKS_PAGE = ['schema', 'input_hash', 'document/8 (page_reference)', 'provenance', 'credentials', 'five checks as marks']
CHECKS_23 = ['schema', 'input_hash', 'facts c2-facts/7', 'caps c2-caps/2', 'document/4', 'context c2-context/2',
             'citations', 'style c2-style/2', 'provenance', 'credentials', 'active_content']
WARM_MODEL = MODELS[0]              # the main model is loaded before a job is claimed (fallback is not kept in memory)
WARM_BACKUP = MODELS[1]             # tried before the claim only when the main model cannot be loaded (17.12, #18)
NUM_CTX = 16384                     # common.schema.json generation parameters: num_ctx const (warm-up = job calls)
BACKUP_WARM_FRESH = 600             # a backup-only warm-up lets claims through for this long, then the main model is retried
CLAIM_WARM_WAIT = 45                # claim waits this long for a running warm-up (the n8n claim node times out at 60 s)


ATTEMPTS = 3                        # limits.json of the VPS: leases of one job before a person has to look
CLAIM_PAUSE_FILE = 'claim-pause.json'   # in the data directory: a held claim-stage refusal stops new claims
CLAIM_HOLD_CODES = ('LOCAL_SCHEMA_FAILED', 'MODEL_UNAVAILABLE')   # claim-stage refusals that are infrastructure faults
STOP_FILE = 'serve.stop'            # in the data directory: written by `c2worker serve-stop` from any session


def request_stop(root, now=False, reason='', clock=time.time):
    """Ask a running serve to stop (atomic write of STOP_FILE). mode after_job: no new claim, a held job is finished
    first; now: exit after the step in flight even with a held job (its lease then expires on the VPS)."""
    root = Path(root)
    data = {'mode': 'now' if now else 'after_job', 'reason': str(reason or '')[:200], 'at': int(clock())}
    tmp = root / (STOP_FILE + '.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    os.replace(tmp, root / STOP_FILE)
    return data


def read_stop(root):
    """The stop request in root, or None. Unreadable content still asks for a stop (mode after_job)."""
    p = Path(root) / STOP_FILE
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding='utf-8'))
        if not isinstance(data, dict):
            raise ValueError
    except (OSError, ValueError):
        data = {}
    mode = data.get('mode') if data.get('mode') in ('now', 'after_job') else 'after_job'
    at = data.get('at') if isinstance(data.get('at'), (int, float)) and not isinstance(data.get('at'), bool) else None
    return {'mode': mode, 'reason': str(data.get('reason') or '')[:200], 'at': at}


def clear_stop(root):
    try:
        (Path(root) / STOP_FILE).unlink()
    except FileNotFoundError:
        pass



def claims_paused(root):
    """The claim pause record ({job_id, reason, at}) or None."""
    p = Path(root) / CLAIM_PAUSE_FILE
    try:
        return json.loads(p.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def pause_claims(root, job_id, reason, now):
    p = Path(root) / CLAIM_PAUSE_FILE
    tmp = p.with_name('.tmp-' + p.name)
    tmp.write_text(json.dumps({'job_id': job_id, 'reason': str(reason)[:80], 'at': int(now)}), encoding='utf-8')
    os.replace(tmp, p)


def resume_claims(root):
    """Removes the pause. Returns the removed record or None."""
    rec = claims_paused(root)
    try:
        (Path(root) / CLAIM_PAUSE_FILE).unlink()
    except FileNotFoundError:
        pass
    return rec


def selfcheck_at_start(w, notifier=None, queue_link=None, run=None):
    """The contract self-check of serve start (selfcheck.py). Failure: claims paused with reason SELF_CHECK:<code>,
    event + Telegram; success removes a pause set by an earlier self-check (a claim-hold pause stays). Returns ok."""
    from . import selfcheck
    if run is None:
        run = lambda: selfcheck.run(w.protocol, w.schemas, w.contract)   # noqa: E731
    ok, code, lines = run()
    for line in lines:
        print(line, flush=True)
    root = w.store.root
    old = claims_paused(root)
    if ok:
        if old and str(old.get('reason', '')).startswith(selfcheck.SELF_CHECK_PREFIX):
            resume_claims(root)
            w.event('self_check_pause_removed', reason=old.get('reason'))
            print('claim pause of an earlier self-check removed', flush=True)
        return True
    pause_claims(root, None, selfcheck.SELF_CHECK_PREFIX + code, w.clock())
    w.event('self_check_failed', code=code)
    if notifier is not None:
        try:
            notifier.send(telegram.self_check_message(w.protocol, code, lines[-1] if lines else '', queue_link))
        except Exception:                                  # noqa: BLE001  (Telegram never blocks serve)
            pass
    return False


def keep_job_copy(store, job, event=None):
    """The claimed job in the private journal (DPAPI, owner-only, 30 days) as <t>-<job>-a<n>-c0-job.bin: the step
    record is replaced by the next claim, and an offline analysis of a failed job needs its exact input (20.12, #237).
    The lease token is not kept. Never fails the claim."""
    try:
        lease = {k: v for k, v in job['lease'].items() if 'token' not in k}
        store.journal(job['input']['job_id'], job['lease']['attempt'], 0, 'job',
                      {'job': dict(job, lease=lease), 'stage': 'job', 'messages': [], 'raw_response': None})
    except Exception as e:  # noqa: BLE001
        if event is not None:
            event('job_copy_failed', code=type(e).__name__)


def keep_result(store, rec, summary, event=None):
    """How a job ended, in the private journal as <t>-<job>-a<n>-c0-result.bin: the article as it was sent, or the failure.
    The step record that holds it is replaced by the next claim. Never fails the step."""
    try:
        _route, body = rec['outcome']
        result, inp = body.get('result') or {}, rec['job']['input']
        prov = result.get('provenance') or {}
        store.journal(inp['job_id'], rec['job']['lease']['attempt'], 0, 'result',
                      {'job_id': inp['job_id'], 'input_sha256': rec['job']['input_sha256'], 'stage': 'result',
                       'route': summary['route'], 'version': summary['version'], 'server_state': summary['server_state'],
                       'server_code': summary['server_code'], 'model': prov.get('model'), 'provenance': prov or None,
                       'document': result.get('document'), 'failure': body.get('failure')})
    except Exception as e:  # noqa: BLE001
        if event is not None:
            event('result_copy_failed', code=type(e).__name__)


class StepError(Exception):
    def __init__(self, http_status, code, detail=None):
        super().__init__(code)
        self.http_status = http_status
        self.code = code
        self.detail = detail


# Shown by n8n as the error description of the failed step (code first, then what the owner can do).
EXPLAIN = {
    'NO_JOB': 'нет взятого задания, начните с claim',
    'JOB_MISMATCH': 'job_id не совпадает с заданием в работе',
    'STEP_ORDER': 'шаг вызван не по порядку',
    'VERDICT_MISMATCH': 'вердикт проверки не позволяет этот шаг',
    'FAIL_CODE_MISMATCH': 'код отказа не совпадает с кодом проверки',
    'ALREADY_SENT_OTHER': 'по заданию уже отправлен другой итог',
    'JOB_CLOSED': 'задание уже закрыто',
    'LEASE_LOST': 'аренда задания потеряна (сеть, сон или перезагрузка); ответы модели сохранены: VPS вернёт задание в очередь, следующий запуск продолжит с того же места',
    'LEASE_ABANDONED_AFTER_RESTART': 'worker перезапускался во время генерации; повторно не генерирует, ждёт, пока VPS снимет аренду (до 3 мин), затем запустите сценарий снова',
    'SERVER_LEASE_ACTIVE': 'на VPS ещё действует аренда этого worker; запустите позже',
    'PENDING_SUBMISSION': 'есть неотправленный результат; запустите сценарий снова, он будет отправлен тем же запросом',
    'GENERATION_STILL_RUNNING': 'генерация ещё идёт; повтор шага дождётся той же генерации',
    'WORKER_HALTED': 'worker остановлен после отказа доступа или расхождения часов; нужен оператор и перезапуск worker',
    'WORKER_STOPPED': 'worker остановлен',
    'VPS_UNREACHABLE': 'VPS не ответил; результат сохранён в spool, запустите сценарий снова — уйдёт тот же запрос',
    'LOCAL_AUTH_REQUIRED': 'неверный локальный ключ в учётных данных n8n',
    'HOST_OR_ORIGIN_REFUSED': 'запрос не с разрешённого адреса',
    'MODEL_WARMING': 'основная модель ещё загружается в видеопамять; задание не взято — запустите сценарий через минуту',
    'MODEL_WARMUP_FAILED': 'Ollama не загрузила основную модель (и резервную тоже) после повторов; задание не взято, попытка не потрачена — проверьте Ollama (ollama ps, server.log) и запустите сценарий снова',
    'GENERATION_ERROR': 'внутренняя ошибка worker при генерации; на VPS ничего не отправлено, задание остаётся взятым — повтор шага generate продолжит с последнего ответа модели',
    'INTERNAL_ERROR': 'внутренняя ошибка worker; задание остаётся взятым, worker повторит шаг сам через 2 минуты',
    'KEV_CVE_MISMATCH': 'запись CISA KEV в задании относится не к целевому CVE (или не привязана к CVE); статья не генерируется, отказ LOCAL_FACT_CHECK_FAILED',
    'ILLUSTRATION_ERROR': 'картинки не нарисованы (ComfyUI / FLUX); черновик уже на VPS, повтор шага illustrate нарисует заново',
    'NO_DRAFT': 'нет принятого черновика для иллюстраций',
    'VPS_UNSUPPORTED_PROTOCOL': 'VPS не предлагает настроенный протокол (2.3: c2-facts/7, document/4; 2.5: c2-facts/14, document/8) с c2-context/2 (релиз c2-context/2@2026-12-12.1) и профилем картинок (426 или другой набор версий); worker ничего не берёт, пока на VPS не установлена версия того же контракта',
}


def explain(code, detail):
    """'CODE: fixed explanation[; причина: reason]'. The reason is only ever the worker's own error_reason() line."""
    detail = detail if isinstance(detail, dict) else {}
    reason = detail.get('reason') if isinstance(detail.get('reason'), str) else None
    if code in EXPLAIN:
        text = EXPLAIN[code]
    elif code.startswith('VPS_'):
        http_status = detail.get('http')
        if http_status in (401, 403):
            text = 'VPS отказал в доступе (%s); проверьте токен worker и Basic-учётку, неотправленный результат сохранён' % http_status
        else:
            text = 'отказ VPS (%s)' % http_status
    else:
        text = None
    parts = [p for p in (text, ('причина: ' + reason) if reason else None) if p]
    return '%s: %s' % (code, '; '.join(parts)) if parts else code


_KEY = re.compile(r'[A-Za-z_][A-Za-z0-9_/-]{0,39}')


def error_reason(exc):
    """One line about an unexpected exception without its message (a message can quote evidence or document text):
    the exception type, a KeyError key only when it is a short field name, and the innermost c2worker frame."""
    import os
    import traceback
    name = type(exc).__name__
    if isinstance(exc, KeyError) and len(exc.args) == 1 and isinstance(exc.args[0], str) and _KEY.fullmatch(exc.args[0]):
        name += " '%s'" % exc.args[0]
    where = None
    for frame in traceback.extract_tb(exc.__traceback__):
        if os.path.basename(os.path.dirname(frame.filename)) == 'c2worker':
            where = '%s:%d %s()' % (os.path.basename(frame.filename), frame.lineno, frame.name)
    return name + (' в ' + where if where else '')


def title_of(doc):
    return doc.get('headline') or doc.get('headline_hook') or doc.get('hook')


def doc_summary(doc):
    """Counts for the step summary. attack_steps and affected_table are optional even in news_explained (document/4)
    and absent in news_brief, so every optional field is read with a default."""
    return {'format': doc.get('format'), 'fact_bindings': len(doc.get('fact_bindings') or []),
            'sources_used': len(doc.get('sources') or []), 'attack_steps': len(doc.get('attack_steps') or []),
            'affected_rows': len(doc.get('affected_table') or []), 'why_it_matters': len(doc.get('why_it_matters') or []),
            'related_cve': len(doc.get('related_cve') or [])}


def with_message(out):
    """The explanation goes first at the top level and inside "error": n8n shows the first message-like key it finds."""
    text = explain(out['error']['code'], out['error']['detail'])
    return dict({'message': text}, **dict(out, error=dict({'message': text}, **out['error'])))


def _codes(pairs):
    """[(field, finding)] -> {field pattern: count}. Field paths only (indices folded to *), never finding text."""
    out = {}
    for field, _finding in pairs or []:
        key = re.sub(r'/[0-9]+(?=/|$)', '/*', str(field))
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


class StepRunner:
    def __init__(self, worker, generate_wait=1800, notifier=None, queue_link=None, illustrator=None, presubmit=True):
        # VPS validate (dry run) of the final document before every submit (pilot 5: always on in serve; False only in
        # tests of the complete route itself)
        self.presubmit = bool(presubmit)
        self.w = worker
        self.illustrator = illustrator      # illustrate.Illustrator or None (step illustrate then answers 'skipped')
        self.store = worker.store
        self.lock = threading.RLock()       # one step at a time; generation itself runs in its own thread
        self.hb = None                      # heartbeat of the held job (in this process)
        self.gen_thread = None
        self.halted = None
        self.generate_wait = generate_wait
        self.notifier = notifier            # telegram.Telegram or None (notify then answers 'skipped')
        self.queue_link = queue_link        # admin queue page on the VPS, shown in the message
        self.last_error = None              # last failed step (notify_error); in memory only
        self.error_sent = {}                # (step, code, job_id) -> time of the last error message
        self.needs_startup = False          # startup was refused by the VPS (426): retried before the next VPS step
        self.warm_thread = None             # one background load of WARM_MODEL at a time
        self.warm_result = None             # (True, ms) | (False, outcome) of the last warm-up
        self.stopping = None                # the stop request (STOP_FILE) once seen: no new claim
        self.closing = False                # set just before the HTTP server shuts down: every step refused
        self.inflight = 0                   # steps being answered right now
        self.gate = None                    # night.Gate in serve: when a new job may be taken (None: always)
        self.card = None                    # card.Card in serve: is there room for the model, is it fast (None: not asked)
        self.last_step = None               # when the last step was answered (monotonic); None: none in this process
        self.gen_stats = None               # daily statistics of the last generation (daystats: ms, rule codes)
        self._inflight_lock = threading.Lock()
        self.ai = AINews(self)              # AI News: asked for work only when Cybersecurity has none
        self.russian = Russian(self)        # the translation of a finished article for the owner

    # ---------------------------------------------------------------- stop flag
    def check_stop(self):
        """The stop request (read from STOP_FILE once, then kept), or None."""
        if self.stopping is None:
            root = getattr(self.store, 'root', None)
            s = read_stop(root) if root is not None else None
            if s is not None:
                self.stopping = s
                self.w.event('serve_stop_requested', mode=s['mode'])
                log.info('stop requested (%s): no new claim', s['mode'])
        return self.stopping

    def ready_to_exit(self):
        """True when a stop was requested and nothing is running: no step in flight, no generation, and (mode
        after_job) no held job left."""
        s = self.check_stop()
        if s is None or self.inflight or (self.gen_thread is not None and self.gen_thread.is_alive()):
            return False
        if s['mode'] == 'now':
            return True
        rec = self.store.step()
        return not (rec is not None and rec['state'] in LIVE)

    # ---------------------------------------------------------------- warm-up
    def _in_memory(self):
        """{name: context_length} in video memory ({} when Ollama does not answer)."""
        o = self.w.ollama
        try:
            if hasattr(o, 'loaded_contexts'):
                return o.loaded_contexts()
            return {m: None for m in o.loaded()}
        except Exception:
            return {}

    def warm_model(self, wait):
        """True once WARM_MODEL is in video memory with the job context (NUM_CTX). Otherwise starts (or joins) one
        background load and waits up to wait seconds; the load goes on after a timeout, so a later claim finds the model
        ready. The load retries a load failure (ollama.LOAD_RETRIES); when the main model still cannot be loaded the
        backup is tried the same way, and a claim may go ahead on it (the job then tries the main model first again).
        Neither model loaded: False, no job is claimed and no attempt is used (the VPS cannot refund one after a claim)."""
        mem = self._in_memory()
        if mem.get(WARM_MODEL, 0) in (NUM_CTX, None) and WARM_MODEL in mem:
            return True
        r = self.warm_result
        if (r and r[0] and len(r) > 2 and r[2] == WARM_BACKUP and WARM_BACKUP in mem
                and time.time() - r[3] < BACKUP_WARM_FRESH):
            return True
        t = self.warm_thread
        if t is None or not t.is_alive():
            self.warm_result = None
            t = threading.Thread(target=self._warm, daemon=True)
            self.warm_thread = t
            t.start()
        t.join(wait)
        return not t.is_alive() and bool(self.warm_result and self.warm_result[0])

    def no_room(self, wait):
        """Why the model cannot work at its usual speed now: 'full' | 'slow' | None. Before a job is taken and after the model was loaded;
        a card without room is not loaded at all. A model that does not load is no matter of this check: the claim says so."""
        if self.card is None:
            return None
        why = self.card.look()
        if why is None and self.warm_model(wait) and WARM_MODEL in self._in_memory():
            why = self.card.test(self.w.ollama, WARM_MODEL, NUM_CTX)
        return why

    def _warm(self):
        """warm_result: (True, ms, model, at) | (False, outcome, None, at)."""
        outcome = None
        for model in (WARM_MODEL, WARM_BACKUP):
            try:
                ms = self.w.ollama.warm(model, num_ctx=NUM_CTX)
            except Exception as e:
                outcome = getattr(e, 'outcome', type(e).__name__)
                self.w.event('model_warm_failed', model=model, outcome=outcome, load=getattr(e, 'load', None))
                continue
            self.warm_result = (True, ms, model, time.time())
            self.w.event('model_warmed', model=model, ms=ms)
            return
        self.warm_result = (False, outcome, None, time.time())

    # ---------------------------------------------------------------- state
    def _rec(self, job_id=None):
        rec = self.store.step()
        if rec is None or rec['state'] not in LIVE + ('done', 'abandoned', 'lost'):
            raise StepError(409, 'NO_JOB')
        if job_id is not None and rec['job']['input']['job_id'] != job_id:
            raise StepError(409, 'JOB_MISMATCH')
        return rec

    def _save(self, rec):
        self.store.put_step(rec)

    def _base(self, rec):
        job = rec['job']
        return {'job_id': job['input']['job_id'], 'attempt': job['lease']['attempt'], 'state': rec['state']}

    def _lose(self, rec, reason):
        """The lease is gone: drop the work (as the run mode does) and keep only the summary."""
        if self.hb is not None:
            self.hb.stop()
            self.hb = None
        self.store.clear_active()
        rec['state'] = 'lost'
        rec['lost_reason'] = reason
        self._save(rec)
        self.w.event('work_discarded', reason=reason)
        base = self._base(rec)
        if rec.get('ai'):
            raise StepError(409, 'LEASE_LOST', {'why': reason})
        if base['attempt'] >= ATTEMPTS and self.notifier is not None and self.notifier.chat_id is not None:      # the VPS gives it to nobody again: the owner has to know
            try:
                self.notifier.send(telegram.failure_message(base['job_id'], 'LEASE_LOST', 'worker', 'needs_human_review', self.queue_link))
            except telegram.TelegramError as e:
                self.w.event('notify_failed', job_id=base['job_id'], code=e.code)
        raise StepError(409, 'LEASE_LOST', {'why': reason})

    def _check_lease(self, rec):
        if rec.get('ai'):                                # an hour, longer than any story; the server says so when it is over
            return
        if self.hb is not None and self.hb.cancel.is_set():
            if getattr(self.hb, 'auth', False):
                self.halted = 'AUTH_' + str(self.hb.reason)
            self._lose(rec, str(self.hb.reason))
        if self.hb is None and rec['state'] in ('claimed', 'generating', 'generated', 'checked'):
            self._lose(rec, 'NO_HEARTBEAT')

    # ---------------------------------------------------------------- startup
    def startup(self):
        """Journal cleanup, status, spool replay (worker logic), then reconcile the step record with the server lease."""
        self.store.cleanup_journal()
        rec = self.store.step()
        live = rec is not None and rec['state'] in LIVE
        ai = live and rec.get('ai')                      # C2 has no lease for a story of AI News
        self.w.status(rec['job']['input']['job_id'] if live and not ai else None)
        if self.store.pending() is not None:
            self.w.event('spool_replay')
            try:
                ack = self.w.flush_pending()
            except TransportError:
                ack = None
            if ack is not None and live and rec['state'] == 'submitting':
                self._done(rec, rec['outcome'][0], ack)
                return
        if not live:
            if self.store.pending() is None:
                self.store.clear_active()
            return
        if ai:
            if rec['state'] == 'generating':
                rec['state'] = 'claimed'
                self._save(rec)
            return
        lease = self.w.server_lease
        ours = lease is not None and lease['job_id'] == rec['job']['input']['job_id'] and lease['lease_id'] == rec['job']['lease']['lease_id']
        if rec['state'] == 'submitting':
            return  # the saved request is resent by the next submit/fail step
        if not ours:
            rec['state'], rec['lost_reason'] = 'lost', 'LEASE_GONE_AFTER_RESTART'
            self.store.clear_active()
            self._save(rec)
        else:
            if rec['state'] == 'generating':
                rec['state'] = 'claimed'                 # generate starts again and finds the answers given so far
                self._save(rec)
            ident = Worker.identity_of(rec['job'])
            self.hb = Heartbeat(self.w, ident, lease['expires_at'], self.w.heartbeat_interval)
            self.hb.start()
            self.w.event('heartbeat_resumed', job_id=ident['job_id'])

    # ---------------------------------------------------------------- steps
    def step_status(self, _body):
        rec = self.store.step()
        live = rec is not None and rec['state'] in LIVE and not rec.get('ai')
        r = self.w.status(rec['job']['input']['job_id'] if live else None)
        self.halted = None                               # the key is accepted and the clock is right
        out = {'status': 'ok', 'mode': r['control']['mode'], 'poll_after_seconds': r['control']['poll_after_seconds'],
               'server_lease_job_id': (r['current_lease'] or {}).get('job_id'), 'clock_skew_seconds': round(self.w.skew, 1),
               'local_job': self._base(rec) if rec else None, 'pending_submission': self.store.pending() is not None,
               'halted': self.halted}
        return out

    def step_claim(self, _body):
        rec = self.store.step()
        if rec is not None and rec['state'] in LIVE:
            return dict(self._claim_summary(rec), status='claimed', repeated=True)
        why = self.gate.reason(fresh=60) if self.gate is not None else None
        if why:                                          # by day, or the owner is at the PC: nothing is asked, no model is loaded
            return {'status': 'no_job', 'reason': why, 'poll_after_seconds': 1800}
        pause = claims_paused(self.store.root)
        if pause is not None:
            # a job this worker could not read was held (below): no new claim until `c2worker claims resume`
            return {'status': 'no_job', 'reason': 'claims_paused', 'paused_job_id': pause.get('job_id'),
                    'paused_code': pause.get('reason'), 'poll_after_seconds': 1800}
        if self.store.pending() is not None:
            self.w.flush_pending()
            if self.store.pending() is not None:
                raise StepError(409, 'PENDING_SUBMISSION')
        r = self.w.status(None)
        if rec is not None and rec['state'] == 'abandoned':
            lease = r['current_lease']
            if lease is not None and lease['lease_id'] == rec['job']['lease']['lease_id']:
                raise StepError(409, 'LEASE_ABANDONED_AFTER_RESTART', {'job_id': lease['job_id'], 'expires_at': lease['expires_at']})
        if rec is not None:
            self.store.clear_step()
            self.store.clear_active()
        mode = r['control']['mode']
        if mode != 'running':
            return {'status': 'no_job', 'reason': mode, 'poll_after_seconds': r['control']['poll_after_seconds']}
        if r['current_lease'] is not None:
            raise StepError(409, 'SERVER_LEASE_ACTIVE', {'job_id': r['current_lease']['job_id'], 'expires_at': r['current_lease']['expires_at']})
        wait = self.gate.WARM_WAIT if self.gate is not None and self.gate.on() else CLAIM_WARM_WAIT
        if self.no_room(wait):             # the video card is taken by others, or the model crawls: the job stays where it is
            return {'status': 'no_job', 'reason': card.REASON, 'poll_after_seconds': 300}
        if not self.warm_model(wait):      # no job is taken before the main model is in memory
            if self.warm_thread is not None and self.warm_thread.is_alive():
                raise StepError(503, 'MODEL_WARMING', {'model': WARM_MODEL})
            raise StepError(503, 'MODEL_WARMUP_FAILED', {'model': WARM_MODEL, 'outcome': (self.warm_result or (None, None))[1],
                                                         'tried': [WARM_MODEL, WARM_BACKUP]})
        self.store.check_free_space()                    # a job that cannot be saved is not taken
        job = self.w.claim()
        if job is None and self.w.control['mode'] == 'running':
            rec = self.ai.claim()
            if rec is not None:
                self._save(rec)
                return dict(self._claim_summary(rec), status='claimed', repeated=False)
        if job is None:
            return {'status': 'no_job', 'reason': self.w.control['mode'] if self.w.control['mode'] != 'running' else 'queue_empty',
                    'poll_after_seconds': self.w.control['poll_after_seconds']}
        try:
            facts = telegram.job_facts(job)
        except Exception:                                  # noqa: BLE001 - an input this worker cannot read (below)
            facts = {'cve': [], 'vendor': [], 'product': []}
        rec = {'job': job, 'state': 'claimed', 'claimed_at': int(self.w.clock()), 'facts': facts}
        self._save(rec)
        keep_job_copy(self.store, job, self.w.event)
        ident, self.hb = self.w.begin_job(job)
        outcome = self.w.check_job(job, ident)
        if outcome is not None:
            code = outcome[1]['failure']['code']
            reason = getattr(self.w, 'last_invalid_code', None)
            if code in CLAIM_HOLD_CODES and outcome[0] == 'fail':      # a hold: Ollama did not answer just now, the next claim loads the model first
                # owner 20.12 (#236): a job this worker cannot read by its own schema/contract, or cannot run with its
                # local models, is an infrastructure fault, not an article problem. A fail would put it into
                # needs_human_review; instead nothing is sent (the lease expires and the VPS gives the job back to the
                # queue, counting one expired attempt) and this worker stops claiming until the owner resumes it.
                outcome = ('hold', outcome[1])
                pause_claims(self.store.root, job['input']['job_id'], reason or code, self.w.clock())
                self.w.event('claim_held', code=code, reason=reason)
            rec.update(state='checked', verdict='HOLD' if outcome[0] == 'hold' else 'FAIL', code=code, outcome=list(outcome),
                       claim_hold=claims_paused(self.store.root) is not None,
                       verify={'verdict': 'FAIL', 'code': code, 'stage': 'claim', 'reason': reason})
            self._save(rec)
        return dict(self._claim_summary(rec), status='claimed', repeated=False)

    def _claim_summary(self, rec):
        if rec.get('ai'):
            return self.ai.summary(rec, self._base(rec))
        inp = rec['job']['input']
        if rec.get('code') == INPUT_UNREADABLE:            # nothing is read from the input
            return dict(self._base(rec), lease_expires_at=rec['job']['lease']['expires_at'],
                        attempt_deadline=rec['job']['lease']['attempt_deadline'], models=[], sources=0, ledger_facts=0,
                        precheck=INPUT_UNREADABLE, assessment=None)
        snap = inp['evidence_snapshot']
        return dict(self._base(rec), lease_expires_at=rec['job']['lease']['expires_at'],
                    attempt_deadline=rec['job']['lease']['attempt_deadline'],
                    models=[m['name'] for m in inp['generation']['allowed_models']],
                    sources=len(snap['sources']), ledger_facts=len(snap.get('fact_ledger') or []),
                    precheck=rec.get('verify', {}).get('code') or 'OK',
                    assessment=(rec.get('facts') or {}).get('assessment'))

    def step_generate(self, body):
        jid = body.get('job_id')
        with self.lock:
            rec = self._rec(jid)
            if rec['state'] in ('generated', 'checked', 'submitting', 'done') and 'generation' in rec:
                return dict(rec['generation'], status=rec['generation']['status'], repeated=True, **self._base(rec))
            if rec['state'] == 'checked':      # failed before generation (job or model digests)
                return dict(self._base(rec), status='not_run', code=rec['code'], repeated=True)
            if rec['state'] == 'abandoned':
                raise StepError(409, 'LEASE_ABANDONED_AFTER_RESTART')
            if rec['state'] in ('lost', 'done'):
                raise StepError(409, 'JOB_CLOSED', {'state': rec['state']})
            t = self.gen_thread
            repeated = t is not None and t.is_alive()
            if not repeated:
                self._check_lease(rec)
                rec['state'] = 'generating'
                rec.pop('error', None)
                rec.pop('error_reason', None)
                self._save(rec)
                t = threading.Thread(target=self._generate, args=(rec,), daemon=True)
                self.gen_thread = t
                t.start()
        t.join(self.generate_wait)
        if t.is_alive():
            raise StepError(504, 'GENERATION_STILL_RUNNING')
        rec = self._rec(jid)
        if 'generation' not in rec:
            raise StepError(409, 'LEASE_LOST', {'why': rec.get('lost_reason')}) if rec['state'] == 'lost' \
                else StepError(500, rec.get('error') or 'GENERATION_ERROR',
                               {'reason': rec.get('error_reason') or 'генерация прервалась без сохранённой причины (смотрите serve.log)'})
        return dict(rec['generation'], repeated=repeated, **self._base(rec))

    def _generate(self, rec):
        if rec.get('ai'):
            self.gen_stats = None
            try:
                self.ai.generate(rec)
            except AuthFailure as e:
                self.halted = 'AUTH_' + e.code
                self._generation_error(rec, e)
            except Exception as e:  # noqa: BLE001 - as below: the job stays claimed and the step can be repeated
                self._generation_error(rec, e)
            return
        job = rec['job']
        ident = Worker.identity_of(job)
        t0 = time.monotonic()
        self.w.last_failure = None
        self.gen_stats = None
        try:
            out = self.w.generate(job, ident, self.hb)
        except _LeaseLost as e:
            try:
                self._lose(rec, str(e))
            except StepError:
                pass
            return
        except Stop as e:
            self.halted = e.reason
            try:
                self._lose(rec, e.reason)
            except StepError:
                pass
            return
        except Exception as e:  # unexpected: keep the job claimed so the step can be repeated
            self._generation_error(rec, e)
            return
        ms = int((time.monotonic() - t0) * 1000)
        try:
            self._record_generation(rec, out, ms)
        except Exception as e:  # a defect after the model calls (summary): same handling, the reason goes to n8n/Telegram
            self._generation_error(rec, e)

    def _generation_error(self, rec, e):
        log.exception('generation error')
        for key in ('generated', 'generation', 'verdict', 'code', 'outcome', 'verify', 'title', 'warnings', 'local_repairs'):
            rec.pop(key, None)
        rec.update(state='claimed', error='GENERATION_ERROR', error_reason=error_reason(e))
        self._save(rec)

    def _record_generation(self, rec, out, ms):
        if out[0] == 'generated':
            doc, prov, diag = out[1]
            self.gen_stats = {'ms': ms, 'rules': []}
            rec['generated'] = {'doc': doc, 'prov': prov, 'diag': json.loads(json.dumps(diag)),
                                'assembly': getattr(self.w, 'last_assembly', None)}
            rec['generation'] = dict({'status': 'generated', 'duration_ms': ms, 'model': prov['model'],
                                      'fallback_reason': prov['fallback_reason'], 'calls': len(prov['calls']),
                                      'tokens': prov['tokens']}, **doc_summary(doc),
                                     codes_after_draft=_codes(diag.get('after_draft')), codes_final={},
                                     local_repairs=len(diag.get('local_repairs') or []), warnings=len(diag.get('warnings') or []))
            rec['state'] = 'generated'
            rec['title'] = title_of(doc)     # for the notification only; not part of any step summary
            rec['warnings'] = diag.get('warnings') or []          # editor highlights (local; the VPS has no field yet)
            rec['local_repairs'] = [{k: r.get(k) for k in ('field', 'rule', 'used')} for r in diag.get('local_repairs') or []]
        else:
            body = out[1]
            fail = self.w.last_failure
            detail = fail.detail if fail is not None else {}
            calls = detail.get('calls', [])
            diag = detail.get('diagnostics', {})
            over = bool(diag.get('time_over'))
            self.gen_stats = {'ms': ms, 'rules': daystats._rule_codes(diag.get('final')), 'time_over': over}
            rec['time_over'] = over
            rec['generation'] = {'status': 'failed', 'duration_ms': ms, 'code': body['failure']['code'],
                                 'stage': body['failure']['stage'], 'model': calls[-1]['model'] if calls else None,
                                 'calls': len(calls), 'codes_after_draft': _codes(diag.get('after_draft')),
                                 'codes_final': _codes(diag.get('final'))}
            if out[0] == 'hold':      # models could not be loaded: nothing goes to the VPS (fail step -> _hold)
                rec['generation']['models'] = sorted({c['model'] for c in calls})
                rec.update(state='checked', verdict='HOLD', code=body['failure']['code'], outcome=['hold', body],
                           verify={'verdict': 'HOLD', 'code': body['failure']['code'], 'stage': 'generate',
                                   'codes_final': {}})
            else:
                rec.update(state='checked', verdict='FAIL', code=body['failure']['code'], outcome=['fail', body],
                           verify={'verdict': 'FAIL', 'code': body['failure']['code'], 'stage': 'generate',
                                   'codes_final': rec['generation']['codes_final']})
        self._save(rec)

    def step_verify(self, body):
        rec = self._rec(body.get('job_id'))
        if rec['state'] in ('checked', 'submitting', 'done') and 'verify' in rec:
            return dict(rec['verify'], status=rec['verify']['verdict'].lower(), repeated=True, **self._base(rec))
        if rec['state'] != 'generated':
            raise StepError(409, 'STEP_ORDER', {'state': rec['state'], 'expected': 'generated'})
        self._check_lease(rec)
        g = rec['generated']
        job = rec['job']
        route, req = self.w.local_checks(job, Worker.identity_of(job), g['doc'], g['prov'], g['diag'])
        ledger = job['input']['evidence_snapshot'].get('fact_ledger') or []
        pre = None
        if route == 'complete' and self.presubmit:
            req, pre = self._presubmit(rec, req)
            if req is None and pre['state'] == 'unavailable':
                route = 'hold'    # no verdict from validate: neither complete nor fail goes to the VPS
            elif req is None:     # refused after the repairs: an ordinary failure (no draft, attempt used by the fail)
                route = 'fail'
                req = self.w._fail_body(Worker.identity_of(job), 'LOCAL_FACT_CHECK_FAILED', 'submitting', False)
        if route == 'complete':
            v = {'verdict': 'PASS', 'code': None, 'stage': 'verify', 'fact_bindings': len(req['result']['document'].get('fact_bindings') or req['result']['document'].get('attributions') or []),
                 'ledger_facts': len(ledger), 'checks': CHECKS_PAGE if story_check.is_page(req['result']['document']) else CHECKS_23}
        elif route == 'hold':
            v = {'verdict': 'HOLD', 'code': HOLD_CODE, 'stage': 'vps_precheck', 'ledger_facts': len(ledger)}
        else:
            v = {'verdict': 'FAIL', 'code': req['failure']['code'], 'stage': 'vps_precheck' if pre else 'verify',
                 'ledger_facts': len(ledger)}
        if pre is not None:
            v['precheck'] = pre
            if pre['state'] == 'pass' and pre['repairs']:
                rec['title'] = title_of(req['result']['document'])
        rec.update(state='checked', verdict=v['verdict'], code=v['code'], outcome=[route, req], verify=v)
        rec.pop('generated', None)   # the prepared request now holds the document
        self._save(rec)
        return dict(v, status=v['verdict'].lower(), repeated=False, **self._base(rec))

    def _presubmit(self, rec, req):
        """VPS validate of the final document before submit. Returns (complete body or None, summary).

        * valid: the body goes to submit as it is.
        * 422 refusal: the refused final result is kept locally (rejected/, 7 days). Document 8 is judged by the same code
          on both sides: a refusal is one. 2.3: the attribution named by field + claim + role is removed without a model
          call, then the full local check and validate run again; at most MAX_REPAIRS times, then an ordinary failure.
        * no content verdict (SYSTEM_ERROR, 5xx, 429, 404, unreachable): validate is called again (VALIDATE_TRIES in
          all, never again after SYSTEM_ERROR); still none -> state 'unavailable': nothing is submitted (pilot 5)."""
        job = rec['job']
        g = rec['generated']
        deny, repairs = [], []
        tries = 0
        while True:
            reason = None
            try:
                self.w.precheck(req)                     # valid:true (schema-checked) or ApiError
                return req, {'state': 'pass', 'repairs': len(repairs), 'repaired': repairs}
            except AuthFailure:
                raise
            except ApiError as e:
                if e.code in DEFINITIVE_STALE:           # the job is not ours any more: that is an answer
                    self._lose(rec, e.code)
                if e.code == SYSTEM_ERROR:
                    reason, final = 'SYSTEM_ERROR (HTTP %s)' % e.status, True
                elif e.status != 422:
                    reason, final = 'VPS_%s (HTTP %s)' % (e.code, e.status), False
                else:
                    vio = {'code': e.code, 'field': e.field, 'claim': e.claim, 'role': e.role}
            except TransportError as e:
                reason, final = 'VPS_UNREACHABLE (%s)' % e.code, False
            if reason is not None:
                tries += 1
                if not final and tries < VALIDATE_TRIES:
                    self.w.event('precheck_retry', reason=reason, round=tries)
                    self.w.sleep(VALIDATE_BACKOFF[tries - 1])
                    continue
                self.w.event('precheck_unavailable', reason=reason, tries=tries)
                return None, {'state': 'unavailable', 'reason': reason, 'tries': tries, 'repairs': len(repairs)}
            tries = 0
            out = dict(vio, state='reject', repairs=len(repairs), repaired=repairs)
            self.w.event('precheck_reject', round=len(repairs), **vio)
            self.w.keep_refused(job, 'vps_validate', vio, req['result'])
            if len(repairs) >= MAX_REPAIRS:
                return None, out
            if not (vio['field'] and vio['claim'] and vio['role']) or not g.get('assembly'):      # document 8 always
                return None, out
            d = {'field': vio['field'], 'claim': vio['claim'], 'role': vio['role']}
            if d in deny:
                return None, dict(out, why='same_refusal_after_repair')
            deny.append(d)
            doc = article.reassemble(job, self.w.contexts, self.w.caps, self.w.scanner, g['assembly'], deny)
            if doc is None:
                return None, dict(out, why='section_invalid_without_attribution')
            route, req2 = self.w.local_checks(job, Worker.identity_of(job), doc, g['prov'], g['diag'])
            if route != 'complete':
                return None, dict(out, why='local_check_failed_after_repair', local_code=req2['failure']['code'])
            repairs.append(d)
            req = req2

    def step_submit(self, body):
        return self._send(body, 'complete')

    def step_fail(self, body):
        return self._send(body, 'fail')

    def _send(self, body, route):
        rec = self._rec(body.get('job_id'))
        if rec['state'] == 'done':
            sent = rec['ack']['route']
            if sent == 'system_error':      # a held job ends on the n8n fail branch; a VPS SYSTEM_ERROR on complete
                sent = 'fail' if rec['ack'].get('disposition') == 'not_sent' else 'complete'
            if sent != route:
                raise StepError(409, 'ALREADY_SENT_OTHER', {'route': rec['ack']['route']})
            return dict(rec['ack'], status='sent', repeated=True, **self._base(rec))
        if rec['state'] not in ('checked', 'submitting'):
            raise StepError(409, 'STEP_ORDER', {'state': rec['state'], 'expected': 'checked'})
        if rec['outcome'][0] == 'hold':
            if route != 'fail':
                raise StepError(409, 'VERDICT_MISMATCH', {'verdict': rec['verdict'], 'code': rec.get('code')})
            if body.get('code') not in (None, rec['code']):
                raise StepError(409, 'FAIL_CODE_MISMATCH', {'code': rec['code']})
            return self._hold(rec)
        if rec['outcome'][0] != route:
            raise StepError(409, 'VERDICT_MISMATCH', {'verdict': rec['verdict'], 'code': rec.get('code')})
        if route == 'fail' and body.get('code') not in (None, rec['code']):
            raise StepError(409, 'FAIL_CODE_MISMATCH', {'code': rec['code']})
        if rec.get('ai'):
            return self.ai.send(rec, route)
        repeated = rec['state'] == 'submitting'
        if not repeated:
            self._check_lease(rec)
            rec['state'] = 'submitting'
            self._save(rec)
            ident = Worker.identity_of(rec['job'])
            hb, self.hb = self.hb, None
            ack = self.w.finish_job(ident, hb, tuple(rec['outcome']))
        else:
            if self.store.pending() is None:             # killed before the request was saved or after its ack: the same request again, the VPS knows it by its id
                self.store.put_pending(*rec['outcome'])
            ack = self.w.flush_pending()
            if self.store.pending() is None:
                self.store.clear_active()
        if ack is None:   # finish_job sends nothing when the heartbeat lost the lease in the meantime
            self._lose(rec, 'LEASE_LOST_BEFORE_SUBMIT')
        if 'discarded' in ack:
            rec['state'], rec['lost_reason'] = 'lost', ack['discarded']
            self._save(rec)
            raise StepError(409, 'VPS_' + ack['discarded'])
        return self._done(rec, route, ack, repeated)

    def _hold(self, rec):
        """validate gave no verdict: nothing goes to the VPS. No complete (never submit without a verdict) and no fail
        (a fail would send a good article to human review). The heartbeat stops and the server lease expires; the VPS
        counts that as an expired attempt (a worker cannot refund an attempt: GUARDRAILS system_error)."""
        if self.hb is not None:
            self.hb.stop()
            self.hb = None
        self.store.clear_active()
        self.w.event('held_not_sent', code=rec['code'])
        return self._done(rec, 'system_error', {'disposition': 'not_sent', 'server_code': rec['code']})

    def _done(self, rec, route, ack, repeated=False):
        if ack.get('sent_route') == 'fail' and route == 'complete':
            # the VPS refused the article (422) and the worker reported a fail instead: the job ends as a failure
            route = 'fail'
            rec['code'] = ack.get('fail_code')
            rec['verify'] = dict(rec.get('verify') or {}, stage='submitting', server_code=ack.get('server_code'))
        elif ack.get('system_error') and route == 'complete':
            # a confirmed VPS fault: the VPS refunded the attempt and holds the job; neither a draft nor a failure
            route = 'system_error'
        summary = {'route': route, 'version': ack.get('version'), 'idempotent': ack.get('idempotent'),
                   'server_state': ack.get('state'), 'disposition': ack.get('disposition'),
                   'attempts_used': ack.get('attempts_used'), 'next_attempt_at': ack.get('next_attempt_at'),
                   'code': rec.get('code') if route == 'fail' else None,
                   'server_code': ack.get('server_code')}
        if route == 'complete' and rec.get('outcome') and ack.get('version') is not None:
            doc = rec['outcome'][1]['result']['document']
            # kept (encrypted) for the illustrate step: the accepted document version and its JCS hash
            rec['draft'] = {'doc': doc, 'document_sha256': sha256_jcs(doc), 'version': ack['version']}
        if rec.get('outcome') and not rec.get('ai'):
            keep_result(self.store, rec, summary, self.w.event)
        rec.update(state='done', ack=summary, done_at=int(self.w.clock()))
        rec.pop('outcome', None)
        self._save(rec)
        return dict(summary, status='sent', repeated=repeated, **self._base(rec))

    # ---------------------------------------------------------------- illustrations (after submit, before notify)
    def step_illustrate(self, body):
        """c2-illustrations/1: scenes (Gemma) -> unload Gemma -> FLUX 3 Klein via 127.0.0.1 ComfyUI -> montage ->
        hero + social files -> prepare / PUT (sha256) / commit. The drawn files stay local; a repeat after a failed
        upload re-uploads them without redrawing. Never selects or approves. Answers counts and timings only."""
        rec = self._rec(body.get('job_id'))
        if rec['state'] == 'done' and rec['ack']['route'] in ('fail', 'system_error'):
            # n8n calls illustrate after submit; when the VPS refused the article (or failed itself) there is no draft
            return dict(self._base(rec), status='skipped',
                        reason='no_accepted_draft' if rec['ack']['route'] == 'fail' else 'vps_system_error',
                        server_code=rec['ack'].get('server_code'), repeated=False)
        if rec['state'] != 'done' or rec['ack']['route'] != 'complete':
            raise StepError(409, 'STEP_ORDER', {'state': rec['state'], 'expected': 'done (complete)'})
        base = self._base(rec)
        prev = rec.get('illustrations')
        if prev and prev.get('state') == 'ready':
            return dict(base, status='uploaded', repeated=True, **prev)
        if self.illustrator is None:
            return dict(base, status='skipped', reason='illustrations_not_configured', repeated=False)
        d = rec.get('draft')
        if not d:
            raise StepError(409, 'NO_DRAFT')
        jid = rec['ai']['job'] if rec.get('ai') else base['job_id']
        inp = rec['job']['input']
        topic = inp.get('topic') or (inp.get('evidence_snapshot') or {}).get('topic') or {}
        names = [topic.get('product') or '', topic.get('vendor') or '']
        snap = inp.get('evidence_snapshot') or {}
        if story_check.is_investigation(inp):             # no product and no vendor in the topic: the names the picture must not write
            names = [*(topic.get('names') or []), snap['sources'][0]['publisher']['name']]
            topic = {'product': title_of(d['doc']), 'vendor': ''}
        ctx = [(s.get('context_provenance') or {}).get('key') for s in snap.get('sources') or []
               if s.get('role') == 'cyberdat_context']
        try:
            variants, timings = self.ai.draw(rec, self.illustrator) if rec.get('ai') else self.illustrator.make(jid, d['version'], d['doc'], d['document_sha256'], names, topic=topic,
                                                      context_keys=[k for k in ctx if k], attacked=any(s.get('role') == 'cisa_kev' for s in snap.get('sources') or []))
        except (StorageError, StepError):
            raise
        except Exception as e:  # noqa: BLE001 - ComfyUI / image errors: the draft is already on the VPS, nothing is lost
            self.w.event('illustrations_failed', job_id=jid, reason=error_reason(e))
            rec['illustrations'] = {'state': 'not_drawn', 'code': 'ILLUSTRATION_ERROR'}
            self._save(rec)
            raise StepError(503, 'ILLUSTRATION_ERROR', {'reason': error_reason(e)})
        summary = {'variants': len(variants), 'section_style': variants[0]['section_style'],
                   'look': variants[0].get('local', {}).get('look'), 'policy': variants[0].get('local', {}).get('policy'),
                   'scenes_from_model': sum(1 for v in variants if v.get('local', {}).get('source') == 'gemma'),
                   'scene_rewrites': (timings.get('scenes') or {}).get('rewrites'),
                   'plate_redraws': timings.get('plate_redraws'),
                   'timings': {k: v for k, v in timings.items() if k.endswith('_s')}}
        try:
            up = self.illustrator.upload(jid, d['version'], d['document_sha256'], variants)
            summary.update(state='ready', batch_id=up['batch_id'], batches=up['batches'], files=up['puts'],
                           upload_s=up['seconds'], reprepared=up['reprepared'])
        except UploadFailed as e:
            summary.update(state='not_uploaded', code=e.code, batches=e.batches)
        rec['illustrations'] = summary
        self._save(rec)
        self.w.event('illustrations', job_id=jid, state=summary['state'], variants=summary['variants'],
                     code=summary.get('code'))
        return dict(base, status='uploaded' if summary['state'] == 'ready' else 'not_uploaded', repeated=False, **summary)

    # ---------------------------------------------------------------- dispatch
    def step_notify(self, body):
        """Telegram message after submit/fail was acknowledged. Never fails the job: problems are logged and answered
        with status notify_failed / skipped (HTTP 200). A repeat after a sent message sends nothing."""
        rec = self._rec(body.get('job_id'))
        if rec['state'] != 'done':
            raise StepError(409, 'STEP_ORDER', {'state': rec['state'], 'expected': 'done'})
        base = self._base(rec)
        if rec.get('notified'):
            return dict(base, status='already_sent', repeated=True)
        if self.notifier is None or self.notifier.chat_id is None:
            return dict(base, status='skipped', reason='telegram_not_configured', repeated=False)
        ack, gen = rec['ack'], rec.get('generation') or {}
        jid = base['job_id']
        accepted = ack['route'] == 'complete' and ack.get('version') is not None
        if accepted and (rec.get('illustrations') or {}).get('state') == 'ready' and self.russian.tells(rec['ai']['job'] if rec.get('ai') else jid):
            rec['notified'] = True           # the server sends the whole article with its buttons as soon as it has the cover
            self._save(rec)
            return dict(base, status='skipped', reason='server_sends', repeated=False)
        if rec.get('ai'):
            text = self.ai.message(rec, accepted)
        elif ack['route'] == 'system_error' and ack.get('disposition') == 'not_sent' and rec.get('claim_hold'):
            text = telegram.claim_hold_message(jid, ack.get('server_code'), (rec.get('verify') or {}).get('reason'), self.queue_link)
        elif ack['route'] == 'system_error' and ack.get('disposition') == 'not_sent' and rec.get('time_over'):
            text = telegram.time_over_message(jid, gen.get('duration_ms'), self.queue_link)
        elif ack['route'] == 'system_error' and ack.get('disposition') == 'not_sent' and ack.get('server_code') == 'MODEL_UNAVAILABLE':
            text = telegram.model_held_message(jid, gen.get('models') or [], self.queue_link)
        elif ack['route'] == 'system_error' and ack.get('disposition') == 'not_sent':
            text = telegram.held_message(jid, ((rec.get('verify') or {}).get('precheck') or {}).get('reason'), self.queue_link)
        elif ack['route'] == 'system_error':
            text = telegram.system_error_message(jid, ack.get('server_code'), self.queue_link)
        elif ack.get('code') == INPUT_UNREADABLE:
            text = telegram.input_unreadable_message(jid, (rec.get('verify') or {}).get('reason'), ack.get('disposition'),
                                                     self.w.build, self.queue_link)
        elif accepted:      # "draft ready" only after the VPS accepted the article and returned its version
            text = telegram.draft_message(jid, ack.get('version'), rec.get('title') or '—', rec.get('facts') or
                                          telegram.job_facts(rec['job']), gen.get('model'), gen.get('duration_ms'),
                                          self.queue_link)
        else:
            # the model stage (plan/draft/verify) when generation failed, otherwise the step that decided the failure
            stage = gen.get('stage') if gen.get('status') == 'failed' else (rec.get('verify') or {}).get('stage')
            text = telegram.failure_message(jid, ack.get('code'), stage, ack.get('disposition'), self.queue_link,
                                            server_code=ack.get('server_code'))
        text = '\n'.join([text] + telegram.precheck_lines((rec.get('verify') or {}).get('precheck'))
                          + (telegram.warning_lines(rec.get('warnings'), rec.get('local_repairs')) if accepted else []))
        try:
            self.notifier.send(text)
        except telegram.TelegramError as e:
            self.w.event('notify_failed', job_id=jid, code=e.code)
            return dict(base, status='notify_failed', code=e.code, repeated=False)
        rec['notified'] = True
        self._save(rec)
        self.w.event('notified', job_id=jid, route=ack['route'])
        return dict(base, status='sent', kind='draft' if accepted else 'failure', repeated=False)

    # ---------------------------------------------------------------- the owner's Russian text (russian.py)
    def step_translate(self, body):
        """One article: the one named, or the freshest draft that waits for its translation. Never an error of a job."""
        job = body.get('job_id')
        if job is not None and (type(job) is not int or job < 1):
            raise StepError(400, 'JOB_ID')
        return dict(self.russian.step(job), repeated=False)

    def _remember_error(self, name, code, detail):
        """The last failed step, for notify_error. Only the step name, the code, the HTTP status of a VPS refusal and
        the local job id are kept; nothing from the request of n8n is used in the message."""
        try:
            rec = self.store.step()
        except StorageError:
            rec = None
        detail = detail if isinstance(detail, dict) else {}
        reason = detail.get('reason') if code in ('GENERATION_ERROR', 'ILLUSTRATION_ERROR', 'INTERNAL_ERROR') else None   # only the worker's own error_reason()
        self.last_error = {'step': name, 'code': code, 'http': detail.get('http'), 'reason': reason,
                           'job_id': rec['job']['input']['job_id'] if rec else None, 'at': self.w.clock(), 'notified': False}

    def step_notify_error(self, _body):
        """Telegram message after a step of the scenario ended with an error (n8n error branch). Uses the error this
        process recorded in the last ERROR_FRESH_SECONDS; without one (n8n timeout, worker restarted) a generic notice.
        The same step+code+job is sent at most once per ERROR_REPEAT_SECONDS, so a scheduled run that fails every
        30 minutes does not flood the chat. Never an HTTP error itself (n8n keeps going to its Stop and Error)."""
        now = self.w.clock()
        e = self.last_error
        if e is not None and now - e['at'] <= ERROR_FRESH_SECONDS:
            step, code, jid = e['step'], e['code'], e['job_id']
            text = explain(code, {'http': e['http'], 'reason': e.get('reason')})
            if e['notified']:
                return {'error_step': step, 'error_code': code, 'job_id': jid, 'error_message': text,
                        'status': 'already_sent', 'repeated': True}
        else:
            e = None
            step, code, jid = 'n8n', 'NO_WORKER_CODE', None
            text = 'NO_WORKER_CODE: шаг завершился ошибкой без кода worker (таймаут n8n или worker перезапускался); смотрите Executions в n8n'
        base = {'error_step': step, 'error_code': code, 'job_id': jid, 'error_message': text}
        key = (step, code, jid)
        last = self.error_sent.get(key)
        if last is not None and now - last < ERROR_REPEAT_SECONDS:
            if e is not None:
                e['notified'] = True
            return dict(base, status='suppressed_repeat', repeated=True)
        if self.notifier is None or self.notifier.chat_id is None:
            return dict(base, status='skipped', reason='telegram_not_configured', repeated=False)
        try:
            self.notifier.send(telegram.error_message(jid, step, code, text, self.queue_link))
        except telegram.TelegramError as err:
            self.w.event('notify_failed', job_id=jid, code=err.code)
            return dict(base, status='notify_failed', code=err.code, repeated=False)
        if e is not None:
            e['notified'] = True
        self.error_sent[key] = now
        self.w.event('notified', job_id=jid, route='error', code=code)
        return dict(base, status='sent', kind='error', repeated=False)

    STEPS = ('status', 'claim', 'generate', 'verify', 'submit', 'fail', 'illustrate', 'notify', 'notify_error')
    NOTIFY_STEPS = ('notify', 'notify_error')

    def run_step(self, name, body):
        """Returns (http_status, response dict). Errors keep a safe code and a reason; never a secret or text."""
        t0 = time.monotonic()
        watch_root = getattr(self.store, 'root', None)
        if watch_root is not None:
            watchdog.record_step(watch_root, name, 'start')
        with self._inflight_lock:
            self.inflight += 1
        try:
            if self.closing:
                raise StepError(503, 'WORKER_STOPPING', {'mode': (self.stopping or {}).get('mode')})
            if name == 'claim' and self.check_stop():
                raise StepError(503, 'WORKER_STOPPING', {'mode': self.stopping['mode'], 'why': 'stop requested: no new job'})
            if name == 'claim':
                self.halted = None                       # asked again: a wrong clock or key stops it anew in status()
            if self.halted and name not in ('status',) + self.NOTIFY_STEPS:
                raise StepError(503, 'WORKER_HALTED', {'why': self.halted})
            if self.needs_startup and name not in self.NOTIFY_STEPS:
                with self.lock:
                    self.startup()          # spool replay and lease reconciliation first, as at a normal start
                    self.needs_startup = False
            if name == 'generate':
                out = self.step_generate(body)
            else:
                with self.lock:
                    out = getattr(self, 'step_' + name)(body)
            status = 200
        except StepError as e:
            status, out = e.http_status, {'status': 'error', 'error': {'code': e.code, 'detail': e.detail}}
        except AuthFailure as e:
            self.halted = 'AUTH_' + e.code
            status, out = 502, {'status': 'error', 'error': {'code': 'VPS_' + e.code, 'detail': {'http': e.status, 'action': 'operator: check the worker token / Basic account; pending result kept'}}}
        except ApiError as e:
            status, out = 502, {'status': 'error', 'error': {'code': 'VPS_' + e.code, 'detail': {'http': e.status, 'retry_after': e.retry_after}}}
        except TransportError as e:
            status, out = 504, {'status': 'error', 'error': {'code': 'VPS_UNREACHABLE', 'detail': {'why': e.code, 'pending_kept': self.store.pending() is not None}}}
        except StorageError as e:
            status, out = 507, {'status': 'error', 'error': {'code': e.code, 'detail': None}}
        except Stop as e:
            self.halted = e.reason
            status, out = 503, {'status': 'error', 'error': {'code': 'WORKER_STOPPED', 'detail': {'why': e.reason}}}
        except Exception as e:  # noqa: BLE001 - a defect in a step: the job stays held, the answer says where it was
            log.exception('step %s', name)
            status, out = 500, {'status': 'error', 'error': {'code': 'INTERNAL_ERROR', 'detail': {'reason': error_reason(e)}}}
        finally:
            with self._inflight_lock:
                self.inflight -= 1
            self.last_step = time.monotonic()
        if status != 200:
            if name not in self.NOTIFY_STEPS:
                self._remember_error(name, out['error']['code'], out['error']['detail'])
            out = with_message(out)
        out = dict(out, step=name, duration_ms=int((time.monotonic() - t0) * 1000))
        if watch_root is not None:
            watchdog.record_step(watch_root, name, 'done', out)
            extra = dict(self.gen_stats or {}) if name == 'generate' else {}
            extra.update(job=(body or {}).get('job_id') if isinstance(body, dict) else None)
            daystats.record(watch_root, name, status, out, extra)
        log.info('step %s -> %s %s %s', name, status, out.get('status'), (out.get('error') or {}).get('code', ''))
        return status, out


class Finisher(threading.Thread):
    """Held work nobody asks for any more goes on by itself: n8n ended its run with an error, or this process was started
    again in the middle of a job. It asks for the same steps as n8n, one at a time. It never claims: a new job, and one
    whose lease was lost, comes with the next run of n8n."""
    QUIET = 120                         # seconds without a step before it takes over (n8n leaves no gap between two steps)
    LONGEST = 900
    LATE = 6 * 3600                     # pictures and the message still make sense this long after the draft

    def __init__(self, runner, interval=15, monotonic=time.monotonic):
        super().__init__(daemon=True)
        self.r, self.interval, self.monotonic = runner, interval, monotonic
        self.failed, self.tried, self.answer = 0, None, None

    def next_step(self):
        if self.r.needs_startup or self.r.halted:
            return 'status'
        rec = self.r.store.step()
        if rec is None:
            return None
        if rec['state'] in LIVE:
            return {'claimed': 'generate', 'generating': 'generate', 'generated': 'verify'}.get(rec['state']) or \
                ('submit' if rec['outcome'][0] == 'complete' else 'fail')
        if rec['state'] != 'done' or rec.get('notified') or self.r.w.clock() - rec.get('done_at', 0) > self.LATE:
            return None
        if rec['ack']['route'] == 'complete' and rec.get('draft') and 'illustrations' not in rec and self.r.illustrator is not None:
            return 'illustrate'
        return 'notify' if self.r.notifier is not None and self.r.notifier.chat_id is not None else None

    def tick(self):
        """The name of the step it has done, or None."""
        r = self.r
        if r.inflight or r.closing or r.check_stop() and r.stopping['mode'] == 'now':
            return None
        mine = self.tried is not None and self.tried == r.last_step      # the last step was its own: the next one follows at once
        wait = 0 if mine and not self.failed else min(self.QUIET * 2 ** self.failed, self.LONGEST)
        if r.last_step is not None and self.monotonic() - r.last_step < wait:
            return None
        name = self.next_step()
        if name is None:
            self.failed = 0
            return None
        rec = r.store.step()
        r.w.event('finisher', step=name)
        self.answer = status, _out = r.run_step(name, {'job_id': rec['job']['input']['job_id']} if rec is not None and name != 'status' else {})
        self.failed = 0 if status == 200 else self.failed + 1
        self.tried = r.last_step
        return name

    def run(self):
        while True:
            done = None
            try:
                done = self.tick()
            except Exception:  # noqa: BLE001 - it only helps; whatever happens, the next round comes
                log.exception('finisher')
            if done is None:
                time.sleep(self.interval)


class StepServer:
    """127.0.0.1-only HTTP front of a StepRunner. Bearer secret (constant-time), Host allow-list, no browser origins."""

    def __init__(self, runner, secret, port=DEFAULT_PORT):
        value = secret.reveal()
        if len(value) < 32:
            raise ValueError('STEP_SECRET_TOO_SHORT')
        self._digest = hashlib.sha256(('Bearer ' + value).encode('utf-8')).digest()
        self.runner = runner
        self.port = port
        self.httpd = None
        self.thread = None                  # serve(block=False): the thread of serve_forever

    def authorized(self, header):
        return hmac.compare_digest(hashlib.sha256((header or '').encode('utf-8')).digest(), self._digest)

    def handle(self, method, path, headers, raw):
        hosts = {'127.0.0.1:%d' % self.port, 'localhost:%d' % self.port, 'host.docker.internal:%d' % self.port}
        if headers.get('Host') not in hosts or headers.get('Origin'):
            return 403, {'status': 'error', 'error': {'code': 'HOST_OR_ORIGIN_REFUSED', 'detail': None}}
        if not self.authorized(headers.get('Authorization')):
            return 401, {'status': 'error', 'error': {'code': 'LOCAL_AUTH_REQUIRED', 'detail': None}}
        name = path[len('/v1/'):] if path.startswith('/v1/') else None
        if name not in StepRunner.STEPS:
            return 404, {'status': 'error', 'error': {'code': 'NO_SUCH_STEP', 'detail': {'steps': list(StepRunner.STEPS)}}}
        if method != 'POST':
            return 405, {'status': 'error', 'error': {'code': 'POST_REQUIRED', 'detail': None}}
        if len(raw) > MAX_REQUEST:
            return 413, {'status': 'error', 'error': {'code': 'REQUEST_TOO_LARGE', 'detail': None}}
        try:
            body = loads_strict(raw) if raw.strip() else {}
        except JSONRejected:
            return 400, {'status': 'error', 'error': {'code': 'INVALID_JSON', 'detail': None}}
        if not isinstance(body, dict) or set(body) - {'job_id', 'code'} or \
                ('job_id' in body and (not isinstance(body['job_id'], int) or isinstance(body['job_id'], bool))) or \
                ('code' in body and not (body['code'] is None or isinstance(body['code'], str) and len(body['code']) <= 64)):
            return 400, {'status': 'error', 'error': {'code': 'INVALID_REQUEST', 'detail': {'allowed': ['job_id', 'code']}}}
        if name in ('generate', 'verify', 'submit', 'fail', 'illustrate', 'notify') and 'job_id' not in body:
            return 400, {'status': 'error', 'error': {'code': 'JOB_ID_REQUIRED', 'detail': None}}
        return self.runner.run_step(name, body)

    def respond(self, method, path, headers, raw):
        status, out = self.handle(method, path, headers, raw)
        if status != 200 and 'message' not in out:
            out = with_message(out)
        return status, out

    def serve(self, block=True):
        srv = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            server_version = 'c2worker-step'
            sys_version = ''

            def _go(self):
                n = int(self.headers.get('Content-Length') or 0)
                raw = self.rfile.read(min(n, MAX_REQUEST + 1)) if n else b''
                status, out = srv.respond(self.command, self.path, self.headers, raw)
                data = json.dumps(out, ensure_ascii=False).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_GET = do_PUT = do_DELETE = _go

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', self.port), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        if block:
            self.httpd.serve_forever()
        else:
            self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
            self.thread.start()
        return 'http://127.0.0.1:%d' % self.port

    def watch_stop(self, interval=2.0):
        """Background check of the stop flag: once the runner is ready to exit, every new step is refused and the HTTP
        server stops (serve() then returns in the main thread)."""
        def loop():
            while self.httpd is not None:
                if self.runner.ready_to_exit():
                    self.runner.closing = True
                    while self.runner.inflight:     # a request that started just before is answered first
                        time.sleep(0.05)
                    self.httpd.shutdown()
                    return
                time.sleep(interval)
        t = threading.Thread(target=loop, daemon=True)
        t.start()
        return t

    def shutdown(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
