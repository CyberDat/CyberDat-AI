"""AI News in the step mode of n8n. The scenario stays as it is: claim, generate, verify, submit or fail, illustrate, notify. The step
record of a story carries 'ai' (its task) beside the places every step reads, so that a repeat, a restart and the finisher work as with
any other job. One run of the scenario makes the choice of the day and, if there is news, its story."""
import hashlib
import json
import re
import threading
import time

from ..article import PipelineFailed
from ..illustrate import render
from ..jsonutil import sha256_jcs
from ..transport import ApiError, AuthFailure, TransportError
from ..writer_model import Model
from .. import telegram
from . import editor, scenes, writer
from .channel import Channel

CHOICE = 900000000           # job number of a run that begins with the choice: the story has no number yet
SECONDS = 1380               # for the choice and the story; n8n waits 1500 for the step
NOTHING = 'AI_NOTHING_CHOSEN'
KINDS_RU = {'model_release': 'новая модель', 'product': 'продукт или инструмент', 'pricing': 'цены', 'research': 'исследование', 'regulation': 'закон или стандарт', 'hardware': 'железо'}
GONE = ('STALE_LEASE', 'INPUT_CHANGED', 'IDEMPOTENCY_CONFLICT')


class Steps:
    def __init__(self, runner):
        self.r = runner
        self.known = True                                # False after a 426: said once, asked again with every claim
        self.channel = Channel(runner.w.transport, runner.w.build)

    # ------------------------------------------------------------ claim
    def claim(self):
        """The step record of a new task, or None. Whatever goes wrong here is no reason to stop the worker."""
        try:
            task, reason = self.channel.claim()
        except AuthFailure:
            raise
        except (ApiError, TransportError) as e:
            if e.code != 'UNSUPPORTED_PROTOCOL' or self.known:
                self.r.w.event('ai_news_claim', code=e.code)
            self.known = e.code != 'UNSUPPORTED_PROTOCOL'
            return None
        except Exception as e:  # noqa: BLE001 - a fault of AI News never keeps Cybersecurity from its work
            self.r.w.event('ai_news_claim', code='LOCAL_ERROR', error=type(e).__name__)
            return None
        self.known = True
        if task is None:
            self.r.w.event('ai_news_claim', reason=reason)
            return None
        article = task['kind'] == 'article'
        jid = task['payload']['job_id'] if article else CHOICE + task['id']
        return {'ai': {'task': task, 'job': jid if article else None},
                'job': {'input': {'job_id': jid}, 'lease': {'attempt': task.get('try', 1), 'lease_id': 'ai-%d' % task['id'], 'expires_at': None, 'attempt_deadline': None}}, 'state': 'claimed', 'claimed_at': int(self.r.w.clock())}

    @staticmethod
    def summary(rec, base):
        task = rec['ai']['task']
        many = task['payload'].get('candidates') if task['kind'] == 'select' else task['payload']['input']['evidence_snapshot']['sources']
        return dict(base, section='ai_news', kind=task['kind'], sources=len(many), models=[], ledger_facts=0, precheck='OK', assessment=None, lease_expires_at=None, attempt_deadline=None)

    # ------------------------------------------------------------ generate
    def model(self, payload, deadline):
        from ..worker import MODELS
        key = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()
        w = self.r.w
        job = {'input_sha256': key, 'input': {'generation': {'allowed_models': [{'name': MODELS[0], 'digest': ''}], 'total_generation_seconds': SECONDS}}}
        return Model(w.ollama, w.store, w.monotonic, job, deadline, threading.Event())

    def generate(self, rec):
        """Runs in the thread of the step. Ends with the record checked: a story to send, or nothing to write."""
        w, t0 = self.r.w, time.monotonic()
        deadline = w.monotonic() + SECONDS
        try:
            if rec['ai']['task']['kind'] == 'select':
                self.choose(rec, deadline)
            if rec['ai']['task'] is None:
                return self.over(rec, NOTHING, t0)
            task = rec['ai']['task']
            model = self.model(task['payload'], deadline)
            wr = writer.Writer(model, w.contract().pref, task['payload'])
            doc = wr.run()
            ms = int((time.monotonic() - t0) * 1000)
            result = {'input_sha256': task['payload']['input_sha256'], 'document': doc, 'provenance': wr.provenance(str(w.build), ms)}
            rec.update(state='checked', verdict='PASS', code=None, title=doc['headline'], outcome=['complete', {'result': result}],
                       verify={'verdict': 'PASS', 'code': None, 'stage': 'verify', 'checks': ['document of AI News', 'numbers, versions, dates, names', 'every sentence against the source']},
                       generation={'status': 'generated', 'duration_ms': ms, 'model': model.name, **json.loads(writer.readable(doc))})
            self.r._save(rec)
        except PipelineFailed as e:
            rec['time_over'] = bool((e.detail.get('diagnostics') or {}).get('time_over'))
            self.r.gen_stats = {'time_over': rec['time_over']}
            self.over(rec, e.code if re.fullmatch(r'[A-Z][A-Z0-9_]{2,63}', str(e.code)) else 'MODEL_OUTPUT_INVALID', t0)
        except ApiError as e:
            if isinstance(e, AuthFailure):
                raise
            if e.code in GONE:
                return self.lost(rec, e.code)
            self.over(rec, e.code, t0)

    def choose(self, rec, deadline):
        """The choice goes to the server at once; what it gives next is the story of the best event."""
        task = rec['ai']['task']
        model = self.model(task['payload'], deadline)
        result = editor.choose(model, task['payload'])
        model.save()
        self.r.w.event('ai_news_choice', **json.loads(editor.readable(result['choices'], task['payload'])))
        self.channel.complete(task, result)
        after, reason = self.channel.claim()
        for _ in range(2):                               # a candidate without an answer: it is asked about once more
            if after is None or after['kind'] == 'article':
                break
            self.channel.complete(after, editor.choose(self.model(after['payload'], deadline), after['payload']))
            after, reason = self.channel.claim()
        if after is not None and after['kind'] == 'select':
            self.channel.fail(after, 'MODEL_OUTPUT_INVALID')
            after = None
        rec['ai'].update(task=after, job=after['payload']['job_id'] if after else None)
        self.r.w.event('ai_news_next', job_id=rec['ai']['job'], reason=reason)
        self.r._save(rec)
        self.r.store.drop_answers(model.input)           # until here a repeat would send the same choice again

    def over(self, rec, code, t0):
        ms = int((time.monotonic() - t0) * 1000)
        rec.update(state='checked', verdict='FAIL', code=code, outcome=['fail', {'code': code}], verify={'verdict': 'FAIL', 'code': code, 'stage': 'generate'},
                   generation={'status': 'not_run' if code == NOTHING else 'failed', 'duration_ms': ms, 'code': code, 'stage': 'generate', 'model': None})
        self.r._save(rec)

    def lost(self, rec, code):
        rec.update(state='lost', lost_reason=code)
        self.r._save(rec)
        self.r.w.event('work_discarded', reason=code)

    # ------------------------------------------------------------ submit, fail
    def send(self, rec, route):
        """complete and fail are the same request however often they are sent; a lost connection leaves the record as it is."""
        task, (_route, body) = rec['ai']['task'], rec['outcome']
        if route == 'complete':
            try:
                ack = self.channel.complete(task, body['result'])
                if ack.get('document_sha256') != sha256_jcs(body['result']['document']):
                    raise TransportError('RESPONSE_SCHEMA')
                self.r.store.drop_answers(self.model(task['payload'], 0).input)
                return self.r._done(rec, 'complete', {'version': ack['draft_version'], 'state': 'draft_ready', 'idempotent': bool(ack.get('idempotent'))})
            except AuthFailure:
                raise
            except ApiError as e:
                if e.code in GONE:
                    self.lost(rec, e.code)
                    raise
                if e.status == 429 or e.status >= 500:
                    raise
                self.r.w.event('ai_news_refused', code=e.code, field=e.field)
                rec.update(code=e.code, outcome=['fail', {'code': e.code}])
                rec['verify'] = dict(rec['verify'], verdict='FAIL', code=e.code, stage='submitting')
        if rec['code'] == NOTHING:
            rec['notified'] = True                       # a day without news is no message
            return self.r._done(rec, 'fail', {'disposition': 'nothing_to_write'})
        try:
            self.channel.fail(task, rec['code'])
        except AuthFailure:
            raise
        except ApiError as e:
            if e.code not in GONE:
                raise
        return self.r._done(rec, 'fail', {'disposition': 'returned_to_queue' if task.get('try', 1) < 3 else 'needs_owner'})

    # ------------------------------------------------------------ pictures
    def draw(self, rec, illustrator):
        """(variants, timings): as Illustrator.make, with the scenes of AI News. Drawn files stay here for a repeated upload."""
        jid, d, store = rec['ai']['job'], rec['draft'], illustrator.store
        got = store.load_illustrations(jid, d['version'])
        if got is not None and got[1].get('document_sha256') == d['document_sha256']:
            return got[0], dict(got[1]['timings'], reused_local_files=True)
        t0 = time.monotonic()
        history = store.scene_history('history-ai')
        chosen = scenes.plan(self.model({'pictures': d['document_sha256']}, self.r.w.monotonic() + 120), d['doc'], history, jid)
        illustrator.ollama.unload(illustrator.model)
        t = {'scenes_s': round(time.monotonic() - t0, 1)}
        try:
            illustrator.comfy.start()
            t1 = time.monotonic()
            variants = render(illustrator.comfy, chosen, 'ai_news', d['document_sha256'], illustrator.prefer, look='realistic', policy=illustrator.policy(), check=scenes.check)
            t['images_s'] = round(time.monotonic() - t1, 1)
            t['plate_redraws'] = sum(1 for v in variants if (v['local'].get('plate') or {}).get('redrawn'))
        finally:
            illustrator.comfy.stop()
            try:
                illustrator.ollama.warm(illustrator.model)
            except Exception:  # noqa: BLE001 - the next job loads it
                t['gemma_warm_failed'] = True
        t['total_s'] = round(time.monotonic() - t0, 1)
        store.put_scene_history([h for h in history if h.get('job_id') != jid][-9:] + [{'job_id': jid, 'settings': [s['setting'] for s in chosen]}], 'history-ai')
        illustrator.keep(jid, d['version'], d['document_sha256'], variants, t, illustrator.policy())
        return variants, t

    # ------------------------------------------------------------ Telegram
    def message(self, rec, accepted):
        url, gen, ack, jid = self.r.queue_link, rec.get('generation') or {}, rec['ack'], rec['ai']['job']
        if not accepted and rec.get('time_over'):
            return 'AI News · ⏳ Кончилось время статьи%s (%d мин), она не дописана. Gemma работала, но медленно.\nОчередь: %s' % (' #%s' % jid if jid else '', round((gen.get('duration_ms') or 0) / 60000), url)
        if not accepted:
            return 'AI News · ' + telegram.failure_message(jid or '—', ack.get('code'), (rec.get('verify') or {}).get('stage'), ack.get('disposition'), url)
        doc, task = rec['draft']['doc'], rec['ai']['task']
        first = task['payload']['input']['evidence_snapshot']['sources'][0]
        ill = rec.get('illustrations')
        return '\n'.join(['✅ AI News · Черновик готов: ' + telegram.clean(doc['headline'], 200),
                          'Вид: %s · Источник: %s' % (KINDS_RU[doc['type']], telegram.clean(first['publisher'], 60)),
                          'Пометок для проверки: %d' % len(doc['marks']) if doc['marks'] else 'Пометок для проверки нет',
                          'Модель: %s · генерация %.0f с' % (telegram.clean(gen.get('model') or '—', 40), (gen.get('duration_ms') or 0) / 1000),
                          'Задание #%s · версия %s' % (jid, ack.get('version'))] + ([telegram.illustrations_line(ill)] if ill else [])
                         + ['Черновик в админке (задание #%s): %s' % (jid, url), 'Утверждение — только в админке WordPress.'])
