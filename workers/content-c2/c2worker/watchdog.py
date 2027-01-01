"""Watchdog for the automatic pipeline (python -m c2worker watchdog; a scheduled task runs it every 15 minutes).

Outbound only: it reads local state, asks local services on 127.0.0.1 and sends a plain-text Telegram message. It never
claims, never calls the VPS and accepts no commands.

Reasons:
  docker_down          `docker info` fails
  n8n_down             http://127.0.0.1:5678/healthz is not 200
  schedule_paused      the C2 workflow is unpublished and `c2worker schedule off` recorded a manual pause
                       (schedule.json): one message, then silence until it is published again, except one reminder a
                       day at 09:00 local time
  n8n_schedule_off     the C2 workflow is unpublished and nobody recorded a pause (unexpected)
  schedule_no_calls    `schedule on` was run (n8n restarted, workflow active) but no worker step started within 35 minutes:
                       n8n does not run the schedule; the message names the likely cause
  schedule_still_running `schedule off` was run but the workflow is active again, or a new claim arrived more than
                       5 minutes after the stop
  n8n_workflow_differs the workflow in n8n differs from n8n/content-c2.workflow.json (install was not run)
  n8n_silent           n8n has not called the worker for more than 60 minutes and the VPS was last seen handing out
                       jobs (mode running). Not reported while Docker or n8n is down or the schedule is off: that
                       reason already says why nothing runs. The status contract has no queue counter and the watchdog
                       must not claim, so the queue is judged from the last status/claim answers serve saw (watch.json).
  ollama_down          http://127.0.0.1:11434/api/version does not answer
  model_load_failing   Ollama answers but cannot load a model: at least MODEL_FAIL_MIN load failures within
                       MODEL_FAIL_WINDOW_S and no successful load after the last one (serve records every load failure
                       and success in watch.json: model name, time, 'http_5xx' / 'no_connection'). Emergency
                       (17.12: gemma4:31b failed to load with a CUDA error in about half of the loads)
  comfy_missing        the portable ComfyUI (python_embeded, ComfyUI/main.py) or the workflow file is missing
                       (ComfyUI itself runs only while images are drawn: the worker starts and stops it)
  comfy_failed         the last image step failed inside ComfyUI (ILLUSTRATION_ERROR caused by ComfyError: did not
                       start, exited, node errors, timeout) less than 24 hours ago
  images_failed        the last image step failed for another reason (ILLUSTRATION_ERROR, not ComfyUI), < 24 hours ago
  images_vps_refused   no images because the VPS refused the article (illustrate skipped, no_accepted_draft, with the
                       VPS code): one message per job, never "check ComfyUI"; without a VPS code nothing is said
  serve_down           the worker step API on 127.0.0.1:<step_port> does not answer

Sleep + wake mode: while a wake session (wake.py) is still bringing the services up after a timer wake (state
'starting', at most 15 minutes) the pass is skipped: Docker and n8n coming back from sleep are not an alarm.

Night mode (nightmode.py): Docker, n8n and the schedule are not looked at, and there are no evening statistics (serve sends one
message in the morning). Instead:
  night_silent         it is night, and serve has not asked for a job for more than an hour although it neither writes nor has
                       a reason to wait (the owner is at the PC, the queue is paused). Sent at once, also in the quiet hours

Sending (state in watchdog-state.json):
  * one message per pass, one line per reason; a reason that is still present is repeated at most every 6 hours;
  * quiet hours 23:00-07:00 local time: nothing is sent, except an emergency - docker_down, serve_down, ollama_down,
    comfy_missing or comfy_failed while the schedule is on and the queue is not known to be empty (the last claim
    serve saw handed out a job or failed; not no_job). Held reasons go out at 07:00 if still present;
  * when a reported reason is gone: one "восстановлено: ..." line. None for a one-off event, none when the cause was
    replaced by its explanation (an unexpected schedule-off later recorded as a manual pause, a silence explained by
    the pause), none when an image failure merely aged out without a successful image step. A reason that could not
    be checked in this pass (n8n reasons while Docker is down) stays open, never "recovered".

watch.json is written by serve (record_step) with times, step names, statuses and codes only: no text, no secret.
"""
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import n8nsync, nightmode
from .telegram import clean

WATCH_FILE = 'watch.json'
STATE_FILE = 'watchdog-state.json'
SCHEDULE_FILE = 'schedule.json'
WAKE_SESSION_FILE = 'wake-session.json'   # written by `c2worker session` (wake.py)
WAKE_WARMUP_S = 15 * 60                 # no pass while a wake session is bringing the services up
SILENT_S = 3600
FIRST_CALL_S = 35 * 60          # the schedule runs every 30 min: the first call must come within 35 min of `on`
STOP_GRACE_S = 5 * 60           # after `off`: a step already in flight may still finish; a new claim later is an alarm
REPEAT_S = 6 * 3600
IMAGE_FAIL_WINDOW_S = 24 * 3600
MODEL_FAIL_WINDOW_S = 2 * 3600       # load failures counted in this window
MODEL_FAIL_MIN = 3                   # one failed call with its two retries is already 3
MODEL_FAIL_KEEP = 20                 # failures kept in watch.json
QUIET_FROM, QUIET_TO = 23, 7          # local hours, [23:00, 07:00)
REMINDER_HOUR = 9                     # the daily reminder about a manual pause
STATS_HOUR = 21                       # the evening day statistics (daystats), once a day from this local hour

EMERGENCY = ('docker_down', 'serve_down', 'ollama_down', 'model_load_failing', 'comfy_missing', 'comfy_failed')
EVENTS = ('images_vps_refused',)      # one message per key, no repeat, no "recovered"
N8N_REASONS = ('n8n_down', 'schedule_paused', 'n8n_schedule_off', 'n8n_workflow_differs', 'n8n_silent',
               'schedule_no_calls', 'schedule_still_running')

TEXT = {
    'docker_down': 'Docker не отвечает (docker info). n8n без Docker не работает.',
    'n8n_down': 'n8n не отвечает на 127.0.0.1:5678/healthz.',
    'schedule_paused': 'Расписание n8n выключено вручную ({at}{why}). Сторож больше не пишет об этом до включения; '
                       'напоминание раз в день в 09:00.',
    'schedule_reminder': 'Напоминание: расписание n8n всё ещё выключено вручную (с {at}{why}).',
    'n8n_schedule_off': 'Сценарий n8n выключен, паузы никто не заказывал: расписание каждые 30 минут не работает.',
    'schedule_no_calls': 'Расписание включено в {at}, но n8n не вызывает worker уже {minutes} мин: {why}.',
    'schedule_still_running': 'Расписание выключено в {at}, но {what}: n8n продолжает работать по расписанию.',
    'n8n_workflow_differs': 'Сценарий в n8n отличается от файла в репозитории: запустите python -m c2worker install.',
    'n8n_silent': 'n8n не вызывал worker {minutes} мин (последний шаг: {step} в {at}); VPS: {mode}, последний claim: {claim}.',
    'ollama_down': 'Ollama не отвечает на 127.0.0.1:11434.',
    'model_load_failing': 'Ollama не может загрузить модель: {count} сбоев загрузки за {hours} ч ({models}; последний в {at}, '
                          '{why}). Задания уходят на резервную модель или не берутся; проверьте Ollama (server.log).',
    'comfy_missing': 'ComfyUI не найден ({what}): картинки не будут нарисованы.',
    'comfy_failed': 'ComfyUI упал при генерации картинок ({why}, {at}): проверьте ComfyUI.',
    'images_failed': 'Картинки не нарисованы ({code}: {why}, {at}). ComfyUI тут ни при чём.',
    'images_vps_refused': 'Картинки не рисовались: VPS не принял статью #{job} ({code}).',
    'serve_down': 'Worker (serve) не отвечает на 127.0.0.1:{port}: задания не обрабатываются.',
    'night_silent': 'Сейчас ночь, но worker уже {minutes} мин не спрашивает новые задания, и причины для ожидания нет.',
}

RECOVERED = {
    'docker_down': 'Docker снова отвечает.',
    'n8n_down': 'n8n снова отвечает.',
    'schedule_paused': 'расписание n8n снова включено.',
    'n8n_schedule_off': 'расписание n8n снова включено.',
    'schedule_no_calls': 'n8n вызвал worker в {first}: расписание работает.',
    'schedule_still_running': 'расписание остановлено: n8n больше не вызывает worker.',
    'n8n_workflow_differs': 'сценарий в n8n снова совпадает с репозиторием.',
    'n8n_silent': 'n8n снова вызывает worker.',
    'ollama_down': 'Ollama снова отвечает.',
    'model_load_failing': 'модели снова загружаются ({model} в {at}).',
    'comfy_missing': 'ComfyUI снова на месте.',
    'comfy_failed': 'картинки снова рисуются (#{job}).',
    'images_failed': 'картинки снова рисуются (#{job}).',
    'serve_down': 'worker (serve) снова отвечает.',
    'night_silent': 'worker снова спрашивает задания.',
}


def _atomic_json(path, obj):
    path = Path(path)
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding='utf-8')
    os.replace(tmp, path)


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------- serve side
def record_step(root, name, phase, out=None, now=None):
    """Called by serve around every step: phase 'start' before, 'done' after (out = the step answer). Never raises."""
    try:
        now = int(now if now is not None else time.time())
        path = Path(root) / WATCH_FILE
        w = read_json(path)
        if phase == 'startup':
            w['serve_started_at'] = now
        elif phase == 'start':
            w['step_started_at'], w['step_in_flight'] = now, name
            if name == 'illustrate':
                w['illustrate_job'] = None
        else:
            out = out or {}
            err = out.get('error') or {}
            w.update(last_step=name, last_step_at=now, last_status=out.get('status'), step_in_flight=None)
            if out.get('job_id'):
                w['last_job'] = out['job_id']
            if name == 'status' and out.get('mode'):
                w['mode'] = out['mode']
            if name == 'claim':
                w['last_claim'] = {'at': now, 'status': out.get('status'), 'reason': out.get('reason'),
                                   'code': err.get('code')}
                if out.get('status') == 'no_job' and out.get('reason') in ('paused', 'draining'):
                    w['mode'] = out['reason']
            if name == 'illustrate':
                why = (err.get('detail') or {}).get('reason') if isinstance(err.get('detail'), dict) else None
                w['last_illustrate'] = {'at': now, 'status': out.get('status'), 'code': err.get('code') or out.get('code'),
                                        'reason': out.get('reason') or why, 'server_code': out.get('server_code'),
                                        'job': out.get('job_id') or w.get('last_job')}
        _atomic_json(path, w)
    except Exception:  # noqa: BLE001 - the watch file must never break a step
        pass


# ---------------------------------------------------------------- manual pause
def record_model_load(root, model, ok, reason=None, now=None):
    """Called by serve (Ollama.on_load) after every model load failure and every successful call or warm-up. Only the
    model name, the time and a short code are written. Never raises."""
    try:
        now = int(now if now is not None else time.time())
        path = Path(root) / WATCH_FILE
        w = read_json(path)
        if ok:
            last = w.get('model_load_ok') or {}
            fails = w.get('model_load_failures') or []
            if fails and (last.get('at') or 0) <= fails[-1].get('at', 0) or now - (last.get('at') or 0) > 300:
                w['model_load_ok'] = {'at': now, 'model': model}       # written after a failure, else every 5 min
            else:
                return
        else:
            fails = (w.get('model_load_failures') or []) + [{'at': now, 'model': model, 'why': reason or '—'}]
            w['model_load_failures'] = fails[-MODEL_FAIL_KEEP:]
        _atomic_json(path, w)
    except Exception:  # noqa: BLE001 - the watch file must never break a model call
        pass


def model_load_reason(watch, now, localtime=time.localtime):
    """(text, key) when loads keep failing, else None."""
    fails = [f for f in watch.get('model_load_failures') or [] if now - (f.get('at') or 0) < MODEL_FAIL_WINDOW_S]
    ok_at = (watch.get('model_load_ok') or {}).get('at') or 0
    if len(fails) < MODEL_FAIL_MIN or ok_at > fails[-1]['at']:
        return None
    models = ', '.join(sorted({f.get('model') or '?' for f in fails}))
    return (TEXT['model_load_failing'].format(count=len(fails), hours=MODEL_FAIL_WINDOW_S // 3600, models=models,
                                              at=_hm(fails[-1]['at'], localtime), why=fails[-1].get('why') or '—'),
            None)


def record_schedule(root, state, reason=None, now=None):
    """`c2worker schedule off|on` (and install) write the owner's intent next to watch.json. For `on`, the time by which
    the first worker call must arrive; for `off`, the stop is checked against later claims. Returns the record."""
    at = int(now if now is not None else time.time())
    rec = {'state': state, 'at': at, 'reason': (reason or '')[:200] or None}
    if state == 'on':
        rec.update(expect_call_by=at + FIRST_CALL_S, first_call_at=None)
    _atomic_json(Path(root) / SCHEDULE_FILE, rec)
    return rec


# ---------------------------------------------------------------- probes
def http_status(url, timeout=5):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(url, method='GET'), timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:  # noqa: BLE001
        return None


class Probes:
    """Real checks; tests replace this object."""

    def __init__(self, step_port, comfy_root, comfy_workflow, repo_file=n8nsync.REPO_FILE, docker=None):
        self.step_port, self.comfy_root, self.comfy_workflow = step_port, Path(comfy_root), Path(comfy_workflow)
        self.repo_file = repo_file
        self.docker = docker or n8nsync.Docker()

    def docker_ok(self):
        try:
            n8nsync.run(['docker', 'info', '--format', '{{.ServerVersion}}'], timeout=30)
            return True
        except Exception:  # noqa: BLE001
            return False

    def n8n_ok(self):
        return http_status('http://127.0.0.1:5678/healthz') == 200

    def n8n_workflow(self):
        """(active, in_sync) or None when the export fails."""
        try:
            wf = self.docker.export(n8nsync.WORKFLOW_ID)
            repo = json.loads(Path(self.repo_file).read_text(encoding='utf-8'))
            return bool(wf.get('active')), n8nsync.digest(wf) == n8nsync.digest(repo)
        except Exception:  # noqa: BLE001
            return None

    def ollama_ok(self):
        return http_status('http://127.0.0.1:11434/api/version') == 200

    def comfy_missing(self):
        miss = [str(p) for p in (self.comfy_root / 'python_embeded' / 'python.exe', self.comfy_root / 'ComfyUI' / 'main.py',
                                 self.comfy_workflow) if not p.is_file()]
        return ', '.join(Path(m).name for m in miss) or None

    def serve_ok(self):
        return http_status('http://127.0.0.1:%d/v1/status' % self.step_port) is not None   # 401 without the secret = up


# ---------------------------------------------------------------- decision
def _hm(ts, localtime=time.localtime):
    return time.strftime('%H:%M', localtime(ts)) if ts else '—'


def _dm_hm(ts, localtime=time.localtime):
    return time.strftime('%d.%m %H:%M', localtime(ts)) if ts else '—'


class Check:
    """What one pass saw: found {reason: (text, key)}, reasons it could not check, reasons explained away."""

    def __init__(self):
        self.found, self.unchecked, self.explained = {}, set(), set()
        self.schedule_on = None          # True / False / None (not known in this pass)
        self.pause = None                # schedule.json of a manual pause in force
        self.first_call = None           # first worker step seen after `schedule on` (to record in schedule.json)

    def add(self, reason, text, key=None):
        self.found[reason] = (text, key)


def _illustration_reason(li, now, localtime):
    """(reason, text, key) for the last image step, or None. Only a ComfyError is a ComfyUI problem."""
    if not li:
        return None
    at = li.get('at') or 0
    if li.get('status') == 'skipped' and li.get('reason') == 'no_accepted_draft':
        if li.get('server_code') and now - at < IMAGE_FAIL_WINDOW_S:      # only a real VPS refusal code
            return ('images_vps_refused', TEXT['images_vps_refused'].format(job=li.get('job') or '?', code=li['server_code']),
                    '%s@%s' % (li.get('job'), at))
        return None
    if li.get('status') == 'error' and li.get('code') == 'ILLUSTRATION_ERROR' and now - at < IMAGE_FAIL_WINDOW_S:
        why = li.get('reason') or 'причина не записана'
        if why.startswith('ComfyError'):
            return 'comfy_failed', TEXT['comfy_failed'].format(why=why, at=_hm(at, localtime)), None
        return 'images_failed', TEXT['images_failed'].format(code=li['code'], why=why, at=_hm(at, localtime)), None
    return None


def night_silent(watch, state, cfg, now, localtime=time.localtime):
    """(text, key) when serve is silent in the night without a reason, else None. state: night.json."""
    key = nightmode.key(now, cfg, localtime)
    if key is None or nightmode.key(now - SILENT_S, cfg, localtime) != key:       # by day, or the first hour
        return None
    if state.get('waiting') in ('owner_present', 'paused', 'video_memory') and now - (state.get('waiting_at') or 0) <= SILENT_S:
        return None
    if (watch.get('mode') or 'running') != 'running':
        return None
    last = max([state.get('asked_at') or 0] + [watch.get(k) or 0 for k in ('last_step_at', 'step_started_at', 'serve_started_at')])
    return (TEXT['night_silent'].format(minutes=int((now - last) // 60)), None) if last and now - last > SILENT_S else None


def check(probes, watch, schedule, now, illustrations_on=True, localtime=time.localtime, night=None):
    c = Check()
    if night is not None:                    # (settings, night.json)
        c.explained.update(('docker_down',) + N8N_REASONS)
    elif not probes.docker_ok():
        c.add('docker_down', TEXT['docker_down'])
        c.unchecked.update(N8N_REASONS)
    elif not probes.n8n_ok():
        c.add('n8n_down', TEXT['n8n_down'])
        c.unchecked.update(r for r in N8N_REASONS if r != 'n8n_down')
    else:
        wf = probes.n8n_workflow()
        if wf is None:
            c.unchecked.update(('schedule_paused', 'n8n_schedule_off', 'n8n_workflow_differs'))
        else:
            active, in_sync = wf
            c.schedule_on = active
            sched = schedule or {}
            if not active:
                if sched.get('state') == 'off':
                    c.pause = schedule
                    c.add('schedule_paused', None)          # text chosen in run(): first message or reminder
                    c.explained.add('n8n_schedule_off')
                else:
                    c.add('n8n_schedule_off', TEXT['n8n_schedule_off'])
                    c.explained.add('schedule_paused')
            elif sched.get('state') == 'off':
                # stopped by the command, active again: the stop did not hold (or someone enabled it by hand)
                c.add('schedule_still_running', TEXT['schedule_still_running'].format(
                    at=_dm_hm(sched.get('at'), localtime), what='сценарий в n8n снова активен'))
                c.explained.add('schedule_paused')
            if not in_sync:
                c.add('n8n_workflow_differs', TEXT['n8n_workflow_differs'])
    if not probes.ollama_ok():
        c.add('ollama_down', TEXT['ollama_down'])
    else:
        ml = model_load_reason(watch, now, localtime)
        if ml:
            c.add('model_load_failing', *ml)
    if illustrations_on:
        miss = probes.comfy_missing()
        if miss:
            c.add('comfy_missing', TEXT['comfy_missing'].format(what=miss))
    il = _illustration_reason(watch.get('last_illustrate') or {}, now, localtime)
    if il and (illustrations_on or il[0] == 'images_vps_refused'):
        c.add(*il)
    if not probes.serve_ok():
        c.add('serve_down', TEXT['serve_down'].format(port=probes.step_port))
    elif night is not None:
        silent = night_silent(watch, night[1], night[0], now, localtime)
        if silent:
            c.add('night_silent', *silent)
    if night is not None:
        return c
    sched = schedule or {}
    activity = max(watch.get('step_started_at') or 0, watch.get('last_step_at') or 0)
    if sched.get('state') == 'on' and sched.get('expect_call_by') and 'schedule_no_calls' not in c.unchecked:
        if activity > (sched.get('at') or 0):
            c.first_call = sched.get('first_call_at') or activity
        elif now <= sched['expect_call_by']:
            c.explained.add('n8n_silent')            # just switched on: the first call is not due yet
        elif c.schedule_on is True:
            if not probes.serve_ok():
                why = 'worker (serve) не отвечает на 127.0.0.1:%d' % probes.step_port
            else:
                why = ('n8n не запускает сценарий по расписанию (таймер не зарегистрирован или сценарий падает до '
                       'вызова worker); выполните schedule on ещё раз и посмотрите выполнения в n8n')
            c.add('schedule_no_calls', TEXT['schedule_no_calls'].format(
                at=_dm_hm(sched.get('at'), localtime), minutes=int((now - sched['at']) // 60), why=why))
            c.explained.add('n8n_silent')
    if sched.get('state') == 'off' and c.schedule_on is False:
        lc = watch.get('last_claim') or {}
        if (lc.get('at') or 0) > (sched.get('at') or 0) + STOP_GRACE_S:
            c.add('schedule_still_running', TEXT['schedule_still_running'].format(
                at=_dm_hm(sched.get('at'), localtime), what='в %s пришёл новый claim' % _hm(lc.get('at'), localtime)))
    # n8n silent: only when n8n is up and the schedule is on; otherwise the reason above already explains the silence
    if 'n8n_silent' in c.unchecked or 'n8n_silent' in c.explained:
        pass
    elif c.schedule_on is False:
        c.explained.add('n8n_silent')
    else:
        last = max(watch.get('last_step_at') or 0, watch.get('step_started_at') or 0, watch.get('serve_started_at') or 0)
        in_flight = watch.get('step_in_flight') and (watch.get('step_started_at') or 0) >= (watch.get('last_step_at') or 0)
        mode = watch.get('mode') or 'running'
        if last and not in_flight and now - last > SILENT_S and mode == 'running':
            lc = watch.get('last_claim') or {}
            claim = '%s%s в %s' % (lc.get('status') or '—', ' (%s)' % (lc.get('reason') or lc.get('code'))
                                   if lc.get('reason') or lc.get('code') else '', _hm(lc.get('at'), localtime)) if lc else '—'
            c.add('n8n_silent', TEXT['n8n_silent'].format(minutes=int((now - last) // 60), step=watch.get('last_step') or '—',
                                                          at=_hm(watch.get('last_step_at'), localtime), mode=mode, claim=claim))
    return c


def findings(probes, watch, now, illustrations_on=True, schedule=None, localtime=time.localtime):
    """[(reason, text)] for everything wrong right now (the pause shown as its first message)."""
    c = check(probes, watch, schedule, now, illustrations_on, localtime)
    return [(r, t if t is not None else _pause_text('schedule_paused', c.pause, localtime)) for r, (t, _k) in c.found.items()]


def _pause_text(kind, pause, localtime):
    why = (pause or {}).get('reason')
    return TEXT[kind].format(at=_dm_hm((pause or {}).get('at'), localtime), why=': ' + why if why else '')


def quiet(now, localtime=time.localtime):
    h = localtime(now).tm_hour
    return h >= QUIET_FROM or h < QUIET_TO


def queue_may_wait(watch):
    """The status contract has no queue counter: the queue counts as not empty when the VPS was last seen running and
    the last claim serve saw handed out a job or failed (anything but no_job)."""
    lc = watch.get('last_claim') or {}
    return (watch.get('mode') or 'running') == 'running' and bool(lc) and lc.get('status') != 'no_job'


def _migrate(state):
    """watchdog-state.json of the first version kept only sent_at per reason."""
    if 'open' not in state:
        state['open'] = {r: {'sent_at': int(t), 'first_at': int(t), 'key': None}
                         for r, t in (state.get('sent_at') or {}).items() if t}
    state.pop('sent_at', None)
    return state


def run(root, probes, send, now=None, illustrations_on=True, log=print, localtime=time.localtime, night_cfg=None):
    """One watchdog pass. send(text) delivers one Telegram message (raises on failure). Returns a summary dict."""
    now = int(now if now is not None else time.time())
    root = Path(root)
    sess = read_json(root / WAKE_SESSION_FILE)
    if sess.get('state') == 'starting' and 0 <= now - int(sess.get('started_at') or 0) < WAKE_WARMUP_S:
        log('watchdog %s: skipped, a wake session is bringing the services up (since %s)' % (
            time.strftime('%Y-%m-%d %H:%M:%S', localtime(now)), _hm(sess.get('started_at'), localtime)))
        return {'found': [], 'sent': [], 'held_back': [], 'recovered': [], 'closed': [], 'send_error': None,
                'quiet': quiet(now, localtime), 'skipped': 'wake_session'}
    watch = read_json(root / WATCH_FILE)
    schedule = read_json(root / SCHEDULE_FILE)
    state = _migrate(read_json(root / STATE_FILE))
    opened = state['open']
    events = state.setdefault('events_sent', {})
    night = (night_cfg or nightmode.DEFAULTS, read_json(root / nightmode.STATE_FILE)) if nightmode.is_on(root) else None
    c = check(probes, watch, schedule, now, illustrations_on, localtime, night)
    if c.first_call and not schedule.get('first_call_at'):
        _atomic_json(root / SCHEDULE_FILE, dict(schedule, first_call_at=int(c.first_call)))   # `schedule status` shows it
    schedule_on = c.schedule_on if c.schedule_on is not None else state.get('last_schedule_on')
    is_quiet = quiet(now, localtime)
    emergency_ok = (night is not None or bool(schedule_on)) and queue_may_wait(watch)
    today = time.strftime('%Y-%m-%d', localtime(now))

    lines, sent_reasons, held, recovered = [], [], [], []
    for reason, (text, key) in c.found.items():
        o = opened.get(reason)
        if reason in EVENTS:
            due = key not in events
        elif reason == 'schedule_paused':
            if o is None or o.get('key') != (c.pause or {}).get('at'):
                due, text = True, _pause_text('schedule_paused', c.pause, localtime)
            else:
                due = localtime(now).tm_hour >= REMINDER_HOUR and (o.get('reminded_on') or '') < today
                text = _pause_text('schedule_reminder', c.pause, localtime)
            key = (c.pause or {}).get('at')
        else:
            due = o is None or now - int(o.get('sent_at') or 0) >= REPEAT_S
        if due and is_quiet and reason != 'night_silent' and not (reason in EMERGENCY and emergency_ok):
            due = False
        if due:
            lines.append((reason, text, key))
        else:
            held.append(reason)
    gone = [r for r in opened if r not in c.found and r not in c.unchecked]
    rec_lines = []
    for r in gone:
        o = opened[r]
        text = None
        if r not in c.explained and r in RECOVERED:
            if r == 'schedule_no_calls':
                text = RECOVERED[r].format(first=_hm(c.first_call, localtime)) if c.first_call else None
            elif r == 'model_load_failing':
                ok = watch.get('model_load_ok') or {}
                text = RECOVERED[r].format(model=ok.get('model') or '?', at=_hm(ok.get('at'), localtime)) if ok.get('at') else None
            elif r in ('comfy_failed', 'images_failed'):
                li = watch.get('last_illustrate') or {}
                if li.get('status') == 'uploaded' and (li.get('at') or 0) > int(o.get('sent_at') or 0):
                    text = RECOVERED[r].format(job=li.get('job') or '?')
            else:
                text = RECOVERED[r]
        if text is None:
            recovered.append((r, None))                  # closed without a message
        elif not is_quiet or r in EMERGENCY:
            recovered.append((r, text))
            rec_lines.append(text)
        # else: a quiet-hours recovery of a non-emergency waits for 07:00 (stays open)
    result = {'found': list(c.found), 'sent': [], 'held_back': held, 'recovered': [r for r, t in recovered if t],
              'closed': [r for r, t in recovered if not t], 'send_error': None, 'quiet': is_quiet}
    for r, t in recovered:
        if t is None:
            opened.pop(r, None)
    body = ['• ' + clean(t, 400) for _r, t, _k in lines] + ['• восстановлено: ' + clean(t, 300) for t in rec_lines]
    if body:
        try:
            send('CyberDat C2 — сторож (ПК):\n' + '\n'.join(body))
            for r, _t, k in lines:
                if r in EVENTS:
                    events[k] = now
                    continue
                o = opened.get(r)
                if o is None or o.get('key') != k:            # new reason (or a new pause): starts over
                    o = opened[r] = {'first_at': now, 'key': k}
                o['sent_at'] = now
                if r == 'schedule_paused':
                    o['reminded_on'] = today
            for r, t in recovered:
                if t:
                    opened.pop(r, None)
            result['sent'] = [r for r, _t, _k in lines]
        except Exception as e:  # noqa: BLE001 - kept unsent: the next pass tries again
            result['send_error'] = getattr(e, 'code', type(e).__name__)
            result['recovered'] = []
    result['stats'] = evening_stats(root, send, state, now, schedule_on, localtime) if night is None else None
    if len(events) > 50:
        for k in sorted(events, key=events.get)[:-50]:
            events.pop(k)
    if c.schedule_on is not None:
        state['last_schedule_on'] = c.schedule_on
    state.update(open=opened, last_run_at=now, last_found=result['found'])
    _atomic_json(root / STATE_FILE, state)
    log('watchdog %s: found=%s sent=%s held_back=%s recovered=%s closed=%s%s%s' % (
        time.strftime('%Y-%m-%d %H:%M:%S', localtime(now)), result['found'] or '-', result['sent'] or '-', held or '-',
        result['recovered'] or '-', result['closed'] or '-', ' quiet' if is_quiet else '',
        ' send_error=%s' % result['send_error'] if result['send_error'] else ''))
    return result


def evening_stats(root, send, state, now, schedule_on, localtime=time.localtime):
    """Once a day from STATS_HOUR (before the quiet hours): the short day statistics, when a job was claimed that day
    or the schedule is on (a day without jobs while the flow runs is news too). Returns 'sent', 'none', the send error
    code or None (not due)."""
    from . import daystats
    today = time.strftime('%Y-%m-%d', localtime(now))
    if localtime(now).tm_hour < STATS_HOUR or quiet(now, localtime) or state.get('stats_sent_on') == today:
        return None
    return _day_stats(root, send, state, today, schedule_on, localtime)


def _day_stats(root, send, state, today, schedule_on, localtime):
    from . import daystats
    s = daystats.summary(daystats.load(root), today, localtime)
    s['sleep_cancelled'] = daystats.sleep_cancellations(root, today, localtime)
    if not s['claimed'] and not schedule_on:
        state['stats_sent_on'] = today
        return 'none'
    try:
        send(daystats.telegram_text(s))
    except Exception as e:  # noqa: BLE001 - the next pass tries again
        return getattr(e, 'code', type(e).__name__)
    state['stats_sent_on'] = today
    return 'sent'


def stats_before_sleep(root, send, now, schedule_on, localtime=time.localtime):
    """Sleep + wake mode: the PC is usually asleep at STATS_HOUR, so the last wake session of the day sends the day
    statistics right before it suspends the PC, and records stats_sent_on in the watchdog state so that the watchdog
    does not send them again. Not in the quiet hours, at most once a day; returns like evening_stats."""
    today = time.strftime('%Y-%m-%d', localtime(now))
    state = _migrate(read_json(root / STATE_FILE))
    if quiet(now, localtime) or state.get('stats_sent_on') == today:
        return None
    r = _day_stats(root, send, state, today, schedule_on, localtime)
    if r in ('sent', 'none'):
        fresh = _migrate(read_json(root / STATE_FILE))     # a watchdog pass may have written meanwhile
        fresh['stats_sent_on'] = today
        _atomic_json(root / STATE_FILE, fresh)
    return r


TASK_NAME = 'CyberDat C2 watchdog'


def task_script(python, workdir, config, log_file, every_min=15):
    """PowerShell that (re)registers the watchdog task for the current user: every 15 minutes, hidden, no console."""
    q = lambda s: "'" + str(s).replace("'", "''") + "'"   # noqa: E731
    args = '-X utf8 -B -m c2worker watchdog --config "%s" --log "%s"' % (config, log_file)
    return ('$a = New-ScheduledTaskAction -Execute %s -Argument %s -WorkingDirectory %s; '
            '$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes %d); '
            '$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew '
            '-ExecutionTimeLimit (New-TimeSpan -Minutes 10); '
            'Register-ScheduledTask -TaskName %s -Action $a -Trigger $t -Settings $s -Force | Out-Null'
            % (q(python), q(args), q(workdir), every_min, q(TASK_NAME)))
