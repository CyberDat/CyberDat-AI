"""Watchdog for the automatic pipeline (python -m c2worker watchdog; a scheduled task runs it every 15 minutes).

Outbound only: it reads local state, asks local services on 127.0.0.1 and sends a plain-text Telegram message. It never
claims, never calls the VPS and accepts no commands.

Reasons (each at most once per hour, the time of the last message per reason is kept in watchdog-state.json):
  docker_down          `docker info` fails
  n8n_down             http://127.0.0.1:5678/healthz is not 200
  n8n_schedule_off     the C2 workflow in n8n is not published (the 30-minute schedule does not run)
  n8n_workflow_differs the workflow in n8n differs from n8n/content-c2.workflow.json (install was not run)
  n8n_silent           n8n has not called the worker for more than 60 minutes and the VPS was last seen handing out
                       jobs (mode running). The status contract has no queue counter and the watchdog must not claim,
                       so "jobs may be waiting" is judged from the last status/claim answers serve saw (watch.json).
  ollama_down          http://127.0.0.1:11434/api/version does not answer
  comfy_missing        the portable ComfyUI (python_embeded, ComfyUI/main.py) or the workflow file is missing
                       (ComfyUI itself runs only while images are drawn: the worker starts and stops it)
  comfy_failed         the last image step failed (ILLUSTRATION_ERROR) less than 24 hours ago
  serve_down           the worker step API on 127.0.0.1:<step_port> does not answer

watch.json is written by serve (record_step) with times, step names and statuses only: no text, no secret.
"""
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import n8nsync
from .telegram import clean

WATCH_FILE = 'watch.json'
STATE_FILE = 'watchdog-state.json'
SILENT_S = 3600
REPEAT_S = 3600
COMFY_FAIL_WINDOW_S = 24 * 3600

TEXT = {
    'docker_down': 'Docker не отвечает (docker info). n8n без Docker не работает.',
    'n8n_down': 'n8n не отвечает на 127.0.0.1:5678/healthz.',
    'n8n_schedule_off': 'Сценарий n8n выключен: расписание каждые 30 минут не работает.',
    'n8n_workflow_differs': 'Сценарий в n8n отличается от файла в репозитории: запустите python -m c2worker install.',
    'n8n_silent': 'n8n не вызывал worker {minutes} мин (последний шаг: {step} в {at}); VPS: {mode}, последний claim: {claim}.',
    'ollama_down': 'Ollama не отвечает на 127.0.0.1:11434.',
    'comfy_missing': 'ComfyUI не найден ({what}): картинки не будут нарисованы.',
    'comfy_failed': 'Последняя генерация картинок упала ({code}, {at}): проверьте ComfyUI.',
    'serve_down': 'Worker (serve) не отвечает на 127.0.0.1:{port}: задания не обрабатываются.',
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
        else:
            out = out or {}
            w.update(last_step=name, last_step_at=now, last_status=out.get('status'), step_in_flight=None)
            if name == 'status' and out.get('mode'):
                w['mode'] = out['mode']
            if name == 'claim':
                w['last_claim'] = {'at': now, 'status': out.get('status'), 'reason': out.get('reason'),
                                   'code': (out.get('error') or {}).get('code')}
                if out.get('status') == 'no_job' and out.get('reason') in ('paused', 'draining'):
                    w['mode'] = out['reason']
            if name == 'illustrate':
                w['last_illustrate'] = {'at': now, 'status': out.get('status'),
                                        'code': (out.get('error') or {}).get('code') or out.get('code')}
        _atomic_json(path, w)
    except Exception:  # noqa: BLE001 - the watch file must never break a step
        pass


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
def _hm(ts):
    return time.strftime('%H:%M', time.localtime(ts)) if ts else '—'


def findings(probes, watch, now, illustrations_on=True):
    """[(reason, text)] for everything wrong right now."""
    out = []
    if not probes.docker_ok():
        out.append(('docker_down', TEXT['docker_down']))
    elif not probes.n8n_ok():
        out.append(('n8n_down', TEXT['n8n_down']))
    else:
        wf = probes.n8n_workflow()
        if wf is not None:
            active, in_sync = wf
            if not active:
                out.append(('n8n_schedule_off', TEXT['n8n_schedule_off']))
            if not in_sync:
                out.append(('n8n_workflow_differs', TEXT['n8n_workflow_differs']))
    if not probes.ollama_ok():
        out.append(('ollama_down', TEXT['ollama_down']))
    if illustrations_on:
        miss = probes.comfy_missing()
        if miss:
            out.append(('comfy_missing', TEXT['comfy_missing'].format(what=miss)))
        li = watch.get('last_illustrate') or {}
        if li.get('status') == 'error' and now - (li.get('at') or 0) < COMFY_FAIL_WINDOW_S:
            out.append(('comfy_failed', TEXT['comfy_failed'].format(code=li.get('code') or 'error', at=_hm(li.get('at')))))
    if not probes.serve_ok():
        out.append(('serve_down', TEXT['serve_down'].format(port=probes.step_port)))
    # n8n silent: no step started or finished for an hour, nothing in flight, VPS last seen running
    last = max(watch.get('last_step_at') or 0, watch.get('step_started_at') or 0, watch.get('serve_started_at') or 0)
    in_flight = watch.get('step_in_flight') and (watch.get('step_started_at') or 0) >= (watch.get('last_step_at') or 0)
    mode = watch.get('mode') or 'running'
    if last and not in_flight and now - last > SILENT_S and mode == 'running':
        lc = watch.get('last_claim') or {}
        claim = '%s%s в %s' % (lc.get('status') or '—', ' (%s)' % (lc.get('reason') or lc.get('code'))
                               if lc.get('reason') or lc.get('code') else '', _hm(lc.get('at'))) if lc else '—'
        out.append(('n8n_silent', TEXT['n8n_silent'].format(minutes=int((now - last) // 60), step=watch.get('last_step') or '—',
                                                            at=_hm(watch.get('last_step_at')), mode=mode, claim=claim)))
    return out


def run(root, probes, send, now=None, illustrations_on=True, log=print):
    """One watchdog pass. send(text) delivers one Telegram message (raises on failure). Returns a summary dict."""
    now = int(now if now is not None else time.time())
    root = Path(root)
    watch = read_json(root / WATCH_FILE)
    state = read_json(root / STATE_FILE)
    sent_at = state.get('sent_at') or {}
    found = findings(probes, watch, now, illustrations_on)
    due = [(r, t) for r, t in found if now - int(sent_at.get(r) or 0) >= REPEAT_S]
    held = [r for r, _t in found if (r, _t) not in due]
    result = {'found': [r for r, _t in found], 'sent': [], 'held_back': held, 'send_error': None}
    if due:
        text = 'CyberDat C2 — сторож (ПК):\n' + '\n'.join('• ' + clean(t, 400) for _r, t in due)
        try:
            send(text)
            for r, _t in due:
                sent_at[r] = now
            result['sent'] = [r for r, _t in due]
        except Exception as e:  # noqa: BLE001 - kept unsent: the next pass tries again
            result['send_error'] = getattr(e, 'code', type(e).__name__)
    state.update(sent_at=sent_at, last_run_at=now, last_found=result['found'])
    _atomic_json(root / STATE_FILE, state)
    log('watchdog %s: found=%s sent=%s held_back=%s%s' % (time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now)),
                                                          result['found'] or '-', result['sent'] or '-', held or '-',
                                                          ' send_error=%s' % result['send_error'] if result['send_error'] else ''))
    return result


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
