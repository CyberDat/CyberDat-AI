"""PC reliability: the weekly maintenance reboot and the report after every Windows start.

Weekly reboot (task "CyberDat C2 weekly reboot", Sunday 04:00 with retries at 05:00, 06:00, 07:00): the PC reboots only
when no work is in flight - no server lease, no live local job, no pending submission, no step running in serve. A busy
PC defers the reboot by an hour, at most 3 times; the fourth busy run skips this week. An unknown state (serve does not
answer, VPS unreachable) counts as busy: the PC is never rebooted on a guess. Every decision goes to Telegram.

Boot report (task "CyberDat C2 boot report", at Windows start, before any sign-in): waits for Ollama and serve, checks
that gemma is in video memory (else loads it once with the job context) and reports the result to Telegram.
After a CUDA fault in Ollama (17.12) only a reboot helped; this makes reboots routine and visible.
"""
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

REBOOT_TASK = 'CyberDat C2 weekly reboot'
BOOT_TASK = 'CyberDat C2 boot report'
STATE_FILE = 'reboot.json'
MAX_DEFERRALS = 3
STEP_STALE_S = 3 * 3600          # a step marked in flight for longer than this is a leftover of a crash
LIVE = ('claimed', 'generating', 'generated', 'checked', 'submitting')
MODEL = 'gemma4:31b'
NUM_CTX = 16384
OLLAMA = 'http://127.0.0.1:11434'
SHUTDOWN_DELAY_S = 120


def week_key(now, localtime=time.localtime):
    y, w, _d = time.strftime('%G %V %u', localtime(now)).split()
    return '%s-W%s' % (y, w)


def busy_reasons(watch, status, now):
    """Why a reboot now would cut work. status: the serve /v1/status answer (dict), 'down' (nothing listens: no work can
    run) or None (no usable answer: unknown, treated as busy)."""
    reasons = []
    if status is None:
        reasons.append('serve не ответил (состояние неизвестно)')
    elif status != 'down':
        if status.get('server_lease_job_id') is not None:
            reasons.append('аренда задания #%s на VPS' % status['server_lease_job_id'])
        job = status.get('local_job') or {}
        if job.get('state') in LIVE:
            reasons.append('задание #%s в работе (%s)' % (job.get('job_id'), job['state']))
        if status.get('pending_submission'):
            reasons.append('неотправленный результат')
    step, started = watch.get('step_in_flight'), watch.get('step_started_at') or 0
    if step and started >= (watch.get('serve_started_at') or 0) and now - started < STEP_STALE_S:
        reasons.append('идёт шаг %s' % step)
    return reasons


def decide(state, week, reasons):
    """Returns (new_state, action): action is reboot | defer | skip | done (this week already handled)."""
    s = dict(state) if state.get('week') == week else {'week': week, 'deferrals': 0}
    if s.get('outcome'):
        return s, 'done'
    if not reasons:
        s['outcome'] = 'rebooted'
        return s, 'reboot'
    if s['deferrals'] >= MAX_DEFERRALS:
        s['outcome'] = 'skipped'
        return s, 'skip'
    s['deferrals'] += 1
    return s, 'defer'


def message(action, state, reasons):
    why = '; '.join(reasons)
    if action == 'reboot':
        tail = ' после %d отложенных' % state['deferrals'] if state.get('deferrals') else ''
        return ('🔄 Еженедельная перезагрузка ПК через %d с (работы нет%s).\n'
                'После старта придёт проверка Ollama, serve и gemma.' % (SHUTDOWN_DELAY_S, tail))
    if action == 'defer':
        return '⏸ Еженедельная перезагрузка отложена на час (%d/%d): %s.' % (state['deferrals'], MAX_DEFERRALS, why)
    if action == 'skip':
        return ('⏭ Еженедельная перезагрузка на этой неделе пропущена: работа не закончилась после %d переносов (%s).'
                % (MAX_DEFERRALS, why))
    return None


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def write_json(path, data):
    tmp = Path(str(path) + '.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')
    tmp.replace(path)


def serve_status(port, secret, timeout=90):
    """The serve status answer; 'down' when nothing listens; None for no usable answer (busy lock, VPS error...)."""
    req = urllib.request.Request('http://127.0.0.1:%d/v1/status' % port, data=b'{}', method='POST',
                                 headers={'Authorization': 'Bearer ' + secret.reveal(), 'Content-Type': 'application/json',
                                          'Host': '127.0.0.1:%d' % port})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            body = json.loads(r.read().decode('utf-8'))
            return body if r.status == 200 and isinstance(body, dict) else None
    except urllib.error.HTTPError:
        return None
    except urllib.error.URLError as e:
        reason = getattr(e, 'reason', None)
        return 'down' if isinstance(reason, ConnectionRefusedError) else None
    except ConnectionRefusedError:
        return 'down'
    except Exception:  # noqa: BLE001 - timeout and the like: unknown
        return None


def weekly(root, status_fn, send, reboot_fn, now=None, log=print, dry_run=False):
    """One run of the weekly reboot task. Returns the action."""
    now = int(now if now is not None else time.time())
    root = Path(root)
    watch = read_json(root / 'watch.json')
    reasons = busy_reasons(watch, status_fn(), now)
    old = read_json(root / STATE_FILE)
    state, action = decide(old, week_key(now), reasons)
    log('weekly reboot %s: %s%s' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(now)), action,
                                    (' (' + '; '.join(reasons) + ')') if reasons else ''))
    if action == 'done' or dry_run:
        return action
    state['last_run'] = now
    write_json(root / STATE_FILE, state)
    text = message(action, state, reasons)
    try:
        send(text)
    except Exception as e:  # noqa: BLE001 - a lost message never blocks the maintenance reboot
        log('telegram: %s' % getattr(e, 'code', type(e).__name__))
    if action == 'reboot':
        reboot_fn(SHUTDOWN_DELAY_S)
    return action


# ------------------------------------------------------------------------------------------------ boot report
def _get(url, timeout=5):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request(url, method='GET'), timeout=timeout) as r:
        return r.status, json.loads(r.read().decode('utf-8') or 'null')


def ollama_version():
    try:
        return _get(OLLAMA + '/api/version')[1].get('version')
    except Exception:  # noqa: BLE001
        return None


def model_loaded(model=MODEL):
    try:
        return any(m.get('name') == model or m.get('model') == model for m in _get(OLLAMA + '/api/ps')[1].get('models') or [])
    except Exception:  # noqa: BLE001
        return False


def load_model(model=MODEL, timeout=300):
    """Load the model once with the job context (as serve warms it). Returns seconds, or an error code."""
    body = json.dumps({'model': model, 'messages': [{'role': 'user', 'content': 'ok'}], 'stream': False,
                       'options': {'num_ctx': NUM_CTX, 'num_predict': 3}}).encode()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t0 = time.monotonic()
    try:
        with opener.open(urllib.request.Request(OLLAMA + '/api/chat', data=body, method='POST',
                                                headers={'Content-Type': 'application/json'}), timeout=timeout) as r:
            r.read()
            return round(time.monotonic() - t0, 1) if r.status == 200 else 'http_%d' % r.status
    except urllib.error.HTTPError as e:
        return 'http_%d' % e.code
    except Exception as e:  # noqa: BLE001
        return type(e).__name__


def serve_up(port):
    from .watchdog import http_status
    return http_status('http://127.0.0.1:%d/v1/status' % port) is not None


def boot_report(root, port, send, probes=None, wait_s=900, sleep=time.sleep, monotonic=time.monotonic, now=None,
                boot_time=None, signed_in=None, log=print, later=None):
    """Wait (up to wait_s) for Ollama, serve and gemma, then report. Returns (ok, text). later: night mode, the model must
    not be loaded now (by day, or the owner is at the PC); its words say when it will be."""
    p = probes or {'ollama': ollama_version, 'serve': lambda: serve_up(port), 'loaded': model_loaded, 'load': load_model}
    end = monotonic() + wait_s
    version = serve = loaded = None
    while True:
        version = version or p['ollama']()
        serve = serve or p['serve']()
        loaded = loaded or (not later and bool(version) and p['loaded']())
        if (version and serve and (loaded or later)) or monotonic() >= end:
            break
        sleep(15)
    load = None
    if version and not loaded and not later:
        load = p['load']()
        loaded = isinstance(load, float)
    ok = bool(version and serve and (loaded or later))
    state = read_json(Path(root) / STATE_FILE)
    planned = state.get('outcome') == 'rebooted' and now is not None and now - state.get('last_run', 0) < 3600
    lines = ['%s ПК запущен%s%s' % ('✅' if ok else '⚠️', ' в %s' % boot_time if boot_time else '',
                                    ' (плановая перезагрузка)' if planned else '')]
    lines.append('Ollama: %s' % ('OK, версия %s' % version if version else 'не отвечает'))
    lines.append('serve: %s' % ('OK' if serve else 'не отвечает'))
    if later:
        lines.append(later)
    elif loaded:
        lines.append('gemma4:31b: в видеопамяти' + (' (загрузка %.1f с)' % load if isinstance(load, float) else ''))
    else:
        lines.append('gemma4:31b: не загрузилась (%s)' % (load or 'Ollama не отвечает'))
    if signed_in is not None:
        lines.append('вход пользователя: %s' % ('да' if signed_in else 'нет'))
    text = '\n'.join(lines)
    log(text.replace('\n', ' | '))
    try:
        send(text)
    except Exception as e:  # noqa: BLE001
        log('telegram: %s' % getattr(e, 'code', type(e).__name__))
    return ok, text


def signed_in_now():
    """True when someone is signed in interactively (explorer.exe runs), False when not, None when unknown."""
    import subprocess
    try:
        out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq explorer.exe', '/NH', '/FO', 'CSV'], capture_output=True,
                             timeout=20).stdout.decode('utf-8', 'replace')
        return 'explorer.exe' in out.lower()
    except Exception:  # noqa: BLE001
        return None


def boot_time_text():
    import ctypes
    try:
        up = ctypes.windll.kernel32.GetTickCount64() / 1000.0
        return time.strftime('%d.%m %H:%M', time.localtime(time.time() - up))
    except Exception:  # noqa: BLE001
        return None


def reboot_windows(delay_s):
    import subprocess
    subprocess.run(['shutdown.exe', '/r', '/t', str(int(delay_s)), '/c', 'CyberDat: weekly maintenance reboot',
                    '/d', 'p:4:1'], check=False, timeout=30)
