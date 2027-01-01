"""CLI: python -m c2worker {digests|check|run|serve|step-secret|telegram-chat|telegram-test|install|watchdog} [--config PATH]

The configuration file holds no secrets: only origin, worker id, key id (not secret) and the Windows Credential
Manager target names. Output never contains credential values, prompts or model responses.
  run          automatic mode: status/claim loop until stopped
  serve        step mode for n8n: local HTTP interface on 127.0.0.1:<step_port> (stepapi.py), same worker logic
  serve-stop   ask a running serve to stop (flag file in the data directory, works from any Windows session): no new
               claim, a held job is finished (--now: only the step in flight), models unloaded, serve exits with 0
  claims       status | resume: the claim pause a held claim-stage refusal sets (a job this worker could not read)
  step-secret  create the local step-API secret in the Windows vault and copy it to the clipboard (never printed)
  telegram-chat  show the id of the chat, or save it (--id N); updates of the bot are read by the server only
  telegram-test  send one test message to the saved chat
  install      after every worker update: sync the n8n scenario with n8n/content-c2.workflow.json (backup first) and
               (re)register the watchdog scheduled task
  watchdog     one check of Docker / n8n / Ollama / ComfyUI / serve / n8n calls; Telegram message per reason, max 1/hour
  check-stats  weekly local-check statistics (block / warn / repaired per rule, and the words), from <data>/check-stats.json
  night        on | off | now | status: write from 00:00 to 10:00 without n8n; now = the whole queue at once
  stats        daily job statistics (--day [YYYY-MM-DD]): claimed / accepted / refused with codes, times,
               backup model, from <data>/job-stats.jsonl (written by serve); --telegram sends the short evening text
  translate-file  TASK OUT: one article into Russian by hand (translate.py); nothing is sent
"""
import secrets as pysecrets
import argparse
import json
import logging
import re
import subprocess
import time
import sys
from pathlib import Path

from . import (CAPS_REVISION, CONTEXT_RELEASE_ID, CONTEXT_REVISION, DOCUMENT_REVISION, FACTS_POLICY, ILLUSTRATIONS_POLICY,
               ILLUSTRATIONS_POLICY_V2,
               PROTOCOL, WIRE, WORKER_VERSION, facts)
from .contexts import Contexts
from .ollama import Ollama
from .schemas import Schemas
from .storage import Store, StorageError
from . import checklevels, nightmode, rejects
from .transport import ApiError, AuthFailure, Transport, TransportError, check_origin
from .stepapi import MAX_REPAIRS, StepRunner, StepServer, clear_stop, read_stop, request_stop, selfcheck_at_start
from .telegram import Telegram, TelegramError, queue_url
from .vault import Secret, VaultError, WindowsVault
from .worker import MODELS, Stop, Worker

CONFIG_KEYS = {'profile', 'origin', 'worker_id', 'key_id', 'vault', 'data_dir', 'step_port', 'telegram_chat_id', 'illustrations',
               'presubmit_validate', 'soft_unknown_names', 'wake', 'protocol', 'wake_status',
               'night', 'story_scenario', 'story_writer'}                 # of the writer before 26.12.2026: accepted and without effect
VAULT_KEYS = {'worker_token', 'basic'}


def load_config(path):
    c = json.loads(Path(path).read_text(encoding='utf-8'))
    if set(c) - CONFIG_KEYS or not {'profile', 'origin', 'worker_id', 'key_id', 'vault'} <= set(c):
        raise SystemExit('BLOCKED: config keys must be exactly %s' % sorted(CONFIG_KEYS))
    if not VAULT_KEYS <= set(c['vault']) <= VAULT_KEYS | {'step_api', 'telegram_bot'} or not all(re.fullmatch(r'[A-Za-z0-9_./:-]{1,120}', v) for v in c['vault'].values()):
        raise SystemExit('BLOCKED: vault must name the targets worker_token, basic (and step_api for serve); names only')
    if not isinstance(c.get('step_port', 8765), int) or not 1024 <= c.get('step_port', 8765) <= 65535:
        raise SystemExit('BLOCKED: step_port must be an integer 1024-65535')
    if c.get('presubmit_validate', True) is not True:
        raise SystemExit('BLOCKED: presubmit_validate must be true or left out (pilot 5: the VPS validate of the final document '
                         'runs before every submit; it cannot be switched off)')
    if not isinstance(c.get('soft_unknown_names', False), bool):
        raise SystemExit('BLOCKED: soft_unknown_names must be true or false (unknown plain terms as warnings; needs VPS support)')
    if c.get('protocol', PROTOCOL) not in WIRE:
        raise SystemExit('BLOCKED: protocol must be "2.3" (document 4, default) or "2.5" (document 8, an article made for its page; needs the plugin of release .13)')
    if not isinstance(c.get('wake_status', False), bool):
        raise SystemExit('BLOCKED: wake_status must be true or false (report wake.enabled in /status; needs VPS 0ae0f88d or later)')
    chat = c.get('telegram_chat_id')
    if chat is not None and (not isinstance(chat, int) or isinstance(chat, bool)):
        raise SystemExit('BLOCKED: telegram_chat_id must be an integer (telegram-chat --id N)')
    if c['profile'] != 'staging':
        raise SystemExit('BLOCKED: only the staging profile reads the Windows vault')
    check_origin(c['profile'], c['origin'])
    from . import wake
    try:
        wake.settings(c)
        nightmode.settings(c)
    except (wake.ConfigError, nightmode.ConfigError) as e:
        raise SystemExit('BLOCKED: %s' % e)
    ill = c.get('illustrations')
    if ill is not None:
        if not isinstance(ill, dict) or set(ill) - {'enabled', 'section_style', 'count', 'comfy_port', 'comfy_root', 'workflow',
                                                    'style', 'upsampler'} \
                or not isinstance(ill.get('enabled', False), bool) or ill.get('section_style', 'cyber') not in ('cyber', 'ai_news') \
                or ill.get('style', 'realistic') not in ('realistic', 'cyberpunk') or not isinstance(ill.get('upsampler', True), bool) \
                or ill.get('count', 4) not in (3, 4) or not isinstance(ill.get('comfy_port', 8188), int) \
                or not 1024 <= ill.get('comfy_port', 8188) <= 65535:
            raise SystemExit('BLOCKED: illustrations = {enabled, section_style cyber|ai_news, style realistic|cyberpunk, '
                             'upsampler true|false, count 3|4, comfy_port, comfy_root, workflow}')
    return c


def build_illustrator(c, w):
    """c2-illustrations/1 for the step API (off unless config illustrations.enabled). ComfyUI only on 127.0.0.1."""
    ill = c.get('illustrations') or {}
    if not ill.get('enabled'):
        return None, 'off (config illustrations.enabled)'
    from .comfy import Comfy, DEFAULT_ROOT, DEFAULT_WORKFLOW
    from .illustrate import Illustrator
    from .illustrations import Uploader
    comfy = Comfy(port=ill.get('comfy_port', 8188), root=ill.get('comfy_root', DEFAULT_ROOT),
                  workflow=ill.get('workflow', DEFAULT_WORKFLOW), log_dir=w.store.root / 'comfyui',
                  upsampler=ill.get('upsampler', True))
    up = Uploader(w.transport, w.schemas, log=w.event)
    return Illustrator(w.ollama, MODELS[0], comfy, up, w.store, ill.get('section_style', 'cyber'), ill.get('count', 4),
                       look=ill.get('style', 'realistic')), None


def ollama_loopback_only():
    """Every TCP listening socket on port 11434 (IPv4 and IPv6) must be bound to 127.0.0.1."""
    out = subprocess.run(['netstat', '-ano'], capture_output=True).stdout.decode('ascii', errors='replace')
    listen = []
    for line in out.splitlines():
        parts = line.split()
        # listening sockets have a zero foreign endpoint; the state column is localized, so it is not used
        if len(parts) >= 4 and parts[0].upper() == 'TCP' and parts[1].endswith(':11434') and parts[2] in ('0.0.0.0:0', '[::]:0'):
            listen.append(parts[1])
    return bool(listen) and all(a == '127.0.0.1:11434' for a in listen), listen


OLLAMA_WAIT_SECONDS = 300       # serve/run started by the logon task can be faster than the Ollama app (Startup folder)


def ollama_ready(wait_seconds=OLLAMA_WAIT_SECONDS, probe=ollama_loopback_only, sleep=None, clock=None):
    """(True, None) once Ollama listens on 127.0.0.1:11434 only, else (False, reason). Nothing listening yet (Ollama
    not started) is waited for up to wait_seconds; a socket beyond 127.0.0.1 refuses at once, without waiting."""
    import time
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    deadline = clock() + wait_seconds
    waited = False
    while True:
        lo, listen = probe()
        if lo:
            return True, None
        if listen:
            return False, 'Ollama is reachable beyond 127.0.0.1: %s' % ', '.join(listen)
        if clock() >= deadline:
            return False, 'Ollama is not running: nothing listens on port 11434 after %d s' % wait_seconds
        if not waited:
            print('waiting for Ollama: nothing listens on port 11434 yet (up to %d s)' % wait_seconds, flush=True)
            waited = True
        sleep(5)


def cmd_digests(_a):
    d = Ollama().digests()
    for m in MODELS:
        print('%s %s' % (m, d.get(m, 'NOT INSTALLED')))


def cmd_check(a):
    ok = True
    print('python unicode 15.1.0: OK (enforced at import)')
    Schemas()
    print('contract schemas pinned to commit: OK')
    lo, listen = ollama_loopback_only()
    print('ollama listens only on 127.0.0.1: %s %s' % ('OK' if lo else 'FAIL' if listen else 'FAIL (not running)', listen))
    ok &= lo
    d = Ollama().digests()
    for m in MODELS:
        print('model %s: %s' % (m, 'installed' if m in d else 'MISSING'))
        ok &= m in d
    if a.config:
        c = load_config(a.config)
        v = WindowsVault()
        for k, target in c['vault'].items():
            try:
                v.read(target)
                print('vault %s (%s): present' % (k, target))
            except VaultError as e:
                if k in ('step_api', 'telegram_bot'):   # optional: serve / notifications only
                    print('vault %s (%s): %s (optional)' % (k, target, e.code))
                    continue
                print('vault %s (%s): %s' % (k, target, e.code))
                ok = False
        try:
            Store(c.get('data_dir'))
            print('private storage (owner-only ACL, DPAPI): OK')
        except StorageError as e:
            print('private storage: %s' % e.code)
            ok = False
        if a.status and ok:
            ok &= check_server(c)
        if a.status:
            print_sleep_preview(c)
            print_night(c)
    elif a.status:
        print('--status needs --config')
        ok = False
    print('PASS' if ok else 'BLOCKED')
    return 0 if ok else 1


def print_sleep_preview(c):
    """Who woke the PC and whether the worker would put it to sleep now (wake.preview, no waiting, no sleep)."""
    from . import wake
    store = Store(c.get('data_dir'))
    root, wf = comfy_paths(c)
    r = wake.preview(store.root, wake.settings(c), wake.Probes(c.get('step_port', 8765), root, wf), store, time.time())
    hm = lambda t: time.strftime('%Y-%m-%d %H:%M', time.localtime(t)) if t else '-'   # noqa: E731
    print('last wake from sleep: %s, %s (%s)' % (hm(r['last_wake']), 'by the worker wake timer' if r['by_worker'] else
                                                 'NOT by the worker', r['source'] or 'source unknown'))
    print('sleep guard: %s%s' % (r['guard']['state'], ' since %s' % hm(r['guard'].get('at')) if r['guard'].get('at') else ''))
    print('power requests: %s' % ('not readable without elevation (check skipped)' if r['power_requests'] == 'unavailable'
                                  else r['power_requests']))
    print('sleep if a window ended now: %s' % ('YES' if r['will_sleep'] else 'NO: ' + '; '.join(r['blockers'])))
    ls = r['last_session']
    if ls:
        print('last session %s: woke by worker=%s, sleep=%s%s' % (
            hm(ls['started_at']), ls.get('woke_by_worker'), ls.get('will_sleep'),
            '' if ls.get('will_sleep') else ' (%s)' % '; '.join(ls.get('sleep_blockers') or ['-'])))


def night_presence(c, root):
    """owner.Presence with the wake events of Windows: (time, source, woken by our own timer)."""
    from . import owner, wake
    comfy, wf = comfy_paths(c)
    probes = wake.Probes(c.get('step_port', 8765), comfy, wf)

    def last_wake():
        w = probes.last_wake()
        return w and (w[0], w[1], w[2] == wake.WAKE_TIMER_TYPE and wake.TASK_NAME.lower() in (w[1] or '').lower())
    return owner.Presence(root, nightmode.settings(c), last_wake=last_wake)


def print_night(c):
    from . import nightswitch
    root = Store(c.get('data_dir')).root
    nightswitch.status(root, c, night_presence(c, root).check)


def cmd_night(a):
    """on | off: the mode and everything around it; now: write the whole queue at any time; status."""
    from . import nightswitch, watchdog
    c = load_config(a.config)
    store = Store(c.get('data_dir'))
    root, py = store.root, Path(sys.executable)
    if a.action == 'status':
        print_night(c)
        return 0
    if a.action == 'now':
        code = night_now(a, c, root)
        if a.follow and sys.stdin and sys.stdin.isatty():
            input('Нажмите Enter, чтобы закрыть окно.')
        return code
    logs = default_log_dir()
    logs.mkdir(parents=True, exist_ok=True)
    workdir, config = Path(__file__).resolve().parent.parent, Path(a.config).resolve()
    pyw = py.with_name('pythonw.exe') if py.with_name('pythonw.exe').is_file() else py
    say = lambda m: print(m, flush=True)   # noqa: E731
    register = lambda times, hours: nightswitch.register_wake(c, config, times, hours, logs / 'wake.log', pyw, workdir)   # noqa: E731
    if a.action == 'on':
        bad = nightswitch.switch_on(root, c, store, register, lambda: nightswitch.ps(nightswitch.shortcut_script(py, workdir, config)), say=say)
    else:
        bad = nightswitch.switch_off(root, c, store, register, say=say)
    for line in bad:
        print('НЕ СДЕЛАНО: ' + line)
    return 1 if bad else 0


def night_now(a, c, root):
    from . import nightswitch
    from .reboot import serve_up
    up = lambda: serve_up(c.get('step_port', 8765))   # noqa: E731
    if not nightmode.is_on(root):
        print('Ночной режим выключен: статьи пишет n8n каждые 30 минут, команда не нужна.')
        return 1
    if not up():
        print('Worker не отвечает: запустите задачу Windows «CyberDat C2 worker serve» и повторите.')
        return 1
    request, new = nightmode.request_now(root, time.time())
    print('Пишу всё из очереди. Окно можно закрыть, работа пойдёт дальше.' if new else 'Уже пишу всё из очереди.', flush=True)
    return nightswitch.follow(root, request, up, say=lambda m: print(m, flush=True)) if a.follow else 0


def cmd_sleep_guard(a):
    """off: the worker never puts the PC to sleep until `on`; status: the flag and the current decision."""
    from . import wake
    c = load_config(a.config)
    store = Store(c.get('data_dir'))
    if a.action in ('on', 'off'):
        r = wake.set_guard(store.root, a.action, time.time(), a.reason)
        print('sleep guard %s: %s' % (r['state'], 'the worker may put the PC to sleep after a window it woke it for'
                                      if r['state'] == 'on' else 'the worker never puts the PC to sleep'))
        return 0
    print_sleep_preview(c)
    return 0


def cmd_claims(a):
    """status: whether serve may claim; resume: lift the pause after the cause is fixed (the held job comes back to the
    queue by itself once its lease expires)."""
    import datetime
    from .stepapi import claims_paused, resume_claims
    c = load_config(a.config)
    root = Store(c.get('data_dir')).root
    if a.action == 'resume':
        r = resume_claims(root)
        print('claims resumed' + (' (pause from job %s, %s)' % (r.get('job_id'), r.get('reason')) if r else ' (no pause was set)'))
        return 0
    r = claims_paused(root)
    if r is None:
        print('claims: allowed')
        return 0
    print('claims: PAUSED since %s - job %s could not be read (%s); `c2worker claims resume --config ...` lifts it'
          % (datetime.datetime.fromtimestamp(r.get('at') or 0).strftime('%Y-%m-%d %H:%M'), r.get('job_id'), r.get('reason')))
    return 1


def tls_info(origin):
    """One TLS handshake with the same rules as the transport (CA + hostname, TLS >= 1.2); no HTTP request."""
    import socket
    import ssl
    from urllib.parse import urlsplit
    host = urlsplit(origin).hostname
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, 443), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            cert = s.getpeercert()
            subj = dict(x[0] for x in cert.get('subject', ()))
            issuer = dict(x[0] for x in cert.get('issuer', ()))
            return '%s %s, certificate CN=%s, issuer %s, valid until %s' % (
                s.version(), s.cipher()[0], subj.get('commonName'), issuer.get('organizationName') or issuer.get('commonName'),
                cert.get('notAfter'))


def check_server(c):
    """One /status call (no claim): proves TLS, the Basic account and the worker token. Never prints a secret."""
    from .transport import ApiError
    try:
        print('tls: ' + tls_info(c['origin']))
    except Exception as e:
        print('tls: FAIL %s' % type(e).__name__)
        return False
    try:
        w, why = build_worker(c)
    except TransportError as e:   # e.g. TOKEN_FORMAT: vault "worker_token" is not 64 hex characters
        print('status: BLOCKED %s' % e.code)
        return False
    if w is None:
        print('status: BLOCKED ' + why)
        return False
    try:
        r = w.status(None)
    except AuthFailure as e:
        hint = {401: 'the Basic account (vault "basic") was refused at the edge',
                403: 'the worker token / key (vault "worker_token", key_id, worker_id) was refused'}.get(e.status, 'credential refused')
        print('status: FAIL HTTP %s %s -> %s' % (e.status, e.code, hint))
        return False
    except Stop as e:
        print('status: STOP %s' % e.reason)
        return False
    except (ApiError, TransportError) as e:
        print('status: FAIL %s' % getattr(e, 'code', type(e).__name__))
        return False
    print('status: HTTP 200, protocol %s, facts_policy %s, mode %s, poll_after %ss, stop_after_current %s' % (
        r['protocol'], r['facts_policy'], r['control']['mode'], r['control']['poll_after_seconds'],
        r['control']['stop_after_current']))
    print('status: server_time %s (clock skew %.1f s), key_expires_at %s, current_lease %s, supported %s' % (
        r['server_time'], w.skew, r['key_expires_at'], r['current_lease'], r['supported_protocols']))
    return True


def build_worker(c):
    """The one place that assembles the worker (used by run and serve). Returns (worker, None) or (None, reason)."""
    ok, why = ollama_ready()
    if not ok:
        return None, why
    v = WindowsVault()
    try:
        _u, token = v.read(c['vault']['worker_token'])
        basic_user, basic_secret = v.read(c['vault']['basic'])
    except VaultError as e:
        return None, 'vault ' + e.code
    protocol = c.get('protocol', PROTOCOL)
    schemas = Schemas(revision=protocol)
    caps = facts.load_caps(schemas.root)
    scanner = facts.Scanner(caps)
    contexts = Contexts(schemas.root)
    t = Transport(c['profile'], c['origin'], c['worker_id'], c['key_id'], token, basic_user, basic_secret, schemas,
                  protocol=protocol)
    w = Worker(t, Store(c.get('data_dir')), schemas, scanner, caps, Ollama(), contexts)
    w.soft_unknown_names = c.get('soft_unknown_names', False)
    if c.get('wake_status', False):
        w.wake_state = wake_task_enabled
    try:
        rejects.RejectStore(w.store.root, lab=w.store.lab).cleanup()       # kept 7 days here, then in the archive
    except OSError:
        pass
    return w, None


def wake_task_enabled():
    """wake.enabled for /status (WAKE-WATCH c2-wake/1): the state of the Windows task "CyberDat C2 wake" now. None when
    it cannot be read (the field is then left out: the VPS keeps the last reported state)."""
    from . import wake
    try:
        p = _ps(wake.status_script())
        out, err = p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')
        if p.returncode != 0:
            return False if 'No MSFT_ScheduledTask' in err else None
        return json.loads(out)['state'] != 'Disabled'
    except (OSError, ValueError, KeyError):
        return None


def unload_models():
    for m in MODELS:
        try:
            Ollama().unload(m)
        except Exception:
            pass


def cmd_run(a):
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    c = load_config(a.config)
    if nightmode.is_on(Store(c.get('data_dir')).root):
        print('BLOCKED: night mode is on, only serve takes jobs; use `c2worker night now`')
        return 1
    w, why = build_worker(c)
    if w is None:
        print('BLOCKED: ' + why)
        return 1
    try:
        w.run(max_iterations=1 if a.once else None)
    except Stop as e:
        print('STOPPED: ' + e.reason)
    except AuthFailure as e:
        print('STOPPED: credential problem %s; pending result kept; operator action required' % e.code)
        return 2
    except ApiError as e:
        print('STOPPED: ' + refused(e, c.get('protocol', PROTOCOL)))
        return 2
    except (TransportError, StorageError) as e:
        print('STOPPED: ' + e.code)
        return 2
    finally:
        unload_models()
    return 0


def refused(e, protocol=PROTOCOL):
    """One line for a VPS refusal at startup (no traceback)."""
    if e.code == 'UNSUPPORTED_PROTOCOL':
        w = WIRE.get(protocol, WIRE[PROTOCOL])
        return ('VPS %s UNSUPPORTED_PROTOCOL: the VPS does not offer protocol %s with %s, %s (release %s), document %s, %s '
                'and %s or %s; install the VPS version of the same contract before starting this worker'
                % (e.status, w['protocol'], w['facts_policy'], CONTEXT_REVISION, CONTEXT_RELEASE_ID, w['document_revision'], CAPS_REVISION,
                   ILLUSTRATIONS_POLICY_V2, ILLUSTRATIONS_POLICY))
    return 'VPS %s %s' % (e.status, e.code)


def cmd_serve(a):
    import time as _time
    started = _time.time()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(message)s')
    c = load_config(a.config)
    if 'step_api' not in c['vault']:
        print('BLOCKED: config vault.step_api (target name of the local step secret) is required for serve')
        return 1
    try:
        _u, step_secret = WindowsVault().read(c['vault']['step_api'])
    except VaultError as e:
        print('BLOCKED: vault step_api ' + e.code + ' (create it with: python -m c2worker step-secret --config ...)')
        return 1
    w, why = build_worker(c)
    if w is None:
        print('BLOCKED: ' + why)
        return 1
    notifier, why = build_notifier(c)
    print('telegram notifications: ' + ('on (chat %s)' % notifier.chat_id if notifier else 'off (%s)' % why))
    illustrator, why = build_illustrator(c, w)
    print('illustrations: ' + ('on (%s, %s, %d variants, upsampler %s)' % (
        illustrator.look, illustrator.style, illustrator.count, 'on' if illustrator.comfy.upsampler else 'off')
        if illustrator else why))
    from . import watchdog as _wd
    w.ollama.on_load = lambda model, ok, why: _wd.record_model_load(w.store.root, model, ok, why)   # watchdog alarm
    runner = StepRunner(w, notifier=notifier, queue_link=queue_url(c['origin']), illustrator=illustrator,
                        presubmit=True)
    print('VPS pre-submit check: on (validate of the final document, up to %d repairs; no verdict -> nothing is sent)' % MAX_REPAIRS)
    try:
        runner.startup()
    except (Stop, ApiError, TransportError) as e:
        # the VPS does not answer, is not on this contract yet, refuses the key, or this clock is wrong (at power-on the
        # network and the time come later than this program): keep the local step API up so that n8n gets a clear error
        # (and Telegram via notify_error); nothing is claimed; startup is tried again before the next VPS step
        runner.needs_startup = True
        print('WAITING: ' + (refused(e, c.get('protocol', PROTOCOL)) if isinstance(e, ApiError) else e.reason if isinstance(e, Stop) else e.code))
    except StorageError as e:
        print('STOPPED: ' + e.code)
        return 2
    tup = getattr(w, 'status_tuple', None)
    if tup:
        print('VPS /status: protocol %s, facts %s, document %s, context %s, caps %s' % (
            tup.get('protocol'), tup.get('facts_policy'), tup.get('document_revision'), tup.get('context_release_id'),
            tup.get('caps_revision')))
    if not selfcheck_at_start(w, notifier, queue_url(c['origin'])):
        print('CLAIMS PAUSED: contract self-check failed; serve stays up for /status, nothing is claimed '
              '(fix the worker, restart serve)')
    import time
    from .stepapi import WARM_MODEL
    from . import card, night
    gate = night.Gate(w.store.root, nightmode.settings(c), night_presence(c, w.store.root))
    t0 = time.monotonic()
    if gate.on():
        print('night mode: the model is loaded before the first article (%s to %s, or `night now`)' % (gate.cfg['from'], gate.cfg['to']), flush=True)
    elif runner.warm_model(600):
        how = runner.warm_result and runner.warm_result[0] and 'loaded in %.1f s' % (runner.warm_result[1] / 1000)
        print('model %s in video memory (%s); no job is claimed before that' % (WARM_MODEL, how or 'already loaded'), flush=True)
    else:
        print('model %s not loaded after %.0f s (%s); claim retries the warm-up' % (
            WARM_MODEL, time.monotonic() - t0, (runner.warm_result or (None, 'still loading'))[1]), flush=True)
    server = StepServer(runner, step_secret, c.get('step_port', 8765))
    from . import watchdog
    watchdog.record_step(w.store.root, 'serve', 'startup')
    old = read_stop(w.store.root)
    if old is not None and (old['at'] is None or old['at'] < started):
        clear_stop(w.store.root)                         # written while no serve ran: not meant for this one
        print('stale stop flag removed (written before this serve started)')
    print('step mode on http://127.0.0.1:%d (n8n: http://host.docker.internal:%d); Ctrl+C or '
          '`c2worker serve-stop` stops' % (server.port, server.port), flush=True)
    try:
        server.serve(block=False)
        server.watch_stop()
        def free():
            for m in w.ollama.loaded():
                if m in MODELS:
                    w.ollama.unload(m)
            if illustrator is not None:
                illustrator.comfy.free()
        loop = night.Night(runner, gate, free)           # with the mode off it is the Finisher and nothing else
        runner.card = card.Card()
        runner.card.look()                               # one line in the log: this session can read the counters
        print('video card: other programs hold %d MB, the graphics of these browsers can be restarted at night: %s' % (runner.card.seen['all_mb'], ', '.join(card.restartable()) or 'none')
              if runner.card.seen['who'] else 'video card: Windows does not say who holds its memory, the speed decides', flush=True)
        loop.start()
        night.StatusCall(loop).start()
        while server.thread.is_alive():                  # ends when watch_stop shuts the HTTP server down
            _time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        unload_models()
        if illustrator is not None:
            try:
                illustrator.comfy.free()                 # FLUX out of video memory too (ComfyUI keeps running)
            except Exception:
                pass
    if runner.stopping:
        clear_stop(w.store.root)
        w.event('serve_stopped_by_flag', mode=runner.stopping['mode'])
        print('stopped by the stop flag (%s%s); models unloaded' % (
            runner.stopping['mode'], ': ' + runner.stopping['reason'] if runner.stopping['reason'] else ''), flush=True)
    return 0


def cmd_serve_stop(a):
    """Write the stop flag for a running serve; with --wait, wait until serve has removed it (it exited)."""
    import time as _time
    from .storage import default_data_dir
    c = load_config(a.config)
    root = Path(c.get('data_dir') or default_data_dir())
    if not root.is_dir():
        print('BLOCKED: data directory %s not found' % root)
        return 1
    request_stop(root, now=a.now, reason=a.reason or '')
    print('stop requested (%s): no new claim; %s' % ('now' if a.now else 'after_job',
          'serve exits after the step in flight' if a.now else 'a held job is finished first'), flush=True)
    if not a.wait:
        return 0
    end = _time.monotonic() + a.wait
    while _time.monotonic() < end:
        if read_stop(root) is None:
            print('serve stopped (flag removed by serve)')
            return 0
        _time.sleep(2)
    print('serve still running after %d s (the flag stays; serve stops once its work is done). Is serve running?' % a.wait)
    return 3


def build_notifier(c):
    """Telegram client when both the vault entry and the chat id are configured; otherwise (None, reason)."""
    target = c['vault'].get('telegram_bot')
    if not target:
        return None, 'vault.telegram_bot not set'
    if c.get('telegram_chat_id') is None:
        return None, 'telegram_chat_id not set (telegram-chat --id N)'
    try:
        _u, token = WindowsVault().read(target)
        return Telegram(token, c['telegram_chat_id']), None
    except (VaultError, TelegramError) as e:
        return None, e.code


def telegram_client(c):
    target = c['vault'].get('telegram_bot')
    if not target:
        raise SystemExit('BLOCKED: config vault.telegram_bot is missing')
    try:
        _u, token = WindowsVault().read(target)
        return Telegram(token, c.get('telegram_chat_id'))
    except (VaultError, TelegramError) as e:
        raise SystemExit('BLOCKED: telegram token %s (cmdkey /generic:%s /user:bot /pass)' % (e.code, target))


def cmd_telegram_chat(a):
    """The id of the owner's private chat, typed in. The bot is never asked for it: only the listener on the server reads its updates."""
    raw = json.loads(Path(a.config).read_text(encoding='utf-8'))
    if a.id is None:
        print('telegram_chat_id: %s' % raw.get('telegram_chat_id', 'not set'))
        return 0
    raw['telegram_chat_id'] = a.id
    Path(a.config).write_text(json.dumps(raw, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
    print('saved telegram_chat_id=%d in the config; check it with telegram-test' % a.id)
    return 0


def cmd_telegram_test(a):
    c = load_config(a.config)
    t = telegram_client(c)
    if t.chat_id is None:
        print('BLOCKED: telegram_chat_id not set (telegram-chat --id N)')
        return 1
    try:
        t.send(a.text)
    except TelegramError as e:
        print('FAIL: sendMessage %s' % e.code)
        return 1
    print('sent to chat %s' % t.chat_id)
    return 0


def comfy_paths(c):
    from .comfy import DEFAULT_ROOT, DEFAULT_WORKFLOW
    ill = c.get('illustrations') or {}
    return ill.get('comfy_root', DEFAULT_ROOT), ill.get('workflow', DEFAULT_WORKFLOW)


def default_log_dir():
    import os
    return Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'CyberDat' / 'content-c2-logs'


def cmd_watchdog(a):
    from . import watchdog
    c = load_config(a.config)
    log_file = Path(a.log) if a.log else None

    def log(line):
        print(line, flush=True)
        if log_file:
            with open(log_file, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
    notifier, why = build_notifier(c)
    if notifier is None:
        log('watchdog BLOCKED: telegram ' + why)
        return 1
    store = Store(c.get('data_dir'))
    root, wf = comfy_paths(c)
    probes = watchdog.Probes(c.get('step_port', 8765), root, wf)
    if nightmode.is_on(store.root):
        from . import owner
        owner.note_input(store.root, time.time())         # this task runs in the session of the owner, serve does not
    r = watchdog.run(store.root, probes, notifier.send, illustrations_on=bool((c.get('illustrations') or {}).get('enabled')),
                     log=log, night_cfg=nightmode.settings(c))
    return 1 if r['send_error'] else 0


def _file_log(path):
    log_file = Path(path) if path else None

    def log(line):
        print(line, flush=True)
        if log_file:
            with open(log_file, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
    return log


def cmd_reboot_weekly(a):
    """Weekly maintenance reboot (task "CyberDat C2 weekly reboot"): only without work in flight; else defer (<= 3)."""
    from . import reboot
    c = load_config(a.config)
    log = _file_log(a.log)
    notifier, why = build_notifier(c)
    if notifier is None:
        log('weekly reboot: telegram ' + why + ' (the decision is still taken)')
    port = c.get('step_port', 8765)

    def status():
        try:
            _u, secret = WindowsVault().read(c['vault']['step_api'])
        except (VaultError, KeyError):
            return None
        return reboot.serve_status(port, secret)
    store = Store(c.get('data_dir'))
    reboot.weekly(store.root, status, notifier.send if notifier else (lambda t: None), reboot.reboot_windows, log=log,
                  dry_run=a.dry_run)
    return 0


def cmd_boot_report(a):
    """After every Windows start (task "CyberDat C2 boot report"): Ollama, serve, gemma -> Telegram."""
    from . import reboot
    c = load_config(a.config)
    log = _file_log(a.log)
    notifier, why = build_notifier(c)
    if notifier is None:
        log('boot report: telegram ' + why)
    store = Store(c.get('data_dir'))
    import time as _t
    later = None
    if nightmode.is_on(store.root):
        if nightmode.key(_t.time(), nightmode.settings(c)) is None:
            later = 'Gemma загрузится ночью'
        elif night_presence(c, store.root).check()['why']:
            later = 'Gemma загрузится, когда вы отойдёте от ПК'
    ok, _text = reboot.boot_report(store.root, c.get('step_port', 8765), notifier.send if notifier else (lambda t: None),
                                   wait_s=a.wait, now=_t.time(), boot_time=reboot.boot_time_text(),
                                   signed_in=reboot.signed_in_now(), log=log, later=later)
    return 0 if ok else 1


def cmd_schedule(a):
    """Turn the n8n schedule off/on on purpose so that n8n applies it at once (CLI + restart of the n8n container when
    the worker is idle + export check). The watchdog then reports a manual pause once (and a daily reminder), checks
    that the first worker call arrives within 35 minutes after `on`, and that no new claim arrives after `off`."""
    import time as _time
    from . import n8nsync, watchdog
    c = load_config(a.config)
    store = Store(c.get('data_dir'))
    if a.action == 'status':
        s = watchdog.read_json(store.root / watchdog.SCHEDULE_FILE)
        print('schedule (recorded): %s' % (json.dumps(s, ensure_ascii=False) if s else 'none'))
        return 0
    on = a.action == 'on'
    if on and nightmode.is_on(store.root):
        print('BLOCKED: night mode is on, n8n is not needed; `c2worker night off` brings the schedule back')
        return 1
    try:
        r = n8nsync.set_schedule(on, store=store, log=lambda m: print(m, flush=True))
    except n8nsync.SyncError as e:
        print('BLOCKED: schedule %s: %s' % (a.action, e))
        return 1
    rec = watchdog.record_schedule(store.root, a.action, a.reason, now=r['restarted_at'])
    print('n8n workflow %s %s, n8n restarted %s, active=%s; recorded for the watchdog: %s%s' % (
        n8nsync.WORKFLOW_ID, 'published' if on else 'unpublished',
        _time.strftime('%H:%M', _time.localtime(r['restarted_at'])), r['active'], a.action,
        ' (%s)' % a.reason if a.reason else ''))
    if on:
        print('first worker call expected by %s; otherwise the watchdog reports it' %
              _time.strftime('%H:%M', _time.localtime(rec['expect_call_by'])))
    else:
        print('the watchdog reports any new claim after %s' %
              _time.strftime('%H:%M', _time.localtime(rec['at'] + watchdog.STOP_GRACE_S)))
    return 0


def sync_n8n(a, store):
    from . import n8nsync, watchdog
    backup_dir = Path(a.backup_dir) if a.backup_dir else Path.home() / 'Documents' / 'n8n-backups'
    try:
        r = n8nsync.sync(backup_dir, store=store, log=lambda m: print(m, flush=True))
    except n8nsync.SyncError as e:
        print('BLOCKED: n8n scenario sync: %s' % e)
        return False
    watchdog.record_schedule(store.root, 'on', 'install')          # without night mode install always leaves the schedule published
    print('n8n scenario %s: %s (repo %s, n8n before %s%s); published=%s%s' % (
        r['workflow_id'], r['action'], r['repo_digest'][:12], r['n8n_digest_before'][:12],
        ', after %s' % r['n8n_digest_after'][:12] if 'n8n_digest_after' in r else '',
        r.get('active_after', r.get('published', r['active_before'])),
        '; backup ' + r['backup'] if r.get('backup') else ''))
    return True


def cmd_install(a):
    from . import watchdog
    c = load_config(a.config)
    store = Store(c.get('data_dir'))
    if nightmode.is_on(store.root):
        print('night mode is on: the n8n scenario and its schedule are left as they are')
    elif not sync_n8n(a, store):
        return 1
    if a.no_watchdog_task:
        return 0
    logs = default_log_dir()
    logs.mkdir(parents=True, exist_ok=True)
    py = Path(sys.executable)
    pyw = py.with_name('pythonw.exe') if py.with_name('pythonw.exe').is_file() else py
    script = watchdog.task_script(pyw, Path(__file__).resolve().parent.parent, Path(a.config).resolve(), logs / 'watchdog.log')
    p = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True)
    if p.returncode != 0:
        print('BLOCKED: watchdog task not registered (exit %d)' % p.returncode)
        return 1
    print('scheduled task "%s": every 15 min (log %s)' % (watchdog.TASK_NAME, logs / 'watchdog.log'))
    return 0


def _ps(script):
    return subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True)


def cmd_wake(a):
    """Sleep + wake mode: the Windows task that wakes the PC at config wake.times, and the power settings it needs."""
    from . import wake
    c = load_config(a.config)
    s = wake.settings(c)
    if a.action == 'power':
        r = wake.power_report()
        for k in wake.POWER_SETTINGS:
            print('%-18s %s' % (k, 'not read' if r[k] is None else 'AC %d, DC %d' % (r[k]['ac'], r[k]['dc'])))
        for line in r['problems']:
            print('PROBLEM: ' + line)
        return 1 if r['problems'] else 0
    if a.action in ('enable', 'disable'):
        p = _ps(wake.toggle_script(a.action == 'enable'))
        print('scheduled task "%s": %s' % (wake.TASK_NAME, (a.action + 'd') if p.returncode == 0 else 'not registered'))
        if p.returncode == 0 and c.get('wake_status', False):
            # WAKE-WATCH: send wake.enabled explicitly when wake mode is switched (one /status through serve)
            secret = None
            if c['vault'].get('step_api'):
                try:
                    _u, secret = WindowsVault().read(c['vault']['step_api'])
                except VaultError:
                    secret = None
            root, wf = comfy_paths(c)
            r = wake.Probes(c.get('step_port', 8765), root, wf, step_secret=secret).vps_status()
            print('VPS /status with wake.enabled=%s: %s' % (str(a.action == 'enable').lower(), r))
        return 0 if p.returncode == 0 else 1
    if a.action == 'remove':
        p = _ps(wake.remove_script())
        print('scheduled task "%s" %s' % (wake.TASK_NAME, 'removed' if p.returncode == 0 else 'not found'))
        return 0
    if a.action == 'status':
        p = _ps(wake.status_script())
        if p.returncode != 0:
            print('scheduled task "%s": not registered' % wake.TASK_NAME)
            return 1
        print('scheduled task "%s": %s' % (wake.TASK_NAME, p.stdout.decode('utf-8', 'replace').strip()))
        print('config wake: %s' % json.dumps(s, ensure_ascii=False))
        return 0
    logs = default_log_dir()
    logs.mkdir(parents=True, exist_ok=True)
    py = Path(sys.executable)
    pyw = py.with_name('pythonw.exe') if py.with_name('pythonw.exe').is_file() else py
    on = nightmode.is_on(Store(c.get('data_dir')).root)
    if on:
        s = dict(s, times=[nightmode.settings(c)['from']])
    p = _ps(wake.task_script(pyw, Path(__file__).resolve().parent.parent, Path(a.config).resolve(), logs / 'wake.log',
                             s['times'], nightmode.TASK_HOURS if on else 4))
    if p.returncode != 0:
        print('BLOCKED: wake task not registered (exit %d)' % p.returncode)
        return 1
    print('scheduled task "%s": daily at %s, wakes the PC (log %s)' % (wake.TASK_NAME, ', '.join(s['times']),
                                                                       logs / 'wake.log'))
    for line in wake.power_report()['problems']:
        print('PROBLEM: ' + line)
    return 0


def cmd_session(a):
    """One wake session: services, queue (only with the schedule on), one Telegram line, sleep when allowed."""
    from . import wake
    c = load_config(a.config)
    s = wake.settings(c)
    log_file = Path(a.log) if a.log else None

    def log(line):
        print(line, flush=True)
        if log_file:
            with open(log_file, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
    notifier, why = build_notifier(c)

    def send(text):
        if notifier is None:
            raise RuntimeError(why)
        notifier.send(text)
    secret = None
    if c['vault'].get('step_api'):
        try:
            _u, secret = WindowsVault().read(c['vault']['step_api'])
        except VaultError as e:
            log('session: step secret not read (%s): no VPS status heartbeat' % e.code)
    store = Store(c.get('data_dir'))
    root, wf = comfy_paths(c)
    session = wake.Session(store.root, s, wake.Probes(c.get('step_port', 8765), root, wf, step_secret=secret), send,
                           store=store, log=log, night=nightmode.settings(c) if nightmode.is_on(store.root) else None)
    r = session.run(test=a.test, do_sleep=not a.no_sleep)
    return 0 if r.get('sent') is not False else 1


def cmd_check_stats(a):
    c = load_config(a.config)
    store = Store(c.get('data_dir'))
    stats = checklevels.CheckStats(store.root)
    weeks = sorted(stats.load()['weeks'])[-a.weeks:] if a.weeks else [None]
    for wk in weeks:
        print(stats.report(wk))
    print('rejected drafts kept (7 days): %d' % len(rejects.RejectStore(store.root).list()))
    return 0


def cmd_stats(a):
    import time
    from . import daystats
    c = load_config(a.config)
    store = Store(c.get('data_dir'))
    day = a.day if a.day and a.day != 'today' else daystats.day_of(int(time.time()))
    if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', day):
        print('BLOCKED: --day takes YYYY-MM-DD')
        return 2
    s = daystats.summary(daystats.load(store.root), day)
    s['sleep_cancelled'] = daystats.sleep_cancellations(store.root, day)
    print(daystats.report(s))
    if a.telegram:
        notifier, why = build_notifier(c)
        if notifier is None:
            print('telegram: ' + why)
            return 1
        notifier.send(daystats.telegram_text(s))
        print('telegram: sent')
    return 0


def cmd_lab(a):
    """How much the archive holds; with --collect, first what the worker has now and the old material."""
    from . import lab, lab_collect
    from .storage import default_data_dir
    root = Path(a.dir) if a.dir else lab.default_dir(default_data_dir())
    if a.collect:
        for line in lab_collect.collect(root, a.records or default_data_dir(), a.material, a.sealed, a.serve_log, a.live_repo):
            print(line)
    if not root.exists():
        print('Архива ещё нет: %s' % root)
        return 1
    print(lab.report(root))
    return 0


def cmd_translate_file(a):
    """One article by hand: the texts of the server in, the Russian ones out. Nothing is sent, nothing of the worker is touched."""
    from .translate import by_hand
    task = json.loads(Path(a.task).read_text(encoding='utf-8'))
    ollama = Ollama(keep_alive='5m')
    others = [m for m in ollama.loaded() if m != MODELS[0]]
    if others:
        print('BLOCKED: another model is in the video memory: %s' % ', '.join(others))
        return 1
    mine = MODELS[0] not in ollama.loaded()
    try:
        out = by_hand(ollama, MODELS[0], task)
    finally:
        if mine:
            ollama.unload(MODELS[0])
    Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
    print('%d texts, %d in Russian, %d asked again, %.1f min -> %s' % (len(task['texts']), sum(1 for v in out['ru'].values() if v), sum(1 for r in out['report'] if r['try'] == 1), out['minutes'], a.out))
    return 0


def cmd_step_secret(a):
    c = load_config(a.config)
    target = c['vault'].get('step_api')
    if not target:
        print('BLOCKED: config vault.step_api is missing')
        return 1
    v = WindowsVault()
    try:
        v.read(target)
        if not a.rotate:
            print('vault %s already exists; use --rotate to replace it (then update the n8n credential)' % target)
            return 1
    except VaultError:
        pass
    secret = Secret(pysecrets.token_urlsafe(36))
    v.write(target, 'n8n', secret)
    subprocess.run(['clip'], input=('Bearer ' + secret.reveal()).encode('utf-16-le'), check=True)
    print('vault %s written; the header value "Bearer <secret>" is on the clipboard (paste it into the n8n credential, '
          'then copy something else to clear the clipboard)' % target)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog='c2worker', description='CyberDat Content Agent C2 worker ' + WORKER_VERSION)
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('digests')
    pc = sub.add_parser('check')
    pc.add_argument('--config')
    pc.add_argument('--status', action='store_true', help='also one TLS handshake and one /status call (no claim)')
    pr = sub.add_parser('run')
    pr.add_argument('--config', required=True)
    pr.add_argument('--once', action='store_true')
    ps = sub.add_parser('serve')
    ps.add_argument('--config', required=True)
    pq = sub.add_parser('serve-stop', help='ask a running serve to stop (flag file, any Windows session)')
    pq.add_argument('--config', required=True)
    pq.add_argument('--now', action='store_true', help='exit after the step in flight even with a held job')
    pq.add_argument('--reason', help='short note for the log')
    pq.add_argument('--wait', type=int, default=0, help='seconds to wait until serve has exited')
    pk = sub.add_parser('step-secret')
    pk.add_argument('--config', required=True)
    pk.add_argument('--rotate', action='store_true')
    pt = sub.add_parser('telegram-chat')
    pt.add_argument('--config', required=True)
    pt.add_argument('--id', type=int, help='the id of the private chat with the owner')
    pm = sub.add_parser('telegram-test')
    pm.add_argument('--config', required=True)
    pm.add_argument('--text', default='тест уведомлений CyberDat')
    pi = sub.add_parser('install')
    pi.add_argument('--config', required=True)
    pi.add_argument('--backup-dir')
    pi.add_argument('--no-watchdog-task', action='store_true')
    pd = sub.add_parser('schedule', help='turn the n8n schedule off/on on purpose (the watchdog treats it as a pause)')
    pd.add_argument('action', choices=('off', 'on', 'status'))
    pd.add_argument('--config', required=True)
    pd.add_argument('--reason')
    pz = sub.add_parser('check-stats', help='weekly local-check statistics: blocks / warnings / repairs per rule')
    pz.add_argument('--config', required=True)
    pz.add_argument('--weeks', type=int, default=0, help='the last N weeks (default: this week)')
    ps = sub.add_parser('stats', help='daily job statistics: claimed / accepted / refused (codes), times')
    ps.add_argument('--config', required=True)
    ps.add_argument('--day', nargs='?', const='today', default='today', help='YYYY-MM-DD (default: today, local time)')
    ps.add_argument('--telegram', action='store_true', help='also send the short evening text to Telegram')
    pv = sub.add_parser('wake', help='sleep + wake mode: the Windows wake task at config wake.times, power settings')
    pv.add_argument('action', choices=('install', 'enable', 'disable', 'remove', 'status', 'power'))
    pv.add_argument('--config', required=True)
    pn = sub.add_parser('session', help='one wake session (run by the wake task): services, queue, sleep')
    pn.add_argument('--config', required=True)
    pn.add_argument('--log')
    pn.add_argument('--test', action='store_true', help='mark the Telegram line as a check')
    pn.add_argument('--no-sleep', action='store_true', help='everything except the sleep at the end')
    pg = sub.add_parser('sleep-guard', help='off: the worker never puts the PC to sleep; on: only after its own wake')
    pg.add_argument('action', choices=('off', 'on', 'status'))
    pg.add_argument('--config', required=True)
    pg.add_argument('--reason')
    pl = sub.add_parser('lab', help='the archive for a model of our own: how much there is, how much space it takes')
    pl.add_argument('--dir', help='another archive folder than the one of the owner')
    pl.add_argument('--collect', action='store_true', help='first copy the current records (read only) and the old material')
    pl.add_argument('--records', help='folder of the worker or a copy of it')
    pl.add_argument('--material', action='append', default=[], help='old material: a folder or a file (repeat)')
    pl.add_argument('--sealed', action='append', default=[], help='sealed material: only its path is noted, it is not opened')
    pl.add_argument('--serve-log', help='log with the starts of serve, to find the writer version of old records')
    pl.add_argument('--live-repo', help='checkout the worker runs from')
    pc = sub.add_parser('claims', help='status | resume: the pause after a job this worker could not read')
    pc.add_argument('action', choices=('status', 'resume'))
    pc.add_argument('--config', required=True)
    ph = sub.add_parser('night', help='on | off: write from 00:00 to 10:00 without n8n; now: the whole queue at once; status')
    ph.add_argument('action', choices=('on', 'off', 'now', 'status'))
    ph.add_argument('--config', required=True)
    ph.add_argument('--follow', action='store_true', help='with now: show what is done until the queue is empty')
    pt2 = sub.add_parser('translate-file', help='translate one article by hand: the texts from a file into a file, nothing is sent')
    pt2.add_argument('task')
    pt2.add_argument('out')
    pw = sub.add_parser('watchdog')
    pw.add_argument('--config', required=True)
    pw.add_argument('--log')
    pb = sub.add_parser('reboot-weekly', help='weekly maintenance reboot: only without work in flight, else defer (<= 3)')
    pb.add_argument('--config', required=True)
    pb.add_argument('--log')
    pb.add_argument('--dry-run', action='store_true', help='decide and log only: no state, no Telegram, no reboot')
    pr2 = sub.add_parser('boot-report', help='after a Windows start: Ollama, serve, gemma -> Telegram')
    pr2.add_argument('--config', required=True)
    pr2.add_argument('--log')
    pr2.add_argument('--wait', type=int, default=900, help='seconds to wait for Ollama, serve and gemma')
    a = p.parse_args(argv)
    return {'digests': cmd_digests, 'check': cmd_check, 'run': cmd_run, 'serve': cmd_serve,
            'step-secret': cmd_step_secret, 'telegram-chat': cmd_telegram_chat,
            'telegram-test': cmd_telegram_test, 'install': cmd_install, 'watchdog': cmd_watchdog,
            'schedule': cmd_schedule, 'check-stats': cmd_check_stats, 'wake': cmd_wake, 'session': cmd_session,
            'reboot-weekly': cmd_reboot_weekly, 'boot-report': cmd_boot_report, 'serve-stop': cmd_serve_stop, 'stats': cmd_stats,
            'sleep-guard': cmd_sleep_guard, 'claims': cmd_claims, 'lab': cmd_lab, 'night': cmd_night,
            'translate-file': cmd_translate_file}[a.cmd](a) or 0


if __name__ == '__main__':
    sys.exit(main())
