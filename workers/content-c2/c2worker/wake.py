"""Sleep + wake mode: the PC sleeps between work sessions and Windows wakes it on a timer.

A scheduled task "CyberDat C2 wake" (python -m c2worker wake install) has one daily trigger per time in config
wake.times and the setting "wake the computer to run this task". Each run is one session (python -m c2worker session):

  1. keep the system awake while the session runs (SetThreadExecutionState), note when Windows last woke and why
     (System log, Power-Troubleshooter event 1);
  2. wait until Docker, n8n (/healthz), Ollama, the worker step API and the ComfyUI files are there - they start on
     their own (Docker Desktop and Ollama at logon, the n8n container restart=unless-stopped, serve by its logon task;
     ComfyUI runs only while images are drawn and the worker starts it);
  3. one status step through serve (the VPS /status call: the heartbeat the VPS watchdog expects in every wake window);
  4. drain the queue only when the owner's schedule is on (schedule.json from `c2worker schedule on`): run the C2
     workflow in n8n one job at a time until the claim hands out no job, a step fails, or wake.max_jobs jobs are done.
     With the schedule off (a manual pause) the session checks the services and drains nothing;
  5. put the PC to sleep (S3 via SetSuspendState, never hibernation: wake timers do not fire from it on every board)
     only when no job is between claim and notify, nobody used the mouse or keyboard for wake.idle_minutes, and the
     GPU is not busy with another program (utilisation below wake.gpu_busy_percent while the worker is idle). When a
     condition does not clear within wake.sleep_wait_minutes the PC stays on: the owner is working;
  6. one Telegram message per session, sent before the sleep:
     "ПК проснулся в HH:MM, сделано N статей, ушёл в сон." (+ a line when a service did not come up).

Outbound only: no listening port, no Wake-on-LAN, no reboot. A wake the PC misses (switched off, no power) is noticed
by the VPS watchdog: no /status call from this worker inside the wake window (see README).
"""
import ctypes
import json
import re
import subprocess
import time
from pathlib import Path

from . import n8nsync, watchdog
from .telegram import clean

TASK_NAME = 'CyberDat C2 wake'
SESSION_FILE = watchdog.WAKE_SESSION_FILE
HISTORY_FILE = 'wake-history.jsonl'
DEFAULTS = {'times': ['06:30', '12:30', '18:30'], 'max_jobs': 3, 'idle_minutes': 15, 'gpu_busy_percent': 30,
            'services_wait_minutes': 10, 'sleep_wait_minutes': 30, 'job_timeout_minutes': 60}
WOKE_RECENT_S = 15 * 60          # a wake event this close before the session start is "this" wake
WAKE_TIMER_TYPE = 8              # Power-Troubleshooter wake source type of a wake timer (seen 14.12; 5 = a USB device)
WAKE_INPUT_SLACK_S = 60          # the input counter is reset around a timer wake (14.12: 26 s after it) with nobody there
TIME_RE = re.compile(r'^([01]\d|2[0-3]):[0-5]\d$')
ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
VPS_MODES = ('running', 'paused', 'draining')
SERVICES = (('docker', 'Docker'), ('n8n', 'n8n'), ('ollama', 'Ollama'), ('serve', 'worker serve'), ('comfy', 'ComfyUI'))


class ConfigError(ValueError):
    pass


def settings(c):
    """config.wake merged over DEFAULTS; ConfigError on a bad value (load_config turns it into BLOCKED)."""
    w = c.get('wake', {})
    if not isinstance(w, dict) or set(w) - set(DEFAULTS):
        raise ConfigError('wake = {%s}' % ', '.join(DEFAULTS))
    s = dict(DEFAULTS, **w)
    t = s['times']
    if not isinstance(t, list) or not 1 <= len(t) <= 12 or not all(isinstance(x, str) and TIME_RE.match(x) for x in t) \
            or len(set(t)) != len(t):
        raise ConfigError('wake.times must be 1-12 distinct "HH:MM" strings')
    limits = {'max_jobs': (1, 20), 'idle_minutes': (1, 240), 'gpu_busy_percent': (1, 100),
              'services_wait_minutes': (1, 60), 'sleep_wait_minutes': (1, 240), 'job_timeout_minutes': (5, 240)}
    for k, (lo, hi) in limits.items():
        v = s[k]
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise ConfigError('wake.%s must be an integer %d-%d' % (k, lo, hi))
    s['times'] = sorted(t)
    return s


# ---------------------------------------------------------------- the Windows task
def task_script(python, workdir, config, log_file, times):
    """PowerShell that (re)registers the wake task for the current user: one daily trigger per time, WakeToRun,
    runs only while the user is logged on (interactive: GetLastInputInfo sees the owner's input), no missed-run catch-up
    (a missed wake is the VPS watchdog's business, a late session must not surprise the owner)."""
    q = lambda s: "'" + str(s).replace("'", "''") + "'"   # noqa: E731
    args = '-X utf8 -B -m c2worker session --config "%s" --log "%s"' % (config, log_file)
    triggers = ', '.join('(New-ScheduledTaskTrigger -Daily -At %s)' % q(t) for t in times)
    return ('$a = New-ScheduledTaskAction -Execute %s -Argument %s -WorkingDirectory %s; '
            '$t = @(%s); '
            '$s = New-ScheduledTaskSettingsSet -WakeToRun -MultipleInstances IgnoreNew -AllowStartIfOnBatteries '
            '-DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 4); '
            '$p = New-ScheduledTaskPrincipal -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) '
            '-LogonType Interactive -RunLevel Limited; '
            'Register-ScheduledTask -TaskName %s -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null'
            % (q(python), q(args), q(workdir), triggers, q(TASK_NAME)))


def remove_script():
    return "Unregister-ScheduledTask -TaskName '%s' -Confirm:$false" % TASK_NAME.replace("'", "''")


def toggle_script(enable):
    return "%s-ScheduledTask -TaskName '%s' | Out-Null" % ('Enable' if enable else 'Disable', TASK_NAME.replace("'", "''"))


def status_script():
    return ("$t = Get-ScheduledTask -TaskName '%s' -ErrorAction Stop; $i = $t | Get-ScheduledTaskInfo; "
            "[pscustomobject]@{state=[string]$t.State; wake=$t.Settings.WakeToRun; "
            "times=@($t.Triggers | ForEach-Object { ([datetime]$_.StartBoundary).ToString('HH:mm') }); "
            "next=if ($i.NextRunTime) { $i.NextRunTime.ToString('s') } else { $null }; "
            "last=if ($i.LastRunTime) { $i.LastRunTime.ToString('s') } else { $null }; last_result=$i.LastTaskResult} "
            "| ConvertTo-Json -Compress" % TASK_NAME.replace("'", "''"))


# power settings that decide whether a timer can wake the PC (read with powercfg, no admin needed)
POWER_SETTINGS = {
    'wake_timers': ('SUB_SLEEP', 'RTCWAKE'),            # 1 = enabled (0 disabled, 2 important timers only)
    'sleep_after_s': ('SUB_SLEEP', 'STANDBYIDLE'),
    'hibernate_after_s': ('SUB_SLEEP', 'HIBERNATEIDLE'),  # sleep -> hibernation after this long: 0 = never
    'hybrid_sleep': ('SUB_SLEEP', 'HYBRIDSLEEP'),
}


def parse_powercfg(text):
    """(ac, dc) from `powercfg /q SCHEME_CURRENT <sub> <setting>` in any UI language (the last two hex values)."""
    vals = re.findall(r':\s*(0x[0-9a-fA-F]{8})\s*$', text, re.M)
    if len(vals) < 2:
        return None
    return int(vals[-2], 16), int(vals[-1], 16)


def power_report(run=None):
    """{name: {'ac': int, 'dc': int}} for POWER_SETTINGS plus the available sleep states and problems (Russian)."""
    run = run or (lambda cmd: subprocess.run(cmd, capture_output=True, timeout=30).stdout.decode('cp866', 'replace'))
    out = {}
    for name, (sub, key) in POWER_SETTINGS.items():
        v = parse_powercfg(run(['powercfg', '/q', 'SCHEME_CURRENT', sub, key]))
        out[name] = {'ac': v[0], 'dc': v[1]} if v else None
    problems = []
    wt = out.get('wake_timers')
    if wt is None or wt['ac'] != 1:
        problems.append('таймеры пробуждения не разрешены (сеть): powercfg /setacvalueindex SCHEME_CURRENT SUB_SLEEP RTCWAKE 1')
    hib = out.get('hibernate_after_s')
    if hib is not None and hib['ac'] != 0:
        problems.append('через %d мин сна Windows переводит ПК в гибернацию (сеть); таймеры из неё срабатывают не на '
                        'всех платах: powercfg /setacvalueindex SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE 0' % (hib['ac'] // 60))
    out['problems'] = problems
    return out


# ---------------------------------------------------------------- probes (tests replace this object)
class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [('cbSize', ctypes.c_uint), ('dwTime', ctypes.c_uint)]


class Probes:
    def __init__(self, step_port, comfy_root, comfy_workflow, step_secret=None, docker=None):
        self.wd = watchdog.Probes(step_port, comfy_root, comfy_workflow, docker=docker)
        self.step_port, self.step_secret = step_port, step_secret      # step_secret: a vault.Secret (never printed)

    def vps_status(self):
        """One status step through serve (serve asks the VPS /status and records it in watch.json): the heartbeat the
        VPS watchdog sees for this wake window even when the queue is not drained. Returns the mode or an error code."""
        import urllib.error
        import urllib.request
        if self.step_secret is None:
            return 'no_step_secret'
        port = self.step_port
        req = urllib.request.Request('http://127.0.0.1:%d/v1/status' % port, data=b'{}', method='POST', headers={
            'Authorization': 'Bearer ' + self.step_secret.reveal(), 'Content-Type': 'application/json',
            'Host': '127.0.0.1:%d' % port})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=120) as r:
                out = json.loads(r.read().decode('utf-8'))
            return out.get('mode') or out.get('status') or 'ok'
        except urllib.error.HTTPError as e:
            return 'http_%d' % e.code
        except (OSError, ValueError) as e:
            return type(e).__name__

    def service(self, name):
        if name == 'docker':
            return self.wd.docker_ok()
        if name == 'n8n':
            return self.wd.n8n_ok()
        if name == 'ollama':
            return self.wd.ollama_ok()
        if name == 'serve':
            return self.wd.serve_ok()
        return self.wd.comfy_missing() is None

    def idle_seconds(self):
        """Seconds since the last mouse/keyboard input of the logged-on user (GetLastInputInfo; the tick count runs on
        through sleep, so after a timer wake the idle time includes the hours asleep)."""
        lii = _LASTINPUTINFO(ctypes.sizeof(_LASTINPUTINFO), 0)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return None
        return ((ctypes.windll.kernel32.GetTickCount() - lii.dwTime) & 0xFFFFFFFF) / 1000.0

    def gpu_percent(self):
        """Highest GPU utilisation now (nvidia-smi), None when it cannot be read."""
        try:
            p = subprocess.run(['nvidia-smi', '--query-gpu=utilization.gpu', '--format=csv,noheader,nounits'],
                               capture_output=True, timeout=20)
            vals = [int(x) for x in p.stdout.decode('ascii', 'replace').split() if x.strip().isdigit()]
            return max(vals) if p.returncode == 0 and vals else None
        except (OSError, subprocess.SubprocessError, ValueError):
            return None

    def last_wake(self):
        """(epoch, source, type) of the last wake from sleep (System log, Power-Troubleshooter id 1), None if not found."""
        ps = ("$e = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Power-Troubleshooter'; "
              "Id=1} -MaxEvents 1 -ErrorAction Stop; [pscustomobject]@{at=[DateTimeOffset]::new($e.TimeCreated)"
              ".ToUnixTimeSeconds(); source=[string]$e.Properties[14].Value; type=[int]$e.Properties[12].Value} "
              "| ConvertTo-Json -Compress")
        try:
            p = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True, timeout=60)
            d = json.loads(p.stdout.decode('utf-8', 'replace') or 'null')
            return (int(d['at']), d.get('source') or ('type %s' % d.get('type')), d.get('type')) if d else None
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            return None

    def keep_awake(self, on):
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if on else 0))

    def run_workflow(self, timeout_s):
        """One manual run of the C2 workflow inside the n8n container (the CLI needs its own task-broker port while the
        main n8n process holds 5679). Blocks until the run ends."""
        n8nsync.run(['docker', 'exec', '-e', 'N8N_RUNNERS_BROKER_PORT=5690', n8nsync.CONTAINER, 'n8n', 'execute',
                     '--id=' + n8nsync.WORKFLOW_ID], timeout=timeout_s)

    def suspend(self):
        """S3 sleep (not hibernation), wake events allowed. Returns after the PC wakes again. SetSuspendState needs
        SeShutdownPrivilege enabled in the process token (a standard user holds it, disabled by default)."""
        enable_shutdown_privilege()
        return bool(ctypes.windll.powrprof.SetSuspendState(False, False, False))


class _LUID(ctypes.Structure):
    _fields_ = [('LowPart', ctypes.c_uint32), ('HighPart', ctypes.c_int32)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [('PrivilegeCount', ctypes.c_uint32), ('Luid', _LUID), ('Attributes', ctypes.c_uint32)]


def enable_shutdown_privilege():
    """Enables SeShutdownPrivilege for this process; False when the token does not hold it."""
    adv, k32 = ctypes.windll.advapi32, ctypes.windll.kernel32
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    adv.AdjustTokenPrivileges.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(_TOKEN_PRIVILEGES), ctypes.c_uint32,
                                          ctypes.c_void_p, ctypes.c_void_p]
    tok = ctypes.c_void_p()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(tok)):   # ADJUST | QUERY
        return False
    try:
        tp = _TOKEN_PRIVILEGES(1, _LUID(), 0x00000002)                                         # SE_PRIVILEGE_ENABLED
        if not adv.LookupPrivilegeValueW(None, 'SeShutdownPrivilege', ctypes.byref(tp.Luid)):
            return False
        ok = adv.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None)
        return bool(ok) and k32.GetLastError() == 0
    finally:
        k32.CloseHandle(tok)


# ---------------------------------------------------------------- the session
def _hm(ts, localtime=time.localtime):
    return time.strftime('%H:%M', localtime(ts))


def articles_word(n):
    if n % 10 == 1 and n % 100 != 11:
        return 'статья'
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return 'статьи'
    return 'статей'


class Session:
    def __init__(self, root, cfg, probes, send, store=None, clock=time.time, sleep=time.sleep, log=print,
                 localtime=time.localtime):
        self.root, self.cfg, self.p, self.send, self.store = Path(root), cfg, probes, send, store
        self.clock, self.sleep, self.log, self.localtime = clock, sleep, log, localtime

    def _write(self, rec):
        watchdog._atomic_json(self.root / SESSION_FILE, rec)

    def run(self, test=False, do_sleep=True):
        """One session. Returns the summary dict (also kept in wake-session.json and wake-history.jsonl)."""
        start = int(self.clock())
        rec = {'state': 'starting', 'started_at': start, 'test': bool(test)}
        self._write(rec)
        self.p.keep_awake(True)
        try:
            wake = self.p.last_wake()
            rec['woke_at'] = wake[0] if wake and start - WOKE_RECENT_S <= wake[0] <= start + 60 else None
            rec['wake_source'] = wake[1] if rec['woke_at'] else None
            rec['timer_wake'] = bool(rec['woke_at']) and len(wake) > 2 and wake[2] == WAKE_TIMER_TYPE
            rec['services'] = self.wait_services()
            rec['vps_status'] = self.p.vps_status() if rec['services']['serve']['ok'] else 'serve_down'
            rec['state'] = 'draining'
            self._write(rec)
            rec.update(self.drain())
            rec['state'] = 'deciding'
            self._write(rec)
            woke = rec['woke_at'] if rec['timer_wake'] else None
            rec['sleep_blockers'] = self.wait_sleep_conditions(woke) if do_sleep else self.sleep_blockers(woke)
            rec['will_sleep'] = bool(do_sleep) and not rec['sleep_blockers']
            if rec['will_sleep'] and self.last_of_day(start):
                rec['day_stats'] = watchdog.stats_before_sleep(self.root, self.send, int(self.clock()),
                                                               rec['drain_stop'] != 'schedule_off', self.localtime)
            rec['message'] = self.message(rec)
            try:
                self.send(rec['message'])
                rec['sent'] = True
            except Exception as e:  # noqa: BLE001 - the sleep must not depend on Telegram
                rec['sent'], rec['send_error'] = False, getattr(e, 'code', type(e).__name__)
            rec['ended_at'] = int(self.clock())
            rec['state'] = 'sleeping' if rec['will_sleep'] else 'awake'
            self._write(rec)
            with open(self.root / HISTORY_FILE, 'a', encoding='utf-8') as f:
                f.write(json.dumps(rec, ensure_ascii=False) + '\n')
            self.log('session %s: woke=%s source=%s services=%s jobs=%d articles=%d drain=%s blockers=%s sleep=%s sent=%s' % (
                time.strftime('%Y-%m-%d %H:%M:%S', self.localtime(start)),
                _hm(rec['woke_at'], self.localtime) if rec['woke_at'] else '-', rec['wake_source'] or '-',
                ','.join('%s=%s' % (k, v['ok']) for k, v in rec['services'].items()), rec['jobs'], rec['articles'],
                rec['drain_stop'], rec['sleep_blockers'] or '-', rec['will_sleep'], rec['sent']))
        finally:
            self.p.keep_awake(False)
        if rec['will_sleep']:
            rec['suspend_ok'] = self.p.suspend()
            rec['resumed_at'] = int(self.clock())
            self.log('session: resumed at %s (suspend %s)' % (time.strftime('%H:%M:%S', self.localtime(rec['resumed_at'])),
                                                               'ok' if rec['suspend_ok'] else 'FAILED'))
            rec['state'] = 'resumed'
            self._write(rec)
        return rec

    def last_of_day(self, start):
        """True when the session started at or after the last wake time of the day (config wake.times)."""
        t = self.localtime(start)
        last = max(tuple(int(x) for x in hm.split(':')) for hm in self.cfg['times'])
        return (t.tm_hour, t.tm_min) >= last

    def wait_services(self):
        """{name: {'ok': bool, 'after_s': seconds until it answered or None}} - waits up to services_wait_minutes."""
        t0 = self.clock()
        limit = self.cfg['services_wait_minutes'] * 60
        out = {name: {'ok': False, 'after_s': None} for name, _ in SERVICES}
        while True:
            for name, _ in SERVICES:
                if not out[name]['ok'] and self.p.service(name):
                    out[name] = {'ok': True, 'after_s': int(self.clock() - t0)}
            if all(v['ok'] for v in out.values()) or self.clock() - t0 >= limit:
                return out
            self.sleep(15)

    def drain(self):
        """Runs the workflow job by job while the owner's schedule is on. {'jobs', 'articles', 'drain_stop'}."""
        sched = watchdog.read_json(self.root / watchdog.SCHEDULE_FILE)
        out = {'jobs': 0, 'articles': 0, 'drain_stop': None}
        if sched.get('state') != 'on':
            out['drain_stop'] = 'schedule_off'
            return out
        for _ in range(self.cfg['max_jobs']):
            if not self._wait_idle():
                out['drain_stop'] = 'job_in_progress'
                return out
            before = (watchdog.read_json(self.root / watchdog.WATCH_FILE).get('last_claim') or {}).get('at') or 0
            try:
                self.p.run_workflow(self.cfg['job_timeout_minutes'] * 60)
            except Exception as e:  # noqa: BLE001
                out['drain_stop'] = 'workflow_error:%s' % type(e).__name__
                return out
            claim = watchdog.read_json(self.root / watchdog.WATCH_FILE).get('last_claim') or {}
            if (claim.get('at') or 0) <= before:
                out['drain_stop'] = 'no_claim'
                return out
            if claim.get('status') != 'claimed':
                out['drain_stop'] = claim.get('status') or 'claim_failed'
                return out
            out['jobs'] += 1
            if self._accepted():
                out['articles'] += 1
        out['drain_stop'] = 'max_jobs'
        return out

    def _wait_idle(self):
        t0 = self.clock()
        while n8nsync.worker_busy(self.store):
            if self.clock() - t0 > self.cfg['job_timeout_minutes'] * 60:
                return False
            self.sleep(30)
        return True

    def _accepted(self):
        rec = self.store.step() if self.store is not None else None
        return bool(rec) and rec.get('state') == 'done' and (rec.get('ack') or {}).get('route') == 'complete'

    def sleep_blockers(self, timer_woke_at=None):
        """Why the PC must not sleep now (Russian phrases); [] = it may sleep. After a timer wake, no input since the
        wake (give or take the counter reset Windows does around it) means nobody is there: the PC was asleep before."""
        out = []
        if n8nsync.worker_busy(self.store):
            out.append('задание в работе')
        idle = self.p.idle_seconds()
        untouched = timer_woke_at is not None and idle is not None and \
            idle >= self.clock() - timer_woke_at - WAKE_INPUT_SLACK_S
        if not untouched and (idle is None or idle < self.cfg['idle_minutes'] * 60):
            out.append('владелец за ПК (ввод %s назад)' % ('?' if idle is None else '%d мин' % (idle // 60)))
        samples = [g for g in (self.p.gpu_percent() for _ in range(3)) if g is not None]
        if samples and sum(samples) / len(samples) >= self.cfg['gpu_busy_percent']:
            out.append('видеокарта занята другой программой (%d%%)' % round(sum(samples) / len(samples)))
        return out

    def wait_sleep_conditions(self, timer_woke_at=None):
        t0 = self.clock()
        while True:
            b = self.sleep_blockers(timer_woke_at)
            if not b or self.clock() - t0 >= self.cfg['sleep_wait_minutes'] * 60:
                return b
            self.sleep(60)

    def message(self, rec):
        if rec['woke_at']:
            head = 'ПК проснулся в %s' % _hm(rec['woke_at'], self.localtime)
        else:
            head = 'Сессия в %s (ПК не спал)' % _hm(rec['started_at'], self.localtime)
        n = rec['articles']
        lines = ['%s, сделано %d %s, %s.' % (head, n, articles_word(n),
                                             'ушёл в сон' if rec['will_sleep'] else
                                             'остался включённым: ' + '; '.join(rec['sleep_blockers'] or ['сон выключен']))]
        down = [label for name, label in SERVICES if not rec['services'][name]['ok']]
        if down:
            lines.append('Не поднялись за %d мин: %s.' % (self.cfg['services_wait_minutes'], ', '.join(down)))
        if rec.get('vps_status') not in VPS_MODES:
            lines.append('VPS /status не получен: %s.' % rec.get('vps_status'))
        if rec['drain_stop'] == 'schedule_off':
            lines.append('Очередь не разбиралась: расписание выключено.')
        elif rec['drain_stop'] not in ('no_job', 'max_jobs') and rec['drain_stop']:
            lines.append('Разбор очереди остановлен: %s.' % rec['drain_stop'])
        if rec.get('test'):
            lines[0] = '[проверка] ' + lines[0]
        return 'CyberDat C2 — сон/пробуждение:\n' + '\n'.join(clean(x, 300) for x in lines)
