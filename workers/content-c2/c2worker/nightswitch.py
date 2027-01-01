"""`c2worker night on|off|now|status`: everything around serve that changes with the mode. on: the n8n schedule is switched off, the
wake task gets one trigger at 00:00, Docker Desktop leaves the autostart when only n8n runs in it, the shortcut comes to the
desktop. off: all of it back. The scenario and the container of n8n are never deleted."""
import subprocess
import sys
import time
from pathlib import Path

from . import n8nsync, nightmode, wake, watchdog

RUN, APPROVED = r'Software\Microsoft\Windows\CurrentVersion\Run', r'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
DOCKER = 'Docker Desktop'
STEP_RU = {'claim': 'спрашиваю задание', 'generate': 'пишу статью', 'verify': 'проверяю', 'submit': 'отправляю', 'fail': 'сообщаю об отказе',
           'illustrate': 'рисую картинки', 'notify': 'пишу в Telegram'}
WHY_RU = {'queue_empty': 'очередь пуста', 'paused': 'на сервере пауза', 'draining': 'на сервере пауза', 'claims_paused': 'новые задания на паузе (c2worker claims status)',
          'error': 'остановлено после трёх ошибок подряд'}


def containers(run=n8nsync.run):
    """Names of the running containers, None when Docker does not answer."""
    try:
        return sorted(run(['docker', 'ps', '--format', '{{.Names}}'], timeout=60).split())
    except Exception:  # noqa: BLE001
        return None


def autostart(on, reg=None):
    """Docker Desktop at sign-in, the way the Task Manager switches it (the entry itself stays). False: there is no entry."""
    import winreg
    reg = reg or winreg
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, RUN) as k:
            reg.QueryValueEx(k, DOCKER)
    except FileNotFoundError:
        return False
    with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, APPROVED, 0, reg.KEY_SET_VALUE) as k:
        reg.SetValueEx(k, DOCKER, 0, reg.REG_BINARY, bytes([2 if on else 3]) + bytes(11))
    return True


def shortcut_script(python, workdir, config, name=nightmode.SHORTCUT):
    """PowerShell for the shortcut on the desktop. WScript.Shell writes file names in the ANSI code page only, hence the detour."""
    q = lambda s: "'" + str(s).replace("'", "''") + "'"   # noqa: E731
    return ("$d = [Environment]::GetFolderPath('Desktop'); $t = Join-Path $d 'c2-night-now.lnk'; "
            "$l = (New-Object -ComObject WScript.Shell).CreateShortcut($t); $l.TargetPath = %s; $l.Arguments = %s; $l.WorkingDirectory = %s; "
            "$l.Save(); Move-Item -LiteralPath $t -Destination (Join-Path $d %s) -Force"
            % (q(python), q('-X utf8 -B -m c2worker night now --follow --config "%s"' % config), q(workdir), q(name + '.lnk')))


def ps(script):
    p = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True)
    return p.returncode == 0


def register_wake(c, config, times, hours, log_file, python, workdir):
    return ps(wake.task_script(python, workdir, config, log_file, times, hours))


def switch_on(root, c, store, register, shortcut, schedule=n8nsync.set_schedule, names=containers, auto=autostart, clock=time.time, say=print):
    """Returns the list of what did not work ([] = all of it)."""
    cfg, bad = nightmode.settings(c), []
    old = nightmode.mode(root)
    kept = {'docker_autostart_off': bool(old.get('docker_autostart_off'))}
    nightmode.set_mode(root, 'on', clock(), **kept)       # first: from now on nobody gets a job by day
    say('Ночной режим включён: статьи пишутся с %s до %s.' % (cfg['from'], cfg['to']))
    running = names()
    if running is None:
        bad.append('Docker не отвечает: расписание n8n не выключено, автозапуск Docker не тронут')
    else:
        try:
            r = schedule(False, store=store, log=say)
            watchdog.record_schedule(root, 'off', 'ночной режим', now=r['restarted_at'])
            say('Расписание n8n выключено, сценарий и контейнер остались.')
        except n8nsync.SyncError as e:
            bad.append('расписание n8n не выключено: %s' % e)
        others = [n for n in running if n != n8nsync.CONTAINER]
        if others:
            say('Автозапуск Docker Desktop не тронут, кроме n8n там работают: %s.' % ', '.join(others))
        elif auto(False):
            kept['docker_autostart_off'] = True
            nightmode.set_mode(root, 'on', clock(), **kept)
            say('Docker Desktop убран из автозапуска.')
    if register([cfg['from']], nightmode.TASK_HOURS):
        say('Пробуждение ПК: каждый день в %s, предел задачи %d ч.' % (cfg['from'], nightmode.TASK_HOURS))
    else:
        bad.append('задача пробуждения не зарегистрирована')
    if shortcut():
        say('Ярлык «%s» на рабочем столе.' % nightmode.SHORTCUT)
    else:
        bad.append('ярлык не создан')
    say('На сайте, в админке «PC wake windows», должно стоять одно окно %s: иначе сервер напишет, что ПК не проснулся.' % cfg['from'])
    return bad


def start_docker(names=containers, exe=Path(r'C:\Program Files\Docker\Docker\Docker Desktop.exe'), wait_s=240, sleep=time.sleep):
    if names() is not None:
        return True
    if not exe.is_file():
        return False
    subprocess.Popen([str(exe)], close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(wait_s // 5):
        sleep(5)
        if n8nsync.CONTAINER in (names() or ()):
            return True
    return False


def switch_off(root, c, store, register, schedule=n8nsync.set_schedule, docker=start_docker, auto=autostart, clock=time.time, say=print):
    bad, old, times = [], nightmode.mode(root), wake.settings(c)['times']
    request = nightmode.requested(root, clock())
    if request:
        nightmode.end_request(root, request)
    kept = {}
    if old.get('docker_autostart_off'):
        if auto(True):
            say('Docker Desktop снова в автозапуске.')
        else:
            bad.append('Docker Desktop не вернулся в автозапуск')
            kept = {'docker_autostart_off': True}
    if register(times, 4):
        say('Пробуждение ПК: %s.' % ', '.join(times))
    else:
        bad.append('задача пробуждения не зарегистрирована')
    nightmode.set_mode(root, 'off', clock(), **kept)      # before the schedule: its first call must get a job
    if docker():
        try:
            r = schedule(True, store=store, log=say)
            watchdog.record_schedule(root, 'on', 'ночной режим выключен', now=r['restarted_at'])
            say('n8n снова запускает работу каждые 30 минут.')
        except n8nsync.SyncError as e:
            bad.append('расписание n8n не включено: %s' % e)
    else:
        bad.append('Docker не запустился: запустите Docker Desktop и повторите команду')
    say('Ночной режим выключен. На сайте, в админке «PC wake windows», верните окна %s.' % ', '.join(times))
    return bad


def follow(root, request, up, clock=time.time, sleep=time.sleep, say=print):
    """Shows what serve does with the request until it is done. Closing the window changes nothing."""
    before, silent = None, 0
    while nightmode.requested(root, clock()):
        w = watchdog.read_json(Path(root) / watchdog.WATCH_FILE)
        step = w.get('step_in_flight')
        if step != before and step in STEP_RU:
            say('%s  %s' % (time.strftime('%H:%M:%S', time.localtime(clock())), STEP_RU[step]))
        before = step
        sleep(2)
        silent = 0 if up() else silent + 1
        if silent == 3:
            say('Worker остановлен. Когда он запустится снова, работа продолжится сама.')
            return 1
    done = watchdog.read_json(Path(root) / nightmode.STATE_FILE).get('last_now') or {}
    if done.get('asked_at') != request['at']:
        say('Запрос снят.')
        return 1
    say('Готово: Cybersecurity — %d, AI News — %d. Причина остановки: %s.' % (done['cyber'], done['ai'], WHY_RU.get(done['why'], done['why'])))
    for line in done.get('failed') or []:
        say('Не получилось: ' + line)
    say('Модели выгружены из видеопамяти.')
    return 0


def status(root, c, seen, clock=time.time, localtime=time.localtime, say=print):
    cfg, m, now = nightmode.settings(c), nightmode.mode(root), clock()
    hm = lambda t: time.strftime('%d.%m %H:%M', localtime(t)) if t else '—'   # noqa: E731
    say('Ночной режим: %s%s, часы %s–%s.' % ('включён' if m['state'] == 'on' else 'выключен', ' с ' + hm(m['at']) if m.get('at') else '', cfg['from'], cfg['to']))
    if m['state'] != 'on':
        return
    say('Сейчас: %s.' % ('ночь' if nightmode.key(now, cfg, localtime) else 'день, новые задания не берутся'))
    if nightmode.requested(root, now):
        say('Идёт «%s».' % nightmode.SHORTCUT)
    d = watchdog.read_json(Path(root) / nightmode.STATE_FILE)
    if d.get('night'):
        say('Ночь %s: /status %s, последний вопрос о задании %s, ждал владельца %d мин, утреннее сообщение %s.' % (
            d['night'], hm(d.get('status_at')), hm(d.get('asked_at')), d.get('owner_s', 0) // 60, hm(d.get('reported_at'))))
        if d.get('waiting') == 'video_memory':
            say('Ждёт видеопамять с %s.' % hm(d.get('room_since')))
    p = seen()
    say('Владелец: %s; ввод %s; видеокарта %s.' % ({'input': 'за ПК', 'gpu': 'видеокарта занята другой программой'}.get(p['why'], 'не за ПК'),
        '%d с назад' % p['idle_s'] if p['idle_s'] is not None else {'nobody': '— никто не вошёл'}.get(p['input'], 'прочитать не удалось'),
        '%d%%' % p['gpu'] if p['gpu'] is not None else '—'))
