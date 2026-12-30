"""Night mode: articles are written from 00:00 to 10:00, by day the PC is free. This file holds what every part has to know:
the hours (config night), the switch (night-mode.json in the data directory, `c2worker night on|off`), the request
"write now" (night-now.json, `c2worker night now`) and the record of the current night (night.json, written by serve).
The loop itself is night.py, the owner at the PC is owner.py.

A night has the date of its day: the night 2026-12-31 runs from 00:00 to 10:00 of that day. Everything is decided on the
local wall clock, so the change to summer time needs no rule of its own (that night has 9 hours, the one in autumn 11).
"""
import re
import time
from pathlib import Path

from .reboot import read_json, week_key, write_json

MODE_FILE, NOW_FILE, STATE_FILE = 'night-mode.json', 'night-now.json', 'night.json'
DEFAULTS = {'from': '00:00', 'to': '10:00', 'input_minutes': 15, 'gpu_busy_percent': 30}
TIME_RE = re.compile(r'^([01]\d|2[0-3]):[0-5]\d$')
NOW_KEPT_S = 12 * 3600              # a request older than this is forgotten (serve was off)
TASK_HOURS = 14                     # limit of the wake task: 11 hours in autumn, the last article, the wait for sleep
SHORTCUT = 'Написать статьи сейчас'
REBOOT_DAY, REBOOT_HOURS = 6, (4, 5, 6, 7)      # ops/install-boot-tasks.ps1: Sunday 04:00 and three retries
REBOOT_BEFORE_S, REBOOT_AFTER_S = 20 * 60, 5 * 60


class ConfigError(ValueError):
    pass


def settings(c):
    """config.night over DEFAULTS; ConfigError on a bad value."""
    n = c.get('night', {})
    if not isinstance(n, dict) or set(n) - set(DEFAULTS):
        raise ConfigError('night = {%s}' % ', '.join(DEFAULTS))
    s = dict(DEFAULTS, **n)
    if not all(isinstance(s[k], str) and TIME_RE.match(s[k]) for k in ('from', 'to')) or s['from'] >= s['to']:
        raise ConfigError('night.from and night.to must be "HH:MM", from before to')
    for k, (lo, hi) in {'input_minutes': (1, 240), 'gpu_busy_percent': (1, 100)}.items():
        if not isinstance(s[k], int) or isinstance(s[k], bool) or not lo <= s[k] <= hi:
            raise ConfigError('night.%s must be an integer %d-%d' % (k, lo, hi))
    return s


def mode(root):
    """The record of `night on|off`; {'state': 'off'} when never switched."""
    m = read_json(Path(root) / MODE_FILE)
    return m if m.get('state') in ('on', 'off') else {'state': 'off'}


def is_on(root):
    return mode(root)['state'] == 'on'


def set_mode(root, state, now, **more):
    rec = dict(more, state=state, at=int(now))
    write_json(Path(root) / MODE_FILE, rec)
    return rec


def key(ts, cfg, localtime=time.localtime):
    """The date of the night ts lies in, None by day."""
    t = localtime(ts)
    return time.strftime('%Y-%m-%d', t) if cfg['from'] <= time.strftime('%H:%M', t) < cfg['to'] else None


def request_now(root, now):
    """Ask serve to write everything in the queue. A request that is still open stays as it is."""
    old = requested(root, now)
    if old:
        return old, False
    rec = {'at': round(now, 3)}
    write_json(Path(root) / NOW_FILE, rec)
    return rec, True


def requested(root, now):
    r = read_json(Path(root) / NOW_FILE)
    at = r.get('at')
    return r if isinstance(at, (int, float)) and not isinstance(at, bool) and now - at < NOW_KEPT_S else None


def end_request(root, request):
    p = Path(root) / NOW_FILE
    if read_json(p).get('at') == request.get('at'):
        p.unlink(missing_ok=True)


def reboot_ahead(root, now, localtime=time.localtime):
    """True shortly before and after each hour of the weekly reboot while it is still to come: an article begun at 03:55
    would put it off, one begun behind the decision would be cut."""
    t = localtime(now)
    if t.tm_wday != REBOOT_DAY:
        return False
    s = read_json(Path(root) / 'reboot.json')
    if s.get('week') == week_key(now, localtime) and s.get('outcome'):
        return s['outcome'] == 'rebooted' and 0 <= now - (s.get('last_run') or 0) < REBOOT_AFTER_S
    sec = t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec
    return any(-REBOOT_BEFORE_S <= sec - h * 3600 < REBOOT_AFTER_S for h in REBOOT_HOURS)
