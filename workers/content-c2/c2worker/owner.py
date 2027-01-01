"""Is the owner at the PC? Asked before every new article of the night, from serve, which runs in session 0.

The last input. GetLastInputInfo answers only for the session of the caller, and WTSQuerySessionInformation gives 0 as the
last input of the console (both measured on this PC, 30.12.2026). Windows also keeps the time of the last mouse or keyboard
event in a page every process can read, whatever its session: KUSER_SHARED_DATA.LastSystemRITEventTickCount (public header
ntddk.h). Measured against GetLastInputInfo of the signed-in session it differs by less than 1.1 seconds.
A second look guards against a Windows that moves or stops this counter: the watchdog task runs in the session of the owner
every 15 minutes and notes both values (owner-input.json). When they differ, the counter is not used any more.

Nobody signed in: no owner. The input cannot be read: the night works, and the morning message says so.
"""
import ctypes
import statistics
import subprocess
import time
from pathlib import Path

from .reboot import read_json, write_json

INPUT_FILE = 'owner-input.json'
AGREE_S = 60                         # counter and GetLastInputInfo may differ by this much
FRESH_S = 20 * 60                    # a note of the watchdog is used for this long (it comes every 15 minutes)
WAKE_SLACK_S = 60                    # Windows sets the input time anew around a timer wake, with nobody there (14.12: 26 s after it)
GPU_SAMPLES = 7
LAST_INPUT = 0x7FFE0000 + 0x2E4


def _tick():
    return ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF


def idle_shared():
    """Seconds since the last input at this PC, in any session; None when the counter holds nothing usable."""
    try:
        last = ctypes.c_uint32.from_address(LAST_INPUT).value
        idle = ((_tick() - last) & 0xFFFFFFFF) / 1000.0
        k = ctypes.windll.kernel32
        k.GetTickCount64.restype = ctypes.c_ulonglong
        return idle if last and idle <= k.GetTickCount64() / 1000.0 else None
    except (OSError, AttributeError, ValueError):
        return None


def idle_here():
    """Seconds since the last input of the session of this process (GetLastInputInfo), None in case of an error."""
    class Info(ctypes.Structure):
        _fields_ = [('cbSize', ctypes.c_uint), ('dwTime', ctypes.c_uint)]
    i = Info(ctypes.sizeof(Info), 0)
    try:
        return ((_tick() - i.dwTime) & 0xFFFFFFFF) / 1000.0 if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(i)) else None
    except (OSError, AttributeError):
        return None


def signed_in():
    """True when somebody is signed in and his session is on the screen (locked counts), False when not, None unknown."""
    from ctypes import wintypes

    class Session(ctypes.Structure):
        _fields_ = [('id', wintypes.DWORD), ('name', wintypes.LPWSTR), ('state', ctypes.c_int)]
    try:
        wts = ctypes.WinDLL('wtsapi32', use_last_error=True)
        wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        rows, n = ctypes.POINTER(Session)(), wintypes.DWORD()
        if not wts.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(rows), ctypes.byref(n)):
            return None
        try:
            for s in rows[:n.value]:
                if s.state != 0:                         # WTSActive
                    continue
                name, size = wintypes.LPWSTR(), wintypes.DWORD()
                if not wts.WTSQuerySessionInformationW(None, s.id, 5, ctypes.byref(name), ctypes.byref(size)):     # WTSUserName
                    return None
                found = bool(name.value)
                wts.WTSFreeMemory(ctypes.cast(name, ctypes.c_void_p))
                if found:
                    return True
            return False
        finally:
            wts.WTSFreeMemory(ctypes.cast(rows, ctypes.c_void_p))
    except (OSError, AttributeError):
        return None


def note_input(root, now, here=idle_here, shared=idle_shared):
    """Called by the watchdog, in the session of the owner: both values side by side."""
    a, b = here(), shared()
    rec = {'at': int(now), 'input_at': None if a is None else round(now - a, 1), 'counter_at': None if b is None else round(now - b, 1)}
    write_json(Path(root) / INPUT_FILE, rec)
    return rec


def nvidia(what):
    """The numbers nvidia-smi gives for one field, [] when it cannot be read."""
    try:
        p = subprocess.run(['nvidia-smi', '--query-gpu=' + what, '--format=csv,noheader,nounits'], capture_output=True,
                           timeout=20, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return [int(x) for x in p.stdout.decode('ascii', 'replace').split() if x.isdigit()] if p.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        return []


def gpu_percent():
    """Use of the video card now, None when it cannot be read."""
    return max(nvidia('utilization.gpu'), default=None)


class Presence:
    def __init__(self, root, cfg, last_wake=None, clock=time.time, sleep=time.sleep, signed_in=signed_in, idle=idle_shared, gpu=gpu_percent):
        self.root, self.cfg, self.last_wake, self.clock, self.sleep = Path(root), cfg, last_wake, clock, sleep
        self.signed_in, self.idle, self.gpu = signed_in, idle, gpu

    def input(self):
        """('read' | 'nobody' | 'unreadable', time of the last input or None)"""
        if self.signed_in() is False:
            return 'nobody', None
        now, note = self.clock(), read_json(self.root / INPUT_FILE)
        idle = self.idle()
        at = None if idle is None else now - idle
        seen, counter = note.get('input_at'), note.get('counter_at')
        if seen is not None and 0 <= now - note.get('at', 0) < FRESH_S and (at is None or counter is None or abs(seen - counter) > AGREE_S):
            return 'read', seen                          # the counter is of no use here: what the watchdog saw
        return ('unreadable', None) if at is None or seen is not None and counter is not None and abs(seen - counter) > AGREE_S else ('read', at)

    def own_wake(self, at):
        """True when the input time is only the trace of our own timer that woke the PC."""
        w = self.last_wake() if self.last_wake is not None else None
        return bool(w) and w[2] and w[0] - WAKE_SLACK_S <= at <= w[0] + WAKE_SLACK_S

    def check(self):
        """{'why': None | 'input' | 'gpu', 'input': ..., 'idle_s': ..., 'gpu': ...}. Claude Code, Codex and VS Code do not count."""
        how, at = self.input()
        idle = None if at is None else max(0, self.clock() - at)
        out = {'why': None, 'input': how, 'idle_s': None if idle is None else int(idle), 'gpu': None}
        if idle is not None and idle < self.cfg['input_minutes'] * 60 and not self.own_wake(at):
            return dict(out, why='input')
        got = []
        for i in range(GPU_SAMPLES):
            if i:
                self.sleep(1)
            g = self.gpu()
            if g is None:
                break
            got.append(g)
        if got:                                          # the middle one: a single peak is no work
            out['gpu'] = int(statistics.median(got))
            if out['gpu'] >= self.cfg['gpu_busy_percent']:
                out['why'] = 'gpu'
        return out
