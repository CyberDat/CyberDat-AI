"""Is there room on the video card for the model, and does it answer at its usual speed? Asked before every new article.

On the night of 01.01.2027 a browser held 30 GB for its pictures. Ollama reported 30.3 GiB free, loaded the model all the same, and
Windows moved it to and fro over the bus: 20 to 40 times slower, every article ran out of time. So two things are looked at here:

  * what the other programs hold, from the counters of Windows (GPU Process Memory, Total Committed), by process. What Ollama or the
    driver call free is not used: it was wrong that night. Names of programs only: no title, tab or address is read anywhere.
  * the speed of one short question. Under a quarter of the usual speed is slow. A single hiccup does not count.

At night, with nobody at the PC, a browser built on Chromium that holds the memory gets its graphics process ended (--type=gpu-process)
and nothing else: the browser starts a new one by itself, windows and tabs stay. Twice a night at most. No other program is touched."""
import ctypes
import logging
import os
import re
import time
from collections import namedtuple
from ctypes import wintypes

log = logging.getLogger('c2worker.card')
REASON = 'video_memory'
# gemma4:31b with a context of 16384 takes 25.3 of 32.6 GB. Measured 01.01.2027 with a program that held more and more: others at 7.3, 9.3 and
# 11.4 GB cost little (Windows puts aside what is not in use), from 13.5 GB on the reading fell to 90 tokens a second. Under this the speed decides.
ROOM_MB = 12000
READ_TPS, TOLD_TPS = 1800, 150       # the usual speed: reading 1700-2100, answering 140-165 tokens a second
SLOW = 0.25
QUESTION_S = 20                      # a question that takes longer is slow whatever it says
BIG_MB = 3000                        # a graphics process under this is not what fills the card
FREED_A_NIGHT = 2
SETTLE_S = 20                        # the browser starts its graphics anew
BROWSERS = {'chrome.exe': 'Chrome', 'msedge.exe': 'Edge', 'brave.exe': 'Brave', 'opera.exe': 'Opera', 'vivaldi.exe': 'Vivaldi', 'chromium.exe': 'Chromium',
            'browser.exe': 'Яндекс Браузер'}
OURS = ('ollama.exe', 'llama-server.exe', 'ollama_llama_server.exe')
Use = namedtuple('Use', 'pid exe mb')


# ------------------------------------------------------------------------------------------------ Windows
class _Value(ctypes.Structure):
    _fields_ = [('status', wintypes.DWORD), ('large', ctypes.c_longlong)]


class _Item(ctypes.Structure):
    _fields_ = [('name', wintypes.LPWSTR), ('value', _Value)]


def committed():
    """{pid: MB} of video memory asked for, by process, on the card that holds the most; None when Windows does not say."""
    pdh, query, counter = ctypes.WinDLL('pdh'), ctypes.c_void_p(), ctypes.c_void_p()
    if pdh.PdhOpenQueryW(None, None, ctypes.byref(query)):
        return None
    try:
        if pdh.PdhAddEnglishCounterW(query, r'\GPU Process Memory(*)\Total Committed', None, ctypes.byref(counter)) or pdh.PdhCollectQueryData(query):
            return None
        size, count = wintypes.DWORD(0), wintypes.DWORD(0)
        for _ in range(5):                               # programs come and go between the two calls
            pdh.PdhGetFormattedCounterArrayW(counter, 0x400, ctypes.byref(size), ctypes.byref(count), None)
            buf = ctypes.create_string_buffer(size.value + 4096)
            size.value += 4096
            if size.value > 4096 and not pdh.PdhGetFormattedCounterArrayW(counter, 0x400, ctypes.byref(size), ctypes.byref(count), buf):
                break
        else:
            return None
        cards = {}
        for i in ctypes.cast(buf, ctypes.POINTER(_Item))[:count.value]:
            m = re.match(r'pid_(\d+)_luid_(\w+?)_phys', i.name or '')
            if m and i.value.status in (0, 1):
                card = cards.setdefault(m[2], {})
                card[int(m[1])] = card.get(int(m[1]), 0) + i.value.large / 1048576
        return max(cards.values(), key=lambda c: sum(c.values()), default=None)
    except (OSError, ValueError):
        return None
    finally:
        pdh.PdhCloseQuery(query)


def _kernel():
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.OpenProcess.restype = wintypes.HANDLE
    for f in (k.CloseHandle, k.WaitForSingleObject, k.TerminateProcess, k.QueryFullProcessImageNameW):
        f.argtypes = None
    return k


def _programs():
    """{pid: file name} of everything that runs, also of what does not let itself be opened."""
    class Entry(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('usage', wintypes.DWORD), ('pid', wintypes.DWORD), ('heap', ctypes.c_size_t), ('module', wintypes.DWORD), ('threads', wintypes.DWORD),
                    ('parent', wintypes.DWORD), ('base', wintypes.LONG), ('flags', wintypes.DWORD), ('exe', wintypes.WCHAR * 260)]
    k, out, e = _kernel(), {}, Entry()
    k.CreateToolhelp32Snapshot.restype, e.size = wintypes.HANDLE, ctypes.sizeof(Entry)
    h = k.CreateToolhelp32Snapshot(2, 0)
    if h in (None, ctypes.c_void_p(-1).value):
        return out
    more = k.Process32FirstW(wintypes.HANDLE(h), ctypes.byref(e))
    while more:
        out[e.pid] = e.exe.lower()
        more = k.Process32NextW(wintypes.HANDLE(h), ctypes.byref(e))
    k.CloseHandle(wintypes.HANDLE(h))
    return out


def exe_of(pid):
    """The file name of the program, '' when it is not to be seen."""
    k = _kernel()
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return ''
    try:
        buf, n = ctypes.create_unicode_buffer(1024), wintypes.DWORD(1024)
        return os.path.basename(buf.value).lower() if k.QueryFullProcessImageNameW(wintypes.HANDLE(h), 0, buf, ctypes.byref(n)) else ''
    finally:
        k.CloseHandle(wintypes.HANDLE(h))


def is_graphics_process(pid):
    """True when the program was started as the graphics process of a Chromium browser. Only this one switch is looked for; the rest
    of the command line is neither kept nor written anywhere."""
    k, nt = _kernel(), ctypes.WinDLL('ntdll')
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return False
    try:
        buf, need = ctypes.create_string_buffer(65536), wintypes.ULONG(0)
        if nt.NtQueryInformationProcess(wintypes.HANDLE(h), 60, buf, 65536, ctypes.byref(need)) != 0:      # ProcessCommandLineInformation
            return False
        size = ctypes.c_ushort.from_buffer(buf, 0).value
        at = ctypes.c_void_p.from_buffer(buf, ctypes.sizeof(ctypes.c_void_p)).value
        return re.search(r'(?:^|\s)--type=gpu-process(?:\s|$)', ctypes.wstring_at(at, size // 2)) is not None
    finally:
        k.CloseHandle(wintypes.HANDLE(h))


def end_graphics_process(pid, exe):
    """Ends this one process, after one more look that it is still the graphics process of this browser."""
    k = _kernel()
    h = k.OpenProcess(0x1000 | 0x0001 | 0x00100000, False, pid)        # from here on the number belongs to this process
    if not h:
        return False
    try:
        if exe_of(pid) != exe or exe not in BROWSERS or not is_graphics_process(pid):
            return False
        return bool(k.TerminateProcess(wintypes.HANDLE(h), 1)) and k.WaitForSingleObject(wintypes.HANDLE(h), 10000) == 0
    finally:
        k.CloseHandle(wintypes.HANDLE(h))


def restartable():
    """[name] of the browsers whose graphics process this session could end. Nothing is ended: the log of serve says it at the start."""
    k, out = _kernel(), set()
    for u in others() or []:
        h = k.OpenProcess(0x1000 | 0x0001 | 0x00100000, False, u.pid) if u.exe in BROWSERS and is_graphics_process(u.pid) else None
        if h:
            k.CloseHandle(wintypes.HANDLE(h))
            out.add(BROWSERS[u.exe])
    return sorted(out)


# ------------------------------------------------------------------------------------------------ memory
def others():
    """[Use] of everything that is not the model, the biggest first; None when Windows does not say."""
    got = committed()
    if got is None:
        return None
    names = _programs()
    uses = [Use(pid, names.get(pid, ''), int(mb)) for pid, mb in got.items() if mb >= 1]
    return sorted((u for u in uses if u.exe not in OURS), key=lambda u: -u.mb)


def named(uses):
    """What to call the biggest one, and the memory all processes of that program hold."""
    sums = {}
    for u in uses:
        sums[u.exe] = sums.get(u.exe, 0) + u.mb
    exe = max(sums, key=sums.get)
    return BROWSERS.get(exe) or exe or 'неизвестная программа', sums[exe]


# ------------------------------------------------------------------------------------------------ speed
LINE = 'A network segment holds servers that share one address range. The administrator reads the firewall log each morning. '


def speed(ollama, model, num_ctx, clock=time.time):
    """(tokens read a second, tokens told a second); (0, 0) when there was no answer in time."""
    from .ollama import CallFailed
    text = 'Note %d.\n%s\nRetell this note in one paragraph.' % (int(clock() * 1000), ' '.join('%d. %s' % (i, LINE) for i in range(1, 36)))
    try:
        _got, meta = ollama.say(model, [{'role': 'user', 'content': text}], {'num_ctx': num_ctx, 'temperature': 0, 'num_predict': 48}, None, QUESTION_S)
    except CallFailed:
        return 0, 0
    return meta.get('read_tps') or 0, meta.get('told_tps') or 0


def is_slow(tps):
    return tps[0] < READ_TPS * SLOW or tps[1] < TOLD_TPS * SLOW


class Card:
    """look() before the model is loaded, test() once it is there. Both say why no article may begin, or None, and keep what they
    found in self.seen. Windows that does not say who holds the memory stops nothing: then the speed alone decides."""

    def __init__(self, others=others, speed=speed, end=end_graphics_process, graphics=is_graphics_process, sleep=time.sleep):
        self.others, self.speed, self.end, self.graphics, self.sleep = others, speed, end, graphics, sleep
        self.seen = {'why': None}

    def _found(self, why, uses, **more):
        name, mb = named(uses) if uses else (None, 0)
        self.seen = dict(more, why=why, who=name, mb=mb, all_mb=sum(u.mb for u in uses or []))
        if why:
            log.warning('video memory: %s, %s holds %d MB, all others %d MB%s', why, name, mb, self.seen['all_mb'],
                        ', read %d, told %d tokens/s' % more['tps'] if 'tps' in more else '')
        return why

    def look(self):
        """'full' when the others leave too little room for the model, else None."""
        uses = self.others()
        if uses is None:
            return self._found(None, None)
        return self._found('full' if sum(u.mb for u in uses) > ROOM_MB else None, uses)

    def test(self, ollama, model, num_ctx):
        """'slow' when the model in the memory answers far too slowly, else None. One slow answer may be a hiccup, and on a full card one
        answer in between may be fast: after a slow one the next two have to be fast."""
        fast, slow, tps = 0, 0, None
        while fast < (2 if slow else 1) and slow < 2:
            tps = tuple(int(x) for x in self.speed(ollama, model, num_ctx))
            fast, slow = fast + (not is_slow(tps)), slow + is_slow(tps)
        if slow < 2:
            log.info('video memory: read %d, told %d tokens/s', *tps)
            self.seen = {'why': None, 'tps': tps}
            return None
        return self._found('slow', self.others(), tps=tps)

    def browser(self):
        """The graphics process that fills the card, when it belongs to a browser; else None."""
        uses = self.others()
        u = uses[0] if uses else None
        return u if u and u.exe in BROWSERS and u.mb >= BIG_MB and self.graphics(u.pid) else None

    def free(self, use):
        """Ends the graphics process of this browser and gives it time to start a new one."""
        done = self.end(use.pid, use.exe)
        log.warning('video memory: graphics process of %s %s, it held %d MB', BROWSERS[use.exe], 'ended' if done else 'could not be ended', use.mb)
        if done:
            self.sleep(SETTLE_S)
        return done
