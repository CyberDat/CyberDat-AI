"""The night in serve: it asks for a job by itself, takes it through the steps n8n used to call (generate, verify, submit or
fail, illustrate, notify) and asks for the next one. n8n and Docker are not needed. Hours, switch and files: nightmode.py.

  * Between 00:00 and 10:00. An empty queue is asked again every 15 minutes, because the server adds topics after midnight too.
    At 10:00 nothing new is taken, an article already begun is finished, then the models leave the video memory.
  * After an error the next job is asked for 15 minutes later. An article already begun is saved by Finisher (stepapi.py) as before.
  * Before each new article: is the owner at the PC (owner.py)? Then nothing is taken, the models leave the video memory, and
    five minutes later it looks again.
  * Is there room on the video card, and does the model answer at its usual speed (card.py)? If not, the job stays on the server, no
    attempt is used, and five minutes later it looks again. With nobody at the PC the graphics process of a browser that holds the
    memory is ended, twice a night at most. An article that is being written is finished first.
  * /status goes to the server right after 00:00, in a thread of its own and without a model: the sign that the PC is awake.
  * `night now` writes the whole queue at any time.
  * An article that is on the server gets its Russian text for the owner at once (russian.py). When the queue is empty, drafts that
    already wait get theirs, the freshest first, ten a night at most. A server that takes no translations changes nothing.
  * One message in the morning.

The gate also stands in the claim step itself, so whoever asks for a job by day gets none.
"""
import ctypes
import logging
import threading
import time
from collections import Counter

from . import card, daystats, nightmode, telegram
from .ainews.steps import CHOICE, NOTHING
from .reboot import read_json, write_json
from .russian import NOT_THERE
from .stepapi import Finisher

log = logging.getLogger('c2worker.night')
EMPTY_S = ERROR_S = 15 * 60
OWNER_S = 5 * 60
STATUS_S = 2 * 60                    # /status again after this long, in the first quarter of an hour of the night
REBOOT_WAIT_S = 60
NOW_ERRORS = 3
WAITING_A_NIGHT = 10                 # drafts that already wait for the owner get their translation, so many a night
FINISHED_S = 30 * 60                 # so long after its end an article of the night is translated at once
UNKNOWN_S = 60 * 60                  # a server that takes no translations yet is asked again after this long
DAY, OWNER, REBOOT = 'night_only', 'owner_present', 'weekly_reboot'


class Gate:
    WARM_WAIT = 600                  # for the model at a claim: nobody waits for the answer as n8n did

    def __init__(self, root, cfg, presence, clock=time.time, localtime=time.localtime):
        self.root, self.cfg, self.presence, self.clock, self.localtime = root, cfg, presence, clock, localtime
        self.seen = None                 # (time, what presence.check said)

    def on(self):
        return nightmode.is_on(self.root)

    def key(self):
        return nightmode.key(self.clock(), self.cfg, self.localtime)

    def requested(self):
        return nightmode.requested(self.root, self.clock())

    def reason(self, fresh=-1):
        """Why no job may be taken now, or None. fresh: the owner was looked for so many seconds ago at most."""
        if not self.on() or self.requested():
            return None
        if self.key() is None:
            return DAY
        now = self.clock()
        if nightmode.reboot_ahead(self.root, now, self.localtime):
            return REBOOT
        if self.seen is None or not 0 <= now - self.seen[0] <= fresh:
            self.seen = (now, self.presence.check())
        return OWNER if self.seen[1]['why'] else None

    def nobody_there(self):
        """Asked anew, and only a clear no counts: the input could be read, or nobody is signed in."""
        self.seen = (self.clock(), self.presence.check())
        return self.key() is not None and self.seen[1]['why'] is None and self.seen[1]['input'] in ('read', 'nobody')


class Record:
    """night.json: the current night. Written by serve only (two threads)."""

    def __init__(self, root):
        self.path, self.lock = root / nightmode.STATE_FILE, threading.RLock()
        self.data = read_json(self.path)

    def begin(self, key, now):
        with self.lock:
            if self.data.get('night') != key:
                self.data = {'night': key, 'began_at': int(now), 'owner_s': 0, 'errors': {}, 'last_now': self.data.get('last_now')}
                self._write()

    def set(self, **kw):
        with self.lock:
            if any(self.data.get(k) != v for k, v in kw.items()):
                self.data.update(kw)
                self._write()

    def error(self, code):
        with self.lock:
            e = self.data.setdefault('errors', {})
            e[code] = e.get(code, 0) + 1
            self._write()

    def room(self, now, wanted):
        """Adds up how long the work waited for the video card, like owner()."""
        with self.lock:
            last = self.data.get('room_at')
            if last is not None and 0 <= now - last <= 2 * OWNER_S:
                self.data['room_s'] = self.data.get('room_s', 0) + int(now - last)
            if last is not None or wanted:
                self.data.update(room_at=int(now) if wanted else None, room_since=(self.data.get('room_since') if last is not None else int(now)) if wanted else None)
                self._write()

    def owner(self, now, there):
        """Adds up how long the work waited for the owner. A gap (the PC was off) does not count."""
        with self.lock:
            last = self.data.get('owner_at')
            if last is not None and 0 <= now - last <= 2 * OWNER_S:
                self.data['owner_s'] = self.data.get('owner_s', 0) + int(now - last)
            if last is not None or there:
                self.data['owner_at'] = int(now) if there else None
                self._write()

    def _write(self):
        try:
            write_json(self.path, self.data)
        except OSError as e:
            log.warning('night.json not written: %s', type(e).__name__)


def keep_awake(on):
    """For the calling thread: Windows does not put the PC to sleep by itself."""
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | (0x00000001 if on else 0))


class Night(Finisher):
    """One thread for everything: what is held is finished first (Finisher), then a new job is asked for."""

    def __init__(self, runner, gate, release, interval=15, clock=time.time, monotonic=time.monotonic, awake=keep_awake):
        super().__init__(runner, interval, monotonic)
        self.gate, self.free, self.clock, self.awake = gate, release, clock, awake
        self.record = Record(runner.store.root)
        self.room_at = 0                 # before this time a translation does not ask for the video card again
        self.not_before, self.looked, self.report_at, self.translate_at, self.nothing = 0, 0, 0, 0, None
        self.used = False                # the models may be in the video memory because of this process
        self.request, self.request_errors = None, 0
        self.told = None                 # the job whose message was already tried
        runner.gate = gate

    # ------------------------------------------------------------ one round
    def tick(self):
        if not self.gate.on():
            self.awake(False)
            return super().tick()
        now, key, request = self.clock(), self.gate.key(), self.gate.requested()
        if key:
            self.record.begin(key, now)
        self.awake(bool(key or request or self.held()))
        name = super().tick()
        if name is not None:
            self.after(name, *self.answer, wanted=bool(key or request))
            return name
        r = self.r
        if r.inflight or r.closing or self.held() or r.check_stop():
            return None
        if self.finished_article(key or request):
            return 'translate'
        if request:
            return self.write_now(request)
        if key is None:
            self.record.owner(now, False)
            self.release()
            self.report(now)
            return None
        return self.ask(now)

    def held(self):
        return self.next_step() is not None or self.r.gen_thread is not None and self.r.gen_thread.is_alive()

    def next_step(self):
        name = super().next_step()
        if name == 'notify' and self.gate.on() and self.told == self.job():
            return None                  # Telegram did not take it: as with n8n, the next article does not wait for that
        return name

    def job(self):
        rec = self.r.store.step()
        return (rec['job']['input']['job_id'], rec['job']['lease']['attempt'], rec.get('claimed_at')) if rec else None

    def run_one(self, name, body=None):
        self.used = self.used or name != 'status'
        status, out = self.r.run_step(name, body or {})
        self.failed, self.tried = 0, self.r.last_step
        return status, out

    def after(self, name, status, out, wanted=True):
        """What n8n did behind each step: the message about an error; here also the pause."""
        self.used = self.used or name != 'status'
        if name == 'notify':
            self.told = self.job()
        if status == 200:
            if out.get('route') == 'system_error':       # nothing was sent, the server still holds the lease
                self.not_before = self.clock() + ERROR_S
            return
        if name == 'illustrate' and super().next_step() != 'illustrate':
            self.failed = 0                              # the draft is there, the message says that it has no pictures
            return
        if wanted or name != 'status':
            self.error(out)

    def error(self, out):
        self.not_before = self.clock() + ERROR_S
        self.record.error((out.get('error') or {}).get('code') or 'UNKNOWN')
        failed = self.failed
        self.r.run_step('notify_error', {})
        self.failed, self.tried = failed, self.r.last_step

    # ------------------------------------------------------------ a new job
    def ask(self, now):
        if now < self.not_before <= now + ERROR_S:
            if (self.used or self.record.data.get('waiting') == OWNER) and now - self.looked >= OWNER_S:
                self.looked = now                        # the queue is empty and the owner comes: the video card is his at once
                if self.gate.reason() == OWNER:
                    self.owner_there(now)
                elif self.record.data.get('waiting') == OWNER:
                    self.record.owner(now, False)
                    self.record.set(waiting=None)
            return self.waiting_drafts(now)
        self.looked = now
        why = self.gate.reason()
        seen = self.gate.seen[1] if self.gate.seen else {}
        if seen.get('input') == 'unreadable':
            self.record.set(input_unreadable=True)
        if why == OWNER:
            self.owner_there(now)
            self.not_before = now + OWNER_S
            return None
        self.record.owner(now, False)
        if why == REBOOT:
            self.record.set(waiting=REBOOT, waiting_at=int(now))
            self.not_before = now + REBOOT_WAIT_S
            return None
        if why:
            return None
        self.record.set(waiting=None, asked_at=int(now))
        return self.claim()

    def owner_there(self, now):
        seen = self.gate.seen[1]
        if self.record.data.get('waiting') != OWNER:
            log.info('owner at the PC (%s, last input %s s ago, video card %s%%): no new article', seen['why'], seen['idle_s'], seen['gpu'])
        self.record.set(waiting=OWNER, waiting_at=int(now))
        self.record.owner(now, True)
        self.release()

    def claim(self):
        """'claim' when a job was taken; else the reason is in self.nothing and the next question comes later."""
        self.nothing = None
        status, out = self.run_one('claim')
        if status != 200:
            self.error(out)
            self.nothing = 'error'
            return None
        if out.get('reason') == card.REASON:
            self.nothing = card.REASON
            self.no_room()
            return None
        if self.r.card is not None:
            self.room_again()
        if out['status'] == 'claimed':
            self.not_before = 0
            return 'claim'
        self.nothing = out.get('reason')
        self.not_before = self.clock() + (OWNER_S if self.nothing == OWNER else EMPTY_S)
        if self.nothing not in ('queue_empty', OWNER, DAY, REBOOT):
            self.record.set(waiting='paused', waiting_at=int(self.clock()))
        return None

    # ------------------------------------------------------------ the video card
    def no_room(self):
        """Others hold the video memory, or the model crawls. What can be done is done, the rest is told; then five minutes of waiting."""
        now, seen, d = self.clock(), self.r.card.seen, self.record.data
        self.not_before = now + OWNER_S
        self.record.set(waiting=card.REASON, waiting_at=int(now))
        self.record.room(now, True)
        self.release()                                   # a model that was loaded onto a full card stays slow: it is loaded anew
        freed = d.get('freed', 0)
        use = self.r.card.browser() if self.gate.key() and freed < card.FREED_A_NIGHT else None
        if use and self.gate.nobody_there():
            self.record.set(freed=freed + 1)             # counted before: whatever happens, never a third time
            self.tell('freeing', dict(seen, who=card.BROWSERS[use.exe], mb=use.mb))
            if self.r.card.free(use):
                self.record.set(freeing=True)
                self.not_before = 0                      # looked at once more right away
                return
        self.record.set(freeing=None)
        self.tell('taken' if seen['why'] == 'full' or (seen.get('mb') or 0) >= card.BIG_MB else 'slow', seen)

    def room_again(self):
        """The check is passed: the message that said the opposite gets its end."""
        d = self.record.data
        self.record.room(self.clock(), False)
        if d.get('waiting') == card.REASON:
            self.record.set(waiting=None)
        if d.get('freeing'):
            self.record.set(freeing=None)
            self.tell('freed', {})
        elif set(self.told_kinds()) & {'taken', 'slow'}:
            self.tell('again', {})

    def told_kinds(self):
        t, night = self.record.data.get('room_told') or {}, self.gate.key() or str(self.request)
        return t.get('kinds', []) if t.get('for') == night else []

    def tell(self, kind, seen):
        """Each of these messages comes once a night. One that Telegram did not take is tried again at the next round."""
        kinds, bot = self.told_kinds(), self.r.notifier
        if kind in kinds or bot is None or bot.chat_id is None:
            return
        try:
            bot.send(telegram.room_message(kind, seen))
        except Exception as e:  # noqa: BLE001 - Telegram is away: the work goes on without it
            log.warning('message about the video card not sent: %s', getattr(e, 'code', type(e).__name__))
            return
        self.record.set(room_told={'for': self.gate.key() or str(self.request), 'kinds': [*kinds, kind]})

    def room_now(self):
        """Before a translation: the same question as before an article, without touching anything."""
        now = self.clock()
        if self.r.card is None:
            return True
        if now < self.room_at <= now + OWNER_S:
            return False
        if self.r.no_room(self.gate.WARM_WAIT) is None:
            return True
        self.room_at = now + OWNER_S
        return False

    # ------------------------------------------------------------ the owner's Russian text
    def translate(self, job=None):
        """The answer of the step; an error in it is no error of the night."""
        used = self.used
        status, out = self.run_one('translate', {'job_id': job} if job else {})
        done = status == 200 and out.get('status') == 'translated'
        self.used = used or done
        return out if status == 200 else {'status': 'skipped', 'reason': (out.get('error') or {}).get('code')}

    def finished_article(self, wanted):
        """The article of this night that is on the server now: its translation belongs to it, also after 10:00."""
        rec = self.r.store.step()
        if rec is None or rec['state'] != 'done' or rec.get('translated') or (rec.get('ack') or {}).get('route') != 'complete' or not 0 <= self.r.w.clock() - rec.get('done_at', 0) <= FINISHED_S:
            return False
        if not wanted and (not self.record.data.get('night') or self.record.data.get('reported_at')):
            return False                 # by day: only what the night has just ended
        if not self.room_now():
            return False                 # within half an hour it is asked for again, later it is one of the waiting drafts
        out = self.translate(rec['ai']['job'] if rec.get('ai') else rec['job']['input']['job_id'])
        rec['translated'] = out['status'] == 'translated' or out.get('reason') or 'skipped'
        self.r._save(rec)
        return out['status'] == 'translated'

    def waiting_drafts(self, now):
        """The queue is empty: drafts that wait for the owner, the freshest first, so many a night. Before each one the owner is looked for."""
        n = self.record.data.get('translated', 0)
        if self.nothing != 'queue_empty' or n >= WAITING_A_NIGHT or now < self.translate_at <= now + UNKNOWN_S:
            return None
        if self.gate.reason():
            self.translate_at = now + OWNER_S
            return None
        if not self.room_now():
            self.translate_at = now + OWNER_S
            return None
        out = self.translate()
        if out['status'] != 'translated':
            self.translate_at = now + (UNKNOWN_S if out.get('reason') == NOT_THERE else EMPTY_S)
            return None
        self.record.set(translated=n + 1)
        return 'translate'

    # ------------------------------------------------------------ night now
    def write_now(self, request):
        now = self.clock()
        if self.request != request['at']:
            self.request, self.request_errors, self.not_before = request['at'], 0, 0
            log.info('write now: requested')
        if now < self.not_before <= now + ERROR_S:
            return None
        got = self.claim()
        if got or self.nothing == card.REASON or self.nothing == 'error' and self.count_error() < NOW_ERRORS:
            return got
        rows = [r for r in daystats.load(self.record.path.parent) if r.get('at', 0) >= int(request['at'])]
        s = night_summary(rows)
        self.record.set(last_now={'asked_at': request['at'], 'ended_at': int(self.clock()), 'why': self.nothing, 'cyber': s['cyber'], 'ai': s['ai'],
                                  'failed': s['failed']})
        nightmode.end_request(self.record.path.parent, request)
        self.release()
        log.info('write now: done (%s), Cybersecurity %d, AI News %d', self.nothing, s['cyber'], s['ai'])
        return None

    def count_error(self):
        self.request_errors += 1
        return self.request_errors

    # ------------------------------------------------------------ end of the night
    def release(self):
        if self.used:
            self.free()
            self.used = False
            log.info('models out of the video memory')

    def report(self, now):
        """The one message of the morning, as soon as the last article is done."""
        d, bot = self.record.data, self.r.notifier
        if not d.get('night') or d.get('reported_at') or now < self.report_at <= now + ERROR_S:
            return
        rows = daystats.load(self.record.path.parent)
        in_night = [r for r in rows if r.get('at', 0) >= d['began_at']]
        text = morning_text(d, night_summary(in_night, lambda at: nightmode.key(at, self.gate.cfg, self.gate.localtime) == d['night']))
        if bot is not None and bot.chat_id is not None:
            try:
                bot.send(text)
            except Exception as e:  # noqa: BLE001 - Telegram is away: once more in a quarter of an hour
                self.report_at = now + ERROR_S
                log.warning('morning message not sent: %s', getattr(e, 'code', type(e).__name__))
                return
        self.record.set(reported_at=int(now), waiting=None)
        log.info('morning message: %s', text.replace('\n', ' | '))


class StatusCall(threading.Thread):
    """/status between 00:00 and 00:15, also while an article is being written or the owner sits at the PC. No model."""

    def __init__(self, night, interval=10):
        super().__init__(daemon=True)
        self.n, self.interval, self.next_at = night, interval, 0

    def tick(self):
        n, now = self.n, self.n.clock()
        key = n.gate.key() if n.gate.on() else None
        if key is None or n.r.closing:
            return None
        n.record.begin(key, now)
        if n.record.data.get('status_at') or now < self.next_at <= now + ERROR_S:
            return None
        before = n.r.last_step
        status, _out = n.r.run_step('status', {})
        if n.tried is not None and n.tried == before:    # not a step of the article: its next step does not wait for it
            n.tried = n.r.last_step
        if status == 200:
            n.record.set(status_at=int(now))
        self.next_at = now + (STATUS_S if now - n.record.data['began_at'] < ERROR_S else ERROR_S)
        return status

    def run(self):
        while True:
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the next round comes
                log.exception('status call')
            time.sleep(self.interval)


# ---------------------------------------------------------------- the message
def night_summary(rows, taken=lambda at: True):
    """{'cyber', 'ai', 'failed': [text]}: an article counts once, however many attempts it took."""
    jobs = {}
    for (job, _attempt), a in sorted(daystats.attempts(rows, None, pick=taken).items(), key=lambda kv: kv[1]['claim']['at']):
        jobs[job] = a
    out = {'cyber': 0, 'ai': 0, 'failed': []}
    for job, a in jobs.items():
        ai = a['claim'].get('section') == 'ai_news'
        o, d = daystats.outcome(a), a.get('done') or {}
        if o == 'accepted':
            out['ai' if ai else 'cyber'] += 1
            continue
        code = d.get('code') or d.get('server_code') or (a['errors'][-1].get('code') if a['errors'] else None)
        if code == NOTHING:                              # a day without AI news is no failure
            continue
        name = 'AI News' if ai and job >= CHOICE else ('AI News #%s' if ai else '#%s') % job
        if (a.get('generate') or {}).get('time_over'):
            code = 'кончилось время статьи'
        out['failed'].append('%s — %s%s' % (name, daystats.OUTCOME_RU[o], ' (%s)' % code if code else ''))
    return out


def duration(s):
    m = int(round(s / 60))
    return '%d ч %d мин' % (m // 60, m % 60) if m >= 60 else '%d мин' % m


ERROR_RU = {'VPS_UNREACHABLE': 'сервер не отвечал', 'MODEL_WARMUP_FAILED': 'Gemma не загрузилась', 'MODEL_WARMING': 'Gemma не загрузилась'}


def morning_text(d, s):
    lines = ['🌙 CyberDat — итог ночи %s.%s:' % (d['night'][8:], d['night'][5:7]), 'Готово: Cybersecurity — %d, AI News — %d.' % (s['cyber'], s['ai'])]
    errors = Counter()
    for code, n in (d.get('errors') or {}).items():
        errors[ERROR_RU.get(code, code)] += n
    failed = s['failed'][:12] + (['и ещё %d' % (len(s['failed']) - 12)] if len(s['failed']) > 12 else [])
    failed += [name if n == 1 else '%s ×%d' % (name, n) for name, n in sorted(errors.items())]
    lines.append('Не получилось: ' + '; '.join(failed) + '.' if failed else 'Ошибок нет.')
    lines.append('Ждал вас за ПК: %s.' % (duration(d['owner_s']) if d.get('owner_s') else 'нет'))
    if d.get('room_s', 0) >= 60:
        lines.append('Ждал видеопамять: %s.' % duration(d['room_s']))
    if d.get('freed'):
        lines.append('Графику браузера перезапускал: %d %s.' % (d['freed'], 'раз' if d['freed'] == 1 else 'раза'))
    if d.get('waiting') == 'paused':
        lines.append('Работа стоит на паузе: новые задания не берутся.')
    if d.get('input_unreadable'):
        lines.append('Мышь и клавиатуру прочитать не удалось: ПК работал, не зная, за ним ли вы.')
    return '\n'.join(lines)
