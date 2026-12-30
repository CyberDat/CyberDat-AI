"""Night mode: the hours, the loop in serve against the mock server on a made-up clock, the owner at the PC, `night now`, the morning
message, the wake session, the watchdog, the switch on and off."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from helpers import Env, cycle_input
from test_goes_on import Bot
from test_stepapi import Steps
from c2worker import daystats, night, nightmode, nightswitch, owner, reboot, wake, watchdog

CFG = nightmode.settings({})
HOUR = 3600
SUMMER, WINTER = 1806195600, 1824944400          # 28.03.2027 and 31.10.2027, 01:00 UTC: Germany changes its clocks


def berlin(ts):
    return time.gmtime(ts + (2 * HOUR if SUMMER <= ts < WINTER else HOUR))


def at(day, hm='00:00', sec=0):
    """The epoch second of this wall-clock time in Germany (the first one, when there are two)."""
    base = int(time.mktime(time.strptime('2027-01-01', '%Y-%m-%d'))) - 2 * 86400
    want = '%s %s' % (day, hm)
    lo = base - base % 86400
    for ts in range(lo, lo + 400 * 86400, 60 * 30):
        t = berlin(ts)
        if time.strftime('%Y-%m-%d', t) == day:
            for m in range(ts - 1800, ts + 27 * HOUR, 60):
                if time.strftime('%Y-%m-%d %H:%M', berlin(m)) == want:
                    return m + sec
    raise ValueError(want)


NIGHT = at('2027-01-20')                         # a Wednesday, 00:00


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class There:
    """Presence with a switch."""
    def __init__(self):
        self.why, self.input, self.asked = None, 'read', 0

    def check(self):
        self.asked += 1
        return {'why': self.why, 'input': self.input, 'idle_s': 5 if self.why else 5000, 'gpu': 3}


class Pictures:
    model, prefer, fail = 'gemma4:31b', [], False

    def __init__(self):
        self.made = 0

    def make(self, *a, **kw):
        self.made += 1
        if self.fail:
            raise RuntimeError('no video card')
        return [{'section_style': 'cyber', 'local': {}}], {}

    def upload(self, *a):
        return {'batch_id': 'b', 'batches': 1, 'puts': 1, 'seconds': 0, 'reprepared': 0}


class Base(unittest.TestCase):
    def make(self, start, on=True, **kw):
        self.env = Env(**kw)
        self.addCleanup(self.env.close)
        self.clock, self.t0, self.there, self.bot, self.freed, self.awake = Clock(start), start, There(), Bot(), 0, []
        real = daystats.record
        p = mock.patch.object(daystats, 'record', lambda *a, **k: real(*a, **dict(k, now=self.clock())))
        p.start()
        self.addCleanup(p.stop)
        self.env.transport.rate = 10 ** 6                                # an hour of the made-up clock is a second here
        self.root = self.env.store.root
        if on:
            nightmode.set_mode(self.root, 'on', start)
        self.start()

    def start(self, store=None):
        """serve starts (again) on the same data."""
        self.s = Steps(self.env, store=store)
        self.addCleanup(self.s.close)
        self.r = self.s.runner
        self.r.notifier, self.r.illustrator = self.bot, Pictures()
        self.r.startup()
        gate = night.Gate(self.root, CFG, self.there, self.clock, berlin)
        self.n = night.Night(self.r, gate, self.free, clock=self.clock, awake=self.awake.append,
                             monotonic=lambda: time.monotonic() + self.clock.t - self.t0)
        self.st = night.StatusCall(self.n)

    def free(self):
        self.freed += 1

    def go(self, seconds=0, step=60):
        """The clock runs on; the loop does all it can at each minute. Returns the steps done."""
        done, end = [], self.clock.t + seconds
        while True:
            self.st.tick()
            for _ in range(60):
                got = self.n.tick()
                if got is None:
                    break
                done.append(got)
            else:
                self.fail('the loop never rests: %s' % done[-5:])
            if self.clock.t >= end:
                return done
            self.clock.t = min(end, self.clock.t + step)
            self.env.mock.rate = []                                      # its 20 calls a minute, too

    def calls(self, route):
        return sum(1 for x in self.env.mock.log if x[0] == route)

    def warms(self):
        return getattr(self.env.ollama, 'warms', [])

    def state(self):
        return reboot.read_json(self.root / nightmode.STATE_FILE)


ARTICLE = ['claim', 'generate', 'verify', 'submit', 'illustrate', 'notify']


class Hours(unittest.TestCase):
    def test_the_edges(self):
        for hm, sec, want in (('23:59', 59, None), ('00:00', 0, '2027-01-20'), ('09:59', 59, '2027-01-20'), ('10:00', 0, None), ('15:00', 0, None)):
            day = '2027-01-19' if hm == '23:59' else '2027-01-20'
            self.assertEqual(nightmode.key(at(day, hm, sec), CFG, berlin), want, hm)

    def test_summer_and_winter_time(self):
        for day, hours in (('2027-03-28', 9), ('2027-10-31', 11), ('2027-06-01', 10)):
            first = at(day)
            inside = [t for t in range(first - 2 * HOUR, first + 14 * HOUR, 60) if nightmode.key(t, CFG, berlin)]
            self.assertEqual((inside[0], len(inside) / 60, {nightmode.key(t, CFG, berlin) for t in inside}), (first, hours, {day}))
            self.assertEqual([inside.index(t) for t in inside], list(range(len(inside))))

    def test_settings(self):
        self.assertEqual((CFG['from'], CFG['to'], CFG['input_minutes'], CFG['gpu_busy_percent']), ('00:00', '10:00', 15, 30))
        for bad in ([], {'x': 1}, {'from': '24:00'}, {'from': '11:00'}, {'to': '9:00'}, {'input_minutes': 0}, {'gpu_busy_percent': True}):
            with self.assertRaises(nightmode.ConfigError, msg=bad):
                nightmode.settings({'night': bad})

    def test_a_job_is_not_begun_around_the_weekly_reboot(self):
        with tempfile.TemporaryDirectory() as d:
            ahead = lambda hm, day='2027-01-24': nightmode.reboot_ahead(d, at(day, hm), berlin)   # noqa: E731
            self.assertEqual([ahead(x) for x in ('03:39', '03:40', '04:04', '04:05', '04:40', '07:04', '07:05')], [False, True, True, False, True, True, False])
            self.assertFalse(ahead('03:50', '2027-01-25'))
            done = at('2027-01-24', '04:00')
            reboot.write_json(Path(d) / 'reboot.json', {'week': reboot.week_key(done, berlin), 'outcome': 'rebooted', 'last_run': done})
            self.assertEqual([ahead(x) for x in ('04:01', '04:06', '04:50')], [True, False, False])


class TheNight(Base):
    def test_midnight_takes_one_after_the_other_and_ten_ends_it(self):
        self.make(NIGHT - 120, jobs=(1, 2))
        self.assertEqual(self.go(60), [])
        self.assertEqual((self.calls('claim'), self.env.ollama.calls, self.warms()), (0, [], []))
        self.assertEqual(self.go(60), ARTICLE * 2)                       # 00:00 sharp, the second at once
        self.assertEqual([self.env.mock.jobs[n]['state'] for n in (1, 2)], ['draft_ready'] * 2)
        self.assertEqual((len(self.bot.sent), self.r.illustrator.made), (2, 2))
        n = self.calls('claim')
        self.assertEqual(self.go(14 * 60), [])
        self.assertEqual(self.calls('claim'), n)                         # an empty queue rests for 15 minutes
        self.env.mock.add_job(cycle_input(3))                            # the server adds a topic after midnight
        self.assertEqual(self.go(60), ARTICLE)
        self.assertEqual(self.freed, 0)
        self.go(at('2027-01-20', '09:59') - self.clock.t, step=300)
        self.env.mock.add_job(cycle_input(4))
        self.clock.t = at('2027-01-20', '10:00')
        self.assertEqual(self.go(2 * HOUR, step=300), [])
        self.assertEqual((self.freed, self.env.mock.jobs[4]['state']), (1, 'queued'))
        self.assertEqual(len(self.bot.sent), 4, self.bot.sent)
        self.assertEqual(self.bot.sent[-1], '🌙 CyberDat — итог ночи 20.01:\nГотово: Cybersecurity — 3, AI News — 0.\nОшибок нет.\nЖдал вас за ПК: нет.')
        self.assertEqual((self.awake[0], True in self.awake, self.awake[-1]), (False, True, False))
        self.start(self.env.store)                                       # serve starts again by day: the message was sent
        self.assertEqual((self.go(600), len(self.bot.sent)), ([], 4))

    def test_an_article_goes_on_past_ten(self):
        self.make(at('2027-01-20', '09:59'), jobs=(1, 2))
        self.assertEqual(self.n.tick(), 'claim')
        self.clock.t += 120
        self.assertEqual(self.go(), ARTICLE[1:])
        self.assertEqual((self.env.mock.jobs[1]['state'], self.env.mock.jobs[2]['state']), ('draft_ready', 'queued'))
        self.assertEqual((self.freed, len(self.bot.sent)), (1, 2))       # the article, then the morning message
        self.assertIn('Cybersecurity — 1', self.bot.sent[-1])

    def test_status_without_a_model_also_with_the_owner_at_the_pc(self):
        self.make(NIGHT)
        self.there.why = 'input'
        self.env.mock.inject += [('status', 503)] * 3                    # the transport itself asks three times
        n = self.calls('status')
        self.go(4 * 60)
        self.assertGreater(self.calls('status'), n)
        self.assertLess(self.state()['status_at'], NIGHT + 15 * 60)
        self.assertEqual((self.warms(), self.calls('claim')), ([], 0))
        n = self.calls('status')
        self.go(HOUR)
        self.assertEqual(self.calls('status'), n)                        # once a night is enough

    def test_the_server_is_away(self):
        self.make(NIGHT)
        real, asked = self.r.w.claim, []

        def away():
            asked.append(self.clock.t)
            from c2worker.transport import ApiError
            raise ApiError(503, 'CAPACITY_UNAVAILABLE')
        with mock.patch.object(self.r.w, 'claim', away):
            self.go(HOUR)
        self.assertGreaterEqual(min(b - a for a, b in zip(asked, asked[1:])), 15 * 60)
        self.assertEqual((len(asked), len(self.bot.sent)), (5, 1))       # the same message at most once in six hours
        self.assertIs(self.r.w.claim.__func__, real.__func__)
        self.assertEqual(self.go(15 * 60), ARTICLE)
        self.clock.t = at('2027-01-20', '10:00')
        self.go()
        self.assertIn('Не получилось: VPS_CAPACITY_UNAVAILABLE ×5.', self.bot.sent[-1])

    def test_no_pictures_is_no_reason_to_wait(self):
        self.make(NIGHT, jobs=(1, 2))
        self.r.illustrator.fail = True
        self.assertEqual(self.go(), ARTICLE * 2)

    def test_telegram_away_does_not_stop_the_next_article(self):
        self.make(NIGHT, jobs=(1, 2))
        from c2worker.telegram import TelegramError
        with mock.patch.object(self.bot, 'send', side_effect=TelegramError('NETWORK')):
            self.assertEqual(self.go(), ARTICLE * 2)

    def test_nothing_sent_means_a_pause(self):
        self.make(NIGHT, jobs=(1, 2))
        with mock.patch.object(self.r.w, 'precheck', side_effect=__import__('c2worker.transport', fromlist=['x']).TransportError('TRANSPORT')):
            self.assertEqual(self.go(14 * 60), ['claim', 'generate', 'verify', 'fail', 'notify'])

    def test_serve_starts_again_in_the_middle(self):
        self.make(NIGHT + HOUR, jobs=(1, 2))
        self.assertEqual([self.n.tick(), self.n.tick()], ['claim', 'generate'])
        self.r.hb.stop()
        self.s.server.shutdown()
        self.clock.t += 180
        self.start(self.env.store)
        self.assertEqual(self.go(), ARTICLE[2:] + ARTICLE)
        self.assertEqual(self.calls('claim') >= 2, True)
        self.clock.t = at('2027-01-20', '10:00')
        self.go()
        self.assertIn('Cybersecurity — 2', self.bot.sent[-1])

    def test_a_stop_request_takes_nothing_new(self):
        self.make(NIGHT)
        self.r.stopping = {'mode': 'after_job', 'reason': '', 'at': 0}
        self.assertEqual((self.go(HOUR, step=300), self.bot.sent), ([], []))

    def test_the_night_of_the_reboot(self):
        self.make(at('2027-01-24', '03:45'))
        self.assertEqual(self.go(19 * 60), [])
        self.assertEqual(self.go(60), ARTICLE)

    def test_the_mode_off_is_the_old_worker(self):
        self.make(NIGHT + HOUR, on=False)
        self.assertEqual((self.go(HOUR, step=300), self.calls('claim')), ([], 0))
        self.clock.t += 14 * HOUR
        self.assertEqual(self.s('claim')[1]['status'], 'claimed')


class ByDay(Base):
    def test_nobody_gets_a_job(self):
        self.make(at('2027-01-20', '15:00'))
        n = self.calls('status')
        _st, out = self.s('claim')
        self.assertEqual((out['status'], out['reason']), ('no_job', 'night_only'))
        self.assertEqual((self.go(HOUR, step=300), self.calls('claim'), self.calls('status'), self.warms(), self.bot.sent), ([], 0, n, [], []))

    def test_write_now(self):
        self.make(at('2027-01-20', '15:00'), jobs=(1, 2))
        self.there.why = 'input'                                         # the owner sits there: he asked for it
        request, new = nightmode.request_now(self.root, self.clock())
        self.assertEqual((new, nightmode.request_now(self.root, self.clock() + 5)[1]), (True, False))
        self.assertEqual(self.go(), ARTICLE * 2)
        self.assertEqual((self.freed, nightmode.requested(self.root, self.clock())), (1, None))
        last = self.state()['last_now']
        self.assertEqual((last['cyber'], last['why'], last['asked_at']), (2, 'queue_empty', request['at']))
        said = []
        self.assertEqual(nightswitch.follow(self.root, request, lambda: True, self.clock, lambda s: None, said.append), 0)
        self.assertEqual(said, ['Готово: Cybersecurity — 2, AI News — 0. Причина остановки: очередь пуста.', 'Модели выгружены из видеопамяти.'])
        self.env.mock.add_job(cycle_input(3))
        self.assertEqual(self.go(HOUR, step=300), [])                    # and the day is a day again
        self.assertEqual(len(self.bot.sent), 2)

    def test_write_now_gives_up_after_three_errors(self):
        self.make(at('2027-01-20', '15:00'))
        nightmode.request_now(self.root, self.clock())
        from c2worker.transport import ApiError
        with mock.patch.object(self.r.w, 'claim', side_effect=ApiError(503, 'CAPACITY_UNAVAILABLE')) as c:
            self.go(3 * HOUR, step=300)
        self.assertEqual((c.call_count, self.state()['last_now']['why'], self.freed), (3, 'error', 1))

    def test_an_old_request_is_forgotten(self):
        self.make(at('2027-01-20', '15:00'))
        nightmode.request_now(self.root, self.clock() - 13 * HOUR)
        self.assertEqual(self.go(), [])


class OwnerAtThePC(Base):
    def test_comes_and_goes(self):
        self.make(NIGHT, jobs=(1, 2))
        self.assertEqual(self.n.tick(), 'claim')
        self.there.why = 'input'                                         # he comes while it writes: it finishes this one
        self.assertEqual(self.go(HOUR), ARTICLE[1:])
        self.assertEqual((self.freed, self.calls('claim')), (1, 1))
        self.assertLessEqual(abs(self.there.asked - 13), 2)              # every five minutes
        self.there.why = None
        self.assertEqual(self.go(5 * 60), ARTICLE)
        self.clock.t = at('2027-01-20', '10:00')
        self.go()
        self.assertIn('Ждал вас за ПК: 1 ч 5 мин.', self.bot.sent[-1])

    def test_an_empty_queue_leaves_him_the_card_within_five_minutes(self):
        self.make(NIGHT, jobs=())
        self.go()
        self.assertEqual((self.n.used, self.freed), (True, 0))
        self.there.why = 'gpu'
        self.go(5 * 60)
        self.assertEqual((self.freed, self.state()['waiting']), (1, 'owner_present'))
        self.assertEqual(self.s('claim')[1]['reason'], 'owner_present')

    def test_input_unreadable_is_told_in_the_morning(self):
        self.make(NIGHT)
        self.there.input = 'unreadable'
        self.assertEqual(self.go(), ARTICLE)
        self.clock.t = at('2027-01-20', '10:00')
        self.go()
        self.assertIn('прочитать не удалось', self.bot.sent[-1])


class Input(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)

    def look(self, idle, signed=True, gpu=(3,), wake=None, note=None):
        if note:
            reboot.write_json(self.root / owner.INPUT_FILE, dict(at=NIGHT - 60, **note))
        card = iter(list(gpu) * 7)
        return owner.Presence(self.root, CFG, last_wake=lambda: wake, clock=lambda: NIGHT, sleep=lambda s: None, signed_in=lambda: signed,
                              idle=lambda: idle, gpu=lambda: next(card)).check()

    def test_who_is_there(self):
        self.assertEqual(self.look(14 * 60)['why'], 'input')
        self.assertEqual(self.look(15 * 60)['why'], None)
        self.assertEqual((self.look(5, signed=False)['why'], self.look(5, signed=False)['input']), (None, 'nobody'))
        self.assertEqual((self.look(None)['why'], self.look(None)['input']), (None, 'unreadable'))

    def test_the_video_card(self):
        self.assertEqual(self.look(5000, gpu=(29,))['why'], None)
        self.assertEqual(self.look(5000, gpu=(30,))['why'], 'gpu')
        self.assertEqual(self.look(5000, gpu=(100, 3, 3, 3, 3, 3, 3))['why'], None)        # a peak is no work
        self.assertEqual(self.look(5000, gpu=(None,))['why'], None)

    def test_the_timer_that_woke_the_pc_is_nobody(self):
        self.assertEqual(self.look(10, wake=(NIGHT - 30, 'x', True))['why'], None)
        self.assertEqual(self.look(10, wake=(NIGHT - 300, 'x', True))['why'], 'input')      # he moved the mouse later
        self.assertEqual(self.look(10, wake=(NIGHT - 30, 'x', False))['why'], 'input')      # woken by a person

    def test_a_counter_that_does_not_agree_is_not_used(self):
        same = {'input_at': NIGHT - 5000, 'counter_at': NIGHT - 5001}
        self.assertEqual(self.look(5, note=same)['why'], 'input')                           # touched since the watchdog looked
        self.assertEqual(self.look(90000, note={'input_at': NIGHT - 70, 'counter_at': NIGHT - 90000})['why'], 'input')
        self.assertEqual(self.look(5, note={'input_at': NIGHT - 5000, 'counter_at': NIGHT - 65})['why'], None)
        old = {'at': NIGHT - 7200, 'input_at': NIGHT - 9000, 'counter_at': NIGHT - 90000}
        reboot.write_json(self.root / owner.INPUT_FILE, old)
        self.assertEqual(self.look(90000)['input'], 'unreadable')

    def test_this_windows(self):
        """The real functions answer (on a build server nobody is signed in)."""
        self.assertIn(owner.signed_in(), (True, False, None))
        self.assertTrue(owner.idle_shared() is None or owner.idle_shared() >= 0)
        self.assertIn('at', owner.note_input(self.root, NIGHT))


class Summary(unittest.TestCase):
    def rows(self, *jobs):
        out = []
        for i, (job, section, route, code) in enumerate(jobs):
            t = NIGHT + 600 * i
            out.append(dict({'ev': 'claim', 'job': job, 'attempt': i + 1, 'at': t}, **({'section': section} if section else {})))
            out.append({'ev': 'done', 'job': job, 'attempt': i + 1, 'at': t + 300, 'route': route, 'version': 1 if route == 'complete' else None, 'code': code})
        return out

    def test_what_is_counted(self):
        s = night.night_summary(self.rows((1, None, 'complete', None), (2, None, 'fail', 'LOCAL_FACT_CHECK_FAILED'), (3, None, 'fail', 'X'), (3, None, 'complete', None),
                                          (71, 'ai_news', 'complete', None), (900000005, 'ai_news', 'fail', 'AI_NOTHING_CHOSEN'), (72, 'ai_news', 'fail', 'MODEL_OUTPUT_INVALID')))
        self.assertEqual((s['cyber'], s['ai']), (2, 1))
        self.assertEqual(s['failed'], ['#2 — отклонено (LOCAL_FACT_CHECK_FAILED)', 'AI News #72 — отклонено (MODEL_OUTPUT_INVALID)'])

    def test_the_section_is_kept(self):
        self.assertEqual(daystats.event('claim', 200, {'status': 'claimed', 'job_id': 7, 'attempt': 1, 'section': 'ai_news'})['section'], 'ai_news')
        self.assertNotIn('section', daystats.event('claim', 200, {'status': 'claimed', 'job_id': 7, 'attempt': 1}))


class Session(unittest.TestCase):
    """The wake task in night mode."""
    def run_it(self, by_us=True, reported=True):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        from test_wake import Probes, Store
        root, clock, sent, asked = Path(t.name), Clock(NIGHT), [], []

        def sleep(s):
            clock.t += s
            if reported and clock.t >= NIGHT + 10 * HOUR + 300:
                reboot.write_json(root / nightmode.STATE_FILE, {'night': '2027-01-20', 'reported_at': clock.t})
        reboot.write_json(root / nightmode.STATE_FILE, {'night': '2027-01-20'})
        p = Probes(clock, root, Store(root), idle=lambda now: now - NIGHT + 30 * HOUR, services={'docker': False, 'n8n': False}, vps='running',
                   wake=(NIGHT - 20, 'Timer - CyberDat C2 wake', 8) if by_us else (NIGHT - 9000, 'x', 5))
        real = p.service
        p.service = lambda name: asked.append(name) or real(name)
        s = wake.Session(root, wake.settings({}), p, sent.append, store=p.store, clock=clock, sleep=sleep, log=lambda m: None, localtime=berlin, night=CFG)
        return s.run(), p, clock, sent, set(asked)

    def test_our_timer_woke_it(self):
        rec, p, clock, sent, asked = self.run_it()
        self.assertEqual((rec['will_sleep'], p.suspended, p.runs, p.status_calls, sent), (True, 1, 0, 1, []))
        self.assertEqual(asked, {'ollama', 'serve', 'comfy'})
        self.assertGreaterEqual(clock.t, NIGHT + 10 * HOUR + 300)         # behind the morning message

    def test_it_was_on_already(self):
        rec, p, clock, sent, _asked = self.run_it(by_us=False)
        self.assertEqual((rec['will_sleep'], p.suspended, sent, clock.t), (False, 0, [], NIGHT))

    def test_no_message_no_endless_wait(self):
        _rec, p, clock, _sent, _asked = self.run_it(reported=False)
        self.assertEqual((p.suspended, clock.t <= NIGHT + 11 * HOUR), (1, True))

    def test_the_task(self):
        s = wake.task_script('p', 'w', 'c', 'l', ['00:00'], nightmode.TASK_HOURS)
        self.assertEqual((s.count('-Daily -At'), "-At '00:00'" in s, '-Hours 14' in s, '-WakeToRun' in s), (1, True, True, True))
        self.assertIn('-Hours 4', wake.task_script('p', 'w', 'c', 'l', ['06:30']))


class Watchdog(unittest.TestCase):
    def once(self, now, watch, state, on=True, **kw):
        from test_watchdog import Probes
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        root, sent = Path(t.name), []
        if on:
            nightmode.set_mode(root, 'on', NIGHT)
        for name, d in ((watchdog.WATCH_FILE, watch), (nightmode.STATE_FILE, state), (watchdog.SCHEDULE_FILE, {'state': 'off', 'at': NIGHT - 9000}),
                        (watchdog.STATE_FILE, {'open': {'docker_down': {'sent_at': 1, 'first_at': 1}}})):
            reboot.write_json(root / name, d)
        r = watchdog.run(root, Probes(docker=False, n8n=False, wf=(False, False), **kw), sent.append, now=now, log=lambda m: None, localtime=berlin)
        return r, sent

    def test_no_word_about_docker_and_n8n(self):
        r, sent = self.once(NIGHT + 14 * HOUR, {'last_step_at': NIGHT}, {})
        self.assertEqual((r['found'], sent, r['closed'], r['stats']), ([], [], ['docker_down'], None))
        self.assertEqual(self.once(NIGHT + 22 * HOUR, {'last_step_at': NIGHT}, {})[1], [])         # no evening statistics
        self.assertIn('docker_down', self.once(NIGHT + 14 * HOUR, {}, {}, on=False)[0]['found'])

    def test_silence_in_the_night(self):
        old = {'last_step_at': NIGHT - HOUR}
        self.assertEqual(self.once(NIGHT + 50 * 60, old, {})[0]['found'], [])                      # the first hour
        r, sent = self.once(NIGHT + 2 * HOUR, old, {'asked_at': NIGHT + 60})
        self.assertEqual(r['sent'], ['night_silent'])                                              # at once, at two in the morning
        self.assertIn('119 мин', sent[0])
        for state, watch in (({'waiting': 'owner_present', 'waiting_at': NIGHT + 2 * HOUR - 300}, old), ({'waiting': 'paused', 'waiting_at': NIGHT + 2 * HOUR - 900}, old),
                             ({}, dict(old, mode='paused')), ({}, {'last_step_at': NIGHT + HOUR + 60}), ({}, dict(old, step_started_at=NIGHT + HOUR + 60))):
            self.assertEqual(self.once(NIGHT + 2 * HOUR, watch, state)[0]['found'], [], (state, watch))
        self.assertEqual(self.once(NIGHT + 2 * HOUR, old, {'waiting': 'owner_present', 'waiting_at': NIGHT + 60})[0]['found'], ['night_silent'])
        self.assertEqual(self.once(NIGHT + 12 * HOUR, old, {})[0]['found'], [])

    def test_serve_down_is_still_told(self):
        r, _sent = self.once(NIGHT + 12 * HOUR, {}, {}, serve=False)
        self.assertEqual(r['sent'], ['serve_down'])


class BootReport(unittest.TestCase):
    def test_by_day_the_model_is_left_alone(self):
        touched = []
        p = {'ollama': lambda: '0.40', 'serve': lambda: True, 'loaded': lambda: touched.append('ps'), 'load': lambda: touched.append('load')}
        with tempfile.TemporaryDirectory() as d:
            ok, text = reboot.boot_report(d, 1, lambda t: None, probes=p, log=lambda m: None, later='Gemma загрузится ночью')
        self.assertEqual((ok, touched), (True, []))
        self.assertIn('Ollama: OK, версия 0.40\nserve: OK\nGemma загрузится ночью', text)


class Switch(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root, self.did, self.said = Path(t.name), [], []

    def on(self, names, **kw):
        kw = dict({'schedule': lambda on, **k: self.did.append(('schedule', on)) or {'restarted_at': 5}}, **kw)
        return nightswitch.switch_on(self.root, {}, None, lambda t, h: self.did.append((t, h)) or True, lambda: True, names=lambda: names,
                                     auto=lambda on: self.did.append(('autostart', on)) or True, say=self.said.append, **kw)

    def off(self, docker=True):
        return nightswitch.switch_off(self.root, {}, None, lambda t, h: self.did.append((t, h)) or True, docker=lambda: docker,
                                      schedule=lambda on, **k: self.did.append(('schedule', on)) or {'restarted_at': 5},
                                      auto=lambda on: self.did.append(('autostart', on)) or True, say=self.said.append)

    def test_only_n8n_and_back(self):
        self.assertEqual(self.on(['n8n']), [])
        self.assertEqual(self.did, [('schedule', False), ('autostart', False), (['00:00'], 14)])
        self.assertTrue(nightmode.is_on(self.root))
        self.did.clear()
        self.assertEqual(self.on(['n8n']), [])                           # a second time forgets nothing
        self.did.clear()
        self.assertEqual(self.off(), [])
        self.assertEqual(self.did, [('autostart', True), (['06:30', '12:30', '18:30'], 4), ('schedule', True)])
        self.assertFalse(nightmode.is_on(self.root))
        self.assertEqual(watchdog.read_json(self.root / watchdog.SCHEDULE_FILE)['state'], 'on')

    def test_other_containers_keep_docker(self):
        self.on(['n8n', 'shop-db'])
        self.assertNotIn(('autostart', False), self.did)
        self.assertTrue(any('shop-db' in x for x in self.said))
        self.did.clear()
        self.off()
        self.assertNotIn(('autostart', True), self.did)

    def test_docker_away(self):
        self.assertEqual(len(self.on(None)), 1)
        self.assertTrue(nightmode.is_on(self.root))
        self.assertEqual(len(self.off(docker=False)), 1)

    def test_the_autostart_entry(self):
        class Key:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        wrote = []
        reg = SimpleNamespace(HKEY_CURRENT_USER=1, KEY_SET_VALUE=2, REG_BINARY=3, OpenKey=lambda *a: Key(), QueryValueEx=lambda *a: ('x', 1),
                              CreateKeyEx=lambda *a: Key(), SetValueEx=lambda k, name, z, kind, v: wrote.append((name, v[0], len(v))))
        self.assertTrue(nightswitch.autostart(False, reg) and nightswitch.autostart(True, reg))
        self.assertEqual(wrote, [('Docker Desktop', 3, 12), ('Docker Desktop', 2, 12)])

        def none(*a):
            raise FileNotFoundError
        self.assertFalse(nightswitch.autostart(False, SimpleNamespace(HKEY_CURRENT_USER=1, OpenKey=none)))


class Commands(unittest.TestCase):
    def test_the_old_ways_are_closed_while_it_is_on(self):
        from c2worker import __main__ as m
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        nightmode.set_mode(t.name, 'on', 1)
        with mock.patch.object(m, 'load_config', return_value={'data_dir': t.name, 'vault': {}}), mock.patch.object(m, 'Store', lambda d: SimpleNamespace(root=Path(t.name))), \
                mock.patch.object(m, 'build_worker') as built, mock.patch.object(m, 'sync_n8n') as synced:
            self.assertEqual(m.cmd_run(SimpleNamespace(config='x', once=True)), 1)
            self.assertEqual(m.cmd_schedule(SimpleNamespace(config='x', action='on', reason=None)), 1)
            self.assertEqual(m.cmd_install(SimpleNamespace(config='x', no_watchdog_task=True)), 0)
        self.assertEqual((built.called, synced.called), (False, False))

    def test_config(self):
        from c2worker.__main__ import CONFIG_KEYS
        self.assertIn('night', CONFIG_KEYS)


if __name__ == '__main__':
    unittest.main()
