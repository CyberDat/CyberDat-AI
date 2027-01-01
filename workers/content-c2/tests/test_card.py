"""The video card before an article: who holds the memory, how fast the model is, what is done about it at night and what the owner is told.
No card, browser or Ollama is needed; one test reads the real counters where there are any."""
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import FakeOllama
from test_night import ARTICLE, HOUR, NIGHT, Base, at
from c2worker import card, nightmode, telegram
from c2worker.ollama import CallFailed, per_second
from c2worker.article import PipelineFailed

FAST, CRAWL = (1800, 150), (90, 6)


class Pc:
    """The programs on the card and the speed of the model; ending the graphics process of a browser frees what it held."""
    def __init__(self, *uses, tps=FAST, works=True):
        self.uses, self.tps, self.works, self.ended, self.asked = [card.Use(*u) for u in uses], tps, works, [], 0
        self.card = card.Card(others=lambda: self.uses, speed=self.speed, end=self.end, graphics=lambda pid: pid < 100, sleep=lambda s: None)

    def speed(self, *a):
        self.asked += 1
        return self.tps if isinstance(self.tps, tuple) else self.tps.pop(0)

    def end(self, pid, exe):
        self.ended.append((pid, exe))
        if self.works:
            self.uses, self.tps = [u for u in self.uses if u.pid != pid], FAST
        return self.works


CHROME, EDGE, GAME, DWM = (7, 'chrome.exe', 30100), (8, 'msedge.exe', 14000), (700, 'game.exe', 20000), (701, 'dwm.exe', 1500)


class Look(unittest.TestCase):
    def test_room(self):
        for uses, want in (([], None), ([DWM], None), ([(9, 'chrome.exe', 11000)], None), ([(9, 'chrome.exe', 11000), DWM], 'full'), ([CHROME], 'full')):
            self.assertEqual(Pc(*uses).card.look(), want, uses)

    def test_a_windows_that_does_not_say_stops_nothing(self):
        c = card.Card(others=lambda: None, speed=lambda *a: FAST)
        self.assertEqual((c.look(), c.browser(), c.test(None, 'm', 1)), (None, None, None))

    def test_all_processes_of_a_program_count_together(self):
        pc = Pc(GAME, CHROME, (9, 'chrome.exe', 400))
        pc.card.look()
        self.assertEqual((pc.card.seen['who'], pc.card.seen['mb'], pc.card.seen['all_mb']), ('Chrome', 30500, 50500))

    def test_speed(self):
        for answers, want, asked in (([FAST], None, 1), ([CRAWL, FAST, FAST], None, 3), ([CRAWL, FAST, CRAWL], 'slow', 3), ([CRAWL, CRAWL], 'slow', 2),
                                     ([(449, 150)] * 2, 'slow', 2), ([(1800, 37)] * 2, 'slow', 2), ([(450, 38)], None, 1), ([(0, 0)] * 2, 'slow', 2)):
            pc = Pc(DWM, tps=list(answers))
            self.assertEqual((pc.card.test(None, 'm', 1), pc.asked), (want, asked), answers)

    def test_the_question(self):
        class O:
            def say(self, model, talk, options, shape, timeout, cancel=None, first=0):
                self.got = (model, options['num_ctx'], timeout, talk[0]['content'])
                return 'x', {'read_tps': 1700, 'told_tps': 140}
        o = O()
        self.assertEqual(card.speed(o, 'm', 16384), (1700, 140))
        self.assertEqual(o.got[:3], ('m', 16384, 20))
        o.say = mock.Mock(side_effect=CallFailed('timeout', 1))
        self.assertEqual(card.speed(o, 'm', 1), (0, 0))

    def test_tokens_a_second(self):
        self.assertEqual(per_second({'eval_count': 900, 'eval_duration': 500_000_000}, 'eval'), 1800)
        self.assertEqual((per_second({'eval_count': 900}, 'eval'), per_second({}, 'eval')), (0, 0))

    def test_only_the_graphics_process_of_a_browser(self):
        self.assertEqual(Pc(CHROME, DWM).card.browser().pid, 7)
        self.assertEqual(Pc(EDGE).card.browser().exe, 'msedge.exe')
        for uses in ([GAME, CHROME], [(700, 'chrome.exe', 30000)], [(7, 'chrome.exe', 2900)], [(7, 'chrome.exe.exe', 30000)], []):
            self.assertIsNone(Pc(*uses).card.browser(), uses)


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class ThisWindows(unittest.TestCase):
    def test_the_counters(self):
        got = card.others()
        self.assertTrue(got is None or all(u.mb >= 1 and u.exe not in card.OURS for u in got))

    def test_what_is_ended(self):
        # Three programs of our own; only the one started as a graphics process of a "browser" may be ended.
        sleep = [sys.executable, '-c', 'import time; time.sleep(60)']
        mine = [subprocess.Popen(sleep + more) for more in (['--type=gpu-process'], ['--type=renderer'], ['--x=--type=gpu-process'])]
        try:
            time.sleep(0.5)
            self.assertEqual([card.is_graphics_process(p.pid) for p in mine], [True, False, False])
            exe = card.exe_of(mine[0].pid)
            self.assertEqual(exe, card._programs()[mine[0].pid])
            self.assertFalse(card.end_graphics_process(mine[0].pid, exe))               # no browser
            with mock.patch.dict(card.BROWSERS, {exe: 'Test'}):
                self.assertFalse(card.end_graphics_process(mine[1].pid, exe))
                self.assertFalse(card.end_graphics_process(mine[0].pid, 'chrome.exe'))  # the number belongs to another program now
                self.assertEqual([p.poll() for p in mine], [None] * 3)
                self.assertTrue(card.end_graphics_process(mine[0].pid, exe))
            self.assertEqual([mine[0].wait(10) is not None, mine[1].poll(), mine[2].poll()], [True, None, None])
        finally:
            for p in mine:
                p.kill()
                p.wait()


class AtNight(Base):
    def at_night(self, *uses, start=NIGHT, **kw):
        self.make(start, jobs=(1, 2))
        self.pc = Pc(*uses, **kw)
        self.r.card = self.pc.card

    def test_room_enough(self):
        self.at_night(DWM)
        self.assertEqual(self.go(), ARTICLE * 2)
        self.assertEqual(len(self.bot.sent), 2)
        self.assertNotIn('room_told', self.state())

    def test_the_browser_gives_it_back(self):
        self.at_night(CHROME, DWM)
        self.assertEqual(self.go(60), ARTICLE * 2)
        self.assertEqual(self.pc.ended, [(7, 'chrome.exe')])
        self.assertEqual(self.bot.sent[:2], ['🐢 Gemma не помещается в видеопамять: её занял Chrome, 30 ГБ. Освобождаю', '✅ Освободил, пишу дальше'])
        self.assertEqual([self.env.mock.jobs[n]['attempts'] for n in (1, 2)], [1, 1])
        self.clock.t = at('2027-01-20', '10:00')
        self.go()
        self.assertIn('Графику браузера перезапускал: 1 раз.', self.bot.sent[-1])

    def test_slow_because_of_the_browser(self):
        self.at_night((7, 'chrome.exe', 9000), tps=CRAWL)
        self.assertEqual(self.go(60), ARTICLE * 2)
        self.assertEqual(self.bot.sent[0], '🐢 Gemma работает медленно: видеопамять занял Chrome, 9 ГБ. Освобождаю')
        self.assertEqual(self.freed, 1)                                  # the crawling model was loaded anew

    def test_another_program_is_left_alone(self):
        self.at_night(GAME)
        self.assertEqual(self.go(HOUR), [])
        self.assertEqual((self.pc.ended, self.calls('claim'), self.warms()), ([], 0, []))
        self.assertEqual(len(self.bot.sent), 1)                          # one message, not one in five minutes
        self.assertIn('game.exe держит 20 ГБ', self.bot.sent[0])
        self.assertIn('закройте game.exe', self.bot.sent[0])
        self.assertEqual({j['attempts'] for j in self.env.mock.jobs.values()}, {0})
        self.assertEqual(self.state()['waiting'], card.REASON)
        self.pc.uses = []
        self.assertEqual(self.go(5 * 60), ARTICLE * 2)                   # five minutes later at most
        self.assertEqual(self.bot.sent[1], '✅ Gemma снова работает быстро, пишу дальше')
        self.assertEqual(self.state()['room_s'], HOUR + 5 * 60)

    def test_twice_a_night_and_no_more(self):
        self.at_night(CHROME, works=False)
        real = self.pc.end
        self.pc.card.end = lambda *a: real(*a) or True                   # ended, and the new one holds as much again
        self.assertEqual(self.go(2 * HOUR), [])
        self.assertEqual((len(self.pc.ended), self.calls('claim')), (2, 0))
        self.assertEqual(len(self.bot.sent), 2)
        self.assertIn('закройте Chrome', self.bot.sent[1])
        self.start(self.env.store)                                       # also after a new start of serve
        self.r.card = self.pc.card
        self.go(HOUR)
        self.assertEqual((len(self.pc.ended), len(self.bot.sent)), (2, 2))

    def test_windows_does_not_let_it_be_ended(self):
        self.at_night(CHROME, works=False)
        self.assertEqual(self.go(), [])
        self.assertEqual([m[:1] for m in self.bot.sent], ['🐢', '⚠'])

    def test_the_owner_is_there(self):
        self.at_night(CHROME)
        self.there.why = 'input'
        self.assertEqual(self.go(HOUR), [])
        self.assertEqual((self.pc.ended, self.bot.sent), ([], []))

    def test_the_owner_comes_this_moment_or_cannot_be_seen(self):
        for why, seen in (('input', 'read'), (None, 'unreadable')):
            self.at_night(CHROME)
            real = self.pc.card.look

            def look():
                self.there.why, self.there.input = why, seen
                return real()
            self.pc.card.look = look
            self.go()
            self.assertEqual((self.pc.ended, self.calls('claim')), ([], 0))

    def test_by_day_nothing_is_ended(self):
        self.at_night(CHROME, start=NIGHT + 12 * HOUR)
        nightmode.request_now(self.root, self.clock.t)                   # `night now`, with nobody at the PC
        self.assertEqual(self.go(HOUR), [])
        self.assertEqual((self.pc.ended, self.calls('claim'), len(self.bot.sent)), ([], 0, 1))
        self.pc.uses = []
        self.assertEqual(self.go(5 * 60), ARTICLE * 2)                   # the request was kept

    def test_it_becomes_slow_during_an_article(self):
        self.at_night(DWM)
        self.assertEqual(self.n.tick(), 'claim')
        self.pc.tps = CRAWL
        self.assertEqual(self.go(), ARTICLE[1:])                         # this one is finished, the next one stays on the server
        self.assertEqual([self.env.mock.jobs[n]['state'] for n in (1, 2)], ['draft_ready', 'queued'])
        self.assertIn('перезагрузите ПК', self.bot.sent[-1])
        self.assertIn('читает 90 и пишет 6', self.bot.sent[-1])

    def test_telegram_is_away(self):
        self.at_night(GAME)
        real, self.bot.send = self.bot.send, mock.Mock(side_effect=OSError)
        self.assertEqual(self.go(5 * 60), [])
        self.bot.send = real
        self.go(5 * 60)
        self.assertEqual(len(self.bot.sent), 1)

    def test_the_next_night_has_its_own_messages(self):
        self.at_night(GAME)
        self.go()
        self.clock.t = at('2027-01-21', '00:00')
        self.go()
        self.assertEqual(sum(m.startswith('⚠️ Видеопамять') for m in self.bot.sent), 2)


class Messages(unittest.TestCase):
    def test_windows_itself_is_not_to_be_closed(self):
        for who in ('dwm.exe', 'explorer.exe', None):
            text = telegram.room_message('taken', {'why': 'full', 'who': who, 'mb': 14000, 'all_mb': 15000})
            self.assertIn('перезагрузите ПК', text)
            self.assertNotIn('закройте', text)

    def test_time_over(self):
        text = telegram.time_over_message(7, 1500000, 'https://example.test/q')
        self.assertIn('кончилось время статьи (25 мин)', text)
        self.assertNotIn('загрузить', text)

    def test_a_job_whose_time_ran_out(self):
        for over, want in ((True, 'кончилось время статьи'), (False, 'Ollama не смогла загрузить модели')):
            base = Base()
            self.addCleanup(base.doCleanups)
            base.make(NIGHT, jobs=(1,), ollama=FakeOllama(fail={('gemma4:31b', 'plan'): 'unavailable', ('qwen3.8:27b', 'plan'): 'unavailable'}))
            real = PipelineFailed.__init__

            def init(self, code, stage, retryable=False, detail=None):
                detail = detail or {}
                detail.setdefault('diagnostics', {})['time_over'] = over
                real(self, code, stage, retryable, detail)
            with mock.patch.object(PipelineFailed, '__init__', init):
                base.go()
            self.assertTrue(any(want in m for m in base.bot.sent), base.bot.sent)
            base.clock.t = at('2027-01-20', '10:00')
            base.go()
            self.assertEqual('кончилось время статьи' in base.bot.sent[-1], over, base.bot.sent[-1])


if __name__ == '__main__':
    unittest.main()
