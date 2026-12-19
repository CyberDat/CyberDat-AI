"""Sleep + wake mode: config, the wake task script, power settings, one session (services, drain, sleep conditions,
one Telegram line), the watchdog staying quiet while a session brings the services up."""
import json
import tempfile
import time
import unittest
from pathlib import Path

from c2worker import wake, watchdog

NOW = 1_800_000_000                 # tests read local time as UTC
CFG = wake.settings({})


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class Store:
    def __init__(self, root, rec=None):
        self.root, self.rec = Path(root), rec

    def step(self):
        return self.rec


class Probes:
    def __init__(self, clock, root, store, idle=3600, gpu=5, services=None, up_after=None, wake=None, claims=(),
                 vps='paused'):
        self.clock, self.root, self.store = clock, Path(root), store
        self.idle, self.gpu, self.vps = idle, gpu, vps
        self.status_calls = 0
        self.services = services or {}
        self.up_after = up_after or {}
        self.wake = wake if wake is not None else (NOW - 30, 'Timer - CyberDat C2 wake', 8)
        self.claims = list(claims)            # one (claim status, accepted) per workflow run
        self.runs, self.suspended, self.awake = 0, 0, []
        self.t0 = clock()

    def service(self, name):
        if name in self.up_after:
            return self.clock() - self.t0 >= self.up_after[name]
        return self.services.get(name, True)

    def vps_status(self):
        self.status_calls += 1
        return self.vps

    def idle_seconds(self):
        return self.idle(self.clock()) if callable(self.idle) else self.idle

    def gpu_percent(self):
        return self.gpu

    def last_wake(self):
        return self.wake

    def keep_awake(self, on):
        self.awake.append(on)

    def run_workflow(self, timeout_s):
        self.runs += 1
        self.clock.sleep(600)
        status, accepted = self.claims.pop(0) if self.claims else ('no_job', False)
        w = watchdog.read_json(self.root / watchdog.WATCH_FILE)
        w['last_claim'] = {'at': int(self.clock()), 'status': status, 'reason': None, 'code': None}
        watchdog._atomic_json(self.root / watchdog.WATCH_FILE, w)
        self.store.rec = {'state': 'done', 'notified': True, 'ack': {'route': 'complete' if accepted else 'fail'}} \
            if status == 'claimed' else self.store.rec

    def suspend(self):
        self.suspended += 1
        return True


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clock = Clock()
        self.store = Store(self.root)
        self.sent = []

    def tearDown(self):
        self.tmp.cleanup()

    def schedule(self, state):
        watchdog._atomic_json(self.root / watchdog.SCHEDULE_FILE, {'state': state, 'at': NOW - 3600})

    def session(self, cfg=None, send=None, **kw):
        self.p = Probes(self.clock, self.root, self.store, **kw)
        return wake.Session(self.root, dict(CFG, **(cfg or {})), self.p, send or self.sent.append, store=self.store,
                            clock=self.clock, sleep=self.clock.sleep, log=lambda _l: None, localtime=time.gmtime)


class Config(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(CFG['times'], ['06:30', '12:30', '18:30'])
        self.assertEqual(CFG['idle_minutes'], 15)

    def test_times_from_config_sorted(self):
        self.assertEqual(wake.settings({'wake': {'times': ['18:00', '07:15']}})['times'], ['07:15', '18:00'])

    def test_bad_values(self):
        for w in ({'times': ['6:30']}, {'times': ['24:00']}, {'times': []}, {'times': ['06:30', '06:30']},
                  {'max_jobs': 0}, {'idle_minutes': True}, {'gpu_busy_percent': 101}, {'unknown': 1}, []):
            with self.assertRaises(wake.ConfigError, msg=w):
                wake.settings({'wake': w})

    def test_load_config_accepts_wake(self):
        from c2worker.__main__ import CONFIG_KEYS
        self.assertIn('wake', CONFIG_KEYS)


class TaskScript(unittest.TestCase):
    def test_wake_to_run_and_one_trigger_per_time(self):
        s = wake.task_script(r'C:\py\pythonw.exe', r'C:\w', r'C:\c.json', r'C:\l\wake.log', ['06:30', '12:30', '18:30'])
        self.assertIn('-WakeToRun', s)
        self.assertEqual(s.count('New-ScheduledTaskTrigger -Daily'), 3)
        for t in ('06:30', '12:30', '18:30'):
            self.assertIn("-At '%s'" % t, s)
        self.assertIn('-LogonType Interactive', s)
        self.assertIn('c2worker session --config', s)
        self.assertNotIn('StartWhenAvailable', s)        # a missed wake is not run late
        self.assertIn("'CyberDat C2 wake'", s)

    def test_quotes_are_escaped(self):
        s = wake.task_script("C:\\o'k\\pythonw.exe", 'C:\\w', 'C:\\c.json', 'C:\\l', ['06:30'])
        self.assertIn("'C:\\o''k\\pythonw.exe'", s)


POWERCFG_RU = """GUID схемы питания: 381b4222-f694-41f0-9685-ff5bb260df2e  (Сбалансированная)
  GUID подгруппы: 238c9fa8-0aad-41ed-83f4-97be242c8f20  (Сон)
    GUID параметра питания: 9d7815a6-7ee4-497e-8888-515a05f02364  (Гибернация после)
      Минимальное возможное значение: 0x00000000
      Максимальное возможное значение: 0xffffffff
    Текущий индекс параметра питания от сети: 0x00002a30
    Текущий индекс параметра питания от батареи: 0x00000000
"""


class Power(unittest.TestCase):
    def test_parse_any_language(self):
        self.assertEqual(wake.parse_powercfg(POWERCFG_RU), (10800, 0))
        self.assertIsNone(wake.parse_powercfg('error'))

    def test_problems(self):
        vals = {'RTCWAKE': (0, 0), 'STANDBYIDLE': (10800, 600), 'HIBERNATEIDLE': (10800, 0), 'HYBRIDSLEEP': (0, 0)}
        out = 'Current AC Power Setting Index: 0x%08x\nCurrent DC Power Setting Index: 0x%08x\n'
        r = wake.power_report(run=lambda cmd: out % vals[cmd[-1]])
        self.assertEqual(r['hibernate_after_s'], {'ac': 10800, 'dc': 0})
        self.assertEqual(len(r['problems']), 2)
        self.assertIn('RTCWAKE 1', r['problems'][0])
        self.assertIn('HIBERNATEIDLE 0', r['problems'][1])
        vals.update(RTCWAKE=(1, 1), HIBERNATEIDLE=(0, 0))
        self.assertEqual(wake.power_report(run=lambda cmd: out % vals[cmd[-1]])['problems'], [])


class Sessions(Base):
    def test_empty_queue_schedule_off_sleeps_with_one_message(self):
        self.schedule('off')
        r = self.session().run()
        self.assertEqual(self.p.runs, 0)
        self.assertEqual(r['drain_stop'], 'schedule_off')
        self.assertEqual(self.p.suspended, 1)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('ПК проснулся в 07:59, сделано 0 статей, ушёл в сон.', self.sent[0])
        self.assertIn('расписание выключено', self.sent[0])
        self.assertEqual(self.p.awake, [True, False])        # released before the sleep
        rec = watchdog.read_json(self.root / wake.SESSION_FILE)
        self.assertEqual(rec['state'], 'resumed')
        self.assertEqual(len((self.root / wake.HISTORY_FILE).read_text(encoding='utf-8').splitlines()), 1)

    def test_one_status_heartbeat_per_session(self):
        self.schedule('off')
        r = self.session().run()
        self.assertEqual((self.p.status_calls, r['vps_status']), (1, 'paused'))
        self.assertNotIn('VPS', self.sent[0])

    def test_status_failure_reported(self):
        self.schedule('off')
        self.session(vps='http_502').run()
        self.assertIn('VPS /status не получен: http_502.', self.sent[0])

    def test_no_status_call_when_serve_down(self):
        self.schedule('off')
        r = self.session(services={'serve': False}).run()
        self.assertEqual((self.p.status_calls, r['vps_status']), (0, 'serve_down'))

    def test_drains_until_no_job(self):
        self.schedule('on')
        r = self.session(claims=[('claimed', True), ('claimed', True), ('no_job', False)]).run()
        self.assertEqual((self.p.runs, r['jobs'], r['articles'], r['drain_stop']), (3, 2, 2, 'no_job'))
        self.assertIn('сделано 2 статьи, ушёл в сон.', self.sent[0])
        self.assertEqual(self.p.suspended, 1)

    def test_max_jobs_per_session(self):
        self.schedule('on')
        r = self.session(cfg={'max_jobs': 2}, claims=[('claimed', True)] * 5).run()
        self.assertEqual((self.p.runs, r['articles'], r['drain_stop']), (2, 2, 'max_jobs'))

    def test_failed_job_counts_no_article(self):
        self.schedule('on')
        r = self.session(claims=[('claimed', False), ('no_job', False)]).run()
        self.assertEqual((r['jobs'], r['articles']), (1, 0))
        self.assertIn('сделано 0 статей', self.sent[0])

    def test_claim_error_stops_drain(self):
        self.schedule('on')
        r = self.session(claims=[('error', False)]).run()
        self.assertEqual(r['drain_stop'], 'error')
        self.assertIn('Разбор очереди остановлен: error.', self.sent[0])

    def test_owner_at_pc_stays_awake(self):
        self.schedule('off')
        r = self.session(idle=20, wake=(NOW - 600, 'timer', 8)).run()
        self.assertEqual(self.p.suspended, 0)
        self.assertFalse(r['will_sleep'])
        self.assertIn('остался включённым: владелец за ПК (ввод 0 мин назад)', self.sent[0])
        self.assertGreaterEqual(self.clock() - NOW, CFG['sleep_wait_minutes'] * 60)
        self.assertEqual(watchdog.read_json(self.root / wake.SESSION_FILE)['state'], 'awake')

    def test_timer_wake_counter_reset_is_not_the_owner(self):
        # 14.12: woke 02:44:03, the input counter read 02:44:29 although nobody was there
        self.schedule('off')
        r = self.session(wake=(NOW - 30, 'timer', 8), idle=lambda t: t - (NOW - 4)).run()
        self.assertTrue(r['timer_wake'])
        self.assertEqual(self.p.suspended, 1)
        self.assertLess(self.clock() - NOW, 60)

    def test_input_after_timer_wake_is_the_owner(self):
        self.schedule('off')
        r = self.session(wake=(NOW - 600, 'timer', 8), idle=30).run()
        self.assertEqual(self.p.suspended, 0)
        self.assertIn('владелец за ПК', r['sleep_blockers'][0])

    def test_device_wake_input_is_the_owner(self):
        self.schedule('off')
        r = self.session(wake=(NOW - 30, 'USB', 5), idle=lambda t: t - (NOW - 4)).run()
        self.assertFalse(r['timer_wake'])
        self.assertEqual(self.p.suspended, 1)                  # sleeps only after 15 min without input
        self.assertGreaterEqual(self.clock() - NOW, 15 * 60 - 60)

    def test_owner_leaves_then_sleep(self):
        self.schedule('off')
        start = NOW
        r = self.session(idle=lambda t: 60 if t - start < 300 else 16 * 60).run()
        self.assertEqual(self.p.suspended, 1)
        self.assertTrue(r['will_sleep'])

    def test_gpu_busy_blocks_sleep(self):
        self.schedule('off')
        self.session(gpu=85).run()
        self.assertEqual(self.p.suspended, 0)
        self.assertIn('видеокарта занята другой программой (85%)', self.sent[0])

    def test_gpu_unknown_does_not_block(self):
        self.schedule('off')
        self.session(gpu=None).run()
        self.assertEqual(self.p.suspended, 1)

    def test_job_in_flight_blocks_sleep(self):
        self.schedule('off')
        self.store.rec = {'state': 'generating'}
        self.session().run()
        self.assertEqual(self.p.suspended, 0)
        self.assertIn('задание в работе', self.sent[0])

    def test_services_waited_for_and_reported(self):
        self.schedule('off')
        r = self.session(up_after={'docker': 100, 'n8n': 130}).run()
        self.assertTrue(r['services']['docker']['ok'])
        self.assertGreaterEqual(r['services']['n8n']['after_s'], 130)
        self.assertNotIn('Не поднялись', self.sent[0])

    def test_service_down_reported_still_sleeps(self):
        self.schedule('off')
        r = self.session(services={'ollama': False}).run()
        self.assertFalse(r['services']['ollama']['ok'])
        self.assertIn('Не поднялись за 10 мин: Ollama.', self.sent[0])
        self.assertEqual(self.p.suspended, 1)

    def test_not_woken_says_so(self):
        self.schedule('off')
        self.session(wake=(NOW - 5 * 3600, 'x')).run()
        self.assertIn('Сессия в 08:00 (ПК не спал)', self.sent[0])

    def test_telegram_failure_does_not_block_sleep(self):
        self.schedule('off')

        def boom(_t):
            raise OSError('net')
        r = self.session(send=boom).run()
        self.assertFalse(r['sent'])
        self.assertEqual(self.p.suspended, 1)

    def test_no_sleep_flag_and_test_mark(self):
        self.schedule('off')
        r = self.session().run(test=True, do_sleep=False)
        self.assertEqual(self.p.suspended, 0)
        self.assertTrue(self.sent[0].splitlines()[1].startswith('[проверка] '))
        self.assertIn('остался включённым: сон выключен', self.sent[0])
        self.assertFalse(r['will_sleep'])

    def test_articles_word(self):
        self.assertEqual([wake.articles_word(n) for n in (0, 1, 2, 5, 11, 21, 22, 112)],
                         ['статей', 'статья', 'статьи', 'статей', 'статей', 'статья', 'статьи', 'статей'])


class WatchdogDuringSession(Base):
    def test_skipped_while_session_starting(self):
        watchdog._atomic_json(self.root / watchdog.WAKE_SESSION_FILE, {'state': 'starting', 'started_at': NOW - 120})
        sent = []
        r = watchdog.run(self.root, None, sent.append, now=NOW, log=lambda _l: None, localtime=time.gmtime)
        self.assertEqual(r['skipped'], 'wake_session')
        self.assertEqual(sent, [])

    def test_runs_after_warmup_or_when_finished(self):
        from test_watchdog import Probes as WP
        for rec in ({'state': 'starting', 'started_at': NOW - watchdog.WAKE_WARMUP_S - 1},
                    {'state': 'sleeping', 'started_at': NOW - 60}):
            watchdog._atomic_json(self.root / watchdog.WAKE_SESSION_FILE, rec)
            r = watchdog.run(self.root, WP(docker=False), lambda _t: None, now=NOW, log=lambda _l: None,
                             localtime=time.gmtime)
            self.assertNotIn('skipped', r)
            self.assertIn('docker_down', r['found'])


if __name__ == '__main__':
    unittest.main()


class DayStatsBeforeSleep(Base):
    """Sleep + wake: the PC sleeps at 21:00, so the last session of the day sends the day statistics before it sleeps."""
    EVENING = NOW + 11 * 3600            # 19:00, after the last wake time 18:30

    def setUp(self):
        super().setUp()
        self.clock.t = self.EVENING
        from c2worker import daystats
        daystats.record(self.root, 'claim', 200, {'status': 'claimed', 'job_id': 20, 'attempt': 1}, now=self.EVENING - 3600)

    def run_session(self, **kw):
        return self.session(wake=(self.EVENING - 30, 'Timer - CyberDat C2 wake', 8), **kw).run()

    def test_last_session_sends_stats_then_watchdog_does_not_repeat(self):
        self.schedule('on')
        r = self.run_session()
        self.assertEqual((r['day_stats'], self.p.suspended), ('sent', 1))
        self.assertEqual(len(self.sent), 2)
        self.assertIn('итог дня 2027-01-15', self.sent[0])
        self.assertIn('взято 1', self.sent[0])
        state = watchdog.read_json(self.root / watchdog.STATE_FILE)
        self.assertEqual(state['stats_sent_on'], '2027-01-15')
        later = []
        self.assertIsNone(watchdog.evening_stats(self.root, later.append, state, NOW + 13 * 3600, True, time.gmtime))
        self.assertEqual(later, [])
        self.assertIsNone(self.run_session().get('day_stats'))        # once a day

    def test_morning_and_midday_sessions_send_nothing(self):
        self.schedule('on')
        self.clock.t = NOW + 4 * 3600 + 35 * 60                        # 12:35
        r = self.session(wake=(self.clock.t - 30, 'Timer - CyberDat C2 wake', 8)).run()
        self.assertNotIn('day_stats', r)
        self.assertEqual(len(self.sent), 1)

    def test_owner_at_pc_leaves_it_to_the_watchdog(self):
        self.schedule('on')
        r = self.run_session(idle=0, cfg={'sleep_wait_minutes': 1})
        self.assertFalse(r['will_sleep'])
        self.assertNotIn('day_stats', r)
        self.assertEqual(len(self.sent), 1)
