"""Watchdog: reasons, n8n silence, manual pause, 6 h repeat, quiet hours, image causes, recovery, watch.json from serve."""
import json
import tempfile
import time
import unittest
from pathlib import Path

from c2worker import watchdog

NOW = 1_800_000_000                 # 2027-01-15 08:00 UTC; tests read local time as UTC
MIDNIGHT = NOW - 8 * 3600


def at(h, m=0, day=0):
    return MIDNIGHT + day * 86400 + h * 3600 + m * 60


class Probes:
    def __init__(self, **kw):
        self.step_port = 8765
        self.v = dict(docker=True, n8n=True, wf=(True, True), ollama=True, comfy_missing=None, serve=True)
        self.v.update(kw)

    def docker_ok(self):
        return self.v['docker']

    def n8n_ok(self):
        return self.v['n8n']

    def n8n_workflow(self):
        return self.v['wf']

    def ollama_ok(self):
        return self.v['ollama']

    def comfy_missing(self):
        return self.v['comfy_missing']

    def serve_ok(self):
        return self.v['serve']


class Sender:
    def __init__(self, fail=False):
        self.texts, self.fail = [], fail

    def __call__(self, text):
        if self.fail:
            raise RuntimeError('down')
        self.texts.append(text)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def watch(self, **w):
        (self.root / watchdog.WATCH_FILE).write_text(json.dumps(w), encoding='utf-8')

    def run_once(self, probes, sender=None, now=NOW, **kw):
        sender = sender if sender is not None else Sender()
        return watchdog.run(self.root, probes, sender, now=now, log=lambda m: None, localtime=time.gmtime, **kw), sender


class WatchdogTest(Base):
    def test_all_good_sends_nothing(self):
        self.watch(last_step='claim', last_step_at=NOW - 600, mode='running')
        r, s = self.run_once(Probes())
        self.assertEqual(r['found'], [])
        self.assertEqual(s.texts, [])

    def test_each_service_reason(self):
        cases = {'docker_down': Probes(docker=False), 'n8n_down': Probes(n8n=False),
                 'n8n_schedule_off': Probes(wf=(False, True)), 'n8n_workflow_differs': Probes(wf=(True, False)),
                 'ollama_down': Probes(ollama=False), 'comfy_missing': Probes(comfy_missing='main.py'),
                 'serve_down': Probes(serve=False)}
        for reason, p in cases.items():
            with self.subTest(reason=reason):
                for f in self.root.iterdir():
                    f.unlink()
                self.watch(last_step_at=NOW - 60)
                r, s = self.run_once(p)
                self.assertEqual(r['sent'], [reason])
                self.assertEqual(len(s.texts), 1)
                self.assertIn(watchdog.TEXT[reason].split(' ')[0], s.texts[0])

    def test_docker_down_does_not_also_report_n8n(self):
        self.watch(last_step_at=NOW - 60)
        r, _ = self.run_once(Probes(docker=False, n8n=False))
        self.assertEqual(r['found'], ['docker_down'])

    def test_n8n_silent_over_60_minutes(self):
        self.watch(last_step='claim', last_step_at=NOW - 3700, mode='running',
                   last_claim={'at': NOW - 3700, 'status': 'claimed', 'reason': None, 'code': None})
        r, s = self.run_once(Probes())
        self.assertEqual(r['sent'], ['n8n_silent'])
        self.assertIn('61 мин', s.texts[0])
        self.assertIn('claimed', s.texts[0])

    def test_59_minutes_is_not_silent(self):
        self.watch(last_step='claim', last_step_at=NOW - 3540)
        self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_step_in_flight_is_not_silence(self):
        self.watch(last_step='submit', last_step_at=NOW - 7200, step_started_at=NOW - 5000, step_in_flight='illustrate')
        self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_paused_vps_is_not_silence(self):
        self.watch(last_step='claim', last_step_at=NOW - 9000, mode='paused')
        self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_serve_restart_counts_as_activity(self):
        self.watch(last_step_at=NOW - 9000, serve_started_at=NOW - 600)
        self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_same_reason_repeats_at_most_every_6_hours(self):
        s = Sender()
        out = []
        for dt, p in ((0, Probes(ollama=False)), (900, Probes(ollama=False)),          # 15 min later: held back
                      (1800, Probes(ollama=False, serve=False)),                      # new reason goes, old one held
                      (3600, Probes(ollama=False, serve=False)),                      # 1 h: both held (was hourly)
                      (6 * 3600, Probes(ollama=False, serve=False))):                 # 6 h passed for ollama only
            self.watch(last_step_at=NOW + dt - 60)
            out.append(self.run_once(p, s, now=NOW + dt)[0])
        self.assertEqual([r['sent'] for r in out], [['ollama_down'], [], ['serve_down'], [], ['ollama_down']])
        self.assertEqual(out[1]['held_back'], ['ollama_down'])
        self.assertEqual(len(s.texts), 3)
        self.assertNotIn('Ollama', s.texts[1])

    def test_failed_send_is_retried_next_pass(self):
        self.watch(last_step_at=NOW - 60)
        r1, _ = self.run_once(Probes(ollama=False), Sender(fail=True))
        r2, s = self.run_once(Probes(ollama=False), now=NOW + 900)
        self.assertEqual((r1['sent'], r2['sent']), ([], ['ollama_down']))
        self.assertEqual(r1['send_error'], 'RuntimeError')

    def test_comfy_failed_recent_only_and_only_with_illustrations(self):
        self.watch(last_step_at=NOW - 60, last_illustrate={'at': NOW - 600, 'status': 'error', 'code': 'ILLUSTRATION_ERROR',
                                                           'reason': 'ComfyError в comfy.py:146 start()'})
        self.assertEqual(self.run_once(Probes())[0]['found'], ['comfy_failed'])
        (self.root / watchdog.STATE_FILE).unlink()
        self.assertEqual(self.run_once(Probes(), illustrations_on=False)[0]['found'], [])
        self.watch(last_step_at=NOW - 60, last_illustrate={'at': NOW - 90000, 'status': 'error', 'code': 'ILLUSTRATION_ERROR',
                                                           'reason': 'ComfyError'})
        self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_message_is_plain_one_message_for_several_reasons(self):
        self.watch(last_step_at=NOW - 60)
        r, s = self.run_once(Probes(ollama=False, serve=False))
        self.assertEqual(len(s.texts), 1)
        self.assertTrue(s.texts[0].startswith('CyberDat C2 — сторож'))
        self.assertEqual(s.texts[0].count('\n• '), 2)


class PauseTest(Base):
    """1. A schedule turned off on purpose: one message, silence, one reminder a day at 09:00; 2. no n8n_silent with it."""

    def pause(self, t=None, reason='ждём VPS'):
        watchdog.record_schedule(self.root, 'off', reason, now=t if t is not None else at(19, 30, day=-1))

    def test_manual_pause_one_message_then_daily_reminder_at_9(self):
        self.pause(at(19, 30))
        s = Sender()
        self.watch(last_step='notify', last_step_at=at(19, 0), mode='running',
                   last_claim={'at': at(18, 50), 'status': 'claimed'})
        sent = {}
        for t in (at(19, 45), at(20, 0), at(21, 45), at(22, 50), at(1, 0, 1), at(7, 0, 1), at(8, 45, 1), at(9, 0, 1),
                  at(9, 15, 1), at(15, 0, 1), at(22, 0, 1), at(8, 59, 2), at(9, 5, 2), at(12, 0, 2)):
            sent[t] = self.run_once(Probes(wf=(False, True)), s, now=t)[0]['sent']
        self.assertEqual([t for t, r in sent.items() if r], [at(19, 45), at(9, 0, 1), at(9, 5, 2)])
        self.assertTrue(all(r in ([], ['schedule_paused']) for r in sent.values()))     # never n8n_silent with it
        self.assertEqual(len(s.texts), 3)
        self.assertIn('выключено вручную', s.texts[0])
        self.assertIn('ждём VPS', s.texts[0])
        self.assertIn('Напоминание', s.texts[1])
        self.assertNotIn('n8n не вызывал', ''.join(s.texts))

    def test_pause_in_quiet_hours_goes_at_7_and_no_reminder_same_morning(self):
        self.pause(at(23, 30))
        s = Sender()
        self.watch(last_step_at=at(23, 0))
        got = [self.run_once(Probes(wf=(False, True)), s, now=t)[0]['sent'] for t in (at(23, 45), at(6, 45, 1), at(7, 0, 1),
                                                                                      at(9, 0, 1), at(9, 0, 2))]
        self.assertEqual(got, [[], [], ['schedule_paused'], [], ['schedule_paused']])

    def test_unpublished_without_a_recorded_pause_is_an_alarm_and_hides_silence(self):
        self.watch(last_step='claim', last_step_at=NOW - 9000, mode='running', last_claim={'at': NOW - 9000, 'status': 'claimed'})
        r, s = self.run_once(Probes(wf=(False, True)))
        self.assertEqual(r['found'], ['n8n_schedule_off'])
        self.assertIn('паузы никто не заказывал', s.texts[0])

    def test_n8n_down_or_docker_down_hides_silence(self):
        self.watch(last_step='claim', last_step_at=NOW - 9000, mode='running', last_claim={'at': NOW - 9000, 'status': 'claimed'})
        self.assertEqual(self.run_once(Probes(n8n=False))[0]['found'], ['n8n_down'])
        (self.root / watchdog.STATE_FILE).unlink()
        self.assertEqual(self.run_once(Probes(docker=False))[0]['found'], ['docker_down'])

    def test_resume_sends_one_recovery_and_clears_the_pause(self):
        self.pause(at(19, 30, day=-1))
        s = Sender()
        self.watch(last_step_at=NOW - 60)
        self.run_once(Probes(wf=(False, True)), s, now=NOW)
        r, _ = self.run_once(Probes(wf=(True, True)), s, now=NOW + 900)
        self.assertEqual(r['recovered'], ['schedule_paused'])
        self.assertIn('восстановлено: расписание n8n снова включено', s.texts[-1])
        self.assertEqual(watchdog.read_json(self.root / watchdog.SCHEDULE_FILE)['state'], 'on')
        r, _ = self.run_once(Probes(wf=(True, True)), s, now=NOW + 1800)
        self.assertEqual((r['sent'], r['recovered'], len(s.texts)), ([], [], 2))
        # a later unexpected stop is an alarm again, not hidden by the old pause
        self.assertEqual(self.run_once(Probes(wf=(False, True)), s, now=NOW + 2700)[0]['sent'], ['n8n_schedule_off'])

    def test_upgrade_from_first_state_last_night(self):
        """The night of 12-13.12: old state had schedule_off, comfy_failed (really NO_DRAFT) and n8n_silent open."""
        (self.root / watchdog.STATE_FILE).write_text(json.dumps({'sent_at': {
            'n8n_schedule_off': NOW - 1800, 'comfy_failed': NOW - 1800, 'n8n_silent': NOW - 3600}}), encoding='utf-8')
        self.watch(last_step='notify', last_step_at=NOW - 12 * 3600, mode='running',
                   last_claim={'at': NOW - 12 * 3600, 'status': 'claimed'},
                   last_illustrate={'at': NOW - 12 * 3600, 'status': 'error', 'code': 'NO_DRAFT'})
        self.pause()
        r, s = self.run_once(Probes(wf=(False, True)))
        self.assertEqual((r['found'], r['sent'], r['recovered']), (['schedule_paused'], ['schedule_paused'], []))
        self.assertEqual(sorted(r['closed']), ['comfy_failed', 'n8n_schedule_off', 'n8n_silent'])
        self.assertEqual(len(s.texts), 1)
        self.assertNotIn('восстановлено', s.texts[0])
        self.assertNotIn('ComfyUI', s.texts[0])


class QuietHoursTest(Base):
    """3. Quiet hours 23:00-07:00 except emergencies with the schedule on and a queue that may wait."""

    def test_non_emergency_held_at_night_and_sent_at_7(self):
        s = Sender()
        self.watch(last_step_at=at(23, 0), serve_started_at=at(6, 50, 1), mode='running',
                   last_claim={'at': at(22, 0), 'status': 'claimed'})
        got = [self.run_once(Probes(wf=(True, False)), s, now=t)[0]['sent'] for t in (at(23, 15), at(3, 0, 1), at(7, 0, 1))]
        self.assertEqual(got, [[], [], ['n8n_workflow_differs']])

    def test_emergency_at_night_with_schedule_on_and_queue(self):
        for reason, p in (('serve_down', Probes(serve=False)), ('ollama_down', Probes(ollama=False)),
                          ('comfy_missing', Probes(comfy_missing='main.py'))):
            with self.subTest(reason=reason):
                for f in self.root.iterdir():
                    f.unlink()
                self.watch(last_step_at=at(2, 50), mode='running', last_claim={'at': at(2, 30), 'status': 'claimed'})
                self.assertEqual(self.run_once(p, now=at(3, 0))[0]['sent'], [reason])

    def test_docker_down_at_night_uses_the_last_known_schedule(self):
        self.watch(last_step_at=at(1, 50), mode='running', last_claim={'at': at(1, 30), 'status': 'claimed'})
        self.run_once(Probes(), now=at(1, 45))                     # schedule seen on
        self.assertEqual(self.run_once(Probes(docker=False), now=at(2, 0))[0]['sent'], ['docker_down'])

    def test_no_emergency_at_night_when_schedule_off_or_queue_empty(self):
        self.watch(last_step_at=at(2, 50), mode='running', last_claim={'at': at(2, 30), 'status': 'claimed'})
        watchdog.record_schedule(self.root, 'off', 'ждём VPS', now=at(19, 30, day=-1))
        r, _ = self.run_once(Probes(wf=(False, True), serve=False), now=at(3, 0))
        self.assertEqual((r['sent'], sorted(r['held_back'])), ([], ['schedule_paused', 'serve_down']))
        for f in self.root.iterdir():
            f.unlink()
        self.watch(last_step_at=at(2, 50), mode='running', last_claim={'at': at(2, 30), 'status': 'no_job', 'reason': 'queue_empty'})
        self.assertEqual(self.run_once(Probes(serve=False), now=at(3, 0))[0]['sent'], [])
        self.watch(last_step_at=at(6, 50), mode='running', last_claim={'at': at(6, 50), 'status': 'no_job', 'reason': 'queue_empty'})
        self.assertEqual(self.run_once(Probes(serve=False), now=at(7, 0))[0]['sent'], ['serve_down'])


class ImageCauseTest(Base):
    """4. Images not drawn because the VPS refused the article is not a ComfyUI failure."""

    def ill(self, **li):
        self.watch(last_step_at=NOW - 60, last_illustrate=dict({'at': NOW - 300}, **li))

    def test_vps_refusal_names_the_job_and_code_never_comfy(self):
        self.ill(status='skipped', reason='no_accepted_draft', server_code='ATTRIBUTION_ROLE', job=14)
        r, s = self.run_once(Probes())
        self.assertEqual(r['sent'], ['images_vps_refused'])
        self.assertIn('Картинки не рисовались: VPS не принял статью #14 (ATTRIBUTION_ROLE)', s.texts[0])
        self.assertNotIn('ComfyUI', s.texts[0])
        self.watch(last_step_at=NOW + 7 * 3600 - 60, last_illustrate={'at': NOW - 300, 'status': 'skipped',
                   'reason': 'no_accepted_draft', 'server_code': 'ATTRIBUTION_ROLE', 'job': 14})
        r, s2 = self.run_once(Probes(), now=NOW + 7 * 3600)     # one message per job, no repeat, no "recovered"
        self.assertEqual((r['sent'], r['recovered'], s2.texts), ([], [], []))

    def test_skipped_without_vps_code_and_no_draft_say_nothing(self):
        for li in ({'status': 'skipped', 'reason': 'no_accepted_draft', 'server_code': None, 'job': 15},
                   {'status': 'error', 'code': 'NO_DRAFT'}, {'status': 'error', 'code': 'STEP_ORDER'},
                   {'status': 'skipped', 'reason': 'illustrations_not_configured'}):
            with self.subTest(li=li):
                self.ill(**li)
                self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_comfy_only_when_comfy_really_failed(self):
        self.ill(status='error', code='ILLUSTRATION_ERROR', reason='ComfyError в comfy.py:148 start()')
        r, s = self.run_once(Probes())
        self.assertEqual(r['sent'], ['comfy_failed'])
        self.assertIn('проверьте ComfyUI', s.texts[0])
        (self.root / watchdog.STATE_FILE).unlink()
        self.ill(status='error', code='ILLUSTRATION_ERROR', reason='ValueError в illustrate.py:160 make()')
        r, s = self.run_once(Probes())
        self.assertEqual(r['sent'], ['images_failed'])
        self.assertNotIn('проверьте ComfyUI', s.texts[0])


class RecoveryTest(Base):
    """5. One "восстановлено" message when a reported problem is gone; nothing false."""

    def test_one_recovery_message(self):
        s = Sender()
        self.watch(last_step_at=NOW - 60)
        self.run_once(Probes(ollama=False), s)
        r, _ = self.run_once(Probes(), s, now=NOW + 900)
        self.assertEqual(r['recovered'], ['ollama_down'])
        self.assertEqual(s.texts[-1], 'CyberDat C2 — сторож (ПК):\n• восстановлено: Ollama снова отвечает.')
        self.assertEqual(self.run_once(Probes(), s, now=NOW + 1800)[0]['recovered'], [])
        self.assertEqual(len(s.texts), 2)

    def test_unchecked_reason_is_not_recovered(self):
        s = Sender()
        self.watch(last_step_at=NOW - 60)
        self.run_once(Probes(wf=(True, False)), s)
        r, _ = self.run_once(Probes(docker=False), s, now=NOW + 900)     # n8n not checkable: workflow_differs stays open
        self.assertEqual((r['sent'], r['recovered']), (['docker_down'], []))
        r, _ = self.run_once(Probes(), s, now=NOW + 1800)
        self.assertEqual(sorted(r['recovered']), ['docker_down', 'n8n_workflow_differs'])

    def test_image_failure_recovers_only_after_a_good_image_step(self):
        s = Sender()
        self.watch(last_step_at=NOW - 60, last_illustrate={'at': NOW - 300, 'status': 'error', 'code': 'ILLUSTRATION_ERROR',
                                                           'reason': 'ComfyError'})
        self.run_once(Probes(), s)
        self.watch(last_step_at=NOW + 800, last_illustrate={'at': NOW + 800, 'status': 'uploaded', 'job': 16})
        r, _ = self.run_once(Probes(), s, now=NOW + 900)
        self.assertEqual(r['recovered'], ['comfy_failed'])
        self.assertIn('восстановлено: картинки снова рисуются (#16)', s.texts[-1])
        # aged out without a good step: closed silently
        (self.root / watchdog.STATE_FILE).unlink()
        self.watch(last_step_at=NOW - 60, last_illustrate={'at': NOW - 300, 'status': 'error', 'code': 'ILLUSTRATION_ERROR',
                                                           'reason': 'ComfyError'})
        self.run_once(Probes(), s)
        r, _ = self.run_once(Probes(), s, now=NOW + 25 * 3600)
        self.assertEqual((r['recovered'], r['closed']), ([], ['comfy_failed']))

    def test_non_emergency_recovery_waits_for_morning(self):
        s = Sender()
        self.watch(last_step_at=at(22, 0))
        self.run_once(Probes(wf=(True, False)), s, now=at(22, 0))
        self.assertEqual(self.run_once(Probes(), s, now=at(23, 30))[0]['recovered'], [])
        self.assertEqual(self.run_once(Probes(), s, now=at(7, 0, 1))[0]['recovered'], ['n8n_workflow_differs'])

    def test_failed_send_keeps_the_recovery_for_next_pass(self):
        self.watch(last_step_at=NOW - 60)
        self.run_once(Probes(ollama=False))
        r1, _ = self.run_once(Probes(), Sender(fail=True), now=NOW + 900)
        r2, s = self.run_once(Probes(), now=NOW + 1800)
        self.assertEqual((r1['recovered'], r2['recovered']), ([], ['ollama_down']))


class ScheduleCommandTest(unittest.TestCase):
    def test_set_schedule_uses_n8n_cli_and_reports_export(self):
        from c2worker import n8nsync
        calls = []

        class D:
            def publish(self, i):
                calls.append(('publish', i))

            def unpublish(self, i):
                calls.append(('unpublish', i))

            def export(self, i):
                return {'active': calls[-1][0] == 'publish'}
        self.assertFalse(n8nsync.set_schedule(False, docker=D()))
        self.assertTrue(n8nsync.set_schedule(True, docker=D()))
        self.assertEqual(calls, [('unpublish', n8nsync.WORKFLOW_ID), ('publish', n8nsync.WORKFLOW_ID)])

    def test_docker_unpublish_command_line(self):
        from c2worker import n8nsync
        seen = []
        n8nsync.Docker(runner=lambda cmd, timeout=120: seen.append(cmd) or '').unpublish('abc')
        self.assertEqual(seen, [['docker', 'exec', 'n8n', 'n8n', 'unpublish:workflow', '--id=abc']])


class RecordStepTest(unittest.TestCase):
    def test_serve_records_steps_without_text(self):
        with tempfile.TemporaryDirectory() as d:
            watchdog.record_step(d, 'serve', 'startup', now=NOW)
            watchdog.record_step(d, 'status', 'start', now=NOW + 1)
            watchdog.record_step(d, 'status', 'done', {'status': 'ok', 'mode': 'running'}, now=NOW + 2)
            watchdog.record_step(d, 'claim', 'done', {'status': 'no_job', 'reason': 'queue_empty'}, now=NOW + 3)
            watchdog.record_step(d, 'illustrate', 'start', now=NOW + 4)
            w = json.loads(Path(d, watchdog.WATCH_FILE).read_text(encoding='utf-8'))
            self.assertEqual((w['serve_started_at'], w['last_step'], w['mode'], w['step_in_flight']),
                             (NOW, 'claim', 'running', 'illustrate'))
            self.assertEqual(w['last_claim'], {'at': NOW + 3, 'status': 'no_job', 'reason': 'queue_empty', 'code': None})
            watchdog.record_step(d, 'illustrate', 'done', {'status': 'error', 'error': {'code': 'ILLUSTRATION_ERROR'}}, now=NOW + 5)
            w = json.loads(Path(d, watchdog.WATCH_FILE).read_text(encoding='utf-8'))
            self.assertEqual(w['last_illustrate'], {'at': NOW + 5, 'status': 'error', 'code': 'ILLUSTRATION_ERROR',
                                                    'reason': None, 'server_code': None, 'job': None})
            self.assertIsNone(w['step_in_flight'])

    def test_illustrate_records_vps_refusal_and_comfy_reason(self):
        with tempfile.TemporaryDirectory() as d:
            watchdog.record_step(d, 'illustrate', 'done', {'status': 'skipped', 'reason': 'no_accepted_draft',
                                                           'server_code': 'ATTRIBUTION_ROLE', 'job_id': 14}, now=NOW)
            li = json.loads(Path(d, watchdog.WATCH_FILE).read_text(encoding='utf-8'))['last_illustrate']
            self.assertEqual((li['reason'], li['server_code'], li['job']), ('no_accepted_draft', 'ATTRIBUTION_ROLE', 14))
            watchdog.record_step(d, 'illustrate', 'done', {'status': 'error', 'error': {
                'code': 'ILLUSTRATION_ERROR', 'detail': {'reason': 'ComfyError в comfy.py:148 start()'}}}, now=NOW + 1)
            li = json.loads(Path(d, watchdog.WATCH_FILE).read_text(encoding='utf-8'))['last_illustrate']
            self.assertEqual((li['code'], li['reason'], li['job']), ('ILLUSTRATION_ERROR', 'ComfyError в comfy.py:148 start()', 14))

    def test_unwritable_root_never_raises(self):
        watchdog.record_step('Z:/definitely/not/here', 'status', 'start')

    def test_task_script_registers_hidden_15_minute_task(self):
        s = watchdog.task_script('C:/v/pythonw.exe', 'C:/repo/w', 'C:/c/config.json', 'C:/l/watchdog.log')
        self.assertIn("-TaskName 'CyberDat C2 watchdog'", s)
        self.assertIn('New-TimeSpan -Minutes 15', s)
        self.assertIn('pythonw.exe', s)
        self.assertIn('-m c2worker watchdog --config', s)


if __name__ == '__main__':
    unittest.main()
