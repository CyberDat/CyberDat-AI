"""Watchdog: reasons, n8n silence, once per hour per reason, outbound only, watch.json from serve."""
import json
import tempfile
import unittest
from pathlib import Path

from c2worker import watchdog

NOW = 1_800_000_000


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


class WatchdogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def watch(self, **w):
        (self.root / watchdog.WATCH_FILE).write_text(json.dumps(w), encoding='utf-8')

    def run_once(self, probes, sender=None, now=NOW, **kw):
        sender = sender if sender is not None else Sender()
        return watchdog.run(self.root, probes, sender, now=now, log=lambda m: None, **kw), sender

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

    def test_once_per_hour_per_reason(self):
        s = Sender()
        out = []
        for dt, p in ((0, Probes(ollama=False)), (900, Probes(ollama=False)),          # 15 min later: held back
                      (1800, Probes(ollama=False, serve=False)),                      # new reason goes, old one held
                      (3600, Probes(ollama=False, serve=False))):                     # hour passed for ollama only
            self.watch(last_step_at=NOW + dt - 60)
            out.append(self.run_once(p, s, now=NOW + dt)[0])
        r1, r2, r3, r4 = out
        self.assertEqual((r1['sent'], r2['sent'], r3['sent'], r4['sent']),
                         (['ollama_down'], [], ['serve_down'], ['ollama_down']))
        self.assertEqual(r2['held_back'], ['ollama_down'])
        self.assertEqual(len(s.texts), 3)
        self.assertNotIn('Ollama', s.texts[1])

    def test_failed_send_is_retried_next_pass(self):
        self.watch(last_step_at=NOW - 60)
        r1, _ = self.run_once(Probes(ollama=False), Sender(fail=True))
        r2, s = self.run_once(Probes(ollama=False), now=NOW + 900)
        self.assertEqual((r1['sent'], r2['sent']), ([], ['ollama_down']))
        self.assertEqual(r1['send_error'], 'RuntimeError')

    def test_comfy_failed_recent_only_and_only_with_illustrations(self):
        self.watch(last_step_at=NOW - 60, last_illustrate={'at': NOW - 600, 'status': 'error', 'code': 'ILLUSTRATION_ERROR'})
        self.assertEqual(self.run_once(Probes())[0]['found'], ['comfy_failed'])
        (self.root / watchdog.STATE_FILE).unlink()
        self.assertEqual(self.run_once(Probes(), illustrations_on=False)[0]['found'], [])
        self.watch(last_step_at=NOW - 60, last_illustrate={'at': NOW - 90000, 'status': 'error', 'code': 'X'})
        self.assertEqual(self.run_once(Probes())[0]['found'], [])

    def test_message_is_plain_one_message_for_several_reasons(self):
        self.watch(last_step_at=NOW - 60)
        r, s = self.run_once(Probes(ollama=False, serve=False))
        self.assertEqual(len(s.texts), 1)
        self.assertTrue(s.texts[0].startswith('CyberDat C2 — сторож'))
        self.assertEqual(s.texts[0].count('\n• '), 2)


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
            self.assertEqual(w['last_illustrate'], {'at': NOW + 5, 'status': 'error', 'code': 'ILLUSTRATION_ERROR'})
            self.assertIsNone(w['step_in_flight'])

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
