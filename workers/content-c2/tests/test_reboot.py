"""Weekly maintenance reboot (Sunday 04:00, deferred by an hour at most 3 times while work is in flight) and the report
after every Windows start (Ollama, serve, gemma)."""
import json
import socket
import tempfile
import time
import unittest
from pathlib import Path

from c2worker import reboot
from c2worker.vault import Secret

SUNDAY_4 = time.mktime((2026, 12, 20, 4, 0, 0, 0, 0, -1))
FREE = {'status': 'ok', 'mode': 'running', 'server_lease_job_id': None, 'local_job': {'job_id': 18, 'attempt': 3, 'state': 'done'},
        'pending_submission': False, 'halted': None}


class BusyReasons(unittest.TestCase):
    def test_free_pc(self):
        self.assertEqual(reboot.busy_reasons({}, FREE, SUNDAY_4), [])
        self.assertEqual(reboot.busy_reasons({}, 'down', SUNDAY_4), [])       # serve not running: nothing can be cut

    def test_every_kind_of_work_blocks(self):
        for status, word in ((dict(FREE, server_lease_job_id=21), '#21'),
                             (dict(FREE, local_job={'job_id': 21, 'attempt': 1, 'state': 'generating'}), 'generating'),
                             (dict(FREE, pending_submission=True), 'неотправленный'),
                             (None, 'неизвестно')):
            r = reboot.busy_reasons({}, status, SUNDAY_4)
            self.assertEqual(len(r), 1, status)
            self.assertIn(word, r[0])

    def test_step_in_flight(self):
        w = {'serve_started_at': SUNDAY_4 - 600, 'step_in_flight': 'illustrate', 'step_started_at': SUNDAY_4 - 120}
        self.assertEqual(reboot.busy_reasons(w, FREE, SUNDAY_4), ['идёт шаг illustrate'])
        self.assertEqual(reboot.busy_reasons(dict(w, serve_started_at=SUNDAY_4 - 60), FREE, SUNDAY_4), [])   # crash leftover
        self.assertEqual(reboot.busy_reasons(dict(w, step_started_at=SUNDAY_4 - 4 * 3600, serve_started_at=0), FREE,
                                             SUNDAY_4), [])                                                     # stale


class Decide(unittest.TestCase):
    def test_busy_all_morning_defers_three_times_then_skips(self):
        state, actions = {}, []
        for _ in range(5):
            state, a = reboot.decide(state, '2026-W51', ['x'])
            actions.append(a)
        self.assertEqual(actions, ['defer', 'defer', 'defer', 'skip', 'done'])

    def test_free_after_one_deferral_reboots_once(self):
        state, a1 = reboot.decide({}, '2026-W51', ['x'])
        state, a2 = reboot.decide(state, '2026-W51', [])
        state, a3 = reboot.decide(state, '2026-W51', [])
        self.assertEqual((a1, a2, a3), ('defer', 'reboot', 'done'))
        self.assertIn('после 1 отложенных', reboot.message('reboot', state, []))

    def test_new_week_starts_clean(self):
        state, _ = reboot.decide({'week': '2026-W50', 'deferrals': 3, 'outcome': 'skipped'}, '2026-W51', [])
        self.assertEqual(state, {'week': '2026-W51', 'deferrals': 0, 'outcome': 'rebooted'})

    def test_week_key(self):
        self.assertEqual(reboot.week_key(SUNDAY_4), '2026-W51')


class Weekly(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.sent, self.reboots, self.logs = [], [], []

    def run_at(self, hour, status, dry_run=False, send=None):
        return reboot.weekly(self.root, lambda: status, send or self.sent.append, self.reboots.append,
                             now=SUNDAY_4 + (hour - 4) * 3600, log=self.logs.append, dry_run=dry_run)

    def test_sunday_morning_busy_then_free(self):
        self.assertEqual(self.run_at(4, dict(FREE, server_lease_job_id=21)), 'defer')
        self.assertEqual(self.reboots, [])
        self.assertIn('отложена на час (1/3)', self.sent[0])
        self.assertIn('#21', self.sent[0])
        self.assertEqual(self.run_at(5, FREE), 'reboot')
        self.assertEqual(self.reboots, [reboot.SHUTDOWN_DELAY_S])
        self.assertIn('Еженедельная перезагрузка ПК', self.sent[1])
        self.assertEqual(self.run_at(6, FREE), 'done')            # the 06:00 trigger after the reboot does nothing
        self.assertEqual((len(self.sent), len(self.reboots)), (2, 1))
        st = json.loads((self.root / reboot.STATE_FILE).read_text(encoding='utf-8'))
        self.assertEqual((st['outcome'], st['deferrals']), ('rebooted', 1))

    def test_busy_all_morning_never_reboots(self):
        acts = [self.run_at(h, None) for h in (4, 5, 6, 7)]
        self.assertEqual(acts, ['defer', 'defer', 'defer', 'skip'])
        self.assertEqual(self.reboots, [])
        self.assertIn('пропущена', self.sent[-1])

    def test_dry_run_changes_nothing(self):
        self.assertEqual(self.run_at(4, FREE, dry_run=True), 'reboot')
        self.assertEqual((self.sent, self.reboots, (self.root / reboot.STATE_FILE).exists()), ([], [], False))

    def test_lost_telegram_does_not_block_the_reboot(self):
        def broken(_t):
            raise OSError('offline')
        self.assertEqual(self.run_at(4, FREE, send=broken), 'reboot')
        self.assertEqual(self.reboots, [reboot.SHUTDOWN_DELAY_S])


class ServeStatus(unittest.TestCase):
    def test_nothing_listening_is_down(self):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        self.assertEqual(reboot.serve_status(port, Secret('x'), timeout=3), 'down')


class BootReport(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.sent = []
        self.t = [0.0]

    def probes(self, version='0.40.23', serve=True, loaded=True, load=12.5):
        return {'ollama': lambda: version, 'serve': lambda: serve, 'loaded': lambda: loaded, 'load': lambda: load}

    def report(self, **kw):
        def sleep(s):
            self.t[0] += s
        return reboot.boot_report(self.root, 8765, self.sent.append, probes=self.probes(**kw), wait_s=60, sleep=sleep,
                                  monotonic=lambda: self.t[0], now=SUNDAY_4, boot_time='20.12 04:03', signed_in=False,
                                  log=lambda l: None)

    def test_all_up(self):
        ok, text = self.report()
        self.assertTrue(ok)
        self.assertEqual(text, '✅ ПК запущен в 20.12 04:03\nOllama: OK, версия 0.40.23\nserve: OK\n'
                               'gemma4:31b: в видеопамяти\nвход пользователя: нет')

    def test_gemma_loaded_by_the_report(self):
        ok, text = self.report(loaded=False)
        self.assertTrue(ok)
        self.assertIn('в видеопамяти (загрузка 12.5 с)', text)

    def test_gemma_load_fails(self):
        ok, text = self.report(loaded=False, load='http_500')
        self.assertFalse(ok)
        self.assertTrue(text.startswith('⚠️'))
        self.assertIn('не загрузилась (http_500)', text)

    def test_ollama_down_waits_then_alarms(self):
        ok, text = self.report(version=None, loaded=False)
        self.assertFalse(ok)
        self.assertGreaterEqual(self.t[0], 60)
        self.assertIn('Ollama: не отвечает', text)

    def test_planned_reboot_is_named(self):
        (self.root / reboot.STATE_FILE).write_text(json.dumps({'week': '2026-W51', 'deferrals': 0, 'outcome': 'rebooted',
                                                               'last_run': SUNDAY_4 - 300}), encoding='utf-8')
        self.assertIn('(плановая перезагрузка)', self.report()[1])


if __name__ == '__main__':
    unittest.main()
