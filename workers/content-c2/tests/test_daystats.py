"""Daily job statistics (daystats.py): serve writes codes and times only; `stats --day` and the evening Telegram text."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from c2worker import daystats, watchdog

DAY0 = 1_800_000_000 - 8 * 3600     # 2027-01-15 00:00 UTC; tests read local time as UTC
DAY = '2027-01-15'


def t(h, m=0, day=0):
    return DAY0 + day * 86400 + h * 3600 + m * 60


def ok(step, **out):
    return step, 200, dict({'repeated': False}, **out)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, at, step, status, out, extra=None):
        return daystats.record(self.root, step, status, out, extra, now=at)

    def job(self, job, start, outcome, model='gemma4:31b', path='model', attempt=1):
        self.put(start, *ok('claim', status='claimed', job_id=job, attempt=attempt, precheck='OK'))
        if outcome == 'lost':
            self.put(start + 60, 'generate', 409, {'status': 'error', 'error': {'code': 'LEASE_LOST'}}, {'job': job})
            return
        gen = 'failed' if outcome == 'gen_fail' else 'generated'
        self.put(start + 900, *ok('generate', status=gen, job_id=job, attempt=attempt, model=model,
                                  fallback_reason='MODEL_UNAVAILABLE' if model != 'gemma4:31b' else None,
                                  code='LOCAL_FACT_CHECK_FAILED' if gen == 'failed' else None,
                                  stage='verify' if gen == 'failed' else None),
                 {'ms': 840_000, 'scenario_path': path, 'rules': ['SOURCE_COPIED'] if gen == 'failed' else []})
        if gen == 'failed':
            self.put(start + 905, *ok('fail', route='fail', job_id=job, attempt=attempt, code='LOCAL_FACT_CHECK_FAILED',
                                      server_state='failed'))
            return
        if outcome == 'held':
            self.put(start + 960, *ok('verify', verdict='HOLD', code='VPS_VALIDATE_UNAVAILABLE', stage='vps_precheck',
                                      job_id=job, attempt=attempt, precheck={'state': 'unavailable', 'repairs': 0}))
            self.put(start + 961, *ok('fail', route='system_error', disposition='not_sent', job_id=job, attempt=attempt,
                                      server_code='VPS_VALIDATE_UNAVAILABLE'))
            return
        refused = outcome == 'vps_refused'
        self.put(start + 960, *ok('verify', verdict='FAIL' if refused else 'PASS',
                                  code='LOCAL_FACT_CHECK_FAILED' if refused else None,
                                  stage='vps_precheck' if refused else 'verify', job_id=job, attempt=attempt,
                                  precheck={'state': 'reject' if refused else 'pass', 'repairs': 2 if refused else 1,
                                            'code': 'CITATION_UNSUPPORTED' if refused else None}))
        self.put(start + 1000, *ok('fail' if refused else 'submit', route='fail' if refused else 'complete',
                                   job_id=job, attempt=attempt, version=None if refused else 1,
                                   code='LOCAL_FACT_CHECK_FAILED' if refused else None,
                                   server_state='failed' if refused else 'draft_ready'))


class Summary(Base):
    def test_day_counts_codes_paths_times_and_backup(self):
        self.job(18, t(9), 'accepted')
        self.job(19, t(10), 'gen_fail')
        self.job(20, t(11), 'vps_refused', model='qwen3.8:27b', path='template_fallback')
        self.job(21, t(12), 'held')
        self.job(22, t(13), 'lost')
        self.job(23, t(9, day=-1), 'accepted')                 # another day
        self.put(t(14), 'claim', 200, {'status': 'claimed', 'job_id': 18, 'attempt': 1, 'repeated': True})   # repeat
        self.put(t(14), 'claim', 200, {'status': 'no_job', 'reason': 'queue_empty'})
        s = daystats.summary(daystats.load(self.root), DAY, time.gmtime)
        self.assertEqual(s['claimed'], 5)
        self.assertEqual(s['outcomes'], {'accepted': 1, 'refused': 2, 'held': 1, 'lost': 1})
        self.assertEqual([(r['job'], r['code'], r['detail']) for r in s['refusals']],
                         [(19, 'LOCAL_FACT_CHECK_FAILED', 'SOURCE_COPIED'), (20, 'LOCAL_FACT_CHECK_FAILED', 'CITATION_UNSUPPORTED')])
        self.assertEqual(s['scenario'], {'model': 3, 'template_fallback': 1})
        self.assertEqual([(b['job'], b['model'], b['why']) for b in s['backup']], [(20, 'qwen3.8:27b', 'MODEL_UNAVAILABLE')])
        self.assertEqual(s['repairs'], 3)
        self.assertEqual(sorted(s['total_s']), [905, 961, 1000, 1000])
        rep = daystats.report(s)
        for want in ('взято: 5; принято: 1; отклонено: 2', 'отклонено #20 a1: LOCAL_FACT_CHECK_FAILED, этап vps_precheck; '
                     'правила: CITATION_UNSUPPORTED', 'путь сценария: model 3, template_fallback 1',
                     'резервная модель: 1 из 4 генераций [#20 a1 qwen3.8:27b: MODEL_UNAVAILABLE]',
                     'генерация: медиана 14:00, макс 14:00', 'аренда потеряна: 1', 'удержано (не отправлено): 1'):
            self.assertIn(want, rep)
        tg = daystats.telegram_text(s)
        self.assertIn('взято 5, принято 1, отклонено 2', tg)
        self.assertIn('коды отказов: LOCAL_FACT_CHECK_FAILED×2', tg)
        self.assertLess(len(tg), 600)

    def test_only_codes_and_times_are_written(self):
        out = {'status': 'generated', 'job_id': 1, 'attempt': 1, 'model': 'gemma4:31b', 'repeated': False,
               'title': 'Secret headline', 'doc': {'hook': 'text'}, 'tokens': {'input': 5}}
        line = self.put(t(9), 'generate', 200, out, {'ms': 5, 'scenario_path': 'model', 'rules': []})
        raw = (self.root / daystats.STATS_FILE).read_text(encoding='utf-8')
        self.assertNotIn('Secret', raw)
        self.assertNotIn('hook', raw)
        self.assertEqual(set(line), {'ev', 'at', 'job', 'attempt', 'status', 'ms', 'model', 'backup', 'fallback_reason',
                                     'scenario_path', 'code', 'stage', 'rules'})
        self.assertIsNone(self.put(t(9), 'notify', 200, {'status': 'sent'}))
        self.assertIsNone(self.put(t(9), 'status', 200, {'status': 'ok'}))

    def test_broken_line_skipped_old_lines_pruned_record_never_raises(self):
        self.job(1, t(9, day=-70), 'accepted')
        with open(self.root / daystats.STATS_FILE, 'a', encoding='utf-8') as f:
            f.write('{"ev": "claim", "at": 1\n')
        self.job(2, t(9), 'accepted')
        rows = daystats.load(self.root)
        self.assertEqual({r['job'] for r in rows}, {2})
        self.assertIsNone(daystats.record(self.root / 'missing' / 'dir', 'claim', 200,
                                          {'status': 'claimed', 'job_id': 1, 'attempt': 1}))

    def test_rule_codes_from_findings(self):
        self.assertEqual(daystats._rule_codes([('/a', 'SOURCE_COPIED', 'x'), ('/b', 'CITATION_UNSUPPORTED'),
                                               ('/c', 'SOURCE_COPIED')]), ['CITATION_UNSUPPORTED', 'SOURCE_COPIED'])
        self.assertEqual(daystats._rule_codes(None), [])


class Evening(Base):
    def run_at(self, now, sender, wf=(False, True)):
        from test_watchdog import Probes
        (self.root / watchdog.WATCH_FILE).write_text(json.dumps({'last_step_at': now - 60}), encoding='utf-8')
        watchdog.record_schedule(self.root, 'off', 'test', now=now - 86400 * 2)
        return watchdog.run(self.root, Probes(wf=wf), sender, now=now, log=lambda m: None, localtime=time.gmtime)

    def test_sent_once_from_21_00_when_a_job_was_claimed(self):
        from test_watchdog import Sender
        self.job(18, t(9), 'accepted')
        s = Sender()
        self.assertIsNone(self.run_at(t(20, 50), s)['stats'])
        self.assertEqual(self.run_at(t(21, 5), s)['stats'], 'sent')
        self.assertIsNone(self.run_at(t(21, 20), s)['stats'])
        stats = [x for x in s.texts if 'итог дня' in x]
        self.assertEqual(len(stats), 1)
        self.assertIn('взято 1, принято 1, отклонено 0', stats[0])

    def test_quiet_day_without_schedule_sends_nothing_and_send_error_retries(self):
        from test_watchdog import Sender
        s = Sender()
        self.assertEqual(self.run_at(t(21, 5), s)['stats'], 'none')
        self.assertFalse([x for x in s.texts if 'итог дня' in x])
        self.job(30, t(9, day=1), 'accepted')
        self.assertEqual(self.run_at(t(21, 5, day=1), Sender(fail=True))['stats'], 'RuntimeError')
        self.assertEqual(self.run_at(t(21, 20, day=1), s)['stats'], 'sent')


class Cli(Base):
    def test_stats_day_command(self):
        from c2worker import __main__ as cli
        self.job(18, int(time.time()) - 60, 'accepted')
        sent = []
        fake = mock.Mock(send=sent.append)
        with mock.patch.object(cli, 'load_config', return_value={'data_dir': str(self.root)}), \
                mock.patch.object(cli, 'Store', return_value=mock.Mock(root=self.root)), \
                mock.patch.object(cli, 'build_notifier', return_value=(fake, None)), \
                mock.patch('builtins.print'):
            self.assertEqual(cli.main(['stats', '--config', 'x', '--day']), 0)
            self.assertEqual(cli.main(['stats', '--config', 'x', '--day', '2027-01-15', '--telegram']), 0)
            self.assertEqual(cli.main(['stats', '--config', 'x', '--day', '15.01']), 2)
        self.assertEqual(len(sent), 1)
        self.assertIn('итог дня 2027-01-15', sent[0])


class StepRunnerWritesStats(unittest.TestCase):
    def test_success_cycle_lines(self):
        from test_stepapi import Steps
        from helpers import Env
        env = Env()
        s = Steps(env)
        try:
            s.runner.startup()
            s('claim')
            s('claim')                    # repeat: not counted
            s('generate', job_id=1)
            s('verify', job_id=1)
            s('submit', job_id=1)
        finally:
            s.close()
            env.close()
        rows = daystats.load(env.store.root)
        self.assertEqual([r['ev'] for r in rows], ['claim', 'generate', 'verify', 'done'])
        self.assertEqual((rows[1]['status'], rows[1]['model'], rows[1]['backup']), ('generated', 'gemma4:31b', False))
        self.assertEqual(daystats.outcome(daystats.attempts(rows, daystats.day_of(rows[0]['at']))[(1, 1)]), 'accepted')


if __name__ == '__main__':
    unittest.main()
