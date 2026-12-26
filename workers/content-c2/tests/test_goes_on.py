"""After a fault the work goes on by itself: nothing is lost, nothing is sent twice, one bad thing does not stop the rest."""
import time
import unittest
from unittest import mock

from helpers import Env, FakeOllama, cycle_input
from test_stepapi import Steps
from c2worker.ollama import CallFailed
from c2worker.stepapi import Finisher, claims_paused
from c2worker.storage import StorageError
from c2worker.transport import MAX_WAIT, ApiError, AuthFailure, TransportError
from c2worker.worker import parse_utc


class Bot:
    chat_id = 1

    def __init__(self):
        self.sent = []

    def send(self, text):
        self.sent.append(text)


class Base(unittest.TestCase):
    def make(self, **kw):
        self.env = Env(**kw)
        self.addCleanup(self.env.close)
        self.s = Steps(self.env)
        self.addCleanup(self.s.close)
        self.s.runner.startup()

    def again(self):
        """The process ends without a word and is started again on the same data."""
        self.s.runner.hb and self.s.runner.hb.stop()
        self.s.server.shutdown()
        s = Steps(self.env, store=self.env.store)
        self.addCleanup(s.close)
        s.runner.startup()
        return s

    def lose_lease(self, n=1):
        self.env.mock.jobs[n]['lease']['expires'] = self.env.mock.now() - 1
        self.env.mock._recover()
        self.env.mock.jobs[n]['next_attempt_at'] = 0


class Server(Base):
    def test_a_heartbeat_refused_for_a_moment_does_not_end_the_work(self):
        self.make()
        self.s('claim')
        self.env.mock.inject += [('heartbeat', 503), ('heartbeat', 500), ('heartbeat', 429)]
        time.sleep(1.2)
        self.assertFalse(self.s.runner.hb.cancel.is_set())
        self.assertEqual(self.s('generate', job_id=1)[1]['status'], 'generated')

    def test_a_long_pause_is_told_and_not_slept(self):
        self.make()
        t = self.env.transport
        for wait, sleeps in ((MAX_WAIT, True), (MAX_WAIT + 1, False)):
            self.env.sleeps.clear()
            with mock.patch.object(t, '_once', return_value=(503, {}, b'')), mock.patch.object(t, '_error', return_value=('CAPACITY_UNAVAILABLE', wait, {})):
                with self.assertRaises(ApiError) as e:
                    self.env.worker.status()
            self.assertEqual((e.exception.retry_after, wait in self.env.sleeps), (wait, sleeps))

    def test_the_clock_of_the_server(self):
        w = Env(jobs=()).worker
        w.skew = 60.0                                    # this clock is a minute ahead: the lease ends a minute later on it
        self.assertEqual(w.server_to_local('2026-12-26T10:00:00Z'), parse_utc('2026-12-26T10:01:00Z'))

    def test_a_claim_the_server_has_closed_is_followed_by_a_new_one(self):
        self.make()
        w, ids, real = self.env.worker, [], self.env.transport.call

        def call(route, body, **kw):
            if route == 'claim':
                ids.append(body['claim_id'])
                if len(ids) == 1:
                    raise TransportError('TRANSPORT')
                if len(ids) == 2:
                    raise ApiError(409, 'STALE_LEASE')
                if len(ids) == 3:
                    raise ApiError(409, 'INPUT_CHANGED')         # a damaged job, set aside by the server
            return real(route, body, **kw)
        with mock.patch.object(self.env.transport, 'call', call):
            with self.assertRaises(TransportError):
                w.claim()
            self.assertEqual(w.claim()['input']['job_id'], 1)
        self.assertEqual((ids[0] == ids[1], len(set(ids))), (True, 3))      # no answer: the same question; an answer: a new one

    def test_a_worker_that_is_refused_does_not_ask_for_ever(self):
        self.make()
        for code, n in ((ApiError(409, 'ACTIVE_JOB_EXISTS'), 1), (AuthFailure(403, 'KEY_REVOKED'), 1), (ApiError(409, 'INPUT_CHANGED'), 5), (ApiError(503, 'CAPACITY_UNAVAILABLE'), 1)):
            with mock.patch.object(self.env.transport, 'call', side_effect=code) as c, self.assertRaises(ApiError):
                self.env.worker.claim()
            self.assertEqual(c.call_count, n, code)

    def test_a_request_the_server_cannot_read_does_not_stop_the_next_job(self):
        self.make(jobs=(1, 2))
        self.s('claim')
        self.s('generate', job_id=1)
        self.s('verify', job_id=1)
        real = self.env.transport.call
        with mock.patch.object(self.env.transport, 'call', lambda route, body, **kw: (_ for _ in ()).throw(ApiError(400, 'INVALID_JSON')) if route == 'complete' else real(route, body, **kw)):
            self.assertEqual(self.s('submit', job_id=1)[0], 409)
        self.assertIsNone(self.env.store.pending())
        self.assertEqual(len(list((self.env.store.root / 'spool').glob('refused-*.bin'))), 1)
        self.lose_lease()
        self.assertEqual(self.s('claim')[1]['status'], 'claimed')


class Machine(Base):
    def test_a_full_disk_takes_no_job(self):
        self.make()
        with mock.patch.object(self.env.store, 'check_free_space', side_effect=StorageError('LOCAL_STORAGE_FULL')):
            self.assertEqual(self.s('claim')[1]['error']['code'], 'LOCAL_STORAGE_FULL')
        self.assertEqual([x for x in self.env.mock.log if x[0] == 'claim'], [])

    def test_ollama_away_after_the_claim_is_waited_for(self):
        class Away(FakeOllama):
            gone = 2

            def digests(self):
                self.gone -= 1
                if self.gone >= 0:
                    raise CallFailed('unavailable')
                return super().digests()
        self.make(ollama=Away())
        self.assertEqual(self.s('claim')[1]['precheck'], 'OK')
        self.env.ollama.gone = 99
        self.assertEqual(self.s('generate', job_id=1)[1]['status'], 'generated')

    def test_ollama_gone_for_good_gives_the_job_back_and_takes_the_next_one(self):
        class Gone(FakeOllama):
            def digests(self):
                raise ConnectionRefusedError()
        self.make(ollama=Gone())
        self.assertEqual(self.s('claim')[1]['precheck'], 'MODEL_UNAVAILABLE')
        self.assertEqual(self.s('fail', job_id=1)[1]['disposition'], 'not_sent')
        self.assertIsNone(claims_paused(self.env.store.root))

    def test_a_defect_in_a_step_is_an_answer_and_keeps_the_job(self):
        self.make()
        self.s('claim')
        self.s('generate', job_id=1)
        with mock.patch.object(self.s.runner.w, 'local_checks', side_effect=KeyError('x')):
            st, r = self.s('verify', job_id=1)
        self.assertEqual((st, r['error']['code'], 'KeyError' in r['message']), (500, 'INTERNAL_ERROR', True))
        self.assertEqual(self.s('verify', job_id=1)[1]['verdict'], 'PASS')

    def test_killed_around_the_request(self):
        for sent in (False, True):                       # before it was saved, and after its answer
            with self.subTest(sent=sent):
                self.make()
                self.s('claim')
                self.s('generate', job_id=1)
                self.s('verify', job_id=1)
                rec = self.env.store.step()
                rec['state'] = 'submitting'
                if sent:
                    self.s('submit', job_id=1)
                self.env.store.put_step(rec)
                s = self.again()
                st, r = s('submit', job_id=1)
                self.assertEqual((st, r['status'], r['version'], len(self.env.mock.jobs[1]['versions'])), (200, 'sent', 1, 1))


class Kept(Base):
    sha = 'ab' * 32

    def test_answers_are_kept_until_the_server_has_the_result(self):
        self.make()
        st = self.env.store
        self.assertEqual(st.answers(self.sha), {})
        st.put_answers(self.sha, {'q': ['a', {}, 1, 2, 3]})
        self.assertEqual(st.answers(self.sha), {'q': ['a', {}, 1, 2, 3]})
        st._answers_file(self.sha).write_bytes(b'damaged')
        self.assertEqual(st.answers(self.sha), {})
        self.s('claim')
        sha = st.step()['job']['input_sha256']
        st.put_answers(sha, {'q': ['a', {}, 1, 2, 3]})
        self.lose_lease()                                # lost: they stay
        self.assertEqual(self.s('claim')[1].get('attempt'), 1)
        self.assertTrue(st.answers(sha))
        for step in ('generate', 'verify', 'submit'):
            self.s(step, job_id=1)
        self.assertEqual(self.s('claim')[1]['attempt'], 2)
        for step in ('generate', 'verify', 'submit'):
            self.assertEqual(self.s(step, job_id=1)[0], 200)
        self.assertEqual((self.env.mock.jobs[1]['state'], st.answers(sha)), ('draft_ready', {}))      # acknowledged: gone

    def test_old_ones_are_thrown_away(self):
        self.make()
        st = self.env.store
        st.put_answers(self.sha, {'q': []})
        with mock.patch.object(st, 'clock', lambda: time.time() + 31 * 86400):
            self.assertEqual(st.cleanup_journal(), 1)


class Finishes(Base):
    def finisher(self, s=None, now=None):
        r = (s or self.s).runner
        self.now = now or [time.monotonic()]
        return Finisher(r, monotonic=lambda: self.now[0])

    def test_it_does_nothing_while_n8n_is_there(self):
        self.make()
        f = self.finisher()
        self.assertIsNone(f.tick())
        self.s('claim')
        self.now[0] = self.s.runner.last_step + Finisher.QUIET - 1
        self.assertIsNone(f.tick())

    def test_it_finishes_what_n8n_left_and_claims_nothing(self):
        self.make(jobs=(1, 2))
        self.s.runner.notifier = Bot()
        self.s('claim')
        f = self.finisher()
        self.now[0] = self.s.runner.last_step + Finisher.QUIET + 1
        done = []
        for _ in range(8):
            done.append(f.tick())
            self.now[0] = self.s.runner.last_step + 1
        self.assertEqual(done, ['generate', 'verify', 'submit', 'notify', None, None, None, None])
        self.assertEqual((self.env.mock.jobs[1]['state'], len(self.env.mock.jobs[1]['versions']), len(self.s.runner.notifier.sent)), ('draft_ready', 1, 1))
        self.assertEqual(self.env.mock.jobs[2]['state'], 'queued')

    def test_after_a_restart_it_goes_on_at_once(self):
        self.make()
        self.s('claim')
        s = self.again()
        f = self.finisher(s)
        self.assertEqual([f.tick() for _ in range(3) if self.now.__setitem__(0, time.monotonic() + 1) is None], ['generate', 'verify', 'submit'])
        self.assertEqual((self.env.mock.jobs[1]['state'], len(self.env.mock.jobs[1]['versions'])), ('draft_ready', 1))

    def test_a_server_that_is_away_is_asked_again_later_and_later(self):
        self.make()
        for step in ('claim', 'generate', 'verify'):
            self.s(step, **({} if step == 'claim' else {'job_id': 1}))
        self.s.runner.hb.stop()
        f, waits = self.finisher(), []
        with mock.patch.object(self.env.transport, '_once', return_value=(None, None, None)):
            for _ in range(4):
                base = self.s.runner.last_step
                for wait in (*range(120, 1000, 60),):
                    self.now[0] = base + wait + 0.01      # not on the limit: base + 240 - base is 239.99... on a computer started 15 minutes ago
                    if f.tick():
                        waits.append(wait)
                        break
        self.assertEqual(waits, [120, 240, 480, 900])
        self.now[0] = self.s.runner.last_step + 901
        self.assertEqual(f.tick(), 'submit')
        self.assertEqual(len(self.env.mock.jobs[1]['versions']), 1)

    def test_a_worker_that_could_not_start_asks_the_server_again(self):
        self.make()
        self.s.runner.needs_startup = True
        self.assertEqual(self.finisher().tick(), 'status')
        self.assertFalse(self.s.runner.needs_startup)

    def test_the_owner_hears_of_the_last_lost_attempt(self):
        inp = cycle_input(1)
        self.make(jobs=(), job_inputs=[inp])
        self.s.runner.notifier = bot = Bot()
        for n in (1, 2, 3):
            self.env.mock.jobs[1]['next_attempt_at'] = 0
            self.assertEqual(self.s('claim')[1]['attempt'], n)
            self.s.runner.hb.cancel.set()
            self.assertEqual(self.s('generate', job_id=1)[1]['error']['code'], 'LEASE_LOST')
            self.lose_lease()
        self.assertEqual((len(bot.sent), 'LEASE_LOST' in bot.sent[0]), (1, True))


if __name__ == '__main__':
    unittest.main()
