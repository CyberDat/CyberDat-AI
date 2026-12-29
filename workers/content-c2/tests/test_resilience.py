"""Lease, heartbeat, retries, restart with spool, lost ack, pause/drain, 429/503, revoke/401, storage and journal."""
import copy
import json
import os
import time
import unittest

from helpers import CONTEXTS, CYCLE, DOC, SCANNER, SCHEMAS, WINDOWS, Env, FakeOllama, cycle_input, doc_with, make_store, plain, run_until_stop

from c2worker import storage, validate
from c2worker.transport import ApiError, AuthFailure, Transport, TransportError
from c2worker.vault import Secret
from c2worker.worker import Stop


class Lease(unittest.TestCase):
    def test_heartbeats_during_long_generation(self):
        env = Env(ollama=FakeOllama(delay=0.7), heartbeat_interval=0.25)
        try:
            self.assertEqual(run_until_stop(env.worker), 'IDLE')
            hb = [x for x in env.mock.log if x[0] == 'heartbeat' and x[1] == 200]
            self.assertGreaterEqual(len(hb), 4)
            self.assertEqual(env.mock.jobs[1]['state'], 'draft_ready')
        finally:
            env.close()

    def test_lease_expiry_discards_work_and_server_recovers(self):
        env = Env(ollama=FakeOllama(delay=1.0), heartbeat_interval=0.2)
        try:
            orig = env.mock.route_heartbeat

            def expire_then(body):
                for j in env.mock.jobs.values():  # the lease (180 s) has passed on the server
                    if j['lease']:
                        j['lease']['expires'] = env.mock.now() - 1
                return orig(body)
            env.mock.route_heartbeat = expire_then
            reason = run_until_stop(env.worker, iterations=2)
            self.assertIn(reason, ('IDLE', 'ITERATIONS'))
            self.assertIn('work_discarded', [e['kind'] for e in env.worker.events])
            self.assertEqual([x for x in env.mock.log if x[0] == 'complete'], [])
            self.assertIsNone(env.store.pending())
            # next claim recovers the expired lease: attempt 1 used, retry scheduled after 120 s
            env.mock.route_heartbeat = orig
            env.mock._recover()
            j = env.mock.jobs[1]
            self.assertEqual((j['state'], j['attempts']), ('queued', 1))
            self.assertAlmostEqual(j['next_attempt_at'] - env.mock.now(), 120, delta=5)
        finally:
            env.close()

    def test_models_not_loadable_hold_nothing_sent_lease_expires(self):
        """17.12 (#18): both models unavailable after the load retries is not a verdict on the article. Nothing goes to
        the VPS (no fail, no human review); the lease runs out and the VPS counts the expired attempt (GUARDRAILS: only
        its own faults are refunded), then hands the job out again."""
        env = Env(ollama=FakeOllama(fail={('gemma4:31b', 'plan'): 'unavailable', ('qwen3.8:27b', 'plan'): 'unavailable'}))
        try:
            job = env.worker.claim()
            env.worker.run_job(job)
            self.assertEqual([x[0] for x in env.mock.log if x[0] in ('complete', 'fail')], [])
            self.assertIsNone(env.worker.store.pending())
            j = env.mock.jobs[1]
            self.assertEqual(j['fails'], [])
            # one fallback, no mixed pipeline: primary plan then backup plan
            self.assertEqual(env.ollama.calls[:2], [('gemma4:31b', 'plan'), ('qwen3.8:27b', 'plan')])
            env.mock.offset += 1000                      # the lease and the attempt deadline are over
            self.assertIsNone(env.worker.claim())        # recovered as an expired attempt; retry delay 120 s
            self.assertEqual((env.mock.jobs[1]['attempts'], env.mock.jobs[1]['disposition']), (1, None))
            env.mock.offset += 200
            again = env.worker.claim()
            self.assertIsNotNone(again)
            self.assertEqual(again['lease']['attempt'], 2)
        finally:
            env.close()

    def test_fallback_success_records_reason(self):
        env = Env(ollama=FakeOllama(fail={('gemma4:31b', 'draft'): 'timeout'}))
        try:
            self.assertEqual(run_until_stop(env.worker), 'IDLE')
            prov = env.mock.jobs[1]['versions'][0]['provenance']
            self.assertEqual(prov['model'], 'qwen3.8:27b')
            self.assertEqual(prov['fallback_reason'], 'primary_timeout')
            self.assertEqual([(c['model'], c['stage'], c['outcome']) for c in prov['calls']],
                             [('gemma4:31b', 'plan', 'ok'), ('gemma4:31b', 'draft', 'timeout'),
                              ('qwen3.8:27b', 'plan', 'ok'), ('qwen3.8:27b', 'draft', 'ok'), ('qwen3.8:27b', 'verify', 'ok')])
            self.assertEqual(prov['tokens']['unavailable_reason'], 'not_reported')  # the timed-out call has no counters
        finally:
            env.close()

    def test_wrong_local_digest_fails_before_any_call(self):
        env = Env(ollama=FakeOllama(digests={'gemma4:31b': 'sha256:' + 'ab' * 32, 'qwen3.8:27b': 'sha256:' + 'cd' * 32}))
        try:
            job = env.worker.claim()
            env.worker.run_job(job)
            self.assertEqual(env.ollama.calls, [])
            self.assertEqual(env.mock.jobs[1]['fails'], ['MODEL_UNAVAILABLE'])
        finally:
            env.close()

    def test_unsupported_fact_is_never_completed(self):
        # the plan call writes a value that is not in the evidence and the verify call does not repair it
        env = Env(ollama=FakeOllama(doc=doc_with(headline_hook='Northstar Labs released version 9.9.9 to 13 deployments')))
        try:
            run_until_stop(env.worker)
            j = env.mock.jobs[1]
            self.assertEqual(j['versions'], [])
            self.assertEqual((j['fails'], j['disposition']), (['LOCAL_FACT_CHECK_FAILED'], 'needs_human_review'))
            self.assertEqual([c[1] for c in env.ollama.calls], ['plan', 'draft', 'verify'])
        finally:
            env.close()

    def test_verify_replacement_that_adds_a_finding_is_reverted(self):
        bad = 'Northstar Labs released version 9.9.9 to 13 deployments.'
        env = Env(ollama=FakeOllama(verify_text={'/dek': bad}))
        try:
            run_until_stop(env.worker)
            j = env.mock.jobs[1]
            self.assertEqual(len(j['versions']), 1)
            self.assertNotIn('9.9.9', json.dumps(j['versions'][0]['document']))
            self.assertEqual(plain(j['versions'][0]['document']['dek']), plain(DOC['dek']))
        finally:
            env.close()

    def test_verify_replacement_that_breaks_the_check_is_reverted_even_with_an_advisory_finding(self):
        # the field already carries an advisory (non-blocking) finding, so the "adds a finding" rule does not apply;
        # the whole-document check fails in that field and the checked draft text is restored
        from unittest import mock
        from c2worker import article
        real = article.diagnose

        def with_advisory(plan, scanner, doc, problems):
            return real(plan, scanner, doc, problems) + [('/dek', 'advisory finding for the test')]
        bad = 'Northstar Labs released version 9.9.9 to 13 deployments.'
        env = Env(ollama=FakeOllama(verify_text={'/dek': bad}))
        try:
            with mock.patch.object(article, 'diagnose', with_advisory):
                run_until_stop(env.worker)
            j = env.mock.jobs[1]
            self.assertEqual(len(j['versions']), 1)
            self.assertEqual(plain(j['versions'][0]['document']['dek']), plain(DOC['dek']))
        finally:
            env.close()

    def test_verify_replacement_below_the_minimum_is_reverted_even_with_an_advisory_finding(self):
        # the editor asked to shorten a repetition; the replacement drops below the schema minimum: the earlier text stays
        from unittest import mock
        from c2worker import article
        real = article.diagnose

        def with_advisory(plan, scanner, doc, problems):
            return real(plan, scanner, doc, problems) + [('/why_it_matters/0', 'repeats something for the test')]
        env = Env(ollama=FakeOllama(verify_text={'/why_it_matters/0': 'This exposes the whole site.'}))
        try:
            with mock.patch.object(article, 'diagnose', with_advisory):
                run_until_stop(env.worker)
            j = env.mock.jobs[1]
            self.assertEqual(len(j['versions']), 1)
            self.assertEqual(plain(j['versions'][0]['document']['why_it_matters'][0]), plain(DOC['why_it_matters'][0]))
        finally:
            env.close()

    def test_length_fields(self):
        from c2worker import article
        f = [('/a', 'is shorter than the minimum; add ...'), ('/b', 'is longer than its limit; shorten it (46 of 40)'),
             ('/c', 'repeats x from /d')]
        self.assertEqual(article.length_fields(f), {'/a', '/b'})


class Restart(unittest.TestCase):
    def test_crash_after_spool_resends_same_submission(self):
        env = Env()
        try:
            env.mock.drop_ack['complete'] = 3  # every transport attempt loses its ack  # server commits, connection dies before the ack
            with self.assertRaises(TransportError):
                env.worker.run_job(env.worker.claim())
            pending = env.store.pending()
            self.assertEqual(pending['route'], 'complete')
            calls_before = len(env.ollama.calls)
            # "restart": a new worker process over the same data directory
            w2 = env.new_worker()
            self.assertEqual(run_until_stop(w2), 'IDLE')
            self.assertEqual(len(env.ollama.calls), calls_before)  # no new generation after a lost ack
            j = env.mock.jobs[1]
            self.assertEqual(len(j['versions']), 1)
            self.assertIn({'kind': 'ack', 'route': 'complete', 'idempotent': True, 'version': 1, 'disposition': None},
                          w2.events)
            self.assertIsNone(env.store.pending())
            self.assertIsNone(env.store.active())
        finally:
            env.close()

    def test_restart_with_live_lease_and_no_result_waits(self):
        env = Env()
        try:
            job = env.worker.claim()
            env.store.put_active({'job_id': 1, 'lease_id': job['lease']['lease_id'], 'attempt': 1, 'claimed_at': 0})
            w2 = env.new_worker()
            w2.startup()
            self.assertIsNotNone(w2.server_lease)
            env.mock.jobs[1]['lease']['expires'] = env.mock.now() - 1  # lease expires on the server
            run_until_stop(w2, iterations=4)
            self.assertEqual(env.mock.jobs[1]['attempts'], 1)  # expired attempt counted; nothing regenerated early
        finally:
            env.close()

    def test_stale_spool_is_discarded(self):
        env = Env()
        try:
            job = env.worker.claim()
            ident = {'job_id': 1, 'lease_id': job['lease']['lease_id'], 'lease_token': job['lease']['lease_token'],
                     'attempt': 1, 'input_sha256': job['input_sha256']}
            env.store.put_pending('fail', env.worker._fail_body(ident, 'MODEL_TIMEOUT', 'draft', True))
            env.mock.jobs[1]['lease']['expires'] = env.mock.now() - 1
            env.mock._recover()
            res = env.worker.flush_pending()
            self.assertEqual(res, {'discarded': 'STALE_LEASE'})
            self.assertIsNone(env.store.pending())
        finally:
            env.close()


class Control(unittest.TestCase):
    def test_pause_no_claim(self):
        env = Env()
        try:
            env.mock.control = {'mode': 'paused', 'poll_after_seconds': 30, 'stop_after_current': False}
            run_until_stop(env.worker, iterations=3)
            self.assertEqual([x for x in env.mock.log if x[0] == 'claim'], [])
            self.assertEqual(env.mock.jobs[1]['state'], 'queued')
            self.assertIn(30, env.sleeps)
        finally:
            env.close()

    def test_drain_finishes_current_then_stops(self):
        env = Env(jobs=(1, 2), ollama=FakeOllama(delay=0.6), heartbeat_interval=0.2)
        try:
            orig = env.mock.route_heartbeat

            def drain(body):
                env.mock.control = {'mode': 'draining', 'poll_after_seconds': 30, 'stop_after_current': True}
                return orig(body)
            env.mock.route_heartbeat = drain
            self.assertEqual(run_until_stop(env.worker), 'DRAINED')
            self.assertEqual(env.mock.jobs[1]['state'], 'draft_ready')
            self.assertEqual(env.mock.jobs[2]['state'], 'queued')
        finally:
            env.close()

    def test_idle_drain_stops_after_status(self):
        env = Env(jobs=())
        try:
            env.mock.control = {'mode': 'draining', 'poll_after_seconds': 30, 'stop_after_current': True}
            self.assertEqual(run_until_stop(env.worker), 'DRAINED')
        finally:
            env.close()


class Transport429(unittest.TestCase):
    def test_429_waits_retry_after_and_keeps_request_id(self):
        env = Env()
        try:
            seen = []
            orig = env.mock.route_status

            def rec(body):
                seen.append(body['request_id'])
                return orig(body)
            env.mock.route_status = rec
            env.mock.inject = [('status', 429)]
            env.worker.status()
            self.assertIn(60, env.sleeps)
            self.assertEqual(len(seen), 1)
            env.mock.inject = [('*', 429)] * 3
            with self.assertRaises(ApiError) as cm:
                env.worker.status()
            self.assertEqual((cm.exception.status, cm.exception.code, cm.exception.retry_after), (429, 'RATE_LIMITED', 60))
        finally:
            env.close()

    def test_503_long_retry_after_is_told_to_the_caller(self):
        env = Env()
        try:
            orig = env.mock._error

            def long_retry(code, req_id, extra=None):
                st, h, b = orig(code, req_id, extra)
                if code == 'CAPACITY_UNAVAILABLE':
                    h['Retry-After'] = '600'
                    b = b.replace(b'"retry_after_seconds":60', b'"retry_after_seconds":600')
                return st, h, b
            env.mock._error = long_retry
            env.mock.inject = [('status', 503)]
            with self.assertRaises(ApiError) as cm:      # nobody sleeps ten minutes inside a call
                env.worker.status()
            self.assertEqual((cm.exception.status, cm.exception.retry_after, 600 in env.sleeps), (503, 600, False))
        finally:
            env.close()

    def test_client_rate_budget(self):
        env = Env()
        try:
            t = env.transport
            start = time.time()
            fake_now = [start]
            t.monotonic = lambda: fake_now[0]
            t.sleep = lambda s: fake_now.__setitem__(0, fake_now[0] + s)
            env.mock.base_clock = lambda: fake_now[0]
            env.worker.clock = lambda: fake_now[0]
            for _ in range(25):
                env.worker.status()
            self.assertGreaterEqual(fake_now[0] - start, 59)
            self.assertFalse([x for x in env.mock.log if x[2] == 'RATE_LIMITED'])
        finally:
            env.close()


class Credentials(unittest.TestCase):
    def test_revoked_token_stops_and_keeps_spool(self):
        env = Env()
        try:
            env.mock.drop_ack['complete'] = 3  # every transport attempt loses its ack
            with self.assertRaises(TransportError):
                env.worker.run_job(env.worker.claim())
            env.mock.revoked = True
            w2 = env.new_worker()
            with self.assertRaises(AuthFailure) as cm:
                w2.startup()
            self.assertEqual(cm.exception.code, 'KEY_REVOKED')
            self.assertIsNotNone(env.store.pending())  # kept for the operator; never sent elsewhere
        finally:
            env.close()

    def test_edge_401_non_json(self):
        env = Env()
        try:
            env.mock.inject = [('status', 401)]
            with self.assertRaises(AuthFailure) as cm:
                env.worker.status()
            self.assertEqual(cm.exception.code, 'HTTP_401')
            bad = env.make_transport(token=__import__('secrets').token_hex(32))
            with self.assertRaises(AuthFailure) as cm:
                bad.call('status', {'schema': 'cyberdat-content-status-request/2.1', 'protocol': '2.1',
                                    'request_id': '00000000-0000-4000-8000-000000000999', 'worker_version': 'x',
                                    'capabilities': env.worker.capabilities(), 'current_job_id': None})
            self.assertEqual(cm.exception.code, 'WORKER_FORBIDDEN')
        finally:
            env.close()

    def test_key_expiring_blocks_claim(self):
        env = Env()
        try:
            env.mock.key_expires = env.mock.now() + 600
            self.assertEqual(run_until_stop(env.worker), 'KEY_EXPIRING')
            self.assertEqual(env.mock.jobs[1]['state'], 'queued')
        finally:
            env.close()

    def test_secrets_not_in_errors_repr_or_spool(self):
        env = Env()
        try:
            self.assertNotIn(env.token, repr(Secret(env.token)))
            env.mock.drop_ack['complete'] = 3  # every transport attempt loses its ack
            with self.assertRaises(TransportError) as cm:
                env.worker.run_job(env.worker.claim())
            self.assertNotIn(env.token, str(cm.exception))
            raw = env.store.spool_file.read_bytes()
            self.assertNotIn(env.token.encode(), raw)
            self.assertNotIn(env.basic_secret.encode(), raw)
            for p in env.store.root.rglob('*'):
                if p.is_file():
                    self.assertNotIn(env.token.encode(), p.read_bytes())
        finally:
            env.close()

    def test_credential_like_model_text_never_reaches_the_vps(self):
        secret_like = 'Bearer ' + 'a1b2c3' * 4
        env = Env(ollama=FakeOllama(verify_text={'/about_product': plain(DOC['about_product']) + ' ' + secret_like + '.'}))
        try:
            run_until_stop(env.worker)
            sent = json.dumps([v['result'] for v in env.mock.jobs[1]['versions']])
            self.assertNotIn(secret_like, sent)
        finally:
            env.close()

    def test_credential_like_result_is_rejected_locally(self):
        # a result that contains the live worker token or a bearer string is never sent: fail LOCAL_CREDENTIAL_CHECK_FAILED
        env = Env()
        try:
            job = copy.deepcopy(CYCLE['claim_response']['job'])
            result = copy.deepcopy(CYCLE['complete']['result'])
            for leak in (env.token, 'Bearer ' + 'a1b2c3' * 4):
                doc = copy.deepcopy(result['document'])
                doc['about_product'] = doc['about_product'] + ' ' + leak
                route, body = env.worker.local_checks(job, env.worker.identity_of(job), doc, result['provenance'], {})
                self.assertEqual((route, body['failure']['code']), ('fail', 'LOCAL_CREDENTIAL_CHECK_FAILED'))
        finally:
            env.close()

    def test_origin_and_proxy_rules(self):
        tok, sec = Secret('a' * 64), Secret('b')
        for prof, origin in [('staging', 'https://staging.cyberdat.eu.evil.invalid'), ('staging', 'http://staging.cyberdat.eu'),
                             ('local-mock', 'http://0.0.0.0:8080'), ('production', 'https://cyberdat.eu')]:
            with self.assertRaises(TransportError):
                Transport(prof, origin, 'pc-1', '00000000-0000-4000-8000-000000000001', tok, 'u', sec, SCHEMAS)
        os.environ['HTTP_PROXY'] = os.environ['HTTPS_PROXY'] = 'http://127.0.0.1:9'
        try:
            env = Env()
            try:
                env.worker.status()  # still direct: environment proxies are ignored
            finally:
                env.close()
        finally:
            del os.environ['HTTP_PROXY'], os.environ['HTTPS_PROXY']


class Storage(unittest.TestCase):
    def test_journal_30_days_by_creation_time(self):
        now = [1_800_000_000.0]
        st = make_store(clock=lambda: now[0])
        name = st.journal(7, 1, 1, 'plan', {'messages': [], 'raw_response': 'x'})
        p = st.root / 'journal' / name
        copy_path = st.root / 'journal' / (name + '.copy')
        copy_path.write_bytes(p.read_bytes())
        os.utime(p, None)  # touching mtime does not refresh retention
        now[0] += 30 * 86400 - 1
        self.assertEqual(st.cleanup_journal(), 0)
        now[0] += 1
        self.assertEqual(st.cleanup_journal(), 1)
        self.assertFalse(p.exists())
        copy_path.unlink()

    def test_storage_full(self):
        st = make_store()
        st.min_free = 1 << 62
        with self.assertRaises(storage.StorageError) as cm:
            st.put_pending('fail', {'x': 1})
        self.assertEqual(cm.exception.code, 'LOCAL_STORAGE_FULL')

    @unittest.skipUnless(WINDOWS, 'Windows ACL/DPAPI')
    def test_insecure_acl_refused_and_dpapi_encrypts(self):
        import subprocess
        st = make_store()
        st.put_pending('fail', {'marker': 'plain-marker-text'})
        self.assertNotIn(b'plain-marker-text', st.spool_file.read_bytes())
        subprocess.run(['icacls', str(st.root), '/grant', '*S-1-5-32-545:R'], stdout=subprocess.DEVNULL, check=True)
        with self.assertRaises(storage.StorageError) as cm:
            storage.Store(st.root)
        self.assertEqual(cm.exception.code, 'INSECURE_ACL')


class Validation(unittest.TestCase):
    def test_changed_snapshot_is_input_changed(self):
        from c2worker.jsonutil import sha256_jcs
        job = copy.deepcopy(CYCLE['claim_response']['job'])
        self.assertTrue(validate.validate_job(job, SCHEMAS, SCANNER, CONTEXTS))
        bad = copy.deepcopy(job)
        loc = bad['input']['evidence_snapshot']['fact_ledger'][0]['locations'][0]
        loc['end'] -= 1   # the ledger no longer matches the frozen text; hashes recomputed so only the content is wrong
        bad['input']['evidence_sha256'] = sha256_jcs(bad['input']['evidence_snapshot'])
        bad['input_sha256'] = sha256_jcs(bad['input'])
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_job(bad, SCHEMAS, SCANNER, CONTEXTS)
        self.assertEqual(cm.exception.code, 'INPUT_CHANGED')


if __name__ == '__main__':
    unittest.main()
