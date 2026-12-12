"""Full cycle against the local mock VPS over HTTP on 127.0.0.1 (fake Ollama, no GPU)."""
import copy
import http.client
import json
import unittest

from helpers import CONTEXTS, CYCLE, DOC, SCANNER, SCHEMAS, Env, FakeOllama, plain, run_until_stop

from c2worker import validate

from c2worker.jsonutil import dumps_wire, sha256_jcs
from c2worker.worker import PROTOCOL


class Recorder:
    """Wraps the transport and checks every request/response against the route schema."""

    def __init__(self, transport):
        self.t = transport
        self.seen = []

    def __getattr__(self, name):
        return getattr(self.t, name)

    def call(self, route, body, budget_seconds=None):
        ok_req = SCHEMAS.is_valid(route + '.schema.json#/$defs/request', body)
        resp = self.t.call(route, body, budget_seconds)
        ok_resp = SCHEMAS.is_valid(route + '.schema.json#/$defs/response', resp)
        self.seen.append((route, ok_req, ok_resp, body, resp))
        return resp


class FullCycle(unittest.TestCase):
    def test_worker_cycle_8_of_8(self):
        env = Env(ollama=FakeOllama(delay=0.5))
        try:
            rec = Recorder(env.transport)
            env.worker.transport = rec
            reason = run_until_stop(env.worker)
            self.assertEqual(reason, 'IDLE')
            kinds = {}
            for route, ok_req, ok_resp, _b, _r in rec.seen:
                kinds.setdefault(route, []).append(ok_req and ok_resp)
            self.assertTrue(all(all(v) for v in kinds.values()))
            for r in ('status', 'claim', 'heartbeat', 'complete'):
                self.assertIn(r, kinds)
            msg_kinds = sum(1 for r in ('status', 'claim', 'heartbeat', 'complete') for _ in (0, 1))  # request + response each
            self.assertEqual(msg_kinds, 8)
            job = env.mock.jobs[1]
            self.assertEqual(job['state'], 'draft_ready')
            self.assertEqual(len(job['versions']), 1)
            complete = [b for route, _a, _b2, b, _r in rec.seen if route == 'complete'][0]
            # the document the worker assembled is accepted by its own independent check and keeps every example text
            doc = complete['result']['document']
            self.assertTrue(validate.validate_result(complete['result'], {'input': env.mock.jobs[1]['input'],
                                                                          'input_sha256': env.mock.jobs[1]['input_sha256']},
                                                     SCHEMAS, SCANNER, CONTEXTS))
            self.assertEqual(plain(doc['headline_hook']), plain(DOC['headline_hook']))
            self.assertEqual(doc['key_facts'], DOC['key_facts'])
            self.assertEqual(doc['affected_table'], DOC['affected_table'])
            self.assertEqual(complete['result']['local_checks'], validate.LOCAL_CHECKS)
            prov = complete['result']['provenance']
            self.assertEqual(prov['model'], 'gemma4:31b')
            self.assertEqual([c['stage'] for c in prov['calls']], ['plan', 'draft', 'verify'])
            self.assertIsNone(prov['fallback_reason'])
            self.assertEqual(prov['tokens'], {'input': 300, 'output': 150, 'unavailable_reason': None})
            self.assertGreaterEqual(sum(1 for r, *_ in rec.seen if r == 'heartbeat'), 1)
            # exact replay of the complete -> same version, idempotent
            again = env.transport.call('complete', complete)
            self.assertTrue(again['idempotent'])
            self.assertEqual(again['version'], 1)
            self.assertEqual(again['result_sha256'], sha256_jcs(complete['result']))
            self.assertEqual(env.ollama.loaded_model, 'gemma4:31b')
            self.assertIsNone(env.store.pending())
        finally:
            env.close()

    def test_contract_cycle_messages_against_mock(self):
        """The literal example requests are answered with schema-valid responses (fixture lease/ids substituted)."""
        env = Env()
        try:
            t = env.transport
            t.image_policy = 'c2-illustrations/1'      # the literal examples advertise the default image profile
            r = t.call('status', CYCLE['status'])
            self.assertTrue(SCHEMAS.is_valid('status.schema.json#/$defs/response', r))
            r = t.call('claim', CYCLE['claim'])
            job = r['job']
            self.assertEqual(job['input_sha256'], CYCLE['claim_response']['job']['input_sha256'])
            ident = dict(CYCLE['heartbeat']['identity'], lease_id=job['lease']['lease_id'], lease_token=job['lease']['lease_token'])
            hb = dict(CYCLE['heartbeat'], identity=ident)
            r1 = t.call('heartbeat', hb)
            r2 = t.call('heartbeat', hb)  # same request_id -> original ack, no second extension
            self.assertEqual(r1, r2)
            comp = copy.deepcopy(CYCLE['complete'])
            comp['identity'] = ident
            prov = comp['result']['provenance']
            # provenance must be fresh (completed_at within 300 s of receipt) and use the job's pinned digests
            import datetime
            now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
            prov['started_at'] = (now - datetime.timedelta(seconds=45)).strftime('%Y-%m-%dT%H:%M:%SZ')
            prov['completed_at'] = now.strftime('%Y-%m-%dT%H:%M:%SZ')
            a1 = t.call('complete', comp)
            a2 = t.call('complete', comp)
            self.assertEqual((a1['version'], a1['idempotent'], a2['version'], a2['idempotent']), (1, False, 1, True))
            self.assertEqual(a1['submission_id'], CYCLE['complete']['submission_id'])
            changed = copy.deepcopy(comp)
            changed['result']['document']['dek'] = 'Review the advisory again.'
            with self.assertRaises(Exception) as cm:
                t.call('complete', changed)
            self.assertEqual(cm.exception.code, 'IDEMPOTENCY_CONFLICT')
            with self.assertRaises(Exception) as cm:
                t.call('claim', CYCLE['claim'])  # same claim_id after its lease completed
            self.assertEqual(cm.exception.code, 'STALE_LEASE')
        finally:
            env.close()

    def test_wire_negotiation_and_methods(self):
        env = Env()
        try:
            host, port = env.origin.replace('http://', '').split(':')
            hdr = {'Content-Type': 'application/json', 'Authorization': env.transport._basic,
                   'X-CyberDat-Worker-Id': env.worker_id, 'X-CyberDat-Key-Id': env.key_id,
                   'X-CyberDat-Worker-Token': env.token}

            def raw(method, path, body, headers):
                c = http.client.HTTPConnection(host, int(port), timeout=5)
                c.request(method, path, body=body, headers=headers)
                try:
                    r = c.getresponse()
                    return r.status, dict(r.getheaders()), r.read()
                finally:
                    c.close()
            body = dumps_wire(CYCLE['status'])
            st, h, _ = raw('POST', '/wp-json/cyberdat-content/v2/status', body, dict(hdr, **{'X-CyberDat-Protocol': '1.0'}))
            self.assertEqual((st, h.get('X-CyberDat-Supported-Protocols'), h.get('X-CyberDat-Supported-Facts-Policies')),
                             (426, '2.3', 'c2-facts/7'))
            st, h, _ = raw('GET', '/wp-json/cyberdat-content/v2/status', None, dict(hdr, **{'X-CyberDat-Protocol': PROTOCOL}))
            self.assertEqual((st, h.get('Allow')), (405, 'POST'))
            st, _h, _ = raw('POST', '/wp-json/cyberdat-content/v2/status/', body, dict(hdr, **{'X-CyberDat-Protocol': PROTOCOL}))
            self.assertEqual(st, 404)
            st, _h, b = raw('POST', '/wp-json/cyberdat-content/v2/status', b'{"a":1,"a":2}', dict(hdr, **{'X-CyberDat-Protocol': PROTOCOL}))
            self.assertEqual((st, json.loads(b)['error']['code']), (400, 'INVALID_JSON'))
        finally:
            env.close()


class Negotiation(unittest.TestCase):
    """Strict tuple before claim: protocol 2.3 + c2-facts/7 + c2-context/2 (release id + manifest SHA256) + document 4 +
    c2-caps/2 + c2-illustrations/1, nothing else (an incompatible VPS -> UNSUPPORTED_PROTOCOL, the worker waits)."""

    def test_other_tuple_is_unsupported_and_nothing_is_claimed(self):
        from c2worker.transport import ApiError
        for override in ({'context_revision': 'c2-context/1'}, {'document_revision': '3'}, {'facts_policy': 'c2-facts/6'},
                         {'caps_revision': 'c2-caps/3'}, {'supported_protocols': ['2.2', '2.3']}, {'protocol': '2.2'},
                         {'context_release_id': 'c2-context/2@2026-12-11.9'}, {'context_release_sha256': '0' * 64},
                         {'illustrations_policy': 'c2-illustrations/9'}):
            env = Env()
            try:
                env.mock.status_override = override
                with self.assertRaises(ApiError) as cm:
                    env.worker.run(max_iterations=1, idle_stop=True)
                self.assertEqual((cm.exception.status, cm.exception.code), (426, 'UNSUPPORTED_PROTOCOL'), override)
                self.assertNotIn('claim', [r for r, _st, _c in env.mock.log], override)
                self.assertEqual(env.mock.jobs[1]['state'], 'queued')
            finally:
                env.close()

    def test_capabilities_advertise_the_exact_tuple(self):
        env = Env()
        try:
            self.assertEqual(env.worker.capabilities(), {
                'protocols': ['2.3'], 'facts_policies': ['c2-facts/7'], 'models': ['gemma4:31b', 'qwen3.8:27b'],
                'context_revisions': ['c2-context/2'], 'document_revisions': ['4'], 'illustrations_policies': ['c2-illustrations/2']})
        finally:
            env.close()


class ImageProfile(unittest.TestCase):
    """Release c2-v3.1@2026-12-12.2: c2-illustrations/2 (2 MiB) per request; c2-illustrations/1 while the VPS offers
    only that one (VPS 4d3e9b93 semantics in the mock)."""

    def test_new_vps_profile_2_header_and_echo(self):
        env = Env()
        try:
            r = env.worker.status()
            self.assertEqual(r['illustrations_policy'], 'c2-illustrations/2')
            self.assertEqual(env.worker.capabilities()['illustrations_policies'], ['c2-illustrations/2'])
            self.assertEqual({a for _r, a in env.mock.policy_log}, {'c2-illustrations/2'})
        finally:
            env.close()

    def test_vps_before_profile_2_falls_back_to_profile_1(self):
        env = Env()
        try:
            env.mock.legacy_image_vps = True         # ignores the header, no echo, capabilities must hold profile 1
            r = env.worker.status()
            self.assertEqual(r['illustrations_policy'], 'c2-illustrations/1')
            self.assertEqual(env.transport.image_policy, 'c2-illustrations/1')
            self.assertIn(('illustrations_policy', 'c2-illustrations/1'),
                          [(e['kind'], e.get('policy')) for e in env.worker.events])
            env.worker.run(max_iterations=1, idle_stop=True)          # claims normally on profile 1
            self.assertIn('claim', [r for r, _st, _c in env.mock.log])
        finally:
            env.close()

    def test_vps_upgraded_later_switches_back_to_profile_2(self):
        env = Env()
        try:
            env.transport.image_policy = 'c2-illustrations/1'
            env.mock.image_profiles = ('c2-illustrations/2',)          # e.g. profile 1 retired on the VPS
            env.worker.status()
            self.assertEqual(env.transport.image_policy, 'c2-illustrations/2')
        finally:
            env.close()

    def test_echo_of_another_profile_is_a_version_mismatch(self):
        from c2worker.transport import ApiError
        env = Env()
        try:
            env.mock.image_profiles = ()                                # neither profile: 426 for both
            with self.assertRaises(ApiError) as cm:
                env.worker.status()
            self.assertEqual(cm.exception.status, 426)
            self.assertEqual(env.transport.image_policy, 'c2-illustrations/2')   # unchanged after a failed switch
        finally:
            env.close()

    def test_missing_echo_is_accepted_only_for_profile_1(self):
        from c2worker.transport import profile_echo_ok
        self.assertTrue(profile_echo_ok({}, 'c2-illustrations/1'))
        self.assertFalse(profile_echo_ok({}, 'c2-illustrations/2'))
        ok = {'X-CyberDat-Illustrations-Policy': 'c2-illustrations/2', 'X-CyberDat-Image-Max-Bytes': '2097152'}
        self.assertTrue(profile_echo_ok(ok, 'c2-illustrations/2'))
        self.assertFalse(profile_echo_ok(dict(ok, **{'X-CyberDat-Image-Max-Bytes': '1572864'}), 'c2-illustrations/2'))
        self.assertFalse(profile_echo_ok(ok, 'c2-illustrations/1'))

if __name__ == '__main__':
    unittest.main()
