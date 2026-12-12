"""n8n scenario sync (install): compare, back up, import with the existing credential, publish, restart when idle."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from c2worker import n8nsync

REPO = json.loads(n8nsync.REPO_FILE.read_text(encoding='utf-8'))


def creds_of(wf):
    return {(t, r.get('id'), r.get('name')) for n in wf['nodes'] for t, r in (n.get('credentials') or {}).items()}


def owner_copy(wf, active=True):
    """The repository file as the owner's n8n holds it: own credential id/name, ids, positions, metadata."""
    doc = copy.deepcopy(wf)
    for i, n in enumerate(doc['nodes']):
        n['id'] = 'node-%d' % i
        n['position'] = [i * 10, 7]
        for t in n.get('credentials') or {}:
            n['credentials'][t] = {'id': 'OWNER-CRED-ID', 'name': 'owner credential'}
    doc.update(id=n8nsync.WORKFLOW_ID, name='Content C2 (owner name)', active=active, versionId='v-old')
    return doc


class FakeDocker:
    def __init__(self, wf):
        self.wf, self.calls, self.imported = copy.deepcopy(wf), [], None

    def export(self, wf_id):
        self.calls.append(('export', wf_id))
        return copy.deepcopy(self.wf)

    def import_(self, doc):
        self.calls.append(('import',))
        self.imported = copy.deepcopy(doc)
        self.wf = copy.deepcopy(doc)

    def publish(self, wf_id):
        self.calls.append(('publish', wf_id))
        self.wf['active'] = True

    def restart(self):
        self.calls.append(('restart',))


class FakeStore:
    def __init__(self, records):
        self.records = list(records)

    def step(self):
        return self.records.pop(0) if len(self.records) > 1 else self.records[0]


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def old_scenario():
    """An older scenario: no illustrate step (as before the v3.1 import)."""
    doc = owner_copy(REPO, active=False)
    doc['nodes'] = [n for n in doc['nodes'] if not n['name'].startswith('5c.')]
    doc['connections'] = {k: v for k, v in doc['connections'].items() if not k.startswith('5c.')}
    return doc


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()
        self.logs = []

    def sync(self, docker, store=None, **kw):
        return n8nsync.sync(Path(self.tmp.name, 'bak'), docker=docker, store=store, sleep=self.clock.sleep,
                            clock=self.clock, log=self.logs.append, **kw)

    def test_repo_file_has_illustrate_step_and_schedule(self):
        names = {n['name'] for n in REPO['nodes']}
        types = {n['type'] for n in REPO['nodes']}
        self.assertTrue(any(n.startswith('5c.') for n in names), names)
        self.assertIn('n8n-nodes-base.scheduleTrigger', types)

    def test_in_sync_active_does_nothing(self):
        d = FakeDocker(owner_copy(REPO, active=True))
        r = self.sync(d)
        self.assertEqual(r['action'], 'in_sync')
        self.assertEqual([c[0] for c in d.calls], ['export'])
        self.assertFalse(Path(self.tmp.name, 'bak').exists())

    def test_in_sync_but_inactive_is_published_and_restarted(self):
        d = FakeDocker(owner_copy(REPO, active=False))
        r = self.sync(d)
        self.assertEqual(r['action'], 'in_sync')
        self.assertTrue(r['published'])
        self.assertEqual([c[0] for c in d.calls], ['export', 'publish', 'restart'])

    def test_ids_positions_and_credential_names_do_not_count_as_a_difference(self):
        self.assertEqual(n8nsync.digest(owner_copy(REPO)), n8nsync.digest(REPO))

    def test_parameter_change_counts(self):
        doc = owner_copy(REPO)
        doc['nodes'][0]['parameters'] = dict(doc['nodes'][0].get('parameters') or {}, extra='x')
        self.assertNotEqual(n8nsync.digest(doc), n8nsync.digest(REPO))

    def test_differs_backup_import_publish_restart_verify(self):
        old = old_scenario()
        d = FakeDocker(old)
        r = self.sync(d)
        self.assertEqual(r['action'], 'imported')
        self.assertEqual([c[0] for c in d.calls], ['export', 'import', 'publish', 'restart', 'export'])
        bak = Path(r['backup'])
        self.assertTrue(bak.name.startswith(n8nsync.WORKFLOW_ID + '-'))
        self.assertEqual(json.loads(bak.read_text(encoding='utf-8')), old)       # the old scenario, byte for byte content
        self.assertEqual(r['n8n_digest_after'], r['repo_digest'])
        self.assertTrue(r['active_after'])
        # imported under the same id and name, with the owner's credential (no repo placeholder), inactive until publish
        self.assertEqual(d.imported['id'], n8nsync.WORKFLOW_ID)
        self.assertEqual(d.imported['name'], old['name'])
        self.assertFalse(d.imported['active'])
        self.assertEqual({(t, i, n) for t, i, n in creds_of(d.imported)},
                         {(t, 'OWNER-CRED-ID', 'owner credential') for t, _i, _n in creds_of(REPO)})

    def test_two_credentials_of_one_type_refuse_the_import(self):
        old = old_scenario()
        withc = [n for n in old['nodes'] if n.get('credentials')]
        t = next(iter(withc[0]['credentials']))
        withc[-1]['credentials'][t] = {'id': 'OTHER', 'name': 'other'}
        d = FakeDocker(old)
        with self.assertRaises(n8nsync.SyncError):
            self.sync(d)
        self.assertNotIn(('import',), d.calls)
        self.assertEqual(len(list(Path(self.tmp.name, 'bak').iterdir())), 1)   # the backup was taken first

    def test_restart_waits_while_the_worker_has_a_job(self):
        busy = {'state': 'generating'}
        done_unnotified = {'state': 'done', 'notified': False}
        idle = {'state': 'done', 'notified': True}
        d = FakeDocker(old_scenario())
        r = self.sync(d, store=FakeStore([busy, busy, done_unnotified, idle]))
        self.assertEqual(r['action'], 'imported')
        self.assertEqual(self.clock.t - 1_800_000_000.0, 90)                # three 30 s waits, then the restart
        self.assertTrue(any('waits' in m for m in self.logs))

    def test_busy_too_long_gives_up_without_restart(self):
        d = FakeDocker(old_scenario())
        with self.assertRaises(n8nsync.SyncError):
            self.sync(d, store=FakeStore([{'state': 'claimed'}]), wait_s=120)
        self.assertNotIn(('restart',), d.calls)

    def test_digest_mismatch_after_import_is_an_error(self):
        class Lossy(FakeDocker):
            def import_(self, doc):
                super().import_(doc)
                self.wf['nodes'] = self.wf['nodes'][1:]
        with self.assertRaises(n8nsync.SyncError):
            self.sync(Lossy(old_scenario()))

    def test_docker_commands_stay_inside_the_container(self):
        seen = []

        def runner(cmd, timeout=120):
            seen.append(cmd)
            if cmd[:2] == ['docker', 'cp'] and cmd[2].startswith('n8n:'):
                Path(cmd[3]).write_text(json.dumps([owner_copy(REPO)]), encoding='utf-8')
            return ''
        d = n8nsync.Docker(runner=runner)
        d.export(n8nsync.WORKFLOW_ID)
        d.publish(n8nsync.WORKFLOW_ID)
        self.assertTrue(all(c[0] == 'docker' for c in seen))
        self.assertIn('--id=' + n8nsync.WORKFLOW_ID, seen[0])


if __name__ == '__main__':
    unittest.main()
