"""Keep the owner's n8n scenario equal to n8n/content-c2.workflow.json (run by `python -m c2worker install`).

Compares the workflow in the local n8n container (docker exec, n8n CLI; n8n only on 127.0.0.1) with the repository file
on what matters (node names, types, versions, parameters, credential types, connections, settings). When they differ:
  1. the current workflow is exported to a backup file (never printed: it holds credential references);
  2. the repository file is imported under the SAME workflow id, its credential references rewritten to the
     credential the current workflow already uses (same type; ids / names only, no secret is read or written);
  3. the workflow is published (schedule on), n8n is restarted so the trigger is registered, and the result is
     exported again and compared.
The restart waits until the worker has no job between claim and the end of its steps (local step record), so a running
job is never cut off. Nothing is printed from the workflow except counts and hashes.
"""
import copy
import hashlib
import json
import subprocess
import tempfile
import time
from pathlib import Path

WORKFLOW_ID = 'xmtsopCt4DSHNnYQ'
CONTAINER = 'n8n'
REPO_FILE = Path(__file__).resolve().parent.parent / 'n8n' / 'content-c2.workflow.json'


class SyncError(Exception):
    pass


def run(cmd, timeout=120):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise SyncError('%s: exit %d %s' % (' '.join(cmd[:4]), p.returncode,
                                             p.stderr.decode('utf-8', 'replace').strip().splitlines()[-1:] or ''))
    return p.stdout.decode('utf-8', 'replace')


class Docker:
    """The n8n CLI inside the container; all paths inside the container are /tmp."""

    def __init__(self, container=CONTAINER, runner=run):
        self.c, self.run = container, runner

    def export(self, wf_id):
        self.run(['docker', 'exec', self.c, 'n8n', 'export:workflow', '--id=' + wf_id, '--output=/tmp/c2-sync-export.json'])
        with tempfile.TemporaryDirectory() as d:
            self.run(['docker', 'cp', self.c + ':/tmp/c2-sync-export.json', str(Path(d, 'x.json'))])
            got = json.loads(Path(d, 'x.json').read_text(encoding='utf-8'))
        return got[0] if isinstance(got, list) else got

    def import_(self, doc):
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'x.json').write_text(json.dumps(doc, ensure_ascii=False), encoding='utf-8')
            self.run(['docker', 'cp', str(Path(d, 'x.json')), self.c + ':/tmp/c2-sync-import.json'])
        self.run(['docker', 'exec', self.c, 'n8n', 'import:workflow', '--input=/tmp/c2-sync-import.json'])

    def publish(self, wf_id):
        self.run(['docker', 'exec', self.c, 'n8n', 'publish:workflow', '--id=' + wf_id])

    def unpublish(self, wf_id):
        self.run(['docker', 'exec', self.c, 'n8n', 'unpublish:workflow', '--id=' + wf_id])

    def restart(self):
        self.run(['docker', 'restart', self.c], timeout=180)

    def execute(self, wf_id):
        return self.run(['docker', 'exec', self.c, 'n8n', 'execute', '--id=' + wf_id], timeout=3600)


def essence(wf):
    """What the scenario does, without ids, positions, credential ids/names or metadata."""
    nodes = []
    for n in sorted(wf.get('nodes') or [], key=lambda n: n['name']):
        if n.get('type', '').endswith('stickyNote'):
            continue
        nodes.append({'name': n['name'], 'type': n['type'], 'typeVersion': n.get('typeVersion'),
                      'parameters': n.get('parameters') or {}, 'disabled': bool(n.get('disabled')),
                      'credentials': sorted((n.get('credentials') or {}).keys())})
    return {'nodes': nodes, 'connections': wf.get('connections') or {}}


def digest(wf):
    return hashlib.sha256(json.dumps(essence(wf), sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


def remap_credentials(repo, current):
    """The repository file with every credential reference replaced by the one of the same type in the current
    workflow. Exactly one credential per type must exist there; otherwise the import is refused."""
    have = {}
    for n in current.get('nodes') or []:
        for t, ref in (n.get('credentials') or {}).items():
            have.setdefault(t, set()).add((ref.get('id'), ref.get('name')))
    doc = copy.deepcopy(repo)
    for n in doc['nodes']:
        for t in list((n.get('credentials') or {}).keys()):
            refs = have.get(t, set())
            if len(refs) != 1:
                raise SyncError('credential of type %s: %d in the current workflow, need exactly one' % (t, len(refs)))
            cid, name = next(iter(refs))
            n['credentials'][t] = {'id': cid, 'name': name}
    return doc


def worker_busy(store):
    """True while the worker has a job between claim and the end of its steps (the local step record)."""
    rec = store.step() if store is not None else None
    if not rec:
        return False
    if rec.get('state') in ('claimed', 'generating', 'generated', 'checked', 'submitting'):
        return True
    return rec.get('state') == 'done' and not rec.get('notified')      # illustrate / notify still to come


def sync(backup_dir, docker=None, repo_file=REPO_FILE, wf_id=WORKFLOW_ID, store=None, wait_s=1800, sleep=time.sleep,
         clock=time.time, log=print):
    """Returns a summary dict: action 'in_sync' | 'imported', digests, backup path."""
    docker = docker or Docker()
    repo = json.loads(Path(repo_file).read_text(encoding='utf-8'))
    current = docker.export(wf_id)
    out = {'workflow_id': wf_id, 'repo_digest': digest(repo), 'n8n_digest_before': digest(current),
           'active_before': bool(current.get('active'))}
    if out['repo_digest'] == out['n8n_digest_before']:
        if not current.get('active'):
            docker.publish(wf_id)
            _restart_when_idle(docker, store, wait_s, sleep, clock, log)
            out['published'] = True
        out['action'] = 'in_sync'
        return out
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime('%Y%m%d-%H%M%S', time.localtime(clock()))
    bak = backup_dir / ('%s-%s.json' % (wf_id, stamp))
    bak.write_text(json.dumps(current, ensure_ascii=False, indent=1), encoding='utf-8')
    doc = remap_credentials(repo, current)
    doc['id'] = wf_id
    doc['name'] = current.get('name') or repo.get('name')
    doc['active'] = False                                   # published below, after the import
    docker.import_(doc)
    docker.publish(wf_id)
    _restart_when_idle(docker, store, wait_s, sleep, clock, log)
    after = docker.export(wf_id)
    out.update(action='imported', backup=str(bak), n8n_digest_after=digest(after), active_after=bool(after.get('active')))
    if out['n8n_digest_after'] != out['repo_digest']:
        raise SyncError('after the import the n8n workflow still differs from the repository file')
    return out


def n8n_healthy():
    """http://127.0.0.1:5678/healthz answers 200 (no proxy, no credentials)."""
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open('http://127.0.0.1:5678/healthz', timeout=5) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001
        return False


def set_schedule(on, docker=None, store=None, wf_id=WORKFLOW_ID, wait_s=1800, healthy_s=180, sleep=time.sleep,
                 clock=time.time, log=print, healthy=n8n_healthy):
    """Turn the C2 schedule on/off so that the RUNNING n8n applies it.

    n8n 2.50.7 registers and drops schedule triggers only when it starts: `publish:workflow` / `unpublish:workflow`
    from the CLI change the database, not the running instance (pilot 4, 13.12: published at 08:36, no call for 20 min,
    first call only after a restart). So: CLI (database) -> restart the container when the worker has no job in
    progress -> wait for /healthz -> export must show the requested state. No API key or other n8n secret is used.
    Returns {'active', 'restarted_at'}; SyncError when n8n does not come back or shows the other state. Whether n8n
    really calls the worker (or really stopped) is confirmed by the watchdog from the worker's own step records."""
    docker = docker or Docker()
    (docker.publish if on else docker.unpublish)(wf_id)
    _restart_when_idle(docker, store, wait_s, sleep, clock, log)
    restarted_at = clock()
    while not healthy():
        if clock() - restarted_at > healthy_s:
            raise SyncError('n8n did not answer /healthz within %d s after the restart' % healthy_s)
        sleep(2)
    active = bool(docker.export(wf_id).get('active'))
    if active != bool(on):
        raise SyncError('after the restart n8n shows the workflow %s' % ('inactive' if on else 'still active'))
    return {'active': active, 'restarted_at': int(restarted_at)}


def _restart_when_idle(docker, store, wait_s, sleep, clock, log):
    t0 = clock()
    while worker_busy(store):
        if clock() - t0 > wait_s:
            raise SyncError('worker busy with a job for %d s: n8n not restarted, run the command again later' % wait_s)
        log('worker has a job in progress: n8n restart waits')
        sleep(30)
    docker.restart()
