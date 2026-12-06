"""Test bench for the n8n scenario: mock VPS (with a control port) and the worker in step mode, as separate processes.

  python e2e/n8n_harness.py mock   --port 18080 --control 18081 --jobs fake|real
  python e2e/n8n_harness.py worker --mock http://127.0.0.1:18080 --data <dir outside repo> --model fake|factfail|slow|real
                                   --vault-target <test target> [--port 8765]
  python e2e/n8n_harness.py vault-put <target>      (secret on stdin; never printed)
  python e2e/n8n_harness.py vault-delete <target>

The synthetic mock credentials come from the environment (C2H_TOKEN, C2H_BASIC), generated per run by the caller.
The step secret is read by the worker from the Windows Credential Manager, like in production. Everything binds 127.0.0.1.
"""
import argparse
import http.server
import json
import logging
import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'e2e'))
sys.path.insert(0, str(ROOT / 'tests'))

WORKER_ID, KEY_ID, BASIC_USER = 'pc-n8n-test', '6f1c1f7e-1d7e-4c51-9a55-0c2a4a7c1e01', 'c2-worker-n8n-test'


def creds():
    from c2worker.vault import Secret
    return Secret(os.environ['C2H_TOKEN']), Secret(os.environ['C2H_BASIC'])


def cmd_mock(a):
    import helpers
    from c2mock.server import MockVPS
    token, basic = creds()
    mock = MockVPS(helpers.SCHEMAS, helpers.SCANNER, WORKER_ID, KEY_ID, token.reveal(), BASIC_USER, basic.reveal())
    if a.jobs == 'real':
        import cards
        from c2worker.ollama import Ollama
        pins = {m: d for m, d in Ollama().digests().items() if m in ('gemma4:31b', 'qwen3.8:27b')}
        built = [x for x in (cards.build_input(c, i + 1, helpers.SCANNER, pins) for i, c in enumerate(cards.CARDS)) if x]
        for inp in built[:a.count]:
            mock.add_job(inp)
    else:
        for jid in range(1, a.count + 1):
            mock.add_job(helpers.cycle_input(jid))
    mock.serve(a.port)

    class C(http.server.BaseHTTPRequestHandler):
        def _send(self, obj):
            data = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            with mock.lock:
                self._send({'control': mock.control, 'revoked': mock.revoked,
                            'jobs': {j: {'state': v['state'], 'attempts': v['attempts'], 'versions': len(v['versions']),
                                         'fails': v['fails'], 'disposition': v['disposition'],
                                         'lease': bool(v['lease'])} for j, v in mock.jobs.items()},
                            'log': [list(x) for x in mock.log if x[0] != 'error']})

        def do_POST(self):
            cmd = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            with mock.lock:
                act = cmd['action']
                if act in ('paused', 'running', 'draining'):
                    mock.control['mode'] = act
                elif act == 'revoke':
                    mock.revoked = cmd.get('value', True)
                elif act == 'inject':
                    mock.inject.append((cmd['route'], cmd['status']))
                elif act == 'drop_ack':
                    mock.drop_ack[cmd['route']] = cmd['n']
                elif act == 'expire_lease':       # the 180 s server lease has run out; recovery makes the job claimable
                    for j in mock.jobs.values():
                        if j['lease']:
                            j['lease']['expires'] = mock.now() - 1
                    mock._recover()
                    for j in mock.jobs.values():
                        if j['state'] == 'queued' and j['disposition'] is None:
                            j['next_attempt_at'] = 0
                elif act == 'clear_queue':
                    for j in mock.jobs.values():
                        if j['state'] == 'queued':
                            j['state'] = 'held_by_test'
                elif act == 'release_queue':
                    for j in mock.jobs.values():
                        if j['state'] == 'held_by_test':
                            j['state'] = 'queued'
            self._send({'ok': True})

        def log_message(self, *x):
            pass

    print('READY mock', flush=True)
    http.server.ThreadingHTTPServer(('127.0.0.1', a.control), C).serve_forever()


def cmd_worker(a):
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(message)s', stream=sys.stdout)
    import helpers
    from c2worker.ollama import Ollama
    from c2worker.stepapi import StepRunner, StepServer
    from c2worker.storage import Store
    from c2worker.transport import Transport
    from c2worker.vault import WindowsVault
    from c2worker.worker import Worker
    _u, step_secret = WindowsVault().read(a.vault_target)
    token, basic = creds()
    if a.model == 'real':
        ollama = Ollama(keep_alive='10m')
    elif a.model == 'factfail':   # the verified text names a version and a count that are not in the evidence
        ollama = helpers.FakeOllama(delay=1.0, verify_text={'title': 'Quillstack 9.9.9 fixes 77 flaws'})
    elif a.model == 'slow':
        ollama = helpers.FakeOllama(delay=40.0)
    else:
        ollama = helpers.FakeOllama(delay=1.0)
    t = Transport('local-mock', a.mock, WORKER_ID, KEY_ID, token, BASIC_USER, basic, helpers.SCHEMAS)
    w = Worker(t, Store(a.data), helpers.SCHEMAS, helpers.SCANNER, helpers.CAPS, ollama, heartbeat_interval=45)
    runner = StepRunner(w)
    runner.startup()
    server = StepServer(runner, step_secret, a.port)
    print('READY worker', flush=True)
    try:
        server.serve()
    finally:
        if a.model == 'real':
            for m in ('gemma4:31b', 'qwen3.8:27b'):
                try:
                    ollama.unload(m)
                except Exception:
                    pass


def cmd_vault_put(a):
    from c2worker.vault import Secret, WindowsVault
    value = sys.stdin.readline().strip()
    if len(value) < 32:
        raise SystemExit('secret too short')
    WindowsVault().write(a.target, 'n8n-test', Secret(value))
    print('stored', a.target)


def cmd_vault_delete(a):
    from c2worker.vault import WindowsVault
    WindowsVault().delete(a.target)
    print('deleted', a.target)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('mock')
    m.add_argument('--port', type=int, default=18080)
    m.add_argument('--control', type=int, default=18081)
    m.add_argument('--jobs', choices=['fake', 'real'], default='fake')
    m.add_argument('--count', type=int, default=1)
    w = sub.add_parser('worker')
    w.add_argument('--mock', required=True)
    w.add_argument('--data', required=True)
    w.add_argument('--model', choices=['fake', 'factfail', 'slow', 'real'], default='fake')
    w.add_argument('--vault-target', required=True)
    w.add_argument('--port', type=int, default=8765)
    for name in ('vault-put', 'vault-delete'):
        s = sub.add_parser(name)
        s.add_argument('target')
    a = p.parse_args()
    {'mock': cmd_mock, 'worker': cmd_worker, 'vault-put': cmd_vault_put, 'vault-delete': cmd_vault_delete}[a.cmd](a)


if __name__ == '__main__':
    main()
