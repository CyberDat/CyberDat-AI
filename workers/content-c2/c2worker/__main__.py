"""CLI: python -m c2worker {digests|check|run} [--config PATH]

The configuration file holds no secrets: only origin, worker id, key id (not secret) and the Windows Credential
Manager target names. Output never contains credential values, prompts or model responses.
"""
import argparse
import json
import logging
import re
import subprocess
import sys
from pathlib import Path

from . import WORKER_VERSION, facts
from .ollama import Ollama
from .schemas import Schemas
from .storage import Store, StorageError
from .transport import AuthFailure, Transport, TransportError, check_origin
from .vault import VaultError, WindowsVault
from .worker import MODELS, Stop, Worker

CONFIG_KEYS = {'profile', 'origin', 'worker_id', 'key_id', 'vault', 'data_dir'}


def load_config(path):
    c = json.loads(Path(path).read_text(encoding='utf-8'))
    if set(c) - CONFIG_KEYS or not {'profile', 'origin', 'worker_id', 'key_id', 'vault'} <= set(c):
        raise SystemExit('BLOCKED: config keys must be exactly %s' % sorted(CONFIG_KEYS))
    if set(c['vault']) != {'worker_token', 'basic'} or not all(re.fullmatch(r'[A-Za-z0-9_./:-]{1,120}', v) for v in c['vault'].values()):
        raise SystemExit('BLOCKED: vault must name the targets worker_token and basic (names only, no values)')
    if c['profile'] != 'staging':
        raise SystemExit('BLOCKED: only the staging profile reads the Windows vault')
    check_origin(c['profile'], c['origin'])
    return c


def ollama_loopback_only():
    """Every TCP listening socket on port 11434 (IPv4 and IPv6) must be bound to 127.0.0.1."""
    out = subprocess.run(['netstat', '-ano'], capture_output=True).stdout.decode('ascii', errors='replace')
    listen = []
    for line in out.splitlines():
        parts = line.split()
        # listening sockets have a zero foreign endpoint; the state column is localized, so it is not used
        if len(parts) >= 4 and parts[0].upper() == 'TCP' and parts[1].endswith(':11434') and parts[2] in ('0.0.0.0:0', '[::]:0'):
            listen.append(parts[1])
    return bool(listen) and all(a == '127.0.0.1:11434' for a in listen), listen


def cmd_digests(_a):
    d = Ollama().digests()
    for m in MODELS:
        print('%s %s' % (m, d.get(m, 'NOT INSTALLED')))


def cmd_check(a):
    ok = True
    print('python unicode 15.1.0: OK (enforced at import)')
    Schemas()
    print('contract schemas pinned to commit: OK')
    lo, listen = ollama_loopback_only()
    print('ollama listens only on 127.0.0.1: %s %s' % ('OK' if lo else 'FAIL', listen))
    ok &= lo
    d = Ollama().digests()
    for m in MODELS:
        print('model %s: %s' % (m, 'installed' if m in d else 'MISSING'))
        ok &= m in d
    if a.config:
        c = load_config(a.config)
        v = WindowsVault()
        for k, target in c['vault'].items():
            try:
                v.read(target)
                print('vault %s (%s): present' % (k, target))
            except VaultError as e:
                print('vault %s (%s): %s' % (k, target, e.code))
                ok = False
        try:
            Store(c.get('data_dir'))
            print('private storage (owner-only ACL, DPAPI): OK')
        except StorageError as e:
            print('private storage: %s' % e.code)
            ok = False
    print('PASS' if ok else 'BLOCKED')
    return 0 if ok else 1


def cmd_run(a):
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    c = load_config(a.config)
    lo, _ = ollama_loopback_only()
    if not lo:
        print('BLOCKED: Ollama is reachable beyond 127.0.0.1')
        return 1
    v = WindowsVault()
    try:
        _u, token = v.read(c['vault']['worker_token'])
        basic_user, basic_secret = v.read(c['vault']['basic'])
    except VaultError as e:
        print('BLOCKED: vault ' + e.code)
        return 1
    schemas = Schemas()
    caps = facts.load_caps(schemas.dir)
    scanner = facts.Scanner(caps)
    t = Transport(c['profile'], c['origin'], c['worker_id'], c['key_id'], token, basic_user, basic_secret, schemas)
    w = Worker(t, Store(c.get('data_dir')), schemas, scanner, caps, Ollama())
    try:
        w.run(max_iterations=1 if a.once else None)
    except Stop as e:
        print('STOPPED: ' + e.reason)
    except AuthFailure as e:
        print('STOPPED: credential problem %s; pending result kept; operator action required' % e.code)
        return 2
    except (TransportError, StorageError) as e:
        print('STOPPED: ' + e.code)
        return 2
    finally:
        for m in MODELS:
            try:
                Ollama().unload(m)
            except Exception:
                pass
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog='c2worker', description='CyberDat Content Agent C2 worker ' + WORKER_VERSION)
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('digests')
    pc = sub.add_parser('check')
    pc.add_argument('--config')
    pr = sub.add_parser('run')
    pr.add_argument('--config', required=True)
    pr.add_argument('--once', action='store_true')
    a = p.parse_args(argv)
    return {'digests': cmd_digests, 'check': cmd_check, 'run': cmd_run}[a.cmd](a) or 0


if __name__ == '__main__':
    sys.exit(main())
