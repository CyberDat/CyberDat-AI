"""CLI: python -m c2worker {digests|check|run|serve|step-secret} [--config PATH]

The configuration file holds no secrets: only origin, worker id, key id (not secret) and the Windows Credential
Manager target names. Output never contains credential values, prompts or model responses.
  run          automatic mode: status/claim loop until stopped
  serve        step mode for n8n: local HTTP interface on 127.0.0.1:<step_port> (stepapi.py), same worker logic
  step-secret  create the local step-API secret in the Windows vault and copy it to the clipboard (never printed)
"""
import secrets as pysecrets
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
from .stepapi import StepRunner, StepServer
from .vault import Secret, VaultError, WindowsVault
from .worker import MODELS, Stop, Worker

CONFIG_KEYS = {'profile', 'origin', 'worker_id', 'key_id', 'vault', 'data_dir', 'step_port'}
VAULT_KEYS = {'worker_token', 'basic'}


def load_config(path):
    c = json.loads(Path(path).read_text(encoding='utf-8'))
    if set(c) - CONFIG_KEYS or not {'profile', 'origin', 'worker_id', 'key_id', 'vault'} <= set(c):
        raise SystemExit('BLOCKED: config keys must be exactly %s' % sorted(CONFIG_KEYS))
    if not VAULT_KEYS <= set(c['vault']) <= VAULT_KEYS | {'step_api'} or not all(re.fullmatch(r'[A-Za-z0-9_./:-]{1,120}', v) for v in c['vault'].values()):
        raise SystemExit('BLOCKED: vault must name the targets worker_token, basic (and step_api for serve); names only')
    if not isinstance(c.get('step_port', 8765), int) or not 1024 <= c.get('step_port', 8765) <= 65535:
        raise SystemExit('BLOCKED: step_port must be an integer 1024-65535')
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
                if k == 'step_api':   # only serve needs it; created by step-secret
                    print('vault %s (%s): %s (create with step-secret before serve)' % (k, target, e.code))
                    continue
                print('vault %s (%s): %s' % (k, target, e.code))
                ok = False
        try:
            Store(c.get('data_dir'))
            print('private storage (owner-only ACL, DPAPI): OK')
        except StorageError as e:
            print('private storage: %s' % e.code)
            ok = False
        if a.status and ok:
            ok &= check_server(c)
    elif a.status:
        print('--status needs --config')
        ok = False
    print('PASS' if ok else 'BLOCKED')
    return 0 if ok else 1


def tls_info(origin):
    """One TLS handshake with the same rules as the transport (CA + hostname, TLS >= 1.2); no HTTP request."""
    import socket
    import ssl
    from urllib.parse import urlsplit
    host = urlsplit(origin).hostname
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, 443), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            cert = s.getpeercert()
            subj = dict(x[0] for x in cert.get('subject', ()))
            issuer = dict(x[0] for x in cert.get('issuer', ()))
            return '%s %s, certificate CN=%s, issuer %s, valid until %s' % (
                s.version(), s.cipher()[0], subj.get('commonName'), issuer.get('organizationName') or issuer.get('commonName'),
                cert.get('notAfter'))


def check_server(c):
    """One /status call (no claim): proves TLS, the Basic account and the worker token. Never prints a secret."""
    from .transport import ApiError
    try:
        print('tls: ' + tls_info(c['origin']))
    except Exception as e:
        print('tls: FAIL %s' % type(e).__name__)
        return False
    try:
        w, why = build_worker(c)
    except TransportError as e:   # e.g. TOKEN_FORMAT: vault "worker_token" is not 64 hex characters
        print('status: BLOCKED %s' % e.code)
        return False
    if w is None:
        print('status: BLOCKED ' + why)
        return False
    try:
        r = w.status(None)
    except AuthFailure as e:
        hint = {401: 'the Basic account (vault "basic") was refused at the edge',
                403: 'the worker token / key (vault "worker_token", key_id, worker_id) was refused'}.get(e.status, 'credential refused')
        print('status: FAIL HTTP %s %s -> %s' % (e.status, e.code, hint))
        return False
    except Stop as e:
        print('status: STOP %s' % e.reason)
        return False
    except (ApiError, TransportError) as e:
        print('status: FAIL %s' % getattr(e, 'code', type(e).__name__))
        return False
    print('status: HTTP 200, protocol %s, facts_policy %s, mode %s, poll_after %ss, stop_after_current %s' % (
        r['protocol'], r['facts_policy'], r['control']['mode'], r['control']['poll_after_seconds'],
        r['control']['stop_after_current']))
    print('status: server_time %s (clock skew %.1f s), key_expires_at %s, current_lease %s, supported %s' % (
        r['server_time'], w.skew, r['key_expires_at'], r['current_lease'], r['supported_protocols']))
    return True


def build_worker(c):
    """The one place that assembles the worker (used by run and serve). Returns (worker, None) or (None, reason)."""
    lo, _ = ollama_loopback_only()
    if not lo:
        return None, 'Ollama is reachable beyond 127.0.0.1'
    v = WindowsVault()
    try:
        _u, token = v.read(c['vault']['worker_token'])
        basic_user, basic_secret = v.read(c['vault']['basic'])
    except VaultError as e:
        return None, 'vault ' + e.code
    schemas = Schemas()
    caps = facts.load_caps(schemas.dir)
    scanner = facts.Scanner(caps)
    t = Transport(c['profile'], c['origin'], c['worker_id'], c['key_id'], token, basic_user, basic_secret, schemas)
    return Worker(t, Store(c.get('data_dir')), schemas, scanner, caps, Ollama()), None


def unload_models():
    for m in MODELS:
        try:
            Ollama().unload(m)
        except Exception:
            pass


def cmd_run(a):
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    c = load_config(a.config)
    w, why = build_worker(c)
    if w is None:
        print('BLOCKED: ' + why)
        return 1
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
        unload_models()
    return 0


def cmd_serve(a):
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(message)s')
    c = load_config(a.config)
    if 'step_api' not in c['vault']:
        print('BLOCKED: config vault.step_api (target name of the local step secret) is required for serve')
        return 1
    try:
        _u, step_secret = WindowsVault().read(c['vault']['step_api'])
    except VaultError as e:
        print('BLOCKED: vault step_api ' + e.code + ' (create it with: python -m c2worker step-secret --config ...)')
        return 1
    w, why = build_worker(c)
    if w is None:
        print('BLOCKED: ' + why)
        return 1
    runner = StepRunner(w)
    try:
        runner.startup()
    except Stop as e:
        print('STOPPED: ' + e.reason)
        return 2
    except AuthFailure as e:
        print('STOPPED: credential problem %s; pending result kept; operator action required' % e.code)
        return 2
    except (TransportError, StorageError) as e:
        print('STOPPED: ' + e.code)
        return 2
    server = StepServer(runner, step_secret, c.get('step_port', 8765))
    print('step mode on http://127.0.0.1:%d (n8n: http://host.docker.internal:%d); Ctrl+C stops' % (server.port, server.port))
    try:
        server.serve()
    except KeyboardInterrupt:
        pass
    finally:
        unload_models()
    return 0


def cmd_step_secret(a):
    c = load_config(a.config)
    target = c['vault'].get('step_api')
    if not target:
        print('BLOCKED: config vault.step_api is missing')
        return 1
    v = WindowsVault()
    try:
        v.read(target)
        if not a.rotate:
            print('vault %s already exists; use --rotate to replace it (then update the n8n credential)' % target)
            return 1
    except VaultError:
        pass
    secret = Secret(pysecrets.token_urlsafe(36))
    v.write(target, 'n8n', secret)
    subprocess.run(['clip'], input=('Bearer ' + secret.reveal()).encode('utf-16-le'), check=True)
    print('vault %s written; the header value "Bearer <secret>" is on the clipboard (paste it into the n8n credential, '
          'then copy something else to clear the clipboard)' % target)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog='c2worker', description='CyberDat Content Agent C2 worker ' + WORKER_VERSION)
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('digests')
    pc = sub.add_parser('check')
    pc.add_argument('--config')
    pc.add_argument('--status', action='store_true', help='also one TLS handshake and one /status call (no claim)')
    pr = sub.add_parser('run')
    pr.add_argument('--config', required=True)
    pr.add_argument('--once', action='store_true')
    ps = sub.add_parser('serve')
    ps.add_argument('--config', required=True)
    pk = sub.add_parser('step-secret')
    pk.add_argument('--config', required=True)
    pk.add_argument('--rotate', action='store_true')
    a = p.parse_args(argv)
    return {'digests': cmd_digests, 'check': cmd_check, 'run': cmd_run, 'serve': cmd_serve,
            'step-secret': cmd_step_secret}[a.cmd](a) or 0


if __name__ == '__main__':
    sys.exit(main())
