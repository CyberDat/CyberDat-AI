"""Do not compete with the C2 worker for the GPU: no runs in the wake windows, none while the worker holds a job,
and a /status check through serve (the same call the wake session makes). Uses the C2 worker code read-only."""
import json
import os
import sys
import time
from pathlib import Path

WINDOWS = (('06:30', '07:30'), ('12:30', '13:30'), ('18:30', '19:30'))
MARGIN_MIN = 10          # also keep clear of the minutes before a window


def _mins(hm):
    h, m = hm.split(':')
    return int(h) * 60 + int(m)


def in_window(now=None, margin=MARGIN_MIN, needed_min=0):
    t = time.localtime(now or time.time())
    cur = t.tm_hour * 60 + t.tm_min
    for a, b in WINDOWS:
        if _mins(a) - margin - needed_min <= cur < _mins(b):
            return '%s-%s' % (a, b)
    return None


def c2(worker_dir):
    if worker_dir not in sys.path:
        sys.path.insert(0, worker_dir)


def check(worker_dir, needed_min=15, status=True):
    """(ok, reason). needed_min: how long the next run may take (it must end before a window starts)."""
    w = in_window(needed_min=needed_min)
    if w:
        return False, 'wake window %s (or starts within %d min)' % (w, needed_min + MARGIN_MIN)
    c2(worker_dir)
    from c2worker.__main__ import load_config, comfy_paths
    from c2worker.storage import Store
    from c2worker import n8nsync, wake
    from c2worker.vault import WindowsVault, VaultError
    cfg = load_config(os.path.expandvars(r'%LOCALAPPDATA%\CyberDat\content-c2\config.json'))
    store = Store(cfg.get('data_dir'))
    if n8nsync.worker_busy(store):
        return False, 'C2 worker holds a job (lease active)'
    if not status:
        return True, 'ok'
    try:
        _u, secret = WindowsVault().read(cfg['vault']['step_api'])
    except (VaultError, KeyError):
        return False, 'step secret not readable: no /status check'
    root, wf = comfy_paths(cfg)
    mode = wake.Probes(cfg.get('step_port', 8765), root, wf, step_secret=secret).vps_status()
    if n8nsync.worker_busy(store):
        return False, 'C2 worker took a job during the check'
    return True, 'ok (VPS /status: %s)' % mode


if __name__ == '__main__':
    print(json.dumps(check(sys.argv[1]), ensure_ascii=False))
