"""Private local storage: owner-only ACL, DPAPI-encrypted crash-safe spool and 30-day raw journal (PROTOCOL-v2 s.10).

Layout under the data directory (default %LOCALAPPDATA%\\CyberDat\\content-c2):
  spool/pending.bin   one schema-valid pending complete/fail request (encrypted), removed after ack or definitive stale
  spool/active.bin    minimal identity of the job in progress (encrypted), for status after a restart
  spool/step.bin      step mode only: the claimed job, its generated result and the prepared outcome (encrypted)
  journal/<created_unix>-<job>-a<attempt>-c<index>-<stage>.bin   prompts + raw model responses (encrypted), local only
The journal creation time is part of the file name and of the encrypted record; copying or retrying never refreshes it.
A record goes to the archive of the owner (lab.py) before it is deleted; without its copy there it is not deleted.
"""
import csv
import errno
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from . import build, vault
from .lab import Lab
from .repeats import Beginnings

RETENTION_SECONDS = 30 * 86400
_ENTROPY_SPOOL = b'cyberdat-c2/spool/1'
_ENTROPY_JOURNAL = b'cyberdat-c2/journal/1'
_JOURNAL_NAME = re.compile(r'([0-9]{10})-[0-9]{1,16}-a[1-3]-c[0-9]{1,2}-[a-z_]{1,16}\.bin')   # c0-job: the claimed job


class StorageError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class DpapiCipher:
    def seal(self, data, purpose):
        return vault.dpapi_protect(data, purpose)

    def open(self, data, purpose):
        return vault.dpapi_unprotect(data, purpose)


def _owner_sid():
    out = subprocess.check_output(['whoami', '/user', '/fo', 'csv', '/nh'], text=True, stderr=subprocess.DEVNULL)
    sid = next(csv.reader(out.strip().splitlines()))[-1]
    if not re.fullmatch(r'S-1-[0-9-]+', sid):
        raise StorageError('OWNER_SID')
    return sid


class WindowsAcl:
    """Owner-only, non-inherited ACL on the data directory; verified on every start."""

    def __init__(self):
        self.sid = _owner_sid()

    def make_private(self, path):
        """Replace the DACL with exactly one protected ACE: owner full control, inherited by children."""
        import ctypes
        from ctypes import wintypes
        advapi = ctypes.WinDLL('advapi32', use_last_error=True)
        psd = ctypes.c_void_p()
        sddl = 'D:PAI(A;OICI;FA;;;%s)' % self.sid
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(wintypes.LPCWSTR(sddl), 1, ctypes.byref(psd), None):
            raise StorageError('PRIVATE_ACL')
        try:
            dacl_info = 0x00000004 | 0x80000000  # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            if not advapi.SetFileSecurityW(wintypes.LPCWSTR(str(path)), dacl_info, psd):
                raise StorageError('PRIVATE_ACL')
        finally:
            ctypes.WinDLL('kernel32').LocalFree(psd)

    def verify_private(self, path):
        # icacls /save writes SDDL; exactly one ACE for the owner SID, protected (P) DACL
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp, 'acl.txt')
            r = subprocess.run(['icacls', str(path), '/save', str(dump)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r.returncode != 0:
                raise StorageError('PRIVATE_ACL')
            sddl = dump.read_bytes().decode('utf-16-le', errors='replace')
        m = re.search(r'D:(P?)[A-Z]*((?:\([^)]*\))+)', sddl)
        if not m or m[1] != 'P':
            raise StorageError('INSECURE_ACL')
        aces = re.findall(r'\(([^)]*)\)', m[2])
        # SDDL writes the built-in Administrator account (RID 500) as the alias LA
        owner = {self.sid} | ({'LA'} if self.sid.endswith('-500') else set())
        if not aces or any(not a.startswith('A;') or a.rsplit(';', 1)[-1] not in owner for a in aces):
            raise StorageError('INSECURE_ACL')


class NoAcl:
    """Test double for non-Windows CI or temp directories; production refuses it."""

    def make_private(self, path):
        os.chmod(path, 0o700)

    def verify_private(self, path):
        return True


def default_data_dir():
    base = os.environ.get('LOCALAPPDATA') or str(Path.home())
    return Path(base, 'CyberDat', 'content-c2')


def _atomic_write(path, data):
    path = Path(path)
    if path.is_symlink():
        raise StorageError('SPOOL_SYMLINK')
    fd, name = tempfile.mkstemp(prefix='.tmp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    except OSError as e:
        if e.errno in (errno.ENOSPC, errno.EDQUOT if hasattr(errno, 'EDQUOT') else errno.ENOSPC) or getattr(e, 'winerror', 0) in (39, 112):
            raise StorageError('LOCAL_STORAGE_FULL')
        raise StorageError('LOCAL_STORAGE_WRITE')
    finally:
        if os.path.exists(name):
            os.unlink(name)


class Store:
    def __init__(self, root=None, cipher=None, acl=None, clock=time.time, min_free_bytes=200 * 1024 * 1024):
        self.root = Path(root or default_data_dir())
        self.cipher = cipher or DpapiCipher()
        self.acl = acl or WindowsAcl()
        self.clock = clock
        self.min_free = min_free_bytes
        fresh = not self.root.exists()
        self.root.mkdir(parents=True, exist_ok=True)
        if fresh:
            self.acl.make_private(self.root)
        self.acl.verify_private(self.root)
        for sub in ('spool', 'journal'):
            Path(self.root, sub).mkdir(exist_ok=True)
        self.spool_file = self.root / 'spool' / 'pending.bin'
        self.active_file = self.root / 'spool' / 'active.bin'
        self.lab = Lab(self.root, self.read_journal_file, self.acl)

    def check_free_space(self):
        import shutil
        if shutil.disk_usage(self.root).free < self.min_free:
            raise StorageError('LOCAL_STORAGE_FULL')

    # ---------------------------------------------------------------- encrypted records
    def _write(self, path, obj, purpose):
        self.check_free_space()
        raw = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        _atomic_write(path, self.cipher.seal(raw, purpose))

    def _read(self, path, purpose):
        if not path.exists():
            return None
        if path.is_symlink() or not path.is_file():
            raise StorageError('SPOOL_TYPE')
        try:
            return json.loads(self.cipher.open(path.read_bytes(), purpose).decode('utf-8'))
        except (ValueError, vault.VaultError):
            raise StorageError('SPOOL_CORRUPT')

    # ---------------------------------------------------------------- spool
    def put_pending(self, route, body):
        self._write(self.spool_file, {'route': route, 'body': body, 'saved_at': int(self.clock())}, _ENTROPY_SPOOL)

    def pending(self):
        return self._read(self.spool_file, _ENTROPY_SPOOL)

    def clear_pending(self):
        if self.spool_file.exists():
            self.spool_file.unlink()

    def set_pending_aside(self):
        """A request the server refuses for its form: kept for the owner, out of the way of the next jobs."""
        if self.spool_file.exists():
            os.replace(self.spool_file, self.root / 'spool' / ('refused-%d.bin' % int(self.clock())))

    # ---------------------------------------------------------------- answers of the model for a job that is not finished
    # Everything the model has said about an input stays here until the server has acknowledged the result. Whatever
    # stops the work - a lost lease, a crash, a reboot - the next attempt at the same input goes on behind the last answer.
    def _answers_file(self, input_sha256):
        if not re.fullmatch(r'(?:sha256:)?[a-f0-9]{64}', input_sha256):
            raise StorageError('ANSWERS_KEY')
        return self.root / 'spool' / ('answers-%s.bin' % input_sha256[-64:][:32])

    def answers(self, input_sha256):
        try:
            got = self._read(self._answers_file(input_sha256), _ENTROPY_SPOOL)
        except StorageError:                             # damaged: the answers are asked for again
            got = None
        return got if isinstance(got, dict) else {}

    def put_answers(self, input_sha256, answers):
        self._write(self._answers_file(input_sha256), answers, _ENTROPY_SPOOL)

    def drop_answers(self, input_sha256):
        self._answers_file(input_sha256).unlink(missing_ok=True)

    def put_active(self, record):
        self._write(self.active_file, record, _ENTROPY_SPOOL)

    def active(self):
        return self._read(self.active_file, _ENTROPY_SPOOL)

    def clear_active(self):
        if self.active_file.exists():
            self.active_file.unlink()

    # ---------------------------------------------------------------- step mode (stepapi.py)
    # The claimed job, its generated document and the prepared outcome, so that a step can be repeated after a failure.
    def put_step(self, record):
        self._write(self.root / 'spool' / 'step.bin', record, _ENTROPY_SPOOL)

    def step(self):
        return self._read(self.root / 'spool' / 'step.bin', _ENTROPY_SPOOL)

    def clear_step(self):
        p = self.root / 'spool' / 'step.bin'
        if p.exists():
            p.unlink()

    # ---------------------------------------------------------------- illustrations (local files, c2-illustrations/1)
    # Every variant's two renditions stay on this PC (private data dir) so that an expired batch is re-uploaded from the
    # same bytes without redrawing; the manifest (scenes, FLUX subjects, seeds) is encrypted like the journal.
    def illustrations_dir(self, job_id, version):
        d = self.root / 'illustrations' / ('%d-v%d' % (int(job_id), int(version)))
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save_illustrations(self, job_id, version, variants, manifest):
        self.check_free_space()
        d = self.illustrations_dir(job_id, version)
        for v in variants:
            for r in ('hero', 'social'):
                ext = 'webp' if v[r]['mime'] == 'image/webp' else 'png'
                _atomic_write(d / ('%s-%s.%s' % (v['variant_id'], r, ext)), v[r]['data'])
        self._write(d / 'manifest.bin', manifest, _ENTROPY_JOURNAL)
        return d

    def load_illustrations(self, job_id, version):
        """(variants with data, manifest) or None. A file whose sha256 differs from the manifest is refused."""
        import hashlib
        d = self.root / 'illustrations' / ('%d-v%d' % (int(job_id), int(version)))
        manifest = self._read(d / 'manifest.bin', _ENTROPY_JOURNAL)
        if manifest is None:
            return None
        variants = []
        for v in manifest['variants']:
            v = dict(v)
            for r in ('hero', 'social'):
                ext = 'webp' if v[r]['mime'] == 'image/webp' else 'png'
                data = (d / ('%s-%s.%s' % (v['variant_id'], r, ext))).read_bytes()
                if hashlib.sha256(data).hexdigest() != v[r]['sha256']:
                    raise StorageError('ILLUSTRATION_FILE_CHANGED')
                v[r] = dict(v[r], data=data)
            variants.append(v)
        return variants, manifest

    def beginnings(self):
        """How the last stories began (repeats.py)."""
        return Beginnings(self.root / 'told-sentences.jsonl')

    # settings of the last realistic covers (realistic.recent_settings): not offered again to the next articles
    def scene_history(self, name='history'):
        got = self._read(self.root / 'illustrations' / (name + '.bin'), _ENTROPY_JOURNAL)
        return list(got) if isinstance(got, list) else []

    def put_scene_history(self, entries, name='history'):
        (self.root / 'illustrations').mkdir(exist_ok=True)
        self._write(self.root / 'illustrations' / (name + '.bin'), list(entries), _ENTROPY_JOURNAL)

    def note_scenes(self, entry, name='history', keep=300):
        """One entry per article. A repeated drawing takes the place of the first, so the order of the articles stays."""
        entries = self.scene_history(name)
        at = next((i for i, h in enumerate(entries) if h.get('job_id') == entry['job_id']), None)
        if at is None:
            entries.append(entry)
        else:
            entries[at] = entry
        self.put_scene_history(entries[-keep:], name)

    # ---------------------------------------------------------------- journal (prompts, raw responses)
    def journal(self, job_id, attempt, index, stage, record):
        created = int(self.clock())
        name = '%010d-%d-a%d-c%d-%s.bin' % (created, job_id, attempt, index, stage)
        self._write(self.root / 'journal' / name, dict(record, created_at=created, worker_version=build.build_id()), _ENTROPY_JOURNAL)
        return name

    def read_journal(self, name):
        return self.read_journal_file(self.root / 'journal' / name)

    def read_journal_file(self, path):
        return self._read(path, _ENTROPY_JOURNAL)

    def cleanup_journal(self):
        """Journal records whose creation time (from the name) is 30 days old or more go to the archive, then they are
        deleted. Returns the number deleted."""
        now = self.clock()
        spool, journal = Path(self.root, 'spool'), Path(self.root, 'journal')
        expired = [('spool', p, lambda p: self._read(p, _ENTROPY_SPOOL)) for name in ('answers-*.bin', 'refused-*.bin')
                   for p in spool.glob(name) if now - p.stat().st_mtime >= RETENTION_SECONDS]
        removed = 0
        for p in sorted(journal.iterdir()):
            m = _JOURNAL_NAME.fullmatch(p.name)
            if m and now - int(m[1]) >= RETENTION_SECONDS:
                expired.append(('journal', p, self.read_journal_file))
            elif p.name.startswith('.tmp-'):
                p.unlink()
                removed += 1
        # the claimed inputs last: the labels of the other records are read from them
        expired.sort(key=lambda e: e[1].name.endswith('-c0-job.bin'))
        return removed + self.lab.let_go(expired)
