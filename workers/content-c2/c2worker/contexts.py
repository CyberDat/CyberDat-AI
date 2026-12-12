"""Owner-approved product context, verified by the worker. The worker never fetches, edits or generates context.

c2-context/2 (protocol 2.3, FACTS7-REVIEW "Release identity and integrity") -- class Contexts:
  the trusted packaged manifest schemas/content-agent-c2/v2.3/contexts/release.json is the authority. Its SHA256 over
  JCS must equal the pinned release (contract-pin.json context_release == versions.json == CONTEXT_RELEASE_*); the
  registry and annotations byte hashes and every record's byte and canonical-content hash must match the manifest.
  A frozen snapshot must name exactly this release (top level and in each cyberdat_context source), its record must be
  in the registry, the topic product must be a reviewed alias, the field map and every fragment literal, and every
  name fact located in context text must match a reviewed annotation span. Context is optional (context_key null).
  The release is a release id + manifest hash, never a git commit.

c2-context/1 (historical protocol 2.2 / document 3 only) -- class ContextsV1: unchanged; release = the approved
  commit bf540272 (contract-pin.json legacy_context_release_commit). Used only for the immutable 2.2 vectors.
"""
import hashlib
import json
from pathlib import Path

from . import CONTEXT_RELEASE_ID, CONTEXT_RELEASE_SHA256, CONTEXT_REVISION, LEGACY
from .jsonutil import sha256_jcs
from .schemas import PIN, default_schema_dir, read_lf

FIELDS = ('about', 'check_version', 'check_exposure', 'why_it_matters', 'how_fixes_work', 'after_patching')


class ContextRejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _need(ok, code):
    if not ok:
        raise ContextRejected(code)


def _release():
    rel = PIN.get('context_release')
    if not (isinstance(rel, dict) and rel.get('id') == CONTEXT_RELEASE_ID and rel.get('sha256') == CONTEXT_RELEASE_SHA256):
        raise ContextRejected('CONTEXT_INTEGRITY')
    legacy = PIN.get('legacy_context_release_commit')
    if not (isinstance(legacy, str) and len(legacy) == 40):
        raise ContextRejected('CONTEXT_INTEGRITY')
    return legacy


LEGACY_RELEASE = _release()
RELEASE = LEGACY_RELEASE          # historical name (c2-context/1)
V1_REVISION = LEGACY['context']


class ContextsV1:
    """c2-context/1: the approved context package of the historical 2.2 contract (root = schemas/content-agent-c2)."""

    def __init__(self, root=None):
        self.root = Path(root or default_schema_dir())
        self.repo = self.root.parents[1]
        self.registry = json.loads(read_lf(self.root / 'contexts' / 'registry.json').decode('utf-8'))
        _need(self.registry.get('revision') == V1_REVISION, 'CONTEXT_INTEGRITY')
        ann_raw = read_lf(self.repo / self.registry['annotations_path'])
        self.annotations_ok = hashlib.sha256(ann_raw).hexdigest() == self.registry['annotations_sha256']
        self.annotations = json.loads(ann_raw.decode('utf-8'))['annotations']
        self.records = {}
        for r in self.registry['records']:
            raw = read_lf(self.repo / r['path'])
            self.records[r['key']] = {'entry': r, 'raw_sha256': hashlib.sha256(raw).hexdigest(),
                                      'record': json.loads(raw.decode('utf-8'))}

    def entry(self, key):
        rec = self.records.get(key)
        return rec['entry'] if rec else None

    def display_name(self, key):
        return self.records[key]['entry']['display_name']

    def source(self, snap):
        """The single cyberdat_context source of the snapshot (CONTEXT_REQUIRED if none or several)."""
        found = [s for s in snap['sources'] if s['role'] == 'cyberdat_context']
        _need(len(found) == 1, 'CONTEXT_REQUIRED')
        return found[0]

    def verify(self, snap, canon_name):
        """Full c2-context/1 check of a frozen snapshot. canon_name: the facts canonical() for names.
        Returns the context source. Raises ContextRejected(CONTEXT_REQUIRED|CONTEXT_PRODUCT_MISMATCH|CONTEXT_INTEGRITY)."""
        _need(self.annotations_ok, 'CONTEXT_INTEGRITY')
        want = snap['article_support']['context_key']
        src = self.source(snap)
        prov = src['context_provenance']
        _need(prov['key'] == want, 'CONTEXT_PRODUCT_MISMATCH')
        rec = self.records.get(prov['key'])
        _need(rec is not None, 'CONTEXT_INTEGRITY')
        entry, record = rec['entry'], rec['record']
        _need(snap['scope']['target']['product'] in entry['reviewed_target_aliases'], 'CONTEXT_PRODUCT_MISMATCH')
        # the pinned files themselves must still be the approved ones (raw file hash and canonical content hash)
        _need(rec['raw_sha256'] == entry['file_sha256'] and sha256_jcs(record) == entry['content_sha256'], 'CONTEXT_INTEGRITY')
        same = (prov['policy'] == V1_REVISION and prov['git_commit'] == LEGACY_RELEASE
                and prov['annotations_sha256'] == self.registry['annotations_sha256']
                and prov['record_revision'] == entry['record_revision'] and prov['repository_path'] == entry['path']
                and prov['file_sha256'] == entry['file_sha256'] and prov['content_sha256'] == entry['content_sha256']
                and src['content_sha256'] == entry['content_sha256'])
        _need(same, 'CONTEXT_INTEGRITY')
        fmap = prov['field_map']
        for frag in src['fragments']:
            field = fmap.get(frag['id'])
            _need(field in record['fields'] and frag['text'] == record['fields'][field], 'CONTEXT_INTEGRITY')
        _need(set(fmap) == {f['id'] for f in src['fragments']}, 'CONTEXT_INTEGRITY')
        mine = [a for a in self.annotations if a['key'] == prov['key']]
        for fact in snap['fact_ledger']:
            if fact['kind'] != 'name':
                continue
            for loc in fact['locations']:
                if loc['source_id'] != src['id']:
                    continue
                frag = src['fragments'][int(loc['pointer'].split('/')[4])]
                field = fmap[frag['id']]
                ok = any(a['field'] == field and a['start'] == loc['start'] and a['end'] == loc['end']
                         and canon_name(a['value']) == fact['canonical'] for a in mine)
                _need(ok, 'CONTEXT_INTEGRITY')
        return src

    def context_field(self, src, fragment_id):
        return src['context_provenance']['field_map'][fragment_id]


class SourceRegistry:
    """c2-source-domains/1 (pinned v2.3/source-domains.json): registry entries and offline roles."""

    def __init__(self, root):
        data = json.loads(read_lf(root / 'v2.3' / 'source-domains.json').decode('utf-8'))
        self.policy = data['policy']
        self.entries = {e['id']: e for e in data['entries']}
        self.offline = dict(data['offline_roles'])

    def entry(self, entry_id):
        return self.entries.get(entry_id) or self.offline.get(entry_id)


class Contexts:
    """c2-context/2: the trusted release manifest and records of the 2.3 contract (root = schemas/content-agent-c2)."""

    def __init__(self, root=None):
        self.root = Path(root or default_schema_dir())
        self.repo = self.root.parents[1]
        base = self.root / 'v2.3' / 'contexts'
        self.release = json.loads(read_lf(base / 'release.json').decode('utf-8'))
        reg_raw = read_lf(base / 'registry.json')
        self.registry = json.loads(reg_raw.decode('utf-8'))
        ok = (sha256_jcs(self.release) == CONTEXT_RELEASE_SHA256 and self.release.get('release_id') == CONTEXT_RELEASE_ID
              and self.release.get('context_revision') == CONTEXT_REVISION and self.registry.get('revision') == CONTEXT_REVISION
              and hashlib.sha256(reg_raw).hexdigest() == self.release['registry_sha256'])
        ann_raw = read_lf(self.repo / self.registry['annotations_path'])
        ok = ok and hashlib.sha256(ann_raw).hexdigest() == self.release['annotations_sha256']
        self.annotations = json.loads(ann_raw.decode('utf-8'))['annotations']
        manifest = {r['key']: r for r in self.release['records']}
        ok = ok and set(manifest) == {r['key'] for r in self.registry['records']}
        self.records = {}
        for r in self.registry['records']:
            raw = read_lf(self.repo / r['path'])
            record = json.loads(raw.decode('utf-8'))
            m = manifest.get(r['key'], {})
            ok = ok and (hashlib.sha256(raw).hexdigest() == r['file_sha256'] == m.get('file_sha256')
                         and sha256_jcs(record) == r['content_sha256'] == m.get('content_sha256'))
            self.records[r['key']] = {'entry': r, 'record': record}
        self.ok = bool(ok)
        self.registry = SourceRegistry(self.root)

    def entry(self, key):
        rec = self.records.get(key)
        return rec['entry'] if rec else None

    def display_name(self, key):
        return self.records[key]['entry']['display_name']

    def record(self, key):
        return self.records[key]['record']

    def sources(self, snap):
        return [s for s in snap['sources'] if s['role'] == 'cyberdat_context']

    def source(self, snap):
        found = self.sources(snap)
        return found[0] if found else None

    def verify(self, snap, canon_name):
        """The c2-context/2 check of a frozen snapshot, in the contract's order. Returns the context source or None.
        Raises ContextRejected(CONTEXT_INTEGRITY | CONTEXT_PRODUCT_MISMATCH)."""
        _need(self.ok, 'CONTEXT_INTEGRITY')
        _need(snap.get('context_release_id') == CONTEXT_RELEASE_ID and snap.get('context_release_sha256') == CONTEXT_RELEASE_SHA256,
              'CONTEXT_INTEGRITY')
        for src in self.sources(snap):
            prov = src['context_provenance']
            rec = self.records.get(prov['key'])
            _need(rec is not None, 'CONTEXT_PRODUCT_MISMATCH')
            entry, record = rec['entry'], rec['record']
            same = (prov['policy'] == CONTEXT_REVISION and prov['release_id'] == CONTEXT_RELEASE_ID
                    and prov['release_sha256'] == CONTEXT_RELEASE_SHA256 and prov['file_sha256'] == entry['file_sha256']
                    and prov['content_sha256'] == entry['content_sha256'] == src['content_sha256']
                    and prov['repository_path'] == entry['path'] and prov['annotations_sha256'] == self.release['annotations_sha256']
                    and prov['record_revision'] == entry['record_revision'])
            _need(same, 'CONTEXT_INTEGRITY')
            _need(snap['topic']['product'] in entry['reviewed_target_aliases'], 'CONTEXT_PRODUCT_MISMATCH')
            fmap = prov['field_map']
            _need(set(fmap) == {f['id'] for f in src['fragments']}, 'CONTEXT_INTEGRITY')
            for frag in src['fragments']:
                field = fmap[frag['id']]
                _need(field in record['fields'] and frag['text'] == record['fields'][field], 'CONTEXT_INTEGRITY')
            mine = [a for a in self.annotations if a['key'] == prov['key']]
            for fact in snap['fact_ledger']:
                if fact['kind'] != 'name':
                    continue
                for loc in fact['locations']:
                    if loc['source_id'] != src['id']:
                        continue
                    frag = src['fragments'][int(loc['pointer'].split('/')[4])]
                    field = fmap[frag['id']]
                    _need(any(a['field'] == field and a['start'] == loc['start'] and a['end'] == loc['end']
                              and canon_name(a['value']) == fact['canonical'] for a in mine), 'CONTEXT_INTEGRITY')
        return self.source(snap)

    def verify_key(self, snap):
        """Worker-local (stricter than the contract oracle): at most one context source; it is the record named by
        article_support.context_key; context_key null means no context source."""
        found = self.sources(snap)
        key = snap['article_support']['context_key']
        _need(len(found) <= 1, 'CONTEXT_INTEGRITY')
        if key is None:
            _need(not found, 'CONTEXT_PRODUCT_MISMATCH')
            return None
        _need(len(found) == 1, 'CONTEXT_REQUIRED')
        _need(found[0]['context_provenance']['key'] == key, 'CONTEXT_PRODUCT_MISMATCH')
        return found[0]

    def context_field(self, src, fragment_id):
        return src['context_provenance']['field_map'][fragment_id]
