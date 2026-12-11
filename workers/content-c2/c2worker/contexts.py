"""c2-context/1 (docs/content-agent-c2/CONTEXT-v1.md): owner-approved product context, verified by the worker.

The worker never fetches, edits or generates context. It reads the approved registry, records and annotations from
the pinned contract package in the repository (schemas/content-agent-c2/contexts, verified by contract-pin.json) and
checks the frozen cyberdat_context source of a job against them: key/target alias, record revision, repository path,
release commit, raw-file and canonical-record hashes, annotations hash, field map and every literal fragment, and every
name fact located in context text against a reviewed annotation span.

Release commit: CONTEXT-v1 freezes the approved release commit that contains the record. Which release commits are
approved is an owner decision, so the worker accepts only commits listed in contract-pin.json
(context_release_commits). The contract examples use the explicit synthetic identifier; a real release commit is added
to the pin only after the owner approves it (no commit is trusted because it merely looks valid).
"""
import hashlib
import json
from pathlib import Path

from . import CONTEXT_REVISION
from .jsonutil import sha256_jcs
from .schemas import PIN, default_schema_dir, read_lf

SYNTHETIC_COMMIT = hashlib.sha1(b'synthetic-not-an-existing-release-commit').hexdigest()
FIELDS = ('about', 'check_version', 'check_exposure', 'why_it_matters', 'how_fixes_work', 'after_patching')


class ContextRejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _need(ok, code):
    if not ok:
        raise ContextRejected(code)


class Contexts:
    """The approved context package as pinned (root = schemas/content-agent-c2)."""

    def __init__(self, root=None, release_commits=None):
        self.root = Path(root or default_schema_dir())
        self.repo = self.root.parents[1]
        self.registry = json.loads(read_lf(self.root / 'contexts' / 'registry.json').decode('utf-8'))
        _need(self.registry.get('revision') == CONTEXT_REVISION, 'CONTEXT_INTEGRITY')
        ann_raw = read_lf(self.repo / self.registry['annotations_path'])
        self.annotations_ok = hashlib.sha256(ann_raw).hexdigest() == self.registry['annotations_sha256']
        self.annotations = json.loads(ann_raw.decode('utf-8'))['annotations']
        self.records = {}
        for r in self.registry['records']:
            raw = read_lf(self.repo / r['path'])
            self.records[r['key']] = {'entry': r, 'raw_sha256': hashlib.sha256(raw).hexdigest(),
                                      'record': json.loads(raw.decode('utf-8'))}
        commits = release_commits if release_commits is not None else PIN.get('context_release_commits', [SYNTHETIC_COMMIT])
        self.release_commits = frozenset(commits)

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
        same = (prov['policy'] == CONTEXT_REVISION and prov['git_commit'] in self.release_commits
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
