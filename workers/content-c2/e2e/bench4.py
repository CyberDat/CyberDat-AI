"""Benchmark jobs for document/4 (protocol 2.3) from the three saved fixtures: Drupal and Vates advisories and the stored
MSRC RSS entry, as parsed by the VPS branch (fixtures/vps21-78a5f08-inputs.json).

SYNTHETIC BENCHMARK, NOT VPS AUTHORITY. The VPS builds topic, origin, admission, article_support and the context source;
that VPS work is a separate task. To measure document/4 generation and illustrations before it exists, this module
upgrades the VPS v2.1 inputs locally:
  * the KEV metadata fragment gets the catalog's `cwes` (verbatim from fixtures/cisa-kev-targets.json), so key_facts.cwes
    has a CISA KEV location (the VPS dump carried only `cves`);
  * every source gets a c2-source-domains/1 origin (registry entry, independence group, report id); the MSRC RSS entry
    is the offline role msrc_rss with content_truncated false (the RSS summary as received);
  * adds the c2-context/2 record (release c2-context/2@2026-12-12.1) and its name annotations / literals to the ledger;
  * a hand-written article_support v2 (bench3.SUPPORT + why units) and an admission consistent with c2-admission/1:
    Drupal and Vates -> article (KEV, two independent reports), MSRC -> card (no action support);
  * pins the LOCAL model digests (benchmark only; a real job carries the VPS pins).
The result is validated with the worker's full 2.3 job checks.
"""
import copy
import hashlib
import json
import uuid
from pathlib import Path

from c2worker import CONTEXT_RELEASE_ID, CONTEXT_RELEASE_SHA256, document4, facts, policy31
from c2worker.contexts import SourceRegistry
from c2worker.jsonutil import sha256_jcs
from c2worker.schemas import read_lf

import bench3

HERE = Path(__file__).resolve().parent
SECTIONS = ['why_it_matters', 'what_happened', 'how_to_check', 'what_to_do', 'unknowns', 'about_product']
KEV = json.loads((HERE / 'fixtures' / 'cisa-kev-targets.json').read_text(encoding='utf-8'))['entries']
VENDOR = {'drupal': ('drupal', 'drupal'), 'vates': ('vates', 'vates'), 'msrc-rss': ('msrc', 'microsoft')}
# why it matters: units over the vendor / KEV text (benchmark)
WHY = {'drupal': [('W1', 'S2', ['E8']), ('W2', 'S1', ['E2'])],
       'vates': [('W1', 'S2', ['E6']), ('W2', 'S1', ['E2'])],
       'msrc-rss': [('W1', 'S1', ['E2'])]}
FORMATS = {'drupal': ['news_explained'], 'vates': ['news_explained'], 'msrc-rss': ['news_brief']}


def _context_source(root, key, sid, first_frag):
    reg = json.loads(read_lf(root / 'v2.3' / 'contexts' / 'registry.json').decode('utf-8'))
    rel = json.loads(read_lf(root / 'v2.3' / 'contexts' / 'release.json').decode('utf-8'))
    entry = next(r for r in reg['records'] if r['key'] == key)
    record = json.loads(read_lf(root.parents[1] / entry['path']).decode('utf-8'))
    frags, fmap = [], {}
    for i, (field, text) in enumerate(record['fields'].items()):
        fid = 'E%d' % (first_frag + i)
        fmap[fid] = field
        frags.append({'id': fid, 'text': text, 'kind': 'official_excerpt',
                      'locator': '%s#/fields/%s' % (entry['path'], field), 'verification': 'human_reviewed'})
    return {'id': sid, 'url': None, 'publisher': 'CyberDat owner-approved context', 'title': '%s owner-approved product context' % key,
            'authors': [], 'published_at': None, 'updated_at': None, 'content_sha256': entry['content_sha256'],
            'content_level': 'summary', 'content_truncated': False, 'license_note': 'Owner-approved repository text',
            'role': 'cyberdat_context', 'vendor_bulletin': None,
            'context_provenance': {'policy': 'c2-context/2', 'key': key, 'record_revision': entry['record_revision'],
                                   'repository_path': entry['path'], 'annotations_sha256': rel['annotations_sha256'],
                                   'file_sha256': entry['file_sha256'], 'content_sha256': entry['content_sha256'],
                                   'field_map': fmap, 'release_id': CONTEXT_RELEASE_ID,
                                   'release_sha256': CONTEXT_RELEASE_SHA256},
            'source_type': 'cyberdat-context', 'fragments': frags}


def _extend_ledger(root, snap, ctx, scanner):
    ann = json.loads(read_lf(root / 'v2.3' / 'contexts' / 'annotations.json').decode('utf-8'))['annotations']
    key = ctx['context_provenance']['key']
    src_index = len(snap['sources']) - 1
    for j, frag in enumerate(ctx['fragments']):
        field = ctx['context_provenance']['field_map'][frag['id']]
        ptr = '/sources/%d/fragments/%d/text' % (src_index, j)
        for a in ann:
            if a['key'] == key and a['field'] == field:
                assert frag['text'][a['start']:a['end']] == a['value']
                bench3._add_location(snap['fact_ledger'], 'name', facts.canonical('name', a['value']), a['value'],
                                     {'source_id': ctx['id'], 'pointer': ptr, 'start': a['start'], 'end': a['end']}, a['name_type'])
        for atom in scanner.discover(frag['text']):
            lit = frag['text'][atom['start']:atom['end']]
            bench3._add_location(snap['fact_ledger'], atom['kind'], atom['canonical'], lit,
                                 {'source_id': ctx['id'], 'pointer': ptr, 'start': atom['start'], 'end': atom['end']})


def _kev_cwes(snap, name, scanner):
    """The KEV metadata fragment {"cves":[...]} gets the catalog's cwes; their atoms are added to the ledger."""
    s_index, kev = next((i, s) for i, s in enumerate(snap['sources']) if s['role'] == 'cisa_kev')
    j, frag = next((j, f) for j, f in enumerate(kev['fragments']) if f['text'].startswith('{"cves"'))
    meta = json.loads(frag['text'])
    meta['cwes'] = KEV[name]['cwes']
    frag['text'] = json.dumps(meta, separators=(',', ':'))
    ptr = '/sources/%d/fragments/%d/text' % (s_index, j)
    for f in snap['fact_ledger']:                     # old locations in the rewritten fragment
        f['locations'] = [loc for loc in f['locations'] if loc['pointer'] != ptr]
    snap['fact_ledger'] = [f for f in snap['fact_ledger'] if f['locations']]
    for atom in scanner.discover(frag['text']):
        lit = frag['text'][atom['start']:atom['end']]
        bench3._add_location(snap['fact_ledger'], atom['kind'], atom['canonical'], lit,
                             {'source_id': kev['id'], 'pointer': ptr, 'start': atom['start'], 'end': atom['end']})


def build_job(name, inp21, root, scanner, digests, job_id):
    spec = bench3.SUPPORT[name]
    inp = copy.deepcopy(inp21)
    snap = inp['evidence_snapshot']
    snap['schema'] = 'cyberdat-content-evidence/2.3'
    snap['facts_policy'] = 'c2-facts/7'
    snap['context_revision'] = 'c2-context/2'
    _kev_cwes(snap, name, scanner)
    reg = SourceRegistry(root)
    vendor_entry, vendor_group = VENDOR[name]
    for s in snap['sources']:
        entry = {'cisa_kev': 'cisa_kev', 'nvd': 'nvd'}.get(s['role'], vendor_entry)
        group = {'cisa_kev': 'us-cisa', 'nvd': 'us-nist'}.get(s['role'], vendor_group)
        if s['role'] == 'other_official':           # the MSRC RSS entry: offline role msrc_rss (as the brief example)
            entry = 'msrc_rss'
            if s.get('content_truncated') is None:  # RSS summary, complete as received (benchmark assumption)
                s['content_truncated'] = False
        e = reg.entry(entry)
        if e is not None:
            group = e['independence_group']
        s['origin'] = {'registry_entry': entry, 'independence_group': group,
                       'report_id': 'bench4-%s-%s' % (name, entry), 'original_reporting': True, 'reviewed': True,
                       'derived_from_report_ids': []}
        s['retrieval_provenance'] = None
        if s.get('vendor_bulletin'):
            s['vendor_bulletin']['domain_policy_revision'] = 'c2-source-domains/1'
    sid = 'S%d' % (len(snap['sources']) + 1)
    first = 1 + max(int(f['id'][1:]) for s in snap['sources'] for f in s['fragments'])
    ctx = _context_source(root, spec['context_key'], sid, first)
    snap['sources'].append(ctx)
    _extend_ledger(root, snap, ctx, scanner)
    texts = {f['id']: f['text'] for s in snap['sources'] for f in s['fragments']}

    def unit(uid, text, src, frs, **kw):
        u = {'id': uid, 'text': text, 'source_id': src, 'fragment_ids': bench3._frags(frs, src, ctx)}
        u.update(kw)
        return u
    fmt = FORMATS[name][0]
    rows = []
    for rid, comp, vuln, fixed, src, frs in (spec['rows'] if fmt == 'news_explained' else []):
        for cell in (comp, vuln, fixed):
            assert any(cell in texts[f] for f in frs), (name, rid, cell)
        rows.append({'id': rid, 'component': comp, 'vulnerable': vuln, 'fixed': fixed, 'source_id': src, 'fragment_ids': frs})
    sup = {
        'policy': 'c2-article-support/2', 'context_key': spec['context_key'], 'allowed_formats': FORMATS[name],
        'paragraph_support': [{'source_id': s, 'fragment_ids': bench3._frags(f, s, ctx)} for s, f in spec['paragraphs']],
        'attack_step_support': [unit(*x) for x in spec['steps']] if fmt == 'news_explained' else [],
        'affected_rows': rows,
        'how_to_check_support': [unit(*x) for x in spec['checks']], 'action_support': [unit(*x) for x in spec['actions']],
        'cloud_action_state': spec['cloud'], 'allowed_cover_hints': spec['hints'],
        'omissions': [{'id': u, 'topic': t, 'sources_reviewed': s} for u, t, s in spec['omissions']],
        'why_support': [{'id': w, 'source_id': s, 'fragment_ids': f} for w, s, f in WHY[name]]}
    snap['article_support'] = sup
    t = inp['brief']['target']
    snap['topic'] = {'kind': 'cve', 'primary_cve': t['cve'], 'product': t['product'], 'vendor_id': vendor_entry,
                     'subject_key': 'bench4-' + name}
    snap['context_release_id'] = CONTEXT_RELEASE_ID
    snap['context_release_sha256'] = CONTEXT_RELEASE_SHA256
    snap['cwes'] = document4.expected_cwes(snap)
    kev = next(s for s in snap['sources'] if s['role'] == 'cisa_kev')
    downgrades = []
    if not sup['action_support']:
        downgrades.append('MISSING_ACTION')
    if len(sup['paragraph_support']) < 2:
        downgrades.append('INSUFFICIENT_DEPTH')
    snap['admission'] = {'policy': 'c2-admission/1', 'decision': policy31.decision_of(downgrades), 'reason_codes': ['KEV'],
                         'downgrade_codes': downgrades, 'independent_report_ids': document4.independent_reports(snap, reg),
                         'why_support': [w[0] for w in WHY[name]], 'check_support': [u['id'] for u in sup['how_to_check_support']],
                         'action_support': [u['id'] for u in sup['action_support']],
                         'basis': [{'reason': 'KEV', 'source_id': kev['id'], 'fragment_ids': [kev['fragments'][0]['id']],
                                    'locator': 'kev/vulnerabilityName'}],
                         'popular_products_policy': 'c2-popular-products/1', 'reviewed_by_editor': True}
    assert (snap['admission']['decision'] == 'article') == (fmt == 'news_explained'), name
    b = inp['brief']
    inp['brief'] = {'schema': 'cyberdat-content-worker-brief/2.3', 'derived_from_schema': 'cyberdat-content-brief/2', 'language': 'en',
                    'article_type': 'news', 'subject': b['subject'], 'editorial_guidance': bench3.GUIDANCE,
                    'allowed_format': fmt, 'gate': b['gate'], 'required_sections': SECTIONS,
                    'policy': {'no_tools': True, 'no_browsing': True, 'no_execution': True, 'no_automatic_publication': True,
                               'no_quotes': True, 'no_new_facts': True, 'illustration_enabled': True},
                    'target': t, 'document_revision': '4', 'context_revision': 'c2-context/2',
                    'context_release_id': CONTEXT_RELEASE_ID, 'context_release_sha256': CONTEXT_RELEASE_SHA256,
                    'cwes': snap['cwes'], 'topic': snap['topic'], 'admission': snap['admission']}
    inp['job_id'] = job_id
    inp['revision'] = 1
    inp['generation']['allowed_models'] = [{'name': 'gemma4:31b', 'digest': digests['gemma4:31b'], 'priority': 1},
                                           {'name': 'qwen3.8:27b', 'digest': digests['qwen3.8:27b'], 'priority': 2}]
    inp['evidence_sha256'] = sha256_jcs(snap)
    lease = {'lease_id': str(uuid.UUID(int=0x23000 + job_id)), 'lease_token': hashlib.sha256(b'bench4-lease-%d' % job_id).hexdigest(),
             'attempt': 1, 'issued_at': '2026-12-12T00:00:00Z', 'expires_at': '2026-12-12T00:03:00Z',
             'attempt_deadline': '2026-12-12T00:15:00Z', 'heartbeat_seconds': 45}
    return {'schema': 'cyberdat-content-job/2.3', 'protocol': '2.3', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': lease}


def build_all(root, scanner, digests):
    data = json.loads((HERE / 'fixtures' / 'vps21-78a5f08-inputs.json').read_text(encoding='utf-8'))
    return {name: build_job(name, data['inputs'][name], root, scanner, digests, 950 + i)
            for i, name in enumerate(['drupal', 'vates', 'msrc-rss'], 1)}
