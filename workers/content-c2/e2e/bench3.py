"""Benchmark jobs for document/3 (protocol 2.2) from the three saved fixtures: Drupal and Vates advisories and the
stored MSRC RSS entry, as parsed by the VPS branch (fixtures/vps21-78a5f08-inputs.json).

SYNTHETIC BENCHMARK, NOT VPS AUTHORITY. The VPS builds and freezes article_support and the context source; that VPS
work is a separate task. To measure generation on realistic text before it exists, this module upgrades the VPS v2.1
inputs locally:
  * adds the owner-approved context record (contexts/<key>.json, all fields, synthetic release commit of the contract);
  * extends the ledger with the reviewed context name annotations and the literal numbers of the context text;
  * adds a hand-written article_support (below; every literal checked against its fragment);
  * pins the LOCAL model digests (benchmark only; a real job carries the VPS pins).
The result is validated with the worker's full 2.2 job checks (schemas, hashes, ledger rebuild, context, support).
"""
import copy
import hashlib
import json
import uuid
from pathlib import Path

from c2worker import facts
from c2worker.contexts import SYNTHETIC_COMMIT
from c2worker.jsonutil import sha256_jcs
from c2worker.schemas import read_lf

HERE = Path(__file__).resolve().parent
GUIDANCE = ['Explain the supported consequence before the technical detail.',
            'Use the supplied source markers and factual bindings.',
            'Describe only the supplied documented mechanism.',
            'Use literal affected rows from the supplied bulletin.',
            'Use the approved context for general descriptions and checks.',
            'State what the frozen sources do not say without claiming events did not happen.',
            'Return a draft for human review.']
SECTIONS = {'news_explained': ['what_happened', 'attack_steps', 'affected_table', 'how_to_check', 'what_to_do', 'unknowns', 'about_product'],
            'news_brief': ['what_happened', 'how_to_check', 'what_to_do', 'unknowns', 'about_product']}

# Hand-written support (benchmark). Fragment references use the VPS fragment IDs; 'CTX:<field>' = context fragment.
SUPPORT = {
    'drupal': {
        'context_key': 'drupal-core', 'formats': ['news_brief', 'news_explained'],
        'paragraphs': [('S2', ['E8']), ('S1', ['E2', 'E3']), ('S2', ['E9'])],
        'steps': [('AT1', 'Drupal core ships with an install.php file for installing Drupal core.', 'S2', ['E8']),
                  ('AT2', 'Sites in unusual or incomplete install states leave the installer remotely accessible.', 'S2', ['E8']),
                  ('AT3', 'Such sites remain vulnerable to site takeover; this is being exploited in the wild.', 'S2', ['E8'])],
        'rows': [('AR1', 'Drupal 11', '>=11.4.0 <11.4.14', '11.4.14', 'S2', ['E6', 'E9']),
                 ('AR2', 'Drupal 11', '>= 11.0.0 <11.3.23', '11.3.23', 'S2', ['E6', 'E9']),
                 ('AR3', 'Drupal 10', '<10.6.23', '10.6.23', 'S2', ['E6', 'E9'])],
        'checks': [('HC1', 'Read the installed Drupal core version.', 'S3', ['CTX:check_version']),
                   ('HC2', 'Check that the web installer does not offer a new installation.', 'S3', ['CTX:check_exposure']),
                   ('HC3', 'Check site logs for unauthorized access and changes to or by the user 1 account.', 'S2', ['E8'])],
        'actions': [('AC1', 'Update to the fixed release for the installed branch.', 'S2', ['E9']),
                    ('AC2', 'Run update.php so that the update hook fixes existing sites.', 'S2', ['E9']),
                    ('AC3', 'Secure the Drupal installer on all new and existing sites.', 'S2', ['E9']),
                    ('AC4', 'Ensure the user 1 email address is controlled by the site owner and consider resetting the password.', 'S2', ['E8'])],
        'cloud': 'not_cloud', 'hints': ['exploited', 'versions', 'web', 'logs'],
        'omissions': [('U1', 'how many sites were taken over', ['S1', 'S2']),
                      ('U2', 'which requests the attackers send to the installer', ['S1', 'S2'])]},
    'vates': {
        'context_key': 'xen-orchestra', 'formats': ['news_brief', 'news_explained'],
        'paragraphs': [('S2', ['E6']), ('S1', ['E2', 'E3']), ('S2', ['E7', 'E8'])],
        'steps': [('AT1', 'A login token in the form of an empty object is accepted.', 'S2', ['E5']),
                  ('AT2', 'An adversary can bypass authentication and perform actions with Admin privilege.', 'S2', ['E6']),
                  ('AT3', 'Xen Orchestra compromise can lead to arbitrary code execution on managed pools and a full XCP-ng node takeover as root.', 'S2', ['E6'])],
        'rows': [('AR1', 'Xen Orchestra', 'before 6.9.2 (stable) and 6.10.1 (latest)', '6.10.1 and Xen Orchestra 6.9.2', 'S2', ['E7', 'E8']),
                 ('AR2', 'xo-server', 'xo-server: version 5.213.1 (latest channel)', '5.213.1', 'S2', ['E8'])],
        'checks': [('HC1', 'Read the xo-server and xo-web versions on the About page.', 'S3', ['CTX:check_version']),
                   ('HC2', 'Check that XO is reachable only from a management network or VPN.', 'S3', ['CTX:check_exposure'])],
        'actions': [('AC1', 'Update to Xen Orchestra 6.10.1 on the latest channel or 6.9.2 on the stable channel.', 'S2', ['E8']),
                    ('AC2', 'If Xen Orchestra was installed from source, update to the latest master.', 'S2', ['E8'])],
        'cloud': 'not_cloud', 'hints': ['exploited', 'versions', 'web'],
        'omissions': [('U1', 'how many deployments were attacked', ['S1', 'S2']),
                      ('U2', 'whether XOA appliances need a separate update', ['S2'])]},
    'msrc-rss': {
        'context_key': 'azure-api-management', 'formats': ['news_brief'],
        'paragraphs': [('S1', ['E2', 'E3'])],
        'steps': [], 'rows': [],
        'checks': [('HC1', 'Read Azure Service Health and the Security Update Guide entry for the tenant.', 'S3', ['CTX:check_exposure'])],
        'actions': [],
        'cloud': 'not_stated_in_frozen_vendor_sources', 'hints': ['exploited', 'cloud'],
        'omissions': [('U1', 'whether customers need to act', ['S1', 'S2']),
                      ('U2', 'which service tiers are affected', ['S1', 'S2'])]},
}
FORMAT = {'drupal': 'news_explained', 'vates': 'news_explained', 'msrc-rss': 'news_brief'}


def _registry(root):
    return json.loads(read_lf(root / 'contexts' / 'registry.json').decode('utf-8'))


def _context_source(root, key, sid, first_frag):
    reg = _registry(root)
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
            'context_provenance': {'policy': 'c2-context/1', 'key': key, 'record_revision': entry['record_revision'],
                                   'repository_path': entry['path'], 'git_commit': SYNTHETIC_COMMIT,
                                   'annotations_sha256': reg['annotations_sha256'], 'file_sha256': entry['file_sha256'],
                                   'content_sha256': entry['content_sha256'], 'field_map': fmap},
            'source_type': 'cyberdat-context', 'fragments': frags}


def _add_location(ledger, kind, canonical, alias, loc, name_type=None):
    for f in ledger:
        if f['kind'] == kind and f['canonical'] == canonical:
            if alias not in f['aliases']:
                f['aliases'].append(alias)
            f['locations'].append(loc)
            return
    n = max(int(f['id'][1:]) for f in ledger) + 1
    ledger.append({'id': 'F%d' % n, 'kind': kind, 'canonical': canonical, 'aliases': [alias], 'locations': [loc],
                   'name_type': name_type if kind == 'name' else None})


def _extend_ledger(root, snap, ctx, scanner):
    ann = json.loads(read_lf(root / 'contexts' / 'annotations.json').decode('utf-8'))['annotations']
    key = ctx['context_provenance']['key']
    src_index = len(snap['sources']) - 1
    for j, frag in enumerate(ctx['fragments']):
        field = ctx['context_provenance']['field_map'][frag['id']]
        ptr = '/sources/%d/fragments/%d/text' % (src_index, j)
        for a in ann:
            if a['key'] == key and a['field'] == field:
                assert frag['text'][a['start']:a['end']] == a['value']
                _add_location(snap['fact_ledger'], 'name', facts.canonical('name', a['value']), a['value'],
                              {'source_id': ctx['id'], 'pointer': ptr, 'start': a['start'], 'end': a['end']}, a['name_type'])
        for atom in scanner.discover(frag['text']):
            lit = frag['text'][atom['start']:atom['end']]
            _add_location(snap['fact_ledger'], atom['kind'], atom['canonical'], lit,
                          {'source_id': ctx['id'], 'pointer': ptr, 'start': atom['start'], 'end': atom['end']})


def _frags(spec, sid, ctx):
    out = []
    for f in spec:
        if f.startswith('CTX:'):
            out.append(next(k for k, v in ctx['context_provenance']['field_map'].items() if v == f[4:]))
        else:
            out.append(f)
    return out


def build_job(name, inp21, root, scanner, digests, job_id):
    spec = SUPPORT[name]
    inp = copy.deepcopy(inp21)
    snap = inp['evidence_snapshot']
    snap['schema'] = 'cyberdat-content-evidence/2.2'
    snap['facts_policy'] = 'c2-facts/6'
    snap['context_revision'] = 'c2-context/1'
    sid = 'S%d' % (len(snap['sources']) + 1)
    first = 1 + max(int(f['id'][1:]) for s in snap['sources'] for f in s['fragments'])
    ctx = _context_source(root, spec['context_key'], sid, first)
    snap['sources'].append(ctx)
    _extend_ledger(root, snap, ctx, scanner)
    texts = {f['id']: f['text'] for s in snap['sources'] for f in s['fragments']}

    def unit(uid, text, src, frs, **kw):
        u = {'id': uid, 'text': text, 'source_id': src, 'fragment_ids': _frags(frs, src, ctx)}
        u.update(kw)
        return u
    rows = []
    for rid, comp, vuln, fixed, src, frs in spec['rows']:
        for cell in (comp, vuln, fixed):
            assert any(cell in texts[f] for f in frs), (name, rid, cell)
        rows.append({'id': rid, 'component': comp, 'vulnerable': vuln, 'fixed': fixed, 'source_id': src, 'fragment_ids': frs})
    snap['article_support'] = {
        'policy': 'c2-article-support/1', 'context_key': spec['context_key'], 'allowed_formats': spec['formats'],
        'paragraph_support': [{'source_id': s, 'fragment_ids': _frags(f, s, ctx)} for s, f in spec['paragraphs']],
        'attack_step_support': [unit(*x) for x in spec['steps']], 'affected_rows': rows,
        'how_to_check_support': [unit(*x) for x in spec['checks']], 'action_support': [unit(*x) for x in spec['actions']],
        'cloud_action_state': spec['cloud'], 'allowed_cover_hints': spec['hints'],
        'omissions': [{'id': u, 'topic': t, 'sources_reviewed': s} for u, t, s in spec['omissions']]}
    fmt = FORMAT[name]
    b = inp['brief']
    inp['brief'] = {'schema': 'cyberdat-content-worker-brief/2.2', 'derived_from_schema': b['derived_from_schema'], 'language': 'en',
                    'article_type': 'news', 'subject': b['subject'], 'editorial_guidance': GUIDANCE, 'allowed_format': fmt,
                    'gate': b['gate'], 'required_sections': SECTIONS[fmt],
                    'policy': {'no_tools': True, 'no_browsing': True, 'no_execution': True, 'no_automatic_publication': True,
                               'no_quotes': True, 'no_new_facts': True, 'illustration_enabled': False},
                    'target': b['target'], 'document_revision': '3', 'context_revision': 'c2-context/1'}
    inp['job_id'] = job_id
    inp['generation']['allowed_models'] = [{'name': 'gemma4:31b', 'digest': digests['gemma4:31b'], 'priority': 1},
                                           {'name': 'qwen3.8:27b', 'digest': digests['qwen3.8:27b'], 'priority': 2}]
    inp['evidence_sha256'] = sha256_jcs(snap)
    lease = {'lease_id': str(uuid.UUID(int=0x22000 + job_id)), 'lease_token': hashlib.sha256(b'bench-lease-%d' % job_id).hexdigest(),
             'attempt': 1, 'issued_at': '2026-12-08T00:00:00Z', 'expires_at': '2026-12-08T00:03:00Z',
             'attempt_deadline': '2026-12-08T00:15:00Z', 'heartbeat_seconds': 45}
    return {'schema': 'cyberdat-content-job/2.2', 'protocol': '2.2', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': lease}


def build_all(root, scanner, digests):
    data = json.loads((HERE / 'fixtures' / 'vps21-78a5f08-inputs.json').read_text(encoding='utf-8'))
    return {name: build_job(name, data['inputs'][name], root, scanner, digests, 900 + i)
            for i, name in enumerate(['drupal', 'vates', 'msrc-rss'], 1)}
