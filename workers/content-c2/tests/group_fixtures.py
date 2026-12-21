"""Protocol 2.5 offline inputs: synthetic bulletin groups built from the public contract example
schemas/content-agent-c2/v2.5/example.group.json (contract 98c2b28; product Xen Orchestra, invented CVE numbers,
example.invalid sources). Nothing private: the vendor bulletin fragment E999 is rewritten to name the product with every
member CVE (one product+CVE passage per member, as c2-bulletin-group/1 needs), the group and the brief list the same
sorted CVEs, story_support is recomputed by the worker's own story_input on the legacy view (as the VPS freeze does)
and every hash is recomputed. group_job(7) is the Mitel-sized case (one bulletin, seven CVEs, one product)."""
import copy
import json
from pathlib import Path

import helpers  # noqa: F401  (puts the worker on sys.path)
from c2worker import story_input
from c2worker.jsonutil import sha256_jcs
from c2worker.story_contract import Contract

ROOT = Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2'
EXAMPLE = json.loads((ROOT / 'v2.5' / 'example.group.json').read_text(encoding='utf-8'))
LEASE = json.loads((ROOT / 'v2.4' / 'example.story-cycle.json').read_text(encoding='utf-8'))['claim_response']['job']['lease']
FIRST = 12345


def cves(n):
    return ['CVE-2026-%d' % (FIRST + i) for i in range(n)]


def passage(product, ids):
    if len(ids) == 1:
        return '%s bulletin covers %s.' % (product, ids[0])
    return '%s bulletin covers %s and %s.' % (product, ', '.join(ids[:-1]), ids[-1])


def group_input(n=7, contract=None, text=None):
    """The 2.5 job input of a group of n CVEs (1-8)."""
    c = contract or Contract(group=True)
    inp = copy.deepcopy(EXAMPLE['input'])
    s, b = inp['evidence_snapshot'], inp['brief']
    ids = cves(n)
    product = s['scope']['target']['product']
    vendor = next(src for src in s['sources'] if src['id'] == 'S2')
    for f in vendor['fragments']:
        if f['id'] == 'E999':
            f['text'] = text or passage(product, ids)
    s['scope']['target']['cve'] = ids[0]
    g = s['bulletin_group']
    g['cves'] = list(ids)
    g['members'] = [{'cve': x, 'research_id': 100 + i, 'source_hash': '%064x' % (i + 1)} for i, x in enumerate(ids)]
    g['verified_pairs'] = [{'cve': x, 'product_sha256': g['product_sha256'], 'source_id': 'S2', 'fragment_ids': ['E999']}
                           for x in ids]
    b['covered_cves'] = list(ids)
    b['target'] = copy.deepcopy(s['scope']['target'])
    legacy = c.legacy(inp)['evidence_snapshot']
    s['fact_ledger'] = [f for f in s['fact_ledger'] if f.get('name_type') != 'identifier'] + story_input.identifiers(legacy, c)
    legacy = c.legacy(inp)['evidence_snapshot']
    s['story_support'] = story_input.support(legacy, c, s['story_support'].get('approved_terms') or ())
    s['admission'] = copy.deepcopy(s['story_support']['admission'])
    b['admission'] = copy.deepcopy(s['admission'])
    inp['evidence_sha256'] = sha256_jcs(s)
    return inp


def group_job(n=7, contract=None, text=None):
    inp = group_input(n, contract, text)
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
            'lease': copy.deepcopy(LEASE)}


def group_result(job):
    """The contract example result re-addressed to `job`: document 6 with covered_cves = brief.covered_cves."""
    r = copy.deepcopy(EXAMPLE['result'])
    r['input_sha256'] = job['input_sha256']
    r['evidence_sha256'] = job['input']['evidence_sha256']
    r['document']['covered_cves'] = list(job['input']['brief']['covered_cves'])
    return r


# live #237 shape (Barracuda ESG, 20.12): the hook unit's FIRST sentence is a long NVD-style sentence with a build limit
# ("... builds before 9.4.0.033 allows unauthenticated remote attackers to execute operating-system commands with the
# privileges of the web service via causing crafted mail metadata to appear in a log processed by this endpoint.").
# Inserted after "Xen Orchestra" (offset 13) of the example's vendor fragment E20; ledger offsets behind it are shifted.
VERSIONED_HOOK = (' builds before 6.9.0.033 allow unauthenticated remote attackers to take control of managed hosts with '
                  'the privileges of the console service via causing a crafted request to appear in a queue processed '
                  'by the console endpoint. Exploitation requires the crafted request to be accepted and processed. '
                  'Xen Orchestra')


def versioned_hook_job(n=1, contract=None):
    c = contract or Contract(group=True)
    inp = group_input(n, c)
    s = inp['evidence_snapshot']
    ptr = None
    for si, src in enumerate(s['sources']):
        for fi, f in enumerate(src['fragments']):
            if f['id'] == 'E20':
                f['text'] = f['text'][:13] + VERSIONED_HOOK + f['text'][13:]
                ptr = '/sources/%d/fragments/%d/text' % (si, fi)
    for e in s['fact_ledger']:
        for loc in e.get('locations', []):
            if loc['pointer'] == ptr and loc['start'] >= 13:
                loc['start'] += len(VERSIONED_HOOK)
                loc['end'] += len(VERSIONED_HOOK)
    legacy = c.legacy(inp)['evidence_snapshot']
    s['fact_ledger'] = [f for f in s['fact_ledger'] if f.get('name_type') != 'identifier'] + story_input.identifiers(legacy, c)
    legacy = c.legacy(inp)['evidence_snapshot']
    s['story_support'] = story_input.support(legacy, c, s['story_support'].get('approved_terms') or ())
    s['admission'] = copy.deepcopy(s['story_support']['admission'])
    inp['brief']['admission'] = copy.deepcopy(s['admission'])
    inp['evidence_sha256'] = sha256_jcs(s)
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
            'lease': copy.deepcopy(LEASE)}
