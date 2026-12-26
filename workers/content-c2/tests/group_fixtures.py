"""Protocol 2.5 offline inputs: synthetic bulletin groups built from the public contract example
schemas/content-agent-c2/v2.5/example.group.json (product Xen Orchestra, invented CVE numbers, example.invalid sources).
Nothing private: the vendor bulletin fragment E999 is rewritten to name the product with every member CVE (one product+CVE
passage per member, as c2-bulletin-group/1 needs), the group and the brief list the same sorted CVEs and every hash is
recomputed. group_job(7) is the Mitel-sized case (one bulletin, seven CVEs, one product)."""
import copy
import json
from pathlib import Path

import helpers  # noqa: F401  (puts the worker on sys.path)
from c2worker.jsonutil import sha256_jcs
from c2worker.story_contract import Contract

ROOT = Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2'
EXAMPLE = json.loads((ROOT / 'v2.5' / 'example.group.json').read_text(encoding='utf-8'))
PAGE = json.loads((ROOT / 'v2.5' / 'example.page.json').read_text(encoding='utf-8'))['group']
LEASE = json.loads((ROOT / 'v2.4' / 'example.story-cycle.json').read_text(encoding='utf-8'))['claim_response']['job']['lease']
FIRST = 12345


def cves(n):
    return ['CVE-2026-%d' % (FIRST + i) for i in range(n)]


def passage(product, ids):
    if len(ids) == 1:
        return '%s bulletin covers %s.' % (product, ids[0])
    return '%s bulletin covers %s and %s.' % (product, ', '.join(ids[:-1]), ids[-1])


def group_input(n=7, text=None):
    """The 2.5 job input of a group of n CVEs (1-8)."""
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
    inp['evidence_sha256'] = sha256_jcs(s)
    return inp


def group_job(n=7, text=None):
    inp = group_input(n, text)
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
            'lease': copy.deepcopy(LEASE)}


def group_result(job):
    """The page of the contract example re-addressed to `job`."""
    r = copy.deepcopy(PAGE)
    r['input_sha256'] = job['input_sha256']
    r['evidence_sha256'] = job['input']['evidence_sha256']
    r['document']['covered_cves'] = list(job['input']['brief']['covered_cves'])
    return r


# contract 9dc549f (24.12): several products of one vendor in one bulletin. The joint name has the length of the example's
# product name, so every ledger offset holds.
FAMILY = ('Quos and Qups', ['Quos', 'Qups'])


def rehash(job):
    """Both hashes anew after a change of the evidence."""
    job['input']['evidence_sha256'] = sha256_jcs(job['input']['evidence_snapshot'])
    job['input_sha256'] = sha256_jcs(job['input'])
    return job


def family_job(literal=FAMILY[0], members=FAMILY[1], bulletin=None, n=2):
    """A group job about a product family; `bulletin`: how the vendor bulletin names the products (default: the literal)."""
    c = Contract()
    job = group_job(n)
    lease = job['lease']
    job = json.loads(json.dumps(job).replace('Xen Orchestra', literal).replace('xen orchestra', literal.lower()))
    job['lease'] = lease
    s = job['input']['evidence_snapshot']
    t, g = s['scope']['target'], s['bulletin_group']
    pk = c.gref.key(t['vendor'], t['product'])
    g['product_sha256'] = pk
    g['bulletin_group_sha256'] = c.gref.hashlib.sha256((g['bulletin_url'] + '\0' + pk).encode()).hexdigest()
    for pair in g['verified_pairs']:
        pair['product_sha256'] = pk
    g['product_family'] = {'literal': literal, 'members': list(members)}
    if bulletin is not None:
        for f in next(x for x in s['sources'] if x['id'] == 'S2')['fragments']:
            if f['id'] == 'E999':
                f['text'] = f['text'].replace(literal, bulletin)
    return rehash(job)
