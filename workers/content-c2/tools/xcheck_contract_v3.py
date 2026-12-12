"""Cross-check of the worker's document/3 validator against the contract's reference implementation (oracle).

Run from an LF checkout (the context records are hashed byte-exactly):
    python tools/xcheck_contract_v3.py <repo root> [--mutations N]

1. the 106 policy vectors (document and role kinds): worker verdict+code == oracle == expected
2. both 8-message example cycles: worker and oracle accept the example documents
3. deterministic mutation fuzz of both example documents (seeded): worker (verdict, code) == oracle (verdict, code)
Exit status 1 on any difference. Offline; reads only repository files.

Context release: the contract examples and the oracle use the synthetic release identifier (the oracle requires it);
the worker runtime accepts only the owner-approved release (bf540272, the same as the VPS). The oracle therefore gets
each snapshot as published and the worker the same snapshot with the synthetic identifier replaced by the approved
release (tests/contract_examples.approve); any other git_commit value reaches both unchanged.
"""
import argparse
import copy
import json
import random
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument('root')
ap.add_argument('--mutations', type=int, default=3000)
ap.add_argument('--seed', type=int, default=20261208)
args = ap.parse_args()
R = Path(args.root).resolve()
sys.path.insert(0, str(R / 'tests/content-c2-contract-v3'))
sys.path.insert(0, str(R / 'workers/content-c2'))
sys.path.insert(0, str(R / 'workers/content-c2/tests'))
_argv = sys.argv
sys.argv = [sys.argv[0]]
import policy_reference as P  # noqa: E402
sys.argv = _argv
from c2worker import document3, facts  # noqa: E402
from c2worker.contexts import ContextsV1 as Contexts  # noqa: E402  (c2-context/1, release bf540272)
from c2worker.schemas import Schemas  # noqa: E402
from contract_examples import approve  # noqa: E402

S = Schemas(R / "schemas/content-agent-c2", revision="2.2")
SCANNER = facts.Scanner(facts.load_caps(S.root))
CTX = Contexts(S.root)
N = R / 'schemas/content-agent-c2/v2.2'
EX = {n: json.loads((N / ('example.%s.json' % n)).read_text(encoding='utf-8')) for n in ('explained', 'brief')}


def patch(root, path, value):
    bits = path.split('/')[1:]
    v = root
    for b in bits[:-1]:
        v = v[int(b)] if isinstance(v, list) else v[b]
    if isinstance(v, list):
        v[int(bits[-1])] = value
    else:
        v[bits[-1]] = value


def oracle(doc, snap):
    try:
        P.validate_document(doc, snap)
        return ('PASS', None)
    except P.Denied as e:
        return ('REJECT', e.code)
    except Exception as e:  # the oracle crashing on a malformed mutation is reported, not hidden
        return ('ORACLE_ERROR', type(e).__name__)


def worker(doc, snap):
    try:
        document3.check(doc, approve(snap), SCANNER, CTX)
        return ('PASS', None)
    except document3.Rejected as e:
        return ('REJECT', e.code)


def policy_vectors():
    cases = json.loads((N / 'examples.policy-cases.json').read_text(encoding='utf-8'))['cases']
    same, diffs = 0, []
    for c in cases:
        if c['kind'] == 'role':
            o = P.role_allowed(c['role'], c['field'], c['claim'], c.get('context_field'), c.get('fact_kind'))
            w = document3.role_ok(c['role'], c['field'], c['claim'], c.get('context_field'), c.get('fact_kind'))
            ok = o == w and (('PASS' if w else 'REJECT') == c['expect'])
        else:
            v = copy.deepcopy(EX[c['base']])
            for p in c['patch']:
                patch(v, p['path'], p['value'])
            o, w = oracle(v['document'], v['snapshot']), worker(v['document'], v['snapshot'])
            ok = o == w == (c['expect'], c['code'])
        if ok:
            same += 1
        else:
            diffs.append((c['id'], c['expect'], c.get('code'), o, w))
    return len(cases), same, diffs


def cycles():
    out = []
    for n in ('explained', 'brief'):
        cyc = json.loads((N / ('example.%s-cycle.json' % n)).read_text(encoding='utf-8'))
        d, s = cyc['complete']['result']['document'], cyc['claim_response']['job']['input']['evidence_snapshot']
        out.append((n, oracle(d, s), worker(d, s)))
    return out


# ------------------------------------------------------------------------------------------ mutation fuzz
EXTRAS = [' Update to 9.9.9.', ' Acme Widget Pro is affected.', ' imagine this.', ' according to the bulletin.',
          ' "quoted"', ' [9]', ' <b>x</b>', ' CVE-2026-99999', ' CWE-79', ' on 2026-01-01', ' This is a critical issue.',
          ' Twenty sites.', ' https://example.com', '\n', ' The sources do not say what happens.', ' exploited',
          ' Microsoft', ' Vates', ' XCP-ng and Citrix Hypervisor', ' Xen Orchestra', ' 6.10.1', ' in the wild']


def leaf_paths(doc):
    return [p for p, _t in P.leaves(doc)]


def get(doc, path):
    return P.pointer(doc, path)


def mutate(rng, v):
    doc = v['document']
    op = rng.randrange(12)
    leaves = leaf_paths(doc)
    if op <= 3 and leaves:
        p = rng.choice(leaves)
        t = get(doc, p)
        e = rng.choice(EXTRAS)
        if op == 0:
            patch(doc, p, t + e)
        elif op == 1:
            patch(doc, p, e.strip() + ' ' + t)
        elif op == 2:
            patch(doc, p, t[:max(0, len(t) // 2)])
        else:
            patch(doc, p, t.replace('[1]', '').replace('[2]', '[3]'))
    elif op == 4 and doc.get('attributions'):
        doc['attributions'].pop(rng.randrange(len(doc['attributions'])))
    elif op == 5 and doc.get('attributions'):
        a = rng.choice(doc['attributions'])
        a['claim'] = rng.choice(['impact', 'exploitation', 'cve_identity', 'source_limit', 'product_context', 'how_to_check',
                                 'affected_versions', 'fix', 'workaround', 'attack_step', 'unknown'])
    elif op == 6 and doc.get('fact_bindings'):
        doc['fact_bindings'].pop(rng.randrange(len(doc['fact_bindings'])))
    elif op == 7 and doc.get('fact_bindings'):
        b = rng.choice(doc['fact_bindings'])
        b['start'] += rng.choice([-1, 1])
    elif op == 8 and doc.get('sources'):
        s = rng.choice(doc['sources'])
        s['number'] = s['number'] + rng.choice([1, 5])
    elif op == 9 and leaves:
        a, b = rng.sample(leaves, 2) if len(leaves) > 1 else (leaves[0], leaves[0])
        ta, tb = get(doc, a), get(doc, b)
        patch(doc, a, tb)
        patch(doc, b, ta)
    elif op == 10 and leaves:
        p = rng.choice(leaves)
        t = get(doc, p)
        patch(doc, p, t[:1].lower() + t[1:])
    elif op == 11 and doc.get('attributions'):
        a = rng.choice(doc['attributions'])
        if a.get('fragment_ids'):
            a['fragment_ids'] = a['fragment_ids'][:-1] or ['E99']
    return v


STRICT_ACTIVE = facts._ACTIVE
NEVER = __import__('re').compile(r'(?!x)x')


def worker_contract_mode(doc, snap):
    """The worker without its own stricter text-safety rule (facts._ACTIVE: quotation marks, URLs, code fences,
    Markdown links), which is not part of the contract scanner. In this mode the worker must equal the oracle."""
    facts._ACTIVE = NEVER
    try:
        return worker(doc, snap)
    finally:
        facts._ACTIVE = STRICT_ACTIVE


def fuzz(n, seed):
    """Returns counters and the unexplained differences. Allowed (documented) difference: the strict worker rejects
    with ACTIVE_CONTENT where its own text-safety rule matches; it must never accept what the oracle rejects."""
    rng = random.Random(seed)
    c = {'cases': n, 'same': 0, 'accepted': 0, 'stricter_active': 0, 'contract_mode_same': 0}
    bad = []
    for i in range(n):
        v = copy.deepcopy(EX['explained' if i % 2 == 0 else 'brief'])
        for _ in range(1 + rng.randrange(3)):
            mutate(rng, v)
        d, snap = v['document'], v['snapshot']
        o, w, wc = oracle(d, snap), worker(d, snap), worker_contract_mode(d, snap)
        c['contract_mode_same'] += wc == o
        if wc != o:
            bad.append((i, 'contract mode', o, wc))
        if o == w:
            c['same'] += 1
            c['accepted'] += o[0] == 'PASS'
        elif w == ('REJECT', 'ACTIVE_CONTENT') and any(STRICT_ACTIVE.search(t) for _p, t in P.leaves(d)):
            c['stricter_active'] += 1
        else:
            bad.append((i, 'strict', o, w))
    return c, bad


def main():
    total, same, diffs = policy_vectors()
    print('policy vectors: %d, same as oracle and expected: %d, differences: %d' % (total, same, len(diffs)))
    for d in diffs:
        print('  DIFF', *d)
    bad = bool(diffs)
    for n, o, w in cycles():
        print('cycle %s: oracle %s, worker %s' % (n, o, w))
        bad = bad or o != ('PASS', None) or w != ('PASS', None)
    if args.mutations:
        c, fdiffs = fuzz(args.mutations, args.seed)
        print('mutation fuzz (seed %d): %d cases; contract mode (worker without its stricter text-safety rule) equal to the '
              'oracle: %d; strict worker equal: %d (accepted %d); strict worker stricter by ACTIVE_CONTENT only: %d; '
              'unexplained differences: %d' % (args.seed, c['cases'], c['contract_mode_same'], c['same'], c['accepted'],
                                              c['stricter_active'], len(fdiffs)))
        for d in fdiffs[:30]:
            print('  DIFF', *d)
        bad = bad or bool(fdiffs)
    print('RESULT', 'FAIL' if bad else 'PASS')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
