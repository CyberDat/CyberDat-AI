"""Cross-check of the worker against the contract v3.1 reference implementation (tests/content-c2-contract-v31/reference.py).

Run from an LF checkout (context records are hashed byte-exactly):
    python tools/xcheck_contract_v31.py <repo root> [--mutations N] [--seed S]

1. all 139 policy vectors: worker (verdict, code) == reference == expected (approve: reference only, the worker has
   no approve/select route);
2. both example documents: reference and worker accept them;
3. seeded mutation fuzz, worker == reference on every case:
   - document/4: contract mode (document4.contract_check, scanner without the worker's stricter text-safety rule);
     the strict worker (document4.check) may only be stricter, never accept what the reference rejects;
   - images: byte mutations of the 11 fixtures under c2-illustrations/1, /2 or an unknown profile (images.check vs
     reference image_check), plus real noisy lossless frames on both sides of the 1.5 MiB / 2 MiB caps;
   - URLs: mutated source URLs per registry entry (policy31.url_entry vs reference url_entry);
   - admission: mutated admission inputs (policy31.admission decision vs reference).
Exit status 1 on any difference. Offline; reads only repository files.
"""
import argparse
import base64
import copy
import json
import random
import re
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument('root')
ap.add_argument('--mutations', type=int, default=3000)
ap.add_argument('--seed', type=int, default=20261212)
args = ap.parse_args()
R = Path(args.root).resolve()
sys.path.insert(0, str(R / 'tests/content-c2-contract-v31'))
sys.path.insert(0, str(R / 'workers/content-c2'))
_argv = sys.argv
sys.argv = [sys.argv[0]]
import reference as P  # noqa: E402
sys.argv = _argv
from c2worker import document4, facts, images, policy31  # noqa: E402
from c2worker.contexts import ContextRejected, Contexts, SourceRegistry  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402

S = Schemas(R / 'schemas/content-agent-c2')
SCANNER = facts.Scanner(facts.load_caps(S.root))
CTX = Contexts(S.root)
REG = SourceRegistry(S.root)
PRODUCTS = policy31.load_products(S.root)
N = R / 'schemas/content-agent-c2/v2.3'
EX = {n: json.loads((N / ('example.%s.json' % n)).read_text(encoding='utf-8')) for n in ('explained', 'brief')}
FIXTURES = json.loads((N / 'image-fixtures.json').read_text(encoding='utf-8'))['base64']
CASES = json.loads((N / 'examples.policy-cases.json').read_text(encoding='utf-8'))['cases']
WORKER_ERRORS = (document4.Rejected, policy31.PolicyRejected, images.ImageRejected, ContextRejected)


def patch(root, path, value):
    bits = path.split('/')[1:]
    v = root
    for b in bits[:-1]:
        v = v[int(b)] if isinstance(v, list) else v[b]
    if isinstance(v, list):
        v[int(bits[-1])] = value
    else:
        v[bits[-1]] = value


def ref(fn, *a):
    try:
        out = fn(*a)
        return (out, None) if isinstance(out, str) and out != 'PASS' else ('PASS', None)
    except P.Rejected as e:
        return ('REJECT', e.code)
    except Exception as e:  # noqa: BLE001 - a crashing reference is reported, not hidden
        return ('REFERENCE_ERROR', type(e).__name__)


def wrk(fn, *a):
    try:
        out = fn(*a)
        return (out, None) if isinstance(out, str) and out != 'PASS' else ('PASS', None)
    except WORKER_ERRORS as e:
        return ('REJECT', e.code)
    except Exception as e:  # noqa: BLE001
        return ('WORKER_ERROR', type(e).__name__)


STRICT_ACTIVE = facts._ACTIVE
NEVER = re.compile(r'(?!x)x')


def contract_mode(doc, snap):
    facts._ACTIVE = NEVER
    try:
        return wrk(document4.contract_check, doc, snap, SCANNER, CTX, REG)
    finally:
        facts._ACTIVE = STRICT_ACTIVE


def pair(c):
    x = copy.deepcopy(c['instance'])
    k = c['kind']
    if k == 'admission':
        return (ref(lambda: P.admission(copy.deepcopy(x))['decision']),
                wrk(lambda: policy31.admission(copy.deepcopy(x), REG, PRODUCTS)['decision']))
    if k == 'role':
        o, w = P.role_allowed(**x), document4.role_allowed(**x)
        return (('PASS', None) if o else ('REJECT', 'ATTRIBUTION_ROLE')), (('PASS', None) if w else ('REJECT', 'ATTRIBUTION_ROLE'))
    if k == 'url':
        return ref(P.url_entry, x['url'], x['id']), wrk(policy31.url_entry, x['url'], x['id'], REG)
    if k == 'image':
        data = base64.b64decode(FIXTURES[x['fixture']])
        return (ref(P.image_check, data, x['mime'], x['width'], x['height'], x['sha256']),
                wrk(images.check, data, x['mime'], x['width'], x['height'], x['sha256']))
    if k == 'lifecycle':
        return ref(P.lifecycle, x), wrk(policy31.upload_allowed, x)
    if k == 'context':
        return ref(P.validate_context, copy.deepcopy(x)), wrk(CTX.verify, x, lambda t: facts.canonical('name', t))
    if k == 'document':
        v = copy.deepcopy(EX[x['base']])
        for p in x['patch']:
            patch(v, p['path'], p['value'])
        return ref(P.validate_document, v['document'], v['snapshot']), contract_mode(v['document'], v['snapshot'])
    if k == 'approve':
        return ref(P.approve, x), None
    raise ValueError(k)


def policy_vectors():
    same, diffs = 0, []
    for c in CASES:
        o, w = pair(c)
        exp = (c['expect'], c['code'])
        ok = o == exp and (w is None or w == exp)
        if ok:
            same += 1
        else:
            diffs.append((c['id'], exp, o, w))
    return len(CASES), same, diffs


def examples():
    out = []
    for n, v in EX.items():
        o = ref(P.validate_document, v['document'], v['snapshot'])
        w = wrk(document4.check, v['document'], v['snapshot'], SCANNER, CTX, REG)
        out.append((n, o, w))
    return out


# ------------------------------------------------------------------------------------------ document fuzz
EXTRAS = [' Update to 9.9.9.', ' Acme Widget Pro is affected.', ' imagine this.', ' according to the bulletin.',
          ' "quoted"', ' [9]', ' <b>x</b>', ' CVE-2026-99999', ' CWE-79', ' CWE-287', ' on 2026-01-01',
          ' This is a critical issue.', ' https://example.com', '\n', ' The sources do not say what happens.',
          ' exploited', ' Microsoft', ' Vates', ' Exchange Server', ' Xen Orchestra', ' 6.10.1', ' in the wild',
          ' researchers say', ' CERT-EU reports', ' [1]', ' [2][3]']
CLAIMS = ['impact', 'exploitation', 'cve_identity', 'source_limit', 'product_context', 'how_to_check', 'affected_versions',
          'fix', 'workaround', 'attack_step', 'unknown', 'weakness', 'related_cve', 'why_it_matters']
ROLES = ['cisa_kev', 'nvd', 'vendor_advisory', 'other_official', 'cert_advisory', 'researcher', 'news_report',
         'product_context', 'context']


def mutate_doc(rng, v):
    doc = v['document']
    leaves = [p for p, _t in P.leaves(doc)]
    op = rng.randrange(16)
    if op <= 3 and leaves:
        p = rng.choice(leaves)
        t = P.old.pointer(doc, p)
        e = rng.choice(EXTRAS)
        patch(doc, p, [t + e, e.strip() + ' ' + t, t[:max(0, len(t) // 2)], t.replace('[1]', '').replace('[2]', '[3]')][op])
    elif op == 4 and doc.get('attributions'):
        doc['attributions'].pop(rng.randrange(len(doc['attributions'])))
    elif op == 5 and doc.get('attributions'):
        rng.choice(doc['attributions'])['claim'] = rng.choice(CLAIMS)
    elif op == 6 and doc.get('fact_bindings'):
        doc['fact_bindings'].pop(rng.randrange(len(doc['fact_bindings'])))
    elif op == 7 and doc.get('fact_bindings'):
        rng.choice(doc['fact_bindings'])['start'] += rng.choice([-1, 1])
    elif op == 8 and doc.get('sources'):
        s = rng.choice(doc['sources'])
        s['number'] = s['number'] + rng.choice([1, 5])
    elif op == 9 and len(leaves) > 1:
        a, b = rng.sample(leaves, 2)
        ta, tb = P.old.pointer(doc, a), P.old.pointer(doc, b)
        patch(doc, a, tb)
        patch(doc, b, ta)
    elif op == 10 and doc.get('why_it_matters'):
        i = rng.randrange(len(doc['why_it_matters']))
        doc['why_it_matters'][i] = rng.choice([doc['why_it_matters'][i][:40], doc['why_it_matters'][i] + rng.choice(EXTRAS), ''])
    elif op == 11:
        kf = doc['key_facts']
        cw = kf.get('cwes') or []
        kf['cwes'] = rng.choice([cw[:-1], cw + ['CWE-79'], ['CWE-287'], list(reversed(cw))])
    elif op == 12:
        doc['related_cve'] = rng.choice([[], (doc.get('related_cve') or []) + ['CVE-2026-11111 is related [1].'],
                                         ['CVE-2026-12345 is related [1].']])
    elif op == 13 and doc.get('attributions'):
        a = rng.choice(doc['attributions'])
        a['source_role'] = rng.choice(ROLES) if 'source_role' in a else a.get('source_role')
    elif op == 14 and doc.get('attributions'):
        a = rng.choice(doc['attributions'])
        if a.get('fragment_ids'):
            a['fragment_ids'] = a['fragment_ids'][:-1] or ['E99']
    elif op == 15 and leaves:
        p = rng.choice(leaves)
        t = P.old.pointer(doc, p)
        patch(doc, p, t[:1].lower() + t[1:])
    return v


def fuzz_documents(n, rng):
    c = {'cases': n, 'contract_same': 0, 'accepted': 0, 'strict_never_looser': 0}
    bad = []
    for i in range(n):
        v = copy.deepcopy(EX['explained' if i % 2 == 0 else 'brief'])
        for _ in range(1 + rng.randrange(3)):
            mutate_doc(rng, v)
        d, snap = v['document'], v['snapshot']
        o, wc = ref(P.validate_document, d, snap), contract_mode(d, snap)
        ws = wrk(document4.check, d, snap, SCANNER, CTX, REG)
        if o == wc:
            c['contract_same'] += 1
            c['accepted'] += o[0] == 'PASS'
        else:
            bad.append(('document', i, o, wc))
        if o[0] == 'PASS' or ws[0] == 'REJECT':
            c['strict_never_looser'] += 1
        else:
            bad.append(('document-strict', i, o, ws))
    return c, bad


# ------------------------------------------------------------------------------------------ image / url / admission fuzz
def mutate_bytes(rng, data):
    b = bytearray(data)
    op = rng.randrange(6)
    if op == 0:
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    elif op == 1:
        del b[rng.randrange(len(b)):]
    elif op == 2:
        b += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 16)))
    elif op == 3:
        i = rng.randrange(8, max(9, len(b)))
        b[i:i] = bytes(rng.randrange(256) for _ in range(4))
    elif op == 4:
        i = rng.randrange(len(b))
        b[i] = 0
    else:
        return bytes(b[:4]) + bytes(b[4:])
    return bytes(b)


def fuzz_images(n, rng):
    import hashlib
    same, bad = 0, []
    names = sorted(FIXTURES)
    for i in range(n):
        name = rng.choice(names)
        data = mutate_bytes(rng, base64.b64decode(FIXTURES[name]))
        w, h = rng.choice([(1600, 900), (1200, 630)])
        mime = rng.choice(['image/png', 'image/webp'])
        sha = hashlib.sha256(data).hexdigest() if rng.random() < 0.9 else '0' * 64
        pol = rng.choice(['c2-illustrations/1', 'c2-illustrations/2', 'c2-illustrations/2', 'c2-illustrations/9'])
        o, wk = ref(P.image_check, data, mime, w, h, sha, pol), wrk(images.check, data, mime, w, h, sha, pol)
        if o == wk:
            same += 1
        else:
            bad.append(('image', i, name, o, wk))
    return same, bad


def boundary_images():
    """Real lossless WEBP frames (1600x900) whose size lies between the caps or near them: profile 1 must refuse what
    profile 2 accepts, worker == reference on every pair. Returns (cases, same, sizes, bad)."""
    import hashlib
    import io
    import numpy as np
    from PIL import Image
    rng = np.random.default_rng(20261212)
    same, bad, sizes = 0, [], []
    base = np.zeros((900, 1600, 3), dtype=np.uint8)
    base[:] = np.linspace(20, 200, 1600, dtype=np.uint8)[None, :, None]       # smooth: almost free in lossless WEBP
    noise = rng.integers(0, 256, (900, 1600, 3), dtype=np.uint8)
    for rows in (300, 340, 380, 420, 460):
        a = base.copy()
        a[:rows] = noise[:rows]
        buf = io.BytesIO()
        Image.fromarray(a).save(buf, format='WEBP', lossless=True, method=4)
        data = buf.getvalue()
        sha = hashlib.sha256(data).hexdigest()
        sizes.append(len(data))
        for pol in ('c2-illustrations/1', 'c2-illustrations/2'):
            o = ref(P.image_check, data, 'image/webp', 1600, 900, sha, pol)
            w = wrk(images.check, data, 'image/webp', 1600, 900, sha, pol)
            if o == w:
                same += 1
            else:
                bad.append(('boundary', len(data), pol, o, w))
    return 2 * len(sizes), same, sizes, bad


URL_EXTRAS = ['/../x', '/%2e%2e/x', '/%2F', '\\x', '#frag', '?q=1', ':8443', ':443', '/a/b', '%5c', '/./', '//double']


def fuzz_urls(n, rng):
    """Release .2: the reference refuses a non-numeric / out-of-range port and a malformed bracket authority with
    SOURCE_URL_DENIED instead of raising ValueError; a reference crash is still counted (expected 0)."""
    same, bad = 0, []
    fuzz_urls.reference_crash = 0
    entries = list(REG.entries.values())
    for i in range(n):
        e = rng.choice(entries)
        host = rng.choice(e['hosts'])
        path = rng.choice(e['path_prefixes'])
        url = 'https://%s%s%s' % (host, path, 'synthetic')
        op = rng.randrange(8)
        if op == 0:
            url = url.replace('https://', rng.choice(['http://', 'https://user:pw@', 'ftp://']))
        elif op == 1:
            url = url.replace(host, host.upper() if rng.random() < 0.5 else 'evil.' + host)
        elif op == 2:
            url = url.replace(host, host + rng.choice([':8443', ':443', ':0', ':x', ':65536', ':99999']))
        elif op == 3:
            url = url + rng.choice(URL_EXTRAS)
        elif op == 4:
            url = url.replace(path, rng.choice(['/', '/other/', path[:-1] if len(path) > 1 else '/']))
        elif op == 5:
            url = url.replace(host, rng.choice(['[broken', '[::1', '[' + host + ']']))
        eid = e['id'] if rng.random() < 0.9 else rng.choice(entries)['id']
        o, w = ref(P.url_entry, url, eid), wrk(policy31.url_entry, url, eid, REG)
        if o == w:
            same += 1
        elif o == ('REFERENCE_ERROR', 'ValueError') and w == ('REJECT', 'SOURCE_URL_DENIED'):
            fuzz_urls.reference_crash += 1
        else:
            bad.append(('url', i, url, eid, o, w))
    return same, bad


def fuzz_admission(n, rng):
    same, bad = 0, []
    base = [c['instance'] for c in CASES if c['kind'] == 'admission']
    for i in range(n):
        x = copy.deepcopy(rng.choice(base))
        op = rng.randrange(7)
        if op == 0 and x.get('sources'):
            x['sources'].pop(rng.randrange(len(x['sources'])))
        elif op == 1:
            x['paragraph_units'] = rng.randrange(0, 4)
        elif op == 2:
            k = rng.choice(['why_support', 'check_support', 'action_support'])
            x[k] = [] if x.get(k) else ['W1']
        elif op == 3:
            x['borderline'] = not x.get('borderline', False)
        elif op == 4 and x.get('cvss'):
            x['cvss']['score'] = rng.choice([8.9, 9.0, 10.0, 7.5])
        elif op == 5:
            r = x.setdefault('reasons', {})
            if r:
                k = rng.choice(sorted(r))
                r[k] = not r[k]
        elif op == 6 and x.get('sources'):
            s = rng.choice(x['sources'])
            s['role'] = rng.choice(ROLES)
        o = ref(lambda: P.admission(copy.deepcopy(x))['decision'])
        w = wrk(lambda: policy31.admission(copy.deepcopy(x), REG, PRODUCTS)['decision'])
        if o == w:
            same += 1
        else:
            bad.append(('admission', i, o, w))
    return same, bad


def main():
    total, same, diffs = policy_vectors()
    print('policy vectors: %d, worker == reference == expected: %d (approve: reference only), differences: %d'
          % (total, same, len(diffs)))
    for d in diffs:
        print('  DIFF', *d)
    bad = bool(diffs)
    for n, o, w in examples():
        print('example %s: reference %s, worker %s' % (n, o, w))
        bad = bad or o != ('PASS', None) or w != ('PASS', None)
    if args.mutations:
        rng = random.Random(args.seed)
        c, fd = fuzz_documents(args.mutations, rng)
        print('document fuzz (seed %d): %d cases; contract mode == reference: %d (accepted %d); strict worker never '
              'looser: %d' % (args.seed, c['cases'], c['contract_same'], c['accepted'], c['strict_never_looser']))
        k = max(300, args.mutations // 3)
        si, bi = fuzz_images(k, rng)
        print('image fuzz (profiles /1, /2, unknown): %d cases, worker == reference: %d' % (k, si))
        nb, sb, sizes, bb = boundary_images()
        print('image boundary frames %s bytes x 2 profiles: %d cases, worker == reference: %d' % (sizes, nb, sb))
        bi = bi + bb
        su, bu = fuzz_urls(k, rng)
        print('url fuzz: %d cases, worker == reference: %d; reference ValueError (expected 0 since release .2): %d'
              % (k, su, fuzz_urls.reference_crash))
        bad = bad or fuzz_urls.reference_crash > 0
        sa, ba = fuzz_admission(k, rng)
        print('admission fuzz: %d cases, worker == reference: %d' % (k, sa))
        allbad = fd + bi + bu + ba
        for d in allbad[:30]:
            print('  DIFF', *d)
        bad = bad or bool(allbad)
    print('RESULT', 'FAIL' if bad else 'PASS')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
