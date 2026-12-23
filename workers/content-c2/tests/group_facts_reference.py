"""Test helper: brief.per_cve_facts / group_headline_facts derived in Python as the VPS derives them (contract 0f575e1,
GROUP-CVE-FACTS.md; VPS CDCA_C2_Group_Facts::derive @ d699415), so that offline jobs can carry the new fields. The
worker never derives them itself; the PHP / Python matrix compares this port with the VPS code."""
import copy
import re


def _cves(text):
    return {m.upper() for m in re.findall(r'(?<![A-Za-z0-9-])CVE-[0-9]{4}-[0-9]{4,}(?![A-Za-z0-9-])', text, re.I)}


def derive(inp):
    s = inp['evidence_snapshot']
    g = s['bulletin_group']
    by = {x['id']: x for x in s['sources']}

    def ref(src, f):
        return {'source_id': src['id'], 'fragment_ids': [f['id']], 'locator': f['locator'], 'url': src['url'],
                'content_sha256': src['content_sha256']}
    rows = []
    for cve in inp['brief']['covered_cves']:
        item = {'cve_id': cve, 'cwe': None, 'cvss': {'score': None, 'vector': None, 'source': None}, 'affected_versions': None,
                'fixed_version': None, 'kev': {'listed': None, 'date': None},
                'sources': {k: [] for k in ('cve_id', 'cwe', 'cvss', 'affected_versions', 'fixed_version', 'kev')}}
        cwes, scores, vectors, dates = set(), {}, {}, {}
        for src in s['sources']:
            if src['role'] not in ('nvd', 'cisa_kev') or src['content_truncated'] is not False or not re.search(
                    r'(?<![A-Z0-9-])' + re.escape(cve) + r'(?![A-Z0-9-])', src['url'] or '', re.I):
                continue
            for f in src['fragments']:
                loc, text, origin = f['locator'], f['text'], ref(src, f)
                if src['role'] == 'nvd' and '/cwe/' in loc and re.fullmatch(r'CWE-[0-9]+', text):
                    cwes.add(text)
                    item['sources']['cwe'].append(origin)
                m = re.fullmatch(r'CVSS (10(?:\.0)?|[0-9](?:\.[0-9])?)', text)
                if src['role'] == 'nvd' and '/cvss/score' in loc and m:
                    scores[m[1]] = origin
                if src['role'] == 'nvd' and '/cvss/vector' in loc and re.fullmatch(r'CVSS:[234]\.[01]/[A-Z0-9:/.-]+', text):
                    vectors[text] = origin
                if src['role'] == 'cisa_kev' and 'cisa_original.dateAdded#cp=' in loc and re.fullmatch(
                        r'[0-9]{4}-[0-9]{2}-[0-9]{2}', text):
                    dates[text] = origin
        if cwes:
            item['cwe'] = sorted(cwes)
        if len(scores) == 1:
            (value, origin), = scores.items()
            item['cvss'].update(score=value, source=origin)
            item['sources']['cvss'].append(origin)
        if len(vectors) == 1:
            (value, origin), = vectors.items()
            item['cvss']['vector'] = value
            item['sources']['cvss'].append(origin)
        if len(dates) == 1:
            (value, origin), = dates.items()
            item['kev'] = {'listed': True, 'date': value}
            item['sources']['kev'].append(origin)
        for pair in g['verified_pairs']:
            if pair['cve'] == cve:
                src = by[pair['source_id']]
                item['sources']['cve_id'] += [ref(src, f) for f in src['fragments'] if f['id'] in pair['fragment_ids']]
        affected, fixed = [], {}
        for row in s['article_support']['affected_rows']:
            src = by.get(row['source_id'])
            if not src or src['role'] != 'vendor_advisory' or src['url'] != g['bulletin_url'] or \
                    src['content_truncated'] is not False or row['component'] != s['scope']['target']['product']:
                continue
            frs = [f for f in src['fragments'] if f['id'] in row['fragment_ids']]
            text, origins = ''.join(' ' + f['text'] for f in frs), [ref(src, f) for f in frs]
            named = _cves(text)
            if (named and cve not in named) or not origins or any(row[k] not in text for k in ('component', 'vulnerable', 'fixed')):
                continue
            affected.append({'component': row['component'], 'vulnerable': row['vulnerable'], 'fixed': row['fixed'] or None,
                             'source': origins})
            item['sources']['affected_versions'] += origins
            if row['fixed']:
                fixed[row['fixed']] = True
                item['sources']['fixed_version'] += origins
        if affected:
            item['affected_versions'] = affected
        if len(fixed) == 1:
            item['fixed_version'] = next(iter(fixed))
        else:
            item['sources']['fixed_version'] = []
        rows.append(item)
    scopes = []
    for item in rows:
        values = {r['vulnerable'] for r in item['affected_versions'] or []}
        scopes.append(values.pop() if len(values) == 1 else None)
    scope = scopes[0] if scopes and None not in scopes and len(set(scopes)) == 1 else None
    return {'per_cve_facts': rows, 'group_headline_facts': {
        'cve_count': len(rows), 'products': [s['scope']['target']['product']], 'version_scope': scope,
        'sources': {'cve_count': g['verified_pairs'], 'products': g['verified_pairs'],
                    'version_scope': [o for r in rows for o in r['sources']['affected_versions']] if scope is not None else []}}}


def extend(inp):
    out = copy.deepcopy(inp)
    out['brief'].update(copy.deepcopy(derive(inp)))
    return out
