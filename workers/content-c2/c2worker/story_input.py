"""c2-facts/12 story support: the worker's independent copy of the VPS derivation (CDCA_C2_Story_Input::support and
CDCA_C2_Story_Derivation, VPS 439f1da3, release c2-story-20261215.6) of evidence_snapshot.story_support from the frozen
snapshot; the tables come from the contract's derivation-policy.json, the vector/score/mechanism/type helpers are the
contract oracle derivation_reference.py.

The VPS freezes story_support and checks it again before it accepts a result (STORY-v4: "derivation is verified before
freeze and again before result acceptance"). The worker recomputes it from the same snapshot before it writes anything:
a job whose frozen package differs (INPUT_CHANGED) or whose admission is not 'article' (ARTICLE_EVIDENCE_INSUFFICIENT)
is refused instead of generated. The same function turns reviewed 2.3 fixtures into 2.4 inputs for offline tests.

Release .3 fixed the defect of .1/.2 (cvss = "3.1", the vector version): vectors are scored by the FIRST equations.
`cvss_from_vector()` still guards inputs frozen by an older VPS.
"""
import hashlib
import json
import re

from . import facts
from .story_contract import Contract

ROLE_CLAIM = {'happened': 'vulnerability_description', 'attack': 'attack_mechanism', 'action': 'fix'}
NVD_SCORE = re.compile(r'\bCVSS\b\s*(?:base\s*)?(?:score\s*)?[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)(?![0-9.])', re.I)
CVSS_VECTOR = re.compile(r'\bCVSS:(\d\.\d)/AV:', re.I)


def number(raw):
    """Canonical plain number as the VPS freezes it (CDCA_C2_Facts::canonical('number'): no unit tag)."""
    v = facts.canonical('number', raw)
    return v[:-len('|scalar')] if v.endswith('|scalar') else v


class StoryInputError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def need(ok, code):
    if not ok:
        raise StoryInputError(code)


def cwes(s):
    roles = {x['id']: x['role'] for x in s['sources']}
    out = []
    for f in s['fact_ledger']:
        if f['kind'] != 'cwe':
            continue
        for loc in f['locations']:
            if roles.get(loc['source_id'], '') in (('cisa_kev', 'nvd', 'vendor_advisory') if 'derivation_policy' in s else ('cisa_kev', 'nvd')):
                if f['canonical'] not in out:
                    out.append(f['canonical'])
                break
    return out


def reports(s, registry, cna_owner=None):
    """Original reviewed reports, one per independence group (CDCA_C2_Input31::reports)."""
    entries = {e['id']: e for e in registry['entries']}
    reps, groups = [], []
    for x in s['sources']:
        o = x.get('origin')
        if not o or x['role'] == 'cyberdat_context':
            continue
        e = entries.get(o['registry_entry']) or registry.get('offline_roles', {}).get(o['registry_entry'])
        if e is not None and e['role'] == 'cve_record' and x.get('cna_record') and cna_owner is not None:
            # a record of the CVE Program speaks for the vendor that is its own CNA (identity/cna-owners.json)
            owner = cna_owner(x['cna_record'], s['scope']['target']['vendor'])
            need(owner is not None, 'SOURCE_ORIGIN_INVALID')
            e = {'independence_group': owner['independence_group'], 'role': 'vendor_advisory'}
        need(e is not None and e['independence_group'] == o['independence_group'] and e['role'] == x['role'], 'SOURCE_ORIGIN_INVALID')
        if not o['reviewed'] or not o['original_reporting'] or o['derived_from_report_ids'] or x['content_truncated'] is not False:
            continue
        if o['independence_group'] in groups or o['report_id'] in reps:
            continue
        groups.append(o['independence_group'])
        reps.append(o['report_id'])
    return reps


def _empty(v):
    """PHP empty(): null, '', '0', 0 and [] are empty."""
    return v in (None, '', '0', 0, []) 


def jhash(x):
    """CDCA_C2_JSON::hash: SHA256 of the canonical JSON (sorted keys, no spaces, UTF-8)."""
    return hashlib.sha256(json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def omissions(s, fct, policy, rules=None, undisclosed=False):
    """CDCA_C2_Story_Derivation::omissions: reviewed omission ids whose topic names an empty fact field, then one
    deterministic record per remaining empty field."""
    srcs = [x for x in s['sources'] if x['role'] != 'cyberdat_context' and x['content_truncated'] is False]
    ids = [x['id'] for x in srcs]
    h = jhash(srcs)
    out = []
    for u in s['article_support']['omissions']:
        for key, pat in policy['omission_topics'].items():
            if re.search(pat, u['topic'], re.I) and _empty(fct.get(key)):
                out.append({'id': u['id'], 'fact_key': key, 'topic': u['topic'], 'sources_reviewed': ids, 'sources_sha256': h})
                break
    for key, topic in (('affected_count', 'number of affected deployments'), ('actor', 'attacker identity'),
                       ('attack_vector', 'attack vector'), ('fixed_versions', 'fixed versions'), ('cvss', 'CVSS score')):
        if rules is not None and key == 'fixed_versions':
            continue                                  # /2: unknown only when the server listed it (article_support.omissions)
        if _empty(fct.get(key)) and not any(u['fact_key'] == key for u in out) and ids:
            out.append({'id': 'OM%d' % (len(out) + 1), 'fact_key': key, 'topic': topic, 'sources_reviewed': ids, 'sources_sha256': h})
    if rules is not None:
        if ids and undisclosed:
            out.append({'id': 'OM%d' % (len(out) + 1), 'fact_key': 'attack_details', 'topic': rules['attack_details']['topic'],
                        'sources_reviewed': ids, 'sources_sha256': h})
        out.sort(key=lambda u: rules['omission_order'].index(u['fact_key']))
    return out


IDENTIFIER_HOSTS = {'drupal': ('www.drupal.org', 'drupal.org', 'classic.drupal.org'), 'vates': ('docs.vates.tech',)}
XEN_PAIR = re.compile(r'^before (\d+(?:\.\d+)+) \(stable\) and (\d+(?:\.\d+)+) \(latest\)$')


def identifiers(s, contract):
    """CDCA_C2_Story_Input::identifiers (VPS ad67b8ab, release .4): the name_type identifier entries appended to the
    frozen ledger - the uppercase advisory_id of a complete Drupal/Vates vendor_advisory (exact host, path basename,
    target CVE in a fragment) and exact "user 1" occurrences in complete approved context fragments."""
    from urllib.parse import urlsplit
    pattern = contract.policy['identifier_patterns'].get(s['topic'].get('vendor_id'))
    if not pattern:
        return []
    out = {}
    base = sum(1 for f in s['fact_ledger'] if f.get('name_type') != 'identifier')
    cve = s['scope']['target']['cve']

    def entry(value):
        if value not in out:
            out[value] = {'id': 'F%d' % (base + len(out) + 1), 'kind': 'name', 'name_type': 'identifier',
                          'canonical': facts.canonical('name', value), 'aliases': [value], 'locations': []}
        return out[value]
    for i, src in enumerate(s['sources']):
        if src['content_truncated'] is not False or src['role'] not in ('vendor_advisory', 'cyberdat_context'):
            continue
        if src['role'] == 'vendor_advisory':
            vb = src.get('vendor_bulletin') or {}
            value = (vb.get('advisory_id') or '').upper()
            url = vb.get('final_url') or ''
            try:
                parts = urlsplit(url)
                host = (parts.hostname or '').lower()
                path = parts.path or ''
            except ValueError:
                continue
            if host not in IDENTIFIER_HOSTS[s['topic']['vendor_id']] or not url.startswith('https://') \
                    or path.rstrip('/').rsplit('/', 1)[-1].upper() != value or not re.fullmatch('(?:%s)' % pattern, value) \
                    or value == 'USER 1':
                continue
            if cve is None or not any(re.search(r'(?<![\w-])' + re.escape(cve) + r'(?![\w-])', f['text'], re.I) for f in src['fragments']):
                continue
            entry(value)['locations'].append({'source_id': src['id'], 'pointer': '/sources/%d/vendor_bulletin/advisory_id' % i,
                                              'start': 0, 'end': len(value)})
            continue
        for j, fr in enumerate(src['fragments']):
            for m in re.finditer(pattern, fr['text']):
                if m[0] != 'user 1':
                    continue
                entry(m[0])['locations'].append({'source_id': src['id'], 'pointer': '/sources/%d/fragments/%d/text' % (i, j),
                                                 'start': m.start(), 'end': m.end()})
    return list(out.values())


def support(s, contract, approved_terms=()):
    """story_support for the snapshot s (2.3/2.4 shape with article_support and source origins), as
    CDCA_C2_Story_Input::support of VPS 439f1da3 (release c2-story-20261215.6, derivation-policy c2-story-derivation/1)."""
    contract.use(s)
    v2 = contract.gref.R if contract.rules is not None else None
    dp = contract.derivation
    d = contract.dref
    cve = s['scope']['target']['cve']
    fct = {'cve': cve, 'kev_date': None, 'cvss': None, 'affected_table': [], 'cwe': [], 'fixed_versions': [],
           'affected_count': None, 'actor': None, 'attack_vector': None}
    origins = {k: [] for k in fct}
    entities, types, impact = [], [], []
    mech_origins, action_origins = [], []
    flags = {'happened': False, 'attack': False, 'action': False}
    scores, dates = {}, {}
    for f in s['fact_ledger']:
        if f['kind'] == 'name':
            entities += f['aliases']
    for src in s['sources']:
        if src['role'] == 'cyberdat_context' or src['content_truncated'] is not False:
            continue
        for fr in src['fragments']:
            t = fr['text']
            if not t.strip().startswith('{') and re.search(r'vulnerab|impact|allow|execut|bypass|expos|take.over|scripting|spoof|privileg', t, re.I):
                impact.append(t)
            origin = {'source_id': src['id'], 'fragment_ids': [fr['id']]}
            if cve is not None and cve in t.upper():
                origins['cve'].append(origin)
            if src['role'] == 'cisa_kev' and re.search('dateAdded', fr.get('locator') or '', re.I):
                m = re.search(r'\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b', t)
                if m:
                    try:
                        dates.setdefault(facts.canonical('date', m[0]), []).append(origin)
                    except facts.FactRejected:
                        pass                          # a malformed date cannot become a rendered fact
            if src['role'] == 'nvd':
                v = re.search(r'CVSS:3\.[01]/[A-Z0-9:/]+', t)
                if v and d.vector(v[0]) is not None:
                    av = re.search(r'(?:^|/)AV:([NALP])(?:/|$)', v[0])
                    if av:
                        fct['attack_vector'] = {'N': 'network', 'A': 'adjacent', 'L': 'local', 'P': 'physical'}[av[1]]
                        origins['attack_vector'].append(origin)
                for sc in d.scores(t):
                    scores.setdefault(sc, []).append(origin)
            for typ, pat in dp['impact_patterns'].items():
                if src['role'] in ('nvd', 'vendor_advisory', 'cert_advisory', 'researcher') and re.search(pat, t, re.I):
                    types.append(typ)
            mech = v2 is None and d.mechanism(src['role'], src['content_truncated'], t)
            if mech:
                flags['attack'] = flags['happened'] = True
                mech_origins.append(origin)
            if v2 is None and src['role'] == 'vendor_advisory' and re.search(dp['directive_pattern'], t, re.I):
                flags['action'] = True
                action_origins.append(origin)
            for key, pat in dp['fact_labels'].items():
                m = re.search(pat, t, re.I)
                if m:
                    fct[key] = m[1].strip()
                    origins[key].append(origin)
            for group, flag in (('paragraph_support', 'happened'), ('attack_step_support', 'attack'), ('action_support', 'action')) if v2 is None else ():
                for u in s['article_support'][group]:
                    if (flag != 'attack' or mech) and u['source_id'] == src['id'] and fr['id'] in u['fragment_ids'] and \
                            contract.citation(t, [t], ROLE_CLAIM[flag], src['role']) == 'PASS':
                        flags[flag] = True
    if v2 is not None:
        try:
            mech_origins, action_origins = contract.gref.mechanism_origins(s), contract.gref.action_origins(s)
        except ValueError as e:
            raise StoryInputError(str(e))
        flags = {'happened': bool(mech_origins), 'attack': bool(mech_origins), 'action': bool(action_origins)}
        # a fixed release inside the affected range of its own branch: the row contradicts itself
        need(not contract.gref.rows_contradict(s['article_support']['affected_rows'], [
            f['text'] for x in s['sources'] if x['role'] == 'vendor_advisory' and x['content_truncated'] is False for f in x['fragments']]), 'AFFECTED_ROW_NOT_LITERAL')
    by_id = {x['id']: x for x in s['sources']}
    for row in s['article_support']['affected_rows']:
        src = by_id.get(row['source_id'])
        need(src is not None and src['role'] == 'vendor_advisory' and src['content_truncated'] is False, 'ATTRIBUTION_ROLE')
        text = ' '.join(f['text'] if f['id'] in row['fragment_ids'] else '' for f in src['fragments'])
        for k in ('component', 'vulnerable', 'fixed'):
            need(row[k] != '' and row[k] in text, 'AFFECTED_ROW_NOT_LITERAL')
        for v in re.findall(r'(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w.])', row['fixed']):
            if v in fct['fixed_versions']:
                continue
            for fr in src['fragments']:
                if fr['id'] in row['fragment_ids'] and v in fr['text']:
                    fct['fixed_versions'].append(v)
                    origins['fixed_versions'].append({'source_id': src['id'], 'fragment_ids': [fr['id']]})
                    break
        pair = XEN_PAIR.match(row['vulnerable']) if s['topic'].get('vendor_id') == 'vates' and row['component'] == 'Xen Orchestra' else None
        if pair and row['fixed'] == pair[2] + ' and Xen Orchestra ' + pair[1]:
            # release .4: the two-channel Xen Orchestra row becomes a stable and a latest row, each with its own fix
            for index, branch in ((1, 'stable'), (2, 'latest')):
                fct['affected_table'].append({'component': '%s (%s)' % (row['component'], branch), 'vulnerable': '< ' + pair[index],
                                              'fixed': pair[index]})
                origins['affected_table'].append({'source_id': src['id'], 'fragment_ids': list(row['fragment_ids'])})
            continue
        fct['affected_table'].append({'component': row['component'], 'vulnerable': row['vulnerable'], 'fixed': row['fixed']})
        origins['affected_table'].append({'source_id': src['id'], 'fragment_ids': list(row['fragment_ids'])})
    fct['cwe'] = cwes(s)
    if len(scores) == 1:
        k = next(iter(scores))
        fct['cvss'], origins['cvss'] = str(k), scores[k]
    if len(dates) == 1:
        k = next(iter(dates))
        fct['kev_date'], origins['kev_date'] = str(k), dates[k]
    for c in fct['cwe']:
        hit = next(({'source_id': src['id'], 'fragment_ids': [fr['id']]} for src in s['sources'] if src['role'] in (('cisa_kev', 'nvd') if v2 is None else ('cisa_kev', 'nvd', 'vendor_advisory'))
                    for fr in src['fragments'] if c in fr['text'].upper()), None)
        if hit:
            origins['cwe'].append(hit)
    fct['fixed_versions'] = list(dict.fromkeys(fct['fixed_versions']))
    if fct['fixed_versions']:
        flags['action'] = True
        action_origins += origins['fixed_versions']
    types = d.types(list(dict.fromkeys(types)), fct['cwe'], ' '.join(impact))
    entities = d.entities(entities)
    om_facts = dict(fct)
    if len(scores) > 1:
        om_facts['cvss'] = 'conflicting'
    oms = omissions(s, om_facts, dp, v2, v2 is not None and contract.gref.undisclosed(s, mech_origins))
    fix_origins = []
    if v2 is not None and not fct['fixed_versions']:
        try:
            fix_origins = contract.gref.fix_origins(s)  # "the vendor reports a fix", when no release number is reliable
        except ValueError as e:
            raise StoryInputError(str(e))
    reps = reports(s, contract.registry, contract.gref.cna_owner if contract.gref else None)
    groups = [x['origin']['independence_group'] for x in s['sources'] if x.get('origin') and x['origin']['report_id'] in reps]
    admission = contract.admission(groups, flags['happened'], flags['attack'], flags['action'])
    target = s['scope']['target']
    return {'policy_release': contract.release, 'product': d.product(target.get('vendor') or '', target['product']),
            'attack_types': list(dict.fromkeys(types)), 'facts': fct, 'fact_origins': origins,
            'approved_terms': list(approved_terms), 'mechanism_origins': mech_origins, 'action_origins': action_origins,
            'omissions': oms, 'entity_names': list(dict.fromkeys(entities)), 'admission': admission,
            **({'fix_origins': fix_origins} if fix_origins else {})}


def cvss_from_vector(snapshot, story_support):
    """True when the frozen cvss is only the version label of a CVSS vector (the defect of releases .1/.2). Release .3
    scores vectors by the FIRST equations, so a frozen value that the vector really scores to is a score."""
    value = story_support['facts'].get('cvss')
    if value is None:
        return False
    by_id = {x['id']: x for x in snapshot['sources']}
    for o in story_support['fact_origins'].get('cvss', []):
        for fr in by_id[o['source_id']]['fragments']:
            if fr['id'] in o['fragment_ids']:
                m = CVSS_VECTOR.search(fr['text'])
                full = re.search(r'CVSS:3\.[01]/[A-Z0-9:/]+', fr['text'])
                scored = Contract().dref.vector(full[0]) if full else None
                if m and number(m[1]) == value and scored != value:
                    return True
    return False
