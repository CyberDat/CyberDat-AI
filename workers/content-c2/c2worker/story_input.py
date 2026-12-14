"""c2-facts/9 story support: the worker's independent copy of the VPS derivation (CDCA_C2_Story_Input::support,
VPS 9eee5ab, unchanged in 0ae0f88d except the release name) of evidence_snapshot.story_support from the frozen snapshot.

The VPS freezes story_support and checks it again before it accepts a result (STORY-v4: "derivation is verified before
freeze and again before result acceptance"). The worker recomputes it from the same snapshot before it writes anything:
a job whose frozen package differs (INPUT_CHANGED) or whose admission is not 'article' (ARTICLE_EVIDENCE_INSUFFICIENT)
is refused instead of generated. The same function turns reviewed 2.3 fixtures into 2.4 inputs for offline tests.

Known VPS defect (reported 14.12): the NVD score pattern accepts the vector prefix "CVSS:3.1/AV:N/..." and freezes
cvss = "3.1" (the CVSS version, not a score). `support()` reproduces the VPS exactly (parity); `cvss_from_vector()`
tells the caller when the frozen score is that vector version, so the worker never prints it as a score.
"""
import re

from . import facts
from .story_contract import ATTACK_PATTERNS, Contract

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
            if roles.get(loc['source_id'], '') in ('cisa_kev', 'nvd'):
                if f['canonical'] not in out:
                    out.append(f['canonical'])
                break
    return out


def reports(s, registry):
    """Original reviewed reports, one per independence group (CDCA_C2_Input31::reports)."""
    entries = {e['id']: e for e in registry['entries']}
    reps, groups = [], []
    for x in s['sources']:
        o = x.get('origin')
        if not o or x['role'] == 'cyberdat_context':
            continue
        e = entries.get(o['registry_entry']) or registry.get('offline_roles', {}).get(o['registry_entry'])
        need(e is not None and e['independence_group'] == o['independence_group'] and e['role'] == x['role'], 'SOURCE_ORIGIN_INVALID')
        if not o['reviewed'] or not o['original_reporting'] or o['derived_from_report_ids'] or x['content_truncated'] is not False:
            continue
        if o['independence_group'] in groups or o['report_id'] in reps:
            continue
        groups.append(o['independence_group'])
        reps.append(o['report_id'])
    return reps


def support(s, contract, approved_terms=()):
    """story_support for the snapshot s (2.3/2.4 shape with article_support and source origins)."""
    cve = s['scope']['target']['cve']
    fct = {'cve': cve, 'kev_date': None, 'cvss': None, 'affected_table': [], 'cwe': []}
    origins = {k: [] for k in fct}
    entities, types = [], []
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
            origin = {'source_id': src['id'], 'fragment_ids': [fr['id']]}
            if cve in t.upper():
                origins['cve'].append(origin)
            if src['role'] == 'cisa_kev' and re.search('dateAdded', fr.get('locator') or '', re.I):
                m = re.search(r'\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b', t)
                if m:
                    try:
                        dates.setdefault(facts.canonical('date', m[0]), []).append(origin)
                    except facts.FactRejected:
                        pass                          # a malformed date cannot become a rendered fact
            if src['role'] == 'nvd':
                m = NVD_SCORE.search(t)
                if m:
                    scores.setdefault(number(m[1]), []).append(origin)
            for typ, pat in ATTACK_PATTERNS.items():
                if src['role'] in ('nvd', 'vendor_advisory', 'cert_advisory', 'researcher') and re.search(pat, t, re.I):
                    types.append(typ)
            for group, flag in (('paragraph_support', 'happened'), ('attack_step_support', 'attack'), ('action_support', 'action')):
                for u in s['article_support'][group]:
                    if u['source_id'] == src['id'] and fr['id'] in u['fragment_ids'] and \
                            contract.citation(t, [t], ROLE_CLAIM[flag], src['role']) == 'PASS':
                        flags[flag] = True
    by_id = {x['id']: x for x in s['sources']}
    for row in s['article_support']['affected_rows']:
        src = by_id.get(row['source_id'])
        need(src is not None and src['role'] == 'vendor_advisory' and src['content_truncated'] is False, 'ATTRIBUTION_ROLE')
        text = ' '.join(f['text'] if f['id'] in row['fragment_ids'] else '' for f in src['fragments'])
        for k in ('component', 'vulnerable', 'fixed'):
            need(row[k] != '' and row[k] in text, 'AFFECTED_ROW_NOT_LITERAL')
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
        hit = next(({'source_id': src['id'], 'fragment_ids': [fr['id']]} for src in s['sources'] if src['role'] in ('cisa_kev', 'nvd')
                    for fr in src['fragments'] if c in fr['text'].upper()), None)
        if hit:
            origins['cwe'].append(hit)
    reps = reports(s, contract.registry)
    groups = [x['origin']['independence_group'] for x in s['sources'] if x.get('origin') and x['origin']['report_id'] in reps]
    admission = contract.admission(groups, flags['happened'], flags['attack'] and bool(types), flags['action'])
    return {'policy_release': contract.release, 'product': s['scope']['target']['product'],
            'attack_types': list(dict.fromkeys(types)), 'facts': fct, 'fact_origins': origins,
            'approved_terms': list(approved_terms), 'entity_names': list(dict.fromkeys(entities)), 'admission': admission}


def cvss_from_vector(snapshot, story_support):
    """True when the frozen cvss is only the version of a CVSS vector string in the NVD fragment it came from."""
    value = story_support['facts'].get('cvss')
    if value is None:
        return False
    by_id = {x['id']: x for x in snapshot['sources']}
    for o in story_support['fact_origins'].get('cvss', []):
        for fr in by_id[o['source_id']]['fragments']:
            if fr['id'] in o['fragment_ids']:
                m = CVSS_VECTOR.search(fr['text'])
                if m and number(m[1]) == value:
                    return True
    return False
