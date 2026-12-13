"""Independent worker check of a document/4 against its frozen v2.3 snapshot (CONTRACT-v3.1, FACTS7-REVIEW,
ADMISSION-v3.1, c2-context/2, c2-style/2). Written for the worker from the contract text; it does not import the
contract review oracle. Verdicts and codes are compared with the oracle on every v3.1 contract vector
(tests/test_v31_contract.py) and by mutation fuzz (tools/xcheck_contract_v31.py).

Two parts, always in this order:
1. contract_check -- the contract rules in the order of the v3.1 review oracle, so a document the contract rejects is
   rejected with the same first code: context release -> citation numbering -> format gate / editor review -> target
   -> citation membership -> key_facts.cwe (KEV/NVD atoms) -> related_cve -> independent reports -> article admission
   -> support references and basis -> binding fields -> attribution fields/markers/roles -> per leaf (old order, then
   why_it_matters, related_cve): text policy, markers, attributions, finite phrase rules, c2-facts/5 lexical scan and
   exact bindings with location authority and context scope -> literal affected rows.
2. worker_check -- worker-local rules that are stricter than the contract (never weaker): one context source named by
   article_support.context_key, c2-style/1 headline/dek/now/unknowns/attribution rules, status and product key
   facts, frozen cover hint, support units for every paragraph, step, check and action, Azure cloud template,
   why_it_matters basis, context field types, vendor bulletin detector.

Raises Rejected(code, field) with a bounded contract code; never repairs a document.
"""
import json
import re
import unicodedata
from pathlib import Path

from . import facts
from .contexts import ContextRejected, SourceRegistry
from .document3 import (CHECK_FIELDS, CLOUD_KEY, CLOUD_STATE, CLOUD_TEXT, EMPTY_PHRASES, GENERAL_FIELDS, HEADLINE_TEMPLATE,
                        NOW_SIGNAL, Rejected, display_leaves as _leaves3, expected_fixed_in, fragment_of, literal_at,
                        mask, need, sentences)

__all__ = ['Rejected', 'check', 'contract_check', 'worker_check', 'role_allowed', 'leaves', 'expected_cwes',
           'expected_status', 'independent_reports', 'SourceRegistry']

ACTIVE = re.compile(r'<\s*[A-Za-z!/]|\]\(|javascript:', re.I)


def load_role_policy(root=None):
    """c2-attribution-roles (v2.3/attribution-roles.json of the pinned contract): the only source of the role rules.
    The VPS reads the same file; the worker keeps no hand copy. Refuses a file that differs from the pin."""
    import hashlib
    from .schemas import PIN, ContractMismatch, default_schema_dir, read_lf
    name = 'v2.3/attribution-roles.json'
    raw = read_lf(Path(root or default_schema_dir()) / name)
    if 'sha256:' + hashlib.sha256(raw).hexdigest() != PIN['files'].get(name):
        raise ContractMismatch(name)
    return json.loads(raw.decode('utf-8'))


ROLE_POLICY = load_role_policy()
ROLE_POLICY_REVISION = ROLE_POLICY['revision']
ROLE_CLAIMS = {claim: frozenset(roles) for claim, roles in ROLE_POLICY['claims'].items()}
CONTEXT_CLAIMS = tuple(ROLE_POLICY['context']['claims'])
CONTEXT_FIELDS = tuple(ROLE_POLICY['context']['exact_fields'])
CONTEXT_PREFIXES = tuple(ROLE_POLICY['context']['field_prefixes'])
CONTEXT_FORBIDDEN_KINDS = tuple(ROLE_POLICY['context']['forbidden_fact_kinds'])
CWE_ROLES = ('cisa_kev', 'nvd')
REPORT_ROLES = ('vendor_advisory', 'cert_advisory', 'researcher', 'other_official', 'nvd', 'cisa_kev')


def role_allowed(role, claim, field=''):
    """Which source role may support which claim (in which field): attribution-roles.json, exactly as the reference."""
    if role == 'cyberdat_context':
        return claim in CONTEXT_CLAIMS and (field in CONTEXT_FIELDS or field.startswith(CONTEXT_PREFIXES))
    return role in ROLE_CLAIMS.get(claim, ())


def leaves(doc):
    """Displayed leaves: the document/3 order, then why_it_matters[i] and related_cve[i]."""
    out = _leaves3(doc)
    out += [('/why_it_matters/%d' % i, t) for i, t in enumerate(doc.get('why_it_matters', []))]
    out += [('/related_cve/%d' % i, t) for i, t in enumerate(doc.get('related_cve', []))]
    return out


def expected_cwes(snap):
    """CWE atoms with a ledger location in a CISA KEV or NVD source (ledger order, first occurrence)."""
    role = {s['id']: s['role'] for s in snap['sources']}
    out = []
    for f in snap['fact_ledger']:
        if f['kind'] == 'cwe' and any(role[l['source_id']] in CWE_ROLES for l in f['locations']) and f['canonical'] not in out:
            out.append(f['canonical'])
    return out


def expected_status(snap):
    roles = {s['role'] for s in snap['sources']}
    if 'cisa_kev' in roles:
        return 'known_exploited'
    return 'reported' if roles & {'nvd', 'vendor_advisory', 'other_official', 'cert_advisory', 'researcher'} else 'unknown'


def independent_reports(snap, registry):
    """ADMISSION-v3.1: original, reviewed, underived, untruncated reports, one per independence group and report id.
    A source whose origin does not match its registry entry (group, role) -> SOURCE_ORIGIN_INVALID."""
    groups, reports = set(), []
    for s in snap['sources']:
        o = s.get('origin')
        if not o or s['role'] == 'cyberdat_context':
            continue
        e = registry.entry(o['registry_entry'])
        need(e is not None and e['independence_group'] == o['independence_group'] and e['role'] == s['role'], 'SOURCE_ORIGIN_INVALID')
        if not o['reviewed'] or not o['original_reporting'] or o['derived_from_report_ids'] or s.get('content_truncated') is not False:
            continue
        if o['independence_group'] in groups or o['report_id'] in reports:
            continue
        groups.add(o['independence_group'])
        reports.append(o['report_id'])
    return reports


def _folded_contract(text):
    return re.sub(r'\s+', ' ', facts.fold(text))


def _cloud_attr_ok(snap, fields, a):
    sup = snap['article_support']
    return (a['field'].startswith('/what_to_do/') and fields.get(a['field']) == CLOUD_TEXT and sup['context_key'] == CLOUD_KEY
            and sup['cloud_action_state'] == CLOUD_STATE and a['claim'] == 'product_context')


def contract_check(doc, snap, scanner, contexts, registry):
    """The contract rules in the oracle's order. Returns the masked leaves and marker coverage for worker_check."""
    try:
        contexts.verify(snap, lambda v: facts.canonical('name', v))
    except ContextRejected as e:
        raise Rejected(e.code)
    by_id = {s['id']: s for s in snap['sources']}
    ledger = snap['fact_ledger']
    attrs = doc['attributions']
    ref = {}
    for s in doc['sources']:
        ref[s['number']] = s
    need(list(ref) == list(range(1, len(ref) + 1)), 'CITATION_NUMBERING')
    adm = snap['admission']
    need(doc['format'] == ('news_explained' if adm['decision'] == 'article' else 'news_brief'), 'FORMAT_GATE')
    need(adm['decision'] != 'editor_review', 'EDITOR_REVIEW_REQUIRED')
    need(doc['key_facts']['cve'] == snap['topic']['primary_cve'], 'TARGET_MISMATCH', '/key_facts/cve')
    for s in doc['sources']:
        need(s['source_id'] in by_id and set(s['fragment_ids']) <= {f['id'] for f in by_id[s['source_id']]['fragments']},
             'CITATION_UNKNOWN')
    cwes = expected_cwes(snap)
    need(doc['key_facts']['cwe'] == snap['cwes'] == cwes, 'KEY_FACT_CWE_MISMATCH', '/key_facts/cwe')
    cves = {f['canonical'] for f in ledger if f['kind'] == 'cve'}
    for i, cve in enumerate(doc['related_cve']):
        need(cve in cves, 'RELATED_CVE_NOT_IN_EVIDENCE', '/related_cve/%d' % i)
    if snap['topic']['kind'] == 'cve':
        need(doc['related_cve'] == [snap['topic']['primary_cve']], 'RELATED_CVE_SCOPE', '/related_cve')
    reports = independent_reports(snap, registry)
    need(reports == adm['independent_report_ids'], 'SOURCE_ORIGIN_INVALID')
    if adm['decision'] == 'article':
        need(len(reports) >= 2 and bool(adm['reason_codes']) and not adm['downgrade_codes'], 'FORMAT_GATE')
    sup = snap['article_support']
    for k, units in (('why', sup['why_support']), ('check', sup['how_to_check_support']), ('action', sup['action_support'])):
        need(set(adm[k + '_support']) <= {u['id'] for u in units}, 'SUPPORT_UNKNOWN')
    for basis in adm['basis']:
        need(basis['reason'] in adm['reason_codes'] and basis['source_id'] in by_id, 'SUPPORT_UNKNOWN')
        need(set(basis['fragment_ids']) <= {f['id'] for f in by_id[basis['source_id']]['fragments']}, 'SUPPORT_UNKNOWN')
    all_leaves = leaves(doc)
    fields = dict(all_leaves)
    need(all(b['field'] in fields for b in doc['fact_bindings']), 'UNBOUND_FACT')
    for a in attrs:
        fld = a['field']
        need(fld in fields or fld == '/key_facts/status', 'ATTRIBUTION_FIELD', fld)
        need(a['marker'] in ref and ref[a['marker']]['source_id'] == a['source_id']
             and set(a['fragment_ids']) <= set(ref[a['marker']]['fragment_ids']), 'CITATION_UNKNOWN', fld)
        need(role_allowed(by_id[a['source_id']]['role'], a['claim'], fld) or (by_id[a['source_id']]['role'] == 'cyberdat_context'
                                                                              and _cloud_attr_ok(snap, fields, a)),
             'ATTRIBUTION_ROLE', fld)
    attrs_of = {}
    for a in attrs:
        attrs_of.setdefault(a['field'], []).append(a)
    by_fact = {f['id']: f for f in ledger}
    masked, covered = {}, {}
    for field, text in all_leaves:
        need(bool(text.strip()) and '\n' not in text and '\r' not in text and not ACTIVE.search(text)
             and not any(unicodedata.category(c) in ('Cf', 'Cn') for c in text), 'FIELD_TEXT_INVALID', field)
        masked[field], markers, covered[field] = mask(text, ref, field)
        mine = attrs_of.get(field, [])
        need(bool(mine) and all(any(a['marker'] == n for a in mine) for n in markers), 'ATTRIBUTION_MISSING', field)
        f = _folded_contract(text)
        need(not any(p in f for p in EMPTY_PHRASES), 'STYLE_EMPTY_PHRASE', field)
        need(not re.search(r'\bimagin(?:e|ed|ing)\b|\billustration\s*:', f), 'STYLE_HYPOTHETICAL', field)
        need(not re.search(r'\bsuppliers?\b', f), 'STYLE_SUPPLIER', field)
        try:
            spans, failures = scanner.scan(masked[field], ledger, phase_order=True)
        except facts.FactRejected as e:
            raise Rejected(e.code, field)
        if failures:
            raise Rejected(failures[0][1], field)
        bs = [b for b in doc['fact_bindings'] if b['field'] == field]
        got = [(b['start'], b['end'], b['fact_id']) for b in bs]
        need(len(got) == len(set(got)), 'UNBOUND_FACT', field)
        unmatched = list(got)
        for a_, b_, _kind, ids in spans:
            hit = [g for g in unmatched if g[0] == a_ and g[1] == b_ and g[2] in ids]
            need(len(hit) == 1, 'UNBOUND_FACT', field)
            unmatched.remove(hit[0])
        need(not unmatched, 'UNBOUND_FACT', field)
        for bd in bs:
            fact = by_fact[bd['fact_id']]
            need(bd['location_index'] < len(fact['locations']), 'INPUT_CHANGED', field)
            loc = fact['locations'][bd['location_index']]
            src, frag = fragment_of(snap, loc)
            try:
                same = facts.canonical(fact['kind'], literal_at(snap, loc['pointer'])[loc['start']:loc['end']]) == fact['canonical']
            except facts.FactRejected:
                same = False
            need(same, 'INPUT_CHANGED', field)
            need(any(a['source_id'] == src['id'] and frag['id'] in a['fragment_ids'] for a in mine), 'UNBOUND_FACT', field)
            if src['role'] == 'cyberdat_context':
                template = field.startswith('/what_to_do/') and text == CLOUD_TEXT and sup['context_key'] == CLOUD_KEY
                need(fact['kind'] not in CONTEXT_FORBIDDEN_KINDS
                     and (any(role_allowed('cyberdat_context', a['claim'], field) for a in mine) or template),
                     'CONTEXT_SCOPE_DENIED', field)
    for i, row in enumerate(doc.get('affected_table', [])):
        need(any(row['support_id'] == x['id'] and all(row[k] == x[k] for k in ('component', 'vulnerable', 'fixed'))
                 and by_id[x['source_id']]['role'] == 'vendor_advisory' for x in sup['affected_rows']),
             'AFFECTED_ROW_NOT_LITERAL', '/affected_table/%d' % i)
    return masked, covered


def context_scope_ok(field, claim, cfield):
    """Worker-local: which approved context field may support which claim in which document field."""
    if field == '/about_product' or field.startswith('/why_it_matters/'):
        return claim == 'product_context' and cfield in GENERAL_FIELDS
    if field.startswith('/how_to_check/'):
        return claim == 'how_to_check' and cfield in CHECK_FIELDS
    return claim == 'product_context' and field.startswith(CONTEXT_PREFIXES) and cfield in GENERAL_FIELDS


def worker_check(doc, snap, contexts, covered):
    """Worker-local rules, stricter than the contract; run only after contract_check passed."""
    sup = snap['article_support']
    by_id = {s['id']: s for s in snap['sources']}
    try:
        ctx = contexts.verify_key(snap)
    except ContextRejected as e:
        raise Rejected(e.code)
    all_leaves = leaves(doc)
    text_of = dict(all_leaves)
    need(len({s['source_id'] for s in doc['sources']}) == len(doc['sources']), 'CITATION_NUMBERING')
    attrs_of = {}
    for a in doc['attributions']:
        attrs_of.setdefault(a['field'], []).append(a)
    for field, text in all_leaves:
        if field.startswith('/cover/'):
            need(not covered[field], 'COVER_CITATION_IN_TEXT', field)
        for bd in doc['fact_bindings']:
            if bd['field'] == field:
                need(not (set(range(bd['start'], bd['end'])) & covered[field]), 'BINDING_ON_CITATION', field)
    # c2-style/1 rules kept by the worker
    need(not HEADLINE_TEMPLATE.search(doc['headline_hook']), 'STYLE_HEADLINE', '/headline_hook')
    need(1 <= len(sentences(doc['dek'])) <= 2, 'STYLE_DEK', '/dek')
    need(sum(len(re.findall(r'\baccording to\b', t, re.I)) for _f, t in all_leaves) <= 1, 'STYLE_REPEATED_ATTRIBUTION')
    for i, u in enumerate(doc['unknowns']):
        need(len(sentences(u)) == 1, 'STYLE_UNKNOWN_WORLD_ASSERTION', '/unknowns/%d' % i)
    first = sentences(doc['what_happened'][0])
    need(bool(first) and NOW_SIGNAL.search(facts.fold(first[0])) is not None, 'STYLE_NOW', '/what_happened/0')
    need(any(a['claim'] in ('impact', 'exploitation') for a in attrs_of.get('/what_happened/0', [])), 'STYLE_NOW', '/what_happened/0')
    # frozen format, cover hint, key facts
    need(doc['format'] in sup['allowed_formats'], 'FORMAT_GATE')
    need(doc['cover']['template_hint'] in sup['allowed_cover_hints'], 'COVER_HINT_UNSUPPORTED', '/cover/template_hint')
    kf = doc['key_facts']
    need(kf['status'] == expected_status(snap), 'KEY_FACT_STATUS_MISMATCH', '/key_facts/status')
    if kf['status'] == 'known_exploited':
        need(any(a['claim'] == 'exploitation' for a in attrs_of.get('/key_facts/status', [])), 'ATTRIBUTION_MISSING', '/key_facts/status')
    want_product = contexts.display_name(sup['context_key']) if sup['context_key'] else snap['topic']['product']
    need(kf['product'] == want_product, 'KEY_FACT_PRODUCT_MISMATCH', '/key_facts/product')
    if kf['fixed_in'] is not None:
        need(kf['fixed_in'] == expected_fixed_in(sup), 'FIX_SUMMARY_NOT_LITERAL', '/key_facts/fixed_in')
    else:
        need(not sup['affected_rows'], 'FIX_SUMMARY_NOT_LITERAL', '/key_facts/fixed_in')
    # attribution details: omissions, vendor bulletin detector, context field types
    cloud = sup['context_key'] == CLOUD_KEY
    cloud_absent = cloud and sup['cloud_action_state'] == CLOUD_STATE
    for a in doc['attributions']:
        fld, src = a['field'], by_id[a['source_id']]
        if a['claim'] == 'source_limit':
            need(any(u['id'] == a['support_id'] and a['source_id'] in u['sources_reviewed'] for u in sup['omissions']), 'SUPPORT_UNKNOWN', fld)
        if src['role'] == 'vendor_advisory' and src.get('vendor_bulletin') is not None:
            need(src['vendor_bulletin']['detector']['finding_count'] == 0 and not src['content_truncated'], 'ATTRIBUTION_ROLE', fld)
        if src['role'] == 'cyberdat_context':
            cfields = {src['context_provenance']['field_map'][fid] for fid in a['fragment_ids']}
            template = (fld.startswith('/what_to_do/') and text_of.get(fld) == CLOUD_TEXT and cloud_absent
                        and a['claim'] == 'product_context' and cfields <= {'about', 'how_fixes_work'})
            need(template or all(context_scope_ok(fld, a['claim'], cf) for cf in cfields), 'CONTEXT_SCOPE_DENIED', fld)

    def supported(field, unit, claims=None, support_id=False):
        return any(a['source_id'] == unit['source_id'] and set(a['fragment_ids']) <= set(unit['fragment_ids'])
                   and (claims is None or a['claim'] in claims) and (not support_id or a['support_id'] == unit['id'])
                   for a in attrs_of.get(field, []))
    need(len(doc['what_happened']) <= len(sup['paragraph_support']), 'FORMAT_GATE')
    for i, unit in enumerate(sup['paragraph_support'][:len(doc['what_happened'])]):
        need(supported('/what_happened/%d' % i, unit), 'ATTRIBUTION_MISSING', '/what_happened/%d' % i)
    whys = sup['why_support']
    for i, _t in enumerate(doc['why_it_matters']):
        fld = '/why_it_matters/%d' % i
        ctx_ok = ctx is not None and any(a['source_id'] == ctx['id'] and a['claim'] == 'product_context' for a in attrs_of.get(fld, []))
        need(ctx_ok or any(supported(fld, u) for u in whys), 'SUPPORT_UNKNOWN', fld)
    for i, _c in enumerate(doc['related_cve']):
        need(any(a['claim'] == 'cve_identity' for a in attrs_of.get('/related_cve/%d' % i, [])), 'ATTRIBUTION_MISSING', '/related_cve/%d' % i)
    for i, _c in enumerate(kf['cwe']):
        need(any(a['claim'] == 'cwe_identity' for a in attrs_of.get('/key_facts/cwe/%d' % i, [])), 'ATTRIBUTION_MISSING', '/key_facts/cwe/%d' % i)
    steps = {u['id']: u for u in sup['attack_step_support']}
    for i, step in enumerate(doc.get('attack_steps', [])):
        unit = steps.get(step['support_id'])
        need(unit is not None, 'SUPPORT_UNKNOWN', '/attack_steps/%d' % i)
        for part in ('title', 'text'):
            need(supported('/attack_steps/%d/%s' % (i, part), unit, {'attack_mechanism'}, True), 'ATTACK_STEP_UNSUPPORTED',
                 '/attack_steps/%d/%s' % (i, part))
    rows = {u['id']: u for u in sup['affected_rows']}
    for i, row in enumerate(doc.get('affected_table', [])):
        unit = rows[row['support_id']]
        for k in ('component', 'vulnerable', 'fixed'):
            fld = '/affected_table/%d/%s' % (i, k)
            need(any(a['source_id'] == unit['source_id'] and a['claim'] in ('affected_versions', 'fix') and a['support_id'] == row['support_id']
                     for a in attrs_of.get(fld, [])), 'ATTRIBUTION_MISSING', fld)
    checks = {u['id']: u for u in sup['how_to_check_support']}
    for i, c in enumerate(doc['how_to_check']):
        unit = checks.get(c['support_id'])
        need(unit is not None, 'SUPPORT_UNKNOWN', '/how_to_check/%d' % i)
        need(supported('/how_to_check/%d/text' % i, unit, {'how_to_check'}, True), 'ATTRIBUTION_MISSING', '/how_to_check/%d/text' % i)
    actions = {u['id']: u for u in sup['action_support']}
    for i, item in enumerate(doc['what_to_do']):
        fld = '/what_to_do/%d' % i
        if item['kind'] == 'cloud_action_unknown':
            need(cloud_absent and item['text'] == CLOUD_TEXT, 'CLOUD_ACTION_UNSUPPORTED', fld)
        else:
            need(not cloud or sup['cloud_action_state'] == 'stated', 'CLOUD_ACTION_UNSUPPORTED', fld)
            unit = actions.get(item['support_id'])
            need(unit is not None, 'SUPPORT_UNKNOWN', fld)
            need(supported(fld + '/text', unit, {'fix', 'workaround'}, True), 'ATTRIBUTION_MISSING', fld + '/text')
    if cloud_absent:
        need(len(doc['what_to_do']) == 1 and doc['what_to_do'][0]['kind'] == 'cloud_action_unknown', 'CLOUD_ACTION_UNSUPPORTED', '/what_to_do')
    return True


def check(doc, snap, scanner, contexts, registry=None):
    """Raise Rejected for the first violation (contract rules first); True when every worker-side check passes."""
    _masked, covered = contract_check(doc, snap, scanner, contexts, registry or contexts.registry)
    return worker_check(doc, snap, contexts, covered)
