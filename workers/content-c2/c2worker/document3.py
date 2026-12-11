"""Independent worker check of a document/3 against its frozen v2.2 snapshot (ARTICLE-v3, FACT-CHECK-v6, CONTEXT-v1,
c2-style/1). Written for the worker from the contract text; it does not import the contract review oracle. Its
verdicts and codes are compared with the oracle on every contract vector in tests/test_v3_contract.py.

Order (FACT-CHECK-v6 "Validation and error order"; schemas/hashes/ledger rebuild are done before, in validate.py):
context integrity -> citation numbering/membership -> per leaf: text policy, citation syntax/binding, empty
phrases/supplier/hypothetical -> headline/dek/repeated attribution/unknowns/STYLE_NOW -> frozen format/cover/card ->
attribution roles and context scope -> required attributions, support units, literal table/fix summary, checks,
actions, cloud template -> per leaf: c2-facts/5 lexical scan (markers masked) and exact bindings with location
authority -> leftover bindings.

Raises Rejected(code, field) with a bounded contract code; never repairs a document.
"""
import re
import unicodedata

from . import facts
from .contexts import ContextRejected

ROLE_CLAIMS = {
    'exploitation': {'cisa_kev'}, 'affected_versions': {'vendor_advisory'}, 'fix': {'vendor_advisory'},
    'workaround': {'vendor_advisory'}, 'vulnerability_description': {'nvd', 'vendor_advisory'},
    'impact': {'nvd', 'vendor_advisory'}, 'attack_mechanism': {'nvd', 'vendor_advisory'},
    'cve_identity': {'nvd', 'vendor_advisory', 'cisa_kev', 'other_official'}, 'cwe_identity': {'nvd', 'vendor_advisory'},
    'product_context': {'nvd', 'vendor_advisory'}, 'how_to_check': {'vendor_advisory'},
    'source_limit': {'cisa_kev', 'nvd', 'vendor_advisory', 'other_official'}}
CONTEXT_NEVER = {'affected_versions', 'fix', 'workaround', 'impact', 'exploitation', 'cve_identity', 'cwe_identity',
                 'attack_mechanism'}
GENERAL_FIELDS = {'about', 'why_it_matters', 'how_fixes_work'}
CHECK_FIELDS = {'check_version', 'check_exposure', 'after_patching'}
GENERIC_PREFIXES = ('/headline_hook', '/dek', '/tldr/', '/key_facts/product', '/what_happened/', '/cover/')
CLOUD_KEY = 'azure-api-management'
CLOUD_TEXT = 'Microsoft has not said whether customers need to act'
CLOUD_STATE = 'not_stated_in_frozen_vendor_sources'
# c2-style/1 STYLE_EMPTY_PHRASE: the complete versioned list of ARTICLE-v3 (case/ASCII-whitespace variants match)
EMPTY_PHRASES = ('a reader can compare', 'to determine if they are at risk', 'to determine whether they are at risk',
                 'to find out whether you are at risk', 'check the supplier', 'consult the supplier',
                 'refer to the supplier', 'users should remain vigilant', 'it is important to stay informed',
                 'this highlights the importance of', 'follow best practices', 'check the vendor website',
                 "check the vendor's website")
TOP = ('headline_hook', 'dek', 'tldr', 'key_facts', 'what_happened', 'attack_steps', 'affected_table', 'how_to_check',
       'what_to_do', 'unknowns', 'about_product', 'cover')
CONTROL = {'schema', 'format', 'sources', 'attributions', 'fact_bindings', 'support_id', 'kind', 'status', 'template_hint'}
MARKER = re.compile(r'\[([1-9][0-9]?)\]')
HEADLINE_TEMPLATE = re.compile(r'\bvulnerabilit(?:y|ies)\s+(?:in|of|affecting)\b', re.I)
NOW_SIGNAL = re.compile(r'exploit(?:ed|ation)|\b(?:can|could|may|allows?|lets?)\b.*\b(?:access|control|take over|expose|'
                        r'bypass|execute|disrupt|steal|alter|leak|compromise|put|give)\b')
ACTIVE = re.compile(r'<\s*[A-Za-z!/]|\]\(|javascript:', re.I)


class Rejected(Exception):
    def __init__(self, code, field=None):
        super().__init__(code)
        self.code = code
        self.field = field


def need(ok, code, field=None):
    if not ok:
        raise Rejected(code, field)


def display_leaves(doc):
    """Displayed prose/scalar leaves in schema order as (JSON pointer, text). Control data is not prose."""
    out = []

    def walk(value, ptr, key=None):
        if isinstance(value, str):
            out.append((ptr, value))
        elif isinstance(value, list):
            for i, item in enumerate(value):
                walk(item, '%s/%d' % (ptr, i))
        elif isinstance(value, dict):
            if ptr == '':
                keys = TOP
            elif ptr == '/key_facts':
                keys = ('cve', 'product', 'impact', 'fixed_in', 'cwe')
            elif ptr == '/cover':
                keys = ('hook', 'scene_lines')
            else:
                keys = list(value)
            for k in keys:
                if k in value and k not in CONTROL:
                    walk(value[k], ptr + '/' + k)
    walk(doc, '')
    return out


def sentences(text):
    """c2-style/1 sentences: end at . ! ? followed by whitespace and an uppercase letter, or at the end of the leaf.
    Citation markers are removed first."""
    t = re.sub(r'\[[0-9]+\]', '', text).strip()
    parts, start = [], 0
    for i, c in enumerate(t):
        if c not in '.!?':
            continue
        j = i + 1
        while j < len(t) and t[j].isspace():
            j += 1
        if j == len(t) or (j > i + 1 and t[j].isupper()):
            piece = t[start:i + 1].strip()
            if piece:
                parts.append(piece)
            start = j
    if t[start:].strip():
        parts.append(t[start:].strip())
    return parts


def mask(text, numbers, field):
    """Equal-length ASCII-space masking of valid declared markers. Returns (masked, markers, covered offsets)."""
    chars, markers, covered = list(text), [], set()
    for m in MARKER.finditer(text):
        need(int(m.group(1)) in numbers, 'CITATION_UNKNOWN', field)
        need((m.start() == 0 or text[m.start() - 1] != '[') and (m.end() == len(text) or text[m.end()] != ']'),
             'CITATION_SYNTAX', field)
        markers.append(int(m.group(1)))
        for i in range(m.start(), m.end()):
            covered.add(i)
            chars[i] = ' '
    need(all(c not in '[]' or i in covered for i, c in enumerate(text)), 'CITATION_SYNTAX', field)
    return ''.join(chars), markers, covered


def folded(text):
    return re.sub(r'[ \t\r\n]+', ' ', facts.fold(unicodedata.normalize('NFC', text))).strip()


def context_scope_ok(field, claim, cfield):
    """Which claims an owner-approved context field may authorize in which document field (CONTEXT-v1)."""
    if claim in CONTEXT_NEVER:
        return False
    if field == '/about_product':
        return claim == 'product_context' and (cfield is None or cfield in GENERAL_FIELDS)
    if field.startswith('/how_to_check/'):
        return claim == 'how_to_check' and (cfield is None or cfield in CHECK_FIELDS)
    return claim == 'product_context' and field.startswith(GENERIC_PREFIXES) and (cfield is None or cfield in GENERAL_FIELDS)


def role_ok(role, field, claim, cfield=None, fact_kind=None):
    if role == 'cyberdat_context':
        return fact_kind not in ('version', 'cve', 'cwe') and context_scope_ok(field, claim, cfield)
    return role in ROLE_CLAIMS.get(claim, ())


def expected_status(snap):
    roles = {s['role'] for s in snap['sources']}
    if 'cisa_kev' in roles:
        return 'known_exploited'
    return 'reported' if roles & {'nvd', 'vendor_advisory', 'other_official'} else 'unknown'


def expected_cwes(snap):
    role = {s['id']: s['role'] for s in snap['sources']}
    out = []
    for f in snap['fact_ledger']:
        if f['kind'] == 'cwe' and any(role[l['source_id']] in ('nvd', 'vendor_advisory') for l in f['locations']):
            if f['canonical'] not in out:
                out.append(f['canonical'])
    return out


def expected_fixed_in(support):
    out = []
    for row in support['affected_rows']:
        if row['fixed'] not in out:
            out.append(row['fixed'])
    return out or None


def fragment_of(snap, loc):
    src_index, frag_index = int(loc['pointer'].split('/')[2]), int(loc['pointer'].split('/')[4])
    return snap['sources'][src_index], snap['sources'][src_index]['fragments'][frag_index]


def literal_at(snap, pointer):
    cur = snap
    for part in pointer.split('/')[1:]:
        cur = cur[int(part)] if isinstance(cur, list) else cur[part.replace('~1', '/').replace('~0', '~')]
    return cur


def check(doc, snap, scanner, contexts):
    """Raise Rejected for the first violation; return True when the document passes every worker-side check."""
    support = snap['article_support']
    try:
        ctx = contexts.verify(snap, lambda v: facts.canonical('name', v))
    except ContextRejected as e:
        raise Rejected(e.code)
    by_id = {s['id']: s for s in snap['sources']}
    leaves = display_leaves(doc)
    text_of = dict(leaves)
    numbers = [s['number'] for s in doc['sources']]
    need(numbers == list(range(1, len(numbers) + 1)), 'CITATION_NUMBERING')
    need(len({s['source_id'] for s in doc['sources']}) == len(numbers), 'CITATION_NUMBERING')
    ref = {s['number']: s for s in doc['sources']}
    for s in doc['sources']:
        need(s['source_id'] in by_id and set(s['fragment_ids']) <= {f['id'] for f in by_id[s['source_id']]['fragments']},
             'CITATION_UNKNOWN')
    attrs = doc['attributions']
    attrs_of = {}
    for a in attrs:
        attrs_of.setdefault(a['field'], []).append(a)
    masked, covered = {}, {}
    # ---- per leaf: text policy, citations, finite phrase rules
    for field, text in leaves:
        need(text.strip() != '', 'FIELD_TEXT_INVALID', field)
        need('\r' not in text and '\n' not in text and not ACTIVE.search(text), 'FIELD_TEXT_INVALID', field)
        need(not any(unicodedata.category(c) in ('Cf', 'Cn') for c in text), 'FIELD_TEXT_INVALID', field)
        masked[field], markers, covered[field] = mask(text, ref, field)
        mine = attrs_of.get(field, [])
        need(all(any(a['marker'] == n for a in mine) for n in markers), 'CITATION_UNBOUND', field)
        if field.startswith('/cover/'):
            need(not markers, 'COVER_CITATION_IN_TEXT', field)
        f = folded(text)
        need(not any(p in f for p in EMPTY_PHRASES), 'STYLE_EMPTY_PHRASE', field)
        need(not re.search(r'\bsuppliers?\b', f), 'STYLE_SUPPLIER', field)
        need(not re.search(r'\bimagin(?:e|ed|ing)\b|\billustration\s*:', f), 'STYLE_HYPOTHETICAL', field)
    # ---- document-level style
    need(not HEADLINE_TEMPLATE.search(doc['headline_hook']), 'STYLE_HEADLINE', '/headline_hook')
    need(1 <= len(sentences(doc['dek'])) <= 2, 'STYLE_DEK', '/dek')
    need(sum(len(re.findall(r'\baccording to\b', t, re.I)) for _f, t in leaves) <= 1, 'STYLE_REPEATED_ATTRIBUTION')
    for i, u in enumerate(doc['unknowns']):
        need(len(sentences(u)) == 1, 'STYLE_UNKNOWN_WORLD_ASSERTION', '/unknowns/%d' % i)
    first = sentences(doc['what_happened'][0])
    need(bool(first) and NOW_SIGNAL.search(facts.fold(first[0])) is not None, 'STYLE_NOW', '/what_happened/0')
    # ---- frozen format, cover hint, fact card
    need(doc['format'] in support['allowed_formats'], 'FORMAT_GATE')
    need(doc['cover']['template_hint'] in support['allowed_cover_hints'], 'COVER_HINT_UNSUPPORTED', '/cover/template_hint')
    if doc['format'] == 'news_explained':
        need(len(support['paragraph_support']) >= 2 and len(support['attack_step_support']) >= 3
             and bool(support['affected_rows']) and bool(support['action_support']), 'FORMAT_GATE')
    kf = doc['key_facts']
    need(kf['cve'] == snap['scope']['target']['cve'], 'TARGET_MISMATCH', '/key_facts/cve')
    need(kf['status'] == expected_status(snap), 'KEY_FACT_STATUS_MISMATCH', '/key_facts/status')
    need(kf['product'] == contexts.display_name(support['context_key']), 'KEY_FACT_PRODUCT_MISMATCH', '/key_facts/product')
    need(kf['cwe'] == expected_cwes(snap), 'KEY_FACT_CWE_MISMATCH', '/key_facts/cwe')
    # ---- attribution roles and context scope
    cloud = support['context_key'] == CLOUD_KEY
    cloud_absent = cloud and support['cloud_action_state'] == CLOUD_STATE
    for a in attrs:
        fld = a['field']
        need(fld in text_of or fld == '/key_facts/status', 'ATTRIBUTION_FIELD', fld)
        need(a['marker'] in ref and ref[a['marker']]['source_id'] == a['source_id'], 'CITATION_UNKNOWN', fld)
        need(set(a['fragment_ids']) <= set(ref[a['marker']]['fragment_ids']), 'CITATION_UNKNOWN', fld)
        src = by_id[a['source_id']]
        if src['role'] == 'cyberdat_context':
            cfields = {src['context_provenance']['field_map'][fid] for fid in a['fragment_ids']}
            template = (fld.startswith('/what_to_do/') and text_of.get(fld) == CLOUD_TEXT and cloud_absent
                        and a['claim'] == 'product_context' and cfields <= {'about', 'how_fixes_work'})
            need(template or all(context_scope_ok(fld, a['claim'], cf) for cf in cfields), 'CONTEXT_SCOPE_DENIED', fld)
        else:
            need(role_ok(src['role'], fld, a['claim']), 'ATTRIBUTION_ROLE', fld)
        if a['claim'] == 'source_limit':
            need(any(u['id'] == a['support_id'] and a['source_id'] in u['sources_reviewed'] for u in support['omissions']),
                 'SUPPORT_UNKNOWN', fld)
        if a['claim'] == 'exploitation':
            need(any(s['role'] == 'cisa_kev' for s in snap['sources']), 'ATTRIBUTION_ROLE', fld)
        if src['role'] == 'vendor_advisory':
            need(src['vendor_bulletin']['detector']['finding_count'] == 0 and not src['content_truncated'], 'ATTRIBUTION_ROLE', fld)
    # ---- required attributions and frozen support units
    for field, _t in leaves:
        need(field in attrs_of, 'ATTRIBUTION_MISSING', field)
    if kf['status'] == 'known_exploited':
        need(any(a['claim'] == 'exploitation' for a in attrs_of.get('/key_facts/status', [])), 'ATTRIBUTION_MISSING', '/key_facts/status')
    need(any(a['claim'] in ('impact', 'exploitation') for a in attrs_of.get('/what_happened/0', [])), 'STYLE_NOW', '/what_happened/0')
    need(len(doc['what_happened']) <= len(support['paragraph_support']), 'FORMAT_GATE')

    def supported(field, unit, claims=None, support_id=False):
        return any(a['source_id'] == unit['source_id'] and set(a['fragment_ids']) <= set(unit['fragment_ids'])
                   and (claims is None or a['claim'] in claims) and (not support_id or a['support_id'] == unit['id'])
                   for a in attrs_of.get(field, []))
    for i, unit in enumerate(support['paragraph_support'][:len(doc['what_happened'])]):
        need(supported('/what_happened/%d' % i, unit), 'ATTRIBUTION_MISSING', '/what_happened/%d' % i)
    units = {u['id']: u for u in support['attack_step_support']}
    for i, step in enumerate(doc.get('attack_steps', [])):
        unit = units.get(step['support_id'])
        need(unit is not None, 'SUPPORT_UNKNOWN', '/attack_steps/%d' % i)
        for part in ('title', 'text'):
            need(supported('/attack_steps/%d/%s' % (i, part), unit, {'attack_mechanism'}, True), 'ATTACK_STEP_UNSUPPORTED',
                 '/attack_steps/%d/%s' % (i, part))
    rows = {u['id']: u for u in support['affected_rows']}
    for i, row in enumerate(doc.get('affected_table', [])):
        unit = rows.get(row['support_id'])
        need(unit is not None, 'SUPPORT_UNKNOWN', '/affected_table/%d' % i)
        need(all(row[k] == unit[k] for k in ('component', 'vulnerable', 'fixed')), 'AFFECTED_ROW_NOT_LITERAL', '/affected_table/%d' % i)
        need(by_id[unit['source_id']]['role'] == 'vendor_advisory', 'ATTRIBUTION_ROLE', '/affected_table/%d' % i)
        for k in ('component', 'vulnerable', 'fixed'):
            fld = '/affected_table/%d/%s' % (i, k)
            need(any(a['source_id'] == unit['source_id'] and a['claim'] in ('affected_versions', 'fix') and a['support_id'] == row['support_id']
                     for a in attrs_of.get(fld, [])), 'ATTRIBUTION_MISSING', fld)
    if kf['fixed_in'] is not None:
        need(kf['fixed_in'] == expected_fixed_in(support), 'FIX_SUMMARY_NOT_LITERAL', '/key_facts/fixed_in')
    else:
        need(not support['affected_rows'], 'FIX_SUMMARY_NOT_LITERAL', '/key_facts/fixed_in')
    checks = {u['id']: u for u in support['how_to_check_support']}
    for i, c in enumerate(doc['how_to_check']):
        unit = checks.get(c['support_id'])
        need(unit is not None, 'SUPPORT_UNKNOWN', '/how_to_check/%d' % i)
        need(supported('/how_to_check/%d/text' % i, unit, {'how_to_check'}, True), 'ATTRIBUTION_MISSING', '/how_to_check/%d/text' % i)
    actions = {u['id']: u for u in support['action_support']}
    for i, item in enumerate(doc['what_to_do']):
        fld = '/what_to_do/%d' % i
        if item['kind'] == 'cloud_action_unknown':
            need(cloud_absent and item['text'] == CLOUD_TEXT, 'CLOUD_ACTION_UNSUPPORTED', fld)
        else:
            need(not cloud or support['cloud_action_state'] == 'stated', 'CLOUD_ACTION_UNSUPPORTED', fld)
            unit = actions.get(item['support_id'])
            need(unit is not None, 'SUPPORT_UNKNOWN', fld)
            need(supported(fld + '/text', unit, {'fix', 'workaround'}, True), 'ATTRIBUTION_MISSING', fld + '/text')
    if cloud_absent:
        need(len(doc['what_to_do']) == 1 and doc['what_to_do'][0]['kind'] == 'cloud_action_unknown', 'CLOUD_ACTION_UNSUPPORTED', '/what_to_do')
    # ---- c2-facts/5 lexical scan per leaf (markers masked) and exact bindings with location authority
    ledger = snap['fact_ledger']
    by_fact = {f['id']: f for f in ledger}
    microsoft = facts.canonical('name', 'Microsoft')
    for field, text in leaves:
        try:
            spans, failures = scanner.scan(masked[field], ledger, phase_order=True)
        except facts.FactRejected as e:
            raise Rejected(e.code, field)
        if failures:
            raise Rejected(failures[0][1], field)   # the first failure the reference raises (phase order)
        mine = [b for b in doc['fact_bindings'] if b['field'] == field]
        got = [(b['start'], b['end'], b['fact_id']) for b in mine]
        need(len(got) == len(set(got)), 'UNBOUND_FACT', field)
        unmatched = list(got)
        for a, b, _kind, ids in spans:
            hit = [g for g in unmatched if g[0] == a and g[1] == b and g[2] in ids]
            need(len(hit) == 1, 'UNBOUND_FACT', field)
            unmatched.remove(hit[0])
        need(not unmatched, 'UNBOUND_FACT', field)
        for bd in mine:
            need(not (set(range(bd['start'], bd['end'])) & covered[field]), 'BINDING_ON_CITATION', field)
            fact = by_fact[bd['fact_id']]
            need(0 <= bd['location_index'] < len(fact['locations']), 'INPUT_CHANGED', field)
            loc = fact['locations'][bd['location_index']]
            src, frag = fragment_of(snap, loc)
            need(any(a['source_id'] == src['id'] and frag['id'] in a['fragment_ids'] for a in attrs_of.get(field, [])),
                 'UNBOUND_FACT', field)
            try:
                same = facts.canonical(fact['kind'], literal_at(snap, loc['pointer'])[loc['start']:loc['end']]) == fact['canonical']
            except facts.FactRejected:
                same = False
            need(same, 'INPUT_CHANGED', field)
            if src['role'] == 'cyberdat_context':
                need(fact['kind'] not in ('version', 'cve', 'cwe'), 'CONTEXT_SCOPE_DENIED', field)
                template = (field.startswith('/what_to_do/') and text == CLOUD_TEXT and fact['kind'] == 'name'
                            and fact['canonical'] == microsoft and cloud_absent)
                cfield = src['context_provenance']['field_map'][frag['id']]
                need(template or any(context_scope_ok(field, a['claim'], cfield) for a in attrs_of.get(field, [])),
                     'CONTEXT_SCOPE_DENIED', field)
    need(all(b['field'] in text_of for b in doc['fact_bindings']), 'UNBOUND_FACT')
    _ = ctx
    return True
