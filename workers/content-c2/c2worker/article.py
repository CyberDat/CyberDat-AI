"""document/4 generation for protocol 2.3: frozen-support plan, deterministic assembly, local diagnostics, pipeline.

The model returns prose slots (prompts3). Everything else is built here by code from the frozen job:
  key_facts (cve, status, product, fixed_in, cwe from CISA KEV / NVD atoms only), related_cve (the topic's primary CVE),
  affected_table (literal frozen vendor rows, articles only), the Azure cloud template, attributions (claim by source
  role from the support units each text names as its basis, c2-facts/7 authority incl. CERT and researcher),
  source numbering, [n] markers (end of each cited prose leaf, before the final punctuation), fact bindings.
Attack steps are written only from researcher support units (at least three); otherwise the article has none.
why_it_matters comes from the frozen why_support units and the approved context (generic product consequence only).
No text is invented by code: a field that fails a check goes back to the model in the verify call (the contract allows
exactly plan -> draft -> verify). What still blocks after it is repaired without a model call only from texts that were
already there: an earlier checked text of the field, the frozen server text of its support unit, the product name or a
word-boundary cut of a cover line (Pipeline.local_repair). The final document is checked as a whole by document4 and the
document schema here, and again by validate.validate_result, before anything is submitted.
"""
import copy
import datetime
import json
import re
import time

from . import document3, document4, facts, prompts, prompts3
from .ollama import CallFailed
from .validate import BACKUP, FALLBACK_FOR, PRIMARY

STAGES = ('plan', 'draft', 'verify')
GENERAL = ('about', 'why_it_matters', 'how_fixes_work')
CITED = re.compile(r'^/(dek|tldr/\d+|what_happened/\d+|why_it_matters/\d+|attack_steps/\d+/text|how_to_check/\d+/text|what_to_do/\d+/text|unknowns/\d+|about_product)$')
LIMITS = {'/headline_hook': 110, '/dek': 700, '/key_facts/impact': 300, '/about_product': 1600}
LIMIT_PATTERNS = [(re.compile(r'^/tldr/\d+$'), 450), (re.compile(r'^/what_happened/\d+$'), 1600), (re.compile(r'^/why_it_matters/\d+$'), 1600),
                  (re.compile(r'^/attack_steps/\d+/title$'), 100), (re.compile(r'^/attack_steps/\d+/text$'), 700),
                  (re.compile(r'^/how_to_check/\d+/text$'), 600), (re.compile(r'^/what_to_do/\d+/text$'), 600),
                  (re.compile(r'^/unknowns/\d+$'), 600), (re.compile(r'^/cover/(hook|scene_lines/\d+)$'), 40)]
MARKER_ROOM = 12   # code adds up to a few [n] markers to a cited leaf
# CONTRACT-v3.1 minimum lengths in code points (markers included; the model is asked for more)
MIN_WHAT_HAPPENED_ARTICLE = 120
MIN_WHY = {'news_explained': 100, 'news_brief': 60}
IMPACT_ROLES = ('nvd', 'vendor_advisory', 'cert_advisory', 'researcher')
CVE_ROLES = ('nvd', 'vendor_advisory', 'cisa_kev', 'cert_advisory', 'researcher')



def length_fields(findings):
    """Fields with a length finding (below the minimum or above the limit): a schema failure, not an advisory one."""
    return {f for f, m in findings if m.startswith(('is shorter than the minimum', 'is longer than its limit'))}

class PipelineFailed(Exception):
    def __init__(self, code, stage, retryable=False, detail=None):
        super().__init__(code)
        self.code = code
        self.stage = stage
        self.retryable = retryable
        self.detail = detail or {}


def utc_now(clock=time.time):
    return datetime.datetime.fromtimestamp(int(clock()), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def limit_of(field):
    if field in LIMITS:
        return LIMITS[field]
    for rx, n in LIMIT_PATTERNS:
        if rx.match(field):
            return n
    return None


def min_of(plan, field):
    if field.startswith('/what_happened/') and plan.explained:
        return MIN_WHAT_HAPPENED_ARTICLE
    if field.startswith('/why_it_matters/'):
        return MIN_WHY[plan.brief['allowed_format']]
    return None


def action_claim(unit):
    t = facts.fold(unit['text'])
    return 'fix' if re.search(r'\b(update|upgrade|install|apply|patch|fixed|fix|release|run)\b', t) else 'workaround'


class Plan:
    """What the job allows the document to contain, derived only from the frozen brief/snapshot/article_support."""

    def __init__(self, job, contexts, caps=frozenset()):
        inp = job['input']
        self.caps = caps
        self.job = job
        self.brief = inp['brief']
        self.snap = inp['evidence_snapshot']
        self.support = self.snap['article_support']
        self.contexts = contexts
        self.sources = self.snap['sources']
        self.by_id = {s['id']: s for s in self.sources}
        self.explained = self.brief['allowed_format'] == 'news_explained'
        self.topic = self.snap['topic']
        self.context = next((s for s in self.sources if s['role'] == 'cyberdat_context'), None)
        self.fmap = self.context['context_provenance']['field_map'] if self.context else {}
        self.kev = next((s for s in self.sources if s['role'] == 'cisa_kev'), None)
        sup = self.support
        self.display_name = contexts.display_name(sup['context_key']) if sup['context_key'] else self.topic['product']
        self.cloud_absent = sup['context_key'] == document3.CLOUD_KEY and sup['cloud_action_state'] == document3.CLOUD_STATE
        self.paragraphs = min(3, len(sup['paragraph_support'])) if self.explained else 1
        # attack detail needs original registered researcher evidence (c2-facts/7); 3-5 steps or none
        research = [u for u in sup['attack_step_support'] if self.by_id[u['source_id']]['role'] == 'researcher']
        self.steps = research[:5] if self.explained and len(research) >= 3 else []
        self.rows = list(sup['affected_rows'])[:10] if self.explained else []
        self.why_units = [u for u in sup['why_support'] if self._why_claim(u) is not None][:4]
        self.whys = 2 if (self.explained and len(self.why_units) + (1 if self.context else 0) >= 2) else 1
        self.checks = list(sup['how_to_check_support'])[:8 if self.explained else 3]
        self.actions = [] if self.cloud_absent else list(sup['action_support'])[:8 if self.explained else 3]
        self.omissions = list(sup['omissions'])[:5]
        self.cover_hints = list(sup['allowed_cover_hints'])
        self.numbers = {s['id']: i + 1 for i, s in enumerate(self.sources)}   # prompt view only; final numbers are dense
        self.general = [f['id'] for f in self.context['fragments'] if self.fmap[f['id']] in GENERAL] if self.context else []
        prim = [u for u in sup['paragraph_support'] + sup['why_support'] if self.by_id[u['source_id']]['role'] in IMPACT_ROLES]
        self.impact_unit = prim[0] if prim else None
        self.units, self.basis = [], {}
        for i, u in enumerate(sup['paragraph_support'][:self.paragraphs] if self.explained else sup['paragraph_support'][:1]):
            self._unit('para%d' % (i + 1), 'paragraph', u, self._role_claim(u, i == 0), None)
        for i, u in enumerate(self.why_units):
            self._unit('why%d' % (i + 1), 'why_it_matters', u, self._why_claim(u), None)
        for u in self.steps:
            self._unit(u['id'], 'attack_step', u, 'attack_mechanism', u['id'], text=u['text'])
        for u in self.rows:
            self._unit(u['id'], 'affected_row', u, 'affected_versions', u['id'], component=u['component'],
                       vulnerable=u['vulnerable'], fixed=u['fixed'])
        for u in self.actions:
            self._unit(u['id'], 'action', u, action_claim(u), u['id'], text=u['text'])
        for u in self.checks:
            src = self.by_id[u['source_id']]
            claim = 'how_to_check' if src['role'] == 'vendor_advisory' else None   # context checks only in how_to_check
            self._unit(u['id'], 'check', u, claim, u['id'], text=u['text'])
        for u in self.omissions:
            self.units.append({'key': u['id'], 'what': 'omission', 'topic': u['topic'],
                               'sources_reviewed': [self.numbers[s] for s in u['sources_reviewed']]})
            self.basis[u['id']] = [{'claim': 'source_limit', 'source_id': sid, 'fragment_ids': [f['id'] for f in self.by_id[sid]['fragments']],
                                    'support_id': u['id']} for sid in u['sources_reviewed']]
        if self.general:
            self.units.append({'key': 'context', 'what': 'owner-approved product notes (about, why_it_matters, how_fixes_work): generic product importance only, never the impact of this flaw',
                               'source': self.numbers[self.context['id']]})
            self.basis['context'] = [{'claim': 'product_context', 'source_id': self.context['id'], 'fragment_ids': list(self.general), 'support_id': None}]
        if self.kev is not None:
            self.units.append({'key': 'kev', 'what': 'CISA KEV record (known exploitation)', 'source': self.numbers[self.kev['id']]})
            self.basis['kev'] = [{'claim': 'exploitation', 'source_id': self.kev['id'], 'fragment_ids': [f['id'] for f in self.kev['fragments']], 'support_id': None}]
        self.keys = list(self.basis)
        self.prose_fields = set()
        self.ranges_hint = None

    def _role_claim(self, unit, first):
        role = self.by_id[unit['source_id']]['role']
        if role == 'cisa_kev':
            return 'exploitation'
        if role in IMPACT_ROLES:
            return 'impact' if first else 'vulnerability_description'
        if role == 'cyberdat_context':
            return 'product_context'
        # other_official may support only a source limit (c2-facts/7): bind it to an omission that reviewed it
        om = next((o for o in self.support['omissions'] if unit['source_id'] in o['sources_reviewed']), None)
        return 'source_limit' if om else None

    def _why_claim(self, unit):
        role = self.by_id[unit['source_id']]['role']
        if role == 'cisa_kev':
            return 'exploitation'
        if role in IMPACT_ROLES:
            return 'impact'
        return None

    def _unit(self, key, what, unit, claim, support_id, **extra):
        view = {'key': key, 'what': what, 'source': self.numbers[unit['source_id']], 'fragments': list(unit['fragment_ids'])}
        view.update(extra)
        self.units.append(view)
        if claim == 'source_limit' and support_id is None:
            om = next(o for o in self.support['omissions'] if unit['source_id'] in o['sources_reviewed'])
            support_id = om['id']
        if claim is not None:
            self.basis[key] = [{'claim': claim, 'source_id': unit['source_id'], 'fragment_ids': list(unit['fragment_ids']),
                                'support_id': support_id}]
        else:
            self.basis[key] = []

    def default_basis(self):
        if self.impact_unit is not None:
            return [{'claim': 'impact', 'source_id': self.impact_unit['source_id'], 'fragment_ids': list(self.impact_unit['fragment_ids']), 'support_id': None}]
        if self.kev is not None:
            return list(self.basis['kev'])
        return list(self.basis.get('context', []))


# ---------------------------------------------------------------------------------------------- assembly
def _attr(field, a):
    return {'field': field, 'claim': a['claim'], 'source_id': a['source_id'], 'fragment_ids': list(a['fragment_ids']),
            'support_id': a.get('support_id')}


def _basis_attrs(plan, field, keys, lead=True):
    out = []
    for k in keys or []:
        for a in plan.basis.get(k, []):
            # a context check passage authorizes nothing outside how_to_check; how_to_check claims stay in their field
            if lead and a['claim'] == 'how_to_check':
                continue
            out.append(_attr(field, a))
    if not out:
        out = [_attr(field, a) for a in plan.default_basis()]
    return out


def slots_from(plan, lead, body):
    """Prose slots {field: (text, [attribution seeds])} plus the code-built parts of the document."""
    slots = {}
    slots['/headline_hook'] = [lead['headline_hook']['text'], _basis_attrs(plan, '/headline_hook', lead['headline_hook']['basis'])]
    slots['/dek'] = [lead['dek']['text'], _basis_attrs(plan, '/dek', lead['dek']['basis'])]
    for i, t in enumerate(lead['tldr']):
        slots['/tldr/%d' % i] = [t['text'], _basis_attrs(plan, '/tldr/%d' % i, t['basis'])]
    if plan.impact_unit is not None and lead.get('impact'):
        u = plan.impact_unit
        slots['/key_facts/impact'] = [lead['impact'], [_attr('/key_facts/impact', {'claim': 'impact', 'source_id': u['source_id'],
                                                                                    'fragment_ids': u['fragment_ids'], 'support_id': None})]]
    units = plan.support['paragraph_support']
    for i, p in enumerate(lead['what_happened'][:plan.paragraphs]):
        f = '/what_happened/%d' % i
        own = [_attr(f, plan.basis['para%d' % (i + 1)][0])] if plan.basis.get('para%d' % (i + 1)) else [
            _attr(f, {'claim': plan._role_claim(units[i], i == 0), 'source_id': units[i]['source_id'], 'fragment_ids': units[i]['fragment_ids'], 'support_id': None})]
        extra = [a for a in _basis_attrs(plan, f, p['basis']) if (a['source_id'], a['claim']) != (own[0]['source_id'], own[0]['claim'])]
        if i == 0 and own[0]['claim'] not in ('impact', 'exploitation') and not any(a['claim'] in ('impact', 'exploitation') for a in extra):
            extra += [_attr(f, a) for a in plan.default_basis() if a['claim'] in ('impact', 'exploitation')]
        slots[f] = [p['text'], own + extra]
    whys = [k for k in plan.basis if k.startswith('why')]
    for i, w in enumerate(lead.get('why_it_matters', [])[:plan.whys]):
        f = '/why_it_matters/%d' % i
        seeds = [_attr(f, a) for a in _basis_attrs(plan, f, w['basis'])]
        # a why paragraph needs a frozen why unit (or the approved notes) as its basis
        if not any(a['support_id'] is None and any(a['source_id'] == plan.basis[k][0]['source_id'] for k in whys) for a in seeds) \
                and not any(a['source_id'] == (plan.context or {}).get('id') for a in seeds):
            seeds += [_attr(f, plan.basis[k][0]) for k in whys[:1]] or [_attr(f, a) for a in plan.basis.get('context', [])]
        slots[f] = [w['text'], seeds]
    if plan.steps:
        got = {s['support_id']: s for s in body.get('attack_steps', [])}
        ordered = [got[u['id']] for u in plan.steps] if set(got) == {u['id'] for u in plan.steps} else body.get('attack_steps', [])
        for i, (u, s) in enumerate(zip(plan.steps, ordered)):
            seed = plan.basis[u['id']][0]
            slots['/attack_steps/%d/title' % i] = [s['title'], [_attr('/attack_steps/%d/title' % i, seed)]]
            slots['/attack_steps/%d/text' % i] = [s['text'], [_attr('/attack_steps/%d/text' % i, seed)]]
    for name, units_ in (('how_to_check', plan.checks), ('what_to_do', plan.actions)):
        items = body.get(name, [])
        got = {s['support_id']: s for s in items}
        ordered = [got[u['id']] for u in units_] if set(got) == {u['id'] for u in units_} else items
        for i, (u, s) in enumerate(zip(units_, ordered)):
            f = '/%s/%d/text' % (name, i)
            claim = 'how_to_check' if name == 'how_to_check' else action_claim(u)
            slots[f] = [s['text'], [_attr(f, {'claim': claim, 'source_id': u['source_id'], 'fragment_ids': u['fragment_ids'], 'support_id': u['id']})]]
    items = body.get('unknowns', [])
    got = {s['support_id']: s for s in items}
    ordered = [got[u['id']] for u in plan.omissions] if set(got) == {u['id'] for u in plan.omissions} else items
    for i, (u, s) in enumerate(zip(plan.omissions, ordered)):
        f = '/unknowns/%d' % i
        slots[f] = [s['text'], [_attr(f, a) for a in plan.basis[u['id']]]]
    slots['/about_product'] = [body['about_product'], [_attr('/about_product', a) for a in plan.basis.get('context', [])]
                               or [_attr('/about_product', a) for a in product_basis(plan)]]
    slots['/cover/hook'] = [lead['cover']['hook'], _basis_attrs(plan, '/cover/hook', lead['cover']['basis'])]
    for i, line in enumerate(lead['cover']['scene_lines'][:5]):
        slots['/cover/scene_lines/%d' % i] = [line, _basis_attrs(plan, '/cover/scene_lines/%d' % i, lead['cover']['basis'])]
    return {'slots': slots, 'template_hint': lead['cover']['template_hint']}


def product_basis(plan):
    """Without approved context: about_product from a primary source that may support product_context."""
    for role in ('vendor_advisory', 'nvd', 'researcher'):
        src = next((s for s in plan.sources if s['role'] == role), None)
        if src is not None:
            return [{'claim': 'product_context', 'source_id': src['id'], 'fragment_ids': [f['id'] for f in src['fragments']], 'support_id': None}]
    return []


def _clean(text):
    return ' '.join(str(text).split())


def _fixed_parts(plan, scanner):
    """Code-built leaves: key_facts atoms, table cells, cloud template, status. [(field, text, [attributions])]."""
    snap, out = plan.snap, []
    cve = plan.topic['primary_cve']

    def cve_attr(field, value):
        fact = next((f for f in snap['fact_ledger'] if f['kind'] == 'cve' and f['canonical'] == value), None)
        locs = [l for l in (fact['locations'] if fact else []) if plan.by_id[l['source_id']]['role'] in CVE_ROLES]
        if not locs:
            return []
        loc = sorted(locs, key=lambda l: CVE_ROLES.index(plan.by_id[l['source_id']]['role']))[0]
        frag = document3.fragment_of(snap, loc)[1]['id']
        return [_attr(field, {'claim': 'cve_identity', 'source_id': loc['source_id'], 'fragment_ids': [frag]})]
    if cve is not None:
        out.append(('/key_facts/cve', cve, cve_attr('/key_facts/cve', cve)))
    for i, rc in enumerate(related_cves(plan)):
        out.append(('/related_cve/%d' % i, rc, cve_attr('/related_cve/%d' % i, rc)))
    out.append(('/key_facts/product', plan.display_name, []))   # attributed from its binding location (product_context)
    if plan.rows or plan.support['affected_rows']:
        for i, fixed in enumerate(document3.expected_fixed_in(plan.support) or []):
            row = next(r for r in plan.support['affected_rows'] if r['fixed'] == fixed)
            out.append(('/key_facts/fixed_in/%d' % i, fixed, [_attr('/key_facts/fixed_in/%d' % i, {'claim': 'fix', 'source_id': row['source_id'],
                                                                                                 'fragment_ids': row['fragment_ids'], 'support_id': row['id']})]))
    for i, cwe in enumerate(document4.expected_cwes(snap)):
        fact = next(f for f in snap['fact_ledger'] if f['kind'] == 'cwe' and f['canonical'] == cwe)
        loc = next(l for l in fact['locations'] if plan.by_id[l['source_id']]['role'] in document4.CWE_ROLES)
        out.append(('/key_facts/cwe/%d' % i, cwe, [_attr('/key_facts/cwe/%d' % i, {'claim': 'cwe_identity', 'source_id': loc['source_id'],
                                                                                    'fragment_ids': [document3.fragment_of(snap, loc)[1]['id']]})]))
    for i, row in enumerate(plan.rows):
        for k, claim in (('component', 'affected_versions'), ('vulnerable', 'affected_versions'), ('fixed', 'fix')):
            f = '/affected_table/%d/%s' % (i, k)
            out.append((f, row[k], [_attr(f, {'claim': claim, 'source_id': row['source_id'], 'fragment_ids': row['fragment_ids'], 'support_id': row['id']})]))
    if plan.cloud_absent:
        f = '/what_to_do/0/text'
        seeds = [_attr(f, a) for a in plan.basis[plan.omissions[0]['id']]] if plan.omissions else []
        ctx = [fid for fid in plan.general if plan.fmap[fid] in ('about', 'how_fixes_work')]
        if ctx:
            seeds.append(_attr(f, {'claim': 'product_context', 'source_id': plan.context['id'], 'fragment_ids': ctx}))
        out.append((f, document3.CLOUD_TEXT, seeds))
    return out


def related_cves(plan):
    """related_cve: exactly the primary CVE for a CVE topic; none otherwise (no unscoped CVE from a roundup)."""
    return [plan.topic['primary_cve']] if plan.topic['kind'] == 'cve' and plan.topic['primary_cve'] else []


_CVE_ID = re.compile(r'CVE-\d{4}-\d{4,}')


def card_related_cves(doc, primary_cve):
    """What a card shows under Related CVE: the document's related_cve entries without the task's own primary CVE.
    The wire field keeps contract v3.1 (RELATED_CVE_SCOPE: exactly [primary_cve] for a CVE topic); the card must not
    repeat the primary CVE, so an empty result means the Related CVE line is not shown at all."""
    out = []
    for entry in doc.get('related_cve') or []:
        ids = _CVE_ID.findall(entry)
        if primary_cve and primary_cve.upper() in (i.upper() for i in ids):
            continue
        out.append(entry)
    return out


def _claim_for(plan, field, fact_kind, src, frag_id):
    """The claim with which a source may support a located fact in a field (c2-facts/7 authority), or None."""
    role = src['role']
    if role == 'cyberdat_context':
        if fact_kind in document4.CONTEXT_FORBIDDEN_KINDS:
            return None
        cf = plan.fmap[frag_id]
        for claim in ('product_context', 'how_to_check'):
            if document4.role_allowed(role, claim, field) and document4.context_scope_ok(field, claim, cf):
                return claim
        return None
    if fact_kind == 'cve':
        claim = 'cve_identity'
    elif fact_kind == 'cwe':
        claim = 'cwe_identity'
    elif role == 'cisa_kev':
        claim = 'exploitation'
    elif role == 'other_official':
        claim = 'source_limit'
    elif fact_kind == 'version':
        claim = ('fix' if field.startswith(('/what_to_do/', '/key_facts/fixed_in')) else 'affected_versions') \
            if role == 'vendor_advisory' else 'vulnerability_description'
    elif fact_kind == 'name':
        claim = 'product_context' if role in ('vendor_advisory', 'researcher', 'nvd') else 'vulnerability_description'
    else:
        claim = 'vulnerability_description'
    if claim == 'source_limit':
        return None   # needs an omission support id; never added implicitly
    return claim if document4.role_allowed(role, claim, field) else None


def _location_ok(plan, field, text, fact, loc, attrs):
    src, frag = document3.fragment_of(plan.snap, loc)
    if not any(a['source_id'] == src['id'] and frag['id'] in a['fragment_ids'] for a in attrs):
        return False
    if src['role'] == 'cyberdat_context':
        if fact['kind'] in document4.CONTEXT_FORBIDDEN_KINDS:
            return False
        template = (field.startswith('/what_to_do/') and text == document3.CLOUD_TEXT and plan.cloud_absent
                    and fact['kind'] == 'name' and fact['canonical'] == facts.canonical('name', 'Microsoft'))
        cf = plan.fmap[frag['id']]
        return template or any(document4.role_allowed('cyberdat_context', a['claim'], field)
                               and document4.context_scope_ok(field, a['claim'], cf) for a in attrs)
    return True


def _role_rank(plan, attrs, loc, kind):
    """Prefer a source this field already cites; then the primary records; names also from the product notes."""
    role = plan.by_id[loc['source_id']]['role']
    order = (['nvd', 'vendor_advisory', 'researcher', 'cert_advisory', 'cyberdat_context', 'cisa_kev', 'other_official'] if kind == 'name'
             else ['nvd', 'vendor_advisory', 'cisa_kev', 'cert_advisory', 'researcher', 'other_official', 'cyberdat_context'])
    return (0 if any(a['source_id'] == loc['source_id'] for a in attrs) else 1, order.index(role) if role in order else 9)


def bind_field(plan, scanner, field, text, attrs, add=True):
    """Bindings for one leaf: the scanner's protected spans, each bound to a ledger location that this field's
    attributions cite (with context authority). Missing citations are added from the fact's own frozen location when
    the source role may support a claim in this field. Returns (bindings, problems[(code, excerpt, hint)])."""
    try:
        masked = document3.mask(text, set(range(1, 100)), field)[0] if ('[' in text or ']' in text) else text
    except document3.Rejected as e:
        return [], [(e.code, text[:60], None)]
    try:
        spans, failures = scanner.scan(masked, plan.snap['fact_ledger'])
    except facts.FactRejected as e:
        return [], [('LEXICAL', e.code, None)]
    if failures:
        return [], [('LEXICAL', failures[0][1], None)]
    by_fact = {f['id']: f for f in plan.snap['fact_ledger']}
    out, problems = [], []
    for a, b, _kind, ids in spans:
        fact = by_fact[ids[0]]
        idx = next((i for i, loc in enumerate(fact['locations']) if _location_ok(plan, field, text, fact, loc, attrs)), None)
        if idx is None and add:
            for i, loc in sorted(enumerate(fact['locations']), key=lambda il: _role_rank(plan, attrs, il[1], fact['kind'])):
                src, frag = document3.fragment_of(plan.snap, loc)
                claim = _claim_for(plan, field, fact['kind'], src, frag['id'])
                if claim is None:
                    continue
                attrs.append({'field': field, 'claim': claim, 'source_id': src['id'], 'fragment_ids': [frag['id']], 'support_id': None})
                if _location_ok(plan, field, text, fact, loc, attrs):
                    idx = i
                    break
                attrs.pop()
        if idx is None:
            problems.append(('SOURCE_SCOPE', text[a:b], fact['kind']))
            continue
        out.append({'field': field, 'start': a, 'end': b, 'fact_id': fact['id'], 'location_index': idx})
    return out, problems


def insert_markers(text, numbers):
    if not numbers:
        return text
    tag = ''.join('[%d]' % n for n in numbers)
    m = re.search(r'[.!?]$', text)
    return (text[:m.start()] + ' ' + tag + text[m.start():]) if m else text + ' ' + tag


def denied(plan, field, a, deny):
    """True when an attribution matches a refusal from the VPS pre-check: same field (or any when the refusal names
    none), same claim, same source role."""
    role = plan.by_id[a['source_id']]['role']
    return any((d.get('field') in (None, field)) and d['claim'] == a['claim'] and d['role'] == role for d in deny or ())


def assemble(plan, scanner, parts, deny=None):
    """The complete document/4 from prose slots + code-built parts. Returns (doc, problems{field: [...]}).
    deny: attributions refused by the VPS pre-check ({field, claim, role}); they are left out after pass 1, so the
    markers, the source list and the bindings are built without them (a binding that needed one then fails the check)."""
    leaves = []
    for field, (text, seeds) in parts['slots'].items():
        leaves.append((field, _clean(text), [dict(a) for a in seeds]))
    leaves += [(f, t, [dict(a) for a in s]) for f, t, s in _fixed_parts(plan, scanner)]
    problems = {}
    # pass 1: which sources each leaf cites (adds evidence attributions for located facts)
    attrs_by_field = {}
    for field, text, seeds in leaves:
        attrs_by_field[field] = seeds
        _b, probs = bind_field(plan, scanner, field, text, seeds)
        if probs:
            problems[field] = probs
    if plan.kev is not None:
        attrs_by_field['/key_facts/status'] = [_attr('/key_facts/status', plan.basis['kev'][0])]
    if deny:
        for field in list(attrs_by_field):
            attrs_by_field[field] = [a for a in attrs_by_field[field] if not denied(plan, field, a, deny)]
    used = []
    for s in plan.sources:
        frs = []
        for attrs in attrs_by_field.values():
            for a in attrs:
                if a['source_id'] == s['id']:
                    frs += [f for f in a['fragment_ids'] if f not in frs]
        if frs:
            order = [f['id'] for f in s['fragments']]
            used.append({'source_id': s['id'], 'fragment_ids': sorted(frs, key=order.index)})
    numbers = {}
    for i, u in enumerate(used):
        u['number'] = i + 1
        numbers[u['source_id']] = i + 1
    texts = {}
    for field, text, _seeds in leaves:
        attrs = attrs_by_field[field]
        cited = CITED.match(field) and not (field.startswith('/what_to_do/') and text == document3.CLOUD_TEXT)
        texts[field] = insert_markers(text, sorted({numbers[a['source_id']] for a in attrs})) if cited else text
    # pass 2: bindings on the final text (markers masked); attributions are now fixed
    bindings, attributions = [], []
    for field, _text, _seeds in leaves:
        attrs = attrs_by_field[field]
        b, probs = bind_field(plan, scanner, field, texts[field], attrs, add=False)
        if probs:
            problems.setdefault(field, probs)
        bindings += b
    for field, attrs in attrs_by_field.items():
        for a in attrs:
            attributions.append(dict(a, marker=numbers[a['source_id']]))
    doc = build_doc(plan, texts, parts['template_hint'], used, bindings, attributions)
    return doc, problems


def _set(doc, field, value):
    bits = field.split('/')[1:]
    cur = doc
    for i, b in enumerate(bits[:-1]):
        nxt = bits[i + 1]
        if isinstance(cur, list):
            b = int(b)
            while len(cur) <= b:
                cur.append({} if not nxt.isdigit() else [])
            cur = cur[b]
        else:
            if b not in cur:
                cur[b] = [] if nxt.isdigit() else {}
            cur = cur[b]
    last = bits[-1]
    if isinstance(cur, list):
        idx = int(last)
        while len(cur) <= idx:
            cur.append(None)
        cur[idx] = value
    else:
        cur[last] = value


def build_doc(plan, texts, template_hint, sources, bindings, attributions):
    snap = plan.snap
    doc = {'schema': 'cyberdat-content-document/4', 'format': plan.brief['allowed_format']}
    for field, text in texts.items():
        _set(doc, field, text)
    kf = doc.setdefault('key_facts', {})
    kf['status'] = document4.expected_status(snap)
    kf.setdefault('cve', None)
    kf.setdefault('impact', None)
    kf.setdefault('fixed_in', None)
    kf.setdefault('cwe', [])
    kf = {k: kf.get(k) for k in ('cve', 'status', 'product', 'impact', 'fixed_in', 'cwe')}
    doc['key_facts'] = kf
    for i, u in enumerate(plan.steps):
        if i < len(doc.get('attack_steps', [])):
            doc['attack_steps'][i] = {'support_id': u['id'], 'title': doc['attack_steps'][i]['title'], 'text': doc['attack_steps'][i]['text']}
    for i, row in enumerate(plan.rows):
        cells = doc['affected_table'][i]
        doc['affected_table'][i] = {'support_id': row['id'], 'component': cells['component'], 'vulnerable': cells['vulnerable'], 'fixed': cells['fixed']}
    for i, u in enumerate(plan.checks):
        if i < len(doc.get('how_to_check', [])):
            doc['how_to_check'][i] = {'support_id': u['id'], 'text': doc['how_to_check'][i]['text']}
    if plan.cloud_absent:
        doc['what_to_do'] = [{'kind': 'cloud_action_unknown', 'support_id': None, 'text': document3.CLOUD_TEXT}]
    else:
        doc['what_to_do'] = [{'kind': 'action', 'support_id': u['id'], 'text': doc['what_to_do'][i]['text']}
                             for i, u in enumerate(plan.actions) if i < len(doc.get('what_to_do', []))]
    doc['cover'] = {'hook': doc['cover']['hook'], 'scene_lines': doc['cover']['scene_lines'], 'template_hint': template_hint}
    doc.setdefault('related_cve', [])
    doc['sources'] = [{'number': s['number'], 'source_id': s['source_id'], 'fragment_ids': s['fragment_ids']} for s in sources]
    doc['fact_bindings'] = bindings
    doc['attributions'] = attributions
    order = ['schema', 'format', 'headline_hook', 'dek', 'tldr', 'key_facts', 'why_it_matters', 'what_happened', 'attack_steps',
             'affected_table', 'how_to_check', 'what_to_do', 'unknowns', 'about_product', 'related_cve', 'sources', 'cover',
             'fact_bindings', 'attributions']
    return {k: doc[k] for k in order if k in doc}


# ---------------------------------------------------------------------------------------------- diagnostics
_HINT = {
    'UNKNOWN_NAME': 'is read as a name that is not in the allowed list (rules 4, 4a, 5); use exactly one allowed name or lowercase words',
    'FACT_NOT_IN_EVIDENCE': 'is a value that is not in the allowed values of rule 2; remove it',
    'UNSUPPORTED_FACT_FORMAT': 'uses a form the checker does not accept (number word, ordinal, digits inside a word, relative date); rewrite without it',
    'FACT_AMBIGUOUS': 'can be read as a version or a number; write the word version before it or remove it',
    'ACTIVE_CONTENT': 'contains quotation marks, a link or markup; remove them',
    'SOURCE_SCOPE': 'is supported only by a source that may not support this field (product notes give no versions, impact or fixes; check notes only for how_to_check); remove it here',
    'STYLE_EMPTY_PHRASE': 'contains a banned empty phrase (rule 10)',
    'STYLE_SUPPLIER': 'uses supplier (rule 6)',
    'STYLE_HYPOTHETICAL': 'uses imagine or illustration (rule 9)',
    'STYLE_HEADLINE': 'uses the empty headline pattern vulnerability in/of/affecting; name the consequence',
    'STYLE_DEK': 'must be 1 or 2 sentences',
    'STYLE_NOW': 'the first sentence must state the consequence or exploitation with can/could/allows/lets + take over/access/control/execute/bypass/expose/compromise, or exploited',
    'STYLE_UNKNOWN_WORLD_ASSERTION': 'must be exactly one sentence that begins with The sources do not say',
    'STYLE_REPEATED_ATTRIBUTION': 'do not write according to',
    'FIELD_TEXT_INVALID': 'is empty or contains markup, brackets or invisible characters',
    'CITATION_SYNTAX': 'contains square brackets; remove them (citations are added by code)',
    'TOO_LONG': 'is longer than its limit; shorten it',
    'TOO_SHORT': 'is shorter than the minimum; add the supported detail from the evidence named in its basis (no padding, no repetition, no speculation)',
}


VERSION_ROLE = 'calls a fixed version affected'
_AFFECTED = re.compile(r'\b(?:affected|vulnerable|impacted|exposed)\b', re.I)
_BEFORE = re.compile(r'\b(?:before|prior to|earlier than|below|older than|lower than|up to but not including)\b|<', re.I)


def fixed_versions(plan):
    out = []
    for row in plan.support['affected_rows']:
        for v in re.findall(r'\d+(?:\.\d+)+', row['fixed']):
            if v not in out:
                out.append(v)
    return out


def affected_ranges(plan):
    """The bulletin's own affected ranges (exact table cells), for prompts and findings."""
    out, fixed = [], fixed_versions(plan)
    for row in plan.support['affected_rows']:
        cell = row['vulnerable']
        bad = any(m and not _BEFORE.search(cell[:m.start()]) for m in
                  (re.search(r'(?<![\w.])' + re.escape(v) + r'(?![\w.]*\d)', cell) for v in fixed))
        if not bad and cell not in out:
            out.append(cell)
    return out


def ranges_sentence(plan, scanner):
    """A replacement sentence built only from the exact affected cells, offered only if the scanner accepts it."""
    rr = affected_ranges(plan)
    if not rr:
        return None
    text = 'Affected versions: %s.' % '; '.join(rr)
    try:
        return text if not scanner.diagnose(text, plan.snap['fact_ledger']) else None
    except Exception:
        return None


def version_role_findings(plan, field, text):
    """Worker-local quality check (stricter than the contract): a sentence that calls versions affected or vulnerable
    must not list a fixed version unless a before/prior to qualifier precedes it."""
    out = []
    for sent in document3.sentences(text):
        if not _AFFECTED.search(sent):
            continue
        for v in fixed_versions(plan):
            m = re.search(r'(?<![\w.])' + re.escape(v) + r'(?![\w.]*\d)', sent)
            if m and not _BEFORE.search(sent[:m.start()]):
                hint = plan.ranges_hint or ('copy the affected ranges exactly as the bulletin gives them: %s' % '; '.join(affected_ranges(plan)))
                out.append((field, '%s: %s is a fixed version (the bulletin fixes it), but this sentence calls it affected. '
                                   'Never write a range that ends at a fixed version and never compute an earlier version. '
                                   'Replace the sentence: %s' % (VERSION_ROLE, v, hint)))
                break
    return out


def diagnose(plan, scanner, doc, problems):
    """All findings of an assembled document, per field: [(field, message)]. Local only (verify prompt, local log)."""
    out = []
    leaves = dict(document4.leaves(doc))
    for field, text in leaves.items():
        plain = re.sub(r' ?(\[[0-9]+\])+(?=[.!?]?$)', '', text)
        n = limit_of(field)
        if n is not None and len(text) > n:
            out.append((field, '%s (%d of %d characters)' % (_HINT['TOO_LONG'], len(text), n)))
        lo = min_of(plan, field)
        if lo is not None and len(text) < lo:
            out.append((field, '%s (%d of at least %d characters; write at least %d)' % (_HINT['TOO_SHORT'], len(text), lo, lo + 40)))
        if not plain.strip() or '\n' in plain or document3.ACTIVE.search(plain):
            out.append((field, _HINT['FIELD_TEXT_INVALID']))
        if '[' in plain or ']' in plain:
            out.append((field, _HINT['CITATION_SYNTAX']))
        f = document3.folded(plain)
        if any(p in f for p in document3.EMPTY_PHRASES):
            out.append((field, _HINT['STYLE_EMPTY_PHRASE']))
        if re.search(r'\bsuppliers?\b', f):
            out.append((field, _HINT['STYLE_SUPPLIER']))
        if re.search(r'\bimagin(?:e|ed|ing)\b|\billustration\s*:', f):
            out.append((field, _HINT['STYLE_HYPOTHETICAL']))
        if re.search(r'\baccording to\b', f):
            out.append((field, _HINT['STYLE_REPEATED_ATTRIBUTION']))
        if re.match(r'^/attack_steps/[0-9]+/title$', field) and re.match(r'(use|bypass|execute|send|take|gain|exploit|run|access|upload|inject|craft|obtain|abuse|reach|open|call|submit|log in|create|change|read|write)\b', f):
            out.append((field, 'is an instruction; a step title is a noun phrase that names what happens (for example: Authentication bypass)'))
        m = re.search(r'\b(administrators|site owners|users|customers|admins|owners|teams)\s+should\b[^.]*\byour\b', f)
        if m:
            out.append((field, '%s should ... your mixes persons; write the instruction as an imperative to the reader '
                               '(start the sentence with the verb)' % m.group(1)))
        if field in plan.prose_fields or not re.match(r'^/(key_facts|affected_table|sources)', field):
            out += version_role_findings(plan, field, plain)
        for code, excerpt, _k in problems.get(field, []):
            if code == 'LEXICAL':
                out += lexical_findings(plan, scanner, field, plain)
            elif code == 'SOURCE_SCOPE':
                out.append((field, scope_finding(plan, field, plain, excerpt, _k)))
            else:
                out.append((field, '%s %s' % (excerpt.strip(), _HINT.get(code, 'breaks a rule'))))
    if document3.HEADLINE_TEMPLATE.search(doc['headline_hook']):
        out.append(('/headline_hook', _HINT['STYLE_HEADLINE']))
    if HEADLINE_ACTOR.match(document3.folded(doc['headline_hook'])):
        out.append(('/headline_hook', 'starts with the attacker; lead with the consequence for the product or asset and make '
                                      'the product, the asset or the documented mechanism the subject'))
    out += filler_findings(plan, leaves)
    out += product_name_findings(plan, doc)
    out += repeat_findings(leaves)
    if not 1 <= len(document3.sentences(doc['dek'])) <= 2:
        out.append(('/dek', _HINT['STYLE_DEK']))
    for i, u in enumerate(doc.get('unknowns', [])):
        if len(document3.sentences(u)) != 1 or not u.startswith('The sources do not say '):
            out.append(('/unknowns/%d' % i, _HINT['STYLE_UNKNOWN_WORLD_ASSERTION']))
    first = document3.sentences(doc['what_happened'][0])
    if not first or not document3.NOW_SIGNAL.search(facts.fold(first[0])):
        out.append(('/what_happened/0', _HINT['STYLE_NOW']))
    dedup = []
    for item in out:
        if item not in dedup:
            dedup.append(item)
    return dedup


_GENERIC_PRODUCT = re.compile(r'\bthe (?:software|product|package|platform)\b', re.I)


def product_name_findings(plan, doc):
    """Advisory (draft / verify): why_it_matters and what_happened name the product by its facts name, not the
    software. Only when that name is allowed in the body (prompts3.body_name); never a hard check."""
    name = prompts3.body_name(plan)
    if not name:
        return []
    out = []
    for sec in ('why_it_matters', 'what_happened'):
        paras = doc.get(sec) or []
        for i, t in enumerate(paras):
            m = _GENERIC_PRODUCT.search(t)
            if m:
                out.append(('/%s/%d' % (sec, i), 'writes %s; name the product %s instead (rule 11)' % (m.group(0), name)))
        if paras and not any(name in t for t in paras):
            out.append(('/%s/0' % sec, 'never names the product; write %s once (rule 11, rule 4a)' % name))
    return out


HEADLINE_ACTOR = re.compile(r'(?:(?:unauthenticated|unauthorised|unauthorized|remote|malicious)\s+)*'
                            r'(?:attackers?|hackers?|an attacker|threat actors?|adversar(?:y|ies)|cybercriminals?)\b')
_FILLER = re.compile(r'\b(?:ships|comes|is shipped|is supplied|is delivered)\s+with\b')
_RISK = re.compile(r'vulnerab|flaw|expos|accessib|attack|takeover|take over|exploit|bypass|compromis|unauth|leak')
_NOT_PROSE = re.compile(r'^/(?:key_facts|affected_table|sources|cover)(?:/|$)|^/attack_steps/[0-9]+/title$')
_WORD = re.compile(r"[^\W_]+(?:['.-][^\W_]+)*")
REPEAT_N = 6


def filler_findings(plan, leaves):
    """Sentences that only say what the product ships with (no risk, condition or action) are empty for the reader."""
    out = []
    for field, text in leaves.items():
        if _NOT_PROSE.match(field):
            continue
        for s in document3.sentences(re.sub(r' ?(\[[0-9]+\])+', '', text)):
            f = document3.folded(s)
            if _FILLER.search(f) and not _RISK.search(f):
                out.append((field, '"%s" only says what the product ships with; state the condition that makes it dangerous, '
                                   'or drop the sentence' % s.strip()))
    return out


def _section(field):
    parts = field.strip('/').split('/')
    return '/'.join(parts[:2]) if parts[0] in ('what_happened', 'tldr') else parts[0]


def repeat_findings(leaves):
    """A run of REPEAT_N words that already appeared in another section (each what_happened paragraph and each tldr
    point counts as its own section). Reported on the later field, once per field."""
    seen = {}
    out = []
    for field, text in leaves.items():
        if _NOT_PROSE.match(field):
            continue
        text = re.sub(r' ?(\[[0-9]+\])+', '', text)
        if field == '/what_happened/0':   # the first sentence restates the consequence by design (STYLE_NOW)
            first = document3.sentences(text)
            text = text[len(first[0]):] if first else text
        words = [w.casefold() for w in _WORD.findall(text)]
        sec = _section(field)
        hit = None
        grams = [tuple(words[i:i + REPEAT_N]) for i in range(len(words) - REPEAT_N + 1)]
        for g in grams:
            first = seen.get(g)
            if first is not None and _section(first) != sec and hit is None:
                hit = (first, ' '.join(g))
        for g in grams:
            seen.setdefault(g, field)
        if hit:
            out.append((field, 'repeats "%s" from %s; say it once and give new information here, or shorten' % (hit[1], hit[0])))
    return out


_TOKEN = re.compile(r"[^\W_][\w]*(?:[-.][\w]+)*")
_JOIN = ('the', 'of', 'and')
_VERBS = set('apply block check compare confirm disable enable ensure find install limit look monitor move open patch read remove replace restrict review run secure see update upgrade use verify'.split())


def _chain(plan, text, off):
    """The capitalised chain the scanner reads as one name around offset off: tokens that are capitalised or an
    allowed name, joined by single spaces and the connectors the, of, and. Returns (start, end, tokens)."""
    names = {facts.fold(a) for f in plan.snap['fact_ledger'] if f['kind'] == 'name' for a in f['aliases'] for a in a.split()}
    toks = [(m.start(), m.end(), m.group(0)) for m in _TOKEN.finditer(text)]
    member = lambda w: w[:1].isupper() or facts.fold(w) in names
    i = next((k for k, t in enumerate(toks) if t[0] <= off < t[1] or t[0] >= off), None)
    if i is None:
        return off, off, []
    lo = hi = i
    def step(k, d):
        j = k + d
        if 0 <= j < len(toks) and facts.fold(toks[j][2]) in _JOIN:
            gap = text[min(toks[k][1], toks[j][1]):max(toks[k][0], toks[j][0])]
            if gap == ' ' and 0 <= j + d < len(toks):
                g2 = text[min(toks[j][1], toks[j + d][1]):max(toks[j][0], toks[j + d][0])]
                if g2 == ' ' and member(toks[j + d][2]):
                    return j + d
            return None
        if 0 <= j < len(toks):
            gap = text[min(toks[k][1], toks[j][1]):max(toks[k][0], toks[j][0])]
            if gap == ' ' and member(toks[j][2]):
                return j
        return None
    while (n := step(lo, -1)) is not None:
        lo = n
    while (n := step(hi, 1)) is not None:
        hi = n
    return toks[lo][0], toks[hi][1], [t[2] for t in toks[lo:hi + 1]]


def _names_in(plan, chunk):
    keys = sorted({a for f in plan.snap['fact_ledger'] if f['kind'] == 'name' for a in f['aliases']}, key=len, reverse=True)
    found, rest = [], chunk
    for a in keys:
        m = re.search(r'(?<![\w-])' + re.escape(a) + r'(?![\w-])', rest, re.I)
        if m:
            found.append((m.start(), a))
            rest = rest[:m.start()] + ' ' * len(a) + rest[m.end():]
    return [a for _p, a in sorted(found)], rest


def name_finding(plan, text, off):
    a, b, toks = _chain(plan, text, off)
    chunk = text[a:b]
    names, rest = _names_in(plan, chunk)
    others = [w for w in re.findall(r'[^\W_][\w-]*', rest) if facts.fold(w) not in _JOIN]
    q = json.dumps(chunk, ensure_ascii=False)
    before = re.findall(r'[^\W_][\w-]*', text[:a])
    if before and facts.fold(before[-1]) in facts.MARKERS:
        return ('%s follows the forbidden word %s (rule 6): the checker reads the word after it as a name. Rewrite the '
                'sentence without %s.' % (q, before[-1], before[-1]))
    if len(names) >= 2:
        return ('%s joins the names %s into ONE unknown name (rule 4a). Never connect two names with and, of or the: '
                'give each name its own lowercase noun, or name only one of them.' % (q, ' and '.join(names)))
    if names and others and chunk.startswith(others[0]) and facts.fold(others[0]) in _VERBS:
        return ('%s: the capitalised word %s runs into the name %s (rule 4a). Put the word your between them (%s your %s) '
                'or start the sentence with a different lowercase construction.' % (q, others[0], names[0], others[0], names[0]))
    if names and others:
        return ('%s: the capitalised word %s stands next to the name %s and is read with it as ONE unknown name (rule 4a). '
                'Write %s in lowercase or move it away from the name.' % (q, others[0], names[0], others[0]))
    if others and (len(others[0]) > 1 and (others[0].isupper() or re.search(r'.[A-Z]', others[0]))):
        return '%s contains the unlisted acronym or brand-like word %s (rule 5); remove it or use lowercase words.' % (q, others[0])
    if re.search(r':\s*$', text[:a]):
        return '%s: a capital letter after a colon is read as a name; continue in lowercase (rule 5).' % q
    return '%s is read as a name that is not in the allowed list (rules 4, 5); write it in lowercase or remove it.' % q


def lexical_findings(plan, scanner, field, text):
    """c2-facts/5 problems of one leaf with a concrete cause and fix."""
    ledger = plan.snap['fact_ledger']
    out = []
    for off, code, excerpt in scanner.diagnose(text, ledger):
        if code == 'UNKNOWN_NAME':
            msg = name_finding(plan, text, off)
        else:
            msg = '%s %s' % (json.dumps(excerpt, ensure_ascii=False), _HINT.get(code, 'breaks a rule'))
        if (field, msg) not in out:
            out.append((field, msg))
    if not out:
        out.append((field, 'breaks a writing rule (rules 2 to 7); rewrite it more simply'))
    return out


def scope_finding(plan, field, text, excerpt, kind):
    q = json.dumps(excerpt.strip(), ensure_ascii=False)
    if kind != 'name':
        return '%s %s' % (q, _HINT['SOURCE_SCOPE'])
    paths = sorted(set(re.findall(r'[\w/.-]*[\w-]\.' + re.escape(excerpt.strip()) + r'\b', text, re.I)))
    where = 'how_to_check' if not field.startswith('/how_to_check/') else 'headline_hook, dek, tldr, what_happened, cover and about_product'
    if paths:
        return ('%s is read inside %s, and that name may not appear in this field (its only source is the owner-approved notes '
                'for %s). Delete %s from the text completely and keep the rest of the sentence; say the installer, the update '
                'script or the file instead.' % (q, ', '.join(paths), where, ' and '.join(paths)))
    return '%s may not be named in this field: its only source is the owner-approved notes for %s. Remove it here.' % (q, where)


def plain_fields(doc, editable):
    leaves = dict(document4.leaves(doc))
    return {f: re.sub(r' ?(\[[0-9]+\])+(?=[.!?]?$)', '', leaves[f]) for f in editable if f in leaves}


def editable_fields(plan, parts):
    return [f for f in parts['slots'] if not (f.startswith('/what_to_do/') and plan.cloud_absent)]


def apply_fixes(parts, fixes, editable):
    out = copy.deepcopy(parts)
    for fx in fixes:
        if fx['field'] in editable and fx['field'] in out['slots'] and str(fx['text']).strip():
            out['slots'][fx['field']][0] = fx['text']
    return out


LEAD = re.compile(r'^/(headline_hook|dek|tldr/|key_facts/impact|what_happened/|why_it_matters/|cover/)')


def lead_findings(plan, scanner, lead):
    """Checker findings of the lead alone (after the plan call): sent to the draft call as lead fixes to make."""
    stub = {'about_product': ''}
    parts = slots_from(plan, lead, stub)
    del parts['slots']['/about_product']
    doc, problems = assemble(plan, scanner, parts)
    return [(f, m) for f, m in diagnose(plan, scanner, doc, problems) if LEAD.match(f)]


def plain_lead(plan, lead):
    return {f: t for f, (t, _a) in slots_from(plan, lead, {'about_product': ''})['slots'].items() if LEAD.match(f)}


def lead_fields(plan, lead):
    return [f for f in slots_from(plan, lead, {'about_product': ''})['slots'] if LEAD.match(f)]


def apply_lead_fixes(plan, scanner, parts, fixes, before):
    """Keep a draft-call lead fix only where it removes the field's findings without adding new ones."""
    out = copy.deepcopy(parts)
    kept = []
    for fx in fixes:
        f, text = fx.get('field'), str(fx.get('text', '')).strip()
        if f not in out['slots'] or not LEAD.match(f) or not text:
            continue
        trial = copy.deepcopy(out)
        trial['slots'][f][0] = text
        doc, problems = assemble(plan, scanner, trial)
        now = [m for g, m in diagnose(plan, scanner, doc, problems) if g == f]
        if len(now) < len([m for g, m in before if g == f]) or not now:
            out, kept = trial, kept + [f]
    return out, kept


def field_findings(findings):
    return {f for f, _m in findings}


# ---------------------------------------------------------------------------------------------- pipeline
def _shape(stage, value, plan, editable):
    if not isinstance(value, dict):
        return False
    try:
        if stage == 'plan':
            items = [value['headline_hook'], value['dek']] + list(value['tldr']) + list(value['what_happened']) + list(value['why_it_matters'])
            ok = len(value['tldr']) == 3 and len(value['what_happened']) == plan.paragraphs and 1 <= len(value['why_it_matters']) <= plan.whys
            ok = ok and all(isinstance(i['text'], str) and i['text'].strip() and all(k in plan.basis for k in i['basis']) for i in items)
            c = value['cover']
            ok = ok and isinstance(c['hook'], str) and c['hook'].strip() and 1 <= len(c['scene_lines']) <= 5 \
                and all(isinstance(s, str) and s.strip() for s in c['scene_lines']) and c['template_hint'] in plan.cover_hints
            if plan.impact_unit is not None:
                ok = ok and isinstance(value.get('impact'), str) and value['impact'].strip()
            return bool(ok)
        if stage == 'draft':
            ok = isinstance(value['about_product'], str) and value['about_product'].strip()
            ok = ok and isinstance(value.get('lead_fixes', []), list)
            if plan.steps:
                ok = ok and len(value['attack_steps']) == len(plan.steps) and all(
                    s['title'].strip() and s['text'].strip() for s in value['attack_steps'])
            for name, units in (('how_to_check', plan.checks), ('what_to_do', plan.actions), ('unknowns', plan.omissions)):
                if units:
                    ok = ok and len(value[name]) == len(units) and all(isinstance(i['text'], str) and i['text'].strip() for i in value[name])
            return bool(ok)
        return isinstance(value['fixes'], list) and all(f['field'] in editable and isinstance(f['text'], str) for f in value['fixes'])
    except (KeyError, TypeError, AttributeError):
        return False


def reassemble(job, contexts, caps, scanner, assembly, deny):
    """The same prose parts assembled again without the refused attributions (no model call). Returns the document
    when the whole-document check passes, otherwise None (the section is not valid without them)."""
    plan = Plan(job, contexts, caps)
    rs = ranges_sentence(plan, scanner)
    plan.ranges_hint = ('write exactly: ' + rs) if rs else None
    _doc0, before = assemble(plan, scanner, json.loads(json.dumps(assembly)))
    doc, problems = assemble(plan, scanner, json.loads(json.dumps(assembly)), deny)
    # nothing may get worse: no binding problem the accepted document did not have, no version-role finding
    if any(m not in before.get(f, []) for f, ms in problems.items() for m in ms) \
            or any(m.startswith(VERSION_ROLE) for _f, m in diagnose(plan, scanner, doc, problems)):
        return None
    try:
        document4.check(doc, plan.snap, scanner, contexts)
    except document4.Rejected:
        return None
    if any(denied(plan, a['field'], a, deny) for a in doc['attributions']):
        return None
    return doc


class Pipeline:
    """plan -> draft -> verify on one model; at most one fallback restart on the approved backup (PROTOCOL-v2 s.7)."""

    def __init__(self, ollama, store, scanner, caps, contexts, worker_version, ollama_version, clock=time.time,
                 monotonic=time.monotonic, levels=None, soft_unknown_names=False):
        self.levels = levels                          # checklevels.Levels (WARN / BLOCK of an unknown name)
        self.soft_unknown_names = soft_unknown_names  # off until the contract / VPS accept warnings
        self.events = []                              # (rule, level, word) for the weekly statistics
        self.problems = []                            # [{field, rule, message}] of a refused document
        self.rejected = None                          # the refused document (kept locally 7 days)
        self.ollama = ollama
        self.store = store
        self.scanner = scanner
        self.caps = caps
        self.contexts = contexts
        self.worker_version = worker_version
        self.ollama_version = ollama_version
        self.clock = clock
        self.monotonic = monotonic

    def run(self, job, deadline_mono, set_phase=lambda p: None, cancel=None):
        inp = job['input']
        gen = inp['generation']
        params = gen['parameters']
        pins = {m['name']: m['digest'] for m in gen['allowed_models']}
        plan = Plan(job, self.contexts, self.caps)
        rs = ranges_sentence(plan, self.scanner)
        plan.ranges_hint = ('write exactly: ' + rs) if rs else None
        started_at, t0 = utc_now(self.clock), self.monotonic()
        deadline = min(deadline_mono, t0 + gen['total_generation_seconds'] - 1)
        calls, fallback_reason, diagnostics = [], None, {}
        final_model, state = None, None
        for model in (PRIMARY, BACKUP):
            if model == BACKUP and fallback_reason is None:
                break
            self.ollama.only(model)
            state = {}
            failed = None
            for stage in STAGES:
                if len(calls) >= gen['max_calls']:
                    raise PipelineFailed('MODEL_TIMEOUT', stage, True, {'calls': calls})
                remaining = deadline - self.monotonic()
                if remaining < 5:
                    raise PipelineFailed('MODEL_TIMEOUT', stage, True, {'calls': calls})
                set_phase(stage)
                editable = []
                if stage == 'plan':
                    messages, schema = prompts3.plan_messages(plan, self.caps), prompts3.plan_schema(plan)
                elif stage == 'draft':
                    lf = lead_findings(plan, self.scanner, state['plan'])
                    state['lead_findings'] = diagnostics['after_plan'] = lf
                    lead_editable = lead_fields(plan, state['plan']) if lf else []
                    messages = prompts3.draft_messages(plan, self.caps, state['plan'], lf, plain_lead(plan, state['plan']))
                    schema = prompts3.draft_schema(plan, lead_editable)
                else:
                    parts = slots_from(plan, state['plan'], state['draft'])
                    if state['draft'].get('lead_fixes'):
                        parts, kept = apply_lead_fixes(plan, self.scanner, parts, state['draft']['lead_fixes'], state['lead_findings'])
                        diagnostics['lead_fixes_kept'] = kept
                    editable = editable_fields(plan, parts)
                    plan.prose_fields = set(editable)
                    doc, problems = assemble(plan, self.scanner, parts)
                    findings = diagnose(plan, self.scanner, doc, problems)
                    state['parts'], state['draft_findings'] = parts, findings
                    diagnostics['after_draft'] = findings
                    messages = prompts3.verify_messages(plan, self.caps, plain_fields(doc, editable), findings)
                    schema = prompts3.verify_schema(plan, editable)
                index = len(calls) + 1
                call = {'index': index, 'stage': stage, 'model': model, 'model_digest': pins[model], 'parameters': params}
                raw, meta = None, {}
                try:
                    value, raw, meta = self.ollama.chat(model, messages, params, schema, min(gen['call_timeout_seconds'] - 1, remaining), cancel)
                    if not _shape(stage, value, plan, editable):
                        raise CallFailed('invalid_json', meta['duration_ms'], raw, meta)
                    outcome = 'ok'
                    state[stage] = value
                except CallFailed as e:
                    outcome, raw, meta = e.outcome, e.raw, e.meta or {'duration_ms': e.duration_ms}
                    if outcome == 'cancelled':
                        raise PipelineFailed('CANCELLED', stage)
                    failed = outcome
                call['outcome'] = outcome
                call['duration_ms'] = min(int(meta.get('duration_ms', 0)), gen['call_timeout_seconds'] * 1000)
                ti, to = meta.get('input_tokens'), meta.get('output_tokens')
                call['tokens'] = ({'input': ti, 'output': to, 'unavailable_reason': None}
                                  if isinstance(ti, int) and isinstance(to, int) and outcome == 'ok'
                                  else {'input': None, 'output': None, 'unavailable_reason': 'not_reported'})
                calls.append(call)
                diagnostics.setdefault('calls', []).append({'stage': stage, 'model': model, 'outcome': outcome,
                                                            'done_reason': meta.get('done_reason'), 'duration_ms': call['duration_ms'],
                                                            'input_tokens': ti, 'output_tokens': to})
                self.store.journal(inp['job_id'], job['lease']['attempt'], index, stage, {
                    'job_id': inp['job_id'], 'input_sha256': job['input_sha256'], 'model': model, 'stage': stage,
                    'messages': messages, 'raw_response': raw, 'outcome': outcome, 'meta': meta})
                if failed:
                    break
            if failed is None:
                final_model = model
                break
            if model == PRIMARY:
                fallback_reason = FALLBACK_FOR[failed]
                continue
            code = {'unavailable': 'MODEL_UNAVAILABLE', 'timeout': 'MODEL_TIMEOUT', 'invalid_json': 'INVALID_MODEL_JSON'}[failed]
            raise PipelineFailed(code, calls[-1]['stage'], code != 'INVALID_MODEL_JSON', {'calls': calls, 'diagnostics': diagnostics})
        set_phase('submitting')
        doc, findings = self.finalize(plan, state, diagnostics)
        if doc is None:
            code = 'LOCAL_SCHEMA_FAILED' if diagnostics['final_code'][0] == 'LOCAL_SCHEMA_FAILED' else 'LOCAL_FACT_CHECK_FAILED'
            raise PipelineFailed(code, 'verify', False, {'calls': calls, 'diagnostics': diagnostics, 'findings': findings})
        duration = int((self.monotonic() - t0) * 1000)
        tokens = ({'input': sum(c['tokens']['input'] for c in calls), 'output': sum(c['tokens']['output'] for c in calls), 'unavailable_reason': None}
                  if all(c['tokens']['unavailable_reason'] is None for c in calls)
                  else {'input': None, 'output': None, 'unavailable_reason': 'not_reported'})
        provenance = {'worker_version': self.worker_version, 'ollama_version': self.ollama_version, 'model': final_model,
                      'model_digest': pins[final_model], 'parameters': params, 'prompt_template_revision': prompts3.REVISION,
                      'started_at': started_at, 'completed_at': utc_now(self.clock), 'duration_ms': duration,
                      'fallback_reason': fallback_reason, 'calls': calls, 'tokens': tokens}
        return doc, provenance, diagnostics

    def finalize(self, plan, state, diagnostics):
        """Apply the verify replacements field by field: a replacement is kept unless it adds a finding to a field that
        had none, or breaks a length limit its field kept (then the checked earlier text of that field stays). Whatever
        still blocks (document schema, length, version role, the whole-document check) is then repaired without a model
        call (local_repair: an earlier checked text, the frozen server text of the unit, the product name or a word cut
        for a cover line); only when that fails is the document refused, with field, rule and message."""
        parts = state['parts']
        editable = editable_fields(plan, parts)
        before = field_findings(state['draft_findings'])
        fixed = apply_fixes(parts, state['verify']['fixes'], editable)
        doc, problems = assemble(plan, self.scanner, fixed)
        after = diagnose(plan, self.scanner, doc, problems)
        # a replacement is also reverted when it breaks a length limit that its field kept before, even if the field
        # had an advisory finding (shortening a repetition below the minimum makes the result fail the schema)
        bad_new = {f for f in field_findings(after) if f not in before} | (length_fields(after) - length_fields(state['draft_findings']))
        if bad_new:
            for f in bad_new:
                if f in fixed['slots']:
                    fixed['slots'][f][0] = parts['slots'][f][0]
            doc, problems = assemble(plan, self.scanner, fixed)
            after = diagnose(plan, self.scanner, doc, problems)
        reverted = set(bad_new)
        # A replacement that makes the whole-document check fail in its own field is reverted as well (even if that
        # field already had an advisory finding), then the document is checked again; at most once per field.
        while True:
            rejected = self._rejection(plan, doc)
            f = rejected.field if rejected is not None else None
            if f is None or f in reverted or f not in fixed['slots'] or fixed['slots'][f][0] == parts['slots'][f][0]:
                break
            fixed['slots'][f][0] = parts['slots'][f][0]
            reverted.add(f)
            doc, problems = assemble(plan, self.scanner, fixed)
            after = diagnose(plan, self.scanner, doc, problems)
        diagnostics['verify_fixes'] = [fx['field'] for fx in state['verify']['fixes']]
        diagnostics['reverted'] = sorted(reverted)
        fixed, doc, after, rejected, blocked = self.local_repair(plan, state, fixed, doc, after, diagnostics)
        diagnostics['final'] = after
        self.rejected = doc
        if rejected is not None and rejected.code == 'UNKNOWN_NAME' and not blocked - {rejected.field} and self.soft_unknown_names:
            soft = self.soft_names(plan, fixed)
            if soft is not None:
                doc, diagnostics['warnings'] = soft
                rejected = None
        roles = [(f, m) for f, m in after if m.startswith(VERSION_ROLE)]
        if roles:
            diagnostics['final_code'] = ('LOCAL_VERSION_ROLE', roles[0][0])
            self.problems = [{'field': f, 'rule': 'LOCAL_VERSION_ROLE', 'message': m} for f, m in roles]
            return None, after
        if rejected is not None:
            diagnostics['final_code'] = (rejected.code, rejected.field)
            self.problems = [self._problem(plan, doc, after, rejected.field, rejected.code)]
            return None, after
        schema = schema_problems(doc)
        if schema:
            diagnostics['final_code'] = ('LOCAL_SCHEMA_FAILED', schema[0]['field'])
            self.problems = schema
            return None, after
        self.rejected = None
        self.assembly = json.loads(json.dumps(fixed))      # the final prose parts: a VPS pre-check refusal reassembles them
        return doc, after

    # ------------------------------------------------------------------ local repair (no model call)
    def _rejection(self, plan, doc):
        try:
            document4.check(doc, plan.snap, self.scanner, self.contexts)
            return None
        except document4.Rejected as e:
            return e

    def _blocking(self, plan, doc, after):
        """Fields that would make the result fail: schema errors, length findings, version-role findings."""
        bad = {p['field'] for p in schema_problems(doc)} | length_fields(after)
        bad |= {f for f, m in after if m.startswith(VERSION_ROLE)}
        return bad

    def _alternatives(self, plan, state, f, current):
        """Candidate texts for a blocked field, in order: the draft text, the plan text, the unit's frozen server text
        (checks, actions, omissions), then for cover lines the product name and a cut at a word boundary."""
        out = [('draft', state['parts']['slots'].get(f, [None])[0])]
        try:
            out.append(('plan', slots_from(plan, state['plan'], state['draft'])['slots'].get(f, [None])[0]))
        except (KeyError, TypeError, IndexError):
            pass
        m = re.match(r'^/(how_to_check|what_to_do)/(\d+)/text$', f)
        if m:
            units = plan.checks if m[1] == 'how_to_check' else plan.actions
            if int(m[2]) < len(units):
                out.append(('unit', units[int(m[2])].get('text')))
        m = re.match(r'^/unknowns/(\d+)$', f)
        if m and int(m[1]) < len(plan.omissions):
            topic = plan.omissions[int(m[1])]['topic'].strip().rstrip('.')
            lead = '' if re.match(r'(?i)(the|whether|how|which|what|when|who|if|why)\b', topic) else 'the '
            out.append(('unit', 'The sources do not say %s%s.' % (lead, topic)))
        n = limit_of(f)
        if re.match(r'^/cover/(hook|scene_lines/\d+)$', f):
            if f == '/cover/hook':
                out.append(('product', plan.display_name))
            for _label, t in list(out):
                if t:
                    out.append(('trim', word_cut(t, n)))
        seen, res = {current}, []
        for label, t in out:
            if isinstance(t, str) and t.strip() and t not in seen:
                seen.add(t)
                res.append((label, t))
        return res

    def local_repair(self, plan, state, fixed, doc, after, diagnostics):
        """Repair what still blocks the document without a model call (the contract allows exactly the three calls):
        for each blocked field try the alternatives in order and keep the first that clears that field without blocking
        another one. Returns (fixed, doc, after, rejected, blocked fields)."""
        repairs = []
        rejected = self._rejection(plan, doc)
        blocked = self._blocking(plan, doc, after)
        tried = set()
        for _round in range(16):
            targets = ([rejected.field] if rejected is not None and rejected.field in fixed['slots'] else []) + \
                      sorted(f for f in blocked if f in fixed['slots'])
            targets = [f for f in targets if f not in tried]
            if not targets:
                break
            f = targets[0]
            tried.add(f)
            rule = rejected.code if rejected is not None and rejected.field == f else self._rule_of(plan, doc, after, f)
            word = unknown_word(plan, self.scanner, dict(document4.leaves(doc)).get(f, '')) if rule == 'UNKNOWN_NAME' else None
            for label, text in self._alternatives(plan, state, f, fixed['slots'][f][0]):
                trial = copy.deepcopy(fixed)
                trial['slots'][f][0] = text
                d2, p2 = assemble(plan, self.scanner, trial)
                a2 = diagnose(plan, self.scanner, d2, p2)
                r2 = self._rejection(plan, d2)
                b2 = self._blocking(plan, d2, a2)
                if f in b2 or (r2 is not None and r2.field == f) or (b2 - blocked) or \
                        (r2 is not None and rejected is not None and r2.field != rejected.field and r2.field not in blocked):
                    continue
                fixed, doc, after, rejected, blocked = trial, d2, a2, r2, b2
                repairs.append({'field': f, 'rule': rule, 'used': label, 'word': word})
                tried.discard(f)
                break
        diagnostics['local_repairs'] = repairs
        self.events += [(r['rule'], 'repaired', r['word']) for r in repairs]
        return fixed, doc, after, rejected, blocked

    def _rule_of(self, plan, doc, after, f):
        for p in schema_problems(doc):
            if p['field'] == f:
                return p['rule']
        if f in length_fields(after):
            return 'schema:maxLength' if any(g == f and m.startswith('is longer') for g, m in after) else 'schema:minLength'
        return 'LOCAL_VERSION_ROLE'

    def _problem(self, plan, doc, after, field, code):
        msgs = [m for g, m in after if g == field]
        word = unknown_word(plan, self.scanner, dict(document4.leaves(doc)).get(field, '')) if code == 'UNKNOWN_NAME' else None
        p = {'field': field, 'rule': code, 'message': ' | '.join(msgs)[:240] or _HINT.get(code, 'contract check')}
        if word:
            p['word'] = word
        return p

    def soft_names(self, plan, fixed):
        """soft_unknown_names: an UNKNOWN_NAME chain without digits that is no company/group/foreign product passes as a
        warning. The chain is replaced in the prose slot by a lowercase placeholder of the same length, the document is
        assembled and checked as usual (bindings, citations, every rule), and only then the original word is put back at
        the same place. Any other rule, or a BLOCK word, refuses. Returns (doc, warnings) or None."""
        if self.levels is None:
            return None
        trial = copy.deepcopy(fixed)
        swaps = []
        for _ in range(6):
            doc, _problems = assemble(plan, self.scanner, trial)
            r = self._rejection(plan, doc)
            if r is None:
                if self._blocking(plan, doc, diagnose(plan, self.scanner, doc, _problems)):
                    return None
                for field, word, ph in swaps:
                    text = dict(document4.leaves(doc))[field]
                    i = text.find(ph)
                    if i < 0:
                        return None
                    _set(doc, field, text[:i] + word + text[i + len(ph):])
                warnings = [{'field': f, 'word': w, 'rule': 'UNKNOWN_NAME', 'level': self.levels.level('UNKNOWN_NAME', w)}
                            for f, w, _ph in swaps]
                self.events += [('UNKNOWN_NAME', x['level'], x['word']) for x in warnings]
                return doc, warnings
            if r.code != 'UNKNOWN_NAME' or r.field not in trial['slots']:
                return None
            leaf = dict(document4.leaves(doc)).get(r.field, '')
            span = unknown_span(plan, self.scanner, leaf)
            if span is None:
                return None
            word = leaf[span[0]:span[1]]
            slot = trial['slots'][r.field][0]
            i = slot.find(word)
            if i < 0 or self.levels.level('UNKNOWN_NAME', word) == 'block':
                return None
            ph = re.sub(r'[^\W\d_]', 'q', word).lower()
            trial['slots'][r.field][0] = slot[:i] + ph + slot[i + len(word):]
            swaps.append((r.field, word, ph))
        return None


def word_cut(text, n):
    """At most n characters, cut at a word boundary, without a trailing connector or punctuation."""
    text = text.strip()
    if len(text) <= n:
        return text
    words = text[:n + 1].split()
    if len(text) > n and not text[n:n + 1].isspace():
        words = words[:-1]
    while words and (facts.fold(words[-1]) in ('of', 'the', 'and', 'to', 'for', 'in', 'on', 'with', 'a', 'an', 'by', 'or', 'after', 'through')
                     or not re.search(r'\w', words[-1])):
        words.pop()
    return re.sub(r'[,;:\-]+$', '', ' '.join(words)).strip()


def unknown_span(plan, scanner, text):
    """(start, end) of the first chain the scanner reads as an unknown name in text, or None."""
    for off, code, _excerpt in scanner.diagnose(text, plan.snap['fact_ledger']):
        if code == 'UNKNOWN_NAME':
            a, b, _t = _chain(plan, text, off)
            return (a, b) if b > a else None
    return None


def unknown_word(plan, scanner, text):
    try:
        span = unknown_span(plan, scanner, text)
    except Exception:  # noqa: BLE001 - diagnostics only
        return None
    return text[span[0]:span[1]] if span else None


_DOC_VALIDATOR = []


def schema_problems(doc):
    """document.schema.json errors of an assembled document: [{field, rule, message}] (contract schema, never relaxed)."""
    from . import rejects
    if not _DOC_VALIDATOR:
        from .schemas import Schemas
        _DOC_VALIDATOR.append(Schemas().validator('document.schema.json'))
    return rejects.schema_problems(_DOC_VALIDATOR[0], doc)
