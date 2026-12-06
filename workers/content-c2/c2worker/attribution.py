"""C2 v2.1 claim attribution (NEWS-FORMATS-v2.1.md "Mandatory attribution instructions").

document.attributions[] records field pointer, claim category, source_id and fragment_ids. Each entry must resolve to
document.sources (cited fragments only, never a reference link) and to the source role of its claim:

    exploitation               -> cisa_kev
    affected_versions, fix,
    workaround                 -> vendor_advisory (received bulletin)
    vulnerability_description  -> nvd or vendor_advisory

The worker builds the entries by code, never by the model, and adds a conservative lexical guard. It is NOT semantic
entailment and does not detect every paraphrase; the human editor still compares each sentence with its passage.

* a field (outside uncertainties) that speaks of exploitation needs a cited CISA KEV fragment (the KEV record itself is
  the statement of known exploitation; NVD, vendor or announcement text never substitutes);
* in news_explained, every version value in who_is_affected / what_to_do needs a vendor-bulletin fragment containing
  that value (affected scope or fix); a release version elsewhere (also in news_brief, as in the contract cycle) does not;
* a workaround/mitigation outside uncertainties needs a vendor-bulletin fragment that mentions one;
* section defaults: what_happened/summary (and confirmed_facts/technical_analysis) -> vulnerability_description from
  cited NVD or bulletin fragments; who_is_affected -> affected_versions and what_to_do -> fix from the bulletin.
Problems are AttributionRejected with a local code; on the wire they are EVIDENCE_INSUFFICIENT.
"""
import re

ROLES = {'exploitation': ('cisa_kev',), 'affected_versions': ('vendor_advisory',), 'fix': ('vendor_advisory',),
         'workaround': ('vendor_advisory',), 'vulnerability_description': ('nvd', 'vendor_advisory')}
CLAIM_ORDER = ['exploitation', 'affected_versions', 'fix', 'workaround', 'vulnerability_description']
EXPLOIT = re.compile(r'(?<![\w])(?:exploit\w*|in the wild|actively attacked|active attacks?)(?![\w])', re.I)
WORKAROUND = re.compile(r'(?<![\w])(?:workarounds?|mitigat\w*)(?![\w])', re.I)
EXPLAINED = ['what_happened', 'in_practice', 'who_is_affected', 'what_to_do', 'uncertainties']
BRIEF = ['confirmed_facts', 'technical_analysis', 'recommendations', 'uncertainties']
DESCRIPTION_SECTIONS = ('what_happened', 'confirmed_facts', 'technical_analysis')
FIX_SECTIONS = ('what_to_do', 'recommendations')


class AttributionRejected(Exception):
    def __init__(self, code, field, excerpt=''):
        super().__init__(code)
        self.code = code
        self.field = field
        self.excerpt = excerpt


def _fields(doc):
    out = [('/title', doc['title'], 'title'), ('/summary', doc['summary'], 'summary')]
    out += [('/sections/%d/body' % i, s['body'], s['id']) for i, s in enumerate(doc['sections'])]
    return out


def _fragments(snapshot):
    """[(source_id, role, fragment_id, text)] in snapshot order."""
    return [(s['id'], s['role'], f['id'], f['text']) for s in snapshot['sources'] for f in s['fragments']]


def _version_fragments(snapshot, fact):
    srcs = snapshot['sources']
    out = []
    for loc in fact.get('locations') or []:
        p = loc['pointer'].split('/')
        s = srcs[int(p[2])]
        if s['role'] == 'vendor_advisory' and len(p) > 4:
            out.append((s['id'], s['fragments'][int(p[4])]['id']))
    return out


def required(doc, snapshot, bindings=None):
    """Claims the text itself demands: [(field, claim, [(source_id, fragment_id)])]. Raises AttributionRejected when
    no frozen fragment of the right role supports it. bindings: the document's fact bindings (versions)."""
    frags = _fragments(snapshot)
    ledger = {f['id']: f for f in snapshot['fact_ledger']}
    bindings = doc.get('fact_bindings', []) if bindings is None else bindings
    out = []
    for field, text, sid in _fields(doc):
        scoped_versions = doc.get('format') == 'news_explained' and sid in ('who_is_affected', 'what_to_do')
        if sid != 'uncertainties':
            m = EXPLOIT.search(text)
            if m:
                kev = [(s, f, t) for s, role, f, t in frags if role == 'cisa_kev']
                # the KEV record itself is the exploitation statement; prefer its fragments that say so explicitly
                support = [(s, f) for s, f, t in kev if EXPLOIT.search(t)] or [(s, f) for s, f, _t in kev]
                if not support:
                    raise AttributionRejected('EXPLOITATION_WITHOUT_KEV', field, m.group(0))
                out.append((field, 'exploitation', support))
            m = WORKAROUND.search(text)
            if m:
                support = [(s, f) for s, role, f, t in frags if role == 'vendor_advisory' and WORKAROUND.search(t)]
                if not support:
                    raise AttributionRejected('WORKAROUND_WITHOUT_BULLETIN', field, m.group(0))
                out.append((field, 'workaround', support))
        for bd in bindings:
            fact = ledger.get(bd['fact_id'])
            if bd['field'] != field or fact is None or fact['kind'] != 'version' or not scoped_versions:
                continue
            support = _version_fragments(snapshot, fact)
            if not support:
                raise AttributionRejected('VERSION_NOT_IN_BULLETIN', field, text[bd['start']:bd['end']])
            out.append((field, 'fix' if sid in FIX_SECTIONS else 'affected_versions', support))
    return out


def defaults(doc, snapshot):
    """Section defaults (only where a fragment of the right role exists): [(field, claim, [(source_id, fragment_id)])]."""
    frags = _fragments(snapshot)
    desc = [(s, f) for s, role, f, _t in frags if role in ROLES['vulnerability_description']]
    vendor = [(s, f) for s, role, f, _t in frags if role == 'vendor_advisory']
    out = []
    for field, _text, sid in _fields(doc):
        if (sid in DESCRIPTION_SECTIONS or sid == 'summary') and desc:
            out.append((field, 'vulnerability_description', desc))
        if sid == 'who_is_affected' and vendor:
            out.append((field, 'affected_versions', vendor))
        if sid in FIX_SECTIONS and vendor:
            out.append((field, 'fix', vendor))
    return out


def build(doc, snapshot):
    """Attribution entries for a document (deterministic order) plus the fragments they need cited.
    Returns (attributions, {source_id: [fragment ids]}). Raises AttributionRejected."""
    claims = required(doc, snapshot) + defaults(doc, snapshot)
    merged = {}
    for field, claim, support in claims:
        for sid, fid in support:
            key = (field, claim, sid)
            merged.setdefault(key, [])
            if fid not in merged[key]:
                merged[key].append(fid)
    order = {f: i for i, (f, _t, _s) in enumerate(_fields(doc))}
    src_order = {s['id']: i for i, s in enumerate(snapshot['sources'])}
    entries, cite = [], {}
    for (field, claim, sid), fids in sorted(merged.items(), key=lambda kv: (order[kv[0][0]], CLAIM_ORDER.index(kv[0][1]), src_order[kv[0][2]])):
        fids = sorted(fids, key=lambda x: int(x[1:]))[:30]
        entries.append({'field': field, 'claim': claim, 'source_id': sid, 'fragment_ids': fids})
        cite.setdefault(sid, [])
        cite[sid] += [f for f in fids if f not in cite[sid]]
    return entries[:100], cite


def check(doc, snapshot):
    """Validation of a received document's attributions (worker before complete; mock VPS). Raises AttributionRejected."""
    roles = {s['id']: s['role'] for s in snapshot['sources']}
    cited = {r['source_id']: set(r['fragment_ids']) for r in doc['sources']}
    fields = {f for f, _t, _s in _fields(doc)}
    seen = set()
    for a in doc.get('attributions', []):
        key = (a['field'], a['claim'], a['source_id'])
        if a['field'] not in fields or key in seen:
            raise AttributionRejected('ATTRIBUTION_FIELD', a['field'])
        seen.add(key)
        if a['source_id'] not in cited or not set(a['fragment_ids']) <= cited[a['source_id']]:
            raise AttributionRejected('ATTRIBUTION_NOT_CITED', a['field'])
        if roles.get(a['source_id']) not in ROLES[a['claim']]:
            raise AttributionRejected('ATTRIBUTION_ROLE', a['field'], a['claim'])
    have = {(a['field'], a['claim']): set((a['source_id'], f) for f in a['fragment_ids']) for a in doc.get('attributions', [])}
    for a in doc.get('attributions', []):
        have.setdefault((a['field'], a['claim']), set()).update((a['source_id'], f) for f in a['fragment_ids'])
    for field, claim, support in required(doc, snapshot):
        if not have.get((field, claim), set()) & set(support):
            raise AttributionRejected('ATTRIBUTION_MISSING', field, claim)
    return True
