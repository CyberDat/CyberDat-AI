"""C2 v2.1 claim attribution (NEWS-FORMATS-v2.1.md "Mandatory attribution instructions").

document.attributions[] records field pointer, claim category, source_id and fragment_ids. Each entry must resolve to
document.sources (cited fragments only, never a reference link) and to the source role of its claim:

    exploitation               -> cisa_kev
    affected_versions, fix,
    workaround                 -> vendor_advisory (received bulletin)
    vulnerability_description  -> nvd or vendor_advisory

The worker builds the entries by code, never by the model, and adds a conservative lexical guard. It is NOT semantic
entailment and does not detect every paraphrase; the human editor still compares each sentence with its passage.

Explicit passage (contract explicit_passage, the same lexical test as the VPS Result::validate of feat/content-agent-c2-vps-21):
the cited fragments of an entry, as "locator text", must match the pattern of its claim (PASSAGE). A fragment that does not
state the claim is never cited for it.

* a field (outside uncertainties) that speaks of exploitation needs a cited CISA KEV fragment that states it
  (exploit... or catalog); NVD, vendor or announcement text never substitutes, and a KEV record without such a passage
  supports no exploitation sentence;
* in news_explained, every version value in who_is_affected / what_to_do needs a vendor-bulletin fragment containing
  that value (affected scope or fix); a release version elsewhere (also in news_brief, as in the contract cycle) does not;
* a workaround outside uncertainties needs a vendor-bulletin fragment that mentions one (a mitigation is not relabeled);
* news_explained needs what_happened -> vulnerability_description, who_is_affected -> affected_versions and
  what_to_do -> fix entries;
* section defaults: what_happened/summary (and confirmed_facts/technical_analysis) -> vulnerability_description from
  cited NVD or bulletin fragments; who_is_affected -> affected_versions and what_to_do -> fix from the bulletin.
Problems are AttributionRejected with a local code; on the wire they are EVIDENCE_INSUFFICIENT.
"""
import re

ROLES = {'exploitation': ('cisa_kev',), 'affected_versions': ('vendor_advisory',), 'fix': ('vendor_advisory',),
         'workaround': ('vendor_advisory',), 'vulnerability_description': ('nvd', 'vendor_advisory')}
CLAIM_ORDER = ['exploitation', 'affected_versions', 'fix', 'workaround', 'vulnerability_description']
EXPLOIT = re.compile(r'(?<![\w])(?:exploit\w*|in the wild|actively attacked|active attacks?)(?![\w])', re.I)
WORKAROUND = re.compile(r'(?<![\w])workarounds?(?![\w])', re.I)
PASSAGE = {'exploitation': re.compile(r'exploit|catalog', re.I), 'affected_versions': re.compile(r'affect|vulnerab|version', re.I),
           'fix': re.compile(r'fix|update|patch|install|recommend', re.I), 'workaround': re.compile(r'workaround', re.I),
           'vulnerability_description': re.compile(r'vulnerab|issue|CVE-', re.I)}
EXPLAINED_REQUIRED = (('/sections/0/body', 'vulnerability_description'), ('/sections/2/body', 'affected_versions'),
                      ('/sections/3/body', 'fix'))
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
    """[(source_id, role, fragment_id, "locator text")] in snapshot order (the passage test reads the locator too)."""
    return [(s['id'], s['role'], f['id'], '%s %s' % (f.get('locator') or '', f['text'])) for s in snapshot['sources'] for f in s['fragments']]


def states(snapshot, claim, roles=None):
    """[(source_id, fragment_id)] of fragments with an allowed role whose passage states the claim."""
    roles = ROLES[claim] if roles is None else roles
    return [(s, f) for s, role, f, t in _fragments(snapshot) if role in roles and PASSAGE[claim].search(t)]


def passage_ok(snapshot, entry):
    texts = {(s, f): t for s, _r, f, t in _fragments(snapshot)}
    return bool(PASSAGE[entry['claim']].search('\n'.join(texts.get((entry['source_id'], f), '') for f in entry['fragment_ids'])))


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
    ledger = {f['id']: f for f in snapshot['fact_ledger']}
    bindings = doc.get('fact_bindings', []) if bindings is None else bindings
    out = []
    for field, text, sid in _fields(doc):
        scoped_versions = doc.get('format') == 'news_explained' and sid in ('who_is_affected', 'what_to_do')
        if sid != 'uncertainties':
            m = EXPLOIT.search(text)
            if m:
                support = states(snapshot, 'exploitation')      # an explicit KEV passage, never the bare record
                if not support:
                    raise AttributionRejected('EXPLOITATION_WITHOUT_KEV', field, m.group(0))
                out.append((field, 'exploitation', support))
            m = WORKAROUND.search(text)
            if m:
                support = states(snapshot, 'workaround')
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
    desc = states(snapshot, 'vulnerability_description')
    affected = states(snapshot, 'affected_versions')
    fix = states(snapshot, 'fix')
    out = []
    for field, _text, sid in _fields(doc):
        if (sid in DESCRIPTION_SECTIONS or sid == 'summary') and desc:
            out.append((field, 'vulnerability_description', desc))
        if sid == 'who_is_affected' and affected:
            out.append((field, 'affected_versions', affected))
        if sid in FIX_SECTIONS and fix:
            out.append((field, 'fix', fix))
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
    entries = entries[:100]
    _complete(doc, snapshot, entries)
    return entries, cite


def _complete(doc, snapshot, entries):
    """Every entry cites a passage that states its claim; news_explained has its three mandatory entries."""
    for a in entries:
        if not passage_ok(snapshot, a):
            raise AttributionRejected('ATTRIBUTION_PASSAGE', a['field'], a['claim'])
    if doc.get('format') == 'news_explained':
        for field, claim in EXPLAINED_REQUIRED:
            if not any(a['field'] == field and a['claim'] == claim for a in entries):
                raise AttributionRejected('ATTRIBUTION_SECTION_MISSING', field, claim)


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
    _complete(doc, snapshot, doc.get('attributions', []))
    have = {(a['field'], a['claim']): set((a['source_id'], f) for f in a['fragment_ids']) for a in doc.get('attributions', [])}
    for a in doc.get('attributions', []):
        have.setdefault((a['field'], a['claim']), set()).update((a['source_id'], f) for f in a['fragment_ids'])
    for field, claim, support in required(doc, snapshot):
        if not have.get((field, claim), set()) & set(support):
            raise AttributionRejected('ATTRIBUTION_MISSING', field, claim)
    return True
