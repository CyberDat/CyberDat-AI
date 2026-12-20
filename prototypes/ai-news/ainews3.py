"""AI News format v3 (owner decision 2026-12-20): a news item in connected prose.

headline, dek, short_version (exactly 3 short items: the only list), What is new, Why it matters, the block(s) of the
story type, What we do not know yet, Sources; key_facts for the side card (type-specific fields, omitted when the
source does not give them); vendor_claims (claimant, claim, scope, sources); cover_line <= 60.
Every sentence keeps its source fragment ids in the JSON; the visible text never shows them."""
import json
import re

from ainews import ATTRIB, CLAIM, COMMON, FRESH_DAYS, MONTHS, PROMO, age_days, norm, number_in, numbers

ABBREV = re.compile(r'\b(U\.S|U\.K|E\.U|e\.g|i\.e|vs|Inc|Ltd|Corp|Co|No|approx|Dr|Mr|Ms|St)\.$')


def sentences(t):
    """Split on sentence ends, not after abbreviations such as "U.S." (v3 Ergo: the attribution was cut off)."""
    out = []
    for part in re.split(r'(?<=[.!?])\s+', t or ''):
        if out and ABBREV.search(out[-1]):
            out[-1] += ' ' + part
        elif part.strip():
            out.append(part)
    return out

CATEGORIES = ('models', 'agents', 'ai_coding', 'local_ai', 'open_source', 'ai_security', 'research', 'hardware',
              'generative_media', 'robotics', 'business', 'regulation', 'benchmarks', 'pricing')

# type -> (blocks [(key, visible heading, what goes in)], key_facts fields [(field, what it is)])
TYPES = {
    'model_release': (
        [('the_numbers', 'The numbers', 'benchmark and speed results, each with whose data it is ("Amazon\'s own '
                                        'runs", "an independently run public leaderboard")'),
         ('how_to_try', 'How to try it', 'where it is available, price to use it, whether it can run locally and how')],
        [('Model', 'model name'), ('Maker', 'company'), ('Size', 'parameters, total/active as the source says'),
         ('Context', 'context window'), ('License', 'license name'), ('Released', 'release date'),
         ('Runs locally', 'yes/no and how, only if the source says')]),
    'pricing': (
        [('changes_on_bill', 'What changes on your bill', 'before and after, from which date, who is affected and who '
                                                         'is not, how to opt out')],
        [('Product', 'product or API'), ('Old price', 'price before'), ('New price', 'price after'),
         ('Effective date', 'date'), ('Who is affected', 'which users or workloads')]),
    'research': (
        [('how_it_works', 'How it works', 'the method in plain words'),
         ('the_numbers', 'The numbers', 'evaluation setup and results with their exact units')],
        [('Authors/Lab', 'institutions'), ('Venue', 'conference or journal'),
         ('Code released', 'yes, no or unknown'), ('Main result', 'the headline result as the source states it')]),
    'regulation': (
        [('dates_that_matter', 'Dates that matter', 'deadlines in date order, with what applies from each'),
         ('who_must_act', 'Who must act', 'providers, deployers, companies, and what they must do')],
        [('Law', 'law or act'), ('Body', 'institution'), ('Status', 'procedural status exactly as the source says'),
         ('Next deadline', 'next date and what applies')]),
    'hardware': (
        [('specs', 'Specs', 'product type, form factor and specifications given by the source'),
         ('who_it_is_for', 'Who it is for', 'customers, devices and uses the source names')],
        [('Product', 'product name'), ('Maker', 'company'), ('Form factor', 'form factor'),
         ('Key spec', 'one key specification'),
         ('Availability', 'when and where it can be bought or ordered, as the source says (a delivery date is not '
                          'availability)')]),
}
COMMON_BLOCKS = [('what_is_new', 'What is new'), ('why_it_matters', 'Why it matters')]
UNKNOWN_BLOCK = ('unknowns', 'What we do not know yet')


def blocks(story_type):
    return COMMON_BLOCKS + [(k, h) for k, h, _w in TYPES[story_type][0]] + [UNKNOWN_BLOCK]


def kf_fields(story_type):
    return [f for f, _w in TYPES[story_type][1]]


def schema(story_type):
    sent = {'type': 'object', 'properties': {'text': {'type': 'string'},
                                             'sources': {'type': 'array', 'items': {'type': 'string'}}},
            'required': ['text', 'sources']}
    para = {'type': 'object', 'properties': {'sentences': {'type': 'array', 'items': sent}}, 'required': ['sentences']}
    secs = {k: {'type': 'array', 'items': para} for k, _h in blocks(story_type)}
    return {
        'type': 'object',
        'properties': {
            'selection': {'type': 'object', 'properties': {
                'decision': {'type': 'string', 'enum': ['article', 'card']}, 'reason': {'type': 'string'}},
                'required': ['decision', 'reason']},
            'category': {'type': 'string', 'enum': list(CATEGORIES)},
            'headline': {'type': 'string'},
            'dek': {'type': 'string'},
            'short_version': {'type': 'array', 'items': {'type': 'string'}},
            'sections': {'type': 'object', 'properties': secs, 'required': list(secs)},
            'key_facts': {'type': 'array', 'items': {'type': 'object', 'properties': {
                'field': {'type': 'string', 'enum': kf_fields(story_type)}, 'value': {'type': 'string'},
                'sources': {'type': 'array', 'items': {'type': 'string'}}}, 'required': ['field', 'value', 'sources']}},
            'vendor_claims': {'type': 'array', 'items': {'type': 'object', 'properties': {
                'claimant': {'type': 'string'}, 'claim': {'type': 'string'}, 'scope': {'type': 'string'},
                'sources': {'type': 'array', 'items': {'type': 'string'}}},
                'required': ['claimant', 'claim', 'scope', 'sources']}},
            'cover_line': {'type': 'string'},
        },
        'required': ['selection', 'category', 'headline', 'dek', 'short_version', 'sections', 'key_facts',
                     'vendor_claims', 'cover_line'],
    }


RULES = """You write one news item for the AI News section of CyberDat, a technology site: a news feed about the AI
industry, not a security bulletin. Readers: developers, system administrators and people who run models locally.
Tone: a good technology newsroom, clear, specific, calm, never advertising.

Write CONNECTED PROSE. The body is paragraphs of 2 to 4 sentences. No lists anywhere except short_version.
Each paragraph is given as a list of its sentences; each sentence carries the ids of the source fragments it
retells in "sources" (S1, S2, ...). Never write fragment ids inside a sentence.

Fields:
- headline: the essence, at most 90 characters, no question, no clickbait. A change that takes effect later is in
  the future tense with its date.
- dek: one or two sentences: what is new and who did it.
- short_version: exactly 3 short items (at most 20 words each): the gist for a reader in a hurry.
- sections.what_is_new: 1 or 2 paragraphs: what happened, retold from the source.
- sections.why_it_matters: 1 paragraph in your own words for the reader; no new numbers, names or claims, it explains
  consequences of the facts. Sentences here may have empty sources.
- the type blocks (listed below): 1 paragraph each, only with facts from the fragments.
- sections.unknowns: 1 paragraph: what a careful reader would want to know and the source does not say.
- key_facts: the side card. Only the fields listed for this type, each value short (a few words), with sources.
  Leave a field out when the source does not give it. Never guess. Released may be the publication date of the
  source as given (YYYY-MM-DD) with empty sources, when the source announces the release that day.
- vendor_claims: every claim of being first, fastest, cheapest, best, ahead of others, or N times better, as
  {claimant, claim, scope (on what data, against whom), sources}.
- cover_line: a factual line for the cover plate, at most 60 characters, no ellipsis, no question.
- selection: "article" when the source gives enough for a full item; "card" when it is thin (a single fact, an
  operating update such as deliveries, orders, hires, a partnership without product details, or a stale
  announcement). For a card write only headline, dek, short_version, key_facts and cover_line and leave every
  section empty.

Fact rules:
- Every number, price, date, size, speed, percentage and score is copied exactly from a cited fragment with its unit.
  No conversion, no rounding, no arithmetic.
- Percent and percentage points: "from 38 percent to 72 percent" is 34 percentage points, not "34 percent". Never
  merge two figures from different sentences of the source into one claim ("which is", "an improvement of").
- A claim of superiority names who makes it in the same sentence ("Amazon says ...", "according to the
  researchers"), and says whose benchmark data it is. Never "the best model in the world".
- Forbidden words: revolutionary, game-changer, groundbreaking, unprecedented, stunning, incredible, blazing,
  cutting-edge, world-class, industry-leading, best-in-class.
- No names that are not in the fragments. No comparisons the fragments do not make.
- Procedural status is copied, not upgraded ("approved by Parliament" is not "in force").
- If the source was published more than 7 days before today (30 for research), the dek says when (month and year),
  and the item is a card unless the source itself reports something new.
- Fragments marked (company boilerplate) are background, never news facts; use them at most once.
- Retell, do not copy sentences; short quotes only in quotation marks with the speaker.

Length: an article is 300 to 600 words (dek, short_version and all sections)."""


def prompt(story, today):
    t = story['type']
    blk = '\n'.join('- sections.%s ("%s"): %s' % (k, h, w) for k, h, w in TYPES[t][0])
    kf = '\n'.join('- %s: %s' % (f, w) for f, w in TYPES[t][1])
    frags = '\n'.join('[%s]%s %s' % (f['id'], ' (company boilerplate)' if f.get('kind') == 'boilerplate' else '',
                                      f['text']) for f in story['fragments'])
    user = ('Story type: %s\nType blocks:\n%s\nkey_facts fields for this type:\n%s\n\nToday: %s\nSource: %s, "%s", '
            'published %s\n\nSource fragments:\n%s\n\nWrite the news item as JSON.' % (
                t, blk, kf, today, story['publisher'], story['title'], story['published'], frags))
    return RULES, user


def repair_prompt(story, today, draft, findings):
    system, user = prompt(story, today)
    user += ('\n\nYour previous JSON:\n%s\n\nThe checker found these problems. Fix each one, keep everything else, and '
             'return the whole JSON again:\n%s' % (json.dumps(draft, ensure_ascii=False),
                                                 '\n'.join('- %s' % f['message'] for f in findings)))
    return system, user


def body_sentences(doc):
    """[(field, sentence dict)] over all sections, in order."""
    out = []
    for k, paras in (doc.get('sections') or {}).items():
        for pi, p in enumerate(paras or []):
            for si, s in enumerate(p.get('sentences') or []):
                out.append(('%s[%d].%d' % (k, pi, si), k, s))
    return out


def words(doc):
    parts = [doc.get('dek', '')] + list(doc.get('short_version') or []) + [s['text'] for _f, _k, s in body_sentences(doc)]
    return len(re.findall(r"[\w'’$%.-]+", ' '.join(parts)))


DERIVE = re.compile(r'\b(which is|that is|i\.e\.|meaning|an? (?:improvement|increase|gain|jump|rise) of|up by)\b', re.I)
LIST_START = re.compile(r'^\s*(?:[-•*·]|\d+[.)])\s')


def check(doc, story, today=None):
    frags = {f['id']: f['text'] for f in story['fragments']}
    boiler = {f['id'] for f in story['fragments'] if f.get('kind') == 'boilerplate'}
    alltext = '\n'.join(frags.values())
    allnorm = norm(alltext).lower()
    out = []
    decision = (doc.get('selection') or {}).get('decision')

    def add(code, field, msg):
        out.append({'code': code, 'field': field, 'message': '%s: %s' % (field, msg)})

    def cited_numbers(field, text, src):
        good = [s for s in src if s in frags]
        if [s for s in src if s not in frags]:
            add('UNKNOWN_SOURCE', field, 'cites unknown fragment ids %s' % ', '.join(s for s in src if s not in frags))
        ctext = '\n'.join(frags[s] for s in good)
        for v in numbers(text):
            if not number_in(v, ctext):
                where = [s for s in frags if number_in(v, frags[s])]
                add('NUMBER_NOT_IN_CITED', field, '"%s" is not in the cited fragments %s%s' % (
                    v, ', '.join(good) or '(none)', ('; it occurs in %s' % ', '.join(where)) if where else
                    '; it occurs in no fragment'))
        return good

    # --- shape
    sv = doc.get('short_version') or []
    if len(sv) != 3:
        add('SHORT_VERSION_COUNT', 'short_version', '%d items, exactly 3' % len(sv))
    for i, t in enumerate(sv):
        if len(t.split()) > 22:
            add('SHORT_VERSION_LONG', 'short_version[%d]' % i, '%d words, at most 20' % len(t.split()))
    secs = doc.get('sections') or {}
    if decision == 'card':
        if any(secs.get(k) for k in secs):
            add('CARD_HAS_BODY', 'sections', 'a card has only headline, dek, short_version, key_facts and cover_line')
    else:
        for k, h in blocks(story['type']):
            paras = secs.get(k) or []
            if not paras:
                add('SECTION_MISSING', 'sections.%s' % k, 'the "%s" block needs one paragraph' % h)
            for pi, p in enumerate(paras):
                n = len(p.get('sentences') or [])
                lo = 1 if k == 'unknowns' else 2
                if not lo <= n <= 4:
                    add('PARAGRAPH_SIZE', 'sections.%s[%d]' % (k, pi), '%d sentences; a paragraph has %d to 4' % (n, lo))
        n = words(doc)
        if not 300 <= n <= 600:
            add('LENGTH', 'document', '%d words; an article has 300 to 600' % n)
    # --- sentences
    for field, k, s in body_sentences(doc):
        t = s.get('text', '')
        if LIST_START.search(t) or '\n' in t.strip():
            add('LIST_IN_PROSE', field, 'no lists outside short_version: write a sentence')
        if k == 'why_it_matters':
            for v in numbers(t):
                add('NUMBER_IN_WHY', field, 'no numbers in Why it matters ("%s")' % v)
            continue
        if k == 'unknowns':
            for v in numbers(t):
                if not number_in(v, alltext):
                    add('NUMBER_NOT_IN_SOURCE', field, '"%s" occurs in no fragment' % v)
            continue
        src = s.get('sources') or []
        if not src:
            add('NO_SOURCE', field, 'a fact sentence cites at least one fragment: "%s"' % t[:120])
            continue
        good = cited_numbers(field, t, src)
        if good and set(good) <= boiler and k == 'what_is_new':
            add('BOILERPLATE_FACT', field, 'company boilerplate is background, not news')
        figs = [(v, [x for x in good if number_in(v, frags[x])]) for v in numbers(t)]
        if DERIVE.search(t) and len({tuple(w) for _v, w in figs if w}) > 1:
            add('MERGED_FIGURES', field, 'two figures from different fragments joined into one claim: "%s"' % t[:160])
    for i, kf in enumerate(doc.get('key_facts') or []):
        v = (kf.get('value') or '').strip()
        if kf.get('field') == 'Code released' and v.lower() == 'unknown':
            continue
        if kf.get('field') == 'Released' and v == story.get('published') and not kf.get('sources'):
            continue                     # the publication date of the source itself (source metadata, not a fragment)
        if not kf.get('sources'):
            add('NO_SOURCE', 'key_facts.%s' % kf.get('field'), 'a side-card value needs a source, or leave the field out')
            continue
        cited_numbers('key_facts.%s' % kf.get('field'), v, kf['sources'])
    fields_seen = [kf.get('field') for kf in doc.get('key_facts') or []]
    for f in set(fields_seen):
        if fields_seen.count(f) > 1:
            add('KEY_FACT_REPEATED', 'key_facts.%s' % f, 'one value per field')
    for i, c in enumerate(doc.get('vendor_claims') or []):
        if not c.get('sources'):
            add('NO_SOURCE', 'vendor_claims[%d]' % i, 'a vendor claim needs its fragment')
        else:
            cited_numbers('vendor_claims[%d]' % i, c.get('claim', ''), c['sources'])
        if norm(c.get('claimant', '')).lower().split(' ')[0] not in allnorm:
            add('NAME_NOT_IN_SOURCE', 'vendor_claims[%d]' % i, 'claimant "%s" is not in the fragments' % c.get('claimant'))
    for field in ('headline', 'dek', 'cover_line'):
        for v in numbers(doc.get(field, '')):
            if not number_in(v, alltext):
                add('NUMBER_NOT_IN_SOURCE', field, '"%s" occurs in no fragment' % v)
    for i, t in enumerate(sv):
        for v in numbers(t):
            if not number_in(v, alltext):
                add('NUMBER_NOT_IN_SOURCE', 'short_version[%d]' % i, '"%s" occurs in no fragment' % v)
    # --- wording, attribution, names, markers, percent points
    visible = [('headline', doc.get('headline', '')), ('dek', doc.get('dek', '')), ('cover_line', doc.get('cover_line', ''))]
    visible += [('short_version[%d]' % i, t) for i, t in enumerate(sv)]
    visible += [(f, s.get('text', '')) for f, _k, s in body_sentences(doc)]
    for field, t in visible:
        if re.search(r'\[S\d+(?:,\s*S\d+)*\]', t):
            add('INLINE_MARKER', field, 'fragment ids belong in "sources", not in the text')
        for m in PROMO.finditer(t):
            add('PROMO_WORDING', field, 'advertising wording "%s"' % m.group(0))
        for s in sentences(t):
            m = CLAIM.search(s)
            if m and not ATTRIB.search(s) and not re.search(r'"[^"]*' + re.escape(m.group(0)) + r'[^"]*"', s):
                if field in ('cover_line', 'headline') and re.search(re.escape(m.group(0)), alltext, re.I):
                    continue
                add('UNATTRIBUTED_CLAIM', field, 'claim "%s" needs who says so in the same sentence: "%s"' % (
                    m.group(0), s.strip()[:160]))
        for name in re.findall(r'(?<![.!?]\s)(?<!^)\b([A-Z][\w.-]*[A-Za-z0-9](?:\s[A-Z][\w-]*)*)', t):
            first = name.split()[0]
            if first in COMMON or len(first) < 3:
                continue
            if norm(first).lower() not in allnorm:
                add('NAME_NOT_IN_SOURCE', field, 'name "%s" is not in the fragments' % name)
        for m in re.finditer(r'(?:improv\w*|increas\w*|ris\w*|gain\w*|boost\w*|jump\w*|grow\w*)\s+(?:of\s+|by\s+)?'
                             r'(?:more than |about |nearly |almost |over )?(\d+(?:\.\d+)?)\s?(?:%|percent)'
                             r'(?!\s?(?:age)?\s?points)', t, re.I):
            for a, b in re.findall(r'from (?:about |around |nearly )?(\d+(?:\.\d+)?)\s?(?:%|percent)\s+to\s+(?:about )?'
                                   r'(\d+(?:\.\d+)?)\s?(?:%|percent)', t, re.I):
                if abs(float(b) - float(a) - float(m.group(1))) < 1.0:
                    add('PERCENT_POINTS', field, '"%s": %s%% to %s%% is %s percentage points, not percent' % (
                        m.group(0), a, b, m.group(1)))
    # --- freshness, thin articles, cover line
    age = age_days(story, today) if today else None
    if age is not None and age > FRESH_DAYS.get(story['type'], 7):
        head = doc.get('dek', '') + ' ' + doc.get('headline', '')
        month = MONTHS[int(story['published'][5:7]) - 1]
        if month not in head and story['published'][:4] not in head:
            add('STALE_NOT_DATED', 'dek', 'the source is from %s (%d days before today): say so in the dek' % (
                story['published'], age))
        if decision == 'article':
            add('STALE_ARTICLE', 'selection', 'a %d-day-old source is a card, unless it reports something new' % age)
    if decision == 'article':
        used = {x for _f, k, s in body_sentences(doc) if k not in ('why_it_matters', 'unknowns')
                for x in s.get('sources') or [] if x in frags and x not in boiler}
        if len(used) < 4:
            add('THIN_ARTICLE', 'selection', 'an article needs facts from at least 4 non-boilerplate fragments; this is a card')
    cl = doc.get('cover_line', '')
    if len(cl) > 60:
        add('COVER_LINE_LENGTH', 'cover_line', '%d characters, at most 60' % len(cl))
    if '…' in cl or '...' in cl or cl.endswith('?'):
        add('COVER_LINE_TEXT', 'cover_line', 'no ellipsis or question')
    if len(doc.get('headline', '')) > 90:
        add('HEADLINE_LENGTH', 'headline', '%d characters, at most 90' % len(doc['headline']))
    for field, _k, s in body_sentences(doc):
        t = s.get('text', '')
        for f in frags.values():
            if len(t) > 60 and norm(t).strip(' .').lower() in norm(f).lower():
                add('SOURCE_COPIED', field, 'sentence copied from the source: retell it')
    return out


# ------------------------------------------------------------------ rendering
def paragraphs(doc, key):
    return [' '.join(re.sub(r'\s*\[S\d+(?:,\s*S\d+)*\]', '', s['text']).strip() for s in p.get('sentences') or [])
            for p in (doc.get('sections') or {}).get(key) or []]


def markdown(doc, story):
    lines = ['# ' + doc['headline'], '', '*%s*' % doc['dek'], '', '**Short version**', '']
    lines += ['- ' + t for t in doc.get('short_version') or []]
    if doc['selection']['decision'] == 'article':
        for k, h in blocks(story['type']):
            ps = paragraphs(doc, k)
            if ps:
                lines += ['', '## ' + h, ''] + [p + '\n' for p in ps]
                if lines[-1].endswith('\n'):
                    lines[-1] = lines[-1][:-1]
    lines += ['', '## Sources', '', '- %s, "%s" (%s): %s' % (story['publisher'], story['title'], story['published'],
                                                         story['url'])]
    kf = [x for x in doc.get('key_facts') or [] if (x.get('value') or '').strip()]
    if kf:
        lines += ['', '---', '', '**Key facts** (side card)', '', '| | |', '|---|---|']
        lines += ['| %s | %s |' % (x['field'], x['value'].replace('|', '/')) for x in kf]
    lines += ['', '*Cover line:* %s · *%s · %s · %s*' % (doc['cover_line'], doc.get('category', ''),
                                                       doc['selection']['decision'], story['type']), '']
    return '\n'.join(lines)


def stats(doc):
    """Words, paragraphs, lists outside short_version (rendered)."""
    paras = sum(len(paragraphs(doc, k)) for k in (doc.get('sections') or {}))
    lists = sum(1 for _f, _k, s in body_sentences(doc) if LIST_START.search(s.get('text', '')) or '\n' in s.get('text', '').strip())
    return {'words': words(doc), 'paragraphs': paras, 'lists_outside_short_version': lists}
