"""AI News prototype: the news format, type hints, the Gemma prompt, deterministic fact checks and Markdown rendering.

Offline only. The input is a story file with verbatim source fragments (S1, S2, ...); every factual sentence of the
output cites the fragments it retells. Numbers, versions, prices, dates and benchmark scores are accepted only when
they occur in a cited fragment (or, for uncited fields, in some fragment). This is a prototype for the proposal in
docs/ai-news/PROPOSAL.md, not a contract implementation."""
import json
import re
import unicodedata

CATEGORIES = ('models', 'agents', 'ai_coding', 'local_ai', 'open_source', 'ai_security', 'research', 'hardware',
              'generative_media', 'robotics', 'business', 'regulation', 'benchmarks', 'pricing')

TYPE_HINTS = {
    'model_release': (
        'Model or tool release. Lead: who released what, and the one thing that is new. Main facts, in this order when '
        'the source gives them: what kind of model or tool it is; size and architecture; where it runs and how to get '
        'it (API, weights, apps); price; license; the vendor\'s own benchmark or speed claims, always attributed to '
        'the vendor and never turned into "the best model". Why it matters: for a developer, an admin or someone who '
        'runs models locally. Unknowns: independent tests, hardware needs, anything the vendor did not publish.'),
    'research': (
        'Research result. Lead: what the researchers built or found, and the headline result as the source states '
        'it. Main facts: who (institutions), the method in plain words, the evaluation setup (datasets, number of '
        'tasks), the results with their exact units, where it is published or presented. Keep the difference between '
        '"percent" and "percentage points" exactly as the source has it. Why it matters: what could change for '
        'people who build with models. Unknowns: code or weights availability, results outside the paper\'s tests.'),
    'pricing': (
        'Price or limits change. Lead: what changes, for whom, and from which date. Main facts: old and new prices or '
        'limits with units, the date it takes effect, which models or tiers are covered and which are not, how to '
        'opt out or adapt. Why it matters: who pays more or less (by workload). Unknowns: what the source leaves open.'),
    'regulation': (
        'Regulation or policy. Lead: which body decided what, and the date that matters for readers. Main facts: '
        'the rule in plain words, who must comply, deadlines, penalties only if the source states them, the '
        'procedural status (proposed, approved, adopted, in force) exactly as the source says. Why it matters: '
        'for companies and developers that ship AI. Unknowns: later steps the source does not confirm.'),
    'hardware': (
        'Hardware news (chips, accelerators, servers, data centers). Lead: who shipped or announced what. Main '
        'facts: the product, form factor and specifications only from the source, availability, volumes, customers '
        'as named or described by the source. Why it matters: for people who build or run AI systems. Unknowns: '
        'performance figures or prices the source does not give.'),
}

FORMAT_RULES = """You write one news item for the AI News section of CyberDat, a technology site. It is a news feed about
the AI industry, not a security bulletin: no "What happened / What to do", no versions table, no KEV.

Readers: developers, system administrators and people who run AI models locally. Tone: a good technology newsroom.
Clear, specific, calm. No advertising tone.

Use ONLY the source fragments given below. Each fragment has an id (S1, S2, ...).

Fields:
- headline: the essence in one line, at most 90 characters, no clickbait, no question.
- lead: what is new, in one or two sentences. Name who did it.
- key_facts: 3 to 7 items. Each item is one or two sentences that retell source fragments in your own words, with the
  ids of the fragments it relies on in "sources". Specifications, availability, prices, licenses, dates, sizes and
  benchmark results appear ONLY here or in context, and only when a cited fragment states them.
- why_it_matters: 1 to 3 short items in your own words for the reader. No new numbers, names or claims here; it
  explains consequences of the facts above.
- context: 0 to 3 items, only comparisons or background that the fragments give, with sources. Never invent a
  comparison with another product or company.
- unknowns: 0 to 3 items: what a careful reader would want to know and the source does not say. Do not pad.
- cover_line: a factual line for the cover image plate, at most 60 characters, no ellipsis, no question.
- selection: "article" when the source gives enough for a full news item (what is new, concrete facts, why readers
  care); "card" when it is thin (a single fact, an operating update such as deliveries, orders, hires or a
  partnership without product details, a stale announcement); give the reason. Fragments marked (company
  boilerplate) are background about the company, not news: they never count towards an article and may be used at
  most once, in context.

Fact rules:
- Every number, price, date, size, speed, percentage and benchmark score must be copied exactly from a cited
  fragment, with its unit. Do not convert units, do not compute new numbers, do not round.
- Claims of being first, fastest, cheapest, best, leading or ahead of others are the vendor's claims: write who says
  so ("Amazon says ...", "according to the researchers"). Never write "the best model in the world" or similar.
- Forbidden words: revolutionary, game-changer, groundbreaking, unprecedented, stunning, incredible, blazing,
  cutting-edge, world-class, industry-leading (unless quoted and attributed).
- Do not copy sentences: retell. Short quotes are allowed only with quotation marks and the speaker.
- No names of people, companies or products that are not in the fragments.
- The source date: if the source was published more than 7 days before today (30 for research), the lead must say when (month and
  year) and the item is a "card" unless the source itself reports something new; never present old news as new, and
  never write that a future step happened (adoption, entry into force, a deadline passing) unless a fragment says so.
- Do not write fragment ids inside the text; put them only in "sources".
- Percent and percentage points: "from 38 percent to 72 percent" is a rise of 34 percentage points, not "34 percent".
  Copy each figure with the exact wording of its own fragment; do not merge two figures from different sentences.
- Headline and lead: a change that takes effect later is written in the future tense with its date.

Length: an article is 250 to 500 words in total (lead, key_facts, why_it_matters, context, unknowns); a card is
80 to 200 words."""

SCHEMA = {
    'type': 'object',
    'properties': {
        'selection': {'type': 'object', 'properties': {'decision': {'type': 'string', 'enum': ['article', 'card']},
                                                         'reason': {'type': 'string'}},
                      'required': ['decision', 'reason']},
        'category': {'type': 'string', 'enum': list(CATEGORIES)},
        'headline': {'type': 'string'},
        'lead': {'type': 'string'},
        'key_facts': {'type': 'array', 'items': {'type': 'object', 'properties': {
            'text': {'type': 'string'}, 'sources': {'type': 'array', 'items': {'type': 'string'}}},
            'required': ['text', 'sources']}},
        'why_it_matters': {'type': 'array', 'items': {'type': 'string'}},
        'context': {'type': 'array', 'items': {'type': 'object', 'properties': {
            'text': {'type': 'string'}, 'sources': {'type': 'array', 'items': {'type': 'string'}}},
            'required': ['text', 'sources']}},
        'unknowns': {'type': 'array', 'items': {'type': 'string'}},
        'cover_line': {'type': 'string'},
    },
    'required': ['selection', 'category', 'headline', 'lead', 'key_facts', 'why_it_matters', 'context', 'unknowns',
                 'cover_line'],
}


def prompt(story, today):
    frags = '\n'.join('[%s]%s %s' % (f['id'], ' (company boilerplate)' if f.get('kind') == 'boilerplate' else '',
                                      f['text']) for f in story['fragments'])
    user = ('Story type: %s\n%s\n\nToday: %s\nSource: %s, "%s", published %s\n\nSource fragments:\n%s\n\n'
            'Write the news item as JSON with the fields described.' % (
                story['type'], TYPE_HINTS[story['type']], today, story['publisher'], story['title'],
                story['published'], frags))
    return FORMAT_RULES, user


def repair_prompt(story, today, draft, findings):
    system, user = prompt(story, today)
    user += ('\n\nYour previous JSON:\n%s\n\nThe checker found these problems. Fix each one, change nothing else, and '
             'return the whole JSON again:\n%s' % (json.dumps(draft, ensure_ascii=False),
                                                 '\n'.join('- %s' % f['message'] for f in findings)))
    return system, user


# ------------------------------------------------------------------ checks
PROMO = re.compile(r'\b(revolutionar\w*|game[- ]chang\w*|groundbreaking|unprecedented|stunning|incredible|blazing\w*|'
                   r'cutting[- ]edge|world[- ]class|industry[- ]leading|best[- ]in[- ]class|best model|'
                   r'most powerful|world\'s (?:best|fastest|first|most))\b', re.I)
CLAIM = re.compile(r'\b(first|fastest|cheapest|lowest[- ]cost|best|leading|outperform\w*|beats?|ahead of|'
                   r'more than twice as fast|faster than|cheaper than|state[- ]of[- ]the[- ]art|top)\b', re.I)
ATTRIB = re.compile(r'\b(says?|said|according to|claims?|claimed|reports?|reported|states?|stated|describes?|'
                    r'calls?|writes?|wrote|figures?|its own (?:tests|runs|benchmarks)|in (?:its|their) (?:tests|'
                    r'benchmarks|evaluation)|measured by|by (?:its|their) (?:count|measure))\b', re.I)
NUM = re.compile(r'(?<![\w.])(?:\$|€|£)?\d[\d,]*(?:\.\d+)?(?:\s?(?:%|x|×))?')
WORD_NUM = {'percent': '%', 'per cent': '%'}
COMMON = {'AI', 'LLM', 'LLMs', 'API', 'APIs', 'GPU', 'GPUs', 'CPU', 'EU', 'US', 'U.S.', 'The', 'A', 'An', 'It', 'This',
          'That', 'These', 'Those', 'For', 'In', 'On', 'At', 'By', 'With', 'Without', 'From', 'To', 'And', 'But', 'Or',
          'If', 'When', 'While', 'As', 'Its', 'Their', 'They', 'There', 'What', 'Why', 'How', 'Who', 'No', 'Not',
          'Developers', 'Teams', 'Users', 'Companies', 'Readers', 'Anyone', 'Admins', 'Researchers', 'Independent',
          'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October',
          'November', 'December', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'}


def norm(t):
    t = unicodedata.normalize('NFKC', t or '').replace('\u2019', "'").replace('\u2018', "'")
    t = re.sub(r'(\d),(\d{3})', r'\1\2', t)
    t = re.sub(r'\s?per ?cent\b|\s?percent\b', '%', t, flags=re.I)
    t = re.sub(r'(\d)\s?(x|×)(?![a-z])', r'\1x', t)
    return t


def numbers(t):
    out = []
    for m in NUM.finditer(norm(t)):
        v = m.group(0).replace(' ', '').replace('×', 'x').rstrip(',')
        if re.fullmatch(r'\d', v):        # single digits are usually counting words in prose ("one", "1 of 3")
            continue
        out.append(v)
    return out


def number_in(v, text):
    n = norm(text)
    core = re.sub(r'^[\$€£]', '', v).rstrip('%x')
    if not re.search(r'(?<![\d.])' + re.escape(core) + r'(?![\d])', n):
        return False
    if v.startswith(('$', '€', '£')) and not re.search(re.escape(v[0]) + r'\s?' + re.escape(core) + r'(?!\d)', n):
        return False
    if v.endswith('%') and not re.search(re.escape(core) + r'\s?%', n):
        return False
    if v.endswith('x') and not re.search(re.escape(core) + r'\s?x', n):
        return False
    return True


def sentences(t):
    return [s for s in re.split(r'(?<=[.!?])\s+', t or '') if s.strip()]


def words(doc):
    parts = [doc.get('lead', '')] + [f['text'] for f in doc.get('key_facts') or []] + list(doc.get('why_it_matters') or []) \
        + [c['text'] for c in doc.get('context') or []] + list(doc.get('unknowns') or [])
    return len(re.findall(r"[\w'’$%.-]+", ' '.join(parts)))


def age_days(story, today):
    import datetime
    try:
        a = datetime.date.fromisoformat(story['published'])
        b = datetime.date.fromisoformat(today)
    except (KeyError, ValueError):
        return None
    return (b - a).days


FRESH_DAYS = {'research': 30}          # news types: 7 days


MONTHS = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October',
          'November', 'December')


def check(doc, story, today=None):
    """[{code, field, message}] - deterministic checks; the editor (and the proposal) add the human fact check."""
    frags = {f['id']: f['text'] for f in story['fragments']}
    alltext = '\n'.join(frags.values())
    allnorm = norm(alltext)
    out = []

    def add(code, field, msg):
        out.append({'code': code, 'field': field, 'message': '%s: %s' % (field, msg)})

    cited = [('key_facts[%d]' % i, f) for i, f in enumerate(doc.get('key_facts') or [])] + \
            [('context[%d]' % i, c) for i, c in enumerate(doc.get('context') or [])]
    for field, item in cited:
        src = [s for s in item.get('sources') or [] if s in frags]
        bad = [s for s in item.get('sources') or [] if s not in frags]
        if bad:
            add('UNKNOWN_SOURCE', field, 'cites unknown fragment ids %s' % ', '.join(bad))
        if not src:
            add('NO_SOURCE', field, 'a fact item must cite at least one fragment')
            continue
        text = '\n'.join(frags[s] for s in src)
        for v in numbers(item['text']):
            if not number_in(v, text):
                where = [s for s in frags if number_in(v, frags[s])]
                add('NUMBER_NOT_IN_CITED', field, '"%s" is not in the cited fragments %s%s' % (
                    v, ', '.join(src), ('; it occurs in %s' % ', '.join(where)) if where else '; it occurs in no fragment'))
    for field in ('headline', 'lead', 'cover_line'):
        for v in numbers(doc.get(field, '')):
            if not number_in(v, alltext):
                add('NUMBER_NOT_IN_SOURCE', field, '"%s" occurs in no fragment' % v)
    for i, t in enumerate(doc.get('why_it_matters') or []):
        for v in numbers(t):
            add('NUMBER_IN_WHY', 'why_it_matters[%d]' % i, 'no numbers here ("%s"); facts belong in key_facts' % v)
    for i, t in enumerate(doc.get('unknowns') or []):
        for v in numbers(t):
            if not number_in(v, alltext):
                add('NUMBER_NOT_IN_SOURCE', 'unknowns[%d]' % i, '"%s" occurs in no fragment' % v)
    fields = [('headline', doc.get('headline', '')), ('lead', doc.get('lead', '')), ('cover_line', doc.get('cover_line', ''))]
    fields += [(f, it['text']) for f, it in cited]
    fields += [('why_it_matters[%d]' % i, t) for i, t in enumerate(doc.get('why_it_matters') or [])]
    fields += [('unknowns[%d]' % i, t) for i, t in enumerate(doc.get('unknowns') or [])]
    for field, t in fields:
        for m in PROMO.finditer(t):
            add('PROMO_WORDING', field, 'advertising wording "%s"' % m.group(0))
        for s in sentences(t):
            m = CLAIM.search(s)
            if m and not ATTRIB.search(s) and not re.search(r'"[^"]*' + re.escape(m.group(0)) + r'[^"]*"', s):
                if field == 'cover_line' or field == 'headline':
                    if not re.search(re.escape(m.group(0)), alltext, re.I):
                        add('UNATTRIBUTED_CLAIM', field, 'comparative claim "%s" not in the source' % m.group(0))
                    continue
                add('UNATTRIBUTED_CLAIM', field, 'comparative claim "%s" needs who says so in the same sentence: '
                    '"%s"' % (m.group(0), s.strip()[:160]))
        for name in re.findall(r'(?<![.!?]\s)(?<!^)\b([A-Z][\w.-]*[A-Za-z0-9](?:\s[A-Z][\w-]*)*)', t):
            first = name.split()[0]
            if first in COMMON or len(first) < 3:
                continue
            if norm(first).lower() not in allnorm.lower():
                add('NAME_NOT_IN_SOURCE', field, 'name "%s" is not in the fragments' % name)
    for field, t in fields:
        if re.search(r'\[S\d+(?:,\s*S\d+)*\]', t):
            add('INLINE_MARKER', field, 'fragment ids belong in "sources", not in the text')
        for m in re.finditer(r'(?:improv\w*|increas\w*|ris\w*|gain\w*|boost\w*|jump\w*|grow\w*)\s+(?:of\s+|by\s+)?'
                             r'(?:more than |about |nearly |almost |over )?(\d+(?:\.\d+)?)\s?(?:%|percent)(?!\s?(?:age)?\s?points)', t, re.I):
            for a, b in re.findall(r'from (?:about |around |nearly )?(\d+(?:\.\d+)?)\s?(?:%|percent)\s+to\s+(?:about )?(\d+(?:\.\d+)?)\s?(?:%|percent)', t + ' ' + alltext, re.I):
                if abs(float(b) - float(a) - float(m.group(1))) < 1.0:
                    add('PERCENT_POINTS', field, '"%s": the difference between %s%% and %s%% is %s percentage points, not percent; '
                        'keep each figure as its own fragment words it' % (m.group(0), a, b, m.group(1)))
                    break
    for i, t in enumerate(doc.get('unknowns') or []):
        if len(t.split()) < 4:
            add('UNKNOWN_TOO_SHORT', 'unknowns[%d]' % i, '"%s" is not a sentence about what is unknown' % t)
    age = age_days(story, today) if today else None
    window = FRESH_DAYS.get(story['type'], 7)
    if age is not None and age > window:
        head = doc.get('lead', '') + ' ' + doc.get('headline', '')
        month = MONTHS[int(story['published'][5:7]) - 1]
        if month not in head and story['published'][:4] not in head:
            add('STALE_NOT_DATED', 'lead', 'the source is from %s (%d days before today): say so in the lead' % (story['published'], age))
        if (doc.get('selection') or {}).get('decision') == 'article':
            add('STALE_ARTICLE', 'selection', 'a %d-day-old source is a card, unless it reports something new' % age)
    boiler = {f['id'] for f in story['fragments'] if f.get('kind') == 'boilerplate'}
    for i, f in enumerate(doc.get('key_facts') or []):
        if f.get('sources') and set(f['sources']) <= boiler:
            add('BOILERPLATE_FACT', 'key_facts[%d]' % i, 'company boilerplate is background, not a news fact (context at most)')
    substantive = [f for f in doc.get('key_facts') or [] if f.get('sources') and not set(f['sources']) <= boiler]
    if (doc.get('selection') or {}).get('decision') == 'article' and len({s for f in substantive for s in f['sources']}) < 4:
        add('THIN_ARTICLE', 'selection', 'an article needs facts from at least 4 non-boilerplate fragments; this is a card')
    cl = doc.get('cover_line', '')
    if len(cl) > 60:
        add('COVER_LINE_LENGTH', 'cover_line', '%d characters, at most 60' % len(cl))
    if '…' in cl or '...' in cl or cl.endswith('?'):
        add('COVER_LINE_TEXT', 'cover_line', 'no ellipsis or question')
    if len(doc.get('headline', '')) > 90:
        add('HEADLINE_LENGTH', 'headline', '%d characters, at most 90' % len(doc['headline']))
    n = words(doc)
    decision = (doc.get('selection') or {}).get('decision')
    lo, hi = (250, 500) if decision == 'article' else (80, 200)
    if not lo <= n <= hi:
        add('LENGTH', 'document', '%d words; a %s has %d to %d' % (n, decision, lo, hi))
    if not 3 <= len(doc.get('key_facts') or []) <= 7:
        add('KEY_FACTS_COUNT', 'key_facts', '%d items, 3 to 7' % len(doc.get('key_facts') or []))
    if not doc.get('why_it_matters'):
        add('WHY_MISSING', 'why_it_matters', 'at least one item')
    for field, item in cited:
        for s in sentences(item['text']):
            for f in frags.values():
                if len(s) > 60 and norm(s).strip(' .').lower() in norm(f).lower():
                    add('SOURCE_COPIED', field, 'sentence copied from the source: retell it')
    return out


# ------------------------------------------------------------------ rendering
def markdown(doc, story):
    ids = {f['id'] for f in story['fragments']}
    def plain(t):
        return re.sub(r'\s*\[S\d+(?:,\s*S\d+)*\]', '', t)

    def cite(item):
        return ' [%s]' % ', '.join(s for s in item.get('sources') or [] if s in ids) if item.get('sources') else ''
    lines = ['# ' + doc['headline'], '', '*%s · %s · %s*' % (doc.get('category', ''), doc['selection']['decision'],
                                                            story['type']), '', doc['lead'], '', '## Main facts', '']
    lines += ['- ' + plain(f['text']) + cite(f) for f in doc['key_facts']]
    lines += ['', '## Why it matters', ''] + ['- ' + t for t in doc['why_it_matters']]
    if doc.get('context'):
        lines += ['', '## Context', ''] + ['- ' + plain(c['text']) + cite(c) for c in doc['context']]
    if doc.get('unknowns'):
        lines += ['', '## What we don\'t know yet', ''] + ['- ' + plain(t) for t in doc['unknowns']]
    lines += ['', '## Sources', '', '- %s, "%s" (%s): %s' % (story['publisher'], story['title'], story['published'],
                                                         story['url']),
              '', '*Cover line:* ' + doc['cover_line'], '']
    return '\n'.join(lines)
