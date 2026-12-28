"""Document 8, an article made for its page (owner 26.12): the reference of its checks. Standard library only.

The article is a dict of texts and lists of texts; the source is one text. check() names every sentence with a number, a
version, a date or a name the source does not have, and every sentence taken over word for word: these are marks for the
editor and never refuse an article. It knows nothing about CVEs: any source can be compared. validate_document() and
provenance() refuse what does not belong to the job or could do harm. includes/c2/page.php does the same in PHP."""
import json
import re
from pathlib import Path

R = json.loads(Path(__file__).with_name('page-checks.json').read_text(encoding='utf-8'))
MONTHS = {m: i + 1 for i, m in enumerate(R['months'])} | {m[:3]: i + 1 for i, m in enumerate(R['months'])} | {'sept': 9}
M = r'(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b\.?'
DATES = ((r'\b(\d{4})-(\d{2})-(\d{2})(?!\d)', 'ymd'), (r'\b(\d{1,2})(?:st|nd|rd|th)?(?: of)? ' + M + r'(?:,? (\d{4})\b)?', 'dMy'), (r'\b' + M + r' (\d{1,2})(?:st|nd|rd|th)?\b(?!:)(?:,? (\d{4})\b)?', 'Mdy'),
         (r'\b' + M + r',? (?:of )?(\d{4})\b', 'My'), (r'\b(?:in|since|until|by|early|late|mid|during|of|from|before|after)[ -]' + M, 'M'))
WORD = r"[^\W_](?:[\w.'’&+#/-]*[\w+#])?"
QUOTE = r'[“"]([^“”"]+)[”"]|(?<!\w)[‘\']([^‘’\']+)[’\'](?!\w)'
TOLD = r'\d+(?:\.\d+)+|\w+'                               # the words of the copy check; a version is one word


def sentences(text):
    """The text cut at its full stops; an abbreviation ends no sentence."""
    out, start = [], 0
    for m in re.finditer(r'[.!?][”"\'’)]*(?=\s+[“"\'‘(]?[A-Z0-9])', text):
        if text[start:m.start() + 1].endswith(tuple(R['abbreviations'])) or re.search(r'\b[A-Z]\.$', text[start:m.start() + 1]):
            continue
        out.append(text[start:m.end()].strip())
        start = m.end()
    return [x for x in out + [text[start:].strip()] if x]


def fields(doc):
    """[(place, text)] of every text the journalist wrote, in the order of the page."""
    out = []
    for k in ('headline', 'subheadline', 'in_short', 'what_it_is', 'what_happened', 'explanation', 'steps', 'attack', 'attacker_gets', 'impact', 'what_this_means', 'what_to_do', 'unknowns'):
        v = doc.get(k)
        for i, x in enumerate(v if isinstance(v, list) else []):
            out += [('%s/%d/%s' % (k, i, p), x[p]) for p in ('title', 'text')] if isinstance(x, dict) else [('%s/%d' % (k, i), x)]
        if isinstance(v, str) and v:
            out.append((k, v))
    return out


def _dates(text):
    """[(year or None, month, day or None)] and the text without them."""
    out = []
    for pattern, order in DATES:
        def take(m, order=order):
            g = m.groups()
            y, mo, d = {'ymd': lambda: (int(g[0]), int(g[1]), int(g[2])), 'dMy': lambda: (g[2] and int(g[2]), g[1], int(g[0])), 'Mdy': lambda: (g[2] and int(g[2]), g[0], int(g[1])),
                        'My': lambda: (int(g[1]), g[0], None), 'M': lambda: (None, g[0], None)}[order]()
            mo = mo if isinstance(mo, int) else MONTHS[mo.lower()[:3]]
            if not 1 <= mo <= 12 or d is not None and not 1 <= d <= 31 or order == 'M' and not g[0][0].isupper():
                return m[0]
            out.append(((y, mo, d), m[0].strip()))
            return ' '
        text = re.sub(pattern, take, text, flags=re.I)
    return out, text


VERSION = r'(?<![\w.])[vV]?(\d+(?:\.\d+)+(?:[-+_][A-Za-z0-9.]*[A-Za-z0-9]|[A-Z]\d+(?:\.\d+)*)?)'
NUMBER = r'(?<![\w.,-])[$€£]?(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?=%|[^\w.]|\.(?!\d)|$|[kKmMbB]\b)'


def _numbers(text):
    """[(value or (low, high), as it stands)] of digits and of number words."""
    out = [(int(m[1].replace(',', '')), m[0]) for m in re.finditer(NUMBER, text)]
    n, s, vague = R['number_words'], R['scales'], R['vague_numbers']
    for m in re.finditer(r'\b(%s)(?:[- ](%s))?(?: (%s))?\b(?!-)|\b(?:a|one) (%s)\b|\b(%s)\b' % ('|'.join(n), '|'.join(k for k, v in n.items() if v < 10), '|'.join(s), '|'.join(s), '|'.join(vague)), text, re.I):
        g = [x.lower() if x else x for x in m.groups()]
        if g[4]:
            out.append((tuple(vague[g[4]]), m[0]))
        else:
            out.append((s[g[3]] if g[3] else (n[g[0]] + (n[g[1]] if g[1] and n[g[0]] >= 20 else 0)) * (s[g[2]] if g[2] else 1), m[0]))
    return out


class Source:
    """The source, read once: its dates, versions, numbers, words and running text."""

    def __init__(self, text):
        self.text = re.sub(r'\s+', ' ', text)
        found, rest = _dates(self.text)
        self.dates = {d for d, _x in found} | {(None, MONTHS[m[1].lower()[:3]], None) for m in re.finditer(r'\b' + M, self.text, re.I) if m[1][0].isupper()}      # "a September attack"
        self.versions = {m[1].lower() for m in re.finditer(VERSION, self.text)}
        for v in list(self.versions):                       # the branch of a release, 8.2 of 8.2.14, is a name everybody uses for it
            part = re.match(r'\d+(?:\.\d+)+', v)[0].split('.')
            self.versions |= {'.'.join(part[:n]) for n in range(2, len(part) + 1)}
        self.counts = {v for v, _x in _numbers(re.sub(VERSION, ' ', re.sub(r'\bCVE-\d+-\d+', ' ', rest))) if not isinstance(v, tuple) and not 1900 <= v < 2100}      # no year, no CVE
        self.numbers = self.counts | {int(x) for x in re.findall(r'\d+', self.text) if len(x) < 13}
        ids = set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', self.text.upper()))
        self.numbers |= {len(ids)} if ids else set()        # "two flaws": the source names two
        self.vague = {w for w in R['vague_numbers'] if re.search(r'\b%s\b' % w, self.text, re.I)}
        self.words = set()
        for w in re.findall(WORD, self.text):
            self.words |= {w.lower(), *re.split(r"[-/.&'’+#]", w.lower())}
        self.plain, self.starts = set(R['plain_names']), {w[:-n] for w in self.words for n in (1, 2) if w.endswith('os') and len(w) > 4}
        self.run = ' %s ' % ' '.join(re.findall(TOLD, self.text.lower()))
        self.flat = self._flat(self.text)

    @staticmethod
    def _flat(text):
        return re.sub(r'\s+', ' ', re.sub('[‘’ʼ]', "'", re.sub('[“”]', '"', text))).strip()

    def has_number(self, v, word):
        if isinstance(v, tuple):
            return word.lower() in self.vague or any(v[0] <= n <= v[1] for n in self.counts)
        return v in self.numbers

    def has_date(self, d):
        y, m, day = d
        return any(m == b and (day is None or day == c) and (y is None or a is None or y == a) for a, b, c in self.dates)

    def knows(self, w):
        """The word, its singular, or the beginning of a name of the source: "Mac" of "macOS"."""
        one = w[:-1] if w.endswith('s') else w
        return any(x in self.words or x in self.plain for x in (w, one)) or len(one) > 2 and one in self.starts

    def has_name(self, w, general=False):
        """general: a paragraph that explains a technology may name protocols, formats and languages the source does not have."""
        def known(x):
            return self.knows(x) or general and (x in R['technology'] or x.endswith('s') and x[:-1] in R['technology'])
        return known(w.lower()) or all(known(p.lower()) or p.islower() or p.isdigit() and int(p) in self.numbers for p in re.split(r"[-/.&'’+#]", w) if p)


def _names(sentence, titled):
    """The words of a sentence that look like a name: a capital letter behind the first word, or inside a word."""
    out = []
    for a in dict.fromkeys(re.findall(r'\b[A-Z]{3,6}\b', sentence)):      # "TLS (Transport Layer Security)": the words of an abbreviation are no other name
        sentence = re.sub(r'\b%s\b' % r'[ -](?:(?:and|of|for|the|to|in) )?'.join(c + '[a-z]+' for c in a), lambda m: m[0].lower(), sentence)
    for i, m in enumerate(re.finditer(WORD, sentence)):
        w = re.sub(r"['’]s$", '', m[0])
        opens = i == 0 or re.search(r'[:“"(—–]\s*$', sentence[:m.start()])
        if re.search(r'[^\W\d_]', w) and (re.search(r'.[A-Z]|\d', w) and not re.fullmatch(r'\d+(?:st|nd|rd|th|s|[kKmMbB])', w) or w[0].isupper() and not opens and not titled):
            out.append(w)
    return out


def check(doc, source):
    """[{'place', 'sentence', 'kind', 'what'}]; kind: number, version, date, name, copied, quote."""
    src, out = source if isinstance(source, Source) else Source(source), []
    for place, text in fields(doc):
        big = re.findall(r'[^\W\d_]{3,}', text)
        titled = place.endswith(('headline', 'title', 'impact')) and len(big) > 1 and all(w[0].isupper() or w in R['title_small'] for w in big)      # "Exploit the Flaw": every word is written big
        for s in sentences(text):
            say = lambda kind, what: out.append({'place': place, 'sentence': s, 'kind': kind, 'what': what})      # noqa: B023, E731
            found, rest = _dates(s)
            for d, x in found:
                if not src.has_date(d):
                    say('date', x)
            for m in re.finditer(VERSION, rest):
                if m[1].lower() not in src.versions:
                    say('version', m[0])
            rest = re.sub(VERSION, ' ', rest)
            for v, x in _numbers(rest):
                if not src.has_number(v, x):
                    say('number', x)
            for w in dict.fromkeys(_names(re.sub(VERSION, lambda m: ' ' * len(m[0]), s), titled)):
                if not src.has_name(w, place.startswith('explanation')):
                    say('name', w)
            for q in (a or b for a, b in re.findall(QUOTE, s)):
                if len(q.split()) >= R['quote_words'] and src._flat(q).rstrip('.,;:!? ').lower() not in src.flat.lower():
                    say('quote', q)
            bare, n = re.findall(TOLD, re.sub(QUOTE, ' | ', s).lower()), R['copied_words']
            run = next((' '.join(bare[i:i + n]) for i in range(len(bare) - n + 1) if ' %s ' % ' '.join(bare[i:i + n]) in src.run), None)
            if run:
                say('copied', run)
    return out


# ---- the job and its document
CODE_NAME = 'cyberdat-content-document/8'
STANDING = {'dueDate': r'.', 'requiredAction': r'\bBOD ', 'knownRansomwareCampaignUse': r'^Unknown$'}      # of a CISA entry: the order to US agencies, its deadline, "Unknown"
ACTIVE = r'<\s*[A-Za-z!/?]|\]\(|\b(?:javascript|vbscript):\S|\bdata:text/|\bhttps?://'


def source_text(snapshot):
    """Everything the job holds, source by source: the words of the vendor, of CISA and of NVD."""
    out = []
    for s in snapshot['sources']:
        name = s['publisher']['name'] if isinstance(s['publisher'], dict) else s['publisher']
        rows, seen, heading = [], '', None
        for f in s['fragments']:
            text = f['text'].strip()
            flat = re.sub(r'\s+', ' ', text)
            label = re.search(r'(?:cisa_original\.|projection=|/)([A-Za-z]+)(?:#|;|$)', f.get('locator') or '') if s['role'] == 'cisa_kev' else None
            if not text or flat in seen or label and label[1] in STANDING and re.search(STANDING[label[1]], text):      # empty, the same passage under two addresses, or a standing field
                continue
            seen += ' ' + flat
            if f.get('heading') and f['heading'] != heading:
                heading = f['heading']
                rows.append('## ' + heading)
            rows.append(('%s: ' % re.sub(r'(?<=[a-z])(?=[A-Z])', ' ', label[1]).lower() if label else '') + text)
        day = (s.get('published_at') or '')[:10]
        out.append('=== %s: %s%s ===\n%s' % (name, s['title'], ', published ' + day if day else '', '\n'.join(rows)))
    return '\n\n'.join(out)


def _need(ok, code):
    if not ok:
        raise ValueError(code)


def validate_document(result, inp):
    """'PASS' or ValueError(code). The document belongs to its job, names its sources, and no text is a link or a script."""
    doc, snap = result['document'], inp['evidence_snapshot']
    _need(doc['schema'] == CODE_NAME and doc.get('covered_cves') == inp['brief'].get('covered_cves'), 'TARGET_MISMATCH')
    _need(doc['source_ids'] == [s['id'] for s in snap['sources']], 'CITATION_UNKNOWN')
    _need(len(doc['steps']) in (0, 3, 4) and not (doc['steps'] and (doc['attack'] or doc['attacker_gets'])), 'INVALID_SCHEMA')
    _need(doc['steps'] or not doc.get('explanation'), 'INVALID_SCHEMA')      # optional: the paragraphs in front of the cards, never without them
    code = [doc['update'], *doc['conditions'], *(v for r in doc['extra_rows'] for v in r.values())]      # written by the code of the worker from the typed facts
    _need(not any(re.search(ACTIVE, t, re.I) for t in [t for _p, t in fields(doc)] + code + [m[k] for m in doc['marks'] for k in ('text', 'why')]), 'ACTIVE_CONTENT')
    return 'PASS'


def provenance(p, generation):
    """'PASS' or ValueError. Who wrote and who checked: one line for each with the sums of all its answers, both by the first
    model of the job. The time is the time of the model; an article that was interrupted is completed when its last check is."""
    ok, model, calls = lambda x: _need(x, 'INVALID_PROVENANCE'), generation['allowed_models'][0], p['calls']      # noqa: E731
    ok(p['model'] == model['name'] and p['model_digest'] == model['digest'] and p['fallback_reason'] is None and [c['stage'] for c in calls] in (['draft'], ['draft', 'verify']))
    ok(p['started_at'] <= p['completed_at'] and sum(c['duration_ms'] for c in calls) <= p['duration_ms'] + 1000)
    known = all(c['tokens']['input'] is not None for c in calls)
    ok(p['tokens'] == {**{k: sum(c['tokens'][k] for c in calls) if known else None for k in ('input', 'output')}, 'unavailable_reason': None if known else 'not_reported'})
    return 'PASS'
