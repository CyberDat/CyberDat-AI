"""Document 8, an article made for its page (owner 26.12): the reference of the five checks. Standard library only.

The article is a dict of texts and lists of texts; the source is one text. check() names every sentence with a number, a
version, a date or a name the source does not have, and every sentence taken over word for word. It knows nothing about
CVEs: any source can be compared. includes/c2/page.php does the same in PHP."""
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
    for k in ('headline', 'subheadline', 'in_short', 'what_it_is', 'what_happened', 'steps', 'attack', 'attacker_gets', 'impact', 'what_this_means', 'what_to_do', 'unknowns'):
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


VERSION = r'(?<![\w.])[vV]?(\d+(?:\.\d+)+(?:[-+_][A-Za-z0-9.]*[A-Za-z0-9])?)'
NUMBER = r'(?<![\w.,-])[$€£]?(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?=%|[^\w.]|\.(?!\d)|$|[kKmMbB]\b)'


def _numbers(text, words=True):
    """[(value or (low, high), as it stands)] of digits and, when asked, of number words."""
    out = [(int(m[1].replace(',', '')), m[0]) for m in re.finditer(NUMBER, text)]
    if words:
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
        self.dates = {d for d, _x in found}
        self.versions = {m[1].lower() for m in re.finditer(VERSION, self.text)}
        self.numbers = {v for v, _x in _numbers(re.sub(VERSION, ' ', rest)) if not isinstance(v, tuple)} | {int(x) for x in re.findall(r'\d+', self.text) if len(x) < 13}
        self.vague = {w for w in R['vague_numbers'] if re.search(r'\b%s\b' % w, self.text, re.I)}
        self.words = set()
        for w in re.findall(WORD, self.text):
            self.words |= {w.lower(), *re.split(r"[-/.&'’+#]", w.lower())}
        self.run = ' %s ' % ' '.join(re.findall(TOLD, self.text.lower()))
        self.flat = self._flat(self.text)

    @staticmethod
    def _flat(text):
        return re.sub(r'\s+', ' ', re.sub('[‘’ʼ]', "'", re.sub('[“”]', '"', text))).strip()

    def has_number(self, v, word):
        if isinstance(v, tuple):
            return word.lower() in self.vague or any(v[0] <= n <= v[1] for n in self.numbers)
        return v in self.numbers

    def has_date(self, d):
        y, m, day = d
        return any(m == b and (day is None or day == c) and (y is None or a is None or y == a) for a, b, c in self.dates)

    def has_name(self, w):
        w = w.lower()
        known = self.words | set(R['plain_names'])
        return w in known or w.endswith('s') and w[:-1] in known or all(p in known or p.isdigit() and int(p) in self.numbers for p in re.split(r"[-/.&'’+#]", w) if p)


def _names(sentence, titled):
    """The words of a sentence that look like a name: a capital letter behind the first word, or inside a word."""
    out = []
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
        scene = place == 'what_this_means'
        big = re.findall(r'[^\W\d_]{4,}', text)
        titled = place.endswith(('headline', 'title', 'impact')) and len(big) > 1 and all(w[0].isupper() for w in big)      # "The Silent Loader": every word is written big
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
            for v, x in _numbers(rest, not scene):       # the person and the workplace of the scene are made up: "two printers" is no claim
                if not src.has_number(v, x):
                    say('number', x)
            for w in dict.fromkeys(_names(re.sub(VERSION, lambda m: ' ' * len(m[0]), s), titled)):
                if not src.has_name(w):
                    say('name', w)
            for q in (a or b for a, b in re.findall(QUOTE, s)):
                if len(q.split()) >= R['quote_words'] and src._flat(q).rstrip('.,;:!? ').lower() not in src.flat.lower():
                    say('quote', q)
            bare, n = re.findall(TOLD, re.sub(QUOTE, ' | ', s).lower()), R['copied_words']
            run = next((' '.join(bare[i:i + n]) for i in range(len(bare) - n + 1) if ' %s ' % ' '.join(bare[i:i + n]) in src.run), None)
            if run:
                say('copied', run)
    return out
