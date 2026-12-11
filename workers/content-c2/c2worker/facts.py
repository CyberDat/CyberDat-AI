"""c2-facts/5 with c2-caps/2: deterministic protected-fact membership (docs/content-agent-c2/FACT-CHECK.md).

Same normative rules as the VPS. Unicode 15.1.0 (Python 3.13 unicodedata) is required; NFC on a comparison copy with a
map back to original code points; ASCII-only case folding; no NER model, no dictionary, no fuzzy matching.

Positions in results are original code-point offsets [start, end). The worker uses scan() after generation to build the
fact bindings itself; check_document() is the acceptance check (the same one the VPS repeats).
"""
import json
import re
import unicodedata as U
from pathlib import Path

if U.unidata_version != '15.1.0':  # pragma: no cover - environment guard
    raise ImportError('c2-facts/5 requires Unicode 15.1.0 (Python 3.13); found ' + U.unidata_version)

MARKERS = frozenset({'named', 'called', 'vendor', 'company', 'product', 'researcher'})
CONNECTORS = frozenset({'of', 'the', 'and'})
ONES = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve',
        'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen', 'nineteen']
TENS = {'twenty': 20, 'thirty': 30, 'forty': 40, 'fifty': 50, 'sixty': 60, 'seventy': 70, 'eighty': 80, 'ninety': 90}
ORD = ['first', 'second', 'third', 'fourth', 'fifth', 'sixth', 'seventh', 'eighth', 'ninth', 'tenth', 'eleventh',
       'twelfth', 'thirteenth', 'fourteenth', 'fifteenth', 'sixteenth', 'seventeenth', 'eighteenth', 'nineteenth']
ORD_TENS = {'twentieth': 20, 'thirtieth': 30, 'fortieth': 40, 'fiftieth': 50, 'sixtieth': 60, 'seventieth': 70,
            'eightieth': 80, 'ninetieth': 90}
NUMWORDS = frozenset(ONES) | frozenset(TENS) | frozenset(ORD) | frozenset(ORD_TENS) | {'hundred', 'thousand', 'million', 'billion'}
MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december']
MONTH_NUM = {m: i + 1 for i, m in enumerate(MONTHS)}
MONTH_NUM.update({m[:3]: i + 1 for i, m in enumerate(MONTHS)})

_MONTH_RE = '(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|oct|nov|dec)'
# Word units after a digit quantity (matched on the folded copy) and after a number-word phrase (case-sensitive).
# A unit is only ever a whole following word: "12 servers" is 12|scalar and "servers" is scanned as ordinary text.
_UNITS_FOLDED = frozenset('percent usd eur gbp millisecond milliseconds ms second seconds s minute minutes hour hours byte bytes kb mb gb'.split())
_UNITS_EXACT = frozenset('USD EUR GBP millisecond milliseconds ms second seconds s minute minutes hour hours byte bytes KB MB GB'.split())
# Patterns run on the ASCII-folded comparison copy.
_PATTERNS = [
    ('cve', re.compile(r'cve-[0-9]{4}-[0-9]{4,}')),
    ('cwe', re.compile(r'cwe-[0-9]+')),
    ('date', re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:t[0-9]{2}:[0-9]{2}:[0-9]{2}z)?')),
    ('date', re.compile(_MONTH_RE + r'\.? [0-9]{1,2}(?:st|nd|rd|th)?,? [0-9]{4}')),
    ('date', re.compile(r'[0-9]{1,2}(?:st|nd|rd|th)? ' + _MONTH_RE + r'\.? [0-9]{4}')),
    ('dot', re.compile(r'v?[0-9]+(?:\.[0-9]+)+(?:[-+][a-z0-9]+(?:[.-][a-z0-9]+)*)?')),
    ('number', re.compile(r'(?:[$€£]|(?:usd|eur|gbp) )?[+-]?(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?%?')),
]
_RELATIVE = re.compile(r'(?<![A-Za-z0-9_])(?:today|yesterday|tomorrow|last week|next month|several|millions|half|quarter|dozen)(?![A-Za-z0-9_])')
_ACTIVE = re.compile(r'<\s*[a-z/!]|https?://|\[[^\]]*\]\(|```|["“”]', re.IGNORECASE)


class FactRejected(Exception):
    def __init__(self, code, offset=None):
        super().__init__(code)
        self.code = code
        self.offset = offset


def _need(ok, code='UNSUPPORTED_FACT_FORMAT'):
    if not ok:
        raise FactRejected(code)


def load_caps(schema_dir):
    data = json.loads(Path(schema_dir, 'caps.json').read_text(encoding='utf-8'))
    _need(data.get('revision') == 'c2-caps/2' and data.get('unicode_version') == '15.1.0', 'INPUT_CHANGED')
    caps = []
    for key in ('acronyms', 'weekdays', 'months', 'pronouns'):
        caps += data[key]
    _need(len(caps) == 65 and len(set(caps)) == 65, 'INPUT_CHANGED')
    return frozenset(caps)


# ------------------------------------------------------------------ Unicode helpers
def category(c):
    return U.category(c)


def is_word(c):
    return c == '_' or U.category(c)[0] in 'LMN'


def fold(s):
    return ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in s)


def _ws(s):
    return bool(s) and all(c in ' \t\r\n' or U.category(c)[0] == 'Z' for c in s)


def assert_text(s, wire=True):
    """Text safety before facts: no unassigned/surrogate/private/format/control (except LF, tab); no active markup.
    wire=False only for the lexical contract vectors (P5-CRLF): CR is then scanner whitespace as in the reference;
    a submitted body containing CR is still rejected here by the LF-only wire text policy."""
    allowed = '\n\t' if wire else '\n\t\r'
    for c in s:
        cat = U.category(c)
        if cat in ('Cn', 'Cs', 'Co', 'Cf') or (cat == 'Cc' and c not in allowed):
            raise FactRejected('UNSUPPORTED_FACT_FORMAT')
    if _ACTIVE.search(s):
        raise FactRejected('ACTIVE_CONTENT')


def comparison(raw):
    """NFC comparison copy with ASCII whitespace runs collapsed to one space, plus a map to original [start,end)."""
    out, spans = [], []
    n = len(raw)
    i = 0
    while i < n:
        start = i
        part = raw[i]
        cp = ord(raw[i])
        i += 1
        # Hangul conjoining jamo compose canonically: L V (T) and LV T
        if 0x1100 <= cp <= 0x1112 and i < n and 0x1161 <= ord(raw[i]) <= 0x1175:
            part += raw[i]
            i += 1
            if i < n and 0x11A8 <= ord(raw[i]) <= 0x11C2:
                part += raw[i]
                i += 1
        if 0xAC00 <= cp <= 0xD7A3 and (cp - 0xAC00) % 28 == 0 and i < n and 0x11A8 <= ord(raw[i]) <= 0x11C2:
            part += raw[i]
            i += 1
        while i < n and U.category(raw[i])[0] == 'M':
            part += raw[i]
            i += 1
        for c in U.normalize('NFC', part):
            if c in ' \t\r\n':
                c = ' '
                if out and out[-1] == ' ':
                    spans[-1] = (spans[-1][0], i)
                    continue
            out.append(c)
            spans.append((start, i))
    return ''.join(out), spans


_LIST_PREFIX = re.compile(r'(?m)^[ \t]*(?:[-*] |[1-9][0-9]*\. )')


def list_source(raw):
    """c2-facts/5 rule 3: an ASCII list prefix at field start or right after LF ('- ', '* ', '12. ', optional leading
    spaces/tabs) is syntax, recognized BEFORE whitespace normalization. Same length as raw, so every code-point offset
    is preserved: the first prefix character becomes a private '.' sentinel and the rest spaces, which makes the item
    content a sentence start, ends any name chain across items and keeps marker digits out of the quantity scan.
    Only the scanner's comparison copy sees this; stored text is never changed. A lone CR starts no item."""
    if '-' not in raw and '*' not in raw and '.' not in raw:
        return raw
    chars = list(raw)
    for m in _LIST_PREFIX.finditer(raw):
        chars[m.start()] = '.'
        for i in range(m.start() + 1, m.end()):
            chars[i] = ' '
    return ''.join(chars)


def norm(s):
    return comparison(s)[0].strip(' ')


def alias_key(s):
    return fold(norm(s))


def _unit_after(s, end, units):
    """Length of ' <unit>' at s[end:] if the whole following word is in units, else 0."""
    if end >= len(s) or s[end] != ' ':
        return 0
    z = end + 1
    while z < len(s) and is_word(s[z]):
        z += 1
    return z - end if z > end + 1 and s[end + 1:z] in units else 0


def _boundary(s, a, b):
    return (a == 0 or not is_word(s[a - 1])) and (b == len(s) or not is_word(s[b]))


def _initial(w):
    return bool(w) and U.category(w[0]) in ('Lu', 'Lt')


def _internal(w):
    return any(U.category(c) in ('Lu', 'Lt') for c in w[1:])


def tokens(s):
    out = []
    i, n = 0, len(s)
    while i < n:
        if U.category(s[i])[0] == 'L' or (s[i] == '@' and i + 1 < n and is_word(s[i + 1])):
            a = i
            i += 1
            while i < n and is_word(s[i]):
                i += 1
            out.append((a, i, s[a:i]))
        else:
            i += 1
    return out


# ------------------------------------------------------------------ canonical forms
def _ordinal_suffix(n):
    return 'th' if n % 100 in (11, 12, 13) else {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')


def _small(t):
    if len(t) == 1 and t[0] in ONES:
        return ONES.index(t[0])
    if len(t) == 1 and t[0] in TENS:
        return TENS[t[0]]
    if len(t) == 2 and t[0] in TENS and t[1] in ONES and 1 <= ONES.index(t[1]) <= 9:
        return TENS[t[0]] + ONES.index(t[1])
    raise FactRejected('UNSUPPORTED_FACT_FORMAT')


def _group(t):
    if len(t) >= 2 and t[0] in ONES and 1 <= ONES.index(t[0]) <= 9 and t[1] == 'hundred':
        rest = t[2:]
        if rest and rest[0] == 'and':
            rest = rest[1:]
            _need(bool(rest))
        return ONES.index(t[0]) * 100 + (_small(rest) if rest else 0)
    return _small(t)


def _words_number(s):
    t = fold(s).replace('-', ' ').split(' ')
    if len(t) == 1 and t[0] in ORD:
        return str(ORD.index(t[0]) + 1)
    if len(t) == 1 and t[0] in ORD_TENS:
        return str(ORD_TENS[t[0]])
    total, last, group = 0, 10 ** 12, []
    scales = {'billion': 10 ** 9, 'million': 10 ** 6, 'thousand': 1000}
    for w in t:
        if w in scales:
            scale = scales[w]
            _need(scale < last and bool(group))
            n = _group(group)
            _need(1 <= n <= 999)
            total += n * scale
            last = scale
            group = []
        else:
            group.append(w)
    if group:
        total += _group(group)
    _need(total <= 999999999999)
    return str(total)


_DEC = re.compile(r'([+-]?)(0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+)(?:\.([0-9]+))?')
_UNIT_SUFFIX = re.compile(r'(.+?)(?: +(percent|USD|EUR|GBP|milliseconds?|ms|seconds?|s|minutes?|hours?|bytes?|KB|MB|GB)| *(%))', re.S)


def canon_number(raw):
    s = norm(raw)
    unit = 'scalar'
    m = re.fullmatch(r'([$€£])\s*(.+)', s, re.S)
    if m:
        unit = {'$': 'USD', '€': 'EUR', '£': 'GBP'}[m[1]]
        s = m[2]
    else:
        m = re.fullmatch(r'(USD|EUR|GBP) (.+)', s, re.S)
        if m:
            unit, s = m[1], m[2]
    m = _UNIT_SUFFIX.fullmatch(s)
    if m:
        _need(unit == 'scalar')
        s, u = m[1].strip(), m[2] or m[3]
        if u in ('%', 'percent'):
            unit = 'percent'
        elif u.startswith('millisecond') or u == 'ms':
            unit = 'ms'
        elif u.startswith('second') or u == 's':
            unit = 's'
        elif u.startswith('minute'):
            unit = 'min'
        elif u.startswith('hour'):
            unit = 'h'
        elif u.startswith('byte'):
            unit = 'B'
        else:
            unit = u
    m = _DEC.fullmatch(s)
    if m:
        integer = m[2].replace(',', '')
        frac_raw = m[3] or ''
        _need(len(integer) + len(frac_raw) <= 30)
        frac = frac_raw.rstrip('0')
        v = integer + ('.' + frac if frac else '')
        if m[1] == '-' and (integer != '0' or frac):
            v = '-' + v
    else:
        m = re.fullmatch(r'([0-9]+)(st|nd|rd|th)', fold(s))
        if m:
            _need(len(m[1]) <= 12 and (m[1] == '0' or m[1][0] != '0'))
            n = int(m[1])
            _need(m[2] == _ordinal_suffix(n))
            v = str(n)
        else:
            sign = ''
            if s[:1] in ('-', '+'):
                sign = '-' if s[0] == '-' else ''
                s = s[1:]
            v = _words_number(s)
            if v != '0':
                v = sign + v
    return v + '|' + unit


def _valid_date(y, mo, d):
    if not (1 <= mo <= 12 and 1 <= d <= 31 and 1 <= y):
        return False
    days = [31, 29 if (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return d <= days[mo - 1]


def canon_date(raw):
    s = fold(norm(raw))
    if re.fullmatch(r'[0-9]{4}', s):
        _need(1500 <= int(s) <= 2999)
        return 'year:' + s
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})(?:t([0-9]{2}):([0-9]{2}):([0-9]{2})z)?', s)
    if m:
        _need(_valid_date(int(m[1]), int(m[2]), int(m[3])))
        if m[4] is not None:
            _need(int(m[4]) < 24 and int(m[5]) < 60 and int(m[6]) < 60)
            return s[:10] + 'T' + m[4] + ':' + m[5] + ':' + m[6] + 'Z'
        return s
    m = re.fullmatch(r'([a-z]+)\.? ([0-9]{1,2})(st|nd|rd|th)?[,]? ([0-9]{4})', s)
    if m:
        month, day, suffix, year = m[1], int(m[2]), m[3] or '', int(m[4])
    else:
        m = re.fullmatch(r'([0-9]{1,2})(st|nd|rd|th)? ([a-z]+)\.? ([0-9]{4})', s)
        _need(m is not None)
        month, day, suffix, year = m[3], int(m[1]), m[2] or '', int(m[4])
    _need(month in MONTH_NUM and (suffix == '' or suffix == _ordinal_suffix(day)) and _valid_date(year, MONTH_NUM[month], day))
    return '%04d-%02d-%02d' % (year, MONTH_NUM[month], day)


def canon_version(raw):
    m = re.fullmatch(r'[vV]?([0-9]+(?:\.[0-9]+){1,5})([-+][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?', norm(raw))
    _need(m is not None)
    parts = m[1].split('.')
    for p in parts:
        _need(len(p) <= 6 and (p == '0' or p[0] != '0') and int(p) <= 999999)
    while len(parts) > 2 and parts[-1] == '0':
        parts.pop()
    return '.'.join(parts) + (m[2] or '')


def canon_cve(raw):
    _need(re.fullmatch(r'cve-[0-9]{4}-[0-9]{4,}', fold(raw)) is not None)
    return ''.join(chr(ord(c) - 32) if 'a' <= c <= 'z' else c for c in raw)


def canon_cwe(raw):
    _need(re.fullmatch(r'cwe-[0-9]+', fold(raw)) is not None)
    return ''.join(chr(ord(c) - 32) if 'a' <= c <= 'z' else c for c in raw)


def canonical(kind, value):
    if kind == 'number':
        return canon_number(value)
    if kind == 'date':
        return canon_date(value)
    if kind == 'version':
        return canon_version(value)
    if kind == 'cve':
        return canon_cve(value)
    if kind == 'cwe':
        return canon_cwe(value)
    if kind == 'name':
        return alias_key(value)
    raise FactRejected('UNSUPPORTED_FACT_FORMAT')


# ------------------------------------------------------------------ scanner
def _compatible(ledger, kind, value):
    return sorted(f['id'] for f in ledger if f['kind'] == kind and f['canonical'] == value)


class Scanner:
    def __init__(self, caps):
        self.caps = caps

    # numeric / date / version / CVE atoms
    def _numerical(self, s, ledger, fail, discover=False):
        folded = fold(s)
        if not discover:
            for m in _RELATIVE.finditer(folded):
                fail(m.start(), 'UNSUPPORTED_FACT_FORMAT')
        cands = []
        for rank, (kind, pat) in enumerate(_PATTERNS):
            for m in pat.finditer(folded):
                a, b = m.start(), m.end()
                if _boundary(s, a, b) and not (a > 0 and s[a - 1] == '@'):
                    if kind == 'number' and not s[b - 1] == '%':
                        b += _unit_after(folded, b, _UNITS_FOLDED)
                    cands.append((a, b, kind, s[a:b], rank))
        cands.sort(key=lambda x: (x[0], -(x[1] - x[0]), x[4]))
        out, end = [], -1
        for a, b, kind, raw, _rank in cands:
            if a < end:
                continue
            try:
                if kind == 'dot':
                    prefix = fold(s[:a])
                    cue = re.search(r'\b(?:version|release) +$', prefix) is not None
                    number_cue = re.search(r'\bcvss +$', prefix) is not None
                    kind = 'version' if cue or fold(raw).startswith('v') or raw.count('.') > 1 else 'number'
                    if not cue and not number_cue and raw.count('.') == 1:
                        available = []
                        for k in ('number', 'version'):
                            try:
                                if _compatible(ledger, k, canonical(k, raw)):
                                    available.append(k)
                            except FactRejected:
                                pass
                        _need(len(available) <= 1 and (not discover or len(available) == 1), 'FACT_AMBIGUOUS')
                        if available:
                            kind = available[0]
                if kind == 'number' and re.fullmatch(r'[0-9]{4}', raw) and 1500 <= int(raw) <= 2999:
                    kind = 'date'
                value = canonical(kind, raw)
                ids = _compatible(ledger, kind, value)
                _need(discover or bool(ids), 'FACT_NOT_IN_EVIDENCE')
                out.append((a, b, kind, ids, value))
            except FactRejected as e:
                fail(a, e.code)
                out.append((a, b, kind, [], None))
            end = b
        ts = tokens(s)
        i = 0
        while i < len(ts):
            a, b, word = ts[i]
            j = i + 1
            z = b
            try:
                if any(p[0] <= a < p[1] for p in out) or fold(word) not in NUMWORDS:
                    i += 1
                    continue
                while j < len(ts):
                    gap = s[ts[j - 1][1]:ts[j][0]]
                    w = fold(ts[j][2])
                    if not _ws(gap) and gap != '-':
                        break
                    if w == 'second':  # after a number "second" is the time unit, never part of the number phrase
                        break
                    if w == 'and':
                        if j + 1 >= len(ts) or fold(ts[j + 1][2]) not in NUMWORDS:
                            break
                    elif w not in NUMWORDS:
                        break
                    z = ts[j][1]
                    j += 1
                if j < len(ts) and ts[j][2] == 'percent' and _ws(s[z:ts[j][0]]):
                    z = ts[j][1]
                    j += 1
                tail = 1 if s[z:z + 1] == '%' and (z + 1 == len(s) or not is_word(s[z + 1])) else _unit_after(s, z, _UNITS_EXACT)
                if tail:
                    z += tail
                    while j < len(ts) and ts[j][0] < z:
                        j += 1
                if a > 0 and s[a - 1] in '-+' and (a == 1 or not is_word(s[a - 2])):
                    a -= 1
                value = canon_number(s[a:z])
                ids = _compatible(ledger, 'number', value)
                _need(discover or bool(ids), 'FACT_NOT_IN_EVIDENCE')
                out.append((a, z, 'number', ids, value))
                i = j
            except FactRejected as e:
                fail(a, e.code)
                out.append((a, z, 'number', [], None))
                i = max(i + 1, j)
        return out

    # names, marker context and c2-caps/2
    def _names(self, s, ledger, protected, fail):
        ts = tokens(s)
        folded = fold(s)
        by_key = {}
        for f in ledger:
            if f['kind'] == 'name':
                ids = _compatible(ledger, 'name', f['canonical'])
                for a in f['aliases']:
                    key = alias_key(a)
                    by_key[key] = sorted(set(by_key.get(key, [])) | set(ids))
        aliases = sorted(by_key.items(), key=lambda kv: (-len(kv[0]), kv[1][0]))

        def match_at(off, end=None):
            for alias, ids in aliases:
                z = off + len(alias)
                if (end is None or end == z) and folded[off:z] == alias and _boundary(s, off, z):
                    return z, ids
            return None

        def covered(a, b):
            return any(p[0] <= a and b <= p[1] for p in protected)

        out = []
        i = 0
        while i < len(ts):
            a, b, w = ts[i]
            try:
                if covered(a, b):
                    i += 1
                    continue
                marked = i > 0 and fold(ts[i - 1][2]) in MARKERS and _ws(s[ts[i - 1][1]:a])
                hit = match_at(a)
                if hit is not None:
                    # c2-facts/4+ rule 1: the longest complete ledger alias wins before chains and caps exceptions; its
                    # inner words (also caps-listed ones such as API) are consumed once with one full-span binding.
                    end, ids = hit
                    j = i + 1
                    while j < len(ts) and ts[j][0] < end:
                        j += 1
                    # no stitched compound: an adjoining name continuation (whitespace, optionally one connector)
                    # must itself be covered by a longer alias, which the longest match would have selected
                    k = j
                    glued = False
                    if k < len(ts) and _ws(s[end:ts[k][0]]):
                        if fold(ts[k][2]) in CONNECTORS:
                            k += 1
                            if k >= len(ts) or not _ws(s[ts[k - 1][1]:ts[k][0]]):
                                k = len(ts)
                        if k < len(ts):
                            following = ts[k][2]
                            glued = match_at(ts[k][0]) is not None or (_initial(following) and following not in self.caps)
                    if glued:
                        fail(a, 'UNKNOWN_NAME')
                    else:
                        out.append((a, end, 'name', ids, None))
                    i = j
                    continue
                prefix = s[:a]
                at_start = prefix.strip(' ') == '' or re.search(r'[.!?] +$', prefix) is not None
                if w == 'The' and at_start and not marked and hit is None and i + 1 < len(ts):
                    na, _nb, nw = ts[i + 1]
                    gap = s[b:na]
                    if gap and gap.strip(' ') == '' and _initial(nw) and nw not in self.caps:
                        i += 1  # sentence-initial article outside the following name candidate (also at a list item start)
                        continue
                if w in self.caps and not marked and hit is None:
                    i += 1
                    continue
                end, j, count = b, i + 1, 1
                if _initial(w) and w not in self.caps:
                    k = i + 1
                    while k < len(ts) and _ws(s[ts[k - 1][1]:ts[k][0]]):
                        connector = fold(ts[k][2]) in CONNECTORS
                        nxt = k + 1 if connector else k
                        if nxt >= len(ts) or (connector and not _ws(s[ts[k][1]:ts[nxt][0]])):
                            break
                        nw = ts[nxt][2]
                        if not _initial(nw) or nw in self.caps or covered(ts[nxt][0], ts[nxt][1]):
                            break
                        count += 1
                        end = ts[nxt][1]
                        j = nxt + 1
                        k = j
                if count >= 2:
                    whole = match_at(a, end)
                    _need(whole is not None, 'UNKNOWN_NAME')
                    out.append((a, end, 'name', whole[1], None))
                    i = j
                    continue
                prefix = s[:a]
                start = prefix.strip(' ') == '' or re.search(r'[.!?] +$', prefix) is not None
                if marked or w.startswith('@') or _internal(w) or (_initial(w) and not start):
                    raise FactRejected('UNKNOWN_NAME')
                letters = []
                for c in w:
                    cat = U.category(c)
                    if cat[0] == 'L':
                        letters.append(cat)
                    elif cat[0] != 'M':
                        raise FactRejected('UNSUPPORTED_FACT_FORMAT')
                lower = bool(letters) and all(x == 'Ll' for x in letters)
                _need(lower or (_initial(w) and start and not _internal(w)))
                i += 1
            except FactRejected as e:
                fail(a, e.code)
                i += 1
        return out

    def scan(self, raw, ledger, wire=True, phase_order=False):
        """Return (spans, failures). spans: [(start, end, kind, [fact ids])] for supported atoms, original offsets.
        failures: [(offset, code)] sorted by offset then code; with phase_order=True in the order the reference
        raises them (numerical phase, then names, then free digits), as c2-facts/6 document validation reports the
        first failure of a field."""
        assert_text(raw, wire)
        s, mp = comparison(list_source(raw))
        failures = []
        spans = self._numerical(s, ledger, lambda off, code: failures.append((off, code)))
        spans += self._names(s, ledger, spans, lambda off, code: failures.append((off, code)))
        for i, c in enumerate(s):
            if U.category(c)[0] == 'N' and not any(p[0] <= i < p[1] for p in spans):
                failures.append((i, 'UNSUPPORTED_FACT_FORMAT'))
        failures = [(mp[o][0] if o < len(mp) else len(raw), code) for o, code in failures]
        if not phase_order:
            failures = sorted(failures)
        out = sorted((mp[a][0], mp[b - 1][1], kind, ids) for a, b, kind, ids, _v in spans if ids)
        return out, failures

    def discover(self, raw, hints=()):
        """Numeric/date/version/CVE atoms of a source string (ledger construction for synthetic fixtures)."""
        s, mp = comparison(raw)
        failures = []
        spans = self._numerical(s, list(hints), lambda off, code: failures.append((off, code)), discover=True)
        if failures:
            raise FactRejected(sorted(failures)[0][1], sorted(failures)[0][0])
        return [{'start': mp[a][0], 'end': mp[b - 1][1], 'kind': kind, 'canonical': v} for a, b, kind, _ids, v in spans]

    def check_field(self, text, ledger, bindings=None, field='/text', wire=True):
        spans, failures = self.scan(text, ledger, wire)
        if bindings is None:
            if failures:
                raise FactRejected(failures[0][1], failures[0][0])
            return spans
        mine = [(idx, bd) for idx, bd in enumerate(bindings) if bd.get('field') == field]
        used = []
        for a, b, _kind, ids in spans:
            matches = [idx for idx, bd in mine if bd['start'] == a and bd['end'] == b and bd['fact_id'] in ids]
            if len(matches) != 1:
                failures.append((a, 'UNBOUND_FACT'))
            else:
                used.append(matches[0])
        if failures:
            failures.sort()
            raise FactRejected(failures[0][1], failures[0][0])
        last = -1
        # bounded nonoverlapping spans in original start order within the field (contract ae67f89 / PHP validator)
        for _idx, bd in mine:
            _need(bd['start'] >= last and bd['end'] > bd['start'] and bd['end'] <= len(text), 'UNBOUND_FACT')
            last = bd['end']
        _need(sorted(used) == sorted(idx for idx, _ in mine), 'UNBOUND_FACT')
        return spans

    def bindings_for(self, text, ledger, field):
        """Bindings computed by code after generation. Raises FactRejected if any atom/name lacks ledger support."""
        spans, failures = self.scan(text, ledger)
        if failures:
            raise FactRejected(failures[0][1], failures[0][0])
        return [{'field': field, 'start': a, 'end': b, 'fact_id': ids[0]} for a, b, _k, ids in spans]

    def diagnose(self, text, ledger):
        """All local problems of a field as (offset, code, excerpt). Only for the local verify prompt and local logs."""
        try:
            assert_text(text)
        except FactRejected as e:
            return [(0, e.code, '')]
        _spans, failures = self.scan(text, ledger)
        src = list_source(text)   # list prefixes read as sentence ends, as in the scanner
        out, seen = [], set()
        for off, code in failures:
            end = off
            while end < len(text) and (is_word(text[end]) or text[end] in '.,-%$') and end - off < 40:
                end += 1
            if code == 'UNKNOWN_NAME':
                # show the whole capitalised chain that is read as one name
                m = re.match(r"[^\W\d_][\w]*(?:[ ](?:(?:of|the|and)[ ])?[A-Z][\w]*){0,5}", text[off:])
                if m:
                    end = max(end, off + len(m.group(0)))
                # and backwards over the capitalised words glued in front (Microsoft Azure API + Management)
                back = re.search(r"(?:(?<![\w])[A-Z][\w]*[ ](?:(?:of|the|and)[ ])?){1,5}$", src[:off])
                if back:
                    lead = re.match(r"(?:The[ ])?", back.group(0)).end() if back.start() == 0 or re.search(r"[.!?][ ]+$", src[:back.start()]) else 0
                    off = back.start() + lead
            excerpt = text[off:max(end, off + 1)].rstrip('.,')
            key = (code, excerpt)
            if any(o < off < o + len(e) and c == code for o, c, e in out):
                continue  # a later word of a chain already shown
            if key in seen:
                continue
            seen.add(key)
            out.append((off, code, excerpt))
        return out


def article_fields(doc):
    fields = [('/title', doc['title']), ('/summary', doc['summary'])]
    fields += [('/sections/%d/body' % i, sec['body']) for i, sec in enumerate(doc['sections'])]
    return fields


def check_document(scanner, doc, ledger):
    """Full c2-facts/5 document check (title, lead/summary and every section of the chosen format) in the shared order. Raises FactRejected with a single safe code."""
    if doc.get('illustration_prompt') is not None:
        raise FactRejected('ILLUSTRATION_DISABLED')
    fields = article_fields(doc)
    for _f, text in fields:
        assert_text(text)
    for field, text in fields:
        scanner.check_field(text, ledger, doc['fact_bindings'], field)
    names = {f for f, _ in fields}
    for bd in doc['fact_bindings']:
        _need(bd['field'] in names, 'UNBOUND_FACT')
