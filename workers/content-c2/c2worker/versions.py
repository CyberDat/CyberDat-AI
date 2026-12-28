"""The table "Who is affected" when the server has none, or none with a fix (owner 27.12): Component, Vulnerable, Fixed.

The model reads the texts of the vendor, the bulletin first and the CVE record behind it, and names the rows. This module holds
them against the texts, the same way for every vendor:

  a version stands in the texts word for word, with the "before", "through" or "and earlier" the texts give it
  every affected branch the texts list has one row, and no row says what another one says already; fixes of several branches in
  one cell are several rows
  a fixed release is called fixed by the texts, for the same component and the same branch, and lies in no affected range

A fix that does not pass leaves an empty cell ("No fix named" on the page) and a note for the editor. A table that does not pass
as a whole gives way to the rows the code reads from the lists of the texts itself. Nothing here ends in a refusal, and nothing
here knows the name of a vendor."""
import re

NOT_NAMED = 'affected, versions not named'
MANY = 24                    # more releases than this are no cell for a reader: their branches are named instead

# A version: a word with a digit, and what belongs to it: "7.4 update 19", "12.8.8 HF1", "2016 Service Pack 1".
EXTRA = r'update|fix ?pack|patch|hot ?fix|jumbo hotfix(?: accumulator)? take|service pack|cumulative update|take|build|sp|hf|cu|u'
WORD = r'(?<![\w.])[vV]?(?:[A-Z]{1,2})?\d[\w+-]*(?:\.\w[\w+-]*)*'
NO_VERSION = re.compile(r'(?i)\b(?:CVE|CWE|CVSS|KB|APSB|VMSA)[- _]?\d[\w-]*(?: ?\d[\d.]*)?|\bx(?:86|64)(?:-based)?\b|\b\d\d-bit\b'
                        r'|\b(?:January|February|March|April|May|June|July|August|September|October|November|December) (?:\d{1,2},? )?\d{4}\b')
RELEASE = re.compile(r'%s(?:,? (?:with )?(?:%s) ?\d+\w*)*' % (WORD, EXTRA), re.I)
ONLY_EXTRA = re.compile(r'\b(?:%s) ?\d+\w*(?:,? (?:%s) ?\d+\w*)*' % (EXTRA, EXTRA), re.I)
EARLIER = re.compile(r'(?i)\b(?:before|prior to|earlier than|older than|lower than|below)\b|<(?!=)')
THROUGH = re.compile(r'(?i)\b(?:through|throguh|thru|up to|(?:and|or) (?:all )?(?:earlier|prior|previous|older|below|lower))\b|<=|≤')
FIXED = re.compile(r'(?i)\b(?:fix(?:ed|es)?|patched|resolved|addressed|remediated|solution|upgrad\w*|updat(?:e|es|ed|ing) (?:to|your)|updated versions?|corrected)\b')
AFFECTED = re.compile(r'(?i)\b(?:affect(?:ed|s)|vulnerable|impacted|not (?:yet )?(?:fixed|available|patched)|upcoming|planned|will be)\b')
PRE = ('m', 'milestone', 'alpha', 'beta', 'rc', 'pre', 'preview', 'dev')      # "11.0.0-M12" comes before 11.0.0
LINE = re.compile(r'^([^:\n]{2,160}): affected(?: (.+?))?(?:; fixed in (.+?))?\.?$')      # a line of the CVE record


def flat(text):
    return re.sub(r'\W+', ' ', text).lower().strip()


def parts(version):
    """A version to be compared: numbers as numbers, "M12" and "rc1" before the release itself, "HF1" and "a" behind it."""
    out = []
    for word in re.findall(r'\d+|[a-z]+', re.sub(r'^[vV](?=\d)', '', version).lower()):
        out.append((3, int(word), '') if word.isdigit() else (0 if word in PRE else 2, 0, word))
    return [*out, (1, 0, '')]


def branch(version):
    """"2025.Q1.5" as a branch is written: [2025, q1, 5]."""
    return [x.lower() for x in re.split(r'[.\s+_-]+', re.sub(r'^[vV](?=\d)', '', version)) if x]


def same_branch(a, b):
    """17.1.2 and 17.1.3.2, 26.3 and 26.3.1; not 2025.Q1.4 and 2025.Q2.0."""
    x, y = branch(a), branch(b)
    alike = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
    return alike >= max(1, min(2, max(len(x), len(y)) - 1))


def releases(text):
    """[(version, from, to)] in the order of the text; "update 19" behind "7.4 before" is "7.4 update 19"."""
    text = NO_VERSION.sub(lambda m: ' ' * len(m[0]), text)
    out, taken = [], []
    for m in RELEASE.finditer(text):
        if '.' not in m[0] and re.search(r'(?i)\b(?:%s) ?$' % EXTRA, text[:m.start()]):
            continue                                     # "update 19" stands for itself further down
        out.append((m[0], *m.span()))
        taken.append(m.span())
    for m in ONLY_EXTRA.finditer(text):
        if not any(a < m.end() and m.start() < b for a, b in taken):
            before = [v for v, _a, b in sorted(out, key=lambda x: x[1]) if b <= m.start()]
            if before:
                out.append((RELEASE.match(before[-1])[0].split(' ')[0] + ' ' + m[0], *m.span()))
    return sorted(out, key=lambda x: x[1])


def key(version):
    return ' '.join(branch(re.sub(r'(?i)\bthe\b', '', version)))


class Range:
    """What a cell calls affected: "17.5.0 before 17.5.1.6", "6.5.23.0 and earlier", "7.2.0 and 7.2.1", "all versions"."""

    def __init__(self, cell):
        found = releases(cell)
        self.all = [v for v, _a, _b in found]
        self.keys = {key(v) for v in self.all}
        self.open = bool(EARLIER.search(cell))           # the last one is not affected any more
        self.wide = self.open or bool(THROUGH.search(cell))
        self.listed = len(found) > 2 or len(found) == 2 and not self.wide
        self.low = self.all[0] if len(self.all) == 2 and self.wide else None
        self.high = self.all[-1] if self.all else None
        pieces = [x.strip() for x in cell.split(',')]    # "7.3.3 and older versions, 8.2.2 and older versions": a range for each branch
        several = len(pieces) > 1 and all(len(releases(x)) == 1 and (EARLIER.search(x) or THROUGH.search(x)) for x in pieces)
        self.pieces = pieces if several else [cell]
        if several:
            self.low, self.listed = None, True

    def holds(self, version):
        """Whether the cell calls this version affected."""
        v = parts(version)
        if not self.all:
            return False
        if len(self.pieces) > 1:
            return any(Range(x).holds(version) and same_branch(Range(x).high, version) for x in self.pieces)
        if self.listed or not self.wide:
            return any(v == parts(x) for x in self.all)
        if self.low and v < parts(self.low):
            return False
        return v < parts(self.high) if self.open else v <= parts(self.high)


class Texts:
    """The official texts, the bulletin first: [(is it the bulletin, text)]."""

    def __init__(self, texts, fixes=()):
        self.bulletin = '\n'.join(t for is_bulletin, t in texts if is_bulletin)
        self.all = '\n'.join(t for _b, t in texts)
        self.flat = ' %s ' % flat(self.all)
        self.passages = []                               # (text, whether it says what is fixed)
        for _b, text in texts:
            heading = ''
            for line in (x.strip() for x in text.split('\n')):
                if not line:
                    continue
                if not re.search(r'\d', line) and len(line.split()) <= 6 and not re.search(r'[.!?]$', line):
                    heading = line
                under = bool(FIXED.search(heading) and not AFFECTED.search(heading))
                self.passages += [(x, under) for x in re.split(r'(?<=[.!?|])\s+(?=[A-Z])', line)]
        self.passages += [(x, True) for text in fixes for x in text.split('\n')]      # what the server has read as the fix

    def has(self, version):
        return ' %s ' % flat(version) in self.flat or all(' %s ' % flat(x) in self.flat for x in re.findall(r'\S*\d\S*', version))

    def fix_passages(self, version):
        """The passages that call this version fixed."""
        want, out = key(version), []
        for text, under in self.passages:
            for v, a, b in releases(text):
                if key(v) != want:
                    continue
                said = [(m.start(), good) for rx, good in ((FIXED, True), (AFFECTED, False)) for m in rx.finditer(text[:a])]
                behind = FIXED.search(text[b:]) and not AFFECTED.search(text[b:])
                if max(said)[1] if said else under or behind:
                    out.append(text)
                    break
        return out

    def says(self, cell):
        """Whether one passage has the versions of the cell side by side, each with the same "before" or "and earlier"."""
        want = [key(v) for v, _a, _b in releases(cell)]
        kinds = {k for k, rx in (('open', EARLIER), ('wide', THROUGH)) if rx.search(cell)}
        for text, _under in self.passages:
            found = releases(text)
            have = [key(v) for v, _a, _b in found]
            for i in range(len(have) - len(want) + 1):
                if have[i:i + len(want)] != want:
                    continue
                before = text[found[i - 1][2] if i else 0:found[i][1]]
                last = found[i + len(want) - 1][2]
                behind = text[last:found[i + len(want)][1] if i + len(want) < len(found) else len(text)]
                near = re.split(r'[,;:]|\band\b(?! (?:all )?(?:earlier|prior|previous|older|below|lower))', before)[-1] + text[found[i][1]:last] + re.split(r'[,;]|\.(?:\s|$)|\bfixed\b', behind)[0]
                mine = {k for k, rx in (('open', EARLIER), ('wide', THROUGH)) if rx.search(near)}
                whole = {k for k, rx in (('open', EARLIER), ('wide', THROUGH)) if rx.search(text)}
                if mine <= kinds <= whole:
                    return True
        return False


# ---------------------------------------------------------------- two texts on one flaw
CLOSES = re.compile(r'(?i)\b(?:clos(?:es|ed)|removes?|repairs?|repaired) (?:the |this )?(?:hole|flaw|issue|bug|gap|vulnerability|problem)\b')
OPEN_THERE = re.compile(r'(?i)\b(?:(?:is|are|remains?) (?:still |also )?(?:affected|vulnerable)|(?:does|do) not fix)\b')


def called_fixed(text, still_open=False):
    """[(version, passage)]: the releases a text names as the fix ("fixed in 4.4.9", "upgrade to 4.4.9 or above", "before 4.4.9",
    "only 4.4.12 closes the hole"), or with still_open those it calls affected ("4.4.9 is still affected"). Of a sentence with two
    halves each speaks for itself."""
    out, texts = [], Texts([(True, text)])
    for passage, under in texts.passages:
        for half in re.split(r'[;,] (?=(?:only|but|while)\b)|; ', passage):
            found = releases(half)
            for i, (v, a, b) in enumerate(found):
                before, behind = half[found[i - 1][2] if i else 0:a], half[b:found[i + 1][1] if i + 1 < len(found) else len(half)]
                ends = EARLIER.search(before[-16:])
                if still_open:
                    out += [(v, passage)] if '.' in v and not ends and OPEN_THERE.match(behind.lstrip()) else []
                    continue
                if '.' not in v or not ends and OPEN_THERE.search(behind) or THROUGH.search(before[-24:]) or re.match(r'(?i)\s*(?:through|(?:and|or) (?:earlier|below|prior|older|lower))', behind):
                    continue
                said = [(m.start(), good) for rx, good in ((FIXED, True), (AFFECTED, False)) for m in rx.finditer(half[:a])]
                if ends or CLOSES.search(behind) or (max(said)[1] if said else under and not AFFECTED.search(half)):
                    out.append((v, passage))
    return out


def fixes_differ(texts):
    """(passage, passage) of two texts that name different fixes for one branch, or None. The same branch: all pieces of the
    version but the last are the same. A text that names the release of the other one as well does not contradict it."""
    told, still = [called_fixed(t) for t in texts], [called_fixed(t, still_open=True) for t in texts]
    for i, one in enumerate(told):
        for v, here in one:
            for w, there in (x for k, box in enumerate(still) if k != i for x in box):
                if key(v) == key(w):
                    return here, there
    for i, one in enumerate(told):
        for k in range(i + 1, len(told)):
            for v, here in one:
                branch_of = [(w, there) for w, there in told[k] if pieces_of(v)[0][:-1] == pieces_of(w)[0][:-1] and len(pieces_of(v)[0]) > 1]
                named = {key(w) for w, _t in branch_of}
                if branch_of and key(v) not in named and not any(key(w) in {key(x) for x, _h in one} for w, _t in branch_of):
                    return here, branch_of[0][1]
    return None


# ---------------------------------------------------------------- what a reader sees in the cells
def pieces_of(version):
    """"2024.Q4.6" -> (["2024", "Q4", "6"], the ends of these pieces): the version without what is added to it ("+security-01")."""
    core = re.match(r'[vV]?(\d\w*(?:\.\w+)*)', version)
    found = list(re.finditer(r'\w+', core[1])) if core else []
    return [m[0] for m in found], [core[1][:m.end()] for m in found] if core else []


def several_fixes(fixed):
    """The releases of a cell that names one for each of several branches: "2.11.3, 2.10.12, 2.9.17"; else []."""
    found = [v for v, _a, _b in releases(fixed)]
    return found if any(not same_branch(a, b) for i, a in enumerate(found) for b in found[i + 1:]) else []


def one_fix_each(row, known=()):
    """A row for every branch that has a fix of its own. What is affected in a branch say the row or the known rows; where nobody
    says it, it is "before" and the release with the fix."""
    out = []
    ranges = [x for cell in (row['vulnerable'], *(r['vulnerable'] for r in known)) for x in re.split(r'[,;] |\band\b(?! (?:earlier|prior|previous|older|all))|(?<=\d),(?=[<>= ])', cell)]
    ranges = [(x.strip(), Range(x)) for x in ranges]
    for release in several_fixes(row['fixed']):
        mine = [x for x, r in ranges if r.high and r.wide and same_branch(r.high, release) and (r.low is None or parts(r.low) < parts(release))
                and (key(r.high) == key(release) if r.open else parts(r.high) < parts(release))]
        out.append(dict(row, vulnerable=mine[0] if mine else 'before ' + release, fixed=release))
    return out or [row]


def bare(cell, component):
    """The version cell without the name that stands beside it: "2024.Q4.0 through DXP 2024.Q4.5" in a row of Liferay DXP."""
    for word in sorted((w for w in re.findall(r'[A-Za-z][\w-]*', component) if not re.fullmatch(EXTRA, w, re.I)), key=len, reverse=True):
        cell = re.sub(r'(?<![\w.-])%s (?=(?:[A-Za-z][\w-]* )*(?:versions? )?[vV]?\d)' % re.escape(word), '', cell)
    return cell


def in_branches(rows):
    """Several rows of one component name their branch beside it: "Grafana 10.4.x | before 10.4.18". "before 7.24.2" beside
    "before 7.23.4" would else call 7.23.4 affected, the release with the fix."""
    out = [dict(r) for r in rows]
    for name in dict.fromkeys(flat(r['component']) for r in rows):
        group = [r for r in out if flat(r['component']) == name]
        if len(group) < 2:
            continue
        cells = [Range(r['vulnerable']) for r in group]
        ends = [pieces_of(c.high)[0] for c in cells if c.high and c.wide and not c.low and len(c.all) == 1]
        depth = next((d for d in range(1, 5) if len({tuple(x[:d]) for x in ends}) == len(ends)), 0)      # so many pieces tell the branches apart
        longest = max((len(pieces_of(v)[0]) for c in cells for v in c.all), default=0)
        names = []
        for row, cell in zip(group, cells):
            every = [*cell.all, *([row['fixed']] if not cell.wide and releases(row['fixed']) else [])]
            split = [pieces_of(v) for v in every]
            if not split or cell.wide and not cell.low and len(cell.all) > 1:
                names.append('')
                continue
            first, texts = split[0]
            if len(every) == 1 and not cell.wide:        # "2024.Q3" among "2024.Q4.0 through 2024.Q4.5" is a branch
                names.append(texts[-1] if len(first) < longest else '')
                continue
            if len(every) == 1:                          # an end without a start
                names.append(texts[depth - 1] + '.x' if 0 < depth < len(first) else '')
                continue
            alike = next((i for i in range(min(len(x) for x, _t in split)) if len({x[i].lower() for x, _t in split}) > 1), min(len(x) for x, _t in split))
            if all(len(x) == alike for x, _t in split) and any(' ' in v for v in every):
                names.append(texts[-1])                  # "7.4 before update 19"
            else:
                alike = min(alike, min(len(x) for x, _t in split) - 1)
                names.append(texts[alike - 1] + '.x' if alike > 0 else '')
        for row, branch_name in zip(group, names):
            if branch_name and names.count(branch_name) == 1 and not re.search(r'(?<![\w.])%s(?!\w)' % re.escape(branch_name.removesuffix('.x')), row['component']):
                row['component'] += ' ' + branch_name
    return out


def for_the_reader(rows, known=()):
    """The rows as the page prints them: one fix in a row, no name in a version cell, the branch beside the component, short cells."""
    rows = [x for row in rows for x in one_fix_each(row, known)]
    rows = [dict(r, vulnerable=bare(r['vulnerable'], r['component']), fixed=bare(r['fixed'], r['component'])) for r in rows]
    return [dict(r, vulnerable=short(r['vulnerable'])) for r in in_branches(rows)]


def rows_of(unit_text):
    """Rows of lines like "Liferay DXP 2024.Q4.0 through 2024.Q4.7": what stands before the first version is the component."""
    out = []
    for line in unit_text.split('\n'):
        line = line.strip().rstrip('.')
        found = releases(line)
        if not found or len(line.split()) > 14 or re.search(r'(?i)\b(?:is|are|allows?|could|this|not)\b', line):
            continue
        at = found[0][1]
        lead = re.search(r'(?i)(?:\b(?:before|prior to|earlier than|through|up to|versions?)\b|[<>=≤]+)\s*(?:versions?\s*)?$', line[:at])
        at = lead.start() if lead else at
        component = re.sub(r'[\s,:(-]+$', '', line[:at])
        if component:
            out.append({'component': component, 'vulnerable': re.sub(r'(?i)^versions? ', '', line[at:].strip()), 'fixed': ''})
    return out


def part_named(sentence):
    """The part of the product a range speaks of: "a version of the Anti-Spam engine earlier than 3.13.3-118"."""
    m = re.search(r'\b(?:versions?|releases?) of (?:the )?((?:[A-Z][\w-]*|\w+)(?: [\w-]+){0,4}?),? (?:earlier|prior|before|older|lower|up to|through)\b', sentence)
    return m[1] if m and re.search(r'[A-Z]', m[1]) else ''


def phrases(text):
    """The ranges a sentence names, for a text without a list: "versions 6.5.23.0 and earlier", "before 25.1.1.3 and 22.8R2.6"."""
    out = []
    for x in re.split(r'(?<=[.!?])\s+(?=[A-Z])|\n', text):
        found = releases(x)
        if not found or FIXED.search(x) and not EARLIER.search(x) or not (EARLIER.search(x) or THROUGH.search(x)) or re.search(r'(?i)\bnot (?:affected|impact)', x):
            continue
        for i, (v, a, b) in enumerate(found):
            before = x[found[i - 1][2] if i else 0:a]
            behind = x[b:found[i + 1][1] if i + 1 < len(found) else len(x)]
            if THROUGH.match(behind.strip()):
                out.append(v + ' and earlier')
            elif EARLIER.search(before[-32:]) or i and out and out[-1].startswith('before ') and re.fullmatch(r'[\s,]*(?:and|or)?\s*', before):
                out.append('before ' + v)
            elif re.search(r'(?i)\b(?:through|up to(?: and including)?)(?: versions?)?\s*$', before):
                low = found[i - 1][0] + ' ' if i and re.fullmatch(r'(?i)\s*through(?: versions?)?\s*', before) else ''
                out.append(low + 'through ' + v)
    return list(dict.fromkeys(out))


def short(cell):
    """The cell for a reader: "SAP_BASIS 702, SAP_BASIS 731" says the prefix once, a sheet of releases names their branches."""
    cell = cell.replace('throguh', 'through')
    items = cell.split(', ')
    if len(items) > MANY:
        names = sorted({'.'.join(branch(x)[:2]) for x in items if re.search(r'\d', x)}, key=parts)
        return '%d releases of %s, listed in the CVE record' % (len(items), ', '.join(names))
    first = re.match(r'([A-Za-z_]{3,}) (?=\d)', cell)
    if first and len(items) > 2 and all(x.startswith(first[0]) for x in items):
        return first[0] + ', '.join(x[len(first[0]):] for x in items)
    return cell


def in_words(cell):
    """The signs of a record in words, with the same ends: ">=1.74.2, <1.83.7" is "1.74.2 before 1.83.7", "<= 1.3.20" is "through
    1.3.20", and "4.35.0 through 4.35", every release of a branch, is "4.35.x"."""
    v, cell = r'(%s)' % WORD, cell.replace('=>', '>=')
    for rx, words in ((r'(?:>=|≥) ?%s,? ?(?:and )?<(?!=) ?%s' % (v, v), r'\1 before \2'), (r'(?:>=|≥) ?%s,? ?(?:and )?(?:<=|≤) ?%s' % (v, v), r'\1 through \2'),
                      (r'(?:<=|≤) ?%s' % v, r'through \1'), (r'<(?!=) ?%s' % v, r'before \1'), (r'(?:>=|≥) ?%s' % v, r'\1 and later'), (r'(?<![<>!=])==? ?%s' % v, r'\1')):
        cell = re.sub(rx, words, cell)
    return re.sub(r'(?<![\w.])([vV]?\d+(?:\.\d+)*)\.0 through \1(?:\.[x*])?(?![\w.])', r'\1.x', cell)


def the_release(fixed):
    """The release with the fix alone: ">=1.83.7" is "1.83.7"."""
    return re.sub(r'(?:>=|≥|(?<![<>!=])==?) ?(?=[vV]?\d)', '', fixed)


class Table:
    """The rows of one job. known: rows the code read from the record, or the rows without a fix beside the table of the server;
    listed: the affected ranges the vendor's list names; fixes: the texts of the vendor about its fix."""

    def __init__(self, texts, known, listed, fixes, product):
        self.texts, self.known, self.listed, self.product = Texts(texts, fixes), known, listed, product
        self.fix_texts = fixes
        self.rows, self.notes, self.more, self.offers, self.unsaid = [], [], [], [], []      # offers: every row the model named

    # ---------------------------------------------------------------- the checks
    def words(self, component):
        return {w for w in flat(component).split() if len(w) > 1 and not w.isdigit()}

    def named_for(self, component, passage, others):
        """The passage does not speak of another component of the table: its own words are there, or nobody's."""
        mine = self.words(component)
        text = set(flat(passage).split())
        for other in others:
            theirs = self.words(other)
            own, foreign = mine - theirs, theirs - mine
            if foreign and foreign <= text and not (own and own <= text):
                return False
            if own and not foreign and not own <= text and theirs and theirs <= text:      # "FortiSandbox" alone is not "FortiSandbox Cloud"
                return False
        return True

    def why_not(self, row, rows):
        """What is wrong with the fix of a row, or ''."""
        fixed, own = row['fixed'], Range(row['vulnerable'])
        found = [v for v, _a, _b in releases(fixed)]
        if len(found) != 1 or not self.texts.has(found[0]):
            return 'no version of the texts'
        release = found[0]
        others = [r['component'] for r in rows if flat(r['component']) != flat(row['component'])]
        is_end = own.open and own.high and key(own.high) == key(release)
        said = self.texts.fix_passages(release)
        if not is_end:
            if not said:
                return 'the texts do not call it fixed'
            if not any(self.named_for(row['component'], x, others) for x in said):
                return 'the texts name it for another component'
        ranges = [Range(r['vulnerable']) for r in rows if flat(r['component']) == flat(row['component'])]
        if any(self.holds(r, release, ranges) for r in ranges):
            return 'the texts call it affected as well'
        if not own.high or is_end:
            return ''
        ends = [parts(v) for v in own.all] if own.listed else [parts(own.high)]
        near = [e for e in ends if e < parts(release)]
        if not near:
            return 'it is older than the affected versions'
        if own.listed and len(own.all) > 1 and not all(same_branch(v, release) for v in own.all):
            return 'the row has several branches'
        alone = len(ranges) == 1 and not own.listed
        if not alone and not same_branch(own.high, release):
            return 'it belongs to another branch'
        between = [x for r in ranges if r.keys != own.keys for x in (r.low, r.high) if x and max(near) <= parts(x) < parts(release)]
        return 'it belongs to another branch' if between else ''

    @staticmethod
    def holds(one, release, ranges):
        """"before 7.24.2" beside "before 6.49.21": each of them speaks of its own branch."""
        return one.holds(release) and (one.low or one.listed or len(ranges) == 1 or same_branch(one.high, release))

    def covered(self, rows):
        """Every range of the vendor's list stands in one row, and there is no row besides."""
        want = [Range(r['vulnerable']) for r in self.listed if Range(r['vulnerable']).all]
        have = [Range(r['vulnerable']).keys for r in rows]
        for one in want:
            pieces = [{k} for k in one.keys] if one.listed or len(one.all) == 2 and not one.low else [one.keys]
            if any(not any(x <= keys for keys in have) for x in pieces):
                return False
        return not want or all(not keys or any(one.keys & keys for one in want) for keys in have)

    def twice(self, rows):
        seen = set()
        for row in rows:
            r = Range(row['vulnerable'])
            for one in r.keys if r.listed else [flat(row['vulnerable'])]:
                if (flat(row['component']), one) in seen:
                    return True
                seen.add((flat(row['component']), one))
        for i, a in enumerate(rows):
            for b in rows[i + 1:]:
                x, y = Range(a['vulnerable']), Range(b['vulnerable'])
                if not x.low and not y.low and x.high and y.high and not same_branch(x.high, y.high):
                    continue                             # "before 25.1.1.3 and 22.8R2.6": two branches
                if flat(a['component']) == flat(b['component']) and x.high and y.high and not x.listed and not y.listed and x.wide and y.wide:
                    low, high = sorted((x, y), key=lambda r: parts(r.low or '0'))
                    if low.holds(high.low or high.high) and not (low.open and key(low.high) == key(high.low or '')):
                        return True
        return False

    def is_said(self, row):
        """The component and the versions of a row stand in the texts."""
        if not self.words(row['component']) <= set(self.texts.flat.split()) | self.words(self.product):
            return False
        cell = Range(row['vulnerable'])
        if not cell.all:                                 # "older unsupported versions", as the texts put it
            return bool(re.search(r'(?i)\b(?:versions?|releases?|builds?)\b', row['vulnerable'])) and ' %s ' % flat(row['vulnerable']) in self.texts.flat
        only_fix = cell.open and len(cell.all) == 1 and self.texts.fix_passages(cell.high)      # "fixed in 7.24.2" is "before 7.24.2"
        return bool(only_fix) or self.texts.says(row['vulnerable'])

    # ---------------------------------------------------------------- the rows of the model
    def take(self, told):
        """The rows the model named: '' when they pass, else what is wrong. The best answer so far is kept."""
        rows = []
        for x in told or []:
            row = {k: re.sub(r'\s+', ' ', v).strip(' .,;') for k, v in x.items()}
            row['component'] = re.sub(r'(?i),? versions?$', '', row['component']) or self.product
            row['vulnerable'] = re.sub(r'(?i)^(before|through|up to|prior to|earlier than)? ?(?:versions?|releases?) (?=[vV]?\d)', lambda m: (m[1] or '') + ' ' * bool(m[1]), row['vulnerable'])
            found = releases(row['fixed'])
            row['fixed'] = found[0][0] if len(found) == 1 else row['fixed'] if found else ''
            if row['vulnerable'] and row not in rows:
                rows.append(row)
        self.offers += rows
        wrong = [r for r in rows if not self.is_said(r)]
        if not rows:
            return 'no rows'
        if wrong:
            return 'not in the texts: ' + '; '.join('%(component)s %(vulnerable)s' % r for r in wrong)[:300]
        if self.twice(rows):
            return 'one branch stands there twice'
        if not self.covered(rows):
            return 'not the affected versions the texts list'
        self.settle(rows)
        return ''

    def settle(self, rows):
        """These are the rows; a fix that does not pass goes, with a note."""
        self.rows, self.notes = [dict(r) for r in rows], []
        for row in self.rows:
            if not re.search(r'\d', row['fixed']) or row['fixed'].startswith(('see ', 'KB')) or re.search(r'(?i)\bupcoming\b', row['fixed']):
                continue
            why = self.why_not(row, rows)
            if why:
                self.notes.append('%(component)s %(vulnerable)s, fixed %(fixed)s: ' % row + why)
                row['fixed'] = ''

    # ---------------------------------------------------------------- the rows of the code
    def by_code(self):
        """The rows without the model, or with what it got right: the record, the list of the vendor, the ranges of its sentences,
        the releases it calls fixed. At the end one row that says no version is named."""
        rows = [dict(r, vulnerable=x) for r in self.known or self.listed for x in Range(r['vulnerable']).pieces]
        if not rows:
            said = phrases(self.texts.bulletin) or phrases(self.texts.all)
            rows = [{'component': part_named(self.texts.all) or self.product, 'vulnerable': x, 'fixed': x[7:] if x.startswith('before ') else ''} for x in said]
            rows = [r for r in rows if self.is_said(r)]
            rows = [] if self.twice(rows) else rows
        if not rows:
            rows = [{'component': self.product, 'vulnerable': 'before ' + v, 'fixed': v} for v in self.fixed_releases()]
        for row in rows:
            for other in self.offers:
                if not row['fixed'] and other['fixed'] and Range(other['vulnerable']).keys == Range(row['vulnerable']).keys and not self.why_not(dict(row, fixed=other['fixed']), rows):
                    row['fixed'] = other['fixed']
        self.settle(rows or [{'component': self.product, 'vulnerable': NOT_NAMED, 'fixed': ''}])

    def fixed_releases(self):
        """The releases the vendor's texts about its fix name, each once; "9.3" beside "9.3.0.35057" is only its short name."""
        out = {}
        for text in self.fix_texts:
            for line in text.split('\n'):
                if re.search(r'(?i)\b(?:do(?:es)? not|without)\b', line):
                    continue
                for v, _a, _b in releases(line):
                    if re.search(r'\d[.\w]*\.\w|\d (?:%s)' % EXTRA, v) and self.texts.has(v):
                        out.setdefault(key(v), (v, line.strip()))
        self.fix_lines = {v: line for k, (v, line) in out.items() if not any(x.startswith(k + ' ') for x in out)}
        return list(self.fix_lines)

    def one_each(self, row, named):
        """"11.0.20, 10.1.53, 9.0.116" with a fix for each of them is a row for each of them."""
        cell = Range(row['vulnerable'])
        alone = [dict(row, vulnerable=v) for v in cell.all]
        if row['fixed'] or cell.wide or len(alone) < 2 or not all(any(not self.why_not(dict(r, fixed=v), alone) for v in named) for r in alone):
            return [row]
        return alone

    def finish(self):
        """An empty cell the vendor's list of fixes can fill, the releases without a row, and cells short enough to be read."""
        named = self.fixed_releases()
        self.rows = [x for row in self.rows for x in self.one_each(row, named)]
        for row in self.rows:
            if row['fixed'] or not Range(row['vulnerable']).high:
                continue
            fits = [v for v in named if not self.why_not(dict(row, fixed=v), self.rows)]
            if fits:
                row['fixed'] = min(fits, key=parts)
        used = {key(r['fixed']) for r in self.rows}
        ranges = [Range(r['vulnerable']) for r in self.rows]
        self.more = [self.fix_lines[v] if len(self.fix_lines[v].split()) <= 6 else v for v in named
                     if key(v) not in used and not any(r.holds(v) or key(v) in r.keys for r in ranges)]
        self.rows = for_the_reader(self.together(self.rows), self.listed)
        self.unsaid = [r for r in self.rows if self.only_fix(r)]
        return self.rows

    def only_fix(self, row):
        """The texts name the release with the fix, and nowhere what was affected before it."""
        cell = Range(row['vulnerable'])
        return cell.open and not cell.low and key(cell.high or '') == key(row['fixed']) and not self.texts.says(row['vulnerable'])

    @staticmethod
    def together(rows):
        """Single releases of a component that all wait for a fix are one row, not sixteen."""
        def single(row):
            cell = Range(row['vulnerable'])
            return not row['fixed'] and len(cell.all) == 1 and not cell.wide
        out = []
        for row in rows:
            same = [r for r in rows if single(r) and r['component'] == row['component']] if single(row) else []
            if len(same) < 4:
                out.append(row)
            elif row is same[0]:
                out.append(dict(row, vulnerable=', '.join(r['vulnerable'] for r in same)))
        return out
