"""What the code itself puts on the page of document 8 (owner 26.12): the update, and the rows of the version table the server
does not have. Everything comes from the frozen, typed units of the job.
Only where the server has no table, or one without a fix, the model reads the texts of the vendor and versions.py holds its rows
against them (owner 27.12). An investigation has none of it.

  update()       the first item of "What to do": the release with the fix for every branch, a patch the vendor wants on top, what
                 it adds to the update, the deadline of CISA; without a fix whom to ask
  read_table()   the rows the server does not have: every article on a vulnerability has a table
  table()        these rows
  told()         the facts the writer hears before the first word

A row is {component, vulnerable, fixed}; fixed is '' where the vendor names no release with the fix. gref is the contract's
group_reference.py, which reads the typed units; its rules (gref.R) are data of the contract."""
import re

from .versions import LINE, MANY, Range, Table, Texts, for_the_reader, in_words, releases, rows_of, same_branch, several_fixes, the_release

AT_ONCE = 15                 # words of a point of "In 30 seconds"
MONTHS = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')
CVE = re.compile(r'CVE-\d{4}-\d+')
SMALL = {
    'that', 'this', 'with', 'from', 'when', 'then', 'they', 'them', 'their', 'there', 'these', 'those', 'have', 'does', 'into', 'such',
    'than', 'what', 'which', 'will', 'would', 'could', 'might', 'your', 'also', 'only', 'very', 'even', 'more', 'most', 'some', 'like',
    'just', 'because', 'while', 'where', 'without', 'being', 'been', 'were', 'about', 'after', 'before', 'other', 'another', 'each',
    'every', 'many', 'much', 'happens', 'means', 'called', 'usually', 'often', 'instead', 'simply',
}


def pattern(*parts):
    return re.compile('|'.join(parts), re.I)


# Names of variables, functions and files: a sentence that holds one is no sentence for a reader.
CODEY = re.compile(r'(?<![\w/])/[a-z]\w*|\b\w+\.\w+\.[a-z]\w*|\w\(\)|`|\b[a-z]+\["')
# Sentences of an advisory that say nothing about the flaw: notes, severity, support, thanks, recommendations.
SKIP = pattern(
    r'^\W*(?:note\b|users? (?:are|is|should|who)\b|customers? (?:are|should|who)\b|if (?:exploitation|you)\b|yes\b|no\b|reported by\b|'
    r'discovered by\b|this (?:issue|vulnerability|flaw)s? (?:only )?affects\b|(?:for|see) (?:more|additional|further)\b)',
    r'\bseverity\b.{0,40}\b(?:is|rated)\b', r'\bend[- ]of[- ](?:technical )?support\b', r'\bsecurity impact rating\b',
    r'\bscore indicates\b', r'\bindividually evaluated\b', r'\brecommends?\b', r'\badvised\b', r'\bimpacted products?\b', r'\bin notes\b',
    r'\bversions? may also be affected\b', r'\bdoes not (?:impact|affect)\b', r'\bexists within\b', r'\bno impact on\b',
    r'\bimpacts? (?:on|to) (?:the )?confidentiality\b', r'\bwill now fail\b', r'\?$')
# What the attack leads to, and that a sentence is about the attack at all.
EFFECT = pattern(
    r'\bsuccessful(?:ly)?\b[^.]{0,20}\bexploit',
    r'\b(?:could|can|may|might) (?:allow|enable|let|lead|result|cause|gain|view|read|access|expose|obtain|execute|run)\b',
    r'\ballow(?:s|ing)\b', r'\b(?:leads?|leading) to\b', r'\bresult(?:s|ing) in\b', r'\bimpact:')
ABOUT = pattern(r'\b(?:attackers?|exploit(?:s|ed|ing|ation)?|vulnerab\w*|malicious|unauthenticated|discloses?|hash(?:es)?)\b')
# Sentences about the advisory, not about the flaw: scores, credits, updates, advice.
NOISE = pattern(
    r'\bCVSS\b', r'\bmetrics\b', r'\bcustomer action\b', r'\bonly products\b', r'\bknown to be affected\b', r'\bthis tool\b', r'\bform to\b',
    r'\bseverity\b', r'\bfollowing products\b', r'\bproducts are affected\b', r'\bbecame aware\b', r'\bis aware\b', r'\bknown exploited\b',
    r'\badvisor(?:y|ies)\b', r'\bexploited in the wild\b', r'\breported by\b', r'\bcredit', r'\bwas (?:found|discovered)\b',
    r'\bproof[- ]of[- ]concept\b', r'\bpublicly (?:disclosed|available)\b', r'\bat the time\b', r'\brelease notes\b', r'\bwe recommend\b',
    r'\bhas been identified\b.*\bCVE-', r'\bupdates? (?:is|are|has|have)\b', r'\bindicators? of compromise\b', r'\bfollowing example\b',
    r'\bworkarounds?\b', r'\bindividually evaluated\b',
    r'^(?:protect|restrict|disable|use|apply|install|upgrade|update|monitor|prevent|ensure|review|change|limit|block|do not|enable|contact)\b')
# The words of a commit message.
PATCH = pattern(
    r"\b(?:we|let's|let us|this commit|this patch|before commit|with a repro|the splat|propagate|bring the|introduced by|was missed|"
    r"this adjustment)\b")
# What has to be set up, or whom the attacker needs: such a sentence of the sources may not get lost.
LIMIT = pattern(
    r'\b(?:residing|already present|already installed) (?:on|in)\b',
    r'\bonly (?:present|exploitable|possible|vulnerable|affected|when|if|in|on)\b',
    r'\b(?:if|when|where|unless|provided that)\b[^.]{0,160}\b(?:configured|provisioned|enabled|disabled|deployed|installed|running|relies|'
    r'behind|exposed|in use|available|occurs|assigned|automatically|incomplete)\b',
    r'\bbehind an?\b', r'\bunder (?:the )?(?:default|certain|specific|some) (?:configurations?|conditions?|circumstances)\b',
    r'\bdepends on\b', r'\b(?:exploitation|attack) (?:requires|needs)\b', r'\b(?:with|has|have) (?:at least )?the \w+ role\b',
    r'\bdefault\b[^.]{0,60}\b(?:blocks?|prevents?|protects?|stops?)\b', r'\bknowledge of a\b', r'\bwith administrative privileges\b',
    r'\bmust (?:send|open|visit|click|convince)\b',
    r'\b(?:applications?|servers?|systems?|sites?|devices?|installations?|deployments?|instances?)\b.{0,60}?\bthat '
    r'(?:allows?|permits?|uses?|enables?|has|have)\b',
    r'\bwith (?:network|local|physical|administrative) access to\b', r'\bwhen (?:viewed|opened|visited)\b')
# Where the condition begins inside such a sentence.
WHERE = pattern(
    r'\b(?:residing|only|if|when|where|unless|behind|under|with|depends on|requires|must|knowledge of|'
    r'that (?:allows?|permits?|uses?|enables?))\b')
# What to do about the flaw and that it is exploited stands in other parts of the page.
ELSEWHERE = pattern(
    r'\bfixed in\b', r'\b(?:recommended|cannot|unable) (?:to )?upgrade\b', r'\bactively exploited\b',
    r'^(?:to (?:determine|check|see|verify)|note)\b')
# A sentence of the vendor about installing its update.
ON_UPDATE = pattern(r'\b(?:upgrad|updat|hot ?fix|patched|resolved in|addressed in|fixed in|not running)\w*')
ATTACKER_NEEDS = pattern(r'^(?:According to [^,]{2,40}, )?an attacker (?:reaches|has to|needs)\b')
ADVICE = pattern(r'^to (?:determine|check|see|verify)\b', r'\bupdates?\b', r'\bupgrad\w+\b', r'\brecommend\w*\b', r'^\W*unsupported\b')


# ---------------------------------------------------------------- small helpers for texts
def day(iso):
    """"2026-10-14T..." as a reader says it."""
    m = re.match(r'(\d{4})-(\d{2})-(\d{2})', iso or '')
    return '%d %s %s' % (int(m[3]), MONTHS[int(m[2]) - 1], m[1]) if m else ''


def stems(text):
    """The words that mean something, by their first five letters."""
    return {w[:5] for w in re.findall(r'[a-z]+', text.lower()) if len(w) > 3 and w not in SMALL}


def split(text):
    return [x for x in re.split(r'(?<=[.!?])\s+', (text or '').strip()) if x]


def clean(text):
    """Source text without catalog typography: quotation marks, "(see URL in Notes)", "product(s)"."""
    t = re.sub(r'\s*\(see URLs? in Notes\)', '', text or '')
    t = re.sub(r'["“”]', '', t).replace('product(s)', 'products')
    t = re.sub(r'\s+', ' ', t).strip()
    return t if not t or t[-1] in '.!?' else t + '.'


def flat(text):
    return re.sub(r'\W+', ' ', text).lower().strip()


def numbers(version):
    """"8.2.14" to be compared: [8, 2, 14]."""
    return [int(x) for x in version.split('.') if x]


def said_once(names):
    """Branches of one product, its name said with the first only: "Apache Tomcat 11.0.x", "10.1.x"."""
    out, before = [], None
    for name in names:
        product, _, branch = name.rpartition(' ')
        out.append(branch if product and product == before and branch[:1].isdigit() else name)
        before = product if branch[:1].isdigit() else None
    return out


class Facts:
    def __init__(self, inp, gref):
        self.g, self.snap, self.brief = gref, inp['evidence_snapshot'], inp['brief']
        self.known = 'article_support' in self.snap      # an investigation has no typed units
        if not self.known:
            return
        self.art, target = self.snap['article_support'], self.snap['scope']['target']
        self.steps = self.art.get('step_support') or []  # the typed units: record, unfixed, fix, builds, affected, condition, unaffected, done
        self.vendor, self.name = target['vendor'], gref.full_name(self.snap)
        self.by_id = {s['id']: s for s in self.snap['sources']}
        self.lines = {x['key']: x['options'][0] for x in gref.code_lines(self.snap)}
        self.many = [cve for cve, _score, _date, _id in gref.flaws(self.snap)]      # several exploited flaws, the one to begin with first
        self.lead = self.many[0] if self.many else (self.snap['story_support']['facts'].get('cve') or '').upper()
        self.extra, self.more, self.doubts_on_table, self.unsaid = None, [], [], []

    def texts(self, *kinds):
        return [self.g.step_text(u['text']) for kind in kinds for u in self.steps if u['kind'] == kind]

    def server_rows(self):
        """The rows of the version table the server prints itself. One that holds the fixes of several branches would mislead: the
        page prints the rows of the worker instead, as soon as they name every one of these fixes."""
        return [dict(r, fixed=the_release(r['fixed'])) for r in self.server_table() if not several_fixes(r['fixed'])]

    def server_table(self):
        return self.snap['story_support']['facts'].get('affected_table') or []

    def split_rows(self):
        """What the rows of the server that would mislead become. A package name gives way to the product when it stands alone."""
        table = self.server_table()
        rows = [r for r in table if several_fixes(r['fixed'])]
        alone = len({r['component'] for r in table}) == 1
        rows = [{'component': self.name if alone else r['component'], 'vulnerable': r['vulnerable'], 'fixed': r['fixed']} for r in rows]
        return for_the_reader(rows, [r for _kind, r in self.rows()]) if rows else []

    # ------------------------------------------------------------------ the table
    def rows(self):
        """[(kind of the unit, row)] of the vendor's record."""
        line_of_record = (r'^([^:\n]{2,160}): affected(?: (.+?)(?:; fixed in (.+?))?|'
                          r'; the release with the fix is in a list of the vendor: (\S+?))\.?$')
        out = []
        for unit in self.steps:
            for line in unit['text'].split('\n') if unit['kind'] in ('record', 'unfixed') else ():
                m = re.match(line_of_record, line.strip())
                if m:
                    fixed = m[3] or ('see ' + m[4] if m[4] else '')
                    out.append((unit['kind'], {'component': m[1], 'vulnerable': m[2] or 'affected', 'fixed': fixed}))
        return out

    def table(self):
        """The rows the page shows besides the ones the server has: those without a fix, or all of them when the server has none."""
        if self.known and self.extra is None:
            self.read_table()
        return [dict(r, fixed=the_release(r['fixed'])) for r in self.extra] if self.known else []

    def read_table(self, ask=None):
        """Finds the rows the server does not have. ask(table, ids of the sources) lets the model fill the table.
        A table of the server in which nothing is missing stays as it is, and the model is not asked."""
        self.extra, self.more, self.doubts_on_table, self.unsaid = [], [], [], []
        split = self.split_rows()
        if split:
            self.read_rows(None)
            texts = Texts([(True, '\n'.join(f['text'] for f in s['fragments'])) for s in self.vendor_texts()])
            self.unsaid = [r for r in split if not texts.says(r['vulnerable'])]
            self.extra = [*split, *self.extra][:40]
            return
        self.read_rows(ask)

    def read_rows(self, ask):
        have = self.server_table()
        rows = self.rows()
        if have:
            shown, whole = {(r['component'], r['vulnerable']) for r in have}, [Range(r['vulnerable']) for r in have if 'all versions' in r['vulnerable']]
            branches = [r.all[0] + '.' for r in whole if r.all]
            known = [r for kind, r in rows if kind == 'unfixed' and (r['component'], r['vulnerable']) not in shown
                     and not any(Range(r['vulnerable']).high and Range(r['vulnerable']).high.startswith(b) for b in branches)][:20]
            if not known:
                return
        else:
            known = [r for kind, r in rows if kind == 'record'] or self.lines_of_record()
            for row in known:
                cell = Range(row['vulnerable'])
                if not (cell.listed and any(not same_branch(cell.high, v) for v in cell.all)):      # one release does not fix three branches
                    row['fixed'] = row['fixed'] or self.fix_from_advice(row['vulnerable'])
        sources = self.vendor_texts()
        bulletins = [s for s in sources if s['role'] == 'vendor_advisory' and not s.get('cna_record')]
        ids = {s['id'] for s in bulletins}
        lines = [x for u in self.steps if u['kind'] == 'fix' and u['source_id'] in ids for x in u['text'].split('\n')]
        fixed_there = [v for x in lines for v, _a, _b in releases(x)[:1 if ' train' in x else None]]
        affected_there = [u for u in self.steps if u['kind'] == 'affected' and u['source_id'] in ids and releases(u['text'])]
        listed = [r for u in affected_there or [u for u in self.steps if u['kind'] == 'affected'] for r in rows_of(self.g.step_text(u['text']))]
        rows_said = [r for r in listed if Range(r['vulnerable']).all]
        if not have:
            if known and not affected_there and any(Range(r['vulnerable']).holds(v) for r in known for v in fixed_there):
                known, listed, sources = [], [], bulletins      # the record calls affected what the bulletin calls fixed: the bulletin counts
            elif known and all(r['fixed'] for r in known) and not self.g.rows_contradict(known, ()):
                self.extra = for_the_reader(known, rows_said)[:40]
                return
            elif affected_there:
                known = []                               # the list of the bulletin comes before the one of the record
        texts = [(s['id'] in ids, '\n'.join(f['text'] for f in s['fragments'])) for s in sources]
        table = Table(texts, known, listed or known, self.texts('fix'), self.name)
        if ask and all(len(Range(r['vulnerable']).all) <= MANY for r in table.listed):      # a sheet of single releases is read by code
            ask(table, [s['id'] for s in sources])
        if have or not table.rows:                       # beside rows of the server only its missing ones are of interest
            table.by_code()
        self.extra, self.more = table.finish()[:40], table.more
        self.doubts_on_table, self.unsaid = table.notes, table.unsaid

    def vendor_texts(self):
        """The texts that may say which versions are affected, the bulletin of the vendor first, then its CVE record, then NVD."""
        found = [s for s in self.snap['sources'] if s['role'] in ('vendor_advisory', 'nvd')]
        return sorted(found, key=lambda s: (s['role'] == 'nvd', bool(s.get('cna_record'))))

    def lines_of_record(self):
        """The rows of a record that came without its typed unit."""
        out = []
        for source in self.vendor_texts():
            for line in (x.strip() for f in source['fragments'] for x in f['text'].split('\n')) if source.get('cna_record') else ():
                m = LINE.match(line)
                if not m:
                    continue
                same = next((r for r in out if r['component'] == m[1] and not m[3] and not r['fixed'] and r['vulnerable'].count(',') > 5), None)
                if same:                                 # a list too long for one line
                    same['vulnerable'] += ', ' + m[2]
                else:
                    out.append({'component': m[1], 'vulnerable': m[2] or 'affected', 'fixed': m[3] or ''})
        return out

    def read_bulletin(self):
        """Whether the job holds the security bulletin of the vendor, whole, and not only its CVE record."""
        return any(s['role'] == 'vendor_advisory' and not s.get('cna_record') and s['content_truncated'] is False for s in self.snap['sources'])

    def fix_from_advice(self, vulnerable):
        """The record names no fix, the advice of the vendor may do so for the same branch, or a sentence of its advisory about
        the update."""
        last = re.findall(r'\d+(?:\.\d+)+', vulnerable)
        if not last:
            return ''

        def later(text):
            """The releases of this branch in a text, not older than the last one that is open."""
            found = re.findall(r'(?<![\w.])\d+(?:\.\d+)+(?![\w.]*-)', text)
            return [v for v in found if v.split('.')[:2] == last[-1].split('.')[:2] and numbers(v) >= numbers(last[-1])]
        advised = later('\n'.join(self.texts('fix')))
        if not advised and ',' not in vulnerable:        # one range: a release behind it, in a sentence about the update
            advised = [v for text in self.on_update() for v in later(text) if v != last[-1]]
        return advised[0] if advised else ''

    def on_update(self):
        """What the advisory of the vendor says about installing the update, sentence by sentence."""
        out = []
        for source in self.snap['sources']:
            if source['role'] == 'vendor_advisory':
                lines = [x for f in source['fragments'] for x in f['text'].split('\n')]
                out += [x for line in lines for x in split(line) if ON_UPDATE.search(x)]
        return out

    # ------------------------------------------------------------------ what the writer hears
    def kev(self, field):
        """[(source, CVEs, value)] of a field of the entries CISA has for these flaws."""
        def values(source, name):
            key = 'cisa_original.%s#' % name
            return [f['text'].strip() for f in source['fragments'] if key in (f.get('locator') or '') + '#']
        out = []
        for source in self.snap['sources']:
            if source['role'] == 'cisa_kev':
                cves = [c.upper() for x in values(source, 'cveID') for c in CVE.findall(x.upper())]
                out += [(source, cves, value) for value in values(source, field)]
        return out

    @property
    def attacked(self):
        """There were attacks: CISA lists the flaw because of them, or the story is an investigation of one."""
        return not self.known or any(source['role'] == 'cisa_kev' for source in self.snap['sources'])

    def told(self):
        """What the writer hears before the first word, one line each: it matters most and may not come out wrong."""
        if not self.known:
            source = self.snap['sources'][0]
            when = day(source.get('published_at')) or 'an unknown day'
            return ['The report is by %s and came out on %s. When all this happened stands in SOURCE.' % (source['publisher']['name'], when)]
        listed = {}                                      # day -> the CVEs CISA put on its list then
        for source, cves, _value in self.kev('cveID'):
            box = listed.setdefault(day(source.get('published_at')), [])
            box += [c for c in cves if c not in box]
        news = 'For the last paragraph of the story: on %s CISA added %s to its catalog of Known Exploited Vulnerabilities (KEV).'
        out = [news % (when, self.g.listed(cves)) for when, cves in listed.items() if when and cves]
        out += [self.lines[key] for key in ('ransomware', 'conditions') if key in self.lines]
        for line in self.must_tell():
            is_table = line.startswith('Affected versions: ')
            out.append(('The table on the page, made by the editors: ' if is_table else 'This decides who is affected: ') + line)
        out += ['Not affected or already protected: ' + ' '.join(x.split())[:420] for x in self.texts('unaffected', 'done')][:4]
        if self.update():
            out.append('The update, which the editors add themselves: ' + self.update()[:500])
        return out

    # ------------------------------------------------------------------ the update
    def update(self):
        """The first item of "What to do". '' for an investigation."""
        if not self.known:
            return ''
        fix = self.fix()
        if not fix:
            never = [split(x)[0] for x in self.texts('withdrawn')[:1]]      # the vendor has said that there will be none
            return 'Do not wait for a fix. %s says: “%s”' % (self.vendor, never[0].strip()) if never else self.whom_to_ask() if 'ask' in self.lines else ''
        due = sorted(value for _source, cves, value in self.kev('dueDate') if self.lead in cves and day(value))
        deadline = ['CISA set %s as the deadline for US federal agencies.' % day(due[-1])] if due else []
        return ' '.join([fix] + deadline + self.notes())

    def at_once(self):
        """The same for a reader in a hurry, in one short line: "Update Argo CD to 2.11.3, 2.10.12 or 2.9.17 now." More branches
        than three, or one without a fix, get the sentence that is right for every one of them."""
        rows = self.server_rows() + self.table()
        named = list(dict.fromkeys(r['fixed'] for r in rows if self.kind_of_fix(r['fixed']) == 'release'))
        if named and len(named) < 4 and all(r['fixed'] in named and ', ' not in r['fixed'] and self.says_its_branch(r) for r in rows):
            line = 'Update %s to %s now.' % (self.name, self.g.listed(named, ' or ') if len(named) > 1 else named[0] + ' or later')
            if len(line.split()) <= AT_ONCE:
                return line
        if named:
            line = 'Update %s to the fixed release of your branch now.' % self.name
            return line if len(line.split()) <= AT_ONCE else 'Update to the fixed release of your branch now.'
        if self.fix():
            return 'Install the update of %s for your version now.' % self.vendor
        if self.texts('withdrawn'):
            return '%s will not release a fix: do not wait for one.' % self.vendor
        return 'No official text here names a fix: ask %s for one now.' % self.vendor if self.read_bulletin() else 'Check the security bulletin of %s for a fixed version now.' % self.vendor

    @staticmethod
    def says_its_branch(row):
        """Whether the release alone tells the branch: "14.1 before 72.61" is a build of 14.1, and "72.61" by itself helps nobody."""
        others = [v for v, _a, _b in releases(row['vulnerable']) if v != row['fixed']]
        return not others or any(v.split('.')[0] == row['fixed'].split('.')[0] for v in others)

    def whom_to_ask(self):
        """No release with the fix is known. That the vendor names none may be said only by somebody who has read its bulletin."""
        if self.read_bulletin():
            return 'The official texts name no release with the fix. Compare your version with the table above and ask %s whether there is an update.' % self.vendor
        return 'The CVE record of %s names no fixed version. Check the security bulletin of %s for it, and compare your version with the table above.' % (self.lead, self.vendor)

    def fix(self):
        """How to close the hole, or '' when no official text names a fix."""
        rows = self.server_rows() + self.table()
        kinds = {'article': [], 'later': [], 'list': [], 'release': [], 'words': [], 'none': []}
        for row in rows:
            kinds[self.kind_of_fix(row['fixed'])].append(row)
        releases = list(dict.fromkeys(r['fixed'] for r in kinds['release']))
        out = [x for x in (self.to_the_release(kinds['release'], releases), self.vendor_on_fix(bool(releases))) if x]
        if not out and 'source_fix' not in self.lines:
            out += self.to_what_is_not_affected()
        if 'source_fix' in self.lines and (releases or not out):
            out.append(self.lines['source_fix'])
        if not out and not releases:
            out += [self.lines[key] for key in ('builds', 'look_up') if key in self.lines][:1]
        if out or kinds['later'] or kinds['words'] or kinds['article']:
            out += self.other_rows(rows, kinds, bool(releases))
        if self.more:
            many = len(self.more) > 1
            out.append('%s also names %s as fixed.' % (self.vendor, self.g.listed(self.more)) if len(self.more) < 4 else
                       'The advisory of %s names more fixed releases.' % self.vendor if many else '')
        return ' '.join(out)

    def who(self):
        """Who speaks in the source: the vendor, or the publisher of the report."""
        return self.vendor if self.known else self.snap['sources'][0]['publisher']['name']

    def no_advice(self):
        """The line of "What to do" when nobody advises anything."""
        return '%s gives no advice in this report.' % self.who()

    def see_original(self):
        """The same line when that is not certain."""
        return 'We could not pick out clear advice from this report. See the original by %s, linked under Sources.' % self.who()

    def shown_table(self):
        """The table as the page prints it. Where the vendor has an update and names no release, the reader is sent to its advisory:
        "no fix" beside "install the update" would contradict it. Signs like "<=" are said in words."""
        rows = [dict(r, vulnerable=in_words(r['vulnerable'])) for r in self.table()]
        if rows and not self.server_rows() and not any(r['fixed'] for r in rows) and self.vendor_on_fix(False):
            return [dict(r, fixed='see the advisory of ' + self.vendor) for r in rows]
        return rows

    def shows_versions(self):
        """The page says by itself which versions are affected: in its table or below it."""
        return self.known

    def tells_versions(self, sentence):
        """The sentence says again what the table says: a version of one of its cells."""
        cells = ' '.join(' '.join(r.values()) for r in self.server_rows() + self.table())
        named = {v.lower() for v, _a, _b in releases(cells) if '.' in v}
        return any(v.lower() in named for v, _a, _b in releases(sentence))

    def notes(self):
        """What the vendor adds to its update, word for word: a fix that came twice, what stops working after it."""
        first_two = [' '.join(split(' '.join(text.split()))[:2]) for text in self.texts('note')[:2]]
        first_two = [x for x in first_two if not self.is_sheet(x)]
        return ['%s adds: “%s”' % (self.vendor, re.sub(r'^\W+', '', clean(x))) for x in first_two if x]

    def kind_of_fix(self, fixed):
        """What stands in the column of the fix: a KB article, an announcement, a list of the vendor, a release, words, nothing."""
        if re.fullmatch(r'KB\d{5,}', fixed):
            return 'article'
        if re.search(self.g.R['upcoming']['pattern'], fixed, re.I):
            return 'later'
        if fixed.startswith('see '):
            return 'list'
        if re.search(r'\d', fixed):
            return 'release'
        return 'words' if fixed else 'none'

    @staticmethod
    def is_sheet(text):
        """A sentence that lists releases: that is what the table is for."""
        return len(releases(text)) > 2

    def articles(self, rows):
        """The KB articles behind the releases of these rows, where the vendor names them."""
        builds = ', '.join(self.g.fixed_builds(u['text']) for u in self.steps if u['kind'] == 'builds')
        article = dict(re.findall(r'([\d.]+) \((?:hotpatch )?(KB\d+)\)', builds))
        out = {}
        for row in rows:
            for v in row['fixed'].split(', '):
                if v in article:
                    out.setdefault(article[v], []).append(row['component'])
        return out

    def to_the_release(self, rows, releases):
        """The one release, or the table above: it names the release of every branch, and nobody reads a list twice."""
        if not releases:
            return ''
        articles = self.articles(rows)
        if len(releases) == 1 and ', ' not in releases[0]:
            part, names = rows[0]['component'], [set(flat(x).split()) for x in (rows[0]['component'], self.name)]
            same_word = flat(part).replace(' ', '') in flat(self.name).replace(' ', '')
            other = not self.server_rows() and not names[0] & names[1] and not same_word      # an engine of the product with versions of its own
            return 'Update %s to %s%s or later.' % ('%s of %s' % (part, self.name) if other else self.name, releases[0], ' (%s)' % next(iter(articles)) if articles else '')
        names = list(dict.fromkeys(r['component'] for r in rows))
        without = {r['component'] for r in self.server_rows() + self.table()} - set(names)      # a part that has no fix at all is not told to update
        what = self.g.listed(said_once(names)) if without else self.name
        out = ('Update %s to the fixed release of your branch: the table above names it.' % what if len(names) < 4 else
               'Install the update for your version: the table above names %s.' % ('it' if without else 'the fixed release for each one'))
        if 0 < len(articles) <= 4:
            out += ' The updates are %s.' % self.g.listed(['%s for %s' % (kb, self.g.listed(list(dict.fromkeys(names))[:3])) for kb, names in articles.items()])
        return out

    def to_what_is_not_affected(self):
        """The record names releases that are free of the flaw, and no fix."""
        free_line = r'(?m)^[^:\n]*?((?:\d+(?:\.\d+)+\w*(?:\.\d+)*(?:, )?)+): not affected\.?$'
        free = [m[1] for u in self.steps if u['kind'] == 'record' for m in re.finditer(free_line, u['text'])]
        if not free:
            return []
        names = free[0].split(', ')
        if len(names) > 4:
            return ['Update %s to a release that %s lists as not affected in the CVE record.' % (self.name, self.vendor)]
        return ['Update %s to a release that %s lists as not affected: %s.' % (self.name, self.vendor, self.g.listed(names, ' or '))]

    def other_rows(self, rows, kinds, named):
        """The rows whose fix is not simply a release: a list, an article, an announcement, words of the vendor, nothing. That a
        row has none is told only when a release is named for others: beside "install the update" it would contradict it."""
        one_component = len({r['component'] for r in rows}) == 1 and any(r['fixed'] for r in rows)

        def what(row):
            if one_component:
                return ('' if re.match(r'\d', row['vulnerable']) else 'versions ') + row['vulnerable']
            component = re.sub(r' (\d[\w.]*?)(?:\.x)?$', lambda m: '' if row['vulnerable'].startswith(m[1]) else m[0], row['component'])
            return '%s %s' % (component, row['vulnerable'])

        def announced(row):
            return re.sub(self.g.R['upcoming']['pattern'] + r'\s*', '', row['fixed'], flags=re.I) or 'it'
        out = ['For %s see %s.' % (r['component'], r['fixed'][4:]) for r in kinds['list'][:4]]
        out += ['%s: see %s of %s.' % (what(r), r['fixed'], self.vendor) for r in kinds['article'][:4]]
        out += ['The fix for %s is not out yet: %s has only announced %s.' % (what(r), self.vendor, announced(r)) for r in kinds['later'][:4]]
        out += ['For %s %s says: “%s”.' % (what(r), self.vendor, r['fixed'].rstrip('.')) for r in kinds['words'][:4]]
        if kinds['none'] and (named or any(re.search(r'\d', x) for x in out)):
            none = what(kinds['none'][0]) if len(kinds['none']) == 1 and not self.is_sheet(kinds['none'][0]['vulnerable']) else 'the rows marked “No fix named” in the table above'
            out.append('The sources name no fixed release for %s.' % none)
        if 'disagree' in self.lines:
            out.append(self.lines['disagree'])
        return out

    def vendor_on_fix(self, listed):
        """What the vendor's advice adds: without releases of ours all of it, else only a patch or a step that comes on top."""
        elsewhere = 'Update %s. %s has released updates; its advisory says where the fixed releases are listed.' % (self.name, self.vendor)
        for text in self.texts('fix'):
            if re.search(self.g.R['steps']['boilerplate'], text, re.I):
                if not listed:
                    return elsewhere
                continue
            rows = [re.sub(r'^\s*(?:[-*•]|>=|fixed in )\s*', '', x, flags=re.I).strip().rstrip('.') for x in text.split('\n') if x.strip()]
            if all((not re.search(r'[a-z]{3,}$|[!?]$', x) or len(x.split()) <= 7) and len(x.split()) <= 12 for x in rows):
                continue                                 # a list of releases: the table has it
            sentences = split(' '.join(text.split('\n')))
            sentences = [re.sub(r'^(?:No|Yes), ', '', x) for x in sentences if not x.endswith('?') and '[…]' not in x]
            if listed:
                on_top = r'\b(?:patch|hot ?fix)\b|\bmust then\b|\balso (?:apply|install)\b|\bmanually\b'
                sentences = [x for x in sentences if re.search(on_top, x, re.I)]
            sentences = [x for x in sentences if re.search(r'\d|\bpatch|\bsecurity update|\bhot ?fix', x, re.I) and not self.is_sheet(x)][:3]
            if sentences:
                return '%s%s says: “%s”' % ('' if listed else 'Update %s. ' % self.name, self.vendor, ' '.join(sentences))
        return elsewhere if self.texts('fix') and not listed else ''

    # ------------------------------------------------------------------ who is affected
    def sentences(self, fragment):
        """The sentences of a passage a reader can use: whole, in words, about the flaw."""
        whole = re.sub(r'(?<=[^\n]{55})[ ]*\n[ ]*(?=[a-z(])(?!if )', ' ', fragment['text'])      # a line broken in the middle of a sentence
        lines = [x for x in (y.strip() for y in whole.split('\n')) if x]
        text = ' '.join(x if x[-1] in '.!?:' else x + '.' for x in lines)
        out = []
        for x in (clean(y) for y in split(clean(text))):
            if len(re.findall(r'[^\W\d_]{2,}', x)) < 5 or SKIP.search(x) or self.g.fix_statement(x) is not None:
                continue
            if '://' not in x and not re.search(self.g.R['advice']['pattern'], x, re.I):
                out.append(x)
        return out

    def plain(self, sentences):
        """Without names of variables and functions."""
        return [x for x in sentences if self.g.code_name(x, self.snap) is None and not CODEY.search(x) and not PATCH.search(x)]

    def is_about_another(self, text):
        return bool(self.many and set(CVE.findall(text.upper())) - {self.lead})

    def own_record(self, source):
        """The vendor's record of the flaw the story begins with."""
        return (source.get('cna_record') or {}).get('cve') == self.lead

    def vendor_says(self):
        """Everything the vendor and NVD say about this flaw, the attack and its effect, wherever it stands."""
        out = []

        def near(a, b):
            x, y = stems(a), stems(b)
            return len(x & y) >= 0.6 * max(min(len(x), len(y)), 1)
        for source in sorted(self.snap['sources'], key=lambda s: s['role'] == 'nvd'):
            if source['role'] not in ('vendor_advisory', 'nvd') or source['content_truncated'] is not False:
                continue
            for f in source['fragments']:
                if f['kind'] == 'cve_metadata' or '#template=' in f['locator'] or '#subject' in f['locator']:
                    continue
                names_it = source['role'] != 'nvd' and self.lead in f['text'].upper()
                if self.many and not names_it and not self.own_record(source):
                    continue
                for x in self.plain(self.sentences(f)):
                    useful = (EFFECT.search(x) or ABOUT.search(x)) and not NOISE.search(x) and not self.is_about_another(x)
                    if useful and len(x.split()) <= 60 and not any(near(x, y) for y in out):
                        out.append(x)
        return out

    def catalog(self):
        """What CISA says about the flaws in its catalog, the flaw the story begins with first."""
        out = []
        for source in self.snap['sources']:
            if source['role'] != 'cisa_kev' or source['content_truncated'] is not False:
                continue
            f = next((f for f in source['fragments'] if self.g.R['kev_description_locator'] in f['locator']), None)
            if f is not None and re.search(r'[a-z]{3}.*\s.*[a-z]{3}', f['text']) and len(f['text']) >= 40:
                out.append((source, f))
        listed = {r['cve_id'].upper() for r in self.brief.get('per_cve_facts') or [] if r['kev']['listed'] is True}

        def named(source):
            return set(CVE.findall(' '.join([source['title']] + [f['text'] for f in source['fragments']]).upper()))
        return sorted(out, key=lambda x: (self.lead not in named(x[0]), not listed & named(x[0])))

    def passages(self):
        """The sentences of the passages the server chose for the attack and for the story."""
        out, chosen = [], []
        for kind in ('attack_step_support', 'paragraph_support'):
            chosen += [(u['source_id'], f) for u in self.art[kind] for f in u['fragment_ids']]
        for source_id, fragment_id in dict.fromkeys(chosen):
            source = self.by_id[source_id]
            f = next(f for f in source['fragments'] if f['id'] == fragment_id)
            if source['role'] == 'cisa_kev' or self.many and self.lead not in f['text'].upper() and not self.own_record(source):
                continue                                 # the mechanism of another flaw would be read as the one of this flaw
            exploited = self.g.R['statements']['vendor_exploitation']
            sentences = [x for x in self.sentences(f) if not re.search(exploited, x, re.I) or re.search(r'\b(?:could|can|may|might)\b', x)]
            sentences = self.plain(sentences)
            if re.search(self.g.R['steps']['change_log'], f['text'], re.I):
                sentences = [x for x in sentences if re.search(r'\b(?:users?|attackers?|unprivileged|remote|local)\b', x, re.I)]
            out += sentences
        return out

    def official(self):
        """What the official texts say about this flaw, sentence by sentence: CISA, the typed units, the passages on the attack."""
        catalog, says = self.catalog(), self.vendor_says()
        first = (self.sentences(catalog[0][1]) or [clean(catalog[0][1]['text'])])[:4] if catalog else says[:1]
        said = self.passages()
        said += [x for x in says if x not in said]
        own = [u for u in self.art['attack_step_support']
               if not self.many or self.lead in u['text'].upper() or self.own_record(self.by_id[u['source_id']])]
        attack = split(' '.join(' '.join(u['text'].split()) for u in own[:2])[:1100])
        attack = [x for x in attack if not NOISE.search(x) and not self.is_about_another(x)]
        units = [u for kind in ('affected', 'condition', 'unaffected') for u in self.steps if u['kind'] == kind]
        units = [u for u in units if u['kind'] != 'unaffected' or not re.search(r'Not affected$', u['text'])]
        units = [' '.join(self.g.step_text(u['text']).split())[:600] for u in units]
        parts = [self.lines['parts']] if 'parts' in self.lines else []
        code = [self.lines[key] for key in ('conditions', 'spread') if key in self.lines]
        return first + parts + units + said + attack + code

    def limits(self):
        """The conditions of the attack, word for word: a setting, a role, a part of the product, a user who takes part."""
        option_names = r'(?:,? (?:using|with|via|and|together with|or|the|flags?))* \b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b'
        facts = []
        for x in self.official():
            x = re.sub(option_names, '', ' '.join(x.split()))
            x = re.sub(r'\bwith the non-default setting\b', 'with a certain non-default setting', x)
            if self.g.fix_statement(x) is not None or ELSEWHERE.search(x):
                continue
            mine = stems(x)
            same = [y for y in facts if x in y or mine and len(mine & stems(y)) >= 0.8 * len(mine)]
            told = same and (not LIMIT.search(x) or any(LIMIT.search(y) for y in same))
            if len(x.split()) > 4 and not told and sum(map(len, facts)) < 4200:
                facts.append(x[:600])
        out = [x for x in facts[:16] if LIMIT.search(x) and not ATTACKER_NEEDS.search(x) and not ADVICE.search(x)]

        def condition(x):
            at = WHERE.search(x)
            return stems(x[at.start():] if at else x)

        def told_by(i, j):
            """The condition of sentence i stands in sentence j, which tells more or comes first."""
            a, b = condition(out[i]), condition(out[j])
            return len(a & stems(out[j])) >= 0.8 * len(a) and (len(b) > len(a) or len(b) == len(a) and j < i)
        return [x for i, x in enumerate(out) if not any(j != i and told_by(i, j) for j in range(len(out)))][:5]

    def versions(self):
        """Who is affected by version, in one line, or '': the vendor's own words, or a table that is short enough to be told."""
        rows = self.server_rows() + self.table()
        if len(rows) > 4:
            return ''
        return 'Affected versions: %s.' % '; '.join('%s %s' % (r['component'], r['vulnerable']) for r in rows) if rows else ''

    def must_tell(self):
        """The lines that decide whether a reader is affected."""
        return [x for x in [self.versions(), *self.limits()] if x] if self.known else []
