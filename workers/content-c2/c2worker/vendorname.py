"""The vendor in the product name (owner 24.12: #237 is about Barracuda, but its headline said only "Email Security
Gateway (ESG)"; the vendor sits apart, in scope.target.vendor).

The full name is "<vendor> <product>" ("Mitel MiCollab", "Barracuda Email Security Gateway (ESG)"); a product that already
names its vendor ("Drupal core", "Microsoft Exchange Server") keeps its name, and a job without a vendor has none.
The short vendor ("Barracuda" for "Barracuda Networks") is used only when a frozen source itself writes it right in front
of the product; otherwise the vendor stays as the VPS wrote it.

Which of the forms a story may use is decided by the contract's name check, never here: a name the frozen ledger does not
hold is refused (UNKNOWN_NAME), and an unknown company is never passed off as a soft warning (STORY-v4: names of companies
cannot use that exception). The forms are tried in order, the owner's first; the last one keeps the
two frozen names apart ("Barracuda Networks' Email Security Gateway (ESG)"). Pure text functions: no model, no network."""
import re

BLANK = {'', '-', 'n/a', 'na', 'none', 'null', 'unknown', 'unspecified', 'multiple', 'multiple vendors', 'various'}
# words of a company's name that are not what readers call it by
ORG_TAIL = {'inc', 'corp', 'corporation', 'ltd', 'limited', 'llc', 'gmbh', 'ag', 'plc', 'co', 'company', 'group', 'networks',
            'network', 'software', 'systems', 'technologies', 'technology', 'foundation', 'project', 'labs', 'team',
            'security', 'solutions', 'international', 'enterprises', 'community', 'organization'}
SCOPED = r'(?:older|earlier|outdated|unpatched|unfixed|affected)'


def word(name, flags=0):
    """The name on word boundaries (the contract's (?<!\\w)name(?!\\w))."""
    return re.compile(r'(?<!\w)' + re.escape(name) + r'(?!\w)', flags)


def clean_vendor(vendor):
    v = re.sub(r'\s+', ' ', vendor or '').strip()
    return '' if v.casefold() in BLANK else v


def stem(vendor):
    """"Barracuda Networks" -> "Barracuda", "Apache Software Foundation" -> "Apache", "The PHP Group" -> "PHP"."""
    words = re.sub(r'(?i)^the\s+', '', vendor).split()
    while len(words) > 1 and words[-1].strip('.,').casefold() in ORG_TAIL:
        words.pop()
    return ' '.join(words).strip(' ,.')


def possessive(name):
    return name + ("'" if name.endswith('s') else "'s")


def without_acronym(product):
    """"Email Security Gateway (ESG)" -> "Email Security Gateway"."""
    return re.sub(r'\s*\([^()]*\)\s*$', '', product).strip() or product


class VendorName:
    def __init__(self, vendor, product, display=None, sources=''):
        self.vendor = clean_vendor(vendor)
        self.product = product
        self.display = display or product
        self.base = without_acronym(self.display)
        self.stem = stem(self.vendor) if self.vendor else ''
        named = [n for n in (self.vendor, self.stem) if n]
        self.in_product = any(word(n, re.I).search(p) for n in named for p in (self.display, self.product))
        self.needed = bool(self.vendor) and not self.in_product
        self.short = self.vendor
        if self.needed and self.stem != self.vendor and re.search(
                word(self.stem).pattern + r'\s+' + re.escape(self.base) + r'(?!\w)', sources):
            self.short = self.stem
        self.stem_frozen = True         # the contract knows the short vendor on its own
        self.form = None                # the full name this story uses (choose)
        self.explained = False          # the contract lets an explainer write it
        self.wanted = '%s %s' % (self.short, self.display) if self.needed else self.display

    def forms(self):
        """Full names, the owner's form first; the last is for two names the contract knows only apart."""
        if not self.needed:
            return []
        return list(dict.fromkeys(['%s %s' % (self.short, self.display), '%s %s' % (self.vendor, self.display),
                                   '%s %s' % (possessive(self.vendor), self.display)]))

    def choose(self, fact_ok, explainer_ok):
        """Pick the first form fact_ok(sentence) passes; None when the contract knows no form of this vendor."""
        self.form = next((f for f in self.forms() if fact_ok('Older versions of %s are affected.' % f)), None)
        self.explained = bool(self.form) and explainer_ok('%s is a product.' % self.form)
        self.stem_frozen = self.stem == self.vendor or fact_ok('Older versions of %s are affected.' % self.stem)

    @property
    def required(self):
        return self.form is not None

    @property
    def full(self):
        return self.form or self.display

    def names_vendor(self, text):
        return any(word(n).search(text or '') for n in {self.vendor, self.stem} if n)

    def frozen_vendor(self, text):
        """The short vendor the contract does not know ("Barracuda recommends ...") written as the frozen one
        ("Barracuda Networks recommends ..."); mentions with the product and quoted titles stay."""
        if not self.form or self.stem_frozen:
            return text
        tail = self.vendor.split(self.stem, 1)[-1].strip()
        rx = re.compile(r"(?<!\w)%s(?!\w)(?!\s+%s(?!\w))(['\u2019]s?(?!\w))?" % (re.escape(self.stem), re.escape(tail)))
        taken = [(m.start(), m.end()) for m in self.mention().finditer(text)] + \
            [(m.start(), m.end()) for m in re.finditer(r'"[^"]*"|\u201c[^\u201d]*\u201d', text)]
        return rx.sub(lambda m: m[0] if any(a <= m.start() < b for a, b in taken) else
                      possessive(self.vendor) if m[1] else self.vendor, text)

    # ---- mentions of the product
    def names(self, aliases=()):
        return sorted({n for n in (self.display, self.product, self.base, *aliases) if n}, key=len, reverse=True)

    def mention(self, aliases=()):
        """A mention of the product with the vendor in front of it, if there is one."""
        v = '|'.join(re.escape(n) for n in sorted({self.vendor, self.stem}, key=len, reverse=True) if n)
        return re.compile(r"(?<!\w)(?:(?:%s)(?:['\u2019]s?)?\s+)?(?:%s)(?!\w)" % (
            v, '|'.join(re.escape(n) for n in self.names(aliases))))

    def put(self, text, m):
        """The text with the full name in place of the mention m; a possessive vendor takes no article."""
        before = text[:m.start()]
        if self.form not in ('%s %s' % (x, self.display) for x in (self.short, self.vendor)):
            before = re.sub(r"(?i)(?<!\w)(?:the|an?|your|this)\s+$", '', before)
        return before + self.form + text[m.end():]

    def mentions(self, text, aliases=()):
        """Matches outside double quotation marks (a quoted title stays as its source writes it)."""
        quoted = [(m.start(), m.end()) for m in re.finditer(r'"[^"]*"|\u201c[^\u201d]*\u201d', text or '')]
        return [m for m in self.mention(aliases).finditer(text or '') if not any(a <= m.start() < b for a, b in quoted)]

    def headlines(self, text, nouns, aliases=()):
        """[headline with the full name in place of the bare product, "<vendor>: <headline>"]. "<product> older builds allow
        ..." reads as a sentence only with the limit in front: "Older builds of <full name> allow ..."."""
        found = self.mentions(text, aliases)
        if not found or not self.form:
            return []
        m = found[0]
        name, before, after = m[0], text[:m.start()], text[m.end():]
        scoped = re.match(r'^:?\s+(%s)\s+(%s)\b(.*)$' % (SCOPED, nouns), after, re.I | re.S)
        lead = re.match(r'^(%s)\s+$' % SCOPED, before, re.I)
        noun = re.match(r'^\s+(%s)\b(.*)$' % nouns, after, re.I | re.S)
        if scoped and not before.strip():
            before, after = '%s %s of ' % (scoped[1].capitalize(), scoped[2]), scoped[3]
        elif lead and noun:
            before, after = '%s %s of ' % (lead[1].capitalize(), noun[1]), noun[2]
        bare = before + name + after
        return [self.put(bare, _At(len(before), len(before + name))),
                '%s: %s' % (self.vendor, bare[:1].lower() + bare[1:] if before else bare)]


class _At:
    """A place in a rebuilt text (the two calls of a match object that put() needs)."""
    def __init__(self, a, b):
        self.start, self.end = lambda: a, lambda: b


# words a headline can lose before its vendor may (owner: brackets and qualifiers first, never the vendor)
QUALIFIERS = (r'\b(?:unauthenticated|authenticated|unauthorized|remote|local|arbitrary|malicious|full)\s+(?=\w)',
              r'\b(?:operating[- ]system|system)\s+(?=commands?\b)',
              r'\s+(?:with|through|via|by|due to|because of)\s+[^,;]+$')


def shorter(text):
    """The headline, then without its qualifiers one kind after another, longest first."""
    out = [text]
    for rx in QUALIFIERS:
        t = re.sub(r'\s+', ' ', re.sub(rx, '', out[-1], flags=re.I)).strip()
        t = re.sub(r'\b[Aa]n (?=[^aeiouAEIOU\W])', lambda m: 'A ' if m[0][0] == 'A' else 'a ', t)
        if t != out[-1]:
            out.append(t[:1].upper() + t[1:])
    return out
