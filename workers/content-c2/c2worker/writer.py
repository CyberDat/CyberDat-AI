"""The writer (owner 26.12): news for a junior in IT security, with the real terms. The same way for a vulnerability and for an
investigation; only the source differs.

  brief    before the first word the model answers what a good reporter asks: what is the point of it, who is at risk, what does
           the attacker need, how far did it go, where would a hurried colleague get it wrong, which terms does a junior not know,
           and what does the source advise. The advice is copied word for word and looked up in the source by code; a source that
           shows none is read again part by part. Who is affected by version, the update and the version table come from the typed
           facts of the job (pagefacts.py), not from a model
  drafts   it tells the whole page in one breath, after two finished pages that show how it is told (writer.txt), three times
  check    a yes/no question holds every sentence against the source, in a session that does not know who wrote it but knows
           where others go wrong; code looks for what a reader would notice first: a headline without its product, a thing said
           twice, a sentence of the source, a rare term without its explanation, a text too long for its place
           A sentence of "How it works" that only explains a technology, a protocol or a kind of flaw is not looked up in the source,
           which does not have it: another session without the source is asked whether it is technically right
  choose   every part of the page comes from the draft where the check found least
  careful  the writer hears what was found and what the source says instead, and tells those parts anew, in one breath again. A
           new part is taken only when the check finds less in it. Twice, and a third time for what is still grave
  complete who is at risk stays apart from what the attacker needs, "What this means" has the next step and who has to hurry and why, "What to do" is never empty,
           "What we don't know" holds only what a reader would ask, and one sentence below the table names the setting without which nothing happens
  explain  three paragraphs in front of the cards: how the technology works, what is wrong here, what follows. They are written last
  code     names, numbers, versions, dates and copied text are compared with the source (page_reference.check), and a rare term
           that is still unexplained gets its brackets
  settle   every sentence of the finished page is read once more. What is doubted, told stronger than the source has it, too long or
           copied is written anew and checked again; a general sentence that stays wrong goes. The third point of "In 30 seconds" of a
           flaw, what to do now, is written by code

Marks (owner 28.12): the owner sees only what a person has to decide: UNCONFIRMED, SOURCES_DIFFER, NO_BULLETIN, TABLE_GAP, TABLE_GUESSED.
All others are notes on our own work: they go into the journal and into the folded details of the draft.

Nothing here refuses an article for its style, its length or its words. What the owner should look at is a mark on the draft.
The prompts stand in writer.txt, the shape of the page in writer_page.py, the talk with the model in writer_model.py."""
import json
import re
import threading
import time
from pathlib import Path

from .article import PipelineFailed, utc_now
from .pagefacts import Facts, flat
from .versions import fixes_differ, releases
from .writer_model import CONTEXT, HOTTEST, Model, tokens_used
from .writer_page import (ADVICE, FIELDS, LABELS, PAGE, PARTS, SERVICE, TEXT, TOLD, alike, answer, clean, document, everywhere, fields_of,
                          nothing_new, plain_words, same, shape_of, some, take_out, tidy, word_for_word, words)

SCHEMA = 'cyberdat-content-document/8'
PROMPTS = 'c2-pages/2'       # the name the contract knows; which text it was says the commit in worker_version
DRAFTS, OPENINGS = 3, 5      # so often the page is told, and so many openings are found for it
TURNS = 3                    # so often who is at risk, and "What this means" on its own, are asked for until the answer is good
PART = 2500                  # tokens of a part when a source is read again for its advice
BRIEFING, ROOM = 1000, 3400  # tokens kept free behind the source: the briefing; a page, what was found in it, and the new parts
LEAST = 330                  # words; a shorter article is marked SHORT_ON_FACTS
MOST = 14                    # so many findings go back to the writer at once, the worst first
GAIN = 0.2                   # a part that costs less is left alone, and a new one has to be this much better than the old one
GLOSS = 10                   # words an explanation in brackets may have
CONDITION = 25               # words the line below the table may have
EXPLAINS = 120               # words the paragraphs in front of the cards should have together, up to their size in page-checks.json
AGAIN = 2                    # so often a sentence of the finished page is written anew until the check lets it pass
# What usually follows from a kind of flaw is only possible in this case
POSSIBLE = re.compile(r'(?i)\b(?:may|might|can|could|cannot|often|usually|sometimes|typically|depend(?:s|ing)?|if|would|tries|try|wants?)\b')
# "whether there were attacks", for a flaw that CISA lists because there were
LINE = r'(?i)\bv?\d+(?:\.\d+)*\.x\b'      # "1.x" names a line of releases, not a version
WERE_THERE = re.compile(r'''(?ix)\b(?:whether|if)\b[^.;?]*?(?: \b(?:attacks?|exploitation|abuse|breach(?:es)?|incidents?)\s(?:\w+\s)?(?:occurred|happened|took\splace|succeeded|existed|
    (?:were|was|have\sbeen|has\sbeen)\s(?:\w+\s)?(?:successful|seen|observed|reported|confirmed|made|carried\sout))\b
    | \bthere\s(?:were|was|have\sbeen|has\sbeen)\s(?:\w+\s){0,2}(?:attacks?|exploitation|abuse|victims)\b
    | \b(?:was|were|is|has\sbeen|have\sbeen)\s(?:\w+ly\s|ever\s)?(?:exploited|attacked|abused)\b(?!\s(?:by|in|for|against|with|to)\b) )''')
# "The advisory does not mention a workaround": only for somebody who has read the advisory
IT_IS_SILENT = re.compile(r"(?i)\b(?:advisory|bulletin)\b[^.;]*?\b(?:do(?:es)? not|doesn't|did not|provides? no|names? no|mentions? no|gives? no)\b")
NO_CONDITION = re.compile(r'(?i)(?:every|all|any|no) (?:\w+ )?(?:configurations?|deployments?|installations?|settings?|versions?)\b')      # that is none
# Added to the doubt of a sentence; above 0 it is told anew. On 468 sentences judged by blind readers this finds 21 of 28 serious
# mistakes and 110 of 160 small ones, and asks about one right sentence in three. Above UNSURE the owner is asked too.
LIMIT, UNSURE = 5.0, 2.5
GRAVE = 1.0                  # a doubt that is worth a third round
# How sure the model is, as the logarithm of the odds: it says 20 to a sentence that only repeats and to a passage that is advice, -10
# and less to all others. An order in the wrong place gets 5 to 20, everything else 1 and less.
SURE, LIKELY = 12, 3
ADVISES = 15                 # advice gets 20, the news of a release -15 and less, an advertisement or a tool that helps something between
# Those at risk and what the attacker needs are two things and easily mixed up, in these places above all. A sentence that takes the
# one for the other has this doubt, and one that draws the circle of those at risk too small as well.
CLAIMS = ('headline', 'subheadline', 'in_short', 'what_happened', 'what_this_means')      # here the strength of a claim counts; cards and explanation tell how an attack runs
NAMES_VICTIMS = ('subheadline', 'in_short', 'what_this_means')
AT_RISK = re.compile(r'(?i)\b(?:risk|affect\w*|urgent|hurry|threat\w*|exposed|concerns?|vulnerable|target\w*|hit)\b')
WRONG_VICTIMS = 4.0
STILL = 5                    # a system without the condition can be attacked all the same: 15 right lines got up to 4.2, 9 wrong ones from 6.6 on
PROTECTION = 2.6             # just above UNSURE: worth another try, and less than a mistake
URGENT = re.compile(r'(?i)\b(?:urgent|hurry|priority|(?:must|needs? to|ha(?:s|ve) to) act|act first|move first|at risk)\b')      # a sentence that says who has to be quick
# "contains a generation of predictable numbers or identifiers vulnerability", "this is an incorrect authorization": the title of a CWE as a noun
LABEL_OF_CWE = re.compile(r"""(?ix)\b(?:contains?|has|have|is|are|was|were|uses?|using|abuses?|abusing|exploits?|triggers?|causes?|through|via|to|of|and)\s(?:an?|the)\s
    (?:(?:improper|incorrect|insufficient|inadequate|missing|incomplete|unrestricted|uncontrolled)\s\w+[^.;:,()]{0,60}?(?:\([^)]*\)\s)?(?:vulnerabilit(?:y|ies)|flaw|weakness)
      | (?:improper|incorrect|insufficient|inadequate|unrestricted|uncontrolled)\s\w+(?:\sof\s\w+)?
      | incomplete\s(?:comparison|cleanup|filtering|list|denylist)\b
      | (?:generation|deserialization|exposure|neutralization|restriction|inclusion|limitation|verification|use)\sof\s[^.;:,()]{3,60}?(?:\([^)]*\)\s)?(?:vulnerabilit(?:y|ies)|flaw|weakness))
    | \b(?:contains?|has|have|uses?|using|abuses?|abusing|exploits?|through|via|to)\san?\s(?:generation|deserialization|exposure|neutralization|restriction|inclusion|limitation|verification)\sof\b
    | \b(?:improper|incorrect|insufficient|inadequate|unrestricted|uncontrolled|incomplete)\s(?:\w+\s)?(?:authorization|authentication|validation|verification|restriction|limitation|neutralization|synchronization|handling|control|comparison|cleanup|privilege\smanagement)\b
    | \b(?:through|via|by|from|abuses?|exploits?|uses?)\s(?:improper|incorrect|insufficient|inadequate|unrestricted|uncontrolled)\s\w+""")
# what "should" protect the system: there the general sentences went wrong, or said the opposite of the flaw
PROTECTS = re.compile(r'(?i)\b(?:must|should|ha(?:s|ve) to|needs? to|to (?:stay|be|remain) (?:secure|safe)|(?:security|safety|integrity) (?:depends|relies|rests)|prevent(?:s|ing)?|(?:protects?|guards?) (?:against|from))\b')
OF_THE_CASE = re.compile(r'(?i)\b(?:attack\w*|victim\w*|hackers?|campaign|flaw\w*|vulnerab\w*|exploit\w*|malware|here|this (?:product|version|case|group))\b')
NO_LABEL = '“%s” is the title of a CWE. Say with a verb what the program does wrong.'
ELSEWHERE = re.compile(r'(?i)(?:follow|see|refer to|read|review|consult)\b.*\b(?:instructions?|guidance|guidelines|advisory|bulletin|documentation|block)\b|(?:use|apply)\b.*\binstructions\b')      # advice that only names another text
NOBODY = re.compile(r'(?i)(?:this|it|that) is (?:\w+ )?urgent,? (?:because|since|as)\b')      # urgent, but for whom?
REASON = re.compile(r'(?i)\b(?:because|since|as (?:the|no|any|it|they|every)|so that|even)\b')
INVENTED = ('number', 'version', 'date', 'name')         # kinds of page_reference.check that cannot be right
# What every student of IT security knows: the model is asked to leave it out of the terms to explain, and does not always.
BASICS = frozenset('''
    access control, administrator privileges, API, arbitrary code execution, authentication, authentication bypass, backdoor, botnet,
    brute force, C2, C2 server, CMS, code execution, command and control, command execution, command injection, content management system,
    credential theft, credentials, cross site scripting, data breach, DDoS, defense in depth, denial of service, encryption, exploit,
    exploitation, firewall, indicator of compromise, information disclosure, infostealer, initial access, input validation, keylogger,
    lateral movement, loader, log file, malware, MFA, multi factor authentication, parsing, patch, payload, permissions, persistence,
    phishing, phishing kit, plugin, privilege escalation, privileges, proxy, ransomware, RAT, RCE, reconnaissance, remote access trojan,
    remote code execution, root, root access, root privileges, social engineering, spearphishing, spyware, SQL injection, trojan,
    unauthenticated attacker, user interaction, virus, VPN, vulnerability, web server, worm, XSS'''.lower().replace('\n', ' ').split(', '))
PASSAGES = shape_of(advice=some(TEXT, 0, 6))
TRAPS = shape_of(places=some(shape_of(right=TEXT, wrong=TEXT), 3, 9))
TERMS = shape_of(terms=some(shape_of(term=TEXT, means=TEXT), 0, 3))
BEST = shape_of(best={'type': 'integer'})
FIX = shape_of(passage=TEXT)
CARDS = shape_of(steps=FIELDS['steps'])
HEADLINE = 12                # words
PEOPLE = re.compile(r'(?i)(?:the |an? |some |remote |unauthenticated |malicious |unknown )*(?:hackers?|attackers?|criminals?|cybercriminals?|threat actors?)\b')
BY_ATTACKERS = re.compile(r'(?:The )?Attackers? (?=\w)|They (?=\w)')
AN_ACT = re.compile(r'(?i)(?:may|can|could|maintain|keep|empty|reach|pivot|spread|encrypt|delete|wipe|launch|turn|inject|invoke|trigger|leak|impersonate|redirect|bypass|expose|gain|get|obtain|achieve|steal|take|run|execute|read|write|access|control|escalate|compromise|abuse|use|crash|collect|exfiltrate|deploy|move|perform|cause|force|create|upload|install|modify|extract|send|hijack)\b(?! (?:of|to|over|on|access|rights?|permissions?)\b)')
EXPLANATION = shape_of(normal=TOLD, mistake=TOLD, result=TOLD)
MATTERS = {'versions': 'extra_rows', 'needs': 'subheadline', 'attacks': 'what_happened/0', 'effect': 'impact'}      # what texts may contradict each other in, and where the page tells it
DIFFER = shape_of(pairs=some(shape_of(matter={'type': 'string', 'enum': list(MATTERS)}, one=TEXT, other=TEXT), 0, 3))
ROWS = shape_of(rows=some(shape_of(component=TEXT, vulnerable=TEXT, fixed=TEXT), 0, 40))
SHEET = 6000                 # tokens of the texts the table is read from; of longer ones the lines with a version count
LINES = shape_of(lines={'type': 'array', 'maxItems': 60, 'items': {'type': 'integer'}})


def prompts():
    return prompts_of(Path(__file__).with_name('writer.txt'))


def prompts_of(path):
    """{name: (tokens of the answer, text)} of writer.txt or another file like it."""
    text = path.read_text(encoding='utf-8').replace('\r\n', '\n')
    parts = re.split(r'(?m)^=== (\w+) (\d+)\n', text)
    return {name: (int(limit), body.strip()) for name, limit, body in zip(parts[1::3], parts[2::3], parts[3::3])}


def fill(text, **parts):
    """The text with {name} replaced, all at once: what is put in is not searched again."""
    return re.sub(r'\{(%s)\}' % '|'.join(parts), lambda m: parts[m[1]], text) if parts else text


def in_parts(source, size):
    """The source in parts of whole lines, each of so many tokens."""
    out, room = [[]], size
    for line in source.split('\n'):
        need = tokens(line) + 1
        if out[-1] and need > room:
            out.append([])
            room = size
        out[-1].append(line)
        room -= need
    return ['\n'.join(lines) for lines in out]


def tokens(text):
    """How many tokens of the model a text needs, a little too many rather than too few (measured on 16 prompts: 0.97 to 1.14)."""
    return sum(1 + (len(w) - 1) // 7 for w in re.findall(r'[A-Za-z]+', text)) + len(re.findall(r'[^A-Za-z\s]|\n', text))


def basic(term):
    """A term of BASICS, also in the plural and with a word before it that only narrows it: "email parsing"."""
    words_of = re.sub(r's\b', '', flat(term)).split()
    known = {re.sub(r's\b', '', flat(x)) for x in BASICS}
    return any(' '.join(words_of[i:]) in known for i in range(min(2, len(words_of))))


def uses(term, text):
    """The places where the text uses the term as a word of its own, not as a part of a longer name, a path or a command."""
    return re.finditer(r'(?i)(?<![\w\\/=@$#_-])(?<!\w[.:])%s(?:e?s)?(?![\w\\/=@_-])(?![.:]\w)' % re.escape(term), text)


class Pipeline:
    """What a job needs besides its text: the model, the store for its answers, the clock."""

    def __init__(self, ollama, store, contract, worker_version, ollama_version, clock=time.time, monotonic=time.monotonic):
        self.ollama, self.store, self.c = ollama, store, contract
        self.worker_version, self.ollama_version, self.clock, self.monotonic = worker_version, ollama_version, clock, monotonic
        self.problems, self.rejected, self.events = [], None, []

    def run(self, job, deadline_mono, set_phase=lambda phase: None, cancel=None):
        return Writer(self, job, deadline_mono, set_phase, cancel or threading.Event()).run()


class Page:
    """One telling of the story: its texts and what the check found in each part.

    A finding: place, doubt (above 0: to be told anew) and either the sentence, with the one before it and, once asked for, what
    the source says about it, or tell, a remark of the code for the writer."""

    def __init__(self, doc):
        self.doc, self.found = doc, {}

    def cost(self, part):
        """How much was found in a part; one grave doubt weighs more than several light ones."""
        return sum(max(0, f['doubt']) ** 2 for f in self.found[part])

    def take(self, other, part):
        """This part from another telling."""
        for place in PARTS[part]:
            self.doc[place] = other.doc[place]
        self.found[part] = other.found[part]


class Writer:
    def __init__(self, pipe, job, deadline, set_phase, cancel):
        self.pipe, self.job, self.set_phase = pipe, job, set_phase
        self.ref = pipe.c.pref                           # page_reference.py: the contract of the page and its checks
        self.input = job['input']
        self.snap = self.input['evidence_snapshot']
        self.started = utc_now(pipe.clock)
        self.model = Model(pipe.ollama, pipe.store, pipe.monotonic, job, deadline, cancel)
        self.prompts = prompts()
        self.marks, self.traps, self.tables, self.condition = [], [], [], ''
        self.mended = []                                 # what was written anew in the finished page
        self.rounds = []                                 # what the writer was asked to tell anew, and whether it got better
        self.beginnings = pipe.store.beginnings()        # how the last stories opened (repeats.py)
        self.lead, self.headlines = '', []               # what the headline begins with, and those that were found
        subject = self.snap['topic'].get('subject_key') or self.snap['scope']['target'].get('cve')
        self.key = [subject or str(self.input['job_id'])]

    def run(self):
        whole = self.ref.source_text(self.snap)
        if not re.search(r'\w', whole):
            raise PipelineFailed('WORKER_INPUT_UNREADABLE', 'claim', False, self.model.diagnostics())
        self.whole, self.src = whole, self.ref.Source(whole)
        self.facts = Facts(self.input, self.pipe.c.gref)
        self.set_phase('draft')
        if self.facts.known:
            self.facts.read_table(self.table)
            if self.facts.doubts_on_table:
                self.mark('TABLE_GAP', 'extra_rows', '', 'no fixed version in the table for ' + '; '.join(self.facts.doubts_on_table))
            if self.facts.unsaid:
                names = ', '.join(dict.fromkeys(r['component'] for r in self.facts.unsaid))
                self.mark('TABLE_GUESSED', 'extra_rows', '', 'the source names only the fixed version for %s: “before” is ours, and older branches may be affected as well' % names)
            if not self.facts.read_bulletin() and not self.facts.texts('withdrawn') and any(not r['fixed'] for r in self.facts.shown_table()):
                self.mark('NO_BULLETIN', 'extra_rows', '', 'the job holds only the CVE record, no bulletin of %s: a fixed version may be named there' % self.facts.vendor)
        told = '\n'.join(self.facts.told())
        self.source = self.fit(whole, CONTEXT - ROOM - BRIEFING - tokens(self.prompts['page'][1] + told))
        self.head = fill(self.prompts['source'][1], source=self.source) + '\n\n'
        self.brief()
        drafts = self.drafts()
        self.set_phase('verify')
        page = self.careful(self.choose(drafts))
        self.complete(page)
        doc = self.compare(page)
        self.mark_sizes(doc)
        self.first_item = clean(self.made_by_code(doc))
        self.model.save()
        self.beginnings.add(self.first_sentence(doc)[:200], self.key, self.lead)
        return self.result(doc), self.provenance(), self.diagnostics(page)

    # ------------------------------------------------------------ the source
    def fit(self, source, room):
        """The source as the model can hold it. One that is too long is read in pieces, and the model names the lines the story
        needs; the lines stay as the source has them."""
        if tokens(source) <= room:
            return source
        lines, pieces, size = source.split('\n'), [[]], 0
        for i, line in enumerate(lines):
            size += tokens(line) + 1
            if size > 3500:
                pieces.append([])
                size = tokens(line) + 1
            pieces[-1].append(i)
        share, kept = room // len(pieces), set()
        limit, text = self.prompts['lines']
        for piece in pieces:
            numbered = '\n'.join('[%d] %s' % (i, lines[i][:3000]) for i in piece if lines[i].strip())
            named = self.model.json('draft', fill(text, lines=numbered), limit, LINES)
            wanted = [i for i in named['lines'] if i in piece] if named else piece
            headings = [i for i in piece if lines[i].startswith(('=== ', '## '))]
            size = 0
            for i in headings + wanted:
                if i not in kept and size + tokens(lines[i]) <= share:
                    kept.add(i)
                    size += tokens(lines[i]) + 1
        self.mark('LONG_SOURCE', why='read in %d pieces, %d of %d lines went to the writer' % (len(pieces), len(kept), len(lines)))
        return '\n'.join(lines[i] for i in sorted(kept))

    def table(self, table, ids):
        """The rows of "Who is affected" as the model reads them in the texts of the vendor, again with what was wrong until they
        pass. versions.py holds them against the texts; what does not pass there never gets on the page."""
        texts = self.ref.source_text({'sources': [s for i in ids for s in self.snap['sources'] if s['id'] == i]})
        if tokens(texts) > SHEET:
            texts = '\n'.join(x[:1500] for x in texts.split('\n') if x.startswith('===') or releases(x))[:SHEET * 3]
        limit, text = self.prompts['table']
        wrong = ''
        for turn in range(TURNS):
            question = fill(text, cve=self.facts.lead, product=self.facts.name, texts=texts, wrong=wrong)
            told = self.model.json('draft', question, limit, ROWS, 0.3 * turn, turn)
            why = table.take(told['rows'] if told else [])
            self.tables.append({'rows': told and told['rows'], 'why': why})
            if not why:
                return
            wrong = '\n' + fill(self.prompts['table_wrong'][1], why=why)

    # ------------------------------------------------------------ before the first word
    def brief(self):
        """What the writer hears besides the source: the facts the code knows, and the answers to the questions of a reporter.
        What the check takes for wrong is left out: a mistake here would stand in every draft. A light doubt is no reason, the
        writer needs these lines more than anything else."""
        self.reach, self.at_risk, self.needs = self.sure(self.told('reach')), self.victims(), self.sure(self.told('needs'))
        self.gets = self.sure(self.told('gets'))
        self.led_to = ''
        self.needs, self.gets = ('' if x.upper().startswith('NOTHING') else x for x in (self.needs, self.gets))
        if not self.gets:                                # nothing is made up here: the owner sees such a source
            self.mark('SHORT_ON_FACTS', 'steps', '', 'the source does not say clearly what the attackers get: compare the last card')
        limit, text = self.prompts['traps']
        traps = self.model.json('draft', self.head + text, limit, TRAPS) or {'places': []}
        self.traps = [x for x in (clean(place['right']) for place in traps['places']) if x and self.sure(x)]
        self.hook = self.opening()
        self.terms = self.rare_terms()
        self.advice = self.advised()
        self.sources_differ()
        known = self.facts.told()
        if self.at_risk:
            known.append('Who is at risk: ' + self.at_risk)
        if self.needs:
            known.append('What the attacker needs: ' + self.needs)
        known.append('What the attackers get, for the last card: ' + (self.gets or 'SOURCE does not say it clearly, so the last card says only what SOURCE has.'))
        if self.reach:
            known.append('This is how far it went, and no further: ' + self.reach)
        known += ['Careful: ' + x for x in self.traps]
        known += ['Explain in brackets where the story first uses it, once: %s (%s)' % x for x in self.terms]
        self.notes = self.ref.Source('\n'.join(known))   # the writer takes no sentence from here either
        known.append(self.prompts['versions_shown' if self.facts.shows_versions() else 'versions_missing'][1])
        if self.hook:
            known.insert(0, 'Your story begins with this: ' + self.hook)
        self.known = '\n'.join('- ' + x for x in known)

    def sources_differ(self):
        """Two publishers contradict each other about the flaw: which of them is right the owner decides. The model copies the two
        passages, code finds them in two different texts, and another question asks whether both can be true."""
        def bare(text):                                  # a row of a table comes back without its lines
            return re.sub(r'\W+', ' ', flat(text)).strip()
        whole = [self.ref.source_text({'sources': [s]}) for s in self.snap['sources']] if self.facts.known else []
        texts = [bare(x) for x in whole]
        if len(texts) < 2:
            return
        fixes = fixes_differ(whole)                      # which release closes the hole: code compares that itself
        if fixes:
            self.mark('SOURCES_DIFFER', MATTERS['versions'], '', 'versions: “%s” and “%s”' % tuple(clean(x)[:180] for x in fixes))
        limit, text = self.prompts['differ']
        for pair in (self.model.json('verify', self.head + text, limit, DIFFER) or {'pairs': []})['pairs']:
            one, other = clean(pair['one']), clean(pair['other'])
            at = [{i for i, x in enumerate(texts) if len(p.split()) > 2 and bare(p) in x} for p in (one, other)]
            if not all(at) or at[0] & at[1] or pair['matter'] not in MATTERS or fixes and pair['matter'] == 'versions':
                continue
            if self.model.yes('verify', fill(self.prompts['is_different'][1], one=one, other=other)) > SURE:
                self.mark('SOURCES_DIFFER', MATTERS[pair['matter']], '', '%s: “%s” and “%s”' % (pair['matter'], one, other))
                return

    def opening(self):
        """The first sentence of the story: of several, the one that makes a reader go on, among those the check holds for true."""
        doubts = {x: self.worst_doubt(x) for x in (self.told('hook', HOTTEST, turn) for turn in range(OPENINGS)) if x}
        if not doubts:
            return ''
        good = [x for x in doubts if doubts[x] <= 0]
        if len(good) < 2:
            return self.sure(min(doubts, key=doubts.get))
        limit, text = self.prompts['opening']
        listed = '\n'.join('%d. %s' % (i + 1, x) for i, x in enumerate(good))
        picked = self.model.json('draft', self.head + fill(text, openings=listed), limit, BEST)
        return good[picked['best'] - 1] if picked and 1 <= picked['best'] <= len(good) else min(good, key=doubts.get)

    def victims(self):
        """Who is at risk. Its first sentence decides: when the check doubts it, or when it names a setting that decides nothing, the
        question is asked again and the least doubted answer counts. Who is safe, the second sentence, is told only when it is sure.
        Of a product code can always say it."""
        answers, setting = [], ''
        for turn in range(TURNS):
            told = self.ref.sentences(self.told('at_risk', 0.3 * turn, turn, setting=setting))
            if not told:
                continue
            narrow = self.is_narrow(told[0])
            setting = ' ' + self.prompts['no_setting'][1] if narrow else setting
            answers.append((max(self.doubt('what_happened', '', told[0]), WRONG_VICTIMS if narrow else 0), told))
            if answers[-1][0] <= UNSURE:
                break
        doubt, told = min(answers, default=(WRONG_VICTIMS, []))
        if doubt < WRONG_VICTIMS:
            return ' '.join([told[0], self.sure(' '.join(told[1:]))]).strip()
        return 'At risk are organizations that run an affected version of %s.' % self.facts.name if self.facts.known else ''

    def rare_terms(self):
        """[(term, what it means)]: the terms of the source a junior does not know. The explanation is not in the source, so it has
        to be short, name nobody, and be right in the eyes of the check."""
        limit, text = self.prompts['terms']
        named = self.model.json('draft', self.head + text, limit, TERMS) or {'terms': []}
        whole, out = flat(self.source), []
        for term, means in ((clean(x['term']), clean(x['means']).rstrip('.')) for x in named['terms']):
            fits = 1 < len(means.split()) <= GLOSS and not re.search(r'[()]', term + means) and flat(term) not in flat(means)
            if not fits or not flat(term) or re.search(r'\d', term) or basic(term) or flat(term) not in whole or any(flat(term) == flat(x) for x, _means in out):
                continue
            if any(x['kind'] in INVENTED for x in self.ref.check({'what_happened': [means]}, self.src)):
                continue
            if self.model.yes('verify', self.head + fill(self.prompts['explains'][1], term=term, means=means)) > 0 and self.needs_brackets('The story is about %s' % term, means):
                out.append((term, means))
        return out

    def told(self, name, heat=0.0, turn=0, **parts):
        limit, text = self.prompts[name]
        question = self.head + fill(text, traps=self.closely(), **parts)
        return plain_words(clean(self.model.text('draft', question, limit, heat, turn)).strip('“”"'))

    def closely(self):
        """The places where others get the story wrong, as they stand in front of a question."""
        return self.prompts['look'][1] + '\n' + '\n'.join('- ' + x for x in self.traps) if self.traps else ''

    def sure(self, text):
        """The text without the sentences the check takes for wrong."""
        return ' '.join(s for s in self.ref.sentences(text) if self.doubt('what_happened', '', s) <= UNSURE)

    def worst_doubt(self, text):
        return max((self.doubt('what_happened', '', s) for s in self.ref.sentences(text)), default=UNSURE)

    def advised(self):
        """What the source advises, word for word: "What to do" may hold nothing else besides the update of the code. The model
        copies the passages, code looks them up in the source, and a question keeps out what tells nobody to do anything. A source
        that shows none is read again part by part, the end first: advice often stands there. That it gives none the page may
        say only when every look was sure of it."""
        out, some = self.look_for_advice(self.head), -LIKELY
        if not out:
            parts = in_parts(self.whole, PART)
            again = [fill(self.prompts['source'][1], source=part) + '\n\n' for part in reversed(parts)]
            for head in [self.head, *(again if len(parts) > 1 else ())]:
                out += [x for x in self.look_for_advice(head, turn=head == self.head) if x not in out]
                some = max(some, self.model.yes('verify', head + self.prompts['any_advice'][1]))
        self.none_given = not out and some <= -LIKELY
        if not out and some > (SURE if self.facts.update() else -LIKELY):
            self.mark('NO_ANSWER', 'what_to_do', '', 'the source may give advice the writer did not find')
        return out[:6]

    def look_for_advice(self, head, turn=0):
        limit, text = self.prompts['advice']
        update = self.prompts['update_known'][1] if self.facts.update() else ''
        named = self.model.json('draft', head + fill(text, update=update), limit, PASSAGES, 0.3 * turn, int(turn)) or {'advice': []}
        out = []
        for passage in dict.fromkeys(clean(x) for x in named['advice']):
            is_advice = fill(self.prompts['is_advice'][1], passage=passage)
            if self.facts.known and self.facts.is_sheet(passage):      # a list of releases: the table has it
                continue
            if len(passage.split()) > 2 and flat(passage) in flat(self.whole) and self.model.yes('verify', head + is_advice) > ADVISES:
                out.append(passage)
        return out

    # ------------------------------------------------------------ the drafts
    def question(self):
        """What the writer is asked for: everything a page needs, the source and what is known at the end."""
        advice = '\n'.join('%d. %s' % (i + 1, x) for i, x in enumerate(self.advice)) or '(none)'
        return fill(self.prompts['page'][1], source=self.source, facts=self.known, advice=advice, cards=self.prompts['cards'][1])

    def page(self, told, before=None):
        """An answer of the writer as a page. An item of "What to do" without a line of advice behind it is not taken."""
        doc = document(told, before)
        kept = [(n, text) for n, text in zip(doc[ADVICE], doc['what_to_do']) if 1 <= n <= len(self.advice)]
        if self.facts.known:                             # the third point says what to do now, and code writes it (do_now)
            doc['in_short'] = doc['in_short'][:2]
        doc[ADVICE], doc['what_to_do'] = [n for n, _text in kept], [text for _n, text in kept]
        return Page(doc)

    def drafts(self):
        """The page told a few times, each time anew."""
        out = []
        for n in range(DRAFTS):
            told = self.model.json('draft', self.question(), self.prompts['page'][0], PAGE, HOTTEST, n)
            if told is None:
                break
            out.append(self.page(told))
        if not out:
            raise PipelineFailed('INVALID_MODEL_JSON', 'draft', True, self.model.diagnostics())
        return out

    # ------------------------------------------------------------ the check
    def check(self, page, parts=PARTS):
        for part in parts:
            page.found[part] = [*self.doubts(page.doc, part), *self.remarks(page.doc, part)]

    def doubts(self, doc, part):
        """Every sentence of a part with its doubt."""
        if part == 'what_this_means':                    # a next step is judged by what the attacker has by then
            self.led_to = (self.ref.sentences(doc['explanation'][-1]) if doc['explanation'] else [''])[0] or self.gets
        if part == 'how_it_works':                       # questions with and without the source in turns would have it read anew each time
            told = [(place, b, s) for place, text in self.texts(doc, part) for b, s in zip(['', *self.ref.sentences(text)], self.ref.sentences(text))]
            for _place, before, sentence in [x for x in told if self.is_general(*x)]:
                self.technically_wrong(before, sentence)
        for place, text in self.texts(doc, part):
            before = ''
            if part == 'what_to_do' and same(text, self.line_of_advice(doc, place)):
                continue                                 # told as it stands in the source: nothing to ask
            for sentence in self.ref.sentences(text):
                if len(sentence.split()) >= 4 or place == 'impact' or place.endswith('title'):
                    finding = self.finding(place, before, sentence)
                    wrong = self.wrong_victims(place, sentence)
                    if wrong:
                        tell = '“%s” %s Who is at risk: %s What the attacker needs: %s' % (sentence, wrong, self.at_risk, self.needs)
                        finding.update(wrong_victims=True, doubt=max(WRONG_VICTIMS, finding['doubt']), tell=tell)
                    yield finding
                before = sentence

    def finding(self, place, before, sentence):
        out = {'place': place, 'before': before, 'sentence': sentence, 'doubt': self.doubt(place, before, sentence)}
        if self.denies_the_flaw(place, before, sentence):
            out['tell'] = '“%s” contradicts the flaw: after this sentence it could not happen. Tell it so that the flaw stays possible, or leave it out.' % sentence
        if self.is_general(place, before, sentence) or self.is_next_step(place, sentence):
            out['general'] = True
            if self.facts.known and not POSSIBLE.search(sentence) and re.search(r'(?i)\battackers?\b', sentence) and out['doubt'] <= UNSURE:
                out.update(doubt=GRAVE, too_sure=True, tell='“%s” is what such a flaw usually leads to, SOURCE does not say it of this case: say “may” or “can”.' % sentence)
        return out

    def is_general(self, place, before, sentence):
        """Whether a sentence of "How it works" only explains a technology or a kind of flaw. One that names the product, its maker
        or the group speaks of this case, and so does every sentence the model is not sure about."""
        if not place.startswith('explanation'):
            return False
        about = self.facts.name if self.facts.known else 'the target'
        named = {w for w in re.findall(r'\b[A-Z][\w.-]{2,}', '%s %s' % (self.facts.name, self.facts.vendor))} if self.facts.known else {self.facts.who()}
        if any(re.search(r'\b%s\b' % re.escape(w), sentence) for w in named if w.lower() not in self.ref.R['technology']) or re.search(r'\bCVE-', sentence):
            return False
        if place == 'explanation/0' and not OF_THE_CASE.search(sentence):      # how it works when all is well: asked, some of it was taken for the case
            return True
        question = self.head + fill(self.prompts['is_case'][1], product=about, before=before or '(nothing)', sentence=sentence)
        return self.model.yes('verify', question) < 0

    def denies_the_flaw(self, place, before, sentence):
        """Whether the paragraph on how it works when all is well rules out the flaw itself, like "the server frees the memory only when
        everybody has left it", or says that the part the attacker manipulates does not count. Asked with the source, because without it
        such a sentence looks right: the two questions told 11 of 11 from 34 that may stand."""
        if place != 'explanation/0' or not self.facts.known or not self.is_general(place, before, sentence):
            return False
        return any(self.model.yes('verify', self.head + fill(self.prompts[name][1], before=before or '(nothing)', sentence=sentence)) > 0 for name in ('denies_flaw', 'no_part_in_it'))

    def is_next_step(self, place, sentence):
        """What an attacker could do next, told as possible. The source often leaves it out, so it is judged like a general sentence,
        whether such a right or such data opens this, and the vendor must have nothing against it."""
        return place == 'what_this_means' and not URGENT.search(sentence) and bool(re.search(r'(?i)\b(?:can|could|may|might)\b', sentence))

    def technically_wrong(self, before, sentence):
        """How likely a general sentence is technically wrong, on the scale of doubt(). Two questions in a session without the source:
        on 60 sentences they told 29 of 30 wrong ones from 28 of 30 right ones. Of 106 right ones on finished pages none got more
        than 0.8, of 12 mistakes put into them none less than 2.2: from GRAVE on it is a mistake and no light doubt."""
        right, wrong = (self.model.yes('verify', fill(self.prompts[name][1], before=before or '(nothing)', sentence=sentence)) for name in ('is_right', 'is_mistake'))
        doubt = round(max(-1, min(11, (wrong - right) / 4)), 2)
        return max(doubt, WRONG_VICTIMS) if doubt > GRAVE else doubt

    def wrong_victims(self, place, sentence):
        """What is wrong with a sentence that says who is at risk, or ''."""
        part = place.split('/')[0]
        if part not in NAMES_VICTIMS or part != 'subheadline' and not AT_RISK.search(sentence):
            return ''
        known = {'at_risk': self.at_risk or '(not certain)', 'needs': self.needs or '(not certain)'}
        if self.model.yes('verify', self.head + fill(self.prompts['mixed'][1], sentence=sentence, **known)) > 0:
            return 'takes the attacker for the victim.'
        return 'draws the circle of those at risk too small: SOURCE does not say that this setting or state decides it.' if self.is_narrow(sentence) else ''

    def is_narrow(self, sentence):
        """Whether it names a setting as the thing that decides who is at risk, though the source only advises it or saw it once."""
        return bool(URGENT.search(sentence)) and self.model.yes('verify', self.head + fill(self.prompts['narrow'][1], sentence=sentence)) > 0

    def line_of_advice(self, doc, place):
        return self.advice[doc[ADVICE][int(place.split('/')[1])] - 1]

    def texts(self, doc, part):
        return [(place, text) for place, text in self.ref.fields(doc) if place.split('/')[0] in PARTS[part]]

    def doubt(self, place, before, sentence):
        """How likely the sentence is wrong; above 0 it is told anew."""
        alone = {place: sentence} if place in ('headline', 'impact') else {'explanation' if place.startswith('explanation') else 'what_happened': [sentence]}
        if any(x['kind'] in INVENTED for x in self.ref.check(alone, self.src)):      # a number, a date, a name the source does not have
            return 9.0
        if place.endswith('title'):                      # the title of a card is too short for the question below: "Attackers use the flaw" is no mistake
            whole = 'Attackers ' + sentence[0].lower() + sentence[1:] if AN_ACT.match(sentence) else sentence      # "Install ransomware" alone claims nothing that could be wrong
            fix, holds = self.borne_out(whole)
            return WRONG_VICTIMS if fix > 0 or holds < 0 else 0
        if self.facts.shows_versions() and any(tells(re.sub(LINE, 'x', sentence)) for tells in (re.compile(self.ref.VERSION).search, self.facts.tells_versions)):      # who is affected by version the table of the page says, made by code
            return 3.0
        if self.is_general(place, before, sentence):
            return WRONG_VICTIMS if self.denies_the_flaw(place, before, sentence) else self.technically_wrong(before, sentence)
        if self.is_next_step(place, sentence):
            return WRONG_VICTIMS if self.borne_out(sentence)[0] > SURE else self.technically_wrong(before or self.led_to, sentence)
        # what is not known the source cannot say: wrong is only what it does answer
        name = 'open' if place == 'unknowns' else 'mislead'
        question = fill(self.prompts[name][1], about=self.about(before), sentence=sentence)
        odds = max(-6, min(6, self.model.yes('verify', self.head + question) / 3))
        doubt = round(odds if name == 'open' else odds + LIMIT, 2)
        return self.second_look(sentence, doubt) if name == 'mislead' and doubt > 0 else doubt

    def second_look(self, sentence, doubt):
        """The first question doubts many a right sentence, because it is short or tells no condition. Two more, on 15 right sentences
        it had doubted and 22 wrong ones, told all of them apart: a right one keeps a light doubt, a wrong one a grave one."""
        fix, holds = self.borne_out(sentence)
        if fix < -LIKELY and holds > LIKELY:
            return min(doubt, UNSURE)
        return max(doubt, WRONG_VICTIMS) if fix > 0 or holds < 0 else doubt

    def borne_out(self, sentence):
        return [self.model.yes('verify', self.head + fill(self.prompts[name][1], sentence=sentence)) for name in ('to_correct', 'borne_out')]

    def about(self, before):
        """What stands in front of a sentence in question: where others get the story wrong, and the sentence before it."""
        return fill(self.prompts['about'][1], traps=self.closely(), before=before or '(nothing)')

    def remarks(self, doc, part):
        """What code sees in a part and a reader would notice at once."""
        texts = self.texts(doc, part)
        if not texts and part == 'how_it_works':
            return []                                    # it is written last (tell_how_it_works)
        if not texts:
            return [{'place': PARTS[part][0], 'doubt': 0.5}] if part != 'what_we_dont_know' else []      # better no question than one nobody asks

        def remark(doubt, tell, place=texts[0][0]):
            return {'place': place, 'doubt': doubt, 'tell': tell}
        out = []
        if part == 'headline' and self.facts.known and not self.names_the_product(doc['headline']):
            out.append(remark(1.0, 'The headline names neither the product nor its maker.'))
        if part == 'what_happened':
            first = self.first_sentence(doc)
            if self.is_bulletin(first):
                out.append(remark(1.0, 'The story opens with a date or an agency, like a bulletin. Open it with what makes one look up.'))
            if any(alike(first, x, 3, 0.5) for x in self.beginnings.last(self.key)):
                out.append(remark(1.0, 'Your last stories opened the same way. Open this one in another way.'))
        for place, text in texts:
            for before, gloss in self.brackets(text):
                if len(gloss.split()) > GLOSS:
                    out.append(remark(0.5, '“(%s)” has %d words, an explanation in brackets has up to %d.' % (gloss, len(gloss.split()), GLOSS), place))
                elif not self.explains(before, gloss):
                    out.append(remark(1.0, '“(%s)” does not say what the thing before it is. Say what it is, as a textbook does, or leave the brackets out.' % gloss, place))
            for sentence in self.ref.sentences(text):
                if SERVICE.search(sentence):
                    out.append(remark(3.0, '“%s” The reader does not know the word %s: say who tells it, like “the advisory”, or leave it out.' % (sentence, SERVICE.search(sentence)[0]), place))
        for place, text in texts if part != 'what_to_do' else ():
            for m in LABEL_OF_CWE.finditer(text):
                out.append(remark(1.0, NO_LABEL % m[0].strip(), place))
        if part in ('what_happened', 'how_it_works'):
            for term, means, place in self.unexplained(doc):
                if (part == 'how_it_works') == place.startswith(('explanation', 'steps')):
                    out.append(remark(0.5, 'Explain “%s” in brackets where you first use it: %s (%s).' % (term, term, means)))
            for wrong, term in self.misplaced(doc) if part == 'what_happened' else ():
                out.append(remark(0.5, 'The brackets behind “%s” explain “%s”. They belong behind that term.' % (wrong, term)))
            told = [s for _place, text in texts for s in self.ref.sentences(text)]
            for before, sentence in zip(['', *told], told):
                if re.search(r'(?i)\battacker\b', before + ' ' + sentence) and re.search(r'(?i)\b(?:he|his|him)\b', sentence):
                    out.append(remark(0.5, '“%s” Nobody knows who the attacker is: say they.' % sentence))
        if part == 'how_it_works':
            out += [remark(PROTECTION, '“%s” tells what has to protect the system. Tell how the technology runs and why one side trusts the other, and name no protection.' % s, place)
                    for place, text in texts if place == 'explanation/0' for s in self.ref.sentences(text) if PROTECTS.search(s)]
            count = sum(len(text.split()) for _place, text in texts)
            if count < EXPLAINS:
                out.append(remark(3.0 if count < 0.75 * EXPLAINS else 0.6, '%d words are too few to make a junior understand it, %d to %d are needed: say more about how the technology works normally and why the mistake is dangerous.' % (count, EXPLAINS, self.ref.R['sizes']['explanation'])))
        means = part == 'what_this_means'
        out += [remark(1.0, '“%s” only says again what the page has told before.' % s) for s in self.told_twice(doc, part, texts)]
        if means:
            if not self.says_enough(doc[part]):
                out.append(remark(1.5, 'It has to say both: what the attackers can do next, and for whom it is urgent.'))
            for sentence in self.ref.sentences(doc[part]):
                if self.model.yes('verify', self.head + fill(self.prompts['is_order'][1], sentence=sentence)) > LIKELY:
                    out.append(remark(0.5, '“%s” tells somebody to do something. That belongs to what_to_do; here say for whom it is urgent and why.' % sentence))
        mine = {place: doc[place] for place in PARTS[part] if place in LABELS}
        for sentence in dict.fromkeys(x['sentence'] for given in (self.src, self.notes) for x in self.ref.check(mine, given) if x['kind'] == 'copied'):
            if sentence != self.hook:
                out.append(remark(0.5, '“%s” is taken over word for word. Say it in your own words.' % sentence))
        for place, count, room in self.sizes(doc):
            if place.split('/')[0] in PARTS[part] and count > room + 2:
                out.append(remark(0.5 if part == 'subheadline' else 0.3, '%d words, the place holds %d.' % (count, room), place))
        return out

    @staticmethod
    def brackets(text):
        """[(what stands before, what stands in the brackets)] of a text."""
        return [(text[:m.start()].rstrip(), m[1]) for m in re.finditer(r'\(([^()]+)\)', text)]

    def explains(self, before, gloss):
        """Whether the brackets say what the thing before them is. An abbreviation, a number or words of the source need no question."""
        if len(gloss.split()) < 3 or flat(gloss) in flat(self.source) or any(flat(gloss) == flat(means) for _term, means in self.terms):
            return True
        sentence = (self.ref.sentences(before) or [before])[-1]
        return self.model.yes('verify', self.head + fill(self.prompts['bracket'][1], sentence='%s (%s)' % (sentence, gloss), gloss=gloss)) > 0

    def needs_brackets(self, before, gloss):
        """Whether a student needs them: only behind a term of its own that a junior would have to look up. Three questions, because one
        alone takes “kernel” for special, another one “configuration objects” (measured on 64 explanations, most of live stories)."""
        sentence = '%s (%s)' % ((self.ref.sentences(before) or [before])[-1], gloss)
        odds = lambda name: self.model.yes('verify', fill(self.prompts[name][1], sentence=sentence))      # noqa: E731
        return odds('special') > 4 and odds('looked_up') > 0 and odds('known') < 10

    def torn(self, before, gloss, behind):
        """Whether brackets here would stand inside a name, a path, a header or a term."""
        if re.match(r'[\w\\/=@_-]|[.:]\w', behind):
            return True
        if not re.match(r' \w', behind):
            return False
        if re.match(r' [A-Z]', behind) and re.search(r'[A-Z][\w.-]*$', before):
            return True
        sentence, rest = (self.ref.sentences(before) or [before])[-1], self.ref.sentences(behind.strip())[0]
        return self.model.yes('verify', fill(self.prompts['torn'][1], sentence='%s (%s) %s' % (sentence, gloss, rest))) > 2

    def says_enough(self, means):
        """"What this means" answers two questions: what comes next, and for whom it is urgent and why."""
        sentences = self.ref.sentences(means)
        return len(sentences) > 1 and any(URGENT.search(s) and REASON.search(s) and not NOBODY.match(s) for s in sentences[1:])

    def told_twice(self, doc, part, texts):
        """The sentences of a part without anything new. The story and what follows from it are read by the model, for the other parts
        the words are compared."""
        told = [s for place, text in texts if not place.endswith('title') for s in self.ref.sentences(text) if len(s.split()) > 3]
        read = [] if part == 'what_happened' else [*doc['what_happened'], *(() if part == 'how_it_works' else doc['explanation'])]      # what stands before it
        if part not in ('what_happened', 'what_this_means'):      # the explanation comes back to the flaw of the news, to say why
            read = [*read, *(card['text'] for card in doc['steps'])] if part == 'how_it_works' else read if part == 'steps' else []
            story = [s for text in read for s in self.ref.sentences(text)]
            return [s for i, s in enumerate(told) if any(nothing_new(s, x) for x in told[:i]) or any(word_for_word(s, x) for x in story)]
        before = [s for text in read for s in self.ref.sentences(text)]
        out = []
        for sentence in told:
            question = fill(self.prompts['again'][1], before=' '.join(before), sentence=sentence)
            if before and self.model.yes('verify', self.head + question) > SURE:
                out.append(sentence)
            before.append(sentence)
        return out

    def unexplained(self, doc):
        """[(term, what it means, place of its first use)]: the rare terms the story uses and nowhere explains."""
        text = '\n'.join(box[key] for box, key in self.running_text(doc))
        out = []
        for term, means in self.terms:
            use = r'\b%s(?:e?s)?' % re.escape(term)
            told = r'(?i)%s(?: \(|,? (?:is|are|means?|which|where) )|\(%s[),:]' % (use, use)
            if any(uses(term, text)) and not re.search(told, text):
                out.append((term, means, next((p for p, t in self.ref.fields(doc) if p.startswith(('what_it_is', 'what_happened', 'explanation', 'steps')) and any(uses(term, t))), 'what_happened')))
        return out

    def misplaced(self, doc):
        """[(words, term)]: explanations of a term that stand behind other words."""
        out = []
        for box, key in self.running_text(doc):
            for m in re.finditer(r'([\w-]+) \(([^()]*)\)', box[key]):
                term = next((term for term, means in self.terms if flat(means) == flat(m[2])), None)
                if term and flat(m[1])[:4] not in {w[:4] for w in flat(term).split()} | {flat(term)[:4]}:
                    out.append((m[1], term))
        return out

    @staticmethod
    def running_text(doc):
        """[(box, key)] of the texts in which a term may be explained, in the order of the page."""
        return [(doc, 'what_it_is'), *((doc[k], i) for k in ('what_happened', 'explanation') for i in range(len(doc[k]))),
                *((step, 'text') for step in doc['steps']), (doc, 'attack')]

    def names_the_product(self, headline):
        names = {w for w in re.findall(r'\b[A-Z][\w.-]+', self.facts.name)}
        return any(re.search(r'\b%s\b' % re.escape(w), headline) for w in names)

    def first_sentence(self, doc):
        return (self.ref.sentences(doc['what_happened'][0]) or [''])[0] if doc['what_happened'] else ''

    def is_bulletin(self, sentence):
        return bool(self.ref._dates(sentence)[0] or 'CISA' in sentence)

    # ------------------------------------------------------------ the page
    def choose(self, drafts):
        """The page out of the best supported parts of the drafts; of equal ones the part of the better draft."""
        for draft in drafts:
            self.check(draft)
        whole = {id(d): sum(d.cost(part) for part in PARTS) for d in drafts}
        page = Page(dict(drafts[0].doc))
        for part in PARTS:
            page.take(min(drafts, key=lambda d: (round(d.cost(part), 1), whole[id(d)])), part)      # noqa: B023
        self.look_again(page)
        self.first_draft = json.loads(json.dumps(page.doc))
        return page

    def look_again(self, page):
        """The remarks of the code once more, for the page as it stands now: its parts come from different tellings."""
        for part in PARTS:
            page.found[part] = [f for f in page.found[part] if 'sentence' in f] + self.remarks(page.doc, part)

    def careful(self, page):
        """The parts in which something was found, told anew by the one who told the page. First with what the source says instead,
        then with less."""
        for n, prompt in enumerate(('careful', 'less', 'less')):
            found = [(part, f) for part in PARTS if page.cost(part) > GAIN for f in page.found[part] if f['doubt'] > 0 and ('sentence' in f or 'tell' in f)]
            found = sorted(found, key=lambda x: -x[1]['doubt'])[:MOST]
            if not found or n == 2 and found[0][1]['doubt'] < GRAVE:
                break
            limit, text = self.prompts[prompt]
            talk = [{'role': 'user', 'content': self.question()},
                    {'role': 'assistant', 'content': json.dumps(answer(page.doc), ensure_ascii=False)}]
            free = CONTEXT - limit - tokens(text + ''.join(m['content'] for m in talk))
            listed, parts = '', []
            for i, (part, finding) in enumerate(found):  # the worst first, as many as the model can hold
                line = '%d. [%s] %s\n' % (i + 1, part, self.remark_on(finding))
                if tokens(listed + line) > free:
                    break
                listed, parts = listed + line, parts + [part]
            parts = [part for part in PARTS if part in parts]
            if not parts:
                break
            talk.append({'role': 'user', 'content': fill(text, found=listed.strip(), parts=', '.join(parts))})
            told = self.model.json('draft', talk, limit, shape_of(**{f: FIELDS[f] for f in fields_of(parts)}), 0.3, n)
            if told is None:
                continue
            new = self.page(told, page.doc)
            self.check(new, parts)
            better = [part for part in parts if new.cost(part) < page.cost(part) - GAIN]
            self.rounds.append({'found': listed.split('\n'), 'told': told, 'better': better, 'doubts': {part: (round(page.cost(part), 1), round(new.cost(part), 1)) for part in parts}})
            for part in better:
                page.take(new, part)
            self.look_again(page)
        return page

    def remark_on(self, finding):
        """A finding as the writer hears it."""
        if 'tell' in finding:
            return finding['tell']
        if finding.get('general') and 'says' not in finding:
            limit, text = self.prompts['right_is']
            finding['says'] = clean(self.model.text('verify', fill(text, before=finding['before'] or '(nothing)', sentence=finding['sentence']), limit))
        if finding.get('general'):
            return '“%s” is technically wrong or not exact. Right is: %s' % (finding['sentence'], finding['says'])
        if 'says' not in finding:
            limit, text = self.prompts['says']
            about = self.about(finding['before'])
            says = self.model.text('verify', self.head + fill(text, about=about, sentence=finding['sentence']), limit)
            finding['says'] = clean(says) or 'NOTHING'
        if finding['says'].upper().startswith('NOTHING'):
            return '“%s” SOURCE says nothing about it.' % finding['sentence']
        return '“%s” SOURCE says: %s' % (finding['sentence'], finding['says'])

    def complete(self, page):
        """What the rounds could not settle. A sentence that is still wrong about those at risk gives way to the answers of the
        briefing, "What this means" is asked for on its own until it says enough, and advice of the source does not get lost."""
        doc = page.doc
        for finding in [f for part in PARTS for f in page.found[part] if f.get('wrong_victims') and self.at_risk]:
            part = finding['place'].split('/')[0]
            if part == 'subheadline':
                doc[part] = clean(self.at_risk + ' ' + self.needs)
            elif part == 'in_short':
                doc[part][int(finding['place'].split('/')[1])] = self.ref.sentences(self.at_risk)[0]
            else:
                take_out(doc, part, finding['sentence'])
            self.check(page, [next(name for name, places in PARTS.items() if part in places)])
        if len(doc['steps']) < 3 or page.cost('steps') >= GRAVE:
            self.tell_the_cards(page)
        self.tell_how_it_works(page)
        self.tell_what_it_means(page)
        self.tell_the_headline(page)
        self.what_is_open(page)
        self.condition = self.what_decides() if self.facts.known else ''
        if self.advice and not doc['what_to_do'] and not self.facts.update():
            quoted = ['%s: “%s”' % (self.facts.who(), x.strip('“”"')) for x in self.advice[:3]]
            doc[ADVICE], doc['what_to_do'] = [i + 1 for i in range(len(quoted))], quoted

    def tell_the_headline(self, page):
        """Three headlines that begin with different things. Those that pass are held against each other, and what the last headlines
        began with steps back: else every story has the same one. When none passes, the headline of the page stays."""
        doc, kinds = page.doc, ('way_in', 'product', 'loss', *(() if self.facts.known else ('people',)))
        story = '\n'.join([doc['subheadline'], *doc['what_happened'], *doc['explanation'], *('%s: %s' % (x['title'], x['text']) for x in doc['steps'])])
        limit, text = self.prompts['headlines']
        product = ' and with the name of the product, “%s” or the words of it everybody uses, but no abbreviation' % self.facts.name if self.facts.known else ' and with the name of the product, the service or the group it is about'
        good, wrong = {}, ''
        for turn in range(AGAIN):                        # asked once more with what was wrong
            question = self.head + fill(text, story=story, product=product, count='three' if self.facts.known else 'four', or_tool='' if self.facts.known else ', the tool or the service that was really abused, never one that was only imitated,',
                                        people='' if self.facts.known else '\n' + self.prompts['headlines_people'][1], reach=self.reach or '(SOURCE does not say it)', wrong=wrong)
            told = self.model.json('draft', question, limit, shape_of(**{k: TEXT for k in kinds}), 0.3 * turn, turn) or {}
            why = []
            for kind in kinds:
                line = plain_words(clean(told.get(kind, ''))).strip('“”"').rstrip('. ')
                bad = self.not_a_headline(line, kind) if line else 'nothing came'
                self.headlines.append((kind, line, bad))
                if not bad:
                    good.setdefault(kind, line)
                elif line:
                    why.append('“%s” %s' % (line, bad))
            if len(self.fresh(good)) > 1 or turn and self.fresh(good):
                break
            wrong = '\n' + fill(self.prompts['headlines_wrong'][1], why=' '.join(why)) if why else ''
        if not good:
            return
        fresh = self.fresh(good) or [k for k in good if k not in self.beginnings.leads(self.key)[-1:]] or list(good)
        limit, text = self.prompts['best_headline']
        picked = self.model.json('draft', self.head + fill(text, headlines='\n'.join('%d. %s' % (i + 1, good[k]) for i, k in enumerate(fresh))), limit, BEST) if len(fresh) > 1 else None
        self.lead = fresh[picked['best'] - 1] if picked and 1 <= picked['best'] <= len(fresh) else fresh[0]
        doc['headline'] = good[self.lead]
        self.check(page, ['headline'])

    def fresh(self, kinds):
        """Without what the last headline began with, or two of the last four."""
        last = self.beginnings.leads(self.key)[-4:]
        return [k for k in kinds if k not in last[-1:] and last.count(k) < 2]

    def not_a_headline(self, line, kind):
        """What is wrong with a headline, or ''."""
        if kind != 'people' and PEOPLE.match(line):
            return 'begins with the attackers.'
        if len(line.split()) > HEADLINE:
            return 'has %d words, %d are the limit.' % (len(line.split()), HEADLINE)
        if re.search(r'(?i)\bCVE-\d', line):
            return 'has a CVE number.'
        if self.facts.known and not self.names_the_product(line):
            return 'names neither the product nor its maker.'
        if self.model.yes('verify', fill(self.prompts['is_headline'][1], headline=line)) <= 0:
            return 'is no whole statement with a verb.'
        for much, of in re.findall(r'(?i)\b(dozens|hundreds|thousands|millions) of ([\w-]+)', line):
            if not re.search(r'(?i)\b%s of (?:[\w-]+ ){0,3}%s\b' % (much, of), self.whole):
                return 'says “%s of %s”, SOURCE does not.' % (much, of)
        made_up = [x['what'] for x in self.ref.check({'headline': line}, self.src) if x['kind'] in INVENTED]
        if made_up:
            return 'has “%s”, which SOURCE does not write so.' % made_up[0]
        return '' if self.passes('headline', '', line) else 'is not borne out by SOURCE, or stronger than it.'

    def name_the_cards(self, doc):
        """Only the first card begins with "Attackers", the next ones with the act, and the last one names what they have in the end."""
        an_act = False
        for card in doc['steps'][1:]:
            m = BY_ATTACKERS.match(card['title'])
            if m and len(card['title'].split()) > 2:
                rest = card['title'][m.end():]
                card['title'] = rest[0].upper() + rest[1:]
                an_act = card is doc['steps'][-1]
        last = doc['steps'][-1] if doc['steps'] else None
        if not last or not an_act and not AN_ACT.match(last['title']):
            return
        limit, text = self.prompts['card_result']
        place = 'steps/%d/title' % (len(doc['steps']) - 1)
        for turn in range(AGAIN):
            new = clean(self.model.text('verify', self.head + fill(text, told=last['text']), limit, 0.3 * turn, turn)).strip('“”"').rstrip('. ')
            self.headlines.append(('card', new, ''))
            if 1 < len(new.split()) <= 6 and not PEOPLE.match(new) and not AN_ACT.match(new) and self.passes(place, '', new):
                last['title'] = new
                return

    def tell_what_it_means(self, page):
        """The next step of the attackers, and for whom it is urgent and why. A part that only tells the attack again is asked for on
        its own, until one says both and passes the check; the best one stays."""
        doc = page.doc
        story = '\n'.join([*doc['what_happened'], *doc['explanation'], *('%s: %s' % (x['title'], x['text']) for x in doc['steps'])])

        def worth(page):
            """0: a doubt, or no reason to hurry; 1: only the attack once more in front of it; 2: good."""
            means = page.doc['what_this_means']
            if not self.says_enough(means) or any(f['doubt'] > UNSURE for f in page.found['what_this_means']):
                return 0
            return 1 + (self.model.yes('verify', self.head + fill(self.prompts['next_step'][1], story=story, sentence=self.ref.sentences(means)[0])) > 0)
        best = worth(page)
        limit, text = self.prompts['means']
        known = {'so_far': doc['what_this_means'], 'story': story, 'reach': self.reach, 'at_risk': self.at_risk, 'needs': self.needs}
        question = self.head + fill(text, **{k: v or '(nothing)' for k, v in known.items()})
        for turn in range(TURNS):
            if best == 2:
                break
            told = self.model.text('draft', question, limit, 0.3 * turn, turn)
            new = Page(document({'what_this_means': told}, doc))
            self.check(new, ['what_this_means'])
            if worth(new) > best:
                best = worth(new)                        # the answer is on the shelf of the model already
                page.take(new, 'what_this_means')

    def say_it_with_a_verb(self, doc):
        """The title of a CWE that still stands as a noun: the sentence is written anew, or goes when the page is a page without it."""
        for place, text in list(self.ref.fields(doc)):
            for sentence in self.ref.sentences(text) if not place.startswith('what_to_do') else ():
                label = LABEL_OF_CWE.search(sentence)
                if not label:
                    continue
                new = self.mend(doc, {'place': place, 'before': '', 'sentence': sentence, 'tell': NO_LABEL % label[0].strip()})
                if new and new != 'NOTHING':
                    take_out(doc, place, sentence, new)
                elif self.can_go(doc, place, sentence):
                    take_out(doc, place, sentence)
                self.mended.append((place, sentence, 1.0, new))
        tidy(doc)

    def tell_what_it_is(self, doc):
        """"What it is" says what the product does. One that speaks of the flaw instead is asked for once more."""
        def good(text):
            return self.model.yes('verify', self.head + fill(self.prompts['is_what'][1], told=text, product=self.facts.name)) > 0
        if not self.facts.known or good(doc['what_it_is']):
            return
        new = self.told('what_is', product=self.facts.name)
        if new and self.passes('what_it_is', '', new) and good(new):
            doc['what_it_is'] = new

    def tell_how_it_works(self, page):
        """The paragraphs in front of the cards asked for on their own, each time with what was wrong before; the best ones stay."""
        limit, text = self.prompts['explain']
        talk = [{'role': 'user', 'content': self.question()}, {'role': 'assistant', 'content': json.dumps(answer(page.doc), ensure_ascii=False)}]
        wrong = ''
        for turn in range(TURNS):
            told = self.model.json('draft', [*talk, {'role': 'user', 'content': fill(text, wrong=wrong)}], limit, EXPLANATION, 0.3 * turn, turn)
            if told is None:
                continue
            new = Page(document({'how_it_works': [told['normal'], told['mistake'], told['result']]}, page.doc))
            self.check(new, ['how_it_works'])
            if not page.doc['explanation'] or new.cost('how_it_works') < page.cost('how_it_works'):
                page.take(new, 'how_it_works')
            if all(f['doubt'] <= UNSURE for f in page.found['how_it_works']):      # single sentences settle() writes anew
                break
            wrong = self.mistakes(new)

    def mistakes(self, page):
        found = [f for f in page.found['how_it_works'] if f['doubt'] > 0 and ('sentence' in f or 'tell' in f)]
        return fill(self.prompts['explain_wrong'][1], found='\n'.join('- ' + self.remark_on(f) for f in found[:6])) if found else ''

    def tell_the_cards(self, page):
        """The cards asked for on their own, until the check finds nothing grave in them; the best ones stay."""
        limit, text = self.prompts['cards_alone']
        story = '\n'.join([*page.doc['what_happened'], *page.doc['explanation']])
        question = self.head + fill(text, cards=self.prompts['cards'][1], facts=self.known, story=story)
        for turn in range(TURNS):
            told = self.model.json('draft', question, limit, CARDS, 0.3 * turn, turn)
            if told is None:
                continue
            new = Page(document(told, page.doc))
            self.check(new, ['steps'])
            if len(new.doc['steps']) >= 3 and (len(page.doc['steps']) < 3 or new.cost('steps') < page.cost('steps')):
                page.take(new, 'steps')
            if len(page.doc['steps']) >= 3 and page.cost('steps') < GRAVE:
                break

    def what_is_open(self, page):
        """"What we don't know" says only what a reader would ask and the page does not tell; it is asked for on its own, and with
        nothing to say it is not there."""
        doc = page.doc
        story = '\n'.join([doc['subheadline'], *doc['in_short'], *doc['what_happened'], *doc['explanation'], doc['what_this_means']])

        def good(text):
            asked = [fill(self.prompts[name][1], page=story, sentence=text) for name in ('asks', 'against')]
            return (not SERVICE.search(text) and not (self.facts.attacked and WERE_THERE.search(text))
                    and not (self.facts.known and not self.facts.read_bulletin() and IT_IS_SILENT.search(text))
                    and all(self.doubt('unknowns', '', s) <= 0 for s in self.ref.sentences(text))
                    and self.model.yes('verify', self.head + asked[0]) > 0 and self.model.yes('verify', self.head + asked[1]) <= 0)
        limit, text = self.prompts['unknown']
        found = doc['unknowns']
        for turn in range(TURNS):
            if found and good(found):
                break
            found = plain_words(clean(self.model.text('draft', self.head + fill(text, page=story), limit, 0.3 * turn, turn)).strip('“”"'))
            if found.upper().startswith('NOTHING'):
                found = ''
                break
        else:
            found = found if found and good(found) else ''
        if found != doc['unknowns']:
            doc['unknowns'] = found
            self.check(page, ['what_we_dont_know'])

    def what_decides(self):
        """The line below the table: the setting or the part of the product without which an affected version cannot be attacked, in one
        sentence of our own that the check holds for true. The source names none: there is no line."""
        tried, again = '', False
        for turn in range(TURNS + 2):                    # a question without an answer is asked anew, each time in a session of its own
            told = self.ref.sentences(self.told('condition', min(HOTTEST, 0.3 * turn), turn, product=self.facts.name))
            if not told or told[0].upper().startswith('NOTHING') or NO_CONDITION.match(told[0]):
                return ''
            if told[0].lower().startswith('whether '):      # a question, not a condition
                continue
            tried = told[0]
            if word_for_word(tried, self.source):        # one line has room for one sentence: it is ours, or it is not there
                tried = self.other_words(tried, tried, 'stay with one sentence of up to %d words' % CONDITION) or tried
            wrong = {x['kind'] for x in self.ref.check({'what_happened': [tried]}, self.src)}
            fits = len(tried.split()) <= CONDITION and len(self.ref.sentences(tried)) == 1 and not wrong & {*INVENTED, 'copied', 'quote'} and not word_for_word(tried, self.source)
            if fits and self.doubt('what_happened', '', tried) <= UNSURE and self.model.yes('verify', self.head + fill(self.prompts['is_condition'][1], sentence=tried)) > 0:
                if self.model.yes('verify', self.head + fill(self.prompts['without'][1], sentence=tried)) <= STILL:
                    return tried
                if again:                                # true, but a system without it can be attacked as well: one more try, else no line
                    return ''
                again = True
        if not tried or again:
            return ''
        self.mark('NO_ANSWER', 'conditions', '', 'no line below the table: the source may name a setting that decides who is affected, this one did not pass: ' + tried)
        return ''

    def in_own_words(self, doc):
        """A sentence of the source is asked for once more, in other words. What does not pass stays, with its mark."""
        for x in {x['sentence']: x for x in self.ref.check(doc, self.src) if x['kind'] == 'copied'}.values():
            new = self.other_words(x['sentence'], x['what'])
            if new and self.doubt(x['place'], '', new) <= max(0, self.doubt(x['place'], '', x['sentence'])):
                take_out(doc, x['place'], x['sentence'], new)

    def other_words(self, sentence, run, shape='two short sentences are fine'):
        """The sentence without this run of words of the source, or '' when what comes back is no better."""
        limit, text = self.prompts['own_words']
        for turn in range(AGAIN):
            new = clean(self.model.text('draft', self.head + fill(text, sentence=sentence, run=run, shape=shape), limit, 0.5 * turn, turn)).strip('“”"')
            left = {y['kind'] for y in self.ref.check({'what_happened': [new]}, self.src)} if new else {'copied'}
            if len(new.split()) <= 1.5 * len(sentence.split()) + 3 and not left & {*INVENTED, 'copied', 'quote'} and not SERVICE.search(new):
                return new
        return ''

    def cards_by_code(self, doc):
        """Three cards out of the answers of the briefing, which the check has read already: for a model that sent none, or when a
        card lost its only sentence. What nobody knows is said so."""
        name = self.facts.name if self.facts.known else 'the target'
        way_in = self.needs or 'The source does not say what the attackers need for it.'
        use = next((x for x in [self.hook, *(s for text in doc['what_happened'] for s in self.ref.sentences(text))] if x), way_in)
        end = self.gets or 'The source does not say what the attackers get.'
        return [{'title': 'Attackers reach ' + name, 'text': way_in}, {'title': 'Use the flaw' if self.facts.known else 'Strike', 'text': use},
                {'title': 'What the attackers get', 'text': end}]

    # ------------------------------------------------------------ the end: code
    def compare(self, page):
        """The document after the five checks of the contract: a sentence with an invented number, version, date or name goes,
        everything else is a mark. The news of the list belongs to the end of a story, not to its beginning."""
        doc = everywhere(page.doc, plain_words)
        self.in_own_words(doc)
        self.settle(doc)
        self.say_it_with_a_verb(doc)
        self.tell_what_it_is(doc)
        for x in self.ref.check(doc, self.src):
            if x['kind'] in INVENTED and x['place'] not in ('headline', 'subheadline'):
                bare = re.sub(r' \([^()]*%s[^()]*\)' % re.escape(x['what']), '', x['sentence'])      # an explanation in brackets goes alone
                if take_out(doc, x['place'], x['sentence'], bare if bare != x['sentence'] and x['what'] not in bare else ''):
                    self.mark('REMOVED', x['place'], x['sentence'], '%s: %s' % (x['kind'], x['what']))
        tidy(doc)
        if len(doc['steps']) < 3:
            doc['steps'] = self.cards_by_code(doc)
            self.mark('UNSURE', 'steps', '', 'the cards are made of the notes of the writer, because its own did not pass')
        if len(doc['what_happened']) > 1 and self.is_bulletin(self.first_sentence(doc)):
            doc['what_happened'].append(doc['what_happened'].pop(0))
        self.name_the_cards(doc)
        self.explain(doc)
        self.shorten(doc)
        for x in self.ref.check(doc, self.src):
            self.mark(x['kind'].upper(), x['place'], x['sentence'], x['what'])
        self.do_now(doc)
        return doc

    def do_now(self, doc):
        """The third point of "In 30 seconds" for a flaw: what to do now. The update by code; without one the first advice of the
        source, and when it gives none, where to look."""
        if not self.facts.known:
            return
        now, room = self.facts.at_once(), self.ref.R['sizes']['in_short']
        if not self.facts.fix() and doc['what_to_do']:
            advice = [x for x in doc['what_to_do'] if not ELSEWHERE.match(x)] or doc['what_to_do']
            now = advice[0]
            limit, prompt = self.prompts['shorter']
            for turn in range(TURNS if len(now.split()) > room else 0):
                question = self.head + fill(prompt, told=advice[0], count=str(len(now.split())), room=str(room), shape='a whole sentence that tells the reader what to do')
                new = plain_words(clean(self.model.text('verify', question, limit, 0.3 * turn, turn)).strip('“”"'))
                if 0 < len(new.split()) <= room and self.passes('what_to_do', '', new):
                    now = new
                    break
        doc['in_short'] = [*doc['in_short'][:2], now]

    def explain(self, doc):
        """An explanation stands once: the brackets the writer forgot come behind the first use of the term, but not inside a
        quotation or other brackets, and brackets he wrote twice go."""
        for box, key in [*self.running_text(doc), (doc, 'subheadline'), *((doc['in_short'], i) for i in range(len(doc['in_short']))), (doc, 'what_this_means')]:
            for before, gloss in self.brackets(box[key]):    # wrong: what an attacker does with the thing, what everybody knows, what stands inside a name
                before, behind = box[key].split('(%s)' % gloss, 1)
                before = before.rstrip()
                explains = len(gloss.split()) > 2 and flat(gloss) not in flat(self.source) and not re.search(r'\d', gloss)      # and is no abbreviation, number or fact
                if len(gloss.split()) <= GLOSS and not self.explains(before, gloss) or explains and (len(gloss.split()) > GLOSS + 2 or not self.needs_brackets(before, gloss) or self.torn(before, gloss, behind)):
                    short = re.match(r'[A-Z][A-Z-]{1,9}(?=, )', gloss)      # the abbreviation in front of an explanation stays
                    box[key] = clean(before + (' (%s)' % short[0] if short else '') + behind)

        def outside(text):
            return text.count('“') == text.count('”') and text.count('(') == text.count(')')
        for term, means, _place in self.unexplained(doc):
            for box, key in self.running_text(doc):
                use = next((m for m in uses(term, box[key]) if outside(box[key][:m.start()]) and not self.torn(box[key][:m.end()], means, box[key][m.end():])), None)
                if use:
                    box[key] = '%s (%s)%s' % (box[key][:use.end()], means, box[key][use.end():])
                    break
        seen = set()

        def once(bracket):
            new = flat(bracket[0]) not in seen or len(bracket[0].split()) < 3
            seen.add(flat(bracket[0]))
            return bracket[0] if new else ''
        for box, key in self.running_text(doc):
            box[key] = re.sub(r' \([^()]*\)', once, box[key])
        above = [b for text in (doc['subheadline'], *doc['in_short'], doc['what_it_is'], *doc['what_happened'], *doc['explanation']) for b in re.findall(r'\(([^()]*)\)', text)]
        for card in doc['steps']:                        # a card is short: what is explained above is not explained there, not even in part
            card['text'] = re.sub(r' \(([^()]*)\)', lambda m: '' if len(m[1].split()) > 2 and any(nothing_new(m[1], b) for b in above) else m[0], card['text'])

    def mark(self, code, place='', text='', why=''):
        self.marks.append({'code': code, 'place': place, 'text': clean(plain_words(text))[:600], 'why': clean(plain_words(why))[:400]})

    def left_open(self, doc):
        """The findings of the finished page: sentences the check still doubts, and claims that are told stronger than the source has them."""
        for part in PARTS:
            for finding in self.doubts(doc, part):
                if finding['doubt'] <= UNSURE and finding['place'].split('/')[0] in CLAIMS and not finding.get('general') and self.is_stronger(finding['sentence']):
                    finding.update(doubt=WRONG_VICTIMS, stronger=True)
                yield finding

    def is_stronger(self, sentence):
        if self.model.yes('verify', self.head + fill(self.prompts['stronger'][1], sentence=sentence)) <= LIKELY:
            return False
        fix, holds = self.borne_out(sentence)            # "Hackers use X" of a flaw in the catalog is no exaggeration
        return fix > -LIKELY or holds < LIKELY

    def settle(self, doc):
        """Every sentence of the finished page once more. What does not pass is written anew and checked again; what still does not
        pass goes, when the source has nothing of it or when it only explained something, or the owner sees it. A paragraph of the
        explanation is one thought and is told anew as a whole."""
        gone = []
        for turn in range(AGAIN):
            wrong = [f for f in self.left_open(doc) if f['doubt'] > UNSURE or f.get('too_sure') and turn == 0]
            told = {}
            for finding in wrong if turn == 0 else ():
                if finding['place'].startswith('explanation'):
                    told.setdefault(finding['place'], []).append(self.why(finding))
            for place, sentence in self.said_again(doc) if turn == 0 else ():
                if place not in told and not self.leans_on(doc, place, sentence) and self.can_spare(doc, place, sentence):
                    take_out(doc, place, sentence)       # the rest of the paragraph is good and stays as it is
                    continue
                told.setdefault(place, []).append('“%s” only says again what stands before it: tell something new in its place.' % sentence)
            for place, found in told.items():
                self.tell_anew(doc, place, found)
            wrong = [f for f in wrong if not f['place'].startswith('explanation')]
            gone = []
            for finding in wrong:
                new = self.mend(doc, finding)
                self.mended.append((finding['place'], finding['sentence'], finding['doubt'], new))
                if new == 'NOTHING':
                    gone.append(finding['sentence'])
                elif new:
                    take_out(doc, finding['place'], finding['sentence'], new)
            if turn and len(gone) == len(wrong):
                break
        holes = {}
        for finding in list(self.left_open(doc)):
            place, sentence, why = finding['place'], finding['sentence'], self.why(finding) if finding['doubt'] > UNSURE else ''
            if finding['doubt'] <= UNSURE:
                if finding['doubt'] >= GRAVE:
                    self.mark('DOUBT', place, sentence, 'light doubt %.1f' % finding['doubt'])
            elif (sentence in gone or place.startswith(('explanation', 'in_short'))) and self.can_go(doc, place, sentence):
                take_out(doc, place, sentence)
                self.mark('REMOVED', place, sentence, why)
                if place.startswith('explanation'):
                    holes.setdefault(place, []).append('This was taken out: ' + why)
            else:
                self.mark('UNCONFIRMED', place, sentence, why)
        for place, taken in holes.items():
            self.tell_anew(doc, place, taken)
        for place, sentence in self.said_again(doc):     # what is told twice even now goes
            if self.can_spare(doc, place, sentence, 0.85):
                take_out(doc, place, sentence)
        tidy(doc)

    def told_above(self, doc, n, new):
        """Whether a paragraph of the explanation written anew says again what the ones before it have told."""
        return any(place == 'explanation/%d' % n for place, _s in self.said_again({'explanation': [*doc['explanation'][:n], new]}))

    def said_again(self, doc):
        """[(place, sentence)] of the explanation that its own sentences before have told already."""
        out, before = [], []
        for n, text in enumerate(doc['explanation']):
            for sentence in self.ref.sentences(text):
                question = fill(self.prompts['again'][1], before=' '.join(before), sentence=sentence)
                if before and self.model.yes('verify', self.head + question) > SURE:
                    out.append(('explanation/%d' % n, sentence))
                before.append(sentence)
        return out

    def can_spare(self, doc, place, sentence, share=1.0):
        """Whether the explanation is still long enough without the sentence."""
        return self.can_go(doc, place, sentence) and sum(len(x.split()) for x in doc['explanation']) - len(sentence.split()) >= share * EXPLAINS

    def leans_on(self, doc, place, sentence):
        """Whether the sentence behind this one points back to it: "This allows ..."."""
        told = self.ref.sentences(doc['explanation'][int(place.split('/')[1])])
        behind = told[told.index(sentence) + 1:][:1] if sentence in told else []
        return any(re.match(r'(?:This|That|These|Those|It)\b', s) for s in behind)

    def tell_anew(self, doc, place, found):
        """A paragraph of the explanation as a whole, without what an editor found in it, so that its thoughts still follow from each
        other. It is taken when every sentence of it passes."""
        n = int(place.split('/')[1])
        old = doc['explanation'][n]
        if not old.strip():
            return
        limit, text = self.prompts['tell_anew']
        question = self.head + fill(text, role=self.prompts['role_' + ('normal', 'mistake', 'result')[min(n, 2)]][1], paragraph=old, found='\n'.join('- ' + x for x in found))
        for turn in range(AGAIN):
            new = plain_words(clean(self.model.text('verify', question, limit, 0.3 * turn, turn)).strip('“”"'))
            if self.passes(place, '', new) and not (n == 0 and PROTECTS.search(new) and not PROTECTS.search(old)) and not self.told_above(doc, n, new):
                self.mended.append((place, old, 0, new))
                doc['explanation'][n] = new
                return

    def why(self, finding):
        if finding.get('stronger'):
            return 'told stronger than the source has it. ' + self.remark_on({k: v for k, v in finding.items() if k != 'tell'})
        return self.remark_on(finding)

    def mend(self, doc, finding):
        """The sentence written anew, 'NOTHING' when the source has nothing of it or when the new one only says again what the story
        has told, or '' when the new one does not pass either."""
        place, before, part = finding['place'], finding['before'], finding['place'].split('/')[0]
        shape = {'headline': 'up to 12 words with a verb and the name of the product, beginning as SENTENCE does and not with “Hackers”, and no full stop',
                 'impact': 'two to six words without a verb and without a full stop, like “Remote code execution as root”',
                 'title': 'the title of a card: two to six words that begin as SENTENCE does, and no full stop'}.get(place.split('/')[-1], 'about as long as SENTENCE')
        limit, text = self.prompts['mend']
        question = self.head + fill(text, about=self.about(before), sentence=finding['sentence'], why=self.why(finding), shape=shape)
        story = [s for x in (*doc['what_happened'], *((doc['what_this_means'],) if part == 'what_this_means' else ())) for s in self.ref.sentences(x) if s != finding['sentence']]
        for turn in range(AGAIN):
            new = plain_words(clean(self.model.text('verify', question, limit, 0.3 * turn, turn)).strip('“”"'))
            if new.upper().startswith('NOTHING'):
                return 'NOTHING'
            if self.passes(place, before, new):
                if part in ('what_happened', 'what_this_means') and story and not URGENT.search(new):
                    again = fill(self.prompts['again'][1], before=' '.join(story), sentence=new)
                    if any(nothing_new(new, s) for s in story) or self.model.yes('verify', self.head + again) > SURE:
                        return 'NOTHING'
                return new.rstrip('. ') if place.split('/')[-1] in ('headline', 'impact', 'title') else new
        return ''

    def passes(self, place, before, text, doubt=UNSURE):
        """Whether a new text may stand in this place: nothing invented or copied, no name of our questions, and the check lets it pass."""
        if not text or SERVICE.search(text) or place != 'what_to_do' and LABEL_OF_CWE.search(text) or any(x['kind'] in (*INVENTED, 'copied', 'quote') for x in self.ref.check({place.split('/')[0]: text}, self.src)):
            return False
        for sentence in self.ref.sentences(text):
            if self.doubt(place, before, sentence) > doubt or self.wrong_victims(place, sentence) or place.split('/')[0] in CLAIMS and not self.is_next_step(place, sentence) and self.is_stronger(sentence):
                return False
            before = sentence
        return True

    def can_go(self, doc, place, sentence):
        """Whether the page is still a page without this sentence."""
        left = json.loads(json.dumps(doc))
        if not take_out(left, place, sentence):
            return False
        tidy(left)
        part = place.split('/')[0]
        told = [s for text in left[part] for s in self.ref.sentences(text)] if part in ('what_happened', 'explanation') else []
        return {'in_short': len(left['in_short']) > (0 if self.facts.known else 1), 'what_happened': len(told) > 1, 'explanation': len(told) > 1, 'unknowns': True,
                'what_this_means': bool(URGENT.search(left['what_this_means'])), 'what_to_do': bool(left['what_to_do'] or self.facts.update())}.get(part, False)

    def shorten(self, doc):
        """A text that is too long for its place is asked for once more in so many words. The two parts with running text have room."""
        shapes = {'headline': 'one statement with a verb and the name of the product, beginning as TEXT does, no full stop', 'subheadline': 'two short sentences, first who is at risk, then what the attacker needs',
                  'impact': 'no verb and no full stop', 'title': 'beginning as TEXT does, no full stop'}
        for place, count, room in self.sizes(doc):
            if count <= room or place in ('what_happened', 'explanation'):
                continue
            text = dict(self.ref.fields(doc))[place]
            for turn in range(TURNS):
                limit, prompt = self.prompts['shorter']
                question = self.head + fill(prompt, told=text, count=str(count), room=str(room), shape=shapes.get(place.split('/')[-1], 'a whole sentence'))
                new = plain_words(clean(self.model.text('verify', question, limit, 0.3 * turn, turn)).strip('“”"'))
                new = new.rstrip('. ') if place.split('/')[-1] in ('headline', 'impact', 'title') else new
                old = max([0, *(self.doubt(place, '', s) for s in self.ref.sentences(text))])
                if 0 < len(new.split()) <= room and self.passes(place, '', new, max(0, old)):
                    take_out(doc, place, text, new)
                    break

    def sizes(self, doc):
        """[(place, words, words it holds)]; the paragraphs of one part share one place."""
        room, out, story = self.ref.R['sizes'], [], {}
        for place, text in self.ref.fields(doc):
            kind = place.split('/')[0]
            if kind in ('what_happened', 'explanation'):
                story[kind] = story.get(kind, 0) + len(text.split())
            else:
                out.append((place, len(text.split()), room['steps_' + place.rsplit('/', 1)[1] if kind == 'steps' else kind]))
        return out + [(kind, count, room[kind]) for kind, count in story.items()]

    def mark_sizes(self, doc):
        for place, count, room in self.sizes(doc):
            if count > room:
                self.mark('LONG', place, '', '%s: %d words, the place is made for %d' % (place, count, room))
        if not self.says_enough(doc['what_this_means']):
            self.mark('SHORT_ON_FACTS', 'what_this_means', '', '“What this means” answers only one of its two questions: the writer found no more in the source')
        if self.count(doc) < LEAST:
            self.mark('SHORT_ON_FACTS')

    def count(self, doc):
        return sum(words(text) for _place, text in self.ref.fields(doc))

    # ------------------------------------------------------------ what comes out
    def result(self, doc):
        covered = self.input['brief'].get('covered_cves')
        return {
            'schema': SCHEMA, 'language': 'en', 'format': 'news_story', **({'covered_cves': covered} if covered else {}),
            **{place: doc[place] for place in LABELS},
            'update': self.first_item,
            'conditions': [self.condition] if self.condition else [],
            'extra_rows': [{k: clean(v) for k, v in row.items()} for row in self.facts.shown_table()],
            'source_ids': [s['id'] for s in self.snap['sources']],
            'marks': self.marks[:60],
        }

    def made_by_code(self, doc):
        """The first item of "What to do": the update of the vendor. Without it and without advice there is one line, so that this part is
        never empty: that the source gives none, when that is certain, else where the original is. A report without advice may still
        say that the hole is closed; that is no advice, but the reader needs it here."""
        update = self.facts.update()
        if update or doc['what_to_do']:
            return update
        line = self.facts.no_advice() if self.none_given else self.facts.see_original()
        limit, text = self.prompts['fix']
        passage = clean((self.model.json('draft', self.head + text, limit, FIX) or {'passage': ''})['passage'])
        known = len(passage.split()) > 3 and flat(passage) in flat(self.whole)
        return line + ' On the fix it says: “%s”' % passage.strip('“”"') if known else line

    def provenance(self):
        calls = self.model.calls()
        return {
            'worker_version': self.pipe.worker_version, 'ollama_version': self.pipe.ollama_version,
            'model': self.model.name, 'model_digest': self.model.digest, 'prompt_template_revision': PROMPTS,
            'started_at': self.started, 'completed_at': utc_now(self.pipe.clock),
            'duration_ms': sum(c['duration_ms'] for c in calls), 'fallback_reason': None, 'calls': calls,
            'tokens': tokens_used(*(sum(c['tokens'][k] for c in calls) for k in ('input', 'output'))),
        }

    def diagnostics(self, page):
        """For the journal of the worker on this PC; nothing of it leaves the PC."""
        out = {
            'marks': [m['code'] for m in self.marks], 'all_marks': self.marks, 'mended': self.mended,
            'general': [(place, s) for place, text in self.ref.fields(page.doc) for b, s in zip(['', *self.ref.sentences(text)], self.ref.sentences(text)) if self.is_general(place, b, s)],
            'words': self.count(page.doc), 'trouble': self.model.trouble,
            'tables': self.tables, 'gets': self.gets, 'known': self.known, 'advice': self.advice, 'terms': self.terms, 'headlines': self.headlines, 'first_draft': self.first_draft, 'rounds': self.rounds, 'found': page.found,
        }
        self.pipe.store.journal(self.input['job_id'], self.job['lease']['attempt'], 1, 'writer', {
            'job_id': self.input['job_id'], 'input_sha256': self.model.input, 'model': self.model.name,
            'answers': self.model.kept, 'diagnostics': out})
        return out
