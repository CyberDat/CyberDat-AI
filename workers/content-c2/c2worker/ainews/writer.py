"""One story of AI News, written the way the Cybersecurity pages are (../writer.py): a new session for every story, two finished pages
as the example, and nothing about the product that its source does not say.

  facts    what is new, who says it, which reservations SOURCE has, what the company claims about itself
  page     told in one breath, twice; the telling the check doubts least is taken
  check    code compares numbers, versions, dates, names and copied words with the source; yes/no questions hold every sentence
           against it, look for praise told as a fact and for a reservation left out. A sentence that only explains a technology is
           asked about without the source
  mend     what was found is told anew and checked again. What stays wrong goes, or keeps a mark for the owner if the page needs it
  hold     every sentence stands next to the words of the source it rests on: a “must” out of an advice, a plan told as done, one
           case as the rule, one model as several. It is told as strong as there, or keeps a mark with those words
  beside   the table, the chart, the commands, one explained term and the headline are asked for one by one and looked up by code

Marks for the owner: UNCONFIRMED, CLAIM, CAVEAT and those of STRONGER. Everything else is repaired here or left out."""
import json
import re
from difflib import SequenceMatcher
from pathlib import Path

from ..article import PipelineFailed
from ..writer import fill, prompts_of, tokens
from ..writer_model import CONTEXT, tokens_used
from ..writer_page import NUMBER, TEXT, TOLD, alike, clean, plain_words, shape_of, some
from . import KINDS

SCHEMA = 'cyberdat-ai-news-document/1'
SECTIONS = {'model_release': ('the_numbers', 'how_to_try'), 'product': ('how_it_works', 'how_to_try'), 'pricing': ('changes_on_bill',), 'research': ('how_it_works', 'the_numbers'),
            'regulation': ('dates_that_matter', 'who_must_act'), 'hardware': ('specs', 'who_it_is_for')}
FACTS = {'model_release': ('Model', 'Maker', 'Size', 'Context', 'Price', 'License', 'Available on', 'Released', 'Runs locally'),
         'product': ('Product', 'Maker', 'What changed', 'Works with', 'Price', 'License', 'Availability', 'Released'),
         'pricing': ('Product', 'Old price', 'New price', 'Effective date', 'Who is affected'), 'research': ('Authors/Lab', 'Venue', 'Code released', 'Main result'),
         'regulation': ('Law', 'Project', 'Standard', 'Statement', 'Body', 'Status', 'Next deadline'), 'hardware': ('Product', 'Maker', 'Form factor', 'Key spec', 'Availability')}
NEWS_OF_RULES = ('Law', 'Project', 'Standard', 'Statement')      # one of them names what the news is about
TOPICS = ('models', 'agents', 'ai-coding', 'local-ai', 'open-source', 'ai-security', 'research', 'hardware', 'generative-media', 'robotics', 'business', 'regulation', 'benchmarks', 'pricing')
ONE, LISTS = ('headline', 'dek'), ('short_version', 'what_is_new', 'why_it_matters')
SIZES = {'headline': 130, 'dek': 300, 'short_version': 220, 'unknowns': 500, 'cover_company': 40, 'cover_product': 60, 'cover_line': 60, 'term_name': 60, 'term_text': 320}      # characters, the limits of the server
LONG = 1100
HEADLINE = 12                # words
FULL, LEAST, MOST = 380, 325, 450      # words of a story whose source has enough to say
PASSAGE = 90                 # words of a line of the source that are shown next to a sentence
RICH = 420                   # words of the source from which on it has
DRAFTS, TRIES = 2, 2
SURE, DOUBT = 4.0, 0.0       # odds, as the logarithm: 20 is certain
FACTS_SHAPE = shape_of(news=TOLD, how=TEXT, figures=some(TEXT, 0, 8), limits=some(TEXT, 0, 6), claims=some(TEXT, 0, 6), open=some(TEXT, 0, 3))
PAIRS = shape_of(missing=some(shape_of(reservation=NUMBER, sentence=NUMBER), 0, 4))
PLACES = shape_of(places=some(TEXT, 0, 3))
# the ways a sentence can say more than its place in the source, and the odds from which on it does (114 sentences of 6 stories read by hand:
# the first four are far from zero either way, the last one is a feeling and has to be sure)
STRONGER = {'as_duty': 2.0, 'as_done': 2.0, 'as_rule': 2.0, 'as_several': 2.0, 'as_more': 8.0}
CHART = shape_of(caption=TEXT, by=TEXT, rows=some(shape_of(label=TEXT, value=TEXT), 0, 6))
PRAISE = re.compile(r'(?i)\b(?:\w{3,}er than|better|best|most \w+|faster|fastest|cheaper|stronger|leading|state[- ]of[- ]the[- ]art|outperform\w*|beats?|surpass\w*|improv\w*|record|first|up to|times|\d+(?:\.\d+)?x|reduc\w+|lower\w*|higher|sav(?:es?|ing)|'
                    r'efficien\w*|accura\w*|reliab\w*|quality|scores?|reach(?:es)?|solves?|\d+(?:\.\d+)?%|powerful|secure|safe\w*|quick\w*|less|fewer|more)\b')
SPOKEN = re.compile(r'(?i)\b(?:according to|says?|said|reports?|reported|by (?:its|their) own|claims?|states?|measured|lists?|calls?|describes?|writes?|names?|promises|expects?|plans?)\b')
AD = re.compile(r'(?i)\b(?:seamless(?:ly)?|cutting[- ]edge|revolution\w*|game[- ]chang\w+|unlock\w*|unleash\w*|supercharg\w*|groundbreaking|world[- ]class|next[- ]generation|empower\w*|effortless\w*|elevate\w*|transformative|breakthrough)\b')
COMMAND = re.compile(r'(?m)(?:^|[\s`$])(?:pip3? install|uv pip|uv add|npm (?:i|install)|npx |docker (?:run|pull)|ollama (?:run|pull)|brew install|curl -|vllm serve|git clone|hf download)\b')
WEAK = re.compile(r'(?i)^\W*(?:the )?[\w.’\'-]+(?: [A-Z][\w.’\'-]*)* (?:releases?|launche?s?|introduces?|announces?|unveils?)\b')
AMOUNT = re.compile(r'^([^\d]{0,3})(\d{1,3}(?:,\d{3})+|\d+)(\.\d+)?\s*([^\d]{0,16})$')
DUTY = re.compile(r"(?i)(?<!\bmay )(?<!\bmight )(?<!\bcould )\b(?:must|ha(?:ve|s) to|needs? to)\b")
OWN = re.compile(r'(?i)\b(?:the|this|its|their) (?:new |latest )?(?:models?|company|system|tool|product|version|release|update|announcement)\b')
WHOSE = re.compile(r'(?:A|An|The) (?:AI |new )?(?:model|system|tool|platform|service|assistant)\b')      # “A model checks the input …”: whose?
IN_GENERAL = re.compile(r'(?i)\b(?:such|usual(?:ly)?|typical(?:ly)?|in general|general(?:ly)?|often|normally|commonly|most|like this|of this kind)\b')
DANGLES = re.compile(r'(?:It|Its|They|Their|Them|This|That|These|Those|Such|He|She|Then|Instead|Otherwise|However|Therefore)\b')
HEDGE_BEFORE = re.compile(r'(?i)\b(more than|less than|fewer than|at least|at most|up to|over|under|nearly|almost|about|around|roughly|approximately|~)\s*(?:the |an? )?$')
NUM = re.compile(r'(?<![\w.,$€£-])(?!(?:19|20)\d\d\b)(?:[$€£]\d+(?:,\d{3})*(?:\.\d+)?|\d+(?:,\d{3})*(?:\.\d+)?(?:%|[xBMK]\b)|\d+(?:,\d{3})+|\d\d+(?:\.\d+)?|\d\.\d+)(?!\w|[.,]\d)')
LATER = re.compile(r"(?i)\b(?:coming|soon|planned|plans?|will|later|not yet|upcoming|future|follows?|when it arrives|once)\b")
VERB = re.compile(r'\b[a-z]{2,}(?:s|es)\b|\b(?:can|now|is|are|has|have|get|let|make|run|will|must|may|start|need|cost)\b')


def words(text):
    return len(re.findall(r"[^\s]*\w[^\s]*", text))


def voices(sources):
    """Who speaks, said to the model in front of everything."""
    first = sources[0]
    rest = [s['publisher'] for s in sources[1:]]
    say = {'partner': '%s publishes it. It is a partner that offers the thing of another company: what it says are the words of %s, not of the maker. The story names the maker once in what_is_new, and in cover_company.',
           'regulator': '%s publishes it, an authority or a public body.'}.get(first['role'], '%s publishes it.')
    out = say.replace('%s', first['publisher'])
    return out + (' Further sources: %s.' % ', '.join(dict.fromkeys(rest)) if rest else '')


class Writer:
    def __init__(self, model, checks, payload, set_phase=lambda phase: None):
        """checks: page_reference of the contract. payload: what the server gave for this article."""
        self.model, self.ref, self.set_phase = model, checks, set_phase
        self.input, self.last = payload['input'], payload['last_headlines']
        self.sources = self.input['evidence_snapshot']['sources']
        self.kind = self.input['brief']['kind'] if self.input['brief']['kind'] in KINDS else 'product'
        self.subject = self.input['brief']['subject'] or self.sources[0]['title']
        self.prompts = prompts_of(Path(__file__).with_name('writer.txt'))
        self.full = self.text_of(self.sources)
        self.src = checks.Source(self.full)
        self.partner = self.sources[0]['role'] == 'partner'
        self.said = sum(words(s['text']) for s in self.sources if not s['supplementary'])
        self.rich = self.said >= RICH
        says = {}
        for m in NUM.finditer(self.full):
            hedge = HEDGE_BEFORE.search(self.full[max(0, m.start() - 24):m.start()])
            says.setdefault(m[0], set()).add(hedge[1].lower().replace('~', 'about') if hedge else '')
        self.hedged = {number: min(x) for number, x in says.items() if '' not in x}
        self.marks, self.lost = [], set()                # lost: paragraphs a sentence was taken out of

    # ------------------------------------------------------------ the source
    @staticmethod
    def text_of(sources):
        return '\n\n'.join('=== %s: %s, published %s ===\n%s' % (s['publisher'], s['title'], s['published_at'], s['text']) for s in sources)

    def fitting(self, room):
        """The sources in so many tokens. A longer one loses lines of its last third first: an announcement begins with the news, and
        tables of data stand at its end."""
        if tokens(self.full) <= room:
            return self.full
        cut = []
        share = room / max(1, tokens(self.full))
        for s in self.sources:
            lines, out, used, budget = s['text'].split('\n'), [], 0, max(200, int(tokens(s['text']) * share) - 60)
            tail, back = [], 0
            for line in reversed(lines):                 # the last quarter of the room is for the end of the text
                need = tokens(line) + 1
                if back + need > budget // 4:
                    break
                tail.insert(0, line)
                back += need
            for line in lines[:len(lines) - len(tail)]:
                need = tokens(line) + 1
                if used + need > budget - back:
                    out.append('[…]')
                    break
                out.append(line)
                used += need
            cut.append(dict(s, text='\n'.join(out + tail)))
        return self.text_of(cut)

    # ------------------------------------------------------------ questions
    def ask(self, name, **parts):
        limit, text = self.prompts[name]
        return limit, self.head + '\n\n' + fill(text, **parts)

    def yes(self, name, **parts):
        return self.model.yes('verify', self.ask(name, **parts)[1])

    def json(self, name, shape, heat=0.0, turn=0, stage='draft', **parts):
        limit, question = self.ask(name, **parts)
        return self.model.json(stage, question, limit, shape, heat, turn)

    def told(self, name, heat=0.0, turn=0, **parts):
        limit, question = self.ask(name, **parts)
        return plain_words(clean(self.model.text('draft', question, limit, heat, turn)).strip('“”"'))

    # ------------------------------------------------------------ the story
    def run(self):
        self.set_phase('draft')
        say = voices(self.sources)
        frame = {'subject': self.subject, 'voices': say}
        self.source = self.fitting(CONTEXT - 6200)       # what every small question has in front
        self.head = fill(self.prompts['source'][1], source=self.source, **frame)
        self.facts = self.json('facts', FACTS_SHAPE) or {'news': self.subject, 'how': '', 'figures': [], 'limits': [], 'claims': [], 'open': []}
        drafts = [d for d in (self.draft(n) for n in range(DRAFTS)) if d]
        if not drafts:
            raise PipelineFailed('MODEL_OUTPUT_INVALID', 'draft', True, self.model.diagnostics())
        self.set_phase('verify')
        judged = [(self.weight(self.findings(d)), abs(self.count(d) - self.goal()) / 1000, n, d) for n, d in enumerate(drafts)]
        doc = min(judged, key=lambda x: x[:3])[3]
        self.mend_all(doc)
        self.no_echo(doc)
        self.heal(doc)
        self.fill_up(doc)
        self.unknown(doc)
        self.reserve(doc)
        self.hold(doc)
        self.headline(doc)
        self.beside(doc)
        self.hedge(doc)
        self.fit(doc)
        self.last_look(doc)
        self.model.save()
        return self.document(doc)

    def goal(self):
        return FULL if self.rich else max(130, min(FULL - 60, int(self.said * 0.85)))

    def draft(self, turn):
        """The whole page. The question holds the source once: the examples and the rules stand around it."""
        more = SECTIONS[self.kind]
        size = 'full' if self.rich else 'short'
        shape = {'headline': TEXT, 'dek': TOLD, 'short_version': some(TOLD, 3, 3), 'what_is_new': some(TOLD, 2 if self.rich else 1, 3 if self.rich else 2), 'why_it_matters': some(TOLD, 1, 2)}
        shape |= {k: some(TOLD, 0, 1) for k in more}
        shape |= {'unknowns': some(TOLD, 1, 2), 'topic': {'type': 'string', 'enum': [t for t in TOPICS if t != 'regulation' or self.kind == 'regulation']}, 'cover_company': TEXT, 'cover_product': TEXT, 'cover_line': TEXT}
        limit, text = self.prompts['page']
        facts = [self.facts['news'], self.facts['how'], *self.facts['figures'], *('Reservation: ' + x for x in self.facts['limits']), *('Own words of the company: ' + x for x in self.facts['claims']), *('Not said: ' + x for x in self.facts['open'])]
        own = self.input['brief'].get('owner_words')
        parts = {'general': self.prompts['general_works' if 'how_it_works' in more else 'general'][1], 'size': fill(self.prompts['size_' + size][1], count=str(self.goal())), 'paragraphs': self.prompts['paragraphs_' + size][1],
                 'sections': '\n'.join(self.prompts[k][1] for k in more), 'facts': '\n'.join('- ' + x for x in facts if x), 'headlines': self.headlines(), 'wish': '\n\n' + fill(self.prompts['wish'][1], words=own) if own else ''}
        room = CONTEXT - limit - 150 - tokens(fill(text, source='', **parts))
        question = fill(text, source=self.fitting(room), **parts)
        got = self.model.json('draft', question, limit, shape_of(**shape), 0.3 + 0.2 * turn, turn)
        return self.tidy(dict(got, kind=self.kind)) if got else None

    def headlines(self):
        return '\n'.join('- ' + x for x in self.last) or '(none yet)'

    def tidy(self, doc):
        for k, v in doc.items():
            if isinstance(v, list):
                doc[k] = [x for x in (plain_words(clean(t)) for t in v) if words(x) > 2]
            elif isinstance(v, str):
                doc[k] = plain_words(clean(v)).strip()
        for k in ('headline', 'cover_company', 'cover_product', 'cover_line'):
            doc[k] = doc[k].rstrip('. ')
        return doc

    # ------------------------------------------------------------ places and sentences
    def places(self, doc, short=True):
        """[(place, text)] in the order of the page."""
        out = [(k, doc[k]) for k in ONE if doc.get(k)]
        for k in (*LISTS, *SECTIONS[self.kind], 'unknowns'):
            out += [('%s/%d' % (k, n), t) for n, t in enumerate(doc.get(k) or [])] if short or k != 'short_version' else []
        return out

    def count(self, doc):
        return sum(words(t) for place, t in self.places(doc) if place != 'headline')

    def view(self, doc, *without):
        return '\n'.join(t for place, t in self.places(doc) if place.split('/')[0] not in without)

    def by_code(self, place, text, copied=True):
        """What differs from the source, found by the checks of the contract; a general paragraph may name a technology."""
        general = place.startswith(('what_is_new', 'how_it_works', 'term'))
        found = self.ref.check({'explanation' if general else 'headline' if place in ('headline', 'cover_line') else 'what_happened': text if place in ('headline', 'cover_line') and not general else [text]}, self.src)
        return [x for x in found if copied or x['kind'] != 'copied']

    # ------------------------------------------------------------ the check
    def findings(self, doc):
        out = []
        for place, text in self.places(doc):
            before = ''
            for sentence in self.ref.sentences(text):
                f = self.finding(place, before, sentence)
                if f:
                    out.append(dict(f, place=place, before=before, sentence=sentence))
                before = sentence
        return out

    def finding(self, place, before, sentence):
        """What is wrong with this sentence, the gravest thing first; None if nothing is."""
        part = place.split('/')[0]
        code = self.by_code(place, sentence)
        wrong = [x for x in code if x['kind'] != 'copied']
        if wrong:
            return {'code': 'UNCONFIRMED', 'why': self.prompts['why_wrong'][1] + ' (%s)' % ', '.join(dict.fromkeys(x['what'] for x in wrong)), 'weight': 4}
        ad = AD.search(sentence)
        if ad:
            return {'code': 'AD', 'why': fill(self.prompts['why_ad'][1], run=ad[0]), 'weight': 1}
        if part == 'unknowns':
            return {'code': 'UNCONFIRMED', 'why': self.prompts['why_wrong'][1], 'weight': 3} if self.yes('answered', sentence=sentence) > SURE else None
        if part in ('what_is_new', 'how_it_works') and self.general(before, sentence):
            if not self.right(before, sentence):
                return {'code': 'UNCONFIRMED', 'why': self.prompts['why_general'][1], 'weight': 2}
            return None if not WHOSE.match(sentence) or IN_GENERAL.search(sentence) or before and self.general('', before) else {'code': 'WHOSE', 'why': self.prompts['why_whose'][1], 'weight': 1}
        if self.partner and part in LISTS and self.yes('is_platform', sentence=sentence) > DOUBT:
            return {'code': 'PLATFORM', 'why': self.prompts['why_platform'][1], 'weight': 2}
        if DUTY.search(sentence) and self.yes('is_duty', sentence=sentence) < DOUBT:      # asked by itself: “borne out” is sure of a “must” the source has as advice
            return {'code': 'DUTY', 'why': self.prompts['why_duty'][1], 'weight': 2}
        holds, fix = self.yes('borne_out', sentence=sentence), self.yes('to_correct', before=before or '(nothing)', sentence=sentence)
        if part == 'why_it_matters' and holds < SURE:
            if self.yes('follows', before=before or '(nothing)', sentence=sentence) < DOUBT:
                return {'code': 'UNCONFIRMED', 'why': self.prompts['why_follows'][1], 'weight': 2}
        elif holds < DOUBT or fix > SURE or holds < SURE and fix > DOUBT:
            return {'code': 'UNCONFIRMED', 'why': self.prompts['why_wrong'][1], 'weight': 3}
        if self.praise(before, sentence):
            return {'code': 'CLAIM', 'why': self.prompts['why_praise'][1], 'weight': 2}
        copied = next((x for x in code if x['kind'] == 'copied'), None)
        if copied:
            return {'code': 'COPIED', 'why': fill(self.prompts['why_copied'][1], run=copied['what']), 'weight': 1}
        return None

    def general(self, before, sentence):
        """Only about the technology. “This lets the model find …” is about the product, unless the sentence before it was general too."""
        if OWN.search(sentence) and not (before and self.general('', before)):
            return False
        return self.yes('is_general', sentence=sentence) > DOUBT

    def right(self, before, sentence):
        """Without the source: only the technology counts."""
        return self.model.yes('verify', fill(self.prompts['is_right'][1], before=before or '(nothing)', sentence=sentence)) > DOUBT

    def praise(self, before, sentence):
        if not PRAISE.search(sentence) or SPOKEN.search(sentence):
            return False
        return self.yes('own_praise', before=before or '(nothing)', sentence=sentence) > DOUBT

    @staticmethod
    def weight(found):
        return sum(x['weight'] for x in found)

    # ------------------------------------------------------------ mending
    def mend_all(self, doc):
        for _round in range(TRIES):
            found = self.findings(doc)
            if not found:
                return
            for f in found:
                self.mend(doc, f)

    def mend(self, doc, f):
        """The sentence told anew; when no new one passes it goes, and when the page needs it, it stays with a mark."""
        if not self.stands(doc, f['place'], f['sentence']):
            return
        shape = {'headline': 'up to 12 words with a verb and the name of the thing, no full stop'}.get(f['place'], 'about as long as SENTENCE or shorter')
        new = ''
        for turn in range(TRIES):
            new = self.told('mend', 0.3 * turn, turn, before=f['before'] or '(nothing)', sentence=f['sentence'], why=f['why'], shape=shape)
            if not new or new.upper().startswith('NOTHING'):
                break
            if self.good(f['place'], f['before'], new):
                self.replace(doc, f['place'], f['sentence'], new.rstrip('. ') if f['place'] == 'headline' else new)
                return
        if f['code'] in ('COPIED', 'WHOSE'):
            return                                       # true, only not said well: the server shows it to nobody as a mistake
        if self.can_go(doc, f['place'], f['sentence']):
            self.replace(doc, f['place'], f['sentence'], '')
        else:
            self.mark(f['code'], f['place'], f['sentence'], f['why'])

    def good(self, place, before, text):
        for sentence in self.ref.sentences(text):
            f = self.finding(place, before, sentence)
            if f and f['code'] not in ('COPIED', 'WHOSE'):
                return False
            before = sentence
        return True

    def stands(self, doc, place, sentence):
        return sentence in self.get(doc, place)

    @staticmethod
    def get(doc, place):
        key, *n = place.split('/')
        v = doc.get(key, '')
        return v if not n else v[int(n[0])] if int(n[0]) < len(v) else ''

    def replace(self, doc, place, old, new):
        key, *n = place.split('/')
        text = re.sub(r'\s+', ' ', self.get(doc, place).replace(old, new, 1)).strip()
        if n and text and (not new or self.get(doc, place) in self.lost):
            self.lost.add(text)
        if n:
            doc[key][int(n[0])] = text                   # an emptied paragraph keeps its number until the round is over (sweep)
        else:
            doc[key] = text

    def can_go(self, doc, place, sentence):
        key = place.split('/')[0]
        if key in ('headline', 'short_version'):
            return False
        left = [t.replace(sentence, '') for t in (doc[key] if isinstance(doc[key], list) else [doc[key]])]
        return key in SECTIONS[self.kind] or any(words(t) > (12 if key in ('what_is_new', 'why_it_matters') else 4) for t in left)

    def mark(self, code, place, text, why):
        code = code if code in ('CLAIM', 'CAVEAT') or code.lower() in STRONGER else 'UNCONFIRMED'
        if not any(m['text'] == text for m in self.marks):
            self.marks.append({'code': code, 'place': place, 'text': text, 'why': why[:390]})

    def sweep(self, doc):
        for k in (*LISTS, *SECTIONS[self.kind], 'unknowns'):
            doc[k] = [t for t in doc.get(k) or [] if words(t) > 2]

    # ------------------------------------------------------------ what a whole page needs
    def fill_up(self, doc):
        """A source with enough to say gets a story of at least LEAST words."""
        self.sweep(doc)
        for turn, (place, what) in enumerate((('what_is_new', 'more_new'), ('why_it_matters', 'more_why'), ('what_is_new', 'more_new'))):
            if not self.rich or self.count(doc) >= LEAST or len(doc[place]) >= 4 - (place == 'why_it_matters'):
                continue
            new = self.told('more', 0.3, turn, page=self.view(doc), place=place, what=self.prompts[what][1])
            if not new or new.upper().startswith('NOTHING'):
                continue
            kept, before = [], ''
            for s in self.ref.sentences(new):
                if self.good(place, before, s) and self.yes('again', before=self.view(doc, 'short_version'), sentence=s) < SURE:
                    kept.append(s)
                    before = s
            if words(' '.join(kept)) >= 20:
                doc[place].append(' '.join(kept))

    def heal(self, doc):
        """A paragraph that lost a sentence still has to read on: “these devices” needs its devices."""
        for place, text in self.places(doc):
            if text not in self.lost or place.startswith(('unknowns', 'short_version')) or not DANGLES.match(text) and self.yes('reads_on', paragraph=text) > DOUBT:
                continue
            for turn in range(TRIES):
                new = self.told('heal', 0.3 * turn, turn, paragraph=text)
                if new and not DANGLES.match(new) and self.good(place, '', new) and self.yes('reads_on', paragraph=new) > DOUBT:
                    self.replace(doc, place, text, new)
                    break
            else:
                if DANGLES.match(text) and self.can_go(doc, place, text):
                    self.replace(doc, place, text, '')   # what it speaks of is gone, and nobody can follow the rest
        self.sweep(doc)

    def no_echo(self, doc):
        """A sentence that only says again what stands above it goes, except from the three points of the short version."""
        above = [doc['dek']]
        for place, text in self.places(doc, short=False):
            if place in ONE:
                continue
            for s in self.ref.sentences(text):
                if place.startswith(('unknowns', 'what_is_new/0')):
                    above.append(s)
                    continue
                if (any(alike(s, x, 3, 0.6) for x in above) or self.yes('again', before=' '.join(above), sentence=s) > SURE) and self.can_go(doc, place, s):
                    self.replace(doc, place, s, '')
                else:
                    above.append(s)
        self.sweep(doc)

    def hedge(self, doc):
        """“More than”, “nearly”, “up to”: a number the source never gives without such a word does not stand without it here."""
        for place, text in self.places(doc):
            new = NUM.sub(lambda m: m[0] if m[0] not in self.hedged or HEDGE_BEFORE.search(text[:m.start()]) else self.hedged[m[0]] + ' ' + m[0], text)
            if new != text and place != 'headline' and len(new) <= SIZES.get(place.split('/')[0], LONG):
                self.replace(doc, place, text, new[0].upper() + new[1:])

    def unknown(self, doc):
        """What is open must be open, and somebody must want to know it."""
        doc['unknowns'] = [t for t in doc['unknowns'] if all(self.finding('unknowns', '', s) is None for s in self.ref.sentences(t)) and self.yes('asked', sentence=t) > DOUBT]
        for turn in range(3):
            if doc['unknowns']:
                return
            t = self.told('unknown', 0.3 * turn, turn, page=self.view(doc))
            if t and self.finding('unknowns', '', t) is None and (turn == 2 or self.yes('asked', sentence=t) > DOUBT):
                doc['unknowns'] = [t]
        if not doc['unknowns']:
            doc['unknowns'] = ['The announcement does not say what happens next.']

    def reserve(self, doc):
        """The reservations of the source: a sentence that needs one gets it."""
        if not self.facts['limits']:
            return
        lines = [(place, s) for place, text in self.places(doc) for s in self.ref.sentences(text) if not place.startswith('unknowns')]
        numbered = lambda rows: '\n'.join('%d. %s' % (n, x) for n, x in enumerate(rows, 1))      # noqa: E731
        got = self.json('limits', PAIRS, stage='verify', page=numbered(s for _p, s in lines), limits=numbered(self.facts['limits'])) or {'missing': []}
        # What only comes later is the gravest: every sentence is held against it, not only those the list above names.
        soon = [n for n, x in enumerate(self.facts['limits'], 1) if LATER.search(x)]
        pairs = [{'reservation': r, 'sentence': n} for n, (_p, s) in enumerate(lines, 1) if not LATER.search(s) for r in soon if self.yes('restricted', sentence=s, limit=self.facts['limits'][r - 1]) > SURE]
        for x in pairs + [x for x in got['missing'] if x not in pairs]:
            if not (0 < x['sentence'] <= len(lines) and 0 < x['reservation'] <= len(self.facts['limits'])):
                continue
            (place, s), limit = lines[x['sentence'] - 1], self.facts['limits'][x['reservation'] - 1]
            if not self.stands(doc, place, s) or x not in pairs and self.yes('restricted', sentence=self.get(doc, place), limit=limit) < DOUBT:
                continue
            before = self.get(doc, place).split(s)[0].strip()
            why = fill(self.prompts['why_limit'][1], limit=limit)
            for turn in range(TRIES):
                new = self.told('mend', 0.3 * turn, turn, before=before or '(nothing)', sentence=s, why=why, shape='as short as SENTENCE, with the reservation in it' + (', up to 12 words, no full stop' if place == 'headline' else ''))
                if new and not new.upper().startswith('NOTHING') and self.good(place, before, new) and self.yes('restricted', sentence=new, limit=limit) < DOUBT:
                    self.replace(doc, place, s, new.rstrip('. ') if place == 'headline' else new)
                    break
            else:
                self.mark('CAVEAT', place, s, limit)

    # ------------------------------------------------------------ as strong as the source, and no stronger
    def passage(self, sentence):
        """(the words of the source a sentence rests on, each with the whole of its line; the words alone; who says them). A yes or no does not see that
        an advice has become a duty; next to the words themselves it does. Three empty texts if the model points to nothing that is there."""
        for turn in range(TRIES):
            got = self.json('places', PLACES, 0.3 * turn, turn, stage='verify', sentence=sentence) or {'places': []}
            found = [x for x in dict.fromkeys(self.line_of(clean(p)) for p in got['places']) if x[0]]
            if found:
                shown, words_alone, who = zip(*found)
                return ' […] '.join(dict.fromkeys(shown)), ' […] '.join(dict.fromkeys(words_alone)), ' and '.join(dict.fromkeys(who))
        return '', '', ''

    def line_of(self, place):
        """(the line of the source with these words, no more than PASSAGE words of it; these words as they stand there; who published it)."""
        want, lines, who, best = re.findall(r'\w+', place.lower()), self.full.split('\n'), '', None
        for at, line in enumerate(lines if len(want) > 1 else ()):
            who = next((s['publisher'] for s in self.sources if line.startswith('=== %s: ' % s['publisher'])), who)
            spans = [(m[0].lower(), m.start(), m.end()) for m in re.finditer(r'\w+', line)]
            if spans:                                    # one word the model has misspelled does not lose the place: the longest run counts
                run = SequenceMatcher(None, [w for w, _a, _b in spans], want, autojunk=False).find_longest_match()
                if run.size > (best[0] if best else max(1, min(len(want) - 1, max(5, len(want) // 2)))):
                    best = run.size, run.a, at, line, spans, who
        if not best:
            return '', '', ''
        size, i, at, line, spans, who = best
        room = max(0, PASSAGE - size) // 2
        first, last = max(0, i - room), min(len(spans), i + size + room) - 1
        whole = clean(('… ' if first else '') + line[0 if not first else spans[first][1]:len(line) if last == len(spans) - 1 else spans[last][2]] + (' …' if last < len(spans) - 1 else ''))
        return self.above(lines, at) + whole, clean(line[spans[i][1]:spans[i + size - 1][2]]), who

    @staticmethod
    def above(lines, at):
        """What a line stands under: the head of its table or the heading of its part. Without it a price has no model."""
        if lines[at].startswith('|'):
            head = at
            while head and lines[head - 1].startswith('|'):
                head -= 1
            return clean(lines[head]) + ' … ' if head < at else ''
        head = next((lines[i] for i in range(at - 1, -1, -1) if re.match(r'#+ |===', lines[i]) or lines[i].strip() and len(lines[i].split()) <= HEADLINE and not re.search(r'[.!?:|]\s*$|^[-|]|\b20\d\d\b', lines[i])), '')
        return '' if not head or head.startswith('===') else '%s: ' % clean(re.sub(r'^#+ ', '', head))

    def stronger(self, place, before, sentence, known=None):
        """What the sentence makes of its place in the source, None if no more than stands there. What only follows from the news has no
        place of its own; a sentence about the technology has none either. known: the place, for a sentence told anew from it."""
        part = place.split('/')[0]
        if part == 'unknowns' or part in ('what_is_new', 'how_it_works') and self.general(before, sentence):
            return None
        passage, words_alone, who = known or self.passage(sentence)
        if not passage:
            return None if part == 'why_it_matters' else {'code': 'UNCONFIRMED', 'why': self.prompts['why_wrong'][1], 'say': '', 'known': None}
        for how, odds in STRONGER.items():
            if self.model.yes('verify', fill(self.prompts[how][1], passage=passage, sentence=sentence, subject=self.subject, publisher=who)) > odds:
                return {'code': how.upper(), 'why': fill(self.prompts['why_stronger'][1], passage=passage, how=self.prompts['how_' + how][1]), 'say': words_alone, 'known': (passage, words_alone, who)}
        return None

    def hold(self, doc):
        """Every sentence next to its place in the source. One that says more is told anew; what stays stronger keeps a mark with that place."""
        for place, text in self.places(doc):
            before = ''
            for sentence in self.ref.sentences(text) if place != 'headline' else ():
                self.weaken(doc, place, before, sentence)
                before = sentence
        self.sweep(doc)

    def weaken(self, doc, place, before, sentence):
        f = self.stronger(place, before, sentence)
        if not f:
            return
        for turn in range(TRIES):
            new = self.told('mend', 0.3 * turn, turn, before=before or '(nothing)', sentence=sentence, why=f['why'], shape='about as long as SENTENCE or shorter')
            if new and not new.upper().startswith('NOTHING') and self.good(place, before, new) and not any(self.stronger(place, before, s, f['known']) for s in self.ref.sentences(new)):
                self.replace(doc, place, sentence, new)
                return
        self.mark(f['code'], place, sentence, f['say'])

    # ------------------------------------------------------------ the headline
    def headline(self, doc):
        """The best of seven that says the news with a verb, names the thing and begins like none of the last ones."""
        got = self.json('headlines', shape_of(lines=some(TEXT, 6, 6)), 0.5, page=self.view(doc), headlines=self.headlines()) or {'lines': []}
        lines = [x for x in dict.fromkeys(clean(t).strip('“”"').rstrip('. ') for t in [*got['lines'], doc['headline']]) if self.is_headline(doc, x)]
        fresh = [x for x in lines if not self.begins_like_another(x)]
        lines = [x for x in fresh or lines if x == doc['headline'] and not any(m['place'] == 'headline' for m in self.marks) or self.good('headline', '', x)]
        if not lines:
            return
        self.marks = [m for m in self.marks if m['place'] != 'headline']
        first, f = '', None
        while lines:
            best = self.json('headline', shape_of(best=NUMBER), lines='\n'.join('%d. %s' % (n, x) for n, x in enumerate(lines, 1)))
            doc['headline'] = lines.pop(best['best'] - 1 if best and 0 < best['best'] <= len(lines) else 0)
            f = self.stronger('headline', '', doc['headline'])
            if not f:
                return
            first = first or (doc['headline'], f)
        doc['headline'], f = first                       # each of them says more than the source: the best one, and the owner hears of it
        self.mark(f['code'], 'headline', doc['headline'], f['say'])

    def is_headline(self, doc, line):
        name = [w for w in re.findall(r'[\w.]+', doc['cover_product'] + ' ' + doc['cover_company']) if len(w) > 2 and w[0].isupper() or any(c.isdigit() for c in w)]
        return 4 <= words(line) <= HEADLINE and len(line) <= SIZES['headline'] and not re.search(r'[?:]', line) and bool(VERB.search(line)) and any(w.lower() in line.lower() for w in name) and not AD.search(line)

    def begins_like_another(self, line):
        first = re.findall(r"[\w'’.-]+", line.lower())
        for other in self.last:
            old = re.findall(r"[\w'’.-]+", other.lower())
            if old and first and old[0] == first[0]:
                return True
        return bool(WEAK.match(line))

    # ------------------------------------------------------------ beside the text
    def beside(self, doc):
        doc['key_facts'] = self.table(doc)
        maker = next((r['value'] for r in doc['key_facts'] if r['name'] == 'Maker'), '')
        if maker and len(maker) <= SIZES['cover_company']:
            doc['cover_company'] = maker                 # the partner that offers a model has not made it
        doc['chart'] = self.chart() if 'the_numbers' in SECTIONS[self.kind] else {'caption': '', 'by': '', 'rows': []}
        doc['commands'] = self.commands() if 'how_to_try' in SECTIONS[self.kind] and COMMAND.search(self.full) else ''
        doc['term_name'], doc['term_text'] = self.term(doc)

    def table(self, doc):
        names = FACTS[self.kind]
        if self.kind == 'regulation':                    # a project or a statement is no law
            got = self.json('rule_or_plan', shape_of(what={'type': 'string', 'enum': [*NEWS_OF_RULES]}), stage='verify') or {'what': 'Law'}
            names = [n for n in names if n not in NEWS_OF_RULES or n == got['what']]
        means = {line.split(':')[0]: line.split(': ', 1)[1] for line in self.prompts['rows'][1].split('\n')}
        keys = {re.sub(r'\W+', '_', n).lower(): n for n in names}
        got = self.json('table', shape_of(**{k: TEXT for k in keys}), stage='verify', rows='\n'.join('%s (%s): %s' % (k, n, means[n]) for k, n in keys.items()), subject=self.subject) or {}
        out = []
        for k, n in keys.items():
            v = clean(got.get(k, '')).rstrip('. ')
            if not v or len(v) > 90 or re.match(r'(?i)(?:none|n/?a|unknown|not (?:specified|stated|mentioned|given|available)|empty|-+)\b', v):
                continue
            if [x for x in self.by_code('key_facts', v, copied=False) if x['kind'] != 'quote'] or self.yes('is_row', row=n, value=v, subject=self.subject, means='%s means: %s.' % (n, means[n])) < DOUBT:
                continue
            out.append({'name': n, 'value': v})
        if not out:                                      # the page needs one row: who made it is always known
            out.append({'name': {'regulation': 'Body', 'research': 'Authors/Lab', 'pricing': 'Product'}.get(self.kind, 'Maker'), 'value': doc['cover_company'] or self.sources[0]['publisher']})
        return out

    def chart(self):
        none = {'caption': '', 'by': '', 'rows': []}
        got = self.json('chart', CHART, stage='verify', subject=self.subject)
        if not got or not clean(got['caption']) or not clean(got['by']):
            return none
        caption, by, rows, units = clean(got['caption']).rstrip('. ')[:120], clean(got['by'])[:80], [], set()
        for x in got['rows']:
            label, value = clean(x['label'])[:60], clean(x['value'])[:30]
            m = AMOUNT.match(value)
            if not label or not m or self.by_code('chart', label + ' ' + value, copied=False) or any(label == r['label'] for r in rows) or self.yes('is_bar', caption=caption, label=label, value=value) < SURE:
                continue
            rows.append({'label': label, 'value': value})
            units.add((m[1].strip(), m[4].strip().lower()))
        if len({r['value'] for r in rows}) < 2 or len(units) != 1 or self.by_code('chart', caption, copied=False):
            return none
        return {'caption': caption, 'by': by, 'rows': rows}

    def commands(self):
        got = self.json('commands', shape_of(command={'type': 'string'}), stage='verify', subject=self.subject)
        text = (got or {}).get('command', '').strip().strip('`')
        lines = [re.sub(r'^\s*[$>#] ?', '', x).rstrip() for x in text.split('\n') if x.strip()][:3]
        flat = lambda t: re.sub(r'\s+', ' ', t)      # noqa: E731
        return '\n'.join(lines) if lines and len(text) <= 480 and all(flat(x) in flat(self.full) for x in lines) and COMMAND.search('\n'.join(lines)) else ''

    def term(self, doc):
        page = self.view(doc)
        for turn in range(TRIES):
            got = self.json('term', shape_of(term=TEXT, means=TEXT), 0.2 * turn, turn, page=page)
            name, means = (clean(got['term']).rstrip('. '), clean(got['means'])) if got else ('', '')
            if not name or not means:
                return '', ''
            if name.lower() in page.lower() and len(name) <= 60 and len(means) <= 320 and 1 <= len(self.ref.sentences(means)) <= 2 and not [x for x in self.by_code('term', means, copied=False) if x['kind'] in ('number', 'version', 'date')] \
                    and self.model.yes('verify', fill(self.prompts['is_term'][1], term=name, means=means)) > DOUBT:
                return name[0].upper() + name[1:], means if means[-1] in '.!”' else means + '.'
        return '', ''

    # ------------------------------------------------------------ the last hand
    def fit(self, doc):
        """Every text in the characters its place has, and the page not longer than MOST words."""
        for place, text in self.places(doc) + [(k, doc[k]) for k in ('cover_line', 'cover_product', 'cover_company')]:
            key = place.split('/')[0]
            room = SIZES.get(key, LONG)
            for turn in range(TRIES):
                if len(text) <= room:
                    break
                new = self.told('shorter', 0.3 * turn, turn, told=text, room=str(int(room / 7)), shape='one or more full sentences' if key not in ('headline', 'cover_line', 'cover_product', 'cover_company') else 'no full stop')
                if new and len(new) < len(text) and self.good(place, '', new):
                    self.replace(doc, place, text, new)
                    text = new
            if len(text) > room:
                self.replace(doc, place, text, text[:room].rsplit(' ', 1)[0])
        while self.count(doc) > MOST + 30:               # the last sentence of the longest section goes, then of the news
            where = [(place, self.ref.sentences(t)) for place, t in self.places(doc) if place.split('/')[0] in (*SECTIONS[self.kind], 'why_it_matters', 'what_is_new')]
            place, many = max((x for x in where if len(x[1]) > 2), key=lambda x: words(' '.join(x[1])), default=(None, None))
            if place is None:
                break
            self.replace(doc, place, many[-1], '')

    def last_look(self, doc):
        if [x for x in self.by_code('cover_line', doc['cover_line'], copied=False)] or any(self.yes('restricted', sentence=doc['cover_line'], limit=x) > SURE for x in self.facts['limits'] if LATER.search(x)) or self.yes('borne_out', sentence=doc['cover_line']) < DOUBT or AD.search(doc['cover_line']):
            line = next((clean(t).rstrip('. ') for t in self.facts['figures'] if len(clean(t)) <= 60), '') or doc['cover_product']
            doc['cover_line'] = line
        self.sweep(doc)
        texts = dict(self.places(doc))
        self.marks = [m for m in self.marks if m['text'] in texts.get(m['place'], '')] + [dict(m, place=next(p for p, t in texts.items() if m['text'] in t)) for m in self.marks
                                                                                            if m['text'] not in texts.get(m['place'], '') and any(m['text'] in t for t in texts.values())]

    def document(self, doc):
        out = {'schema': SCHEMA, 'language': 'en', 'type': self.kind, 'topic': doc['topic'], 'headline': doc['headline'], 'dek': doc['dek'], 'short_version': doc['short_version'], 'what_is_new': doc['what_is_new'], 'why_it_matters': doc['why_it_matters']}
        out |= {k: doc.get(k) or [] for k in SECTIONS[self.kind]}
        out |= {'unknowns': doc['unknowns'], 'key_facts': doc['key_facts'], 'term_name': doc['term_name'], 'term_text': doc['term_text'], 'cover_company': doc['cover_company'], 'cover_product': doc['cover_product'], 'cover_line': doc['cover_line'],
                'commands': doc['commands'], 'chart_caption': doc['chart']['caption'], 'chart_by': doc['chart']['by'], 'chart_rows': doc['chart']['rows'], 'source_ids': [s['id'] for s in self.sources], 'marks': self.marks}
        return out

    def provenance(self, version, duration_ms):
        calls = self.model.calls()
        return {'model': self.model.name, 'digest': self.model.digest, 'worker_version': version, 'duration_ms': duration_ms, 'answers': sum(c['answers'] for c in calls),
                'tokens': tokens_used(sum(c['tokens']['input'] for c in calls), sum(c['tokens']['output'] for c in calls))}


def readable(doc):
    return json.dumps({'type': doc['type'], 'words': sum(words(t) for k in (*LISTS, *SECTIONS[doc['type']], 'unknowns') for t in doc[k]) + words(doc['dek']), 'marks': len(doc['marks'])})
