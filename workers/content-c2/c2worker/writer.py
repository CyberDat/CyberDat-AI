"""The writer (owner 26.12): the colleague everybody asks when a computer story is in the news. The same way for a
vulnerability and for an investigation; only the source differs.

  brief    before the first word the model answers what a good reporter asks: what makes one look up, whom does it concern, how
           far did it go, and where would a hurried colleague get it wrong. Who is affected, the update and the version table
           come from the typed facts of the job (pagefacts.py), not from a model
  drafts   it tells the whole page in one breath, after two finished pages that show how it is told (writer.txt): three times,
           each time with another person in the scene
  check    a yes/no question holds every sentence against the source, in a session that does not know who wrote it but knows
           where others go wrong; code looks for what a reader would notice first: a headline without its product, a story told
           twice, a text too long for its place
  choose   every part of the page comes from the draft where the check found least
  careful  the writer hears what was found and what the source says instead, and tells those parts anew, in one breath again. A
           new part is taken only when the check finds less in it. Twice, and a third time for what is still grave
  code     names, numbers, versions, dates and copied text are compared with the source (page_reference.check)

Nothing here refuses an article for its style, its length or its words. What the owner should look at is a mark on the draft.
The prompts stand in writer.txt, the shape of the page in writer_page.py, the talk with the model in writer_model.py."""
import json
import re
import threading
import time
from pathlib import Path

from .article import PipelineFailed, utc_now
from .pagefacts import Facts
from .writer_model import CONTEXT, HOTTEST, Model, tokens_used
from .writer_page import (FIELDS, LABELS, PAGE, PARTS, TEXT, alike, answer, clean, document, fields_of, nothing_new, sensible,
                          shape_of, some, take_out, tidy, words)

SCHEMA = 'cyberdat-content-document/8'
PROMPTS = 'c2-pages/1'
DRAFTS, OPENINGS = 3, 5      # so often the page is told, and so many openings are found for it, of which the truest is taken
BRIEFING, ROOM = 400, 2700   # tokens kept free behind the source: the briefing; a page, what was found in it, and the new parts
LEAST = 300                  # words; a shorter article is marked SHORT_ON_FACTS
MOST = 14                    # so many findings go back to the writer at once, the worst first
GAIN = 0.2                   # a part that costs less is left alone, and a new one has to be this much better than the old one
# Added to the doubt of a sentence; above 0 it is told anew. On 468 sentences judged by blind readers this finds 21 of 28 serious
# mistakes and 110 of 160 small ones, and asks about one right sentence in three. Above UNSURE the owner is asked too.
LIMIT, UNSURE = 5.0, 2.5
GRAVE = 1.0                  # a doubt that is worth a third round
INVENTED = ('number', 'version', 'date', 'name')         # kinds of page_reference.check that cannot be right
PEOPLE = shape_of(people=some(shape_of(who=TEXT, day=TEXT), 6, 6))
TRAPS = shape_of(places=some(shape_of(right=TEXT, wrong=TEXT), 3, 9))
LINES = shape_of(lines={'type': 'array', 'maxItems': 60, 'items': {'type': 'integer'}})
SOMEBODY = {'who': 'somebody who uses it at work without a thought', 'day': ''}


def prompts():
    """{name: (tokens of the answer, text)} of writer.txt."""
    text = (Path(__file__).parent / 'writer.txt').read_text(encoding='utf-8').replace('\r\n', '\n')
    parts = re.split(r'(?m)^=== (\w+) (\d+)\n', text)
    return {name: (int(limit), body.strip()) for name, limit, body in zip(parts[1::3], parts[2::3], parts[3::3])}


def fill(text, **parts):
    """The text with {name} replaced, all at once: what is put in is not searched again."""
    return re.sub(r'\{(%s)\}' % '|'.join(parts), lambda m: parts[m[1]], text) if parts else text


def tokens(text):
    """How many tokens of the model a text needs, a little too many rather than too few (measured on 16 prompts: 0.97 to 1.14)."""
    return sum(1 + (len(w) - 1) // 7 for w in re.findall(r'[A-Za-z]+', text)) + len(re.findall(r'[^A-Za-z\s]|\n', text))


class Pipeline:
    """What a job needs besides its text: the model, the store for its answers, the clock."""

    def __init__(self, ollama, store, contract, worker_version, ollama_version, clock=time.time, monotonic=time.monotonic):
        self.ollama, self.store, self.c = ollama, store, contract
        self.worker_version, self.ollama_version, self.clock, self.monotonic = worker_version, ollama_version, clock, monotonic
        self.problems, self.rejected, self.events = [], None, []

    def run(self, job, deadline_mono, set_phase=lambda phase: None, cancel=None):
        return Writer(self, job, deadline_mono, set_phase, cancel or threading.Event()).run()


class Page:
    """One telling of the story: its texts, the person of its scene, and what the check found in each part.

    A finding: place, doubt (above 0: to be told anew) and either the sentence, with the one before it and, once asked for, what
    the source says about it, or tell, a remark of the code for the writer."""

    def __init__(self, doc, person):
        self.doc, self.person, self.found = doc, person, {}

    def cost(self, part):
        """How much was found in a part; one grave doubt weighs more than several light ones."""
        return sum(max(0, f['doubt']) ** 2 for f in self.found[part])

    def take(self, other, part):
        """This part from another telling."""
        for place in PARTS[part]:
            self.doc[place] = other.doc[place]
        self.found[part] = other.found[part]
        if part == 'what_this_means':
            self.person = other.person


class Writer:
    def __init__(self, pipe, job, deadline, set_phase, cancel):
        self.pipe, self.job, self.set_phase = pipe, job, set_phase
        self.ref = pipe.c.pref                           # page_reference.py: the contract of the page and its checks
        self.input = job['input']
        self.snap = self.input['evidence_snapshot']
        self.started = utc_now(pipe.clock)
        self.model = Model(pipe.ollama, pipe.store, pipe.monotonic, job, deadline, cancel)
        self.prompts = prompts()
        self.marks, self.traps = [], []
        self.rounds = []                                 # what the writer was asked to tell anew, and whether it got better
        memory = getattr(pipe.store, 'told_sentences', None)
        self.last = memory() if callable(memory) else None      # people and beginnings of the last pages (repeats.py)
        subject = self.snap['topic'].get('subject_key') or self.snap['scope']['target'].get('cve')
        self.key = [subject or str(self.input['job_id'])]

    def run(self):
        whole = self.ref.source_text(self.snap)
        if not re.search(r'\w', whole):
            raise PipelineFailed('WORKER_INPUT_UNREADABLE', 'claim', False, self.model.diagnostics())
        self.src = self.ref.Source(whole)
        self.facts = Facts(self.input, self.pipe.c.gref)
        told = '\n'.join(self.facts.told())
        self.source = self.fit(whole, CONTEXT - ROOM - BRIEFING - tokens(self.prompts['page'][1] + told))
        self.head = fill(self.prompts['source'][1], source=self.source) + '\n\n'
        self.set_phase('draft')
        self.brief()
        drafts = self.drafts()
        self.set_phase('verify')
        page = self.careful(self.choose(drafts))
        doc = self.compare(page)
        self.mark_doubts(page)
        self.mark_sizes(doc)
        self.model.save()
        self.remember(page)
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

    # ------------------------------------------------------------ before the first word
    def brief(self):
        """What the writer hears besides the source: the facts the code knows, and the answers to the questions of a reporter.
        What the check takes for wrong is left out: a mistake here would stand in every draft. A light doubt is no reason, the
        writer needs these lines more than anything else."""
        self.reach = self.sure(self.told('reach'))
        whom = self.sure(self.told('whom'))
        limit, text = self.prompts['traps']
        traps = self.model.json('draft', self.head + text, limit, TRAPS) or {'places': []}
        self.traps = [x for x in (clean(place['right']) for place in traps['places']) if x and self.sure(x)]
        openings = [self.told('hook', HOTTEST, turn) for turn in range(OPENINGS)]
        self.hook = self.sure(min(openings, key=self.worst_doubt))
        known = []
        if self.hook:
            known.append('Your story begins with this: ' + self.hook)
        known += self.facts.told()
        if whom:
            known.append('Whom it concerns: ' + whom)
        if self.reach:
            known.append('This is how far it went, and no further: ' + self.reach)
        known += ['Careful: ' + x for x in self.traps]
        self.known = '\n'.join('- ' + x for x in known)

    def told(self, name, heat=0.0, turn=0):
        limit, text = self.prompts[name]
        question = self.head + fill(text, traps=self.closely())
        return clean(self.model.text('draft', question, limit, heat, turn)).strip('“”"')

    def closely(self):
        """The places where others get the story wrong, as they stand in front of a question."""
        return self.prompts['look'][1] + '\n' + '\n'.join('- ' + x for x in self.traps) if self.traps else ''

    def sure(self, text):
        """The text without the sentences the check takes for wrong."""
        return ' '.join(s for s in self.ref.sentences(text) if self.doubt('what_happened', '', s) <= UNSURE)

    def worst_doubt(self, text):
        return max((self.doubt('what_happened', '', s) for s in self.ref.sentences(text)), default=UNSURE)

    def people(self):
        """Who may stand in the scene: people whose day the thing touches, first those the last pages did not have. A list of the
        used ones in the question only made the model take one of them again."""
        limit, text = self.prompts['people']
        question = self.head + fill(text, traps=self.closely())
        named = self.model.json('draft', question, limit, PEOPLE, HOTTEST) or {'people': []}
        people = [{k: clean(x[k])[:120].rstrip('.') for k in ('who', 'day')} for x in named['people'] if sensible(x['who'])]
        expert = self.prompts['expert'][1]
        people = [x for x in people if self.model.yes('verify', fill(expert, person=x['who'])) <= 0]
        used = self.last.places(self.key) if self.last is not None else []

        def last_used(person):
            return max((i for i, u in enumerate(used) if alike(person['who'], u, 0, 0.5)), default=-1)
        return sorted(people, key=last_used) or [SOMEBODY]

    # ------------------------------------------------------------ the drafts
    def question(self, person):
        """What the writer is asked for: everything a page needs, the person of the scene last, so that the model reads the long
        part before it only once."""
        who = '%s: %s' % (person['who'], person['day']) if person['day'] else person['who']
        return fill(self.prompts['page'][1], source=self.source, facts=self.known, person=who)

    def drafts(self):
        """The page told a few times, each time anew and with another person."""
        people, out = self.people(), []
        for n in range(DRAFTS):
            person = people[n % len(people)]
            told = self.model.json('draft', self.question(person), self.prompts['page'][0], PAGE, HOTTEST, n)
            if told is None:
                break
            out.append(Page(document(told), person))
        if not out:
            raise PipelineFailed('INVALID_MODEL_JSON', 'draft', True, self.model.diagnostics())
        return out

    # ------------------------------------------------------------ the check
    def check(self, page, parts=PARTS):
        for part in parts:
            page.found[part] = [*self.doubts(page.doc, part), *self.remarks(page.doc, part)]

    def doubts(self, doc, part):
        """Every sentence of a part with its doubt. The title of a card says too little alone."""
        for place, text in self.texts(doc, part):
            before = ''
            for sentence in self.ref.sentences(text) if not place.endswith('title') else ():
                if len(sentence.split()) >= 4 or place == 'impact':
                    yield {'place': place, 'before': before, 'sentence': sentence, 'doubt': self.doubt(place, before, sentence)}
                before = sentence

    def texts(self, doc, part):
        return [(place, text) for place, text in self.ref.fields(doc) if place.split('/')[0] in PARTS[part]]

    def doubt(self, place, before, sentence):
        """How likely the sentence is wrong; above 0 it is told anew."""
        scene, small = place == 'what_this_means', place in ('headline', 'impact')
        alone = {place: sentence} if scene or small else {'what_happened': [sentence]}
        if any(x['kind'] in INVENTED for x in self.ref.check(alone, self.src)):      # a number, a date, a name the source does not have
            return 9.0
        if re.search(self.ref.VERSION, sentence):        # who is affected by version the table of the page says, made by code
            return 3.0
        # what is not known the source cannot say: wrong is only what it does answer
        name = 'open' if place == 'unknowns' else 'stronger' if scene else 'mislead'
        question = fill(self.prompts[name][1], about=self.about(place, before), sentence=sentence)
        odds = max(-6, min(6, self.model.yes('verify', self.head + question) / 3))
        return round(odds if name == 'open' else odds + LIMIT, 2)

    def about(self, place, before):
        """What stands in front of a sentence in question: where others get the story wrong, and the sentence before it."""
        scene = self.prompts['scene'][1] if place == 'what_this_means' else ''
        return fill(self.prompts['about'][1], traps=self.closely(), before=before or '(nothing)', scene=scene)

    def remarks(self, doc, part):
        """What code sees in a part and a reader would notice at once."""
        texts = self.texts(doc, part)
        if not texts:
            return [{'place': PARTS[part][0], 'doubt': 0.5}]

        def remark(doubt, tell, place=texts[0][0]):
            return {'place': place, 'doubt': doubt, 'tell': tell}
        out = []
        if part == 'headline' and self.facts.known and not self.names_the_product(doc['headline']):
            out.append(remark(1.0, 'The headline names neither the product nor its maker.'))
        if part == 'what_happened':
            first = self.first_sentence(doc)
            if self.is_bulletin(first):
                out.append(remark(1.0, 'The story opens with a date or an agency, like a bulletin. Open it with what makes one look up.'))
            if self.last is not None and any(alike(first, x, 3, 0.5) for x in self.last.firsts(self.key)):
                out.append(remark(1.0, 'Your last stories opened the same way. Open this one in another way.'))
        if part == 'what_this_means' and not doc['what_this_means'].startswith('Imagine'):
            out.append(remark(1.0, 'The scene has to begin with “Imagine you”.'))
        told = [s for place, text in texts if not place.endswith('title') for s in self.ref.sentences(text) if len(s.split()) > 3]
        for i, sentence in enumerate(told):
            twice = next((x for x in told[:i] if nothing_new(sentence, x)), None)
            if twice:
                out.append(remark(1.0, '“%s” only says again what “%s” says.' % (sentence, twice)))
        for place, count, room in self.sizes(doc):
            if place.split('/')[0] in PARTS[part] and count > room + 2:
                out.append(remark(0.3, '%d words, the place holds %d.' % (count, room), place))
        return out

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
        page = Page(dict(drafts[0].doc), drafts[0].person)
        for part in PARTS:
            page.take(min(drafts, key=lambda d: (round(d.cost(part), 1), whole[id(d)])), part)      # noqa: B023
        self.first_draft = json.loads(json.dumps(page.doc))
        return page

    def careful(self, page):
        """The parts in which something was found, told anew by the one who told the page. First with what the source says instead,
        then with less."""
        for n, prompt in enumerate(('careful', 'less', 'less')):
            found = [(part, f) for part in PARTS if page.cost(part) > GAIN for f in page.found[part] if f['doubt'] > 0 and ('sentence' in f or 'tell' in f)]
            found = sorted(found, key=lambda x: -x[1]['doubt'])[:MOST]
            if not found or n == 2 and found[0][1]['doubt'] < GRAVE:
                break
            limit, text = self.prompts[prompt]
            talk = [{'role': 'user', 'content': self.question(page.person)},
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
            new = Page(document(told, page.doc), page.person)
            self.check(new, parts)
            better = [part for part in parts if new.cost(part) < page.cost(part) - GAIN]
            self.rounds.append({'found': listed.split('\n'), 'told': told, 'better': better, 'doubts': {part: (round(page.cost(part), 1), round(new.cost(part), 1)) for part in parts}})
            for part in better:
                page.take(new, part)
        return page

    def remark_on(self, finding):
        """A finding as the writer hears it."""
        if 'tell' in finding:
            return finding['tell']
        if 'says' not in finding:
            limit, text = self.prompts['says']
            about = self.about(finding['place'], finding['before'])
            says = self.model.text('verify', self.head + fill(text, about=about, sentence=finding['sentence']), limit)
            finding['says'] = clean(says) or 'NOTHING'
        if finding['says'].upper().startswith('NOTHING'):
            return '“%s” SOURCE says nothing about it.' % finding['sentence']
        return '“%s” SOURCE says: %s' % (finding['sentence'], finding['says'])

    # ------------------------------------------------------------ the end: code
    def compare(self, page):
        """The document after the five checks of the contract: a sentence with an invented number, version, date or name goes,
        everything else is a mark. The news of the list belongs to the end of a story, not to its beginning."""
        doc = page.doc
        for x in self.ref.check(doc, self.src):
            if x['kind'] in INVENTED and x['place'] not in ('headline', 'subheadline'):
                if take_out(doc, x['place'], x['sentence']):
                    self.mark('REMOVED', x['place'], x['sentence'], '%s: %s' % (x['kind'], x['what']))
        tidy(doc)
        if len(doc['what_happened']) > 1 and self.is_bulletin(self.first_sentence(doc)):
            doc['what_happened'].append(doc['what_happened'].pop(0))
        for x in self.ref.check(doc, self.src):
            self.mark(x['kind'].upper(), x['place'], x['sentence'], x['what'])
        return doc

    def mark(self, code, place='', text='', why=''):
        self.marks.append({'code': code, 'place': place, 'text': clean(text)[:600], 'why': clean(why)[:400]})

    def mark_doubts(self, page):
        """What the check still doubts, for the eyes of the owner. The third point of the summary goes: two sure ones are better."""
        doubted = [(part, f) for part in PARTS for f in page.found[part] if 'sentence' in f and f['doubt'] > UNSURE]
        for part, finding in sorted(doubted, key=lambda x: -x[1]['doubt']):
            sentence = finding['sentence']
            place = next((place for place, text in self.texts(page.doc, part) if sentence in text), None)
            if place is None:                            # the code has taken it out already
                continue
            code = 'UNSURE'
            if place.startswith('in_short') and len(page.doc['in_short']) > 2 and take_out(page.doc, place, sentence):
                tidy(page.doc)
                code = 'REMOVED'
            self.mark(code, place, sentence, 'the source: ' + finding.get('says', ''))

    def sizes(self, doc):
        """[(place, words, words it holds)]; the paragraphs of the story share one place."""
        room, out, story = self.ref.R['sizes'], [], 0
        for place, text in self.ref.fields(doc):
            kind = place.split('/')[0]
            if kind == 'what_happened':
                story += len(text.split())
            else:
                out.append((place, len(text.split()), room['steps_' + place.rsplit('/', 1)[1] if kind == 'steps' else kind]))
        return out + ([('what_happened', story, room['what_happened'])] if story else [])

    def mark_sizes(self, doc):
        for place, count, room in self.sizes(doc):
            if count > room:
                self.mark('LONG', place, '', '%s: %d words, the place is made for %d' % (place, count, room))
        if not doc['steps'] and not doc['attack']:
            self.mark('NO_ATTACK')
        if self.count(doc) < LEAST:
            self.mark('SHORT_ON_FACTS')

    def count(self, doc):
        return sum(words(text) for _place, text in self.ref.fields(doc))

    # ------------------------------------------------------------ what comes out
    def remember(self, page):
        """The next pages get another person and another beginning."""
        if self.last is not None:
            self.last.add(['place:' + page.person['who'], 'first:' + self.first_sentence(page.doc)[:200]], self.key)

    def result(self, doc):
        covered = self.input['brief'].get('covered_cves')
        return {
            'schema': SCHEMA, 'language': 'en', 'format': 'news_story', **({'covered_cves': covered} if covered else {}),
            **{place: doc[place] for place in LABELS},
            'update': clean(self.facts.update()),
            'conditions': [clean(x) for x in self.facts.conditions()],
            'extra_rows': [{k: clean(v) for k, v in row.items()} for row in self.facts.table()],
            'source_ids': [s['id'] for s in self.snap['sources']],
            'marks': self.marks[:60],
        }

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
            'marks': [m['code'] for m in self.marks], 'words': self.count(page.doc), 'trouble': self.model.trouble,
            'known': self.known, 'first_draft': self.first_draft, 'rounds': self.rounds, 'found': page.found, 'person': page.person,
        }
        self.pipe.store.journal(self.input['job_id'], self.job['lease']['attempt'], 1, 'writer', {
            'job_id': self.input['job_id'], 'input_sha256': self.model.input, 'model': self.model.name,
            'answers': self.model.kept, 'diagnostics': out})
        return out
