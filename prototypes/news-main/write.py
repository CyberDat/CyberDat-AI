"""write.py FOLDER OUT [id ...] : one news story per event out of its primary sources (FOLDER from sources.py), nothing else is known.

Gemma writes with news_prompt.txt; code and a second look compare every sentence with the paragraphs of the sources; what is wrong is
asked for anew three times and then left out. Below 300 words there is no story."""
import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'workers' / 'content-c2'), str(ROOT / 'schemas' / 'content-agent-c2' / 'v2.5')]
import investigation_reference as R  # noqa: E402  words, sentences, numbers and dates of the worker

MODEL = 'gemma4:31b'
PARAMETERS = {'num_ctx': 16384, 'temperature': 0.3, 'max_output_tokens': 4096}
PROMPT = (HERE / 'news_prompt.txt').read_text(encoding='utf-8')
LOW, HIGH, ROUNDS = 300, 900, 3
RUN, LAST = 7, 10                                          # words in a row of a source: asked for anew, refused at the end
CLAIMED = re.compile(r'\b(?:alleg\w+|accus\w+|charg\w+|claim\w*|according to|says?|said|believ\w+|assess\w+|report\w*|found|told|indictment|prosecutors?|observed|confirm\w*|disclosed|announced|described)\b', re.I)
FREE = {'The', 'A', 'An', 'It', 'In', 'On', 'I', 'He', 'She', 'They', 'This', 'That', 'These', 'Those', 'But', 'And', 'For', 'At', 'By', 'As', 'If', 'When', 'While', 'After', 'Before', 'Since', 'Until', 'Because', 'Although', 'Once', 'US', 'U.S.', 'AI', 'IT', 'ID', 'IDs', 'FBI', 'UK', 'EU', 'IP'}
SAME = {'start': {'start', 'from', 'at'}, 'from': {'start', 'from', 'at'}, 'end': {'end', 'to', 'at'}, 'to': {'end', 'to', 'at'}, 'at': {'at'}}
PLAN = '''You prepare the facts for a newspaper story. Its readers do not work in security. Below are the numbered paragraphs of SOURCES. Pick the 16 to 22 facts these readers need, most important first:
- news: what happened, to whom, how large it is
- people: what it means for those hit, what was taken and what not, what they can do now, which update helps
- how: how it came about, step by step
- background: who is behind it, who the company is, what came before
- next: what happens now
- open: what the sources say is not known, or the whole number when they give only a part

For every fact:
- fact: one plain sentence that can be understood alone, with its exact names, numbers and dates; technical things in everyday words, without internal product names
- by: who says or confirms exactly this. When a report repeats what the company has confirmed, that is the company; what the hackers say about themselves or their loot is the hackers, also when a researcher lists it
- how: confirmed | alleged (a charge against a person) | claimed (by the hackers) | assessed (a conclusion: "we assess", "likely", "suggests") | possible ("may", "could", "a report that")
- part: news, people, how, background, next or open
- from: the numbers of its paragraphs

"lead": the numbers of the two or three facts a reader would repeat to a friend, for example how many years of data were taken or that the key was taken with the safe; not a formality such as a date of a notice.

One fact never joins what a company confirmed with what the hackers claim: these are two. What is said about one victim stays with this victim; a victim is told once with what it confirmed and once with what the hackers claim to have from it. When a number is for one state only, one fact says that the whole number is not given. What one accused person did or faces is not told of the other. "Two alleged members" are not "members". A try to buy is no purchase, and what was said of one attack is not said of all. The first thing somebody saw is not the beginning. The day a company spoke is not the day it was hit. No advertisement for a product of the source.

SOURCES
%s

Return JSON {"facts": [{"fact": "...", "by": "...", "how": "confirmed", "part": "news", "from": [1]}, ...], "lead": [1, 4]}'''
CHECK = '''Compare a news story with its SOURCES, sentence by sentence, as a strict editor. For every sentence:
- from: the numbers of the source paragraphs that say this, up to three; empty when none does
- verdict: ok (the sources say it, in other words) | invented (they do not say it: a reason, a consequence, a detail, a feeling) | wrong (they say something else: who, whom, how many, when, in which order, how it hangs together, or another one said or confirmed it) | too_sure (they say "may", "could", "a report that", likely, alleged or claimed, and the sentence tells it as a fact; or what hackers claim is told as confirmed) | unclear (a reader cannot follow it, or it is not clear who is meant) | empty (it tells nothing)
- why: a few words, what the sources say instead

A sentence that only explains a technical word in general terms is ok. So is one that says the sources leave something open, when they really do. What a source lists as a claim of the hackers is wrong when the story tells it as done, confirmed or stolen.

SOURCES
%s

STORY
%s

Return JSON {"sentences": [{"n": 1, "from": [2], "verdict": "ok", "why": ""}, ...]}, one for every number.'''
PAIR = '''Each entry below is a sentence of a reporter and under it the exact paragraphs of the source it comes from. Put them side by side, word by word. Where does the sentence say more, less or something else?
- how many: "two of its alleged members were arrested" is not "its members were arrested"
- a try, a wish, an ability or a plan is no deed; "sought to buy" is not "bought"
- when: the day somebody said, confirmed or saw it is not the day it happened or began
- who says it, and how: "is aware of a report" is not "believes", "we assess" is not "confirmed"
- how sure, which victim, which attack, which version, which person; one case is not all cases
- two things that stand side by side in the source are not cause and effect

%s

For every entry: differs: what the sentence says and what the source says instead, in a few words, or "" when it is the same in other words; weight: serious when a reader learns something untrue (who, whom, how many, when, a claim or a charge as a proven fact), trifle for shades of a word, a plainer word, something left out or a technical word explained, none when it is the same; better: the sentence as it should be, in plain words.
Return JSON {"entries": [{"n": 1, "differs": "", "weight": "none", "better": "..."}, ...]}, one for every number.'''
WHOLE = '''A reader has only this news story. SOURCES are what the reporter had. What does the story leave out that a reader of a newspaper would ask for first: how many people, what was taken, who did it, how, what happens now, what the people hit should know? Name at most four things that stand in SOURCES and are missing in the story, most important first, each in one line with the numbers of the paragraphs. None when all of it is told.

SOURCES
%s

STORY
%s

Return JSON {"missing": [{"what": "...", "from": [3]}]}'''


class Story:
    def __init__(self, event, ask):
        self.e, self.ask, self.calls = event, ask, 0
        self.lines = [(s, x) for s in event['sources'] for x in s['text'] + ([s['about']] if s.get('about') else [])]
        self.told = [x for _s, x in self.lines] + ['%s, %s: %s' % (s['who'], s['title'], R.date_text(s['date'] + 'T')) for s in event['sources'] if s['date']]
        self.source = ' '.join(self.told)
        self.day = max(s['date'] for s in event['sources']) + 'T00:00:00Z'
        self.run = ' %s ' % ' '.join(re.findall(r'\w+', self.source.lower()))
        self.numbered = '\n'.join('%s%d. %s' % ('\n[%s: %s, %s]\n' % (s['who'], s['title'], s['date'] or 'no date') if i == 0 or self.lines[i - 1][0] is not s else '', i + 1, x) for i, (s, x) in enumerate(self.lines))
        self.facts = []
        self.verdict, self.basis = {}, {}

    def prompt(self, last=None, mistakes=()):
        text = PROMPT.replace('{low}', str(self.low)).replace('{high}', str(self.high)).replace('{facts}', '\n'.join('- (%s%s; %s: %s) %s' % ('LEAD, ' if f['lead'] else '', f['part'], f['by'], f['how'], f['fact']) for f in sorted(self.facts, key=lambda f: not f['lead'])))
        if last:
            text += '\n\nYOUR LAST VERSION: %s\n\nMISTAKES IN IT:%s\n\nWrite the story again without them. Leave the other sentences as they are.' % (json.dumps(last, ensure_ascii=False), ''.join('\n- ' + x for x in mistakes))
        return text

    def plan(self):
        """The facts of the story, each with who says it and how sure it is, compared with the sources before anything is written."""
        m = len(self.lines)
        value = self.ask('plan', PLAN % self.numbered, {'type': 'object', 'required': ['facts', 'lead'], 'properties': {'lead': {'type': 'array', 'minItems': 2, 'maxItems': 3, 'items': {'type': 'integer', 'minimum': 1, 'maximum': 22}}, 'facts': {'type': 'array', 'minItems': 15, 'maxItems': 22, 'items': {'type': 'object', 'additionalProperties': False, 'required': ['fact', 'by', 'how', 'part', 'from'], 'properties': {
            'fact': {'type': 'string', 'minLength': 20, 'maxLength': 320}, 'by': {'type': 'string', 'minLength': 2, 'maxLength': 60}, 'how': {'type': 'string', 'enum': ['confirmed', 'alleged', 'claimed', 'assessed', 'possible']},
            'part': {'type': 'string', 'enum': ['news', 'people', 'how', 'background', 'next', 'open']}, 'from': {'type': 'array', 'minItems': 1, 'maxItems': 4, 'items': {'type': 'integer', 'minimum': 1, 'maximum': m}}}}}}})
        for i, f in enumerate(value['facts']):
            f['lead'] = i + 1 in value['lead']
        told = {'%s (%s: %s)' % (f['fact'], f['by'], f['how']): f for f in value['facts']}
        self.look(list(told))
        for f, x in zip(told.values(), self.pairs([(f['fact'], f['from']) for f in told.values()])):
            if x and x['differs'].strip() and len(x['better']) >= 20:
                f['was'], f['fact'] = f['fact'], x['better'].strip()
        self.facts = [f for x, f in told.items() if not self.verdict.get(x) and not self.numbers(f['fact'])]
        self.lost = [[x, self.verdict.get(x) or 'number'] for x, f in told.items() if f not in self.facts]
        n = sum(len(R.words(f['fact'])) for f in self.facts)
        self.low, self.high = max(400, min(520, int(1.3 * n))), max(560, min(760, int(1.9 * n)))

    # ---- what code can see
    def numbers(self, sentence):
        have = {v for v, _n, _a in R._numbers(self.source)}
        flat = self.source.replace(',', '')
        return [v for v, _n, _a in R._numbers(sentence) if v not in have and not re.search(r'(?<![\d.])' + re.escape(v.split()[0]) + r'(?!\d)', flat) and v not in R.T['vague']]

    def names(self, sentence):
        out = []
        for m in re.finditer(r"(?<![\w’'-])[A-Z][\w’'&.-]*\w", sentence):
            w = re.sub(r"['’]s$", '', m[0])
            first = m.start() == 0 or re.search(r'[.!?:]["”]?\s*["“]?$|["“]$', sentence[:m.start()])
            if w in FREE or first and w[1:].islower() or w in R.T['months']:
                continue
            if not re.search(r'(?<!\w)' + re.escape(w) + r'(?:s|es)?(?!\w)', self.source) and not all(re.search(r'(?<!\w)' + re.escape(x), self.source) for x in re.split(r'[-/]', w)):
                out.append(w)
        return out

    def copied(self, sentence, run=RUN):
        plain = re.sub(r'[“"][^”"]*[”"]', ' | ', sentence)
        w = re.findall(r'\w+|\|', plain.lower())
        for i in range(len(w) - run + 1):
            part = w[i:i + run]
            if len(re.findall(r'\b[A-Z][\w.]*', plain[plain.lower().find(part[0]):][:90])) >= 5 and sum(x.capitalize() in self.source or x.upper() in self.source for x in part) >= 6:
                continue                                   # the full name of an authority
            if '|' not in part and ' %s ' % ' '.join(part) in self.run and sum(len(x) > 3 and not x.isdigit() for x in part) >= 4 and not self.fixed(part):
                return ' '.join(part)
        return ''

    def fixed(self, part):
        """A run made of names and numbers only can hardly be said in another way."""
        text = ' '.join(part)
        return any(text in ' '.join(re.findall(r'\w+', s['title'].lower())) for s in self.e['sources'])

    def quotes(self, sentence):
        flat = re.sub(r'\W+', ' ', self.source.lower())
        return [q for q in re.findall(r'[“"]([^”"]+)[”"]', sentence) if re.sub(r'\W+', ' ', q.lower()).strip() not in flat]

    def code(self, sentence, run=RUN):
        for wrong, text in ((self.numbers(sentence), 'SOURCES do not have the number %s'), (self.names(sentence), 'SOURCES do not have the name %s'), (self.quotes(sentence), 'nobody said this in SOURCES: "%s"')):
            if wrong:
                return text % ', '.join(wrong)
        if re.search(r'\b(?:we|our|us)\b(?! (?:Justice|Department))', re.sub(r'[“"][^”"]*[”"]', '', sentence)):
            return 'no "we" and no "our"'
        if re.search(R.T['denied'].replace(r'\\x{0060}', '`').replace(r'\x{0060}', '`'), sentence) and 'CVE-' not in sentence:
            return 'no brackets, links or markup'
        if re.search(r'\balleg', sentence, re.I) and not re.search(r'\balleg', self.source, re.I):
            return 'nobody is charged here: tell what the company or the authority confirms as a fact, and a "may" as "may"'
        if not self.dated(sentence):
            return 'SOURCES have this date for something else (a start, an end, one day) or not at all'
        run = self.copied(sentence, run)
        return 'copied word for word: "%s": say it in your own words' % run if run else ''

    def dated(self, sentence):
        """Every date stands in the sources, a span is not told as one day."""
        known = [k for x in self.told for k in R.moments(x, self.day)]
        return all(any(R._within(x, k) and (set(k[4]) & set().union(*(SAME[s] for s in x[4])) or x[1] and not x[2]) for k in known) for x in R.moments(sentence, self.day))

    # ---- the second look
    def look(self, rows, story=False):
        rows = [x for x in dict.fromkeys(rows) if x not in self.verdict]
        if not rows:
            return
        n, m = len(rows), len(self.lines)
        value = self.ask('check', CHECK % (self.numbered, '\n'.join('%d. %s' % (i + 1, x) for i, x in enumerate(rows))), {'type': 'object', 'required': ['sentences'], 'properties': {'sentences': {'type': 'array', 'minItems': n, 'maxItems': n, 'items': {
            'type': 'object', 'additionalProperties': False, 'required': ['n', 'from', 'verdict', 'why'], 'properties': {'n': {'type': 'integer', 'minimum': 1, 'maximum': n}, 'from': {'type': 'array', 'maxItems': 3, 'items': {'type': 'integer', 'minimum': 1, 'maximum': m}},
                'verdict': {'type': 'string', 'enum': ['ok', 'invented', 'wrong', 'too_sure', 'unclear', 'empty']}, 'why': {'type': 'string', 'maxLength': 160}}}}}})
        for x in value['sentences']:
            if 0 < x['n'] <= n:
                self.verdict[rows[x['n'] - 1]], self.basis[rows[x['n'] - 1]] = '' if x['verdict'] == 'ok' else '%s: %s' % (x['verdict'], x['why']), x['from']
        if story:
            fine = [r for r in rows if not self.verdict.get(r) and self.basis.get(r)]
            for r, x in zip(fine, self.pairs([(r, self.basis[r]) for r in fine])):
                if x and x['weight'] == 'serious' and x['differs'].strip():
                    self.verdict[r] = 'differs: %s. Better: "%s"' % (x['differs'].strip(), x['better'].strip())

    def pairs(self, rows):
        """Every sentence next to the very paragraphs it comes from: easier to compare than with the whole report."""
        if not rows:
            return []
        n = len(rows)
        value = self.ask('pair', PAIR % '\n\n'.join('%d. %s\n%s' % (i + 1, s, '\n'.join('   | ' + self.lines[k - 1][1] for k in ks if 0 < k <= len(self.lines)) or '   | (nothing)') for i, (s, ks) in enumerate(rows)), {'type': 'object', 'required': ['entries'], 'properties': {'entries': {'type': 'array', 'minItems': n, 'maxItems': n, 'items': {
            'type': 'object', 'additionalProperties': False, 'required': ['n', 'differs', 'weight', 'better'], 'properties': {'n': {'type': 'integer', 'minimum': 1, 'maximum': n}, 'differs': {'type': 'string', 'maxLength': 200}, 'weight': {'type': 'string', 'enum': ['none', 'trifle', 'serious']}, 'better': {'type': 'string', 'maxLength': 340}}}}}})
        out = [None] * n
        for x in value['entries']:
            if 0 < x['n'] <= n:
                out[x['n'] - 1] = x
        return out

    def wrong(self, sentence, run=RUN):
        return self.code(sentence, run) or self.verdict.get(sentence, '')

    def unnamed(self, paragraphs):
        """Paragraphs that tell what happened without saying who says so."""
        who = '|'.join(re.escape(w) for s in self.e['sources'] for w in {s['who'], s['who'].split()[-1]})
        return [p for p in paragraphs if not re.search(who, p) and not CLAIMED.search(p)]

    def twice(self, story):
        """The second sentence with the same large number, or with nearly the same words."""
        out, seen, before = [], set(), []
        for s in (s for p in story['paragraphs'] for s in R.sentences(p)):
            big = {v for v, _n, _a in R._numbers(s) if re.search(r'\d{4,}|million|billion|\d\.\d', v) and not re.fullmatch(r'20\d\d', v)}
            mine = set(R.stems(s))
            if big & seen or any(len(mine) > 5 and len(mine & x) >= .7 * min(len(mine), len(x)) for x in before):
                out.append(s)
            seen |= big
            before.append(mine)
        return out

    def untold(self, story):
        said = [set(R.stems(s)) for p in story['paragraphs'] for s in R.sentences(p)]
        return [f for f in self.facts if not any(len(set(R.stems(f['fact'])) & x) >= .5 * len(set(R.stems(f['fact']))) for x in said)]

    def mistakes(self, story):
        out = []
        head = story['headline']
        if not 25 <= len(head) <= 100 or self.wrong(head):
            out.append('headline: "%s": %s' % (head, self.wrong(head) or 'too long or too short'))
        for p in story['paragraphs']:
            out += ['"%s": %s' % (s, self.wrong(s)) for s in R.sentences(p) if self.wrong(s)]
        out += ['"%s": this was told before: leave it out here' % s for s in self.twice(story)]
        out += ['nobody is named as the source in the paragraph that begins "%s ...": say who says it' % ' '.join(p.split()[:8]) for p in self.unnamed(story['paragraphs'])]
        n = sum(len(R.words(p)) for p in story['paragraphs'])
        if n < self.low - 20 or n > self.high + 60:
            out.append('it has %d words and needs %d to %d: %s' % (n, self.low, self.high, 'tell these FACTS too, each where it belongs, no filler:' + ''.join('\n  * (%s: %s) %s' % (f['by'], f['how'], f['fact']) for f in self.untold(story)[:8]) if n < self.low else 'shorter'))
        return out

    def missing(self, story):
        value = self.ask('whole', WHOLE % (self.numbered, '\n'.join(story['paragraphs'])), {'type': 'object', 'required': ['missing'], 'properties': {'missing': {'type': 'array', 'maxItems': 4, 'items': {
            'type': 'object', 'additionalProperties': False, 'required': ['what', 'from'], 'properties': {'what': {'type': 'string', 'maxLength': 200}, 'from': {'type': 'array', 'maxItems': 3, 'items': {'type': 'integer'}}}}}}})
        return [x['what'] for x in value['missing']]

    def draft(self, *a):
        v = self.ask('write', self.prompt(*a), {'type': 'object', 'additionalProperties': False, 'required': ['headline', 'paragraphs'], 'properties': {'headline': {'type': 'string', 'maxLength': 120}, 'paragraphs': {'type': 'array', 'minItems': 3, 'maxItems': 12, 'items': {'type': 'string', 'minLength': 40}}}})
        v = {'headline': v['headline'].strip(' ."'), 'paragraphs': [re.sub(r'\s+', ' ', p).strip() for p in v['paragraphs']]}
        self.look([v['headline'], *(s for p in v['paragraphs'] for s in R.sentences(p))], True)
        return v

    def settle(self, story):
        """The paragraphs without what is still wrong."""
        kept, again = [], set(self.twice(story))
        for p in story['paragraphs']:                      # what is still wrong goes, with the sentence that points back to it
            keep, lost = [], False
            for s in R.sentences(p):
                bad = bool(self.wrong(s, LAST)) or s in again or lost and re.match(r'(?:This|That|These|Those|It|They|He|She|Such)\b', s)
                lost = bool(bad)
                keep += [] if bad else [s]
            if keep:
                kept.append(' '.join(keep))
        return kept

    def write(self):
        self.plan()
        story, log = self.draft(), []
        for k in range(ROUNDS):
            bad = self.mistakes(story)
            if k == 0:
                bad += ['the reader misses: ' + x for x in self.missing(story)]
            log.append(bad)
            if not bad:
                break
            new = self.draft(story, bad[:16])
            if k == 0 or len(self.mistakes(new)) <= len(self.mistakes(story)) + 1:
                story = new
        log.append(self.mistakes(story))
        kept = self.settle(story)
        for _again in range(3):                            # too short after the cut: the facts nobody has told yet, once more
            if sum(len(R.words(p)) for p in kept) >= LOW + 50 or not self.untold(dict(story, paragraphs=kept)):
                break
            short = dict(headline=story['headline'], paragraphs=kept)
            new = self.draft(short, ['it is too short. Keep every sentence and add these FACTS where they belong:' + ''.join('\n  * (%s: %s) %s' % (f['by'], f['how'], f['fact']) for f in self.untold(short))])
            more = self.settle(new)
            if sum(len(R.words(p)) for p in more) > sum(len(R.words(p)) for p in kept):
                kept, story['headline'] = more, new['headline']
        heads = [story['headline']]
        if self.wrong(story['headline'], LAST) or not 25 <= len(story['headline']) <= 100:
            heads = self.ask('write', 'Write five headlines for this news story, each at most 90 characters, with a verb, saying who did what to whom. A claim stays a claim, a charge a charge. Plain words, no word the story does not have.\n\n%s\n\nReturn JSON {"headlines": ["..."]}' % '\n'.join(kept),
                             {'type': 'object', 'required': ['headlines'], 'properties': {'headlines': {'type': 'array', 'minItems': 5, 'maxItems': 5, 'items': {'type': 'string', 'minLength': 20, 'maxLength': 110}}}})['headlines']
            self.look(heads)
        story['headline'] = next((h.strip(' ."') for h in heads if not self.wrong(h, LAST) and 25 <= len(h) <= 100), '')
        story = dict(story, paragraphs=kept, words=sum(len(R.words(p)) for p in kept), facts=self.facts, lost=self.lost, log=log, basis={s: self.basis.get(s, []) for p in kept for s in R.sentences(p)})
        story['result'] = 'PASS' if LOW <= story['words'] <= HIGH and story['headline'] and not self.unnamed(kept) else 'FAIL'
        return story


def text(event, story):
    """The article as it is read: running text and the sources under it."""
    return '\n\n'.join([story['headline'], *story['paragraphs'], 'Sources: ' + '; '.join('%s, “%s”%s, %s' % (s['who'], s['title'], ' (%s)' % R.date_text(s['date'] + 'T') if s['date'] else '', s.get('link') or s['url']) for s in event['sources'])]) + '\n'


def quiet():
    """The graphics card belongs to the worker at 06:30, 12:30 and 18:30."""
    while any(w - 4 <= time.localtime().tm_hour * 60 + time.localtime().tm_min < w + 15 for w in (390, 750, 1110)):
        time.sleep(30)


def main(folder, out, *names):
    from c2worker.ollama import CallFailed, Ollama
    ol = Ollama()
    Path(out).mkdir(parents=True, exist_ok=True)
    for f in sorted(Path(folder).glob('*.json')):
        if names and f.stem not in names:
            continue
        calls, t0 = [], time.monotonic()

        def ask(stage, question, schema):
            quiet()
            for last in (False, False, False, True):
                try:
                    value, raw, _meta = ol.chat(MODEL, [{'role': 'user', 'content': question}], dict(PARAMETERS, max_output_tokens=1800) if stage == 'write' else PARAMETERS, schema, 240)
                    break
                except CallFailed:                         # now and then the model runs on in an open string: a new try is cheaper than a repair
                    if last:
                        raise
                    time.sleep(2)
            calls.append({'stage': stage, 'question': question, 'answer': raw})
            return value
        event = json.loads(f.read_text(encoding='utf-8'))
        story = Story(event, ask).write()
        (Path(out) / (f.stem + '.json')).write_text(json.dumps(dict(story, calls=calls), ensure_ascii=False, indent=1), encoding='utf-8')
        (Path(out) / (f.stem + '.txt')).write_text(text(event, story), encoding='utf-8')
        print(f.stem, story['result'], story['words'], 'words', len(calls), 'calls', '%.0fs' % (time.monotonic() - t0), '|', story['headline'], flush=True)


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    main(*sys.argv[1:])
