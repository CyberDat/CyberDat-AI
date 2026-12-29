"""The choice: Gemma reads every candidate at once, like an editor in the morning. It says what kind of news each one is or why it is
none, which candidates tell the same event, and how much an event matters to the readers. Code holds the answers together: every
candidate gets one, an event is named once, a hint alone never becomes a story, and what fails a rule of the server never leaves."""
import json
import re
from pathlib import Path

from ..writer import fill, prompts_of, tokens
from ..writer_page import clean
from . import KINDS

REFUSALS = ('ADVERTISEMENT', 'CUSTOMER_STORY', 'TUTORIAL', 'MINOR_RELEASE', 'VULNERABILITY', 'NOT_NEWS', 'NOT_ABOUT_AI', 'ALREADY_TOLD', 'TOO_FEW_FACTS')
ROOM = 16384 - 600           # tokens of the question and its answer
ANSWER = 60                  # tokens the answer to one candidate takes
LEADS = (420, 300, 200, 120, 0)      # characters of a lead, as many as there is room for
TEXT = {'type': 'string', 'pattern': r'^([^"\\\n]|\\\\)*$'}


def shape(name, count, **props):
    item = {'type': 'object', 'additionalProperties': False, 'required': list(props), 'properties': props}
    return {'type': 'object', 'additionalProperties': False, 'required': [name], 'properties': {name: {'type': 'array', 'minItems': count, 'maxItems': count, 'items': item}}}


def slug(title):
    return re.sub(r'[^a-z0-9]+', '-', title.lower())[:100].strip('-')


def lines(rows):
    return '\n'.join(rows) or '(nothing)'


class Editor:
    def __init__(self, model, payload):
        self.model, self.p = model, payload
        self.prompts = prompts_of(Path(__file__).with_name('editor.txt'))
        self.waiting = {'W%d' % n: w for n, w in enumerate(payload['waiting'], 1)}
        self.by_id = {c['id']: c for c in payload['candidates']}

    def run(self):
        """The choices as the server takes them: one for every candidate that got an answer."""
        judged = {}
        for turn in range(3):                            # a candidate without a good answer is asked about again, with those only
            left = [c for c in self.p['candidates'] if c['id'] not in judged]
            if not left:
                break
            for part in self.parts(left):
                judged.update(self.sort(part, turn))
        return self.weigh(judged)

    # ------------------------------------------------------------ what is news
    def question(self, some, lead):
        told = lines('- %s (%s)' % (t['title'], t['day']) for t in self.p['told'])
        waiting = lines('%s: %s' % (k, w['title']) for k, w in self.waiting.items())
        view = lines('[%d] %s, %s%s: %s%s' % (c['id'], c['publisher'], c['published'], ', only a hint' if c['only_a_hint'] else '', c['title'],
                                             '\n   ' + c['lead'][:lead] if lead and c['lead'] else '') for c in some)
        return self.prompts['sort'][1] + '\n\n' + fill(self.prompts['answer'][1], told=told, waiting=waiting, today=self.p['today'], candidates=view)

    def parts(self, some):
        """All candidates in one question if they fit, with shorter leads if need be; only a flood is cut in two."""
        for lead in LEADS:
            if tokens(self.question(some, lead)) + ANSWER * len(some) < ROOM:
                return [(some, lead)]
        half = len(some) // 2
        return self.parts(some[:half]) + self.parts(some[half:])

    def sort(self, part, turn):
        some, lead = part
        want = shape('candidates', len(some), id={'type': 'integer', 'enum': [c['id'] for c in some]}, kind={'type': 'string', 'enum': [*KINDS, *REFUSALS]}, same_event=TEXT, why=TEXT)
        got = self.model.json('draft', self.question(some, lead), ANSWER * len(some) + 200, want, turn=turn) or {'candidates': []}
        out = {}
        for x in got['candidates']:
            if x['id'] not in out:
                out[x['id']] = {'kind': x['kind'], 'same': x['same_event'].strip().strip('[]'), 'why': clean(x['why'])[:200]}
        return out

    # ------------------------------------------------------------ which of it matters
    def events(self, judged):
        """[{'of': [ids], 'waiting': event or None}] of what is news; the first candidate of an event gives it its place."""
        out, where = [], {}
        for c in self.p['candidates']:
            j = judged.get(c['id'])
            if j is None or j['kind'] not in KINDS:
                continue
            same = j['same']
            if same in self.waiting and not self.one_event(self.waiting[same]['title'], c):
                same = ''
            if same in self.waiting:
                known = next((e for e in out if e['waiting'] == same), None)
            else:
                known = where.get(int(same)) if same.isdigit() and int(same) in where and int(same) != c['id'] and self.one_event(self.beginning(self.by_id[int(same)]), c) else None
            if known is None:
                known = {'of': [], 'waiting': same if same in self.waiting else None}
                out.append(known)
            known['of'].append(c['id'])
            where[c['id']] = known
        return out

    @staticmethod
    def beginning(c):
        return '%s, %s: %s\n%s' % (c['publisher'], c['published'], c['title'], c['lead'][:LEADS[0]])

    def one_event(self, first, c):
        """Asked about each pair by itself: a list of thirty invites to throw all news of one company together."""
        return self.model.yes('verify', fill(self.prompts['one_event'][1], first=first, second=self.beginning(c))) > 0

    def weigh(self, judged):
        events = self.events(judged)
        out = [{'id': i, 'take': False, 'reason': j['kind'], 'note': j['why']} for i, j in judged.items() if j['kind'] not in KINDS]
        if not events:
            return out
        names = {chr(65 + n // 26 - 1) * (n > 25) + chr(65 + n % 26): e for n, e in enumerate(events)}
        view = []
        for name, e in names.items():
            many = [self.by_id[i] for i in e['of']]
            view.append('%s. %s' % (name, ' / '.join('%s: %s' % (c['publisher'], c['title']) for c in many)))
            view.append('   ' + max(many, key=lambda c: len(c['lead']))['lead'][:LEADS[0] if len(events) < 25 else 160])
        want = shape('events', len(names), id={'type': 'string', 'enum': list(names)}, weight={'type': 'integer', 'minimum': 1, 'maximum': 10}, title=TEXT, why=TEXT)
        got = {}
        for turn in range(2):
            answer = self.model.json('draft', fill(self.prompts['weigh'][1], events=lines(view)), 90 * len(names) + 200, want, turn=turn) or {'events': []}
            for x in answer['events']:
                if x['id'] not in got and clean(x['title']):
                    got[x['id']] = x
            if len(got) == len(names):
                break
        for name, e in names.items():
            x = got.get(name)
            if x is None:
                continue                                 # no answer: the server asks about it again with the next choice
            waits = self.waiting.get(e['waiting'])
            title = waits['title'] if waits else clean(x['title'])[:300]
            for i in e['of']:
                out.append({'id': i, 'take': True, 'event': waits['event'] if waits else slug(title), 'event_title': title, 'kind': judged[i]['kind'],
                            'weight': max(1, min(10, x['weight'])), 'note': clean(x['why'])[:200]})
        return out


def choose(model, payload):
    return {'choices': Editor(model, payload).run()}


def readable(choices, payload):
    """For the log of the PC: how many were taken and refused, no text of a source."""
    taken = [c for c in choices if c['take']]
    return json.dumps({'candidates': len(payload['candidates']), 'taken': len(taken), 'events': len({c['event'] for c in taken}), 'refused': len(choices) - len(taken)})
