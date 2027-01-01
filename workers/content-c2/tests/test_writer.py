"""The writer (document 8): what it is told before the first word, the drafts, the check, the parts told anew, the code at the end, the
marks, and what happens when the model or the PC lets it down. Synthetic jobs and a fake model; nothing leaves the PC."""
import copy
import hashlib
import json
import re
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import group_fixtures as G
import helpers as h
from c2worker import illustrate, story_check, writer as W, writer_model as M, writer_page as P
from c2worker.__main__ import load_config
from c2worker.article import PipelineFailed
from c2worker.jsonutil import sha256_jcs
from c2worker.ollama import CallFailed
from c2worker.repeats import Beginnings
from c2worker.schemas import Schemas
from c2worker.stepapi import title_of
from c2worker.story_contract import Contract
from c2worker.validate import Invalid
from c2worker.versions import Range, in_words, the_release
from c2worker.worker import Worker

C, S = Contract(), Schemas(revision='2.5')
ROOT = Path(__file__).resolve().parents[3]
EXAMPLES = json.loads((ROOT / 'schemas/content-agent-c2/v2.5/example.page.json').read_text(encoding='utf-8'))
PAGES = copy.deepcopy(EXAMPLES)
DOC = PAGES['group']['document']
NOW = 'Update Vates Xen Orchestra to 6.9.2 or 6.10.1 now.'                                # the third point is written by code
DOC['in_short'][2] = NOW
for _card, _title in zip(DOC['steps'][1:], ('Bypass the authentication of the console', 'Full control of the hosts')):      # only the first card begins with "Attackers"
    _card['title'] = _title
DOC['what_this_means'] = 'With control of the hosts an attacker can read and delete the backups. Organizations that run the console have to act first, because the attack needs no account.'
# the paragraphs in front of the cards, long enough for a junior
HOW = ['A web console manages many hosts from one place. The browser of an administrator logs in and sends orders over HTTP, and the console passes them on to the hosts. Every order carries the session of the administrator who has sent it, and that is why a host carries out whatever the console passes on to it.',
       'Here this question is missing for one kind of request. The console takes such a request, finds no account in it and carries out the order all the same. A login page in front of it does not help, because the request never passes through that page.',
       'Whoever reaches the console over the network can therefore give orders like an administrator. A console of this kind holds the rights over all its hosts, so one missing check opens every one of them at once. Depending on the setup, an attacker may read data, stop machines or start new ones.']
for _page in (PAGES['group'], PAGES['investigation']):
    _page['document']['explanation'] = HOW
ADVICE = {'group': ['Restrict console access to a management network.'],
          'investigation': ['Offices that use LedgerDesk should install the clean update and restart every computer.',
                            'They should change the password of the tax portal from a computer that never had the changed update.']}
FROZEN = '4b56ceecb6e86673'                                                               # the first half of the SHA-256 of writer.txt
# the words by which the fake model knows what it is asked
ASKED = {
    'right_is': 'SENTENCE is technically wrong or not exact', 'reach': 'How far did it go, by SOURCE', 'at_risk': 'Who is at risk, by SOURCE: which organizations', 'needs': 'What does an attacker need for it',
    'gets': 'What do the attackers get or can they do in the end', 'table': 'Make the table “Who is affected” from TEXTS', 'cards_alone': 'Write only the cards.',
    'narrow': 'Does it name a setting, a state or a habit', 'mixed': 'Would a reader take the attacker for the victim', 'means': 'is not good yet', 'hook': 'You are about to write the news for juniors',
    'opening': 'Which one makes them read on', 'traps': 'A hurried colleague is going to write', 'terms': 'Which terms of SOURCE does a junior',
    'special': 'Do these words name a special technique', 'looked_up': 'Would a junior stop at these words', 'known': 'understand these words just as well without the brackets', 'torn': 'Do they tear a name or a term apart',
    'explains': 'Is EXPLANATION right for TERM', 'advice': 'Which advice does SOURCE itself give', 'is_advice': 'Does PASSAGE say what users, customers, administrators or defenders',
    'any_advice': 'Does SOURCE recommend anywhere', 'is_order': 'Does SENTENCE tell somebody',
    'fix': 'Does SOURCE say that an update, a new version or a repair is out',
    'page': 'Now your page.', 'careful': 'An editor held your page against SOURCE', 'less': 'The editor read the new page',
    'again': 'Does it only say once more', 'mislead': 'Would a reader who trusts SENTENCE', 'open': 'SENTENCE names something that is not known', 'says': 'Tell in one or two short sentences',
    'lines': 'Name the numbers of the lines', 'bracket': 'The brackets at the end of SENTENCE explain', 'condition': 'Below it is room for one line',
    'is_condition': 'Does SOURCE say this, and does it name a setting', 'asks': 'really ask this after reading the page', 'against': 'Does it call unknown what',
    'unknown': 'Below it is a box “What we don\'t know”', 'explain': 'Now write how_it_works: three paragraphs', 'to_correct': 'ask for a correction', 'borne_out': 'Does SOURCE bear it out', 'is_case': 'Is SENTENCE about this case?', 'is_right': 'Is SENTENCE technically right',
    'is_mistake': 'An expert reads SENTENCE', 'stronger': 'Does it tell as done, certain or true for all', 'mend': 'and an editor does not let it pass',
    'shorter': 'its place holds', 'tell_anew': 'This is what an editor found in it', 'differ': 'Do two of them contradict each other',
    'is_different': 'Two publishers write about the same flaw', 'own_words': 'SENTENCE repeats SOURCE word for word',
    'denies_flaw': 'does it rule out, or call unimportant', 'no_part_in_it': 'Does SENTENCE say that this part plays no role', 'next_step': 'Does it tell a next step', 'is_what': 'is or what people use it for? If it speaks', 'what_is': 'is and what people use it for, for a junior', 'without': 'Take a system with an affected version where this condition is not met',
    'headlines': 'headlines for it. Each is one statement', 'is_headline': 'Does HEADLINE have a verb', 'best_headline': 'These are headlines for a news story', 'card_result': 'names what the attackers have in the end, by this text',
}
BRIEF = {
    'reach': 'The attackers could control every host the console manages.',
    'at_risk': 'At risk are organizations that run the console.',
    'needs': 'An attacker needs network access, but no account.',
    'gets': 'The attackers get control of every host the console manages.',
    'hook': 'The console takes orders from requests without an account.',
}
CARDS = [{'title': 'Attackers copy the update', 'text': 'They put their own code into the update of LedgerDesk.'},      # an investigation has cards like every page
         {'title': 'Wait for the installation', 'text': 'An office installs the changed update.'},
         {'title': 'Password of the tax portal', 'text': 'They take the password the office types in.'}]


def job(investigation=False):
    inp = copy.deepcopy(G.EXAMPLE['input'])
    if investigation:
        inp = json.loads((Path(__file__).parent / 'fixtures/investigation.synthetic.json').read_text(encoding='utf-8'))['input']
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': copy.deepcopy(G.LEASE)}


def told(which='group', **change):
    """The synthetic article as the writer would send it."""
    doc = dict(PAGES[which]['document'])
    doc['steps'] = doc['steps'] or CARDS
    return dict(P.answer(dict(doc, advice=[i + 1 for i in range(len(doc['what_to_do']))])), **change)


class Fake:
    """A model that sends these pages one after the other. It doubts the sentences in wrong (and no other) and tells them anew as
    they are given there. advice: what it copies from the source; hidden: the source has some and it does not find it; orders: the
    sentences it takes for orders; blind: so many looks for advice find nothing; fix: the news of an update; mixed: the sentences that take the attacker for the
    victim; narrow: those with a setting that decides nothing; risks: its answers on who is at risk; means: "What this means", asked for on its own; rows: its tables, one answer after the other; cards: the cards asked for on their own; terms: the rare ones, with their explanation; best: the opening it likes. settings: its lines below the table, one answer after the other; silly: what no reader would ask; open_now: what it finds open instead. general: the sentences that only explain a technology; strong: those told stronger than the source; mended: {a doubted sentence: the new one of the last look}; short: {a long text: a shorter one}; how: the paragraphs in front of the cards, one answer after the other; pairs: passages that contradict each other. retold: what tells no next step; no_product: what does not say what the product is, and product: the answer when asked for it; needless: conditions a system can be attacked without. trouble: what the first calls bring instead: the name of an outcome, a text for rubbish, None for a good answer."""

    def __init__(self, *pages, wrong=None, nothing=(), advice=ADVICE['group'], hidden=False, blind=0, fix='', orders=(), mixed=(), narrow=(), risks=(),
                 means=DOC['what_this_means'], terms=(), openings=(), best=1, trouble=(),
                 first=True, rows=(), cards=DOC['steps'], settings=('NOTHING',), silly=(), open_now=('NOTHING',),
                 general=(), strong=(), mended=None, short=None, how=(HOW,), pairs=(), retold=(), no_product=(), product='', needless=(), denying=(), heads=(), result='', basics=()):
        self.pages, self.wrong, self.nothing = list(pages) or [told()], wrong or {}, nothing
        self.advice, self.hidden, self.blind, self.fix, self.orders, self.terms = advice, hidden, blind, fix, orders, terms
        self.mixed, self.narrow, self.risks, self.means = mixed, narrow, list(risks) or [BRIEF['at_risk']], means
        self.openings, self.best = list(openings) or [BRIEF['hook']], best
        self.trouble, self.first = list(trouble), first
        self.rows, self.cards = list(rows), cards
        self.settings, self.silly, self.open_now = settings, silly, open_now
        self.general, self.strong, self.mended, self.short, self.how, self.pairs = general, strong, mended or {}, short or {}, how, pairs
        self.retold, self.no_product, self.product, self.needless, self.denying = retold, no_product, product or DOC['what_it_is'], needless, denying
        self.heads, self.result, self.basics = list(heads), result, basics
        self.asked, self.sessions, self.heat, self.shapes = [], [], [], []

    def version(self):
        return '0.40.23'

    def say(self, model, messages, options, schema=None, timeout_s=90, cancel=None, logprobs=0):
        question = messages[-1]['content']
        name = next(k for k, v in ASKED.items() if v in question)
        pages = self.asked.count('page')
        for box, x in ((self.asked, name), (self.sessions, copy.deepcopy(messages)), (self.heat, options['temperature']), (self.shapes, schema)):
            box.append(x)
        trouble = self.trouble.pop(0) if self.trouble else None
        if trouble in ('timeout', 'unavailable', 'cancelled'):
            raise CallFailed(trouble, 5)
        text, first = trouble or self.answer(name, question, messages, schema, pages), {}
        if logprobs:
            other = {'yes': 'no', 'no': 'yes'}[text] if text in ('yes', 'no') else 'no'
            first = {text: -0.001, other: -20.0} if self.first else {}
        return text, {'first': first, 'duration_ms': 5, 'input_tokens': 10, 'output_tokens': 5, 'done_reason': 'stop'}

    def answer(self, name, question, messages, schema, pages):
        if name == 'hook':
            return '“%s”' % self.openings[(self.asked.count('hook') - 1) % len(self.openings)]
        if name == 'at_risk':
            return self.risks[(self.asked.count('at_risk') - 1) % len(self.risks)]
        if name in BRIEF:
            return '“%s”' % BRIEF[name]
        if name == 'opening':
            return json.dumps({'best': self.best})
        if name == 'terms':
            return json.dumps({'terms': [{'term': x, 'means': y} for x, y in self.terms]})
        if name == 'advice':
            self.blind -= 1
            return json.dumps({'advice': [] if self.blind >= 0 else list(self.advice)})
        if name in ('means', 'what_is'):
            return self.means if name == 'means' else self.product
        if name == 'is_what':
            return 'no' if re.search(r'(?m)^TEXT: (.*)$', question)[1] in self.no_product else 'yes'
        if name in ('condition', 'unknown'):
            said = self.settings if name == 'condition' else self.open_now
            return said[min(self.asked.count(name), len(said)) - 1]
        if name == 'headlines':
            turn = min(self.asked.count(name), len(self.heads)) - 1
            told = self.heads[turn] if self.heads else ('', '', '')
            return json.dumps(dict(zip(schema['properties'], told)))
        if name == 'is_headline':
            return 'yes' if ' ' in re.search(r'(?m)^HEADLINE: (.*)$', question)[1] else 'no'
        if name == 'best_headline':
            return json.dumps({'best': self.best})
        if name == 'card_result':
            return self.result
        if name == 'cards_alone':
            return json.dumps({'steps': self.cards})
        if name == 'explain':                            # asked again, it exchanges every wrong sentence as well
            turn = self.asked.count('explain')
            text = json.dumps(dict(zip(('normal', 'mistake', 'result'), self.how[min(turn, len(self.how)) - 1])))
            for bad, new in self.wrong.items() if turn > 1 else ():
                text = text.replace(json.dumps(bad)[1:-1], json.dumps(new)[1:-1])
            return text
        if name == 'differ':
            return json.dumps({'pairs': [dict(zip(('matter', 'one', 'other'), x)) for x in self.pairs]})
        if name == 'is_different':
            return 'yes'
        if name == 'tell_anew':
            text = re.search(r'(?m)^PARAGRAPH: (.*)$', question)[1]
            return self.mended.get(text, text)
        if name == 'shorter':
            text = re.search(r'(?m)^TEXT: (.*)$', question)[1]
            return self.short.get(text, text)
        if name == 'table':
            turn = min(self.asked.count('table'), len(self.rows)) - 1
            return json.dumps({'rows': [dict(zip(('component', 'vulnerable', 'fixed'), x)) for x in self.rows[turn]] if self.rows else []})
        if name == 'fix':
            return json.dumps({'passage': self.fix})
        if name == 'traps':
            return json.dumps({'places': [{'right': x, 'wrong': 'the opposite'} for x in ('It hits the console only.', 'An account is not needed.', 'The hosts are safe.')]})
        if name == 'page':
            page = self.pages[pages % len(self.pages)]
            return page if isinstance(page, str) else json.dumps(page)
        if name in ('careful', 'less'):                  # the parts asked for, with every wrong sentence exchanged
            text = messages[1]['content']
            for bad, new in self.wrong.items():
                text = text.replace(json.dumps(bad)[1:-1], json.dumps(new)[1:-1])
            return json.dumps({k: v for k, v in json.loads(text).items() if k in schema['properties']})
        if name == 'lines':
            return json.dumps({'lines': [0, 1, 2]})
        if name == 'any_advice':
            return 'yes' if self.hidden or self.advice else 'no'
        about = re.search(r'(?m)^(?:SENTENCE|PASSAGE|EXPLANATION): (.*)$', question)[1]
        if name == 'mend':
            return 'NOTHING' if about in self.nothing else self.mended.get(about, about)
        if name == 'right_is':
            return 'It is the other way round.'
        if name == 'own_words':
            return self.wrong.get(about, about)
        if name == 'known':
            return 'no'
        if name in ('special', 'looked_up', 'torn'):
            return 'no' if name == 'torn' or any(x in about for x in self.basics) else 'yes'
        if name == 'bracket':
            return 'no' if any('“%s”' % x in question for x in self.wrong) else 'yes'
        if name in ('asks', 'against'):
            return 'yes' if (about in self.silly) == (name == 'against') else 'no'
        if name == 'says':
            return 'NOTHING' if about in self.nothing else 'The bulletin says so: ' + about
        yes = {'again': about in question.split('SENTENCE: ')[0].split('TEXT: ')[-1], 'explains': about not in self.wrong,
               'is_advice': about in self.advice and about not in self.wrong, 'is_order': about in self.orders,
               'is_condition': about not in self.wrong, 'mixed': about in self.mixed, 'narrow': about in self.narrow,
               'is_case': about not in self.general, 'is_right': about not in self.wrong, 'stronger': about in self.strong,
               'denies_flaw': about in self.denying, 'no_part_in_it': False, 'next_step': about not in self.retold, 'without': about in self.needless,
               'to_correct': about in self.wrong or about in self.strong, 'borne_out': about not in self.wrong and about not in self.strong}
        return 'yes' if yes.get(name, about in self.wrong) else 'no'

    def question(self, name):
        """The first question of this kind, as the model read it."""
        return self.sessions[self.asked.index(name)][-1]['content']


class Store:
    def __init__(self, begun=()):
        self.begun, self.new, self.shelf, self.journals, self.begun_with, self.lead = list(begun), [], {}, [], [], ''

    def answers(self, sha):
        return json.loads(json.dumps(self.shelf.get(sha, {})))

    def put_answers(self, sha, answers):
        self.shelf[sha] = json.loads(json.dumps(answers))

    def journal(self, *a):
        self.journals.append(a)

    def beginnings(self):
        return self

    def last(self, key):
        return self.begun

    def leads(self, key):
        return self.begun_with

    def add(self, first, key, lead=''):
        self.new.append((first, key))
        self.lead = lead


class Now(threading.Event):
    """An event whose waiting takes no time."""
    waits = 0

    def wait(self, timeout=None):
        self.waits += 1
        return self.is_set()


def write(fake=None, j=None, store=None, phases=None, seconds=800, cancel=None):
    """(document, fake, store), judged by the worker's own check of a result."""
    fake, store, j = fake or Fake(), store or Store(), j or job()
    pipe = W.Pipeline(fake, store, C, 'cyberdat-c2-worker/test', 'x')
    doc, prov, _diag = pipe.run(j, time.monotonic() + seconds, (phases if phases is not None else []).append, cancel or Now())
    story_check.validate_result25(story_check.result25(j, doc, prov), j, S, C)
    return doc, fake, store


def codes(doc):
    return [m['code'] for m in doc['marks']]


def texts(doc):
    return {k: doc[k] for k in P.LABELS}


class Brief(unittest.TestCase):
    """What the writer hears before the first word."""

    def test_the_facts_of_the_code_and_the_answers_of_a_reporter(self):
        _d, fake, _s = write()
        page = fake.question('page')
        for part in ('- Your story begins with this: The console takes orders from requests without an account.\n',
                     '- The table on the page, made by the editors: Affected versions: Xen Orchestra (stable) before 6.9.2',
                     '- Who is at risk: At risk are organizations that run the console.\n- What the attacker needs: An attacker needs network access, but no account.\n- What the attackers get, for the last card: The attackers get control of every host the console manages.\n',
                     '- This is how far it went, and no further: The attackers could control every host the console manages.\n',
                     '- Careful: It hits the console only.\n- Careful: An account is not needed.\n',
                     'ADVICE, word for word from SOURCE:\n1. Restrict console access to a management network.'):
            self.assertIn(part, page)
        self.assertEqual(page.count('Xen Orchestra bulletin covers CVE-2026-12345'), 1)
        self.assertNotRegex(json.dumps(fake.sessions), r'\{(?:source|facts|about|sentence|before|found|parts|lines|traps|advice|update|passage|term|means|openings|at_risk|needs|reach|so_far|setting|cards|texts|wrong|why|page|gloss|run|cve|product|story)\}')

    def test_a_doubted_answer_does_not_get_into_the_drafts(self):
        _d, fake, _s = write(Fake(wrong={BRIEF['hook']: '', BRIEF['at_risk']: '', BRIEF['needs']: '', 'The hosts are safe.': ''}))
        self.assertNotRegex(fake.question('page'), r'begins with this|that run the console|- What the attacker needs|hosts are safe')
        self.assertIn('Careful: It hits', fake.question('page'))

    def test_a_model_without_these_answers_still_writes(self):
        doc, fake, _s = write(Fake(told(what_to_do=[]), advice=(), trouble=['?!'] * (M.TRIES * (7 + W.TURNS + W.OPENINGS))))
        self.assertEqual((texts(doc), fake.asked.count('traps')), (dict(texts(DOC), what_to_do=[]), 3))
        self.assertIn('ADVICE, word for word from SOURCE:\n(none)', fake.question('page'))

    def test_the_liveliest_of_the_openings_that_are_true(self):
        true = ['The console hands over its hosts.', 'One request is all it takes.', 'A request without an account rules the hosts.']
        openings = [true[0], 'Every console on earth is open.', true[1], 'On 7 December 2031 it began.', true[2]]
        _d, fake, _s = write(Fake(openings=openings, best=3, wrong={openings[1]: ''}))
        self.assertIn('1. %s\n2. %s\n3. %s\n\nWhich one' % tuple(true), fake.question('opening'))
        self.assertIn('- Your story begins with this: %s\n' % true[2], fake.question('page'))
        for best in (0, 4):                              # a number that is not there: the truest one
            self.assertIn('- Your story begins with this: %s\n' % true[0], write(Fake(openings=openings, best=best, wrong={openings[1]: ''}))[1].question('page'))

    def test_the_versions_the_page_does_not_show_are_told(self):
        self.assertIn('write no version numbers', write()[1].question('page'))
        self.assertIn('The page has no table of versions', write(Fake(told('investigation'), advice=ADVICE['investigation']), j=job(True))[1].question('page'))


class Advice(unittest.TestCase):
    """"What to do" holds the update of the code and what the source advises, and nothing else."""

    def test_only_what_stands_in_the_source_and_is_advice(self):
        invented, fact = 'Unplug the console.', 'The authorization check accepts malformed input.'
        _d, fake, _s = write(Fake(advice=[invented, fact, *ADVICE['group'], *ADVICE['group']], wrong={fact: ''}))
        self.assertTrue(fake.question('page').rstrip().endswith('ADVICE, word for word from SOURCE:\n1. Restrict console access to a management network.'))

    def test_an_item_without_a_line_of_advice_goes(self):
        items = [{'advice': 0, 'text': 'Unplug the console.'}, {'advice': 2, 'text': 'Buy another console.'}, {'advice': 1, 'text': 'Restrict the console to a management network.'},
                 {'advice': 1, 'text': 'Restrict it.'}]
        self.assertEqual(write(Fake(told(what_to_do=items)))[0]['what_to_do'], ['Restrict the console to a management network.'])

    def test_advice_told_as_it_stands_is_not_doubted(self):
        _d, fake, _s = write()
        asked = [s[-1]['content'] for s, name in zip(fake.sessions, fake.asked) if name == 'mislead']
        self.assertFalse(any('SENTENCE: ' + ADVICE['group'][0] in q for q in asked))
        other = [{'advice': 1, 'text': 'Restrict access to the console.'}]
        _d, fake, _s = write(Fake(told(what_to_do=other)))
        self.assertTrue(any(name == 'mislead' and 'SENTENCE: Restrict access to the console.' in s[-1]['content'] for s, name in zip(fake.sessions, fake.asked)))

    def test_a_source_without_advice_is_told_so(self):
        doc, _f, _s = write(Fake(told('investigation'), advice=()), j=job(True))
        self.assertEqual((doc['what_to_do'], doc['update']), ([], 'Fernwood Labs gives no advice in this report.'))
        doc, _f, _s = write(Fake(advice=()))
        self.assertEqual((doc['what_to_do'], doc['update'].startswith('Update Vates Xen Orchestra')), ([], True))

    def test_the_news_of_a_fix_is_no_advice_but_it_is_told(self):
        news = 'The company told all offices by phone and published a clean update on October 8, 2026.'
        doc, _f, _s = write(Fake(told('investigation'), advice=(), fix=news), j=job(True))
        self.assertEqual(doc['update'], 'Fernwood Labs gives no advice in this report. On the fix it says: “%s”' % news)
        doc, _f, _s = write(Fake(told('investigation'), advice=(), fix='A patch nobody has heard of is out.'), j=job(True))
        self.assertEqual(doc['update'], 'Fernwood Labs gives no advice in this report.')


    def test_nobody_says_there_is_none_when_it_is_only_not_found(self):
        doc, fake, _s = write(Fake(told('investigation'), advice=(), hidden=True), j=job(True))
        line = 'We could not pick out clear advice from this report. See the original by Fernwood Labs, linked under Sources.'
        self.assertEqual((fake.asked.count('advice'), doc['what_to_do'], doc['update'], 'NO_ANSWER' in codes(doc)), (2, [], line, True))

    def test_a_long_report_is_read_again_in_parts_the_end_first(self):
        j, wanted = job(True), 'Every phone needs a clean firmware from its maker.'
        parts = j['input']['evidence_snapshot']['sources'][0]['fragments']
        parts += [dict(parts[0], id='X%d' % i, text='Line %d of a long report: %s' % (i, 'words and words ' * 60)) for i in range(20)] + [dict(parts[0], id='Y', text=wanted)]
        page = told('investigation', what_to_do=[{'advice': 1, 'text': 'Put a clean firmware of the maker on every phone.'}])
        with mock.patch.object(story_check, 'validate_result25'):
            doc, fake, _s = write(Fake(page, advice=[wanted], blind=2), j=j)
        asked = [s[-1]['content'] for s, name in zip(fake.sessions, fake.asked) if name == 'advice']
        self.assertGreater(len(asked), 3)                # the whole report twice, then every part of it
        self.assertEqual([wanted in x for x in asked[:4]], [True, True, True, False])
        self.assertLess(len(asked[2]), 0.7 * len(asked[0]))
        self.assertEqual((doc['what_to_do'], doc['update']), (['Put a clean firmware of the maker on every phone.'], ''))

    def test_advice_the_writer_left_out_is_quoted(self):
        doc, _f, _s = write(Fake(told('investigation', what_to_do=[]), advice=ADVICE['investigation']), j=job(True))
        self.assertEqual((doc['what_to_do'], doc['update']), (['Fernwood Labs: “%s”' % x for x in ADVICE['investigation']], ''))

    def test_advice_has_one_place(self):
        order = 'Administrators have to install the update today.'
        doc, fake, _s = write(Fake(told(what_this_means=DOC['what_this_means'] + ' ' + order), orders=[order], wrong={}))
        self.assertIn('[what_this_means] “%s” tells somebody to do something.' % order, fake.question('careful'))


class AtRisk(unittest.TestCase):
    """Those at risk stay apart from what the attacker needs."""
    BAD = 'At risk are authenticated local users of Xen Orchestra.'

    def test_a_mix_up_is_told_anew(self):
        good = 'At risk are organizations that run Xen Orchestra. An attacker needs an account.'
        doc, fake, _s = write(Fake(told(subheadline=self.BAD), wrong={self.BAD: good}, mixed=[self.BAD]))
        self.assertEqual(doc['subheadline'], good)
        self.assertIn('“%s” takes the attacker for the victim. Who is at risk: %s What the attacker needs: %s' % (self.BAD, BRIEF['at_risk'], BRIEF['needs']), fake.question('careful'))

    def test_a_setting_that_decides_nothing_draws_the_circle_too_small(self):
        small, good = 'At risk are organizations whose administrators have no MFA.', 'At risk are organizations that run Xen Orchestra.'
        doc, fake, _s = write(Fake(told(subheadline=small), wrong={small: good}, narrow=[small], risks=[small, good]))
        self.assertEqual(doc['subheadline'], good)
        self.assertIn('“%s” draws the circle of those at risk too small' % small, fake.question('careful'))
        asked = [s[-1]['content'] for s, name in zip(fake.sessions, fake.asked) if name == 'at_risk']
        self.assertEqual(['Name no setting' in x for x in asked], [False, True])
        self.assertIn('- Who is at risk: %s\n' % good, fake.question('page'))

    def test_one_that_stays_gives_way_to_the_briefing(self):
        point, urgent = 'Local users are at risk.', 'It is urgent for local users of the console.'
        page = told(subheadline=self.BAD, in_30_seconds=[DOC['in_short'][0], point, DOC['in_short'][2]], what_this_means='The attacker controls every host. ' + urgent)
        doc, _f, _s = write(Fake(page, mixed=[self.BAD, point, urgent]))
        self.assertEqual((doc['subheadline'], doc['in_short'][1]), (BRIEF['at_risk'] + ' ' + BRIEF['needs'], BRIEF['at_risk']))
        self.assertEqual((doc['what_this_means'], 'UNSURE' in codes(doc)), (DOC['what_this_means'], False))

    def test_who_is_at_risk_is_asked_again_when_it_is_doubted(self):
        _d, fake, _s = write(Fake(wrong={BRIEF['at_risk']: ''}))
        self.assertEqual(fake.asked.count('at_risk'), W.TURNS)
        self.assertIn('- Who is at risk: At risk are organizations that run an affected version of Vates Xen Orchestra.\n', fake.question('page'))
        _d, fake, _s = write(Fake(told('investigation'), advice=ADVICE['investigation'], wrong={BRIEF['at_risk']: ''}), j=job(True))
        self.assertNotIn('- Who is at risk', fake.question('page'))      # a report names no product of its own: nothing is claimed

    def test_other_sentences_are_not_asked(self):
        _d, fake, _s = write()
        asked = {re.search(r'(?m)^SENTENCE: (.*)$', s[-1]['content'])[1] for s, name in zip(fake.sessions, fake.asked) if name == 'mixed'}
        self.assertEqual(asked, {DOC['subheadline']})


class Cards(unittest.TestCase):
    """How the attack works: three cards or four, whatever the source is like."""
    LOST = [{'title': 'Attackers send a request', 'text': 'Iron Gate sends it.'}, *DOC['steps'][1:]]      # a name the source does not have

    def test_a_page_without_cards_is_no_answer(self):
        page = {k: v for k, v in told().items() if k != 'steps'}
        _d, fake, _s = write(Fake(json.dumps(page), json.dumps(dict(page, steps=DOC['steps'][:2])), told()))
        self.assertEqual(fake.shapes[fake.asked.index('page')]['properties']['steps']['minItems'], 3)
        self.assertGreater(fake.asked.count('page'), W.DRAFTS)

    def test_a_card_that_is_lost_is_asked_for_again(self):
        doc, fake, _s = write(Fake(told(steps=self.LOST)))
        self.assertEqual((doc['steps'], doc['attack'], doc['attacker_gets'], 'NO_ATTACK' in codes(doc)), (DOC['steps'], '', '', False))
        self.assertIn(DOC['what_happened'][0], fake.question('cards_alone'))

    def test_the_title_of_a_card_is_checked(self):
        bad, good = 'Install ransomware', 'Use the flaw'
        page_cards = [DOC['steps'][0], dict(DOC['steps'][1], title=bad), *DOC['steps'][2:]]
        page = told(steps=page_cards)
        for mended, title, marks in (({bad: good}, good, []), ({}, bad, ['UNCONFIRMED'])):
            doc, _f, _s = write(Fake(page, wrong={'Attackers install ransomware': bad}, mended=mended, cards=page_cards))      # asked as a whole claim
            self.assertEqual((doc['steps'][1]['title'], [m['code'] for m in doc['marks'] if m['place'] == 'steps/1/title']), (title, marks))

    def test_the_cards_of_the_briefing_are_the_last_resort(self):
        doc, _f, _s = write(Fake(told(steps=self.LOST), cards=self.LOST))
        self.assertEqual([x['text'] for x in doc['steps']], [BRIEF['needs'], BRIEF['hook'], BRIEF['gets']])
        self.assertIn(('UNSURE', 'steps'), [(m['code'], m['place']) for m in doc['marks']])

    def test_a_source_that_does_not_say_what_the_attackers_get(self):
        with mock.patch.dict(BRIEF, gets='NOTHING'):
            doc, fake, _s = write(Fake(told(steps=self.LOST), cards=self.LOST))
        self.assertIn('for the last card: SOURCE does not say it clearly', fake.question('page'))
        self.assertEqual(doc['steps'][2]['text'], 'The source does not say what the attackers get.')
        self.assertIn(('SHORT_ON_FACTS', 'steps'), [(m['code'], m['place']) for m in doc['marks']])

    def test_a_card_does_not_say_again_what_the_story_says(self):
        said = DOC['what_happened'][0].split('. ')[0] + '.'
        cards = [dict(DOC['steps'][0], text=said), *DOC['steps'][1:]]
        _d, fake, _s = write(Fake(told(steps=cards)))
        self.assertIn('[steps]', fake.question('careful'))


class Table(unittest.TestCase):
    """Who is affected: the server's table, or the rows the model reads in the texts of the vendor."""

    @staticmethod
    def bare():
        """A job whose server found no table; the bulletin has its lists."""
        j = job()
        snap = j['input']['evidence_snapshot']
        snap['story_support']['facts']['affected_table'], snap['story_support']['facts']['fixed_versions'] = [], []
        source = next(s for s in snap['sources'] if s['role'] == 'vendor_advisory')
        source['fragments'][0]['text'] += '\nFixed Version(s):\nNorvane Gate 6.3.4\nNorvane Gate 7.1\nAffected Version(s):\nNorvane Gate 6.0 through 6.3.3\nNorvane Gate 5.1 through 5.9'
        snap['article_support']['step_support'] = [
            {'id': 'ST1', 'kind': 'affected', 'text': 'Norvane Gate 6.0 through 6.3.3\nNorvane Gate 5.1 through 5.9', 'source_id': source['id'], 'fragment_ids': [source['fragments'][0]['id']]},
            {'id': 'ST2', 'kind': 'fix', 'text': 'Norvane Gate 6.3.4\nNorvane Gate 7.1', 'source_id': source['id'], 'fragment_ids': [source['fragments'][0]['id']]}]
        return j

    def table(self, *rows):
        with mock.patch.object(story_check, 'validate_result25'):
            return write(Fake(rows=rows), j=self.bare())

    def test_a_whole_table_of_the_server_is_not_asked_for(self):
        doc, fake, _s = write()
        self.assertEqual(('table' in fake.asked, doc['extra_rows']), (False, []))

    def test_the_rows_of_the_model(self):
        doc, fake, _s = self.table([('Norvane Gate', '6.0 through 6.3.3', '6.3.4'), ('Norvane Gate', '5.1 through 5.9', '')])
        self.assertEqual([tuple(r.values()) for r in doc['extra_rows']], [('Norvane Gate 6.x', '6.0 through 6.3.3', '6.3.4'), ('Norvane Gate 5.x', '5.1 through 5.9', '')])
        self.assertIn('names Norvane Gate 7.1 as fixed', doc['update'])
        self.assertEqual(fake.asked.count('table'), 1)

    def test_it_is_asked_again_with_what_was_wrong(self):
        good = [('Norvane Gate', '6.0 through 6.3.3', '6.3.4'), ('Norvane Gate', '5.1 through 5.9', '')]
        doc, fake, _s = self.table([('Norvane Gate', '6.0 through 6.9.9', '6.3.4')], good)
        asked = [s[-1]['content'] for s, name in zip(fake.sessions, fake.asked) if name == 'table']
        self.assertEqual((len(asked), len(doc['extra_rows'])), (2, 2))
        self.assertIn('Your last table did not pass: not in the texts: Norvane Gate 6.0 through 6.9.9', asked[1])

    def test_a_fix_of_another_branch_is_no_fix_and_the_editor_hears_of_it(self):
        doc, _f, _s = self.table([('Norvane Gate', '6.0 through 6.3.3', '6.3.4'), ('Norvane Gate', '5.1 through 5.9', '7.1')])
        self.assertEqual(doc['extra_rows'][1]['fixed'], '')
        self.assertTrue(any(m['place'] == 'extra_rows' and '7.1' in m['why'] for m in doc['marks']))

    def test_without_the_model_the_lists_are_read_by_code(self):
        doc, fake, _s = self.table()
        self.assertEqual([tuple(r.values()) for r in doc['extra_rows']], [('Norvane Gate 6.x', '6.0 through 6.3.3', '6.3.4'), ('Norvane Gate 5.x', '5.1 through 5.9', '')])
        self.assertEqual(fake.asked.count('table'), W.TURNS)


class BelowTheTable(unittest.TestCase):
    """One sentence of our own on the setting that decides, or no line at all."""
    OURS = 'It is open only when the console listens beyond the management network.'

    def test_the_sentence_that_passes(self):
        doc, _f, _s = write(Fake(settings=[self.OURS]))
        self.assertEqual((doc['conditions'], codes(doc)), ([self.OURS], []))

    def test_a_source_without_a_condition_gets_no_line_and_no_mark(self):
        for said in ('NOTHING', 'Every configuration of Xen Orchestra is affected.'):
            doc, _f, _s = write(Fake(settings=[said]))
            self.assertEqual((doc['conditions'], codes(doc)), ([], []))

    def test_a_question_is_no_condition(self):
        asked = 'Whether the console listens beyond the management network decides.'
        self.assertEqual(write(Fake(settings=[asked, self.OURS]))[0]['conditions'], [self.OURS])
        doc, _f, _s = write(Fake(settings=[asked]))
        self.assertEqual((doc['conditions'], codes(doc)), ([], []))

    def test_what_does_not_pass_is_left_out_and_the_editor_hears_of_it(self):
        for bad in ('It is open only on port 4444.', 'It is open only when an administrator of the console has let it listen to requests that come from outside of the network which is meant for the management of hosts.', self.OURS):
            with self.subTest(bad):
                doc, fake, _s = write(Fake(settings=[bad], wrong={self.OURS: self.OURS}))
                self.assertEqual((doc['conditions'], fake.asked.count('condition')), ([], W.TURNS + 2))
                self.assertIn(('NO_ANSWER', 'conditions'), [(m['code'], m['place']) for m in doc['marks']])

    def test_a_sentence_of_the_source_is_said_in_other_words(self):
        copied = 'When that check can be bypassed, an attacker could reach functions that should have remained restricted.'
        self.assertEqual(write(Fake(settings=[copied], wrong={copied: self.OURS}))[0]['conditions'], [self.OURS])
        self.assertEqual(write(Fake(settings=[copied]))[0]['conditions'], [])
        two = 'The console has to be open. It listens beyond the management network.'                       # one line, one sentence
        self.assertEqual(write(Fake(settings=[copied], wrong={copied: two}))[0]['conditions'], [])


class WhatIsOpen(unittest.TestCase):
    """“What we don't know”: what a reader asks, and nothing the page tells."""
    SILLY, OPEN = 'Whether there were attacks is not known.', 'The bulletin does not say how many consoles were hit.'

    def test_what_nobody_asks_or_the_page_tells_gives_way(self):
        doc, fake, _s = write(Fake(told(what_we_dont_know=self.SILLY), silly=[self.SILLY], open_now=[self.SILLY, self.OPEN]))
        self.assertEqual((doc['unknowns'], fake.asked.count('unknown')), (self.OPEN, 2))

    def test_with_nothing_open_the_block_is_not_there(self):
        self.assertEqual(write(Fake(told(what_we_dont_know='')))[0]['unknowns'], '')
        self.assertEqual(write(Fake(told(what_we_dont_know=self.SILLY), silly=[self.SILLY]))[0]['unknowns'], '')
        self.assertEqual(write(Fake(told(what_we_dont_know=self.SILLY), silly=[self.SILLY], open_now=[self.SILLY]))[0]['unknowns'], '')

    def test_whether_there_were_attacks_is_no_question_when_cisa_lists_the_flaw(self):
        for silly in ('Whether any successful attacks occurred, and what was taken.', 'It is open whether the flaw has been exploited.', 'Whether there have been real attacks, the source does not say.',
                      'Whether attacks were successful is not known.'):
            with self.subTest(silly):
                self.assertRegex(silly, W.WERE_THERE)
                self.assertEqual(write(Fake(told(what_we_dont_know=silly), open_now=[silly, self.OPEN]))[0]['unknowns'], self.OPEN)
        for fine in ('Who is behind the attacks and how many systems were hit.', 'Whether the attackers took data in the attacks is open.', 'Whether it was exploited by ransomware groups.',
                     'Whether a workaround exists, and how many organizations were hit by the attacks.', 'Whether the flaw was exploited in more than one country.'):
            self.assertNotRegex(fine, W.WERE_THERE)

    def test_only_who_has_read_the_bulletin_says_what_it_leaves_out(self):
        silent, fine = 'The bulletin does not name a workaround, and who is behind it is open.', 'Who is behind the attacks and whether there is a workaround.'
        case = lambda: Fake(told(what_we_dont_know=silent), open_now=[silent, fine])
        self.assertEqual(write(case())[0]['unknowns'], silent)
        with unittest.mock.patch.object(W.Facts, 'read_bulletin', return_value=False):
            self.assertEqual(write(case())[0]['unknowns'], fine)

    def test_a_good_one_is_not_asked_for_again(self):
        self.assertNotIn('unknown', write()[1].asked)


class OurOwnWords(unittest.TestCase):
    COPIED = 'When that check can be bypassed, an attacker could reach functions that should have remained restricted.'

    def test_names_of_our_questions_stand_nowhere(self):
        doc, _f, _s = write(Fake(told(what_we_dont_know='Who is behind it, as SOURCE does not say this.', what_it_is='SOURCE calls it a console.',
                                      steps=[dict(DOC['steps'][0], text='The attackers send a request, as TEXTS say.'), *DOC['steps'][1:]])))
        self.assertNotRegex(json.dumps({k: v for k, v in doc.items() if k != 'schema'}), P.SERVICE)
        self.assertEqual(doc['unknowns'], '')            # asked for again, and there was nothing
        doc, _f, _s = write(Fake(told(what_we_dont_know=''), open_now=['Who is behind it, SOURCE does not say.']))
        self.assertEqual(doc['unknowns'], 'Who is behind it, the source does not say.')

    def test_plain_words(self):
        for text, want in (('SOURCE does not say it.', 'The source does not say it.'), ('It is open. FACTS name none.', 'It is open. The source name none.'),
                           ('The advice of a data source.', 'The advice of a data source.'), ('An OPEN-SOURCE-TOOL', 'An OPEN-SOURCE-TOOL')):
            self.assertEqual(P.plain_words(text), want)

    def test_a_copied_sentence_is_asked_for_once_more(self):
        new = 'Somebody who gets past this check could use functions that were meant to stay closed.'
        page = told(what_this_means=self.COPIED + ' It is urgent for administrators.')
        doc, fake, _s = write(Fake(page, wrong={}, means=page['what_this_means']))
        self.assertEqual((fake.asked.count('own_words'), 'COPIED' in codes(doc)), (2, True))      # it came back as it was, twice: a note
        with mock.patch.object(W.Writer, 'other_words', return_value=new):
            doc, _f, _s = write(Fake(page, means=page['what_this_means']))
        self.assertEqual((doc['what_this_means'], 'COPIED' in codes(doc)), (new + ' It is urgent for administrators.', False))

    def test_brackets_say_what_a_thing_is(self):
        gloss = 'a sign the attackers use to get past the check'
        story = ['An exposed console can hand its hosts to anybody. The authorization check (%s) accepts malformed input.' % gloss, DOC['what_happened'][1]]
        doc, fake, _s = write(Fake(told(what_happened=story), wrong={gloss: gloss}))
        self.assertEqual(doc['what_happened'][0], story[0].replace(' (%s)' % gloss, ''))
        self.assertIn('bracket', fake.asked)

    def test_brackets_a_student_does_not_need_go_wherever_they_stand(self):
        story = ['A remote attacker (somebody without a login) can use the console.', DOC['what_happened'][1]]
        page = told(what_happened=story, what_this_means=DOC['what_this_means'].replace('an attacker', 'an attacker (somebody without a login)', 1))
        doc, fake, _s = write(Fake(page, terms=[('console', 'a page for orders'), ('authorization check', 'the test of a request')], basics=['somebody without a login', 'a page for orders']))
        self.assertEqual((doc['what_happened'][0], doc['what_this_means']), ('A remote attacker can use the console.', DOC['what_this_means']))
        self.assertIn('once: authorization check (', fake.question('page'))      # the one behind it is not asked for in the first place
        self.assertNotIn('once: console (', fake.question('page'))

    def test_the_abbreviation_in_front_of_an_explanation_stays(self):
        self.assertEqual(self.explained('The policy (CSP, a rule for the browser) blocks it.', [], no='a rule for the browser'), 'The policy (CSP) blocks it.')

    def test_brackets_never_stand_inside_a_name(self):
        means = 'software between a request and the application'
        for before, after in (('Attackers send the x-middleware-subrequest header.', None), ('Attackers call /opt/middleware/run and stop.', None), ('The Fir Middleware Suite accepts it.', None),
                              ('The middleware header is forged. The middleware trusts it.', 'The middleware header is forged. The middleware (%s) trusts it.' % means),
                              ('The x-middleware-subrequest header reaches the middleware.', 'The x-middleware-subrequest header reaches the middleware (%s).' % means)):
            with self.subTest(before):
                self.assertEqual(self.explained(before, [('middleware', means)], splits='middleware (%s) header' % means), after or before)
        torn = 'Attackers send the x-middleware (%s)-subrequest header.' % means
        self.assertEqual(self.explained(torn, []), 'Attackers send the x-middleware-subrequest header.')

    @staticmethod
    def explained(text, terms, splits='(no such words)', no='(no such words)'):
        w = W.Writer.__new__(W.Writer)
        w.ref, w.source, w.head, w.terms, w.prompts = C.pref, '', '', terms, W.prompts_of(Path(W.__file__).with_name('writer.txt'))
        w.model = SimpleNamespace(yes=lambda _stage, question: 9.0 if (splits in question if 'tear a name' in question else 'just as well without' not in question and no not in question) else -9.0)
        doc = {'subheadline': '', 'in_short': [], 'what_it_is': '', 'what_happened': [text], 'explanation': [], 'steps': [], 'attack': '', 'what_this_means': ''}
        w.explain(doc)
        return doc['what_happened'][0]

    def test_an_invented_name_in_brackets_takes_only_the_brackets_along(self):
        page = told(what_it_is='Xen Orchestra is a web-based management console (a page like those of Mimikatz).')
        self.assertEqual(write(Fake(page))[0]['what_it_is'], 'Xen Orchestra is a web-based management console.')


class WhatThisMeans(unittest.TestCase):
    SHORT = 'It is urgent for organizations that run the console, because the attack needs no account.'

    def test_one_sentence_is_too_little(self):
        doc, fake, _s = write(Fake(told(what_this_means=self.SHORT)))
        self.assertEqual((doc['what_this_means'], 'SHORT_ON_FACTS' in [m['code'] for m in doc['marks'] if m['place']]), (DOC['what_this_means'], False))
        self.assertIn('is not good yet: ' + self.SHORT, fake.question('means'))

    def test_two_sentences_that_leave_out_for_whom_it_is_urgent(self):
        doc, fake, _s = write(Fake(told(what_this_means='The attackers control every host. They can read the backups.')))
        self.assertEqual((doc['what_this_means'], fake.asked.count('means')), (DOC['what_this_means'], 1))

    def test_nothing_is_made_up_and_the_editor_hears_of_it(self):
        bad = 'It hit 77 firms. ' + self.SHORT
        for means in (self.SHORT, bad):
            with self.subTest(means):
                doc, fake, _s = write(Fake(told(what_this_means=self.SHORT), means=means, wrong={'It hit 77 firms.': ''}))
                self.assertEqual((doc['what_this_means'], fake.asked.count('means')), (self.SHORT, W.TURNS))
                self.assertEqual([m['code'] for m in doc['marks'] if m['place'] == 'what_this_means'], ['SHORT_ON_FACTS'])


class RareTerms(unittest.TestCase):
    TERM, MEANS = 'authorization check', 'the test of what a request may do'
    BARE = ['An exposed console can hand its hosts to anybody. “The authorization check” fails. The authorization check accepts malformed input.', DOC['what_happened'][1]]

    def test_the_writer_hears_which_terms_to_explain(self):
        doc, fake, _s = write(Fake(terms=[(self.TERM, self.MEANS)]))
        self.assertIn('- Explain in brackets where the story first uses it, once: authorization check (the test of what a request may do)\n', fake.question('page'))
        self.assertEqual((texts(doc), 'careful' in fake.asked), (texts(DOC), False))

    def test_what_is_no_explanation_is_left_out(self):
        for term, means in ((self.TERM, 'a check'), ('kernel race', self.MEANS), (self.TERM, 'an authorization check of a request'), (self.TERM, 'the test (a list) of requests'),
                            (self.TERM, 'a test that says of every single request what it may and may not do'), (self.TERM, 'the test Mimikatz makes'), ('', self.MEANS)):
            with self.subTest(term + means):
                wrong = {'a check': ''} if means == 'a check' else {}
                self.assertNotIn('Explain in brackets where', write(Fake(terms=[(term, means)], wrong=wrong))[1].question('page'))

    def test_the_basics_need_no_explanation(self):
        for term in ('SQL injection', 'email parsing', 'root privileges', 'indicators of compromise', 'Defense-in-Depth', 'OS command injection'):
            self.assertTrue(W.basic(term), term)
        for term in ('DNS hijacking', 'deserialization of untrusted data', 'reverse SOCKS proxy', 'certificate pinning', 'webshell', 'authorization check'):
            self.assertFalse(W.basic(term), term)

    def test_an_explanation_behind_other_words_is_told_anew(self):
        story = [DOC['what_happened'][0].replace('The authorization check (', 'The console (') + ' The authorization check accepts it.', DOC['what_happened'][1]]
        _d, fake, _s = write(Fake(told(what_happened=story), terms=[(self.TERM, self.MEANS)]))
        self.assertIn('The brackets behind “console” explain “authorization check”.', fake.question('careful'))

    def test_an_explanation_stands_once_and_never_in_other_brackets(self):
        bracket = ' (%s)' % self.MEANS
        story = ['The authorization check%s fails. The authorization check%s accepts malformed input.' % (bracket, bracket), DOC['what_happened'][1]]
        doc, _f, _s = write(Fake(told(what_happened=story), terms=[(self.TERM, self.MEANS)]))
        self.assertEqual(doc['what_happened'][0], 'The authorization check%s fails. The authorization check accepts malformed input.' % bracket)
        story = ['One request (the authorization check fails) is enough. The authorization check accepts malformed input.', DOC['what_happened'][1]]
        doc, _f, _s = write(Fake(told(what_happened=story), terms=[(self.TERM, self.MEANS)]))
        self.assertEqual(doc['what_happened'][0], 'One request (the authorization check fails) is enough. The authorization check%s accepts malformed input.' % bracket)

    def test_a_card_does_not_explain_what_is_explained_above(self):
        cards = [dict(DOC['steps'][0], text='An unauthenticated request (the test of a request) gets to the console.'), *DOC['steps'][1:]]
        doc, _f, _s = write(Fake(told(steps=cards)))
        self.assertEqual(doc['steps'][0]['text'], 'An unauthenticated request gets to the console.')

    def test_brackets_the_writer_forgot_are_asked_for_and_then_put_in(self):
        doc, fake, _s = write(Fake(told(what_happened=self.BARE), terms=[(self.TERM, self.MEANS)]))
        self.assertIn('[what_happened] Explain “authorization check” in brackets where you first use it: authorization check (the test of what a request may do).', fake.question('careful'))
        self.assertEqual(doc['what_happened'][0], self.BARE[0].replace('The authorization check accepts', 'The authorization check (the test of what a request may do) accepts'))

    def test_a_long_explanation_is_a_remark(self):
        long = DOC['what_happened'][0].replace(self.MEANS, 'the test that decides for every single request what it may do and what not')
        _d, fake, _s = write(Fake(told(what_happened=[long, DOC['what_happened'][1]])))
        self.assertIn('an explanation in brackets has up to 10.', fake.question('careful'))


class Drafts(unittest.TestCase):
    def test_every_part_from_the_draft_where_the_check_finds_least(self):
        phases, bad = [], 'Everybody in the world is hit.'
        pages = told(subheadline=bad), told(), told(what_it_is=bad)
        doc, fake, store = write(Fake(*pages, wrong={bad: bad}), phases=phases)
        self.assertEqual((phases, fake.asked.count('page'), 'careful' in fake.asked), (['draft', 'verify'], W.DRAFTS, False))
        self.assertEqual((texts(doc), codes(doc)), (texts(DOC), []))
        self.assertEqual((doc['covered_cves'], doc['update'].startswith('Update Vates Xen Orchestra')), (['CVE-2026-12345', 'CVE-2026-12346'], True))
        first = 'An exposed Xen Orchestra console can hand its managed hosts to somebody without an account.'
        self.assertEqual(store.new, [(first, [job()['input']['evidence_snapshot']['topic']['subject_key']])])

    def test_the_same_way_for_an_investigation(self):
        doc, fake, _s = write(Fake(told('investigation'), advice=ADVICE['investigation']), j=job(True))
        self.assertNotIn('covered_cves', doc)
        self.assertEqual((doc['steps'], doc['attack'], doc['attacker_gets']), (CARDS, '', ''))
        self.assertEqual((doc['what_to_do'], doc['update'], doc['conditions']), (PAGES['investigation']['document']['what_to_do'], '', []))
        self.assertIn('Fernwood Labs', fake.sessions[0][0]['content'])

    def test_what_a_reader_notices_first_makes_a_part_the_lesser_one(self):
        story, twice = DOC['what_happened'], 'The console does not ask who is there before it acts.'
        copied = 'When that check can be bypassed, an attacker could reach functions that should have remained restricted.'
        for lesser in ({'headline': 'Strangers can take over a console'},
                       {'what_happened': ['On 7 December 2026 the CISA list grew.', 'More is not known.']},
                       {'what_happened': [twice + ' ' + twice, *story]},
                       {'what_this_means': 'CISA lists CVE-2026-12345 as used in attacks. ' + DOC['what_this_means']},
                       {'what_this_means': copied + ' It is urgent for administrators.'},
                       {'what_this_means': 'Whoever controls the console controls every host.'},
                       {'subheadline': 'It concerns ' + 'everybody and ' * 40 + 'nobody else.'},
                       {'what_to_do': []}):
            with self.subTest(lesser):
                self.assertEqual(texts(write(Fake(told(**lesser), told(), told(**lesser)))[0]), texts(DOC))

    def test_another_beginning_than_last_time(self):
        other = ['Nobody at the door asks who you are.', *DOC['what_happened']]
        doc, _f, _s = write(Fake(told(), told(), told(what_happened=other)), store=Store([DOC['what_happened'][0].split('.')[0]]))
        self.assertEqual(doc['what_happened'], other)

    def test_prompts_are_the_frozen_ones(self):
        text = (Path(W.__file__).parent / 'writer.txt').read_text(encoding='utf-8').replace('\r\n', '\n')
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest()[:16], FROZEN)
        self.assertEqual(set(W.prompts()), set(ASKED) | {'source', 'about', 'look', 'no_setting', 'update_known', 'versions_shown', 'versions_missing', 'table_wrong', 'cards', 'explain_wrong', 'headlines_people', 'headlines_wrong', 'role_normal', 'role_mistake', 'role_result'})

    def test_attackers_in_the_text(self):
        page = told(headline='Attackers take over Xen Orchestra hosts', what_it_is='Hackers like consoles. A hacker needs no account.',
                    steps=[{'title': 'Hackers reach the console', 'text': 'The hacker sends a request.'}] * 3)
        doc = P.document(page)
        self.assertEqual((doc['headline'], doc['what_it_is']), ('Attackers take over Xen Orchestra hosts', 'Attackers like consoles. An attacker needs no account.'))
        self.assertEqual(doc['steps'][0], {'title': 'Attackers reach the console', 'text': 'The attacker sends a request.'})

    HEADS = ('A request without an account rules Xen Orchestra hosts', 'Xen Orchestra obeys whoever reaches its console', 'Control of every host goes to strangers in Xen Orchestra')

    def test_headlines_that_begin_with_different_things(self):
        for best, begun, want in ((1, [], 0), (2, [], 1), (3, [], 2), (1, ['way_in'], 1), (1, ['way_in', 'product'], 0), (1, ['way_in', 'product', 'way_in', 'loss'], 1)):
            with self.subTest(begun=begun, best=best):
                store = Store()
                store.begun_with = begun
                doc, fake, _s = write(Fake(heads=[self.HEADS], best=best), store=store)
                self.assertEqual((doc['headline'], store.lead), (self.HEADS[want], ('way_in', 'product', 'loss')[want]))
        self.assertIn('begins with the name of the product', fake.question('headlines'))

    def test_no_headline_of_a_flaw_begins_with_hackers(self):
        bad = ('Hackers take over Xen Orchestra hosts', 'Remote attackers rule Xen Orchestra', 'Control goes to strangers')
        doc, fake, _s = write(Fake(heads=[bad, self.HEADS]))
        self.assertEqual((doc['headline'], fake.asked.count('headlines')), (self.HEADS[0], 2))
        again = fake.sessions[[i for i, x in enumerate(fake.asked) if x == 'headlines'][1]][-1]['content']
        self.assertIn('“Hackers take over Xen Orchestra hosts” begins with the attackers.', again)
        self.assertIn('names neither the product nor its maker', again)
        for heads in ((bad, bad), (('Thousands of hosts fall to Xen Orchestra', '', ''), ('CVE-2026-12345 opens Xen Orchestra to all', 'Xen Orchestra ' + 'word ' * 12, 'Xen'),), ((self.HEADS[0], '', ''),)):
            wrong = {self.HEADS[0]: self.HEADS[0]}
            self.assertEqual(write(Fake(heads=heads, wrong=wrong))[0]['headline'], DOC['headline'])

    def test_a_campaign_may_begin_with_its_people(self):
        doc, fake, _s = write(Fake(told('investigation'), advice=ADVICE['investigation'], heads=[('', '', '', 'Hackers wait for the update of LedgerDesk')]), j=job(True))
        self.assertEqual(doc['headline'], 'Hackers wait for the update of LedgerDesk')
        self.assertIn('begins with the name of the group', fake.question('headlines'))

    def test_only_the_first_card_begins_with_attackers(self):
        cards = [dict(x, title=t) for x, t in zip(DOC['steps'], ('Attackers reach the console', 'Attackers send a request', 'Attackers gain full control'))]
        for result, last in (('Control of every host', 'Control of every host'), ('Gain control', 'Gain full control'), ('Attackers rule', 'Gain full control')):
            doc = write(Fake(told(steps=cards), cards=cards, result=result))[0]
            self.assertEqual([x['title'] for x in doc['steps']], ['Attackers reach the console', 'Send a request', last])
            self.assertEqual([x['text'] for x in doc['steps']], [x['text'] for x in DOC['steps']])

    def test_what_the_last_headlines_began_with(self):
        with tempfile.TemporaryDirectory() as d:
            begun = Beginnings(Path(d) / 'told.jsonl')
            (Path(d) / 'told.jsonl').write_text('{"first": "Old.", "cves": ["CVE-1"]}\n', encoding='utf-8')
            begun.add('A.', ['CVE-2'], 'way_in')
            begun.add('B.', ['CVE-3'], 'loss')
            self.assertEqual((begun.last(['CVE-9']), begun.leads(['CVE-9']), begun.leads(['CVE-3'])), (['Old.', 'A.', 'B.'], ['way_in', 'loss'], ['way_in']))

    def test_versions_in_words(self):
        for cell, want in (('>=1.74.2, <1.83.7', '1.74.2 before 1.83.7'), ('>= 1.0,<= 1.3', '1.0 through 1.3'), ('<= 1.3.20', 'through 1.3.20'), ('< 9.4', 'before 9.4'), ('4.35.0 through 4.35', '4.35.x'),
                           ('4.35.0 through 4.35.*', '4.35.x'), ('4.35.0 through 4.35.7', '4.35.0 through 4.35.7'), ('14.35.0 through 4.35', '14.35.0 through 4.35'), ('through 4.30', 'through 4.30'),
                           ('>= 2.0', '2.0 and later'), ('=>14.0 <14.2.25', '14.0 before 14.2.25'), ('= 1.2.3', '1.2.3'), ('10.2.0 to 10.2.3', '10.2.0 to 10.2.3'), ('>= 1.0, < 1.2; >= 2.0, < 2.4', '1.0 before 1.2; 2.0 before 2.4')):
            self.assertEqual(in_words(cell), want)
            if 'x' not in want:
                a, b = Range(cell), Range(want)
                self.assertEqual((a.all, a.open, a.high), (b.all, b.open, b.high))
        self.assertEqual([the_release(x) for x in ('>=1.83.7', '>= 1.83.7', '1.83.7', 'see the advisory')], ['1.83.7', '1.83.7', '1.83.7', 'see the advisory'])

    def test_the_schema_keeps_a_quotation_from_ending_a_text(self):
        pattern = P.FIELDS['what_it_is']['pattern']
        self.assertRegex('They said “it is open.”', pattern)
        for bad in ('They said "it is open."', 'They said that this '):
            self.assertNotRegex(bad, pattern)


class Check(unittest.TestCase):
    def test_it_knows_the_source_and_not_who_wrote_the_sentence(self):
        _d, fake, _s = write()
        doubt = fake.sessions[len(fake.asked) - 1 - fake.asked[::-1].index('mislead')]
        self.assertEqual((len(doubt), 'You are a security engineer' in doubt[0]['content']), (1, False))
        self.assertIn('By SOURCE it is like this:\n- It hits the console only.\n- An account is not needed.', doubt[0]['content'])
        source = fake.sessions[0][0]['content'].split('END OF SOURCE')[0]
        self.assertTrue(doubt[0]['content'].startswith(source))      # the same beginning: the model reads the source once

    def test_a_model_without_probabilities_is_understood(self):
        bad, new = DOC['what_happened'][1], 'It could hit consoles.'
        self.assertEqual(write(Fake(wrong={bad: new}, first=False))[0]['what_happened'][1], new)


class Careful(unittest.TestCase):
    old, new = 'CISA lists CVE-2026-12345 as used in attacks.', 'CISA says CVE-2026-12345 was used in attacks.'

    def test_the_part_with_a_doubted_sentence_is_told_anew_as_a_whole(self):
        doc, fake, _s = write(Fake(wrong={self.old: self.new}))
        self.assertEqual((texts(doc), codes(doc)), (dict(texts(DOC), what_happened=[DOC['what_happened'][0], self.new]), []))
        at = fake.asked.index('careful')
        self.assertEqual([m['role'] for m in fake.sessions[at]], ['user', 'assistant', 'user'])
        self.assertIn('1. [what_happened] “%s” SOURCE says: The bulletin says so' % self.old, fake.question('careful'))
        self.assertIn('each as a whole: what_happened.', fake.question('careful'))
        self.assertEqual((list(fake.shapes[at]['properties']), 'less' in fake.asked), (['what_happened'], False))

    def test_the_writer_corrects_the_page_that_came_out_of_the_drafts(self):
        bad, new = 'It hit every console there is.', 'It could hit consoles.'
        doc, fake, _s = write(Fake(told(subheadline=bad), told(subheadline=bad, headline=bad), told(subheadline=bad, headline=bad), wrong={bad: new}))
        self.assertEqual((doc['headline'], doc['subheadline']), (DOC['headline'], new))
        shown = json.loads(fake.sessions[fake.asked.index('careful')][1]['content'])
        self.assertEqual((shown['headline'], shown['subheadline'], list(shown)), (DOC['headline'], bad, list(P.FIELDS)))

    def test_what_code_noticed_is_told_too(self):
        head = 'Strangers can take over a console'
        doc, fake, _s = write(Fake(told(headline=head), wrong={head: 'Strangers can take over Xen Orchestra'}))
        self.assertIn('[headline] The headline names neither the product nor its maker.', fake.question('careful'))
        self.assertEqual(doc['headline'], 'Strangers can take over Xen Orchestra')

    def test_the_better_part_stays_and_the_owner_sees_the_doubt(self):
        doc, fake, _s = write(Fake(wrong={self.old: self.old}))
        self.assertEqual((doc['what_happened'][1], fake.asked.count('careful'), fake.asked.count('less')), (self.old, 1, 2))
        mark = doc['marks'][0]
        self.assertEqual((mark['code'], mark['place'], mark['text'], mark['why']), ('UNCONFIRMED', 'what_happened/1', self.old, '“%s” SOURCE says: The bulletin says so: %s'.replace('SOURCE', 'the source') % (self.old, self.old)))

    def test_what_the_source_does_not_have_may_go(self):
        s = 'Administrators use it to run virtual machines and take backups.'
        doc, fake, _s = write(Fake(wrong={s: ''}, nothing=[s]))
        self.assertEqual(doc['what_it_is'], 'Xen Orchestra is a web-based management console.')
        self.assertIn('SOURCE says nothing about it.', fake.question('careful'))

    def test_versions_are_left_to_the_table(self):
        point = 'Releases 6.9.2 and 6.10.1 fix it.'      # true and still not the business of the writer
        doc, _f, _s = write(Fake(told(in_30_seconds=[point, *DOC['in_short'][1:]]), wrong={point: 'New releases fix it.'}))
        self.assertEqual(doc['in_short'], ['New releases fix it.', *DOC['in_short'][1:]])

    def test_nobody_knows_who_the_attacker_is(self):
        story = [DOC['what_happened'][0], 'An attacker sends one request. He needs no account.']
        _d, fake, _s = write(Fake(told(what_happened=story)))
        self.assertIn('“He needs no account.” Nobody knows who the attacker is: say they.', fake.question('careful'))

    def test_two_sure_points_are_better_than_three(self):
        s = DOC['in_short'][0]
        doc, _f, _s = write(Fake(wrong={s: s}))
        self.assertEqual((doc['in_short'], doc['marks'][0]['code'], doc['marks'][0]['text']), (DOC['in_short'][1:], 'REMOVED', s))


class HowItWorks(unittest.TestCase):
    """The paragraphs in front of the cards (owner 28.12): what is general is asked in another way than what is said of the case."""
    GENERAL = 'Every order carries the session of the administrator who has sent it, and that is why a host carries out whatever the console passes on to it.'
    CASE = 'Here this question is missing for one kind of request.'

    def test_a_general_sentence_is_judged_without_the_source(self):
        doc, fake, _s = write(Fake(general=[self.GENERAL]))
        self.assertEqual((doc['explanation'], codes(doc)), (HOW, []))
        asked = [s[-1]['content'] for n, s in zip(fake.asked, fake.sessions) if n in ('is_right', 'is_mistake')]
        self.assertFalse(any('SOURCE' in q for q in asked))
        self.assertEqual(sum(self.GENERAL in q for q in asked), 2)
        self.assertNotIn('mislead', [n for n, s in zip(fake.asked, fake.sessions) if 'SENTENCE: ' + self.GENERAL in s[-1]['content'] and n != 'is_case'])
        self.assertIn('mislead', [n for n, s in zip(fake.asked, fake.sessions) if 'SENTENCE: ' + self.CASE in s[-1]['content']])

    def test_a_wrong_general_sentence_is_told_anew(self):
        right = 'The console sees from the session who has sent an order.'
        doc, fake, _s = write(Fake(general=[self.GENERAL, right], wrong={self.GENERAL: right}))
        self.assertIn('“%s” is technically wrong or not exact. Right is: It is the other way round.' % self.GENERAL, self.second(fake))
        self.assertEqual((doc['explanation'], codes(doc)), ([HOW[0].replace(self.GENERAL, right), *HOW[1:]], []))

    def test_one_that_stays_wrong_goes_and_is_no_matter_for_the_owner(self):
        doc, _f, _s = write(Fake(general=[self.GENERAL], wrong={self.GENERAL: self.GENERAL}))
        self.assertNotIn(self.GENERAL, ' '.join(doc['explanation']))
        self.assertEqual([(m['code'], m['place'], m['text']) for m in doc['marks'] if m['code'] in ('REMOVED', 'UNCONFIRMED')], [('REMOVED', 'explanation/0', self.GENERAL)])
        rest, joined = doc['explanation'][0], 'A web console sends orders to many hosts. It knows who gives them.'      # what is left reads on
        self.assertEqual(write(Fake(general=[self.GENERAL], wrong={self.GENERAL: self.GENERAL}, mended={rest: joined}))[0]['explanation'][0], joined)

    def test_a_sentence_with_the_product_is_never_general(self):
        w = SimpleNamespace(facts=SimpleNamespace(known=True, name='Vates Xen Orchestra', vendor='Vates'), ref=C.pref, prompts=W.prompts(), head='', model=SimpleNamespace(yes=lambda *_a: -20))
        for sentence, general in (('A proxy checks every request.', True), ('Xen Orchestra checks every request.', False), ('CVE-2026-1 is such a flaw.', False)):
            self.assertEqual(W.Writer.is_general(w, 'explanation/0', '', sentence), general, sentence)
        self.assertFalse(W.Writer.is_general(w, 'what_happened/0', '', 'A proxy checks every request.'))

    def test_a_technical_mistake_is_never_a_light_doubt(self):
        def doubt(right, wrong):
            told = iter((right, wrong))
            return W.Writer.technically_wrong(SimpleNamespace(prompts=W.prompts(), model=SimpleNamespace(yes=lambda *_a: next(told))), '', 'A proxy reads the trailer first.')
        self.assertEqual([doubt(*x) for x in ((20, -20), (0, 3), (-4.4, 4.5), (-20, 20))], [-1, 0.75, W.WRONG_VICTIMS, 10])
        self.assertGreater(W.WRONG_VICTIMS, W.UNSURE)

    @staticmethod
    def second(fake):
        """The question that asks for the paragraphs once more."""
        return [s[-1]['content'] for n, s in zip(fake.asked, fake.sessions) if n == 'explain'][1]

    def test_nothing_new_gets_in(self):
        for bad in ('Such consoles were attacked 77 times.', 'It is written down in RFC 9112.', 'The company Acme was the first to find it.'):
            doc, _f, _s = write(Fake(how=[[HOW[0] + ' ' + bad, *HOW[1:]]], general=[bad]))
            self.assertEqual(doc['explanation'], HOW, bad)
        self.assertIn('LDAP', write(Fake(how=[[HOW[0] + ' The console speaks LDAP.', *HOW[1:]]]))[0]['explanation'][0])      # a protocol is no foreign name here

    def test_too_few_words_are_asked_for_again(self):
        doc, fake, _s = write(Fake(how=[['A console sends orders.', 'This one does not ask.', 'Everybody is an administrator.'], HOW]))
        self.assertEqual((doc['explanation'], fake.asked.count('explain')), (HOW, 2))
        self.assertIn('13 words are too few', self.second(fake))

    def test_what_follows_from_a_flaw_is_only_possible(self):
        sure = 'Attackers read the passwords of all users.'
        doc, fake, _s = write(Fake(how=[[*HOW[:2], HOW[2] + ' ' + sure]], general=[sure], wrong={'CISA lists it.': 'x'}))
        self.assertTrue(any('light' in m['why'] and m['text'] == sure for m in doc['marks']))


class SevenThings(unittest.TestCase):
    """What came back in three and more articles of ten (owner 28.12)."""
    MEANS = DOC['what_this_means']

    def test_the_first_sentence_is_the_next_step(self):
        first, old = C.pref.sentences(self.MEANS)[0], 'The attackers can send orders without an account.'
        doc, fake, _s = write(Fake(told(what_this_means=self.MEANS.replace(first, old)), retold=[old], means=self.MEANS))
        self.assertEqual((doc['what_this_means'], 'means' in fake.asked), (self.MEANS, True))
        self.assertNotIn('means', write()[1].asked)

    def test_a_next_step_the_source_leaves_out_may_stand_but_not_a_wrong_one(self):
        first, step = C.pref.sentences(self.MEANS)[0], 'From there the attackers may move on to other systems.'
        page = told(what_this_means=self.MEANS.replace(first, step))
        doc, fake, _s = write(Fake(page))
        self.assertIn('is_right', [n for n, s in zip(fake.asked, fake.sessions) if step in s[-1]['content']])
        self.assertNotIn('stronger', [n for n, s in zip(fake.asked, fake.sessions) if 'SENTENCE: ' + step in s[-1]['content']])
        led_to = 'Before it stands: ' + C.pref.sentences(HOW[2])[0]      # and by what the attacker has by then
        self.assertTrue([s for n, s in zip(fake.asked, fake.sessions) if n == 'is_right' and step in s[-1]['content'] and led_to in s[-1]['content']])
        self.assertNotIn(step, [m['text'] for m in doc['marks']])
        self.assertNotIn(step, write(Fake(page, wrong={step: step}, means=self.MEANS))[0]['what_this_means'])

    def test_who_has_to_hurry_and_why(self):
        w = SimpleNamespace(ref=C.pref)
        for means, enough in (('The attackers can read mails. It is urgent for organizations that run the console.', False),
                              ('The attackers can read mails. Hosters have to act first, because the attack needs no account.', True),
                              ('The attackers can read mails. This is urgent because the attack needs no account.', False),
                              ('Hosters have to act first, because the attack needs no account.', False)):
            self.assertEqual(W.Writer.says_enough(w, means), enough, means)

    def test_the_third_point_says_what_to_do_now(self):
        self.assertEqual(write()[0]['in_short'], [*DOC['in_short'][:2], NOW])
        points = [*DOC['in_short'][:2], 'CISA has listed the flaw since 1 December 2026.']
        self.assertEqual(write(Fake(told(in_30_seconds=points)))[0]['in_short'][2], NOW)
        with mock.patch.object(W.Facts, 'fix', lambda _s: ''):      # no fix: the main advice of the source
            self.assertEqual(write()[0]['in_short'][2], DOC['what_to_do'][0])
            lines = ['Follow the instructions in the workaround block of the bulletin.', *ADVICE['group']]      # advice that only points to another text is not the main one
            page = told(what_to_do=[{'advice': i + 1, 'text': x} for i, x in enumerate(lines)])
            j = job()
            next(s for s in j['input']['evidence_snapshot']['sources'] if s['role'] == 'vendor_advisory')['fragments'][0]['text'] += ' ' + lines[0]
            self.assertEqual(write(Fake(page, advice=lines), j)[0]['in_short'][2], lines[1])

    def test_an_investigation_keeps_its_points(self):
        doc = write(Fake(told('investigation'), advice=ADVICE['investigation']), j=job(True))[0]
        self.assertEqual(doc['in_short'], told('investigation')['in_30_seconds'])

    def test_the_title_of_a_cwe_is_no_noun(self):
        for text in ('Acme contains a generation of predictable numbers or identifiers vulnerability.', 'Acme has a deserialization of untrusted data vulnerability.',
                     'This is an incorrect authorization.', 'This is a case of incorrect authorization.', 'It suffers from an improper restriction of operations.', 'This improper input validation confuses it.', 'Improper synchronization can crash it.', 'This is an incomplete comparison with missing factors.', 'Hackers get in through incorrect authorization', 'They trigger an improper restriction of operations within the bounds of a memory buffer (writing outside of it).', 'It contains an improper verification of a cryptographic signature vulnerability.', 'Acme uses a generation of predictable numbers or identifiers (CWE-340).'):
            self.assertRegex(text, W.LABEL_OF_CWE)
        for text in ('Acme does not verify the signature.', 'It has a race condition.', 'The attack is a deserialization of data the server trusts.', 'Attackers use an SQL injection.',
                     'The console deserializes untrusted data.'):
            self.assertNotRegex(text, W.LABEL_OF_CWE)
        new = 'The console does not check who sends an order.'
        label = 'The console contains an improper authorization vulnerability.'
        doc, fake, _s = write(Fake(told(what_happened=[DOC['what_happened'][0], label]), wrong={label: new}))
        self.assertIn('is the title of a CWE. Say with a verb', fake.question('careful'))
        self.assertNotIn(label, doc['what_happened'])
        page = told(what_happened=[*DOC['what_happened'], label])       # the writer does not listen: one more try on its own, else it goes
        self.assertEqual(write(Fake(page, mended={label: new}))[0]['what_happened'], [*DOC['what_happened'], new])
        self.assertEqual(write(Fake(page))[0]['what_happened'], DOC['what_happened'])

    def test_what_it_is_speaks_of_the_product(self):
        flaw, product = 'The story is about a missing check in the console.', 'Xen Orchestra manages virtual machines.'
        doc, fake, _s = write(Fake(told(what_it_is=flaw), no_product=[flaw], product=product))
        self.assertEqual((doc['what_it_is'], fake.asked.count('what_is')), (product, 1))
        self.assertEqual(write(Fake(told(what_it_is=flaw), no_product=[flaw], product=flaw))[0]['what_it_is'], flaw)      # once, and no more

    def test_the_first_paragraph_does_not_rule_out_the_flaw(self):
        bad = 'An order without an account never reaches a host.'
        doc, fake, _s = write(Fake(how=([HOW[0] + ' ' + bad, *HOW[1:]], HOW), denying=[bad]))
        self.assertEqual((doc['explanation'], fake.asked.count('explain')), (HOW, 2))
        self.assertIn('“%s” contradicts the flaw' % bad, fake.sessions[len(fake.asked) - 1 - fake.asked[::-1].index('explain')][-1]['content'])
        self.assertIn('SOURCE', fake.question('denies_flaw'))
        doc = write(Fake(how=([HOW[0] + ' ' + bad, *HOW[1:]],), denying=[bad]))[0]      # and one that comes back every time goes
        self.assertNotIn(bad, ' '.join(doc['explanation']))

    def test_a_line_below_the_table_that_holds_without_its_condition_goes(self):
        line = 'The console can be attacked only when the guest API is switched on.'
        self.assertEqual(write(Fake(settings=(line,)))[0]['conditions'], [line])
        self.assertEqual([write(Fake(settings=(line,), needless=[line]))[0]['conditions']], [[]])

    def test_the_first_paragraph_names_no_protection(self):
        bad = 'To stay secure, the server must validate every request.'
        doc, fake, _s = write(Fake(how=([HOW[0] + ' ' + bad, *HOW[1:]], HOW)))
        self.assertEqual((doc['explanation'], fake.asked.count('explain')), (HOW, 2))
        self.assertIn('“%s” tells what has to protect the system.' % bad, fake.sessions[len(fake.asked) - 1 - fake.asked[::-1].index('explain')][-1]['content'])

    def test_the_first_paragraph_is_no_statement_about_the_case(self):
        w = SimpleNamespace(facts=SimpleNamespace(known=True, name='Vates Xen Orchestra', vendor='Vates'), ref=C.pref, prompts=W.prompts(), head='', model=SimpleNamespace(yes=lambda *_a: 20))
        for sentence, general in (('The server relies on this destination to know where to send a request.', True), ('Xen Orchestra sends a request to every host.', False),
                                  ('Attackers have sent such requests since May.', False)):
            self.assertEqual(W.Writer.is_general(w, 'explanation/0', '', sentence), general, sentence)
        self.assertFalse(W.Writer.is_general(w, 'explanation/1', '', 'The server sends the request to any destination.'))
        s = C.pref.sentences(HOW[0])[0]
        _d, fake, _s = write(Fake(wrong={s: s}))
        self.assertIn('tells only how the technology works when all is well', fake.question('tell_anew'))

    def test_what_is_told_twice_in_the_explanation_goes(self):
        again = 'The attacker sends such a request to the console once more.'
        how = [HOW[0], HOW[1] + ' ' + again, HOW[2] + ' ' + again]
        doc, fake, _s = write(Fake(how=(how,)))
        self.assertEqual((doc['explanation'], 'tell_anew' in fake.asked), ([HOW[0], how[1], HOW[2]], False))      # and nothing else of the paragraph is lost
        short = [HOW[0], HOW[1] + ' ' + again, 'The attacker gives orders. ' + again]      # an explanation that would get too short is told anew
        self.assertIn('tell something new in its place', write(Fake(how=(short,)))[1].question('tell_anew'))
        gives = 'The attacker gives orders. '
        fake = write(Fake(how=(short,), mended={gives + again: again + ' ' + again}))[1]      # one that repeats the paragraph above is not taken
        self.assertEqual(fake.asked.count('tell_anew'), W.AGAIN)
        how[2] = again + ' This opens every host.'       # what points back to it is told anew
        self.assertIn('tell_anew', write(Fake(how=(how,)))[1].asked)

    def test_two_fixes_for_one_branch_are_seen_by_code(self):
        j = job()
        nvd = next((s for s in j['input']['evidence_snapshot']['sources'] if s['role'] == 'nvd'), None)
        if not nvd:
            self.skipTest('the example has one publisher')
        nvd['fragments'][0]['text'] += ' Release 6.9.2 is still affected, only 6.9.5 closes the hole.'
        marks = [m for m in write(j=j)[0]['marks'] if m['code'] == 'SOURCES_DIFFER']
        self.assertEqual((len(marks), marks[0]['why'].startswith('versions: “')), (1, True))


class Settle(unittest.TestCase):
    """What the machine puts right by itself, and what is left for the owner."""
    LINE = DOC['what_happened'][1]
    VISIBLE = ('UNCONFIRMED', 'SOURCES_DIFFER', 'NO_BULLETIN', 'TABLE_GAP', 'TABLE_GUESSED')

    def visible(self, doc):
        return [m['code'] for m in doc['marks'] if m['code'] in self.VISIBLE]

    def test_a_doubted_sentence_is_mended(self):
        new = 'The bulletin lists the flaw.'
        doc, fake, _s = write(Fake(wrong={self.LINE: self.LINE}, mended={self.LINE: new}))
        self.assertEqual((doc['what_happened'][1], self.visible(doc)), (new, []))
        self.assertIn('The bulletin says so', fake.question('mend'))

    def test_told_stronger_than_the_source(self):
        new = 'The bulletin lists the flaw.'
        doc, fake, _s = write(Fake(strong=[self.LINE], mended={self.LINE: new}))
        self.assertEqual((doc['what_happened'][1], self.visible(doc)), (new, []))
        self.assertIn('told stronger than', fake.question('mend'))
        doc = write(Fake(strong=[self.LINE]))[0]
        self.assertEqual((doc['what_happened'][1], self.visible(doc)), (self.LINE, ['UNCONFIRMED']))

    def test_what_the_source_has_nothing_of_goes(self):
        doc, _f, _s = write(Fake(wrong={self.LINE: self.LINE}, nothing=[self.LINE]))
        self.assertNotIn(self.LINE, doc['what_happened'])
        self.assertEqual([(m['code'], m['text']) for m in doc['marks'] if m['code'] == 'REMOVED'], [('REMOVED', self.LINE)])

    def test_a_long_text_is_made_shorter(self):
        long, short = 'It ' + 'really ' * 18 + 'listens beyond the network.', 'It listens beyond the network.'
        doc, fake, _s = write(Fake(told(in_30_seconds=[long, *DOC['in_short'][1:]]), short={long: short}))
        self.assertEqual((doc['in_short'][0], codes(doc)), (short, []))
        self.assertIn('It has 23 words, its place holds 15.', fake.question('shorter'))
        doc = write(Fake(told(in_30_seconds=[long, *DOC['in_short'][1:]])))[0]      # no shorter one: a note, nothing for the owner
        self.assertEqual((doc['in_short'][0], codes(doc), self.visible(doc)), (long, ['LONG'], []))

    def test_sources_that_contradict_each_other(self):
        j = job()
        for s in j['input']['evidence_snapshot']['sources']:
            if s['role'] == 'nvd':
                s['fragments'][0]['text'] += ' The attacker needs an account.'
        texts_of = [f['text'] for s in j['input']['evidence_snapshot']['sources'] if s['role'] == 'vendor_advisory' for f in s['fragments']]
        if not any(s['role'] == 'nvd' for s in j['input']['evidence_snapshot']['sources']):
            self.skipTest('the example has one publisher')
        one = ' '.join(texts_of[0].split()[:5])
        for pair, marks in (((('needs', one, 'The attacker needs an account.'),), ['SOURCES_DIFFER']), ((('needs', one, 'Nobody wrote this down.'),), []), ((('needs', one, one),), [])):
            doc = write(Fake(pairs=pair), j)[0]
            self.assertEqual(self.visible(doc), marks)


class FiveThings(unittest.TestCase):
    """The checks of the contract at the end: numbers, versions, dates, names, copied text."""

    def test_what_is_invented_is_told_anew_or_goes(self):
        bad = {'It hit 77 firms.': 'It hit firms.', 'It began on 3 May 2026.': 'It began on 4 May 2026.'}
        story = ['The console does not ask who is there. It hit 77 firms. It began on 3 May 2026.', 'CISA lists it.']
        doc, _f, _s = write(Fake(told(what_happened=story), wrong=bad))
        self.assertEqual(doc['what_happened'][0], 'The console does not ask who is there. It hit firms.')
        self.assertIn(('REMOVED', 'date: 4 May 2026'), [(m['code'], m['why']) for m in doc['marks']])

    def test_the_headline_stays_and_is_marked(self):
        s = 'Iron Gate breaks into Xen Orchestra'
        doc, _f, _s = write(Fake(told(headline=s)))
        self.assertEqual((doc['headline'], [m['why'] for m in doc['marks'] if m['code'] == 'NAME']), (s, ['Gate']))

    def test_copied_text_is_only_marked(self):
        line = 'The advisory says that the affected service normally checks who is making a request before allowing protected actions.'
        doc, _f, _s = write(Fake(told(what_happened=[line, 'CISA lists it.'])))
        self.assertEqual((doc['what_happened'][0], codes(doc).count('COPIED')), (line, 1))

    def test_the_news_of_the_list_is_the_end_of_a_story(self):
        news, story = 'On 7 December 2026 the CISA list grew.', DOC['what_happened'][0]
        doc, _f, _s = write(Fake(told(what_happened=[news, story]), wrong={}))
        self.assertEqual(doc['what_happened'], [story, news])


class NeverLost(unittest.TestCase):
    def test_a_long_text_is_neither_cut_nor_thrown_away(self):
        long = 'The console ' + ' '.join('and %s' % w for w in 'here there now then soon later again once twice often seldom never always still yet'.split() * 3) + ' does not ask who is there.'
        head = 'Xen Orchestra ' + ' '.join('word%s' % chr(97 + i) for i in range(20))
        doc, _f, _s = write(Fake(told(headline=head, what_to_do=[{'advice': 1, 'text': long}])))
        self.assertEqual((doc['headline'], doc['what_to_do'], codes(doc).count('LONG')), (head, [long], 2))

    def test_a_link_or_a_tag_becomes_plain_text(self):
        doc, _f, _s = write(Fake(told(what_it_is='- See https://example.org/x and <b>this</b> [here](there). Below < 6.9.2 it is open.')))
        self.assertEqual(doc['what_it_is'], 'See example.org/x and ‹b>this‹/b> [here] (there). Below < 6.9.2 it is open.')

    def test_rubbish_is_asked_again(self):
        at = write()[1].asked.index('page')              # so many questions before the first page
        doc, fake, _s = write(Fake(trouble=[None] * at + ['???', '{"headline": 3}', None]))
        self.assertEqual((fake.asked[at:at + 5], fake.heat[at:at + 3], codes(doc)), (['page'] * 5, [M.HOTTEST] * 3, []))
        self.assertEqual(write(Fake(told(), 'no json', 'no json', 'no json'))[1].asked.count('page'), 4)      # one good page is enough
        with self.assertRaises(PipelineFailed) as e:
            write(Fake('no json'))
        self.assertEqual((e.exception.code, e.exception.retryable), ('INVALID_MODEL_JSON', True))

    def test_a_correction_that_is_rubbish_changes_nothing(self):
        with mock.patch.object(Fake, 'answer', autospec=True, side_effect=_rubbish(Fake.answer, 'careful', 'less')):
            doc, fake, _s = write(Fake(wrong={Careful.old: 'x'}))
        self.assertEqual((texts(doc), fake.asked.count('careful'), fake.asked.count('less')), (texts(DOC), 3, 6))

    def test_a_model_that_is_gone_hangs_or_breaks_off_is_waited_for(self):
        now = Now()
        doc, fake, _s = write(Fake(trouble=['unavailable', 'timeout', None, 'unavailable', None]), cancel=now)
        self.assertEqual((codes(doc), fake.asked[:3], now.waits), ([], ['reach'] * 3, 3))

    def test_no_time_left_keeps_what_was_said(self):
        store = Store()
        with self.assertRaises(PipelineFailed) as e:
            write(Fake(trouble=[None, None, 'unavailable'] + ['unavailable'] * 9), store=store, seconds=4.9)
        self.assertEqual((e.exception.code, e.exception.retryable), ('MODEL_UNAVAILABLE', True))
        self.assertFalse(e.exception.detail['diagnostics']['time_over'])                 # not one answer: the model was not there

    def test_time_that_ran_out_while_the_model_answered_says_so(self):
        fake, late = Fake(), [0]
        real = fake.say

        def say(*a, **k):
            late[0] += 300                                                               # every answer takes five minutes
            return real(*a, **k)
        fake.say = say
        pipe = W.Pipeline(fake, Store(), C, 'cyberdat-c2-worker/test', 'x', monotonic=lambda: late[0])
        with self.assertRaises(PipelineFailed) as e:
            pipe.run(job(), 800, [].append, Now())
        self.assertEqual((e.exception.code, e.exception.detail['diagnostics']['time_over']), ('MODEL_UNAVAILABLE', True))

    def test_the_next_attempt_goes_on_behind_the_last_answer(self):
        whole = write()
        for stop in (1, 7, 30, len(whole[1].asked) - 1):
            store = Store()
            with self.subTest(stop), mock.patch.object(M.Model, '_wait_for', autospec=True, side_effect=_break(M.Model._wait_for, stop)):
                with self.assertRaises(PipelineFailed) as e:
                    write(Fake(), store=store)
                self.assertEqual(e.exception.code, 'CANCELLED')
            doc, fake, _s = write(Fake(), store=store)
            self.assertEqual((doc, len(fake.asked)), (whole[0], len(whole[1].asked) - stop))

    def test_a_long_source_is_read_in_pieces(self):
        j = job()
        s = j['input']['evidence_snapshot']['sources'][0]
        first = s['fragments'][0]
        s['fragments'] += [dict(first, id='X%d' % i, text='Line %d of a report without an end: %s' % (i, 'words and words ' * 60)) for i in range(60)]
        fake = Fake()
        with mock.patch.object(story_check, 'validate_result25'):
            doc, _f, _s = write(fake, j=j)
        self.assertEqual((fake.asked.count('lines') > 3, codes(doc)[0]), (True, 'LONG_SOURCE'))
        self.assertLess(max(len(s[0]['content']) for s in fake.sessions), 60000)

    def test_a_source_of_one_sentence_gives_a_draft(self):
        j = job()
        for s in j['input']['evidence_snapshot']['sources']:
            s['fragments'] = s['fragments'][:1]
        with mock.patch.object(story_check, 'validate_result25'):
            self.assertEqual(codes(write(j=j)[0]), ['NO_ANSWER'])

    def test_a_source_without_a_word_is_the_only_refusal(self):
        j = job()
        for s in j['input']['evidence_snapshot']['sources']:
            s['title'], s['publisher'], s['fragments'], s['published_at'] = '', '', [], None
        with self.assertRaises(PipelineFailed) as e:
            write(j=j)
        self.assertEqual((e.exception.code, e.exception.stage), ('WORKER_INPUT_UNREADABLE', 'claim'))


def _rubbish(answer, *names):
    """The model answers these questions with rubbish."""
    return lambda self, name, *a: '???' if name in names else answer(self, name, *a)


def _break(ask, after):
    """The model answers so many times, then the lease is lost."""
    count = [0]

    def one(self, stage, talk, options, shape):
        if count[0] == after:
            self.save()
            raise PipelineFailed('CANCELLED', stage)
        count[0] += 1
        return ask(self, stage, talk, options, shape)
    return one


class Result(unittest.TestCase):
    def test_contract_examples_pass(self):
        for which, j in (('group', job()), ('investigation', job(True))):
            r = copy.deepcopy(EXAMPLES[which])           # written before there were paragraphs in front of the cards: still valid
            r.update(input_sha256=j['input_sha256'], evidence_sha256=j['input']['evidence_sha256'])
            self.assertTrue(story_check.validate_result25(r, j, S, C))
            r['document']['explanation'] = HOW
            if which == 'group':
                self.assertTrue(story_check.validate_result25(r, j, S, C))
            else:                                        # without cards there are no paragraphs in front of them
                self.assertRaises(Invalid, story_check.validate_result25, r, j, S, C)

    def test_what_does_not_belong_to_the_job_is_refused(self):
        j = job()

        def code(change):
            r = copy.deepcopy(PAGES['group'])
            r.update(input_sha256=j['input_sha256'], evidence_sha256=j['input']['evidence_sha256'])
            change(r)
            try:
                story_check.validate_result25(r, j, S, C, ['a-secret-of-the-server'])
            except Invalid as e:
                return e.code
        self.assertEqual(code(lambda r: r.update(input_sha256='0' * 64)), 'INPUT_CHANGED')
        self.assertEqual(code(lambda r: r['document'].update(covered_cves=['CVE-2026-1111'])), 'TARGET_MISMATCH')
        self.assertEqual(code(lambda r: r['document'].update(unknowns='https://example.org/')), 'ACTIVE_CONTENT')
        self.assertEqual(code(lambda r: r['document'].update(unknowns='a-secret-of-the-server')), 'CREDENTIAL_LIKE_TEXT')
        self.assertEqual(code(lambda r: r['document'].update(html='x')), 'INVALID_SCHEMA')
        self.assertEqual(code(lambda r: r['provenance']['calls'].pop()), 'INVALID_PROVENANCE')
        self.assertIsNone(code(lambda r: r['document'].update(unknowns='It hit 77 firms.')))      # a mark, not a refusal

    def test_pictures_read_the_article(self):
        d = DOC
        v = illustrate.illustration_view(d)
        self.assertEqual((v['headline_hook'], v['attack_steps'], v['what_happened']), (d['headline'], d['steps'], [*d['what_happened'], *HOW]))
        self.assertEqual(illustrate.illustration_view(EXAMPLES['group']['document'])['what_happened'], EXAMPLES['group']['document']['what_happened'])
        self.assertEqual(illustrate.illustration_view(PAGES['investigation']['document'])['attack_steps'][1]['text'], PAGES['investigation']['document']['attacker_gets'])
        self.assertEqual(title_of(d), d['headline'])


class FromJobToRequest(unittest.TestCase):

    def worker(self, fake=None):
        class T:
            protocol, image_policy = '2.5', 'c2-illustrations/2'

            def secrets(self):
                return []
        w = Worker(T(), Store(), S, h.SCANNER, h.CAPS, fake or Fake(), h.CONTEXTS)
        w.server_to_local = lambda utc: time.time() + 3600
        return w

    def test_a_job_becomes_a_request(self):
        w, j = self.worker(), job()
        hb = SimpleNamespace(phase='plan', cancel=threading.Event(), reason=None)
        kind, made = w.generate(j, w.identity_of(j), hb)
        self.assertEqual((kind, hb.phase), ('generated', 'verify'))
        route, body = w.local_checks(j, w.identity_of(j), *made)
        self.assertEqual((route, body['result']['document']['schema'], body['result']['local_checks']['policy']), ('complete', 'cyberdat-content-document/8', 'c2-page/1'))

    def test_a_job_is_not_refused_for_the_support_of_a_story(self):
        j = job()
        j['input']['evidence_snapshot']['story_support']['facts']['fixed_versions'] = []
        j['input']['evidence_sha256'] = sha256_jcs(j['input']['evidence_snapshot'])
        j['input_sha256'] = sha256_jcs(j['input'])
        self.assertTrue(story_check.validate_job25(j, S, C))
        j['input']['evidence_snapshot']['title'] = 'x'                                    # but for a changed input it is
        with self.assertRaises(Invalid):
            story_check.validate_job25(j, S, C)

    def test_a_model_that_only_talks_rubbish_fails_the_attempt(self):
        w, j = self.worker(Fake('no json')), job()
        w.record_local_fail = lambda *a, **k: None
        kind, body = w.generate(j, w.identity_of(j), SimpleNamespace(phase='plan', cancel=threading.Event(), reason=None))
        self.assertEqual((kind, body['failure']), ('fail', {'code': 'INVALID_MODEL_JSON', 'stage': 'draft', 'retryable': True}))

    def test_the_keys_of_the_writer_before_have_no_effect(self):
        base = json.loads((Path(__file__).parent.parent / 'config.example.json').read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'c.json'
            p.write_text(json.dumps(dict(base, story_writer='old', story_scenario='model')), encoding='utf-8')
            load_config(str(p))                          # the worker of a site that still has them starts


if __name__ == '__main__':
    unittest.main()
