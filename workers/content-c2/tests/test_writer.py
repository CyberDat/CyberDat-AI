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
from c2worker.schemas import Schemas
from c2worker.stepapi import title_of
from c2worker.story_contract import Contract
from c2worker.validate import Invalid
from c2worker.worker import Worker

C, S = Contract(group=True), Schemas(revision='2.5')
ROOT = Path(__file__).resolve().parents[3]
PAGES = json.loads((ROOT / 'schemas/content-agent-c2/v2.5/example.page.json').read_text(encoding='utf-8'))
DOC = PAGES['group']['document']
POINT, DOC['in_short'][2] = DOC['in_short'][2], 'New releases fix it.'      # versions stand in the table, not in the text of the writer
FROZEN = '6c78438b5e8d3beb'                                                               # the first half of the SHA-256 of writer.txt
# the words by which the fake model knows what it is asked
ASKED = {
    'reach': 'How far did it go, by SOURCE', 'whom': 'To whom can it happen, by SOURCE', 'hook': 'You looked up from the report',
    'traps': 'A hurried colleague is going to retell', 'people': 'Name six people who fit whom it hits', 'page': 'Now your page.',
    'careful': 'An editor held your page against SOURCE', 'less': 'The editor read the new page',
    'stronger': 'Does SENTENCE make it bigger', 'mislead': 'Would a reader who trusts SENTENCE',
    'open': 'SENTENCE names something that is not known', 'expert': 'Is it the job of PERSON', 'says': 'Tell in one or two short sentences',
    'lines': 'Name the numbers of the lines',
}
BRIEF = {
    'reach': 'The attackers could control every host the console manages.',
    'whom': 'Whoever runs the console and can be reached over the network.',
    'hook': 'Nobody at the console asks who you are.',
}


def job(investigation=False):
    inp = copy.deepcopy(G.EXAMPLE['input'])
    if investigation:
        inp = json.loads((Path(__file__).parent / 'fixtures/investigation.synthetic.json').read_text(encoding='utf-8'))['input']
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': copy.deepcopy(G.LEASE)}


def told(which='group', **change):
    """The synthetic article as the writer would send it."""
    return dict(P.answer(PAGES[which]['document']), **change)


class Fake:
    """A model that sends these pages one after the other. It doubts the sentences in wrong (and no other) and tells them anew as
    they are given there. trouble: what the first calls bring instead: the name of an outcome, a text for rubbish, None for a good
    answer."""
    people = ['a dentist', 'a night nurse', 'a baker', 'a bus driver', 'a florist', 'the head of a school']

    def __init__(self, *pages, wrong=None, nothing=(), experts=(), trouble=(), first=True):
        self.pages, self.wrong, self.nothing, self.experts = list(pages) or [told()], wrong or {}, nothing, experts
        self.trouble, self.first = list(trouble), first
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
        if name in BRIEF:
            return '“%s”' % BRIEF[name]
        if name == 'traps':
            return json.dumps({'places': [{'right': x, 'wrong': 'the opposite'} for x in ('It hits the console only.', 'An account is not needed.', 'The hosts are safe.')]})
        if name == 'people':
            return json.dumps({'people': [{'who': x, 'day': 'opens the list of the day.'} for x in self.people]})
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
        about = re.search(r'(?m)^(?:SENTENCE|PERSON): (.*)$', question)[1]
        if name == 'says':
            return 'NOTHING' if about in self.nothing else 'The bulletin says so: ' + about
        return 'yes' if about in (self.experts if name == 'expert' else self.wrong) else 'no'

    def question(self, name):
        """The first question of this kind, as the model read it."""
        return self.sessions[self.asked.index(name)][-1]['content']


class Store:
    def __init__(self, places=(), firsts=()):
        self.used, self.begun, self.new, self.shelf, self.journals = list(places), list(firsts), [], {}, []

    def answers(self, sha):
        return json.loads(json.dumps(self.shelf.get(sha, {})))

    def put_answers(self, sha, answers):
        self.shelf[sha] = json.loads(json.dumps(answers))

    def journal(self, *a):
        self.journals.append(a)

    def told_sentences(self):
        return self

    def places(self, key):
        return self.used

    def firsts(self, key):
        return self.begun

    def add(self, sentences, key):
        self.new.append((sentences, key))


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
        for part in ('- Your story begins with this: Nobody at the console asks who you are.\n',
                     '- The table on the page, made by the editors: Affected versions: Xen Orchestra (stable) before 6.9.2',
                     '- Whom it concerns: Whoever runs the console and can be reached over the network.\n',
                     '- This is how far it went, and no further: The attackers could control every host the console manages.\n',
                     '- Careful: It hits the console only.\n- Careful: An account is not needed.\n',
                     'The person of “Imagine you”: a dentist: opens the list of the day'):
            self.assertIn(part, page)
        self.assertEqual(page.count('Xen Orchestra bulletin covers CVE-2026-12345'), 1)
        self.assertNotRegex(json.dumps(fake.sessions), r'\{(?:source|facts|person|about|sentence|before|scene|found|parts|lines|traps)\}')

    def test_a_doubted_answer_does_not_get_into_the_drafts(self):
        _d, fake, _s = write(Fake(wrong={BRIEF['hook']: '', BRIEF['whom']: '', 'The hosts are safe.': ''}))
        self.assertNotRegex(fake.question('page'), r'begins with this|- Whom it concerns|hosts are safe')
        self.assertIn('Careful: It hits', fake.question('page'))

    def test_a_model_without_these_answers_still_writes(self):
        doc, fake, _s = write(Fake(trouble=['?!'] * 27))
        self.assertEqual((texts(doc), fake.asked.count('traps')), (texts(DOC), 3))
        self.assertIn('The person of “Imagine you”: somebody who uses it', fake.question('page'))

    def test_another_person_every_time_and_nobody_who_runs_computers(self):
        store = Store(['a baker in Porto', 'the night nurse', 'a dentist round the corner'])
        _d, fake, _s = write(Fake(experts=['a bus driver']), store=store)
        asked = [re.search(r'The person of “Imagine you”: (.*)', s[0]['content'])[1] for s, n in zip(fake.sessions, fake.asked) if n == 'page']
        self.assertEqual(asked, [x + ': opens the list of the day' for x in ('a florist', 'the head of a school', 'a baker')])
        self.assertEqual(store.new[0][0][0], 'place:a florist')
        self.assertNotIn('Porto', json.dumps(fake.sessions))      # a used one in the question is taken again


class Drafts(unittest.TestCase):
    def test_every_part_from_the_draft_where_the_check_finds_least(self):
        phases, bad = [], 'Everybody in the world is hit.'
        pages = told(subheadline=bad), told(), told(what_it_is=bad)
        doc, fake, store = write(Fake(*pages, wrong={bad: bad}), phases=phases)
        self.assertEqual((phases, fake.asked.count('page'), 'careful' in fake.asked), (['draft', 'verify'], W.DRAFTS, False))
        self.assertEqual((texts(doc), codes(doc)), (texts(DOC), ['SHORT_ON_FACTS']))
        self.assertEqual((doc['covered_cves'], doc['update'].startswith('Update to the fixed release: Xen Orchestra')), (['CVE-2026-12345', 'CVE-2026-12346'], True))
        self.assertEqual(store.new, [(['place:a night nurse', 'first:The console should ask who is there before it does anything.'],
                                      [job()['input']['evidence_snapshot']['topic']['subject_key']])])

    def test_the_same_way_for_an_investigation(self):
        doc, fake, _s = write(Fake(told('investigation')), j=job(True))
        self.assertNotIn('covered_cves', doc)
        self.assertEqual((doc['steps'], bool(doc['attack']), bool(doc['attacker_gets'])), ([], True, True))
        self.assertEqual((doc['what_to_do'], doc['update'], doc['conditions']), ([], '', []))
        self.assertIn('Fernwood Labs', fake.sessions[0][0]['content'])

    def test_what_a_reader_notices_first_makes_a_part_the_lesser_one(self):
        story, twice = DOC['what_happened'], 'The console does not ask who is there before it acts.'
        for lesser in ({'headline': 'Strangers can take over a console'},
                       {'what_happened': ['On 7 December 2026 the CISA list grew.', 'More is not known.']},
                       {'what_happened': [twice + ' ' + twice, *story]},
                       {'what_this_means': 'A dentist opens the list.'},
                       {'subheadline': 'It concerns ' + 'everybody and ' * 40 + 'nobody else.'},
                       {'what_to_do': []}, {'what_we_dont_know': ''}):
            with self.subTest(lesser):
                self.assertEqual(texts(write(Fake(told(**lesser), told(), told(**lesser)))[0]), texts(DOC))

    def test_another_beginning_than_last_time(self):
        other = ['Nobody at the door asks who you are.', *DOC['what_happened']]
        doc, _f, _s = write(Fake(told(), told(), told(what_happened=other)), store=Store(firsts=[DOC['what_happened'][0].split('.')[0]]))
        self.assertEqual(doc['what_happened'], other)

    def test_prompts_are_the_frozen_ones(self):
        text = (Path(W.__file__).parent / 'writer.txt').read_text(encoding='utf-8').replace('\r\n', '\n')
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest()[:16], FROZEN)
        self.assertEqual(set(W.prompts()), set(ASKED) | {'source', 'about', 'look', 'scene'})

    def test_the_schema_keeps_a_quotation_from_ending_a_text(self):
        pattern = P.FIELDS['what_it_is']['pattern']
        self.assertRegex('They said “it is open.”', pattern)
        for bad in ('They said "it is open."', 'They said that this '):
            self.assertNotRegex(bad, pattern)


class Check(unittest.TestCase):
    def test_it_knows_the_source_and_not_who_wrote_the_sentence(self):
        _d, fake, _s = write()
        doubt = fake.sessions[len(fake.asked) - 1 - fake.asked[::-1].index('mislead')]
        self.assertEqual((len(doubt), 'colleague everybody asks' in doubt[0]['content']), (1, False))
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
        self.assertEqual((texts(doc), codes(doc)), (dict(texts(DOC), what_happened=[DOC['what_happened'][0], self.new]), ['SHORT_ON_FACTS']))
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
        self.assertEqual((mark['code'], mark['place'], mark['text'], mark['why']), ('UNSURE', 'what_happened/1', self.old, 'the source: The bulletin says so: ' + self.old))

    def test_what_the_source_does_not_have_may_go(self):
        s = 'Administrators use it to run virtual machines and take backups.'
        doc, fake, _s = write(Fake(wrong={s: ''}, nothing=[s]))
        self.assertEqual(doc['what_it_is'], 'Xen Orchestra is a web console.')
        self.assertIn('SOURCE says nothing about it.', fake.question('careful'))

    def test_versions_are_left_to_the_table(self):
        points = [*DOC['in_short'][:2], POINT]           # "Releases 6.9.2 and 6.10.1 fix it.", true and still not the business of the writer
        doc, _f, _s = write(Fake(told(in_30_seconds=points), wrong={POINT: 'New releases fix it.'}))
        self.assertEqual(doc['in_short'][2], 'New releases fix it.')

    def test_two_sure_points_are_better_than_three(self):
        s = DOC['in_short'][0]
        doc, _f, _s = write(Fake(wrong={s: s}))
        self.assertEqual((doc['in_short'], doc['marks'][0]['code'], doc['marks'][0]['text']), (DOC['in_short'][1:], 'REMOVED', s))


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

    def test_a_lost_card_leaves_a_paragraph_and_the_red_box(self):
        cards = copy.deepcopy(DOC['steps'])
        cards[0]['text'] = 'Iron Gate sends a request.'
        doc, _f, _s = write(Fake(told(steps=cards)))
        self.assertEqual((doc['steps'], doc['attack'], doc['attacker_gets']),
                         ([], 'The check of the console accepts the request.', 'The attacker could control every host the console manages.'))

    def test_the_news_of_the_list_is_the_end_of_a_story(self):
        news, story = 'On 7 December 2026 the CISA list grew.', DOC['what_happened'][0]
        doc, _f, _s = write(Fake(told(what_happened=[news, story]), wrong={}))
        self.assertEqual(doc['what_happened'], [story, news])


class NeverLost(unittest.TestCase):
    def test_a_long_text_is_neither_cut_nor_thrown_away(self):
        long = 'The console ' + ' '.join('and %s' % w for w in 'here there now then soon later again once twice often seldom never always still yet'.split() * 3) + ' does not ask who is there.'
        head = 'Xen Orchestra ' + ' '.join('word%s' % chr(97 + i) for i in range(20))
        doc, _f, _s = write(Fake(told(headline=head, what_to_do=[long])))
        self.assertEqual((doc['headline'], doc['what_to_do'], codes(doc).count('LONG')), (head, [long], 2))

    def test_no_attack_is_a_mark(self):
        self.assertIn('NO_ATTACK', codes(write(Fake(told(steps=[], attack='', attacker_gets='')))[0]))

    def test_a_link_or_a_tag_becomes_plain_text(self):
        doc, _f, _s = write(Fake(told(what_it_is='- See https://example.org/x and <b>this</b> [here](there). Below < 6.9.2 it is open.')))
        self.assertEqual(doc['what_it_is'], 'See example.org/x and ‹b>this‹/b> [here] (there). Below < 6.9.2 it is open.')

    def test_rubbish_is_asked_again(self):
        at = write()[1].asked.index('page')              # so many questions before the first page
        doc, fake, _s = write(Fake(trouble=[None] * at + ['???', '{"headline": 3}', None]))
        self.assertEqual((fake.asked[at:at + 5], fake.heat[at:at + 3], codes(doc)), (['page'] * 5, [M.HOTTEST] * 3, ['SHORT_ON_FACTS']))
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
        self.assertEqual((codes(doc), fake.asked[:3], now.waits), (['SHORT_ON_FACTS'], ['reach'] * 3, 3))

    def test_no_time_left_keeps_what_was_said(self):
        store = Store()
        with self.assertRaises(PipelineFailed) as e:
            write(Fake(trouble=[None, None, 'unavailable'] + ['unavailable'] * 9), store=store, seconds=4.9)
        self.assertEqual((e.exception.code, e.exception.retryable), ('MODEL_UNAVAILABLE', True))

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
            self.assertEqual(codes(write(j=j)[0])[-1], 'SHORT_ON_FACTS')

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
            r = copy.deepcopy(PAGES[which])
            r.update(input_sha256=j['input_sha256'], evidence_sha256=j['input']['evidence_sha256'])
            self.assertTrue(story_check.validate_result25(r, j, S, C))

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
        self.assertEqual((v['headline_hook'], v['attack_steps'], v['what_happened']), (d['headline'], d['steps'], d['what_happened']))
        self.assertEqual(illustrate.illustration_view(PAGES['investigation']['document'])['attack_steps'][1]['text'], PAGES['investigation']['document']['attacker_gets'])
        self.assertEqual(title_of(d), d['headline'])


class Switch(unittest.TestCase):
    """config story_writer: the old writer unless "simple" is asked for."""

    def worker(self, fake=None):
        class T:
            protocol, image_policy = '2.5', 'c2-illustrations/2'

            def secrets(self):
                return []
        w = Worker(T(), Store(), S, h.SCANNER, h.CAPS, fake or Fake(), h.CONTEXTS)
        w.server_to_local = lambda utc: time.time() + 3600
        return w

    def test_simple_goes_from_the_job_to_the_request(self):
        w, j = self.worker(), job()
        w.story_writer = 'simple'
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
        with self.assertRaises(Invalid):
            story_check.validate_job25(j, S, C)
        self.assertTrue(story_check.validate_job25(j, S, C, True))
        j['input']['evidence_snapshot']['title'] = 'x'                                    # but for a changed input it is
        with self.assertRaises(Invalid):
            story_check.validate_job25(j, S, C, True)

    def test_a_model_that_only_talks_rubbish_fails_the_attempt(self):
        w, j = self.worker(Fake('no json')), job()
        w.story_writer, w.record_local_fail = 'simple', lambda *a, **k: None
        kind, body = w.generate(j, w.identity_of(j), SimpleNamespace(phase='plan', cancel=threading.Event(), reason=None))
        self.assertEqual((kind, body['failure']), ('fail', {'code': 'INVALID_MODEL_JSON', 'stage': 'draft', 'retryable': True}))

    def test_the_old_writer_is_the_default(self):
        w = self.worker()
        with mock.patch('c2worker.story.StoryPipeline.run', side_effect=PipelineFailed('MODEL_TIMEOUT', 'plan', True, {})) as old:
            w.record_local_fail = lambda *a, **k: None
            w.generate(job(), {}, SimpleNamespace(phase='plan', cancel=threading.Event(), reason=None))
        self.assertTrue(old.called)
        base = json.loads((Path(__file__).parent.parent / 'config.example.json').read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'c.json'
            for value, ok in (('old', True), ('simple', True), ('new', False)):
                p.write_text(json.dumps(dict(base, story_writer=value)), encoding='utf-8')
                if ok:
                    load_config(str(p))
                    continue
                with self.assertRaises(SystemExit):
                    load_config(str(p))



if __name__ == '__main__':
    unittest.main()
