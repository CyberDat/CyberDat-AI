"""AI News on the PC: the choice, the writer, the scenes, the channel ai-1 and the steps n8n calls. Synthetic companies only; a fake
model answers, nothing leaves the PC."""
import http.server
import json
import re
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

import helpers as h
from PIL import Image  # noqa: E402

from c2worker import validate
from c2worker.ainews import KINDS, editor, scenes, steps, writer
from c2worker.ainews.channel import Channel
from c2worker.jsonutil import sha256_jcs
from c2worker.schemas import Schemas
from c2worker.stepapi import StepError, StepRunner
from c2worker.transport import ApiError, Transport, TransportError
from c2worker.vault import Secret

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'schemas/content-agent-c2/v2.5'))
import page_reference as ref  # noqa: E402

FACTS = ('Halden Labs has released Larch 3, a language model with 40 billion parameters. It reads text and images and writes text. The context window holds 256,000 tokens, up from 64,000 in Larch 2. '
         'According to our own tests Larch 3 answers up to 30% faster than Larch 2. The price is $0.40 per million input tokens and $1.20 per million output tokens. The model is a preview. '
         'The weights are published under the Apache 2.0 license. Install it with pip install larch and start it on a GPU with 48 GB of memory. ')
PAGE = {
    'headline': 'Larch 3 reads 256,000 tokens in one request', 'dek': 'Halden Labs publishes the weights of its new model. It is still a preview.',
    'short_version': ['Larch 3 is a language model of Halden Labs.', 'Its context window holds 256,000 tokens instead of 64,000.', 'The weights are published under Apache 2.0.'],
    'what_is_new': ['Halden Labs has published Larch 3, a model with 40 billion parameters that takes text and images. Its context window holds 256,000 tokens, where Larch 2 had 64,000. It is a preview.',
                    'A language model predicts one token after the other. The context window is what it can take into account at the same time.'],
    'why_it_matters': ['You can run Larch 3 yourself, because the weights are published. A GPU with 48 GB of memory is needed for that.'],
    'the_numbers': ['Halden Labs reports that Larch 3 answers up to 30% faster than Larch 2. The price is $0.40 per million input tokens.'], 'how_to_try': ['Larch 3 is installed with pip.'],
    'unknowns': ['The announcement does not say when the preview ends.'], 'topic': 'models', 'cover_company': 'Halden Labs', 'cover_product': 'Larch 3', 'cover_line': 'Four times the context of Larch 2'}
TABLE = {'model': 'Larch 3', 'maker': 'Halden Labs', 'size': '40 billion parameters', 'context': '256,000 tokens', 'price': '$0.40 in / $1.20 out per million tokens', 'license': 'not specified', 'available_on': '',
         'released': '', 'runs_locally': 'a GPU with 96 GB of memory'}


def article(text=FACTS, kind='model_release', last=()):
    return {'job_id': 71, 'input_sha256': 'a' * 64, 'last_headlines': list(last),
            'input': {'brief': {'kind': kind, 'event': 'larch-3', 'subject': 'Halden Labs releases Larch 3', 'owner_words': ''},
                      'evidence_snapshot': {'sources': [{'id': 1, 'publisher': 'Halden Labs', 'title': 'Larch 3', 'url': 'https://halden.example/larch-3', 'published_at': '2031-05-14', 'role': 'maker', 'supplementary': False, 'text': text}]}}}


def candidate(i, title, lead='', publisher='Halden Labs', hint=False):
    return {'id': i, 'publisher': publisher, 'published': '2031-05-14', 'title': title, 'lead': lead, 'chars': 5000, 'only_a_hint': hint}


class Model:
    """Knows a question by its words. yes: {part of the question: odds}; page, table and so on: the answers."""
    name, digest, input = 'gemma4:31b', 'sha256:' + '0' * 64, 'b' * 64

    def __init__(self, page=None, yes=(), told=None, **answers):
        self.page, self.odds, self.words, self.answers, self.asked = page or PAGE, dict(yes), told or {}, answers, []

    def json(self, stage, question, limit, shape, heat=0.0, turn=0):
        keys = set(shape['properties'])
        self.asked.append((sorted(keys), question))
        name = next((n for n, k in (('page', 'cover_line'), ('facts', 'claims'), ('headlines', 'lines'), ('best', 'best'), ('chart', 'caption'), ('term', 'means'), ('commands', 'command'), ('limits', 'missing'),
                                    ('choice', 'candidates'), ('places', 'places'), ('rule_or_plan', 'what'), ('events', 'events'), ('scenes', 'names')) if k in keys), 'table')
        if name in self.answers:
            got = self.answers[name]
            return got(question, turn) if callable(got) else json.loads(json.dumps(got))
        return {'page': json.loads(json.dumps(self.page)), 'facts': {'news': 'Larch 3 is out.', 'how': '', 'figures': ['256,000 tokens: context'], 'limits': ['a preview'], 'claims': [], 'open': []}, 'headlines': {'lines': []},
                'best': {'best': 1}, 'chart': {'caption': '', 'by': '', 'rows': []}, 'term': {'term': '', 'means': ''}, 'commands': {'command': 'pip install larch'}, 'places': {'places': ['The model is a preview.']}, 'rule_or_plan': {'what': 'Project'}, 'limits': {'missing': []}, 'table': TABLE}.get(name)

    def text(self, stage, question, limit, heat=0.0, turn=0):
        self.asked.append((['text'], question))
        return next((v for k, v in self.words.items() if k in question), 'NOTHING')

    def yes(self, stage, question):
        for part, odds in self.odds.items():
            if part in question:
                return odds
        no = ('ask for a correction', 'without a word about who says it', 'Does it only say once more', 'Does SOURCE tell it after all', 'believe something that RESERVATION denies', 'SENTENCE rests on PASSAGE')
        general = 'Does it only explain how a technology works in general' in question and re.search(r'SENTENCE: (A language model|The context window is)', question)
        return -9.0 if any(x in question for x in no) or 'in general, wherever' in question and not general else 9.0

    def save(self):
        pass

    def calls(self):
        return [{'answers': len(self.asked), 'tokens': {'input': 10, 'output': 5}}]


def write(model, payload=None):
    return writer.Writer(model, ref, payload or article()).run()


def texts(doc):
    return json.dumps(doc, ensure_ascii=False)


class TheChoice(unittest.TestCase):
    P = {'today': '2031-05-14', 'candidates': [candidate(1, 'Larch 3 is out', 'A new model'), candidate(2, 'Larch 3 in Quillmark Cloud', publisher='Quillmark'), candidate(3, 'How a bakery uses Larch'), candidate(4, 'Larch Studio draws pictures')],
         'waiting': [{'event': 'norland-act', 'title': 'Norland passes its AI act', 'weight': 8}], 'told': [{'event': 'fir-1', 'title': 'Fir 1 is out', 'day': '2031-05-10'}]}

    @staticmethod
    def choice(same2='1', same4='', **kinds):
        return {'candidates': [{'id': 1, 'kind': 'model_release', 'same_event': '', 'why': 'new model'}, {'id': 2, 'kind': 'model_release', 'same_event': same2, 'why': 'same model'},
                               {'id': 3, 'kind': 'CUSTOMER_STORY', 'same_event': '', 'why': 'a bakery'}, {'id': 4, 'kind': 'product', 'same_event': same4, 'why': 'pictures'}]}

    @staticmethod
    def events(question, turn):
        names = re.findall(r'(?m)^([A-Z])\. ', question.split('EVENTS:')[1])
        return {'events': [{'id': n, 'weight': 9 - i, 'title': 'Event %s of Halden Labs' % n, 'why': 'matters'} for i, n in enumerate(names)]}

    def test_one_event_of_two_publishers_and_a_refusal_with_its_reason(self):
        m = Model(choice=self.choice(), events=self.events)
        got = {c['id']: c for c in editor.choose(m, self.P)['choices']}
        self.assertEqual(got[3], {'id': 3, 'take': False, 'reason': 'CUSTOMER_STORY', 'note': 'a bakery'})
        self.assertEqual(got[1]['event'], got[2]['event'])
        self.assertNotEqual(got[1]['event'], got[4]['event'])
        self.assertEqual((got[1]['kind'], got[1]['weight'], got[4]['weight']), ('model_release', 9, 8))
        question = m.asked[0][1]
        self.assertIn('Fir 1 is out (2031-05-10)', question)
        self.assertIn('W1: Norland passes its AI act', question)

    def test_two_stories_of_one_company_are_not_thrown_together(self):
        m = Model(choice=self.choice(same4='1'), events=self.events, yes={'SECOND:\nHalden Labs, 2031-05-14: Larch Studio': -5.0})
        got = {c['id']: c for c in editor.choose(m, self.P)['choices']}
        self.assertEqual(got[1]['event'], got[2]['event'])
        self.assertNotEqual(got[1]['event'], got[4]['event'])

    def test_a_candidate_joins_an_event_that_waits(self):
        got = {c['id']: c for c in editor.choose(Model(choice=self.choice(same2='W1'), events=self.events), self.P)['choices']}
        self.assertEqual((got[2]['event'], got[2]['event_title']), ('norland-act', 'Norland passes its AI act'))

    def test_who_got_no_answer_is_asked_about_again_and_then_left_to_the_next_choice(self):
        def choice(question, turn):
            rows = self.choice()['candidates']
            return {'candidates': [dict(rows[0], id=1)] * 4 if turn == 0 else []}
        m = Model(choice=choice, events=self.events)
        self.assertEqual([c['id'] for c in editor.choose(m, self.P)['choices']], [1])
        self.assertNotIn('[1] Halden', m.asked[1][1].split('CANDIDATES, today')[1])

    def test_a_flood_is_shortened_and_then_cut_in_two(self):
        many = dict(self.P, candidates=[candidate(n, 'Post %d ' % n + 'about AI ' * 12, 'x y z ' * 70) for n in range(1, 200)])
        parts = editor.Editor(Model(), many).parts(many['candidates'])
        self.assertGreater(len(parts), 1)
        self.assertEqual(sorted(c['id'] for some, _lead in parts for c in some), list(range(1, 200)))


class TheStory(unittest.TestCase):
    def test_a_story_as_the_server_takes_it(self):
        doc = write(Model())
        self.assertEqual((doc['schema'], doc['type'], doc['headline'], doc['marks']), (writer.SCHEMA, 'model_release', PAGE['headline'], []))
        self.assertEqual(set(doc), {'schema', 'language', 'type', 'topic', 'headline', 'dek', 'short_version', 'what_is_new', 'why_it_matters', 'the_numbers', 'how_to_try', 'unknowns', 'key_facts', 'term_name', 'term_text',
                                    'cover_company', 'cover_product', 'cover_line', 'commands', 'chart_caption', 'chart_by', 'chart_rows', 'source_ids', 'marks'})
        self.assertEqual((doc['commands'], doc['source_ids']), ('pip install larch', [1]))

    def test_the_table_has_only_what_the_source_says(self):
        rows = {r['name']: r['value'] for r in write(Model())['key_facts']}
        self.assertEqual(rows, {'Model': 'Larch 3', 'Maker': 'Halden Labs', 'Size': '40 billion parameters', 'Context': '256,000 tokens', 'Price': '$0.40 in / $1.20 out per million tokens'})

    def test_an_invented_number_is_told_anew(self):
        page = dict(PAGE, what_is_new=[PAGE['what_is_new'][0].replace('40 billion', '90 billion'), PAGE['what_is_new'][1]])
        m = Model(page, told={'90 billion': 'Halden Labs has published Larch 3, a model with 40 billion parameters.'})
        doc = write(m)
        self.assertIn('40 billion parameters', doc['what_is_new'][0])
        self.assertNotIn('90 billion', texts(doc))
        self.assertEqual(doc['marks'], [])

    def test_what_nobody_can_repair_goes(self):
        page = dict(PAGE, the_numbers=['Halden Labs reports that Larch 3 answers up to 30% faster than Larch 2. It beats 77 other models.'])
        doc = write(Model(page))
        self.assertNotIn('77', texts(doc))
        self.assertEqual(len(doc['the_numbers']), 1)

    def test_what_the_page_needs_stays_with_a_mark_for_the_owner(self):
        points = ['Larch 3 is a language model of Halden Labs.', 'It is 77 times cheaper.', 'The weights are published under Apache 2.0.']
        doc = write(Model(dict(PAGE, short_version=points)))
        self.assertEqual([(m['code'], m['place'], m['text']) for m in doc['marks']], [('UNCONFIRMED', 'short_version/1', points[1])])

    def test_praise_gets_the_name_of_who_says_it(self):
        page = dict(PAGE, the_numbers=['Larch 3 answers up to 30% faster than Larch 2.'])
        m = Model(page, yes={'SENTENCE: Larch 3 answers up to 30% faster than Larch 2.\n\nSENTENCE stands in a news story about SOURCE. Does it tell as a plain fact': 5.0},
                  told={'an editor does not let it pass': 'Halden Labs says that Larch 3 answers up to 30% faster than Larch 2.'})
        self.assertEqual(write(m)['the_numbers'], ['Halden Labs says that Larch 3 answers up to 30% faster than Larch 2.'])

    def test_must_is_only_for_what_the_source_demands(self):
        page = dict(PAGE, why_it_matters=['You can run Larch 3 on your own hardware because the weights are published. Developers must now check their agents.'])
        for bear in (9.0, -9.0):                         # also when everything else about the sentence is right
            m = Model(page, yes={'Developers must now check their agents.\n\nSENTENCE stands in a news story about SOURCE. Does SOURCE bear it out': bear,
                                 'says that somebody must do something': -9.0}, told={'without “must”': 'Developers can now check their agents.'})
            self.assertNotIn('must', texts(write(m)['why_it_matters']))

    def test_what_only_comes_later_is_not_told_as_there(self):
        page = dict(PAGE, how_to_try=['Larch 3 reads audio files.'])
        facts = {'news': 'Larch 3 is out.', 'how': '', 'figures': [], 'limits': ['Audio is planned for later'], 'claims': [], 'open': []}
        m = Model(page, facts=facts, yes={'SENTENCE: Larch 3 reads audio files.\nRESERVATION: Audio is planned': 9.0}, told={'leaves out a reservation of SOURCE: Audio is planned': 'Audio is planned for later.'})
        self.assertEqual(write(m)['how_to_try'], ['Audio is planned for later.'])
        self.assertEqual(writer.Writer(Model(), ref, article()).partner, False)

    def test_the_platform_of_a_partner_is_not_advertised(self):
        page = dict(PAGE, what_is_new=[PAGE['what_is_new'][0] + ' Quillmark guards every request.', PAGE['what_is_new'][1]])
        p = article()
        p['input']['evidence_snapshot']['sources'][0]['role'] = 'partner'
        doc = write(Model(page, yes={'SENTENCE: Quillmark guards every request.\n\nSOURCE comes from a platform': 9.0, 'Is SENTENCE about the platform itself': -9.0}), p)
        self.assertNotIn('guards', texts(doc))

    def test_a_number_keeps_its_more_than(self):
        w = writer.Writer(Model(), ref, article())
        w.hedged = {'2.3x': 'more than', '99%': 'nearly'}
        doc = dict(json.loads(json.dumps(PAGE)), kind='model_release', the_numbers=['It runs 2.3x faster and copies nearly 99% of it.'])
        w.hedge(doc)
        self.assertEqual(doc['the_numbers'], ['It runs more than 2.3x faster and copies nearly 99% of it.'])

    def test_a_paragraph_does_not_begin_with_what_is_gone(self):
        page = dict(PAGE, what_is_new=[PAGE['what_is_new'][0], 'Larch 3 has 77 routers. It sends every token to one of them.'])
        doc = write(Model(page))
        self.assertNotIn('It sends every token', texts(doc))

    def test_regulation_is_no_topic_of_a_model(self):
        self.assertIn('ai-security', writer.TOPICS)
        shapes = []
        m = Model()
        ask = m.json
        m.json = lambda stage, question, limit, shape, *a: shapes.append(shape) or ask(stage, question, limit, shape, *a)
        write(m)
        enum = next(s['properties']['topic']['enum'] for s in shapes if 'topic' in s['properties'])
        self.assertNotIn('regulation', enum)

    def test_a_lost_reservation_comes_back(self):
        m = Model(limits={'missing': [{'reservation': 1, 'sentence': 4}]}, told={'leaves out a reservation of SOURCE: a preview': 'Larch 3 is a language model of Halden Labs, for now a preview.'},
                  yes={'SENTENCE: Larch 3 is a language model of Halden Labs.\nRESERVATION': 5.0})
        self.assertEqual(write(m)['short_version'][0], 'Larch 3 is a language model of Halden Labs, for now a preview.')

    def test_the_headline_begins_like_none_of_the_last_ones(self):
        lines = ['Halden Labs releases Larch 3 with a larger context window', 'Larch 3 takes 256,000 tokens in one request', 'You can run Larch 3 on a GPU with 48 GB', 'Is Larch 3 better?', 'Unlock Larch 3 today', 'Run Larch 3 for $0.10']
        doc = write(Model(headlines={'lines': lines}), article(last=['Larch 2 loses a price']))
        self.assertEqual(doc['headline'], lines[2])

    def test_a_term_without_numbers_and_only_when_the_page_uses_it(self):
        good = {'term': 'context window', 'means': 'The amount of text a language model can take into account at the same time.'}
        doc = write(Model(term=good))
        self.assertEqual((doc['term_name'], doc['term_text']), ('Context window', good['means']))
        self.assertEqual(write(Model(term=dict(good, term='mixture of experts')))['term_name'], '')
        self.assertEqual(write(Model(term=dict(good, means='It holds 512 tokens.')))['term_name'], '')

    def test_a_chart_needs_equal_units_and_numbers_of_the_source(self):
        row = lambda a, b: {'label': a, 'value': b}      # noqa: E731
        chart = {'caption': 'Context window in tokens', 'by': 'Halden Labs', 'rows': [row('Larch 2', '64,000 tokens'), row('Larch 3', '256,000 tokens')]}
        self.assertEqual(len(write(Model(chart=chart))['chart_rows']), 2)
        for wrong in ('$0.40', '900,000 tokens'):
            bad = dict(chart, rows=[row('Larch 2', wrong), row('Larch 3', '256,000 tokens')])
            self.assertEqual(write(Model(chart=bad))['chart_rows'], [], wrong)

    def test_a_command_is_copied_from_the_source_or_missing(self):
        self.assertEqual(write(Model(commands={'command': 'pip install larch-pro'}))['commands'], '')

    def test_a_partner_speaks_with_its_own_name(self):
        p = article()
        p['input']['evidence_snapshot']['sources'][0].update(role='partner', publisher='Quillmark')
        m = Model()
        write(m, p)
        self.assertIn('are the words of Quillmark, not of the maker', m.asked[0][1])

    def test_a_short_source_gives_a_short_story(self):
        w = writer.Writer(Model(), ref, article(FACTS))
        self.assertFalse(w.rich)
        self.assertLess(w.goal(), 200)
        self.assertTrue(writer.Writer(Model(), ref, article(FACTS * 5)).rich)

    STRONG = 'SENTENCE: The dek goes too far.\n\nSENTENCE rests on PASSAGE. Does SENTENCE make a duty'

    def test_what_is_stronger_than_its_place_in_the_source_is_told_as_strong_as_that(self):
        page = dict(PAGE, dek='The dek goes too far.')
        doc = write(Model(page, yes={self.STRONG: 5.0}, places={'places': ['Install it with pip install larch and start it on a GPU']}, told={'SOURCE says only this: “': 'The weights are published.'}))
        self.assertEqual((doc['dek'], doc['marks'], doc['what_is_new'], doc['short_version']), ('The weights are published.', [], PAGE['what_is_new'], PAGE['short_version']))
        m = Model(page, yes={self.STRONG: 5.0})          # nothing better comes: it stays, and the owner reads the words of the source beside it
        doc = write(m)
        self.assertEqual((doc['dek'], [(x['code'], x['place'], x['text']) for x in doc['marks']]), (page['dek'], [('AS_DUTY', 'dek', page['dek'])]))
        self.assertEqual(doc['marks'][0]['why'], 'The model is a preview')
        self.assertIn('makes a duty out of it', next(q for k, q in m.asked if k == ['text'] and 'SOURCE says only this' in q))

    def test_a_place_that_is_not_in_the_source_is_no_place(self):
        nowhere = {'places': ['Halden Labs guarantees it.']}
        doc = write(Model(places=nowhere))
        self.assertEqual({m['code'] for m in doc['marks']}, {'UNCONFIRMED'})
        self.assertFalse([m for m in doc['marks'] if m['place'].startswith('why_it_matters')])      # what follows from the news has no place of its own
        self.assertEqual(doc['why_it_matters'], PAGE['why_it_matters'])

    def test_the_place_is_shown_as_it_stands_there_with_its_line(self):
        w = writer.Writer(Model(), ref, article('Prices\n14 May 2031\nLarch 3 costs $0.40 per “million” tokens. It is a preview.\n' + 'word ' * 200 + 'the end of it is here ' + 'more ' * 200))
        self.assertEqual(w.line_of('costs $0.40 per "million" tokens'), ('Prices: Larch 3 costs $0.40 per “million” tokens. It is a preview.', 'costs $0.40 per “million” tokens', 'Halden Labs'))
        self.assertEqual((w.line_of('costs $0.50 per million tokens and is stable'), w.line_of('preview')), (('', '', ''),) * 2)
        self.assertEqual(w.line_of('Larch 3 costs $0.40 per “million” tok3ns')[1], 'Larch 3 costs $0.40 per “million')      # one word misspelled
        self.assertEqual(w.above(['# Models', '| Model | Price |', '| Larch 2 | $2 |', '| Larch 3 | $1 |'], 3), '| Model | Price | … ')
        cut = w.line_of('the end of it is here')[0].removeprefix('Prices: ')
        self.assertTrue(cut.startswith('… word') and cut.endswith('more …') and 'the end of it is here' in cut)
        self.assertLessEqual(len(cut.split()), writer.PASSAGE + 2)

    def test_a_headline_that_goes_too_far_leaves_its_place_to_the_next(self):
        lines = ['You must run Larch 3 on a GPU', 'You can run Larch 3 on a GPU with 48 GB']
        odds = {'SENTENCE: You must run Larch 3 on a GPU\n\nSENTENCE rests on PASSAGE. Does SENTENCE claim more': 15.0}
        self.assertEqual(write(Model(dict(PAGE, headline='No'), headlines={'lines': lines}, yes=odds))['headline'], lines[1])
        doc = write(Model(dict(PAGE, headline='No'), headlines={'lines': lines[:1]}, yes=odds))
        self.assertEqual((doc['headline'], [m['code'] for m in doc['marks']]), (lines[0], ['AS_MORE']))

    def test_a_project_is_no_law(self):
        table = {'project': 'AI test beds', 'law': 'The act', 'body': 'Halden Labs', 'status': '', 'next_deadline': ''}
        page = {k: v for k, v in PAGE.items() if k not in ('the_numbers', 'how_to_try')} | {'dates_that_matter': [], 'who_must_act': [], 'topic': 'regulation'}
        for what, first in (('Project', {'Project': 'AI test beds'}), ('Law', {'Law': 'The act'}), ('Statement', {})):
            doc = write(Model(page, table=table, rule_or_plan={'what': what}), article(kind='regulation'))
            self.assertEqual({r['name']: r['value'] for r in doc['key_facts']}, first | {'Body': 'Halden Labs'})

    def test_the_prompts_give_no_words_to_copy_for_how_a_technology_works(self):
        text = '\n'.join(t for _n, t in writer.prompts_of(Path(writer.__file__).with_name('writer.txt')).values())
        for x in ('“such a', '“usually”', 'in a system like this', 'with “because”'):
            self.assertNotIn(x, text)

    def test_every_kind_has_its_sections_and_its_table(self):
        w = writer.Writer(Model(), ref, article())
        rows = {line.split(':')[0] for line in w.prompts['rows'][1].split('\n')}
        for kind in KINDS:
            self.assertLessEqual(set(writer.FACTS[kind]), rows)
            for section in writer.SECTIONS[kind]:
                self.assertIn(section, w.prompts)


class TheScenes(unittest.TestCase):
    DOC = write(Model())

    def test_four_pictures_of_four_families(self):
        ids = [s['id'] for s in scenes.CATALOGUE['scenes'] if s['family'] == 'chip'][:4]
        got = scenes.plan(Model(scenes={'names': ids}), self.DOC, [], 71)
        self.assertEqual((len(got), len({s['scene_type'] for s in got}), got[0]['setting']), (4, 4, ids[0]))

    def test_the_last_stories_do_not_give_their_pictures_again(self):
        first = scenes.plan(Model(scenes=None), self.DOC, [], 70)
        history = [{'job_id': 70, 'settings': [s['setting'] for s in first]}]
        self.assertFalse({s['setting'] for s in first} & {s['setting'] for s in scenes.plan(Model(scenes=None), self.DOC, history, 71)})
        self.assertEqual([s['setting'] for s in first], [s['setting'] for s in scenes.plan(Model(scenes=None), self.DOC, history, 70)])

    def test_a_picture_that_is_cut_off_is_drawn_once_more(self):
        soft = Image.new('RGB', (1600, 900))
        soft.putdata([(max(0, x - 800) // 5,) * 3 for _y in range(900) for x in range(1600)])
        cut = Image.new('RGB', (1600, 900))
        cut.paste((150, 150, 150), (800, 0, 1600, 900))
        self.assertLess(scenes.hard_edge(soft), scenes.EDGE)
        self.assertGreater(scenes.hard_edge(cut), 0.9)
        self.assertFalse(scenes.check(cut)[0])
        self.assertGreater(scenes.check(cut)[1]['score'], scenes.check(soft)[1]['score'] + 1)

    def test_no_server_halls_no_people_no_violet_no_writing(self):
        for s in scenes.CATALOGUE['scenes']:
            text = scenes.prompt(s).lower()
            self.assertIn('no people', text)
            self.assertIn('no readable text', text)
            self.assertIsNone(re.search(r'server (?:hall|room|rack)|data ?cent(?:er|re)|violet|purple|magenta', text.replace('no violet', '').replace('no purple', '').replace('no magenta', '')), s['id'])


class Keys(unittest.TestCase):
    def test_words_about_a_bearer_token_are_no_key(self):
        for text in ('Send the bearer token in the header.', 'It uses Bearer authentication.', 'The header is Authorization: Bearer <token>.', 'Set Bearer $API_KEY there.', 'a Bearer token leaked'):
            self.assertTrue(validate.credentials_absent(text, []), text)

    def test_a_key_is_still_refused(self):
        for key in ('Bearer ' + 'a1b2c3d4' * 3, 'Bearer "' + 'x9' * 12 + '"', 'Authorization: Bearer ' + 'eyJ' + 'hbGci0iJ' * 5, 'Bearer ' + 'abcdefgh' * 5, '-----BEGIN ' + 'PRIVATE KEY-----'):
            self.assertFalse(validate.credentials_absent('see ' + key, []), key[:16])


class Answers(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        s = self.server
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        s.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        status, answer = s.answers.pop(0)
        raw = json.dumps(dict({'request_id': body['request_id'], 'protocol': 'ai-1'}, **answer)).encode()
        self.send_response(status)
        self.send_header('X-CyberDat-Protocol', 'ai-1' if status != 426 else '2.5')
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TheChannel(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(('127.0.0.1', 0), Answers)
        self.server.seen, self.server.answers = [], []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.wire = Transport('local-mock', 'http://127.0.0.1:%d' % self.server.server_port, 'pc', str(uuid.uuid4()), Secret('0' * 64), 'worker', Secret('p' * 24), Schemas(revision='2.5'), sleep=lambda s: None, protocol='2.5')
        self.channel = Channel(self.wire, 'abc')

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_claim_complete_and_fail(self):
        task = {'id': 5, 'token': 'T', 'kind': 'article', 'payload': article()}
        self.server.answers = [(200, {'task': task, 'reason': None}), (200, {'draft_version': 1}), (200, {'state': 'queued'}), (200, {'task': None, 'reason': 'NO_NEWS'})]
        self.assertEqual(self.channel.claim()[0], task)
        self.channel.complete(task, {'document': {}})
        self.channel.fail(task, 'MODEL_OUTPUT_INVALID')
        self.assertEqual(self.channel.claim(), (None, 'NO_NEWS'))
        seen = self.server.seen
        self.assertEqual([p.rsplit('/', 1)[1] for p, _h, _b in seen], ['claim', 'complete', 'fail', 'claim'])
        self.assertTrue(all(x['x-cyberdat-protocol'] == 'ai-1' and b['worker_version'] == 'abc' for _p, x, b in seen))
        self.assertEqual((seen[1][2]['task_id'], seen[1][2]['token'], seen[2][2]['code']), (5, 'T', 'MODEL_OUTPUT_INVALID'))
        self.assertEqual(self.wire.protocol, '2.5')      # the connection of Cybersecurity keeps its own protocol

    def test_a_server_without_ai_news(self):
        self.server.answers = [(426, {'error': {'code': 'UNSUPPORTED_PROTOCOL', 'message': 'x'}})]
        with self.assertRaises(ApiError) as e:
            self.channel.claim()
        self.assertEqual(e.exception.code, 'UNSUPPORTED_PROTOCOL')

    def test_an_answer_of_another_shape_is_no_task(self):
        self.server.answers = [(200, {'task': {'id': 'five'}, 'reason': None})]
        with self.assertRaises(TransportError):
            self.channel.claim()


class FakeChannel:
    def __init__(self, tasks, refuse=None):
        self.tasks, self.sent, self.refuse = list(tasks), [], refuse

    def claim(self):
        t = self.tasks.pop(0) if self.tasks else None
        if isinstance(t, Exception):
            raise t
        return t, None if t else 'NO_NEWS'

    def complete(self, task, result):
        self.sent.append(('complete', task['id'], result))
        if self.refuse and 'document' in result:
            raise self.refuse
        return {'draft_version': 1, 'document_sha256': sha256_jcs(result['document'])} if 'document' in result else {'kind': 'select'}

    def fail(self, task, code):
        self.sent.append(('fail', task['id'], code))
        return {}


SELECT = {'id': 8, 'token': 'S', 'kind': 'select', 'payload': TheChoice.P}
STORY = {'id': 9, 'token': 'A', 'kind': 'article', 'payload': article()}


class TheSteps(unittest.TestCase):
    """The steps of the scenario in their order: nothing in n8n changes."""

    def setUp(self):
        self.env = h.Env()
        self.r = StepRunner(self.env.new_worker())
        self.r.startup()
        self.env.mock.jobs.clear()                       # no work for Cybersecurity
        self.model = Model(choice=TheChoice.choice(), events=TheChoice.events)
        self.r.ai.model = lambda payload, deadline: self.model
        self.r.w.contract = lambda: SimpleNamespace(pref=ref)

    def tearDown(self):
        self.env.close()

    def go(self, *tasks, refuse=None):
        self.r.ai.channel = FakeChannel(tasks, refuse)
        claimed = self.r.step_claim({})
        if claimed['status'] != 'claimed':
            return claimed, None
        body = {'job_id': claimed['job_id']}
        got = self.r.step_generate(body)
        for _ in range(200):
            if got['status'] != 'generating':
                break
            time.sleep(0.02)
            got = self.r.step_generate(body)
        return claimed, self.r.step_verify(body)

    def test_choice_and_story_in_one_run(self):
        claimed, verdict = self.go(SELECT, STORY)
        self.assertEqual((claimed['section'], claimed['kind'], claimed['job_id'], claimed['sources']), ('ai_news', 'select', steps.CHOICE + 8, 4))
        self.assertEqual(verdict['verdict'], 'PASS')
        body = {'job_id': claimed['job_id']}
        self.assertEqual(self.r.step_submit(body)['version'], 1)
        self.assertEqual([(a, i) for a, i, _x in self.r.ai.channel.sent], [('complete', 8), ('complete', 9)])
        self.assertEqual(self.r.step_submit(body)['version'], 1)                         # sent once more: nothing twice
        self.assertEqual(len(self.r.ai.channel.sent), 2)
        rec = self.env.store.step()
        text = self.r.ai.message(rec, True)
        self.assertTrue(text.startswith('✅ AI News · Черновик готов: ' + PAGE['headline']))
        self.assertIn('Задание #71', text)

    def test_a_day_without_news_is_no_message(self):
        claimed, verdict = self.go(SELECT)
        self.assertEqual((verdict['verdict'], verdict['code']), ('FAIL', steps.NOTHING))
        self.assertEqual(self.r.step_fail({'job_id': claimed['job_id']})['disposition'], 'nothing_to_write')
        self.assertTrue(self.env.store.step()['notified'])

    def test_a_refused_story_is_given_back(self):
        claimed, _v = self.go(STORY, refuse=ApiError(422, 'DOCUMENT_INVALID', field='headline'))
        self.assertEqual(claimed['job_id'], 71)
        self.assertEqual(self.r.step_submit({'job_id': 71})['disposition'], 'returned_to_queue')
        self.assertEqual(self.r.ai.channel.sent[-1], ('fail', 9, 'DOCUMENT_INVALID'))

    def test_a_task_of_somebody_else_is_let_go(self):
        self.go(STORY, refuse=ApiError(409, 'STALE_LEASE'))
        with self.assertRaises((StepError, ApiError)):
            self.r.step_submit({'job_id': 71})
        self.assertEqual(self.env.store.step()['state'], 'lost')

    def test_cybersecurity_comes_first_and_no_fault_of_ai_news_stops_it(self):
        for fault in (ApiError(426, 'UNSUPPORTED_PROTOCOL'), TransportError('TRANSPORT'), KeyError('x')):
            self.assertEqual(self.go(fault)[0]['status'], 'no_job')
        env = h.Env()
        try:
            r = StepRunner(env.new_worker())
            r.startup()
            r.ai.channel = FakeChannel([STORY])
            got = r.step_claim({})
            self.assertEqual((got['job_id'], 'section' in got, len(r.ai.channel.tasks)), (1, False, 1))
        finally:
            env.close()


if __name__ == '__main__':
    unittest.main()
