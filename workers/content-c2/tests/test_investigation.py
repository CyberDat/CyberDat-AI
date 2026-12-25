"""Owner task of 25.12: articles about a publisher's own investigation (c2-investigation/1). Everything here is synthetic:
Fernwood Labs, LedgerDesk and PAPER LANTERN do not exist (fixtures/investigation.synthetic.json)."""
import copy
import json
import pathlib
import re
import tempfile
import threading
import time
import unittest

import helpers  # noqa: F401 - the path of the package
from c2worker import investigation, story, story_check, telegram, usefulstory
from c2worker.article import PipelineFailed
from c2worker.jsonutil import sha256_jcs
from c2worker.repeats import Repeats
from c2worker.schemas import Schemas
from c2worker.story_contract import Contract
from c2worker.transport import ApiError
from c2worker.validate import Invalid
from c2worker.worker import CLAIM_EXTENSIONS, OLD_EXTENSIONS, Worker

C = Contract(group=True)
R = C.iref
S = Schemas(revision='2.5')
F = json.loads((pathlib.Path(__file__).parent / 'fixtures' / 'investigation.synthetic.json').read_text(encoding='utf-8'))
DOC = F['result']['document']
LEASE = {'lease_id': '00000000-0000-4000-8000-000000000001', 'lease_token': '0' * 64, 'attempt': 1, 'issued_at': '2026-10-16T12:00:00Z',
         'expires_at': '2026-10-16T12:03:00Z', 'attempt_deadline': '2026-10-16T12:15:00Z', 'heartbeat_seconds': 45}


def job(change=None):
    inp = copy.deepcopy(F['input'])
    if change:
        change(inp['evidence_snapshot'])
        src = inp['evidence_snapshot']['sources'][0]
        src['text_sha256'] = __import__('hashlib').sha256('\n'.join(b['text'] for b in src['fragments']).encode()).hexdigest()
        inp['evidence_sha256'] = sha256_jcs(inp['evidence_snapshot'])
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': copy.deepcopy(LEASE)}


def told(section):
    return ' '.join(R.bare(p['text']) for p in DOC[section] if p['kind'] != 'notice')


STORY = {'headline': R.bare(DOC['hook']), 'what_it_is': told('what_it_is'), 'what_happened': told('what_happened'), 'how_attack_works': told('how_attack_works'), 'scene': told('what_this_means')}
BOUND = {R.told(f, k, t)[a['sentence']]: a['fact_ids'] for a in DOC['attributions'] for f, k, t in R.fields(DOC) if f == a['field']}
TEXT = {f['id']: R.fact_text(f) for f in DOC['facts']}
ROLE = {R.fact_text(f): f['role'] for f in DOC['facts']}


class Fake:
    """Answers like the model that wrote the fixture; parts and verdicts can be replaced."""

    def __init__(self, parts=(), verdicts=None, versions=(), whose='this', headlines=None, pieces=None):
        self.parts, self.verdicts, self.versions, self.whose, self.asked = dict(STORY, **dict(parts)), verdicts or {}, list(versions), whose, []
        self.headlines, self.pieces = headlines, pieces or {}      # pieces: sentence -> (what differs, what the facts say)

    def version(self):
        return 'fake'

    def only(self, model):
        pass

    @staticmethod
    def plain(x):
        return json.loads(x) if x.startswith('"') else x

    def numbered(self, text):
        return [(int(n), self.plain(x)) for n, x in re.findall(r'^(\d+)\. (.*)$', text, re.M)]

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        ask, p = messages[-1]['content'], schema['properties']
        self.asked.append(ask)
        if 'verdicts' in p:
            facts = [x for _n, x in self.numbered(ask.split('SENTENCES')[0])]
            rows = [(n, self.plain(x)) for n, x in re.findall(r'^(\d+)\. \[[^\]]+\] (.*)$', ask.split('SENTENCES')[1], re.M)]
            number = {i: facts.index(t) + 1 for i, t in TEXT.items() if t in facts}
            value = {'verdicts': [{'n': int(n), 'facts': self.verdicts.get(s, (None, [number[i] for i in BOUND.get(s, []) if i in number]))[1][:4], 'why': 'x', 'verdict': self.verdicts.get(s, ('ok', 0))[0]} for n, s in rows]}
        elif 'checks' in p:
            rows = [(n, self.plain(x)) for n, x in re.findall(r'^(\d+)\. \[[^\]]+\] (.*)$', ask.split('SENTENCES')[1], re.M)]
            value = {'checks': [{'n': int(n), 'piece': self.pieces.get(s, ('', ''))[0], 'facts_say': self.pieces.get(s, ('', ''))[1], 'result': 'same' if s not in self.pieces else 'changed' if self.pieces[s][1] else 'added'} for n, s in rows]}
        elif 'dates' in p:
            value = {'dates': [{'n': n, 'about': 'x', 'whose': self.whose if self.whose != 'this' or ROLE.get(x) == 'when' else 'report'} for n, x in self.numbered(ask)]}
        elif 'about' in p or 'who' in p:
            rows = self.numbered(ask)
            value = {r: [n for n, x in rows if ROLE.get(x) == r][:p[r]['maxItems']] for r in p if r != 'about'}
            for r in value:                                 # the model has to fill the least number the schema asks for
                value[r] += [n for n, _x in rows if n not in value[r]][:max(0, p[r]['minItems'] - len(value[r]))]
            if 'about' in p:
                value['about'] = 'LedgerDesk'
        elif 'lines' in p:
            value = {'headlines': [], 'lines': ['Attackers put a changed update on a server'], 'cover': {'hook': 'LedgerDesk attack', 'scene_lines': ['They stole address books']}}
        elif 'scene' in p:
            if 'YOUR LAST VERSION' in ask and self.versions:
                self.parts.update(self.versions.pop(0))
            value = dict(self.parts)
        elif 'headlines' in p:
            value = {'headlines': self.headlines}
        else:
            value = {'what_to_do': told('what_to_do'), 'unknowns': told('unknowns')}
        return value, json.dumps(value), {'duration_ms': 5, 'input_tokens': 1, 'output_tokens': 1, 'done_reason': 'stop'}


class Journal:
    def __init__(self, repeats=None):
        self.repeats = repeats

    def journal(self, *a, **k):
        pass

    def told_sentences(self):
        return self.repeats


def run(fake=None, j=None, repeats=None):
    j, fake = j or job(), fake or Fake()
    pipe = story.StoryPipeline(fake, Journal(repeats), C, 'cyberdat-c2-worker/test', 'fake', soft_unknown_names=True)
    try:
        doc, prov, diag = pipe.run(j, time.monotonic() + 600, lambda p: None, threading.Event())
    except PipelineFailed as e:
        return None, e, dict(e.detail.get('diagnostics') or {}, problems=pipe.problems, rejected=pipe.rejected)
    story_check.validate_result25(story_check.result25(j, doc, prov), j, S, C)
    return doc, prov, diag


def prose(doc, *sections):
    return ' '.join(p['text'] for s in sections for p in doc[s])


class Facts(unittest.TestCase):
    def test_from_the_report_to_the_article_without_help(self):
        fake = Fake()
        doc, prov, diag = run(fake)
        self.assertIsNotNone(doc, diag)
        self.assertGreaterEqual(diag['words'], 450)
        self.assertNotIn('flags', doc)
        self.assertGreaterEqual(len(doc['facts']), 15)
        self.assertEqual([c['stage'] for c in prov['calls']], sorted((c['stage'] for c in prov['calls']), key=['plan', 'draft', 'verify', 'repair'].index))
        blocks = {b['id']: b['text'] for b in F['input']['evidence_snapshot']['sources'][0]['fragments']}
        for f in doc['facts']:
            for p in f['parts']:
                self.assertEqual(blocks[p['fragment_id']][p['start']:p['end']], p['text'])

    def test_a_list_keeps_the_line_that_opens_it(self):
        rows = investigation.units(R, F['input']['evidence_snapshot'])
        entry = next(u for u in rows if 'Payroll lists' in u['text'])
        self.assertTrue(entry['text'].startswith('The program also searched for the following files:'), entry['text'])

    def test_a_sentence_that_points_back_comes_with_the_one_before(self):
        rows = investigation.units(R, F['input']['evidence_snapshot'])
        self.assertTrue(next(u for u in rows if 'It then copied the address book' in u['text'])['text'].startswith('The program waited for 40 minutes'))

    def test_advice_is_no_deed_of_the_attackers(self):
        rows = investigation.units(R, F['input']['evidence_snapshot'])
        self.assertTrue(all(u['advice'] for u in rows if u['heading'] == 'Mitigation and recommendations'))
        self.assertFalse(any(u['advice'] for u in rows if u['heading'] == 'What the program did'))

    def test_no_file_names_no_addresses_no_praise(self):
        text = ' '.join(u['text'] for u in investigation.units(R, F['input']['evidence_snapshot']))
        self.assertNotRegex(text, r'\.exe|ProgramData|addresses belong|Subscribe')


class Date(unittest.TestCase):
    def test_the_first_line_names_the_publisher_the_day_and_the_events(self):
        doc, _p, _d = run()
        self.assertEqual(doc['what_happened'][0]['text'], "This investigation is by Fernwood Labs and was published on 15 October 2026. It describes events between early October 2026 and 7 October 2026. [1]")
        self.assertEqual(doc['investigation']['url'], 'https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/')

    def test_without_a_date_of_this_attack_there_is_no_article(self):
        for whose in ('other', 'report'):
            doc, e, _d = run(Fake(whose=whose))
            self.assertIsNone(doc)
            self.assertEqual((e.code, e.retryable), ('EVENT_DATE_MISSING', False))
        self.assertTrue(S.is_valid('fail.schema.json#/$defs/request/properties/failure', {'code': 'EVENT_DATE_MISSING', 'stage': 'verify', 'retryable': False}))


class Truth(unittest.TestCase):
    def told_wrong(self, sentence, fact, verdict='ok'):
        """The sentence in the middle of the story and never corrected: (document, hints)."""
        n = next(i + 1 for i, f in enumerate(DOC['facts']) if fact in R.fact_text(f))
        parts = {'how_attack_works': STORY['how_attack_works'] + ' ' + sentence}
        doc, _p, diag = run(Fake(parts, {sentence: (verdict, [n])}))
        return doc, ' '.join(x for m in diag['mistakes'] for x in m)

    def test_a_target_is_no_loot(self):
        doc, hints = self.told_wrong('The attackers stole the payroll lists of the offices.', 'Payroll lists')
        self.assertIn('say that, not that it was taken', hints)
        self.assertNotIn('stole the payroll lists', prose(doc, 'how_attack_works'))

    def test_the_conclusion_stays_as_sure_as_it_is(self):
        for sentence in ('Fernwood Labs says PAPER LANTERN is a group of former call center employees.', 'Fernwood Labs says PAPER LANTERN is likely a group of former call center employees.'):
            doc, hints = self.told_wrong(sentence, 'low confidence')
            self.assertIn('keep how sure they are', hints)
            self.assertIn('low confidence', hints)
            self.assertNotIn(sentence, prose(doc, 'how_attack_works'))
        _doc, hints = self.told_wrong('They may have stolen 86 address books from the offices.', '86 address books')
        self.assertRegex(hints, 'say it as plainly as they do')

    def test_numbers_are_compared_with_the_report(self):
        for sentence, word in (('They stole 87 address books from the offices.', 'has a number FACTS do not have'), ('They stole 86 passwords from the offices.', 'for something else')):
            doc, hints = self.told_wrong(sentence, '86 address books')
            self.assertIn(word, hints)
            self.assertNotIn(sentence, prose(doc, 'how_attack_works'))

    def test_attackers_are_not_a_group_unless_the_report_says_so(self):
        self.assertEqual(R.sentence_code('A hacking group stole 86 address books from them.', ['The attackers stole 86 address books in this way.'], F['input']['evidence_snapshot']), 'CLAIM_UNSUPPORTED')

    def test_what_the_second_look_calls_stronger_goes(self):
        doc, hints = self.told_wrong('The offices lost every address book they had.', '86 address books', 'stronger')
        self.assertIn('FACTS are not certain here', hints)
        self.assertNotIn('every address book', prose(doc, 'how_attack_works'))

    def test_another_account_than_in_the_facts_goes(self):
        sentence = next(s for s in R.sentences(STORY['how_attack_works']) if s in BOUND)
        doc, _p, diag = run(Fake(pieces={sentence: ('the account of a guest', 'the password of an administrator')}))
        hints = ' '.join(x for m in diag['mistakes'] for x in m)
        self.assertIn('FACTS say "the password of an administrator" where this says "the account of a guest"', hints)
        self.assertNotIn(sentence, prose(doc, 'how_attack_works') if doc else '')

    def test_words_of_the_trade_are_asked_for_but_never_refuse(self):
        sentence = 'They stole 86 address books and exfiltrated them by SMTP.'
        n = next(i + 1 for i, f in enumerate(DOC['facts']) if '86 address books' in R.fact_text(f))
        doc, _p, diag = run(Fake({'how_attack_works': STORY['how_attack_works'] + ' ' + sentence.replace(' by SMTP', '')}, {sentence.replace(' by SMTP', ''): ('ok', [n])}))
        self.assertIn('has a word only specialists know ("exfiltrated")', ' '.join(x for m in diag['mistakes'] for x in m))
        self.assertIsNotNone(doc, diag)

    def test_no_product_name_counts_as_the_publisher(self):
        pub = {'voices': ['Google', 'Google Threat Intelligence']}
        self.assertFalse(R.voiced('Attackers used Google Workspace.', pub))
        self.assertTrue(R.voiced('Google says so.', pub))
        self.assertTrue(R.voiced('Google Threat Intelligence says so.', pub))


class Article(unittest.TestCase):
    def test_a_correction_is_taken(self):
        bad = STORY['how_attack_works'] + ' The attackers stole the payroll lists of the offices.'
        doc, _p, diag = run(Fake({'how_attack_works': bad}, {'The attackers stole the payroll lists of the offices.': ('ok', [1])}, versions=[{'how_attack_works': STORY['how_attack_works']}]))
        self.assertNotIn('stole the payroll', prose(doc, 'how_attack_works'))
        self.assertEqual(diag['final_code'], 'PASS')

    def test_the_finder_is_named_in_both_parts(self):
        parts = {k: v.replace('Fernwood Labs', 'They') if k == 'how_attack_works' else v for k, v in STORY.items()}
        doc, _p, diag = run(Fake(parts))
        self.assertIsNotNone(doc, diag)
        self.assertRegex(prose(doc, 'how_attack_works'), r'According to Fernwood Labs, |Fernwood Labs')

    def test_a_refused_headline_is_asked_for_again(self):
        doc, _p, diag = run(Fake({'headline': 'Attackers stole 99 payroll lists from accounting offices'}, {'Attackers changed an update of LedgerDesk for accounting offices': ('ok', [8])},
                                headlines=['Attackers changed an update of LedgerDesk for accounting offices'] * 5))
        self.assertIsNotNone(doc, diag)
        self.assertEqual(R.bare(doc['hook']), 'Attackers changed an update of LedgerDesk for accounting offices')

    def test_a_lost_scene_is_asked_for_again(self):
        bad = 'Imagine you wait in an office with LedgerDesk. The attackers stole 99 payroll lists there.'
        doc, _p, diag = run(Fake({'scene': bad}, versions=[{}, {}, {}, {'scene': STORY['scene']}]))
        self.assertIsNotNone(doc, diag)
        self.assertEqual(doc['what_this_means'][0]['text'], STORY['scene'])

    def test_the_invented_person_is_no_addition(self):
        first = R.sentences(STORY['scene'])[0]
        doc, _p, diag = run(Fake(pieces={first: (first, '')}))
        self.assertTrue(doc['what_this_means'][0]['text'].startswith(first), diag)

    def test_no_article_without_the_attack(self):
        doc, e, diag = run(Fake({'how_attack_works': 'The attackers stole 99 payroll lists.'}))
        self.assertIsNone(doc)
        self.assertEqual((e.code, e.retryable), ('MECHANISM_MISSING', True), diag['problems'])

    def test_no_sentence_and_no_workplace_twice(self):
        with tempfile.TemporaryDirectory() as d:
            memory = Repeats(pathlib.Path(d) / 'told.jsonl')
            memory.add([STORY['what_it_is'].split('. ')[0] + '.', 'place:' + usefulstory.place_of(R.sentences(STORY['scene'])[0].replace('LedgerDesk', 'X'))], ['CVE-2026-1'])
            _doc, _p, diag = run(Fake(), repeats=memory)
            hints = ' '.join(x for m in diag['mistakes'] for x in m)
            self.assertIn('stood in another article', hints)
            self.assertIn('choose another one', hints)

    def test_what_the_articles_after_it_may_not_say(self):
        _doc, _p, diag = run()
        self.assertTrue(any(x.startswith('place:') for x in diag['told']))
        self.assertFalse(any('This investigation is by' in x for x in diag['told']))      # the line written by code stands in every one of them


class Prompt(unittest.TestCase):
    def test_only_the_description_of_the_parts_differs(self):
        """Owner 25.12: the same prompt, another description of the parts."""
        mine, theirs = investigation.PROMPT.strip(), usefulstory.PROMPT.strip()
        self.assertEqual(mine[:mine.index('- headline:')], theirs[:theirs.index('- headline:')])
        self.assertEqual(mine[mine.index('Five rules:'):], theirs[theirs.index('Five rules:'):])
        self.assertLessEqual(len(re.sub(r'\{\w+\}', '', mine).split()), 450)


class Wire(unittest.TestCase):
    def test_job_and_result(self):
        j = job()
        self.assertTrue(story_check.validate_job25(j, S, C))
        self.assertEqual(story_check.topic_keys(j['input']), [j['input']['evidence_snapshot']['topic']['subject_key']])
        self.assertTrue(story_check.validate_result25(dict(F['result'], input_sha256=j['input_sha256'], evidence_sha256=j['input']['evidence_sha256']), j, S, C))

    def test_a_changed_report_is_refused(self):
        j = job(lambda s: s['topic'].update(mentioned_cves=['CVE-2026-1234']))
        with self.assertRaises(Invalid) as e:
            story_check.validate_job25(j, S, C)
        self.assertEqual(e.exception.code, 'INPUT_CHANGED')

    def test_the_message_names_the_publisher(self):
        facts = telegram.job_facts(job())
        self.assertEqual((facts['cve'], facts['vendor']), ([], ['Fernwood Labs']))

    def test_an_older_plugin_is_asked_as_before(self):
        class Transport:
            def __init__(self):
                self.bodies = []

            def call(self, action, body):
                self.bodies.append(copy.deepcopy(body))
                if body['capabilities']['extensions'] != OLD_EXTENSIONS:
                    raise ApiError(400, "INVALID_SCHEMA")
                return {'control': {'mode': 'running', 'poll_after_seconds': 45, 'stop_after_current': False}, 'job': None}
        class Asking(Worker):
            protocol = '2.5'
        w = Asking.__new__(Asking)
        w.claim_id, w.build, w.extensions, w.transport, w.events = None, 'test', list(CLAIM_EXTENSIONS), Transport(), []
        w.capabilities, w.event, w.observe_control = (lambda: {}), (lambda *a, **k: None), (lambda c: None)
        for _twice in range(2):
            w.claim()
        self.assertEqual([b['capabilities']['extensions'] for b in w.transport.bodies], [CLAIM_EXTENSIONS, OLD_EXTENSIONS, OLD_EXTENSIONS])
        self.assertEqual(len({b['claim_id'] for b in w.transport.bodies}), 3)


if __name__ == '__main__':
    unittest.main()
