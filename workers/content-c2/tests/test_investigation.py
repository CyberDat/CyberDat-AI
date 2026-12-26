"""Owner task of 25.12: articles about a publisher's own investigation (c2-investigation/2). Everything here is synthetic:
Fernwood Labs, LedgerDesk, PAPER LANTERN and COPPER KITE do not exist (fixtures/investigation.synthetic.json)."""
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
LANTERN = {'name': 'Changed LedgerDesk update', 'who': 'PAPER LANTERN', 'whom': 'small accounting offices', 'how': 'a changed update on a download server', 'sentences': [1], 'complete': True}
KITE = {'name': 'Fake invoices for hotels in Porto', 'who': 'COPPER KITE', 'whom': 'three hotels in Porto', 'how': 'fake invoices', 'sentences': [1], 'complete': True}


class Fake:
    """Answers like the model that wrote the fixture; parts and verdicts can be replaced."""

    def __init__(self, parts=(), verdicts=None, versions=(), whose='this', headlines=None, pieces=None, kind='investigation', attacks=(LANTERN, KITE), foreign=(), built=(), programs=(), crossed=(), undone=()):
        self.parts, self.verdicts, self.versions, self.whose, self.asked = dict(STORY, **dict(parts)), verdicts or {}, list(versions), whose, []
        self.kind, self.attacks, self.foreign = kind, list(attacks), foreign      # foreign: parts of sentences the last look at the facts calls another attack
        self.undone = dict(undone)                          # sentence -> how it should be told, because it never happened
        self.crossed = crossed                              # parts of sentences the neutral look gives to the other attack
        self.built, self.programs = built, dict(programs)        # parts of sentences that only say what a program can do; part of a sentence -> its program
        self.headlines, self.pieces = headlines, pieces or {}      # pieces: sentence -> (what differs, what the facts say)

    def version(self):
        return 'fake'

    def only(self, model):
        pass

    @staticmethod
    def plain(x):
        return json.loads(x) if x.startswith('"') else x

    def numbered(self, text):
        return [(int(n), self.plain(x)) for n, x in re.findall(r'^(\d+)\. (?:\(after: ".*?"\) |\[part ".*?"\] )?(.*)$', text, re.M)]

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        ask, p = messages[-1]['content'], schema['properties']
        self.asked.append(ask)
        if 'cards' in p:
            value = getattr(self, 'cards', None) or {'cards': [], 'result': 0}
        elif 'kind' in p:
            value = {'kind': self.kind, 'attacks': self.attacks}
        elif 'runs' in p:
            value = {'runs': [{'from': n, 'to': n, 'attack': min(len(self.attacks), 2 if 'hotel' in x or 'COPPER' in x else 1)} for n, x in self.numbered(ask.split('told before it under the same heading.')[1])]}
        elif 'sentences' in p and 'attack' in p['sentences']['items']['properties']:
            value = {'sentences': [{'n': n, 'why': 'x', 'attack': 2 if any(f in x for f in self.crossed) else 1} for n, x in self.numbered(ask.split('the group alone shows nothing.')[1])]}
        elif 'sentences' in p and 'done' in p['sentences']['items']['properties']:
            rows = [(n, self.plain(x)) for n, x in re.findall(r'^(\d+)\. \[[^\]]+\] (.*)$', ask.split('SENTENCES')[-1], re.M)]
            value = {'sentences': [{'n': int(n), 'done': 'no' if s in self.undone else 'yes', 'told': 'yes', 'say': self.undone.get(s, '')} for n, s in rows]}
        elif 'sentences' in p:
            value = {'sentences': [{'n': n, 'about': 'x', 'program': next((v for k, v in self.programs.items() if k in x), ''),
                                    'whose': 'other' if any(f in x for f in self.foreign) else 'built' if any(f in x for f in self.built) else 'this'} for n, x in self.numbered(ask)]}
        elif 'verdicts' in p:
            facts = [x for _n, x in self.numbered(ask.split('SENTENCES')[0])]
            rows = [(n, self.plain(x)) for n, x in re.findall(r'^(\d+)\. \[[^\]]+\] (.*)$', ask.split('SENTENCES')[1], re.M)]
            number = {i: facts.index(t) + 1 for i, t in TEXT.items() if t in facts}
            value = {'verdicts': [{'n': int(n), 'facts': self.verdicts.get(s, (None, [number[i] for i in BOUND.get(s, []) if i in number]))[1][:4], 'why': 'x', 'verdict': self.verdicts.get(s, ('ok', 0))[0]} for n, s in rows]}
        elif 'checks' in p:
            rows = [(n, self.plain(x)) for n, x in re.findall(r'^(\d+)\. \[[^\]]+\] (.*)$', ask.split('SENTENCES')[1], re.M)]
            value = {'checks': [{'n': int(n), 'piece': self.pieces.get(s, ('', ''))[0], 'facts_say': self.pieces.get(s, ('', ''))[1], 'result': 'same' if s not in self.pieces else 'changed' if self.pieces[s][1] else 'added'} for n, s in rows]}
        elif 'dates' in p:
            value = {'dates': [{'n': n, 'about': 'x', 'date': '', 'whose': self.whose if self.whose != 'this' or ROLE.get(x) == 'when' else 'report'} for n, x in self.numbered(ask)]}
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
        self.assertNotRegex(text, r'\.exe|ProgramData|addresses belong|Subscribe|Fernwood Shield')

    def test_what_others_say_is_no_finding(self):
        src = {'publisher': {'voices': ['Fernwood Labs'], 'products': []}, 'fragments': [{'id': 'B1', 'kind': 'p', 'heading': 'x', 'text':
               'Birchtree suggests that the group also hires people in the offices it attacks. According to public reporting the group sold its tools in the spring. Its members came from the north of the country and knew each other.'},
               {'id': 'B2', 'kind': 'p', 'heading': 'x', 'text': 'The group sent the changed file to every office that used the program.'}]}
        self.assertEqual([u['text'][:30] for u in investigation.units(R, {'sources': [src]})], ['The group sent the changed fil'])


class OneAttack(unittest.TestCase):
    """Owner 25.12: one article tells one attack; facts of the others stay out of the text and the scene."""

    def test_the_other_attack_stays_out(self):
        fake = Fake()
        doc, _p, diag = run(fake)
        self.assertEqual((doc['investigation']['attack']['who'], doc['investigation']['left_out']), ('PAPER LANTERN', [KITE['name']]))
        self.assertEqual({f['attack'] for f in doc['facts'] if f['role'] != 'advice'}, {'A1'})
        self.assertNotRegex(json.dumps(doc['facts']) + prose(doc, *R.SECTIONS), 'COPPER|hotel')
        self.assertFalse(any('three hotels' in x for x in fake.asked if 'Return JSON with the five parts' in x), 'the writer never sees the other attack')

    def test_the_attack_most_sentences_tell_is_the_main_one(self):
        doc, _p, diag = run(Fake(attacks=[KITE, LANTERN]))       # the fake gives the hotels to number 2: the first one has the story
        self.assertEqual(diag['attacks']['main'], 1)

    def test_a_guide_an_advert_and_research_are_refused_with_the_reason(self):
        for kind, word in (('guide', 'a guide'), ('product', 'a text for a product'), ('research', 'research without victims')):
            doc, e, diag = run(Fake(kind=kind))
            self.assertIsNone(doc)
            self.assertEqual((e.code, e.retryable), ('NO_MAIN_ATTACK', False))
            self.assertIn(word, diag['problems'][0]['message'])
        self.assertTrue(S.is_valid('fail.schema.json#/$defs/request/properties/failure', {'code': 'NO_MAIN_ATTACK', 'stage': 'plan', 'retryable': False}))

    def test_no_attack_told_completely_no_article(self):
        for attacks in ([], [dict(KITE, complete=False), dict(LANTERN, complete=False)]):
            doc, e, _d = run(Fake(attacks=attacks))
            self.assertIsNone(doc)
            self.assertEqual(e.code, 'NO_MAIN_ATTACK')

    def test_a_fact_the_last_look_gives_to_another_attack_goes(self):
        doc, _p, diag = run(Fake(foreign=['86 address books']))
        self.assertTrue(any('86 address books' in x[2] for x in diag['bound']), diag['bound'])
        self.assertFalse(doc and '86 address books' in json.dumps(doc['facts']))

    def test_two_looks_have_to_agree(self):
        doc, _p, diag = run(Fake(crossed=['86 address books']))
        self.assertTrue(any('86 address books' in x[2] for x in diag['crossed']), diag['crossed'])
        self.assertFalse(doc and '86 address books' in json.dumps(doc['facts']))

    def test_statistics_and_other_cases_are_no_facts_of_the_attack(self):
        for text in ('In a separate case the attackers stole 40 files.', 'UNC1234 stole 40 files from the office.', 'UNC1234, UNC5678 and PAPER LANTERN share a tool.'):
            self.assertEqual(R.attack_code(text, {'PAPER LANTERN'}), 'OTHER_ATTACK', text)
        self.assertEqual(R.attack_code('PAPER LANTERN (also tracked as UNC1234) stole 40 files.', {'PAPER LANTERN'}), 'PASS')


class Date(unittest.TestCase):
    def test_the_first_line_names_the_publisher_and_the_day_and_no_period(self):
        for whose in ('this', 'other', 'report', 'statistic'):
            doc, _p, diag = run(Fake(whose=whose))
            self.assertIsNotNone(doc, diag)
            self.assertEqual(doc['what_happened'][0]['text'], 'This investigation is by Fernwood Labs and was published on 15 October 2026. [1]')
            self.assertNotIn('event', doc['investigation'])
            self.assertEqual(any(f['role'] == 'when' for f in doc['facts']), whose == 'this')      # the writer gets the dated sentences themselves
        self.assertEqual(doc['investigation']['url'], 'https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/')

    def test_a_date_keeps_the_sense_of_its_fact(self):
        at = '2026-12-14T00:00:00Z'
        for sentence, fact, good in (
                ('They sent letters in September.', 'The team looked at a September attack with letters.', True),
                ('The attack began in September.', 'The team looked at a September attack with letters.', False),
                ('The first ad ran on October 16.', 'The first ad was discovered on October 16, 2026.', True),
                ('The campaign ran on October 16.', 'The campaign has been running since October 16, 2026.', False),
                ('The campaign began on October 16.', 'The campaign has been running since October 16, 2026.', True),
                ('They looked at a case from late November.', 'They looked at a November 27 incident.', True),
                ('They sent letters from November 27.', 'They sent letters on November 27.', False),
                ('It lasted until October 16.', 'It was first seen on October 16, 2026.', False),
                ('Between October 10 and October 16 they sent letters.', 'Between October 10 and October 16, 2026, they sent letters.', True),
                ('Between October 10 and October 17 they sent letters.', 'Between October 10 and October 16, 2026, they sent letters. On October 17 they stopped.', False),
                ('Since early 2026 they sent letters.', 'Since at least February 2026 they sent letters.', True),
                ('In October 2025 they sent letters.', 'On October 16 they sent letters.', False),
                ('It was noticed in late September.', 'At the end of September it was noticed.', True)):
            self.assertEqual(R.date_code(sentence, [fact], at) == 'PASS', good, (sentence, fact))
        self.assertEqual(R.dates('On December 20, 2026 they came.', at), [])          # after the report

    def test_a_total_only_where_the_report_has_one(self):
        part = 'On October 17 the sweep began. A total of 399 requests was issued.'
        for sentence, fact, good in (
                ('In total, they sent 399 requests.', part, False),
                ('They sent a total of 399 requests.', part, False),
                ('In this sweep they sent 399 requests.', part, True),
                ('In total, more than a thousand devices were hit.', 'In total, the attack hit more than a thousand devices.', True),
                ('Overall, they stole 40 files.', 'In total, the attack hit 1,200 devices. They stole 40 files.', False),
                ('The computer showed a total system crash.', 'It shows a blue screen.', True)):
            self.assertEqual(R.total_code(sentence, [fact], F['input']['evidence_snapshot']['sources'][0]['publisher']) == 'PASS', good, (sentence, fact))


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

    def test_an_attempt_is_no_success(self):
        """Owner 25.12: "victims", "stole", "demanded" only when it is said about this attack."""
        fact = 'The group used stolen logins at nine compromised companies and tried passwords against 12 more, including two think tanks in the north.'
        snap = F['input']['evidence_snapshot']
        self.assertEqual(R.sentence_code('Among the victims were two think tanks in the north.', [fact], snap, cache={'text': fact}), 'ATTEMPT_AS_DONE')
        self.assertNotEqual(R.sentence_code('The group broke into nine companies.', [fact], snap, cache={'text': fact}), 'ATTEMPT_AS_DONE')
        self.assertEqual(R.sentence_code('Then the group demanded money.', ['The aim of the group is to steal data for extortion demands.'], snap, cache={'text': 'money, extortion'}), 'ATTEMPT_AS_DONE')

    def test_what_nobody_saw_is_no_step(self):
        doc, hints = self.told_wrong('The attackers took payroll lists and identity cards out of the offices.', 'no evidence that payroll lists')
        self.assertRegex(hints, 'did not see this happen|only say that')
        self.assertNotIn('identity cards out of the offices', prose(doc, 'how_attack_works'))
        self.assertTrue(investigation.NOT_SEEN.search('We have not observed how the attackers obtained the password.'))
        self.assertFalse(investigation.NOT_SEEN.search('The attackers used two of these passwords.'))

    def test_what_a_program_can_do_is_not_told_as_done(self):
        n = next(i + 1 for i, f in enumerate(DOC['facts']) if '40 minutes' in R.fact_text(f))
        for sentence, stays in (('The program sent every address book to the attackers.', False), ('The program is built to send the address book to the attackers.', True)):
            doc, _p, diag = run(Fake({'how_attack_works': STORY['how_attack_works'] + ' ' + sentence}, {sentence: ('ok', [n])}, built=['40 minutes']))
            self.assertEqual(sentence in prose(doc, 'how_attack_works'), stays, sentence)
            self.assertEqual('did not see this happen' in ' '.join(x for m in diag['mistakes'] for x in m if sentence in x), not stays)
        self.assertTrue(any('only what it is built to do' in x[1] for x in diag['facts']))

    def test_what_was_only_tried_is_not_told_as_done(self):
        sentence = next(s for s in R.sentences(STORY['how_attack_works']) if s in BOUND and not investigation.BUILT_TO.search(s) and not R.RX['attempt'].search(s))
        doc, _p, diag = run(Fake(undone={sentence: 'They tried to do it.'}))
        self.assertIn('was tried, wanted, possible', ' '.join(x for m in diag['mistakes'] for x in m))
        self.assertIn('For example: "They tried to do it."', ' '.join(x for m in diag['mistakes'] for x in m))
        self.assertNotIn(sentence, prose(doc, 'how_attack_works') if doc else '')

    def test_one_program_does_not_get_the_deeds_of_another(self):
        n = next(i + 1 for i, f in enumerate(DOC['facts']) if '27 computers' in R.fact_text(f))
        programs = {'27 computers': 'Birch Lock', '40 minutes': 'Alder Copy'}
        wrong, right = 'Alder Copy showed a window on 27 computers.', 'Birch Lock showed a window on 27 computers.'
        r = investigation.Run.__new__(investigation.Run)
        r.prog = {'F1': 'Birch Lock', 'F2': 'Alder Copy trojan'}
        self.assertEqual(r.program_code(wrong, [{'id': 'F1'}], None)[0], 'OTHER_PROGRAM')
        self.assertEqual(r.program_code(right, [{'id': 'F1'}], None), ('PASS', frozenset({'birch', 'lock'})))
        self.assertEqual(r.program_code('It showed a window.', [{'id': 'F1'}], frozenset({'alder', 'copy'}))[0], 'OTHER_PROGRAM')
        self.assertEqual(r.program_code('It showed a window.', [{'id': 'F1'}], frozenset({'birch', 'lock'}))[0], 'PASS')
        _doc, _p, diag = run(Fake(programs=programs))
        self.assertTrue(any('[program: Birch Lock]' in x[1] for x in diag['facts']), n)

    def test_no_time_spans_in_the_scene(self):
        for text, bad in (('Within a couple of days they could empty the account.', True), ('After 40 minutes the program starts.', True), ('One morning a window opens.', False)):
            self.assertEqual(bool(investigation.TIME_SPAN.search(text)), bad, text)

    def test_the_last_time_it_was_seen_is_no_date_of_the_attack(self):
        self.assertTrue(investigation.LATEST.search('New lookalikes were registered as recently as November 11, 2026.'))

    def test_a_publisher_called_group_is_no_gang(self):
        snap = copy.deepcopy(F['input']['evidence_snapshot'])
        snap['sources'][0]['publisher'].update(name='Birch-Group', voices=['Birch-Group'])
        self.assertEqual(R.sentence_code('Birch-Group says that the attackers stole 86 address books.', ['The attackers stole 86 address books in this way.'], snap), 'PASS')

    def test_a_name_with_a_digit_is_no_number(self):
        self.assertEqual(R._numbers('They used the Birch C2 server, UNC7017 and Storm-3429.'), [])
        self.assertEqual([n[0] for n in R._numbers('Accounts of Microsoft 365 at 9 firms', 'users of Microsoft 365')], ['9'])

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
        self.assertEqual([b['capabilities']['extensions'] for b in w.transport.bodies], [CLAIM_EXTENSIONS, OLD_EXTENSIONS] * 2)      # asked anew every time: one refusal does not switch investigations off
        self.assertEqual(len({b['claim_id'] for b in w.transport.bodies}), 4)


if __name__ == '__main__':
    unittest.main()
