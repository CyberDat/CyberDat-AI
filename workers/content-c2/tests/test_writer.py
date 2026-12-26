"""The writer (document 8): journalist, five checks, editor, marks. Synthetic jobs and a fake model; nothing leaves the PC."""
import copy
import hashlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import group_fixtures as G
import helpers as h
from c2worker import illustrate, story_check, writer as W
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


def job(investigation=False):
    inp = json.loads((Path(__file__).parent / 'fixtures/investigation.synthetic.json').read_text(encoding='utf-8'))['input'] if investigation else copy.deepcopy(G.EXAMPLE['input'])
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp), 'lease': copy.deepcopy(G.LEASE)}


def answer(which='group', **change):
    """The synthetic article as the journalist would send it."""
    d = PAGES[which]['document']
    return dict({'headline': d['headline'], 'subheadline': d['subheadline'], 'in_30_seconds': d['in_short'], 'what_it_is': d['what_it_is'], 'what_happened': d['what_happened'], 'steps': copy.deepcopy(d['steps']), 'attack': d['attack'],
                 'attacker_gets': d['attacker_gets'], 'impact': d['impact'], 'what_this_means': d['what_this_means'], 'place_of_imagine_you': 'a dentist', 'what_to_do': d['what_to_do'], 'what_we_dont_know': d['unknowns']}, **change)


def problem(sentence, corrected, sure='sure', why='the source does not say it'):
    return {'sentence': sentence, 'what_is_wrong': why, 'corrected': corrected, 'sure': sure}


class Fake:
    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def only(self, model):
        self.model = model

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        self.asked.append((messages, schema))
        a = self.answers.pop(0)
        if isinstance(a, str):
            raise CallFailed(a, 5, 'not json')
        return a, json.dumps(a), {'duration_ms': 5, 'input_tokens': 10, 'output_tokens': 5, 'done_reason': 'stop'}


class Store:
    def __init__(self, places=()):
        self.used, self.kept = list(places), []

    def journal(self, *a):
        pass

    def told_sentences(self):
        return self

    def places(self, key):
        return self.used

    def add(self, sentences, key):
        self.kept.append((sentences, key))


def write(*answers, j=None, store=None, phases=None):
    """(document, fake, store), judged by the worker's own check of a result."""
    fake, store, j = Fake(*answers), store or Store(), j or job()
    doc, prov, diag = W.Pipeline(fake, store, C, 'cyberdat-c2-worker/test', 'x').run(j, time.monotonic() + 800, (phases if phases is not None else []).append, threading.Event())
    story_check.validate_result25(story_check.result25(j, doc, prov), j, S, C)
    return doc, fake, store


def codes(doc):
    return [m['code'] for m in doc['marks']]


NONE = {'problems': []}


class Article(unittest.TestCase):
    def test_two_calls_make_the_article(self):
        phases = []
        doc, fake, store = write(answer(), NONE, phases=phases)
        self.assertEqual((phases, len(fake.asked)), (['draft', 'verify'], 2))
        want = PAGES['group']['document']
        self.assertEqual({k: doc[k] for k in W.LABELS}, {k: want[k] for k in W.LABELS})
        self.assertEqual(doc['covered_cves'], ['CVE-2026-12345', 'CVE-2026-12346'])
        self.assertEqual(codes(doc), ['SHORT_ON_FACTS'])
        self.assertEqual(store.kept, [(['place:a dentist'], [job()['input']['evidence_snapshot']['topic']['subject_key']])])

    def test_the_same_way_for_an_investigation(self):
        doc, fake, _s = write(answer('investigation'), NONE, j=job(True))
        self.assertNotIn('covered_cves', doc)
        self.assertEqual((doc['steps'], bool(doc['attack']), bool(doc['attacker_gets']), doc['what_to_do']), ([], True, True, []))
        self.assertIn('Fernwood Labs', fake.asked[0][0][0]['content'])

    def test_prompts_are_the_frozen_ones(self):
        for name, sha in FROZEN.items():
            text = (Path(W.__file__).parent / name).read_text(encoding='utf-8').replace('\r\n', '\n')
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest()[:16], sha, name)

    def test_what_each_session_gets(self):
        _d, fake, _s = write(answer(what_happened=['It hit 77 firms.', 'More is not known.']), NONE, store=Store(['a bakery', 'a school']))
        first, second = (m[0]['content'] for m, _schema in fake.asked)
        self.assertEqual([len(m) for m, _s in fake.asked], [1, 1])                      # new sessions: no word of the other call
        self.assertIn('Choose another place than these: a bakery; a school', first)
        self.assertIn('Xen Orchestra bulletin covers CVE-2026-12345', first)
        self.assertIn('[what happened 1] It hit 77 firms.', second)
        self.assertIn('- number: "77" in the sentence: It hit 77 firms.', second)
        self.assertNotIn('colleague what happened', second)
        self.assertNotIn('{source}', first + second)

    def test_the_schema_keeps_a_quotation_from_ending_a_text(self):
        p = W.ARTICLE['properties']
        self.assertRegex('They said “it is open.”', p['what_it_is']['pattern'])
        for bad in ('They said "it is open."', 'They said that this '):
            self.assertNotRegex(bad, p['what_it_is']['pattern'])


class Editor(unittest.TestCase):
    def test_a_sure_correction_goes_into_its_place(self):
        doc, _f, _s = write(answer(), {'problems': [problem('[what it is] Administrators use it to run virtual machines and take backups.', '[what it is] Administrators use it to run virtual machines.'),
                                                    problem('[step 3] The attacker could control every host the console manages.', 'The attacker could control managed hosts.')]})
        self.assertEqual(doc['what_it_is'], 'Xen Orchestra is a web console. Administrators use it to run virtual machines.')
        self.assertEqual(doc['steps'][2]['text'], 'The attacker could control managed hosts.')

    def test_unsure_is_a_mark_and_changes_nothing(self):
        doc, _f, _s = write(answer(), {'problems': [problem('The attacker needs no account.', 'The attacker needs an account.', 'unsure', 'not clear')]})
        self.assertEqual(doc['in_short'][1], 'The attacker needs no account.')
        self.assertEqual([m for m in doc['marks'] if m['code'] == 'UNSURE'], [{'code': 'UNSURE', 'place': '', 'text': 'The attacker needs no account.', 'why': 'not clear'}])

    def test_a_sentence_the_article_does_not_have_is_passed_over(self):
        doc, _f, _s = write(answer(), {'problems': [problem('Nobody wrote this.', 'Nor this.')]})
        self.assertEqual({k: doc[k] for k in W.LABELS}, {k: PAGES['group']['document'][k] for k in W.LABELS})

    def test_the_next_sentence_is_not_told_twice(self):
        doc, _f, _s = write(answer(what_it_is='It is a console. It runs machines.'), {'problems': [problem('It is a console.', 'It is a web console. It runs machines.')]})
        self.assertEqual(doc['what_it_is'], 'It is a web console. It runs machines.')

    def test_an_editor_without_an_answer_does_not_stop_the_article(self):
        for bad in (['invalid_json', 'invalid_json'], ['timeout', 'invalid_json']):
            doc, fake, _s = write(answer(), *bad)
            self.assertEqual((len(fake.asked), 'NO_EDITOR' in codes(doc)), (3, True))


class FiveThings(unittest.TestCase):
    def test_what_is_invented_goes_and_the_owner_sees_it(self):
        doc, _f, _s = write(answer(what_happened=['The console does not ask who is there. It hit 77 firms.', 'It began on 3 May 2026.', 'Release 6.9.3 fixes it.', 'The group Iron Gate did it.', 'CISA lists it.']), NONE)
        self.assertEqual(doc['what_happened'], ['The console does not ask who is there.', 'CISA lists it.'])
        self.assertEqual([(m['text'], m['why']) for m in doc['marks'] if m['code'] == 'REMOVED'], [('It hit 77 firms.', 'number: 77'), ('It began on 3 May 2026.', 'date: 3 May 2026'), ('Release 6.9.3 fixes it.', 'version: 6.9.3'), ('The group Iron Gate did it.', 'name: Iron')])

    def test_the_headline_stays_and_is_marked(self):
        doc, _f, _s = write(answer(headline='Iron Gate breaks into Xen Orchestra'), NONE)
        self.assertEqual((doc['headline'], [m['why'] for m in doc['marks'] if m['code'] == 'NAME']), ('Iron Gate breaks into Xen Orchestra', ['Gate']))

    def test_copied_text_is_only_marked(self):
        line = 'An authentication check can leave a management service open and an attacker could bypass authentication and gain access to the service.'
        doc, _f, _s = write(answer(what_happened=[line, 'CISA lists it.']), NONE)
        self.assertEqual(doc['what_happened'][0], line)
        self.assertEqual(codes(doc).count('COPIED'), 0)                                 # two sentences joined in own words
        line = 'The advisory says that the affected service normally checks who is making a request before allowing protected actions.'
        doc, _f, _s = write(answer(what_happened=[line, 'CISA lists it.']), NONE)
        self.assertEqual((doc['what_happened'][0], codes(doc).count('COPIED')), (line, 1))

    def test_a_lost_card_leaves_a_paragraph_and_the_red_box(self):
        cards = copy.deepcopy(PAGES['group']['document']['steps'])
        cards[0]['text'] = 'Iron Gate sends a request.'
        cards[0]['title'] = 'Send a request'
        doc, _f, _s = write(answer(steps=cards), NONE)
        self.assertEqual((doc['steps'], doc['attack'], doc['attacker_gets']), ([], 'The check of the console accepts the request.', 'The attacker could control every host the console manages.'))


class NeverLost(unittest.TestCase):
    def test_a_long_text_is_neither_cut_nor_thrown_away(self):
        long = 'The console ' + 'really ' * 40 + 'does not ask who is there.'
        doc, _f, _s = write(answer(headline='Console ' + 'long ' * 20, what_to_do=[long]), NONE)
        self.assertEqual((doc['what_to_do'], codes(doc).count('LONG')), ([long], 2))

    def test_no_attack_is_a_mark(self):
        doc, _f, _s = write(answer(steps=[], attack='', attacker_gets=''), NONE)
        self.assertIn('NO_ATTACK', codes(doc))

    def test_a_link_or_a_tag_becomes_plain_text(self):
        doc, _f, _s = write(answer(what_it_is='- See https://example.org/x and <b>this</b> [here](there). Below < 6.9.2 it is open.'), NONE)
        self.assertEqual(doc['what_it_is'], 'See example.org/x and ‹b>this‹/b> [here] (there). Below < 6.9.2 it is open.')

    def test_the_source_of_the_prompt_is_a_word_for_readers(self):
        self.assertEqual(write(answer(what_we_dont_know='The source does not state who did it.'), NONE)[0]['unknowns'], 'The sources do not state who did it.')
        self.assertEqual(write(answer('investigation', what_we_dont_know='The source does not state who did it.'), NONE, j=job(True))[0]['unknowns'], 'The report does not state who did it.')

    def test_json_wrong_once_is_asked_again(self):
        self.assertEqual(len(write('invalid_json', answer(), NONE)[1].asked), 3)

    def test_the_only_refusals(self):
        with self.assertRaises(PipelineFailed) as e:
            write('invalid_json', 'invalid_json')
        self.assertEqual((e.exception.code, e.exception.stage), ('INVALID_MODEL_JSON', 'draft'))
        with self.assertRaises(PipelineFailed) as e:
            write('unavailable')
        self.assertEqual(e.exception.code, 'MODEL_UNAVAILABLE')
        j = job()
        for s in j['input']['evidence_snapshot']['sources']:
            s['title'], s['publisher'], s['fragments'], s['published_at'] = '', '', [], None
        with self.assertRaises(PipelineFailed) as e:
            write(answer(), NONE, j=j)
        self.assertEqual((e.exception.code, e.exception.stage), ('WORKER_INPUT_UNREADABLE', 'claim'))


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
        self.assertEqual(code(lambda r: r['provenance']['calls'].pop()), 'INVALID_SCHEMA')
        self.assertIsNone(code(lambda r: r['document'].update(unknowns='It hit 77 firms.')))      # a mark, not a refusal

    def test_pictures_read_the_article(self):
        d = PAGES['group']['document']
        v = illustrate.illustration_view(d)
        self.assertEqual((v['headline_hook'], v['attack_steps'], v['what_happened']), (d['headline'], d['steps'], d['what_happened']))
        self.assertEqual(illustrate.illustration_view(PAGES['investigation']['document'])['attack_steps'][1]['text'], PAGES['investigation']['document']['attacker_gets'])
        self.assertEqual(title_of(d), d['headline'])


class Switch(unittest.TestCase):
    """config story_writer: the old writer unless "simple" is asked for."""

    def worker(self, *answers):
        class T:
            protocol, image_policy = '2.5', 'c2-illustrations/2'

            def secrets(self):
                return []
        fake = Fake(*answers)
        fake.version = lambda: '0.40.23'
        w = Worker(T(), Store(), S, h.SCANNER, h.CAPS, fake, h.CONTEXTS)
        w.server_to_local = lambda utc: time.time() + 3600
        return w

    def test_simple_goes_from_the_job_to_the_request(self):
        w, j = self.worker(answer(), NONE), job()
        w.story_writer = 'simple'
        hb = SimpleNamespace(phase='plan', cancel=threading.Event(), reason=None)
        kind, made = w.generate(j, w.identity_of(j), hb)
        self.assertEqual((kind, hb.phase), ('generated', 'verify'))
        route, body = w.local_checks(j, w.identity_of(j), *made)
        self.assertEqual((route, body['result']['document']['schema'], body['result']['local_checks']['policy']), ('complete', 'cyberdat-content-document/8', 'c2-page/1'))

    def test_a_model_that_never_answers_in_json_fails_the_job(self):
        w, j = self.worker('invalid_json', 'invalid_json'), job()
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


FROZEN = {'journalist_prompt.txt': '0d892b59478b1707', 'editor_prompt.txt': 'cca667e8945a13ed'}

if __name__ == '__main__':
    unittest.main()
