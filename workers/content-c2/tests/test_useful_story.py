"""Owner task of 24.12: useful and living drafts under c2-story-derivation/4.

The vendor's fix and every workaround reach the reader with their exact settings, a scene is told that fits only this flaw,
no sentence is repeated from another article, nothing is written to reach a length. The snapshot is synthetic (made by the
contract's native test: a record shaped like the one of Apache Roller, fixtures/story-rules3.synthetic.json)."""
import copy
import json
import pathlib
import re
import tempfile
import threading
import time
import unittest

import group_fixtures as G
from c2worker import story, story_check, story_input, storyrules, usefulstory
from c2worker.article import PipelineFailed
from c2worker.repeats import Repeats, digest
from c2worker.schemas import Schemas
from c2worker.story_contract import Contract

C = Contract(group=True)
S = Schemas(revision='2.5')
BASE = json.loads((pathlib.Path(__file__).parent / 'fixtures' / 'story-rules3.synthetic.json').read_text(encoding='utf-8'))
KEV = ('Adobe QuillStore contains a deserialization of untrusted data vulnerability that could allow an unauthenticated remote attacker to open the store of '
       'another user and change settings.')
SCENE = ('Imagine you keep the documents of a school in Adobe QuillStore, and every class has a store of its own. Teachers open it each morning, and they call you when '
         'something is slow. You never needed the endpoint, so you switched it off in the administration panel and forgot about it. That is not enough, because disabling the endpoint in the '
         'administration panel leaves the setting in the file as it was. An attacker needs no account to open the store of another user. For you that means a store you promised to keep apart is '
         'open to somebody you have never met.')
TEXTS = {'/hook': 'Adobe QuillStore flaw lets attackers open the store of another user without logging in',
         '/cover_line': 'Attackers can open the store of another user',
         '/what_it_is/0/text': {'one': 'Adobe QuillStore is a program in which teams keep their documents in a shared place', 'two': 'People add files, sort them into collections and find them again by their title',
                                'three': 'Every user has a store that only the owner should see', 'four': 'Administrators decide who gets an account and which collections exist'},
         '/how_attack_works/x': {'one': 'Programs often turn stored data back into live objects', 'two': 'That is handy as long as the data comes from a friend',
                                 'three': 'The trouble starts when a program rebuilds whatever a stranger sends', 'four': 'The rebuilt object can then start actions nobody asked for',
                                 'five': 'It is like signing a letter before reading it'},
         'K1': 'Adobe QuillStore has a flaw. A remote attacker without an account could change settings and open the store of another user.',
         'M1': 'Affected versions of QuillStore unpack a request first and check the account later.', 'G': 'The attacker can change settings in the store of another user.'}


def job(texts=None, change=None):
    """The synthetic 2.5 job; texts: {fragment id: new text}; ledger places that no longer hold their literal are dropped."""
    inp = copy.deepcopy(BASE)
    s = inp['evidence_snapshot']
    kev = next(x for x in s['sources'] if x['role'] == 'cisa_kev')
    old = next(f['text'] for f in kev['fragments'] if 'shortDescription' in f['locator'])
    for src in s['sources']:
        for f in src['fragments']:
            f['text'] = (texts or {}).get(f['id'], KEV if f['text'] == old else f['text'])
    for item in list(s['fact_ledger']):
        keep = []
        for loc in item['locations']:
            parts = loc['pointer'].split('/')
            text = s['sources'][int(parts[2])]['fragments'][int(parts[4])]['text'] if len(parts) > 4 else None
            if text is None or text[loc['start']:loc['end']] in item['aliases']:
                keep.append(loc)
        item['locations'] = keep
        if not keep:
            s['fact_ledger'].remove(item)
    if change:
        change(s)
    return G.rehash({'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'lease': copy.deepcopy(G.LEASE)}, C)


def plan(j=None, repeats=None):
    j = j or job()
    C.use(j['input']['evidence_snapshot'])
    return usefulstory.Plan(j, C, repeats)


class Fake:
    """Answers with fixed texts; scenes: what the scene call returns; fixes: a list of {field: text} for verify and repairs."""

    def __init__(self, texts=None, scenes=(SCENE, SCENE), fixes=(), objections=None):
        self.objections = objections or {}
        self.texts, self.scenes, self.fixes, self.asked = dict(TEXTS, **(texts or {})), scenes, list(fixes), []

    def version(self):
        return 'fake'

    def only(self, model):
        pass

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        p = schema['properties']
        self.asked.append((sorted(p), messages[-1]['content']))
        if 'headlines' in p:
            value = {'headlines': [], 'lines': [], 'cover': {'hook': 'QuillStore flaw', 'scene_lines': ['change settings']}}
        elif 'texts' in p:
            keys = {f: u for f, _k, u in self.plan.slots()}
            value = {'texts': {f: self.texts.get(f) or self.texts.get(keys.get(f)) or self.texts['/how_attack_works/x'] for f in p['texts']['properties']}}
        elif 'scenes' in p:
            value = {'scenes': []}
            for text in self.scenes:
                parts = story.split_sentences(text)
                value['scenes'].append({k: parts[i] if i < len(parts) else '' for i, k in enumerate(usefulstory.SENTENCES)})
        else:
            value = {}
            if 'verdicts' in p:                         # a verdict for every numbered sentence; objections: {part of a sentence: verdict}
                rows = re.findall(r'^(\d+)\. \[[^\]]+\] (.*)$', messages[-1]['content'].split('SENTENCES')[1].split('Read every numbered')[0], re.M)
                value['verdicts'] = [{'n': int(n), 'facts': [], 'why': 'x', 'verdict': next((v for k, v in self.objections.items() if k in s), 'ok')} for n, s in rows]
            if 'missing' in p:
                value['missing'] = getattr(self, 'missing', [])
            if 'fixes' in p:
                fields = list(p['fixes']['properties'])
                value['fixes'] = {f: t for f, t in (self.fixes.pop(0) if self.fixes else {}).items() if f in fields}
        return value, json.dumps(value), {'duration_ms': 5, 'input_tokens': 1, 'output_tokens': 1, 'done_reason': 'stop'}


class Journal:
    def __init__(self, repeats=None):
        self.repeats = repeats

    def journal(self, *a, **k):
        pass

    def told_sentences(self):
        return self.repeats


def run(j=None, fake=None, repeats=None):
    j, fake = j or job(), fake or Fake()
    fake.plan = plan(j, repeats)
    pipe = story.StoryPipeline(fake, Journal(repeats), C, 'cyberdat-c2-worker/test', 'fake', soft_unknown_names=True)
    try:
        doc, prov, diag = pipe.run(j, time.monotonic() + 600, lambda p: None, threading.Event())
    except PipelineFailed as e:
        return None, None, dict(e.detail.get('diagnostics') or {}, problems=[(p['field'], p['rule']) for p in pipe.problems or []])
    story_check.validate_result25(story_check.result25(j, doc, prov, diag.get('warnings_out') or ()), j, S, C)
    return doc, prov, diag


def bare(rows):
    return [re.sub(r' \[\d+\]$', '', x['text']) for x in rows]


def scene_code(text, j=None):
    p = plan(j)
    return story.scene_code(p, {'attributions': []}, '/what_this_means/0/text', text)


class WhatToDo(unittest.TestCase):
    def test_order_and_exact_settings(self):
        doc, prov, diag = run()
        self.assertIsNotNone(doc, diag)
        steps = bare(doc['what_to_do'])
        self.assertRegex(steps[0], r'6\.1\.6')
        self.assertIn('{{affected_table}}', steps[0])
        self.assertTrue(steps[1].startswith('Release 6.1.5 is vulnerable as well: Adobe lists it under CVE-2026-82384'), steps)
        work = next(i for i, x in enumerate(steps) if 'enabledForExtensions' in x)
        self.assertIn('set "enabledForExtensions" to "false" in WEB-INF/web.xml, and restart QuillStore.\nDisabling the endpoint in the administration UI is not enough.', steps[work])
        self.assertRegex(steps[-1], r'^(?:US federal agencies|CISA g)[^\n]{0,90}\.$')
        self.assertLess(work, len(steps) - 1)
        self.assertNotRegex(json.dumps(doc), r'BOD \d|#fs|section of this')
        self.assertEqual([c['stage'] for c in prov['calls']][:4], ['plan', 'draft', 'scenario', 'verify'])

    def test_a_workaround_that_is_left_out_is_refused(self):
        j = job()
        doc, prov, _ = run(j)
        i = next(i for i, x in enumerate(doc['what_to_do']) if 'enabledForExtensions' in x['text'])
        doc['what_to_do'][i]['text'] = doc['what_to_do'][i]['text'].replace('"false"', '"true"')
        with self.assertRaises(Exception):
            story_check.validate_result25(story_check.result25(j, doc, prov), j, S, C)

    def test_a_step_nobody_wrote_stops_the_job(self):
        def change(s):
            u = next(u for u in s['article_support']['step_support'] if u['kind'] == 'workaround')
            u['text'] = u['text'].replace('false', 'true')
        with self.assertRaises(story_input.StoryInputError) as e:
            job(change=change)
        self.assertEqual(e.exception.code, 'FACT_NOT_IN_EVIDENCE')


class Scene(unittest.TestCase):
    def test_the_example_shape_passes(self):
        self.assertEqual(scene_code(SCENE), 'PASS')
        self.assertTrue(80 <= len(C.words(SCENE)) <= 150)

    def test_a_scene_for_any_product_is_refused(self):
        general = ('Imagine you come to work and open the program that everybody in your team uses. Adobe QuillStore simply runs, and nobody thinks about it much. Something is wrong with it now, and you hear about it from a '
                   'friend at lunch. You do not know what it means for you, and you do not know whom to ask. It is a busy week, and there is always something more urgent on the list. In the evening you still think about it on '
                   'your way home and wonder whether anybody else has taken care of it already by now.')
        self.assertEqual(scene_code(general), 'SCENE_GENERIC')
        self.assertEqual(scene_code(SCENE.replace('Adobe QuillStore', 'the mail server')), 'SCENE_GENERIC')

    def test_a_find_is_no_scene_and_a_claim_needs_a_source(self):
        for old, new in (('Teachers open it each morning', 'This morning you found a strange account'), ('An attacker needs no account to open the store of another user.', 'An attacker encrypts every backup tape in the basement.')):
            self.assertEqual(scene_code(SCENE.replace(old, new)), 'SCENARIO_TEXT_UNSUPPORTED', new)
        self.assertEqual(scene_code(' '.join(story.split_sentences(SCENE)[:3])), 'SCENARIO_LENGTH')

    def test_the_second_scene_is_taken_when_the_first_fails(self):
        doc, _p, diag = run(fake=Fake(scenes=('Imagine something happens.', SCENE)))
        self.assertIsNotNone(doc, diag)
        self.assertEqual([doc['what_this_means'][0]['kind'], doc['what_this_means'][0]['text']], ['scene', SCENE])
        self.assertTrue(all(x['kind'] == 'fact' for x in doc['what_this_means'][1:]))

    def test_without_a_scene_there_is_no_story(self):
        doc, _p, diag = run(fake=Fake(scenes=('Imagine something happens.', 'Imagine nothing happens.')))
        self.assertIsNone(doc)
        self.assertEqual({f for f, _c in diag['problems']}, {'/what_this_means/0/text'})

    def test_one_wrong_sentence_goes(self):
        bad = SCENE.replace('For you that means', 'An attacker encrypts every backup tape in the basement. For you that means').replace(' Teachers open it each morning, and they call you when something is slow.', ' ')
        doc, _p, diag = run(fake=Fake(scenes=(bad, bad)))
        if doc:
            self.assertNotIn('basement', doc['what_this_means'][0]['text'])
        else:
            self.assertIn('/what_this_means/0/text', {f for f, _c in diag['problems']})


class Length(unittest.TestCase):
    def test_a_story_without_enough_facts_is_marked_not_filled(self):
        doc, _p, diag = run()
        self.assertLess(diag['words'], 450)
        self.assertEqual(doc['flags'], ['SHORT_ON_FACTS'])
        self.assertEqual(sum(x['kind'] == 'explainer' for s in ('what_it_is', 'how_attack_works') for x in doc[s]), 3)

    def test_the_mark_is_part_of_the_contract(self):
        j = job()
        doc, prov, _ = run(j)
        doc.pop('flags')
        with self.assertRaises(Exception) as e:
            story_check.validate_result25(story_check.result25(j, doc, prov), j, S, C)
        self.assertIn('STORY_LENGTH', repr(e.exception))

    def test_the_worker_holds_no_ready_sentences(self):
        source = ''.join((pathlib.Path(usefulstory.__file__).parent / n).read_text(encoding='utf-8') for n in ('storyrules.py', 'usefulstory.py'))
        self.assertNotRegex(source, r'SCENES|Nothing looks unusual|cwelib')


class Headline(unittest.TestCase):
    def test_no_class_name_in_the_headline(self):
        doc, _p, diag = run(fake=Fake({'/hook': 'Adobe QuillStore contains a deserialization of untrusted data vulnerability', '/cover_line': 'Deserialization of untrusted data in QuillStore'}))
        self.assertIsNotNone(doc, diag)
        for text in (doc['hook'], doc['cover_line']):
            self.assertNotRegex(text, r'(?i)deseriali|untrusted|vulnerability')
        self.assertRegex(doc['hook'], r'^Adobe QuillStore .*attackers? .*without logging in')

    def test_plain_words_come_first(self):
        source, name = KEV, 'Adobe QuillStore'
        good, bad = 'Adobe QuillStore flaw lets attackers open a store without logging in', 'Adobe QuillStore lets unauthenticated remote attackers execute arbitrary code'
        self.assertLess(usefulstory.plainness(good, source, name), usefulstory.plainness(bad, source, name))

    def test_a_script_is_no_code_of_their_own(self):
        p = plan(job({f['id']: KEV.replace('open the store of another user and change settings', 'inject JavaScript that runs in the browser of a user')
                      for x in BASE['evidence_snapshot']['sources'] if x['role'] == 'cisa_kev' for f in x['fragments'] if 'shortDescription' in f['locator']}))
        doc = {'hook': 'Adobe QuillStore lets attackers run their own code', 'attributions': [], **{s: [] for s in C.sections}}
        self.assertIn(('/hook', 'EXAGGERATED'), [(f, c) for f, c, _s in usefulstory.own_findings(p, doc, None)])

    def test_a_condition_is_never_dropped(self):
        said = 'Adobe QuillStore contains a command injection vulnerability that could allow an authenticated attacker with administrative privileges to execute commands.'
        p = plan(job({f['id']: said for x in BASE['evidence_snapshot']['sources'] if x['role'] == 'cisa_kev' for f in x['fragments'] if 'shortDescription' in f['locator']}))
        for x in usefulstory.headlines(p, 100, [p.name]):
            self.assertIn('authenticated', x)
        self.assertEqual([c for c, _s in storyrules.sense(p, '/hook', 'fact', 'Remote attackers could execute commands in QuillStore.')], ['CONDITION_DROPPED'])


class Repeated(unittest.TestCase):
    def store(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return Repeats(pathlib.Path(d.name) / 'told.jsonl')

    def test_memory(self):
        r = self.store()
        line = 'Programs often turn stored data back into live objects.'
        r.add([line, 'Short one here.', 'CISA added {{cve}} to its known exploited vulnerabilities catalog on {{kev_date}}.', 'US federal agencies have until 9 December 2026 to fix CVE-2026-1.'], ['CVE-2026-1'])
        again = Repeats(r.path)
        self.assertTrue(again.told('programs often turn stored data back into live objects', ['CVE-2026-2']))
        self.assertFalse(again.told(line, ['CVE-2026-1']))                  # a new version of the same article
        self.assertEqual(len(again.rows), 1)
        self.assertIsNone(digest('Short one here.'))
        r.path.write_text(r.path.read_text(encoding='utf-8') + '{torn', encoding='utf-8')
        self.assertEqual(len(Repeats(r.path).rows), 1)

    def test_a_sentence_of_another_article_goes(self):
        r = self.store()
        line = TEXTS['/how_attack_works/x']['five'] + '.'
        r.add([line], ['CVE-2026-99999'])
        doc, _p, diag = run(repeats=r)
        self.assertIsNotNone(doc, diag)
        self.assertNotIn(line, json.dumps(doc))
        self.assertIn('SENTENCE_REPEATED', json.dumps(diag['after_draft']))

    def test_the_same_scene_about_another_product_is_a_repetition(self):
        r, p = self.store(), plan()
        r.add([usefulstory.anonymous(p, x).replace('X', 'X') for x in story.split_sentences(SCENE)], ['CVE-2026-99999'])
        doc = {'hook': 'x', 'attributions': [], **{s: [] for s in C.sections}, 'what_this_means': [{'kind': 'scene', 'text': SCENE}]}
        self.assertIn('SENTENCE_REPEATED', [c for _f, c, _s in usefulstory.own_findings(p, doc, r)])

    def test_the_story_hands_over_its_sentences(self):
        _doc, _p, diag = run()
        self.assertIn(story.split_sentences(SCENE)[1], diag['told'])
        self.assertTrue(any(x.startswith('Imagine you keep the documents of a school in X') for x in diag['told']))

    def test_nothing_is_told_twice_in_one_story(self):
        doc, _p, diag = run(fake=Fake({'G': TEXTS['K1']}))
        self.assertIsNotNone(doc, diag)
        self.assertFalse(any('could change settings and open the store' in x['text'] for x in doc['what_this_means'][1:]))


class WhoSaysWhat(unittest.TestCase):
    def codes(self, text, field='/what_happened/0/text', kind='fact', j=None):
        p = plan(j)
        return [c for c, _s in storyrules.sense(p, field, kind, text)]

    def test_only_cisa_confirmed_it(self):
        self.assertIn('STATEMENT_SOURCE', self.codes('Adobe confirmed that attackers exploit the flaw.'))
        self.assertEqual(self.codes('CISA added the flaw to its catalog.'), [])

    def test_versions_and_fixes(self):
        self.assertIn('FIX_DENIED', self.codes('There is no patch for this flaw.'))
        self.assertIn('CVE_AS_VERSION', self.codes('The flaw is fixed in Adobe QuillStore {{cve}}.'))
        with self.assertRaises(story_input.StoryInputError):
            job(change=lambda s: s['article_support']['affected_rows'][0].update(vulnerable='6.1.6 and earlier'))

    def test_broken_and_leaked_sentences(self):
        for text, code in (('An attacker could.', 'TEXT_BROKEN'), ('(Wait, I should only return the requested fields.)', 'TEXT_META')):
            self.assertIn(code, self.codes(text), text)
        self.assertIn('TEXT_BROKEN', self.codes('Adobe QuillStore unauthenticated attacker could change settings', '/hook'))
        self.assertEqual(self.codes('Adobe QuillStore lets attackers change settings', '/hook'), [])
        self.assertEqual(storyrules.without_method('Attackers are already exploiting this gap by passing on crafted requests.'), 'Attackers are already exploiting this gap.')

    def test_effects_need_a_source(self):
        self.assertIn('EFFECT_NOT_IN_SOURCE', self.codes('An attacker could run arbitrary code.'))
        self.assertIn('EFFECT_NOT_IN_SOURCE', self.codes('An attacker could run arbitrary code.', '/what_this_means/0/text', 'scenario'))
        self.assertEqual(self.codes('You took over the system from a colleague.', '/what_this_means/0/text', 'scenario'), [])

    def test_the_cover_line_is_never_cut(self):
        self.assertEqual(story.cover_line('QuillStore servers can be taken over by remote attackers today'), '')


class PossibleStaysPossible(unittest.TestCase):
    """The source says "could": no headline, picture line or sentence makes it certain."""

    def test_the_verb_is_put_right(self):
        for a, b in (('Adobe QuillStore flaw lets attackers run code', 'Adobe QuillStore flaw could let attackers run code'), ('Attackers can read files', 'Attackers could read files'),
                     ('The attacker sends a crafted request and waits', 'The attacker could send a crafted request and waits'), ('An attacker needs no account', 'An attacker needs no account')):
            self.assertEqual(usefulstory.possible(a), b)

    def test_headline_line_and_text(self):
        doc, _p, diag = run()
        self.assertIsNotNone(doc, diag)
        for text in (doc['hook'], doc['cover_line'], doc['what_happened'][0]['text']):
            self.assertRegex(text, r'\b(?:could|may|might)\b')

    def test_a_fact_stays_a_fact(self):
        sure = KEV.replace('that could allow', 'that allows').replace('and change settings', 'and change settings')
        doc, _p, diag = run(job({f['id']: sure for x in BASE['evidence_snapshot']['sources'] if x['role'] == 'cisa_kev' for f in x['fragments'] if 'shortDescription' in f['locator']}))
        self.assertIsNotNone(doc, diag)
        self.assertNotIn('could', doc['hook'])


class ReaderDoesNotProgram(unittest.TestCase):
    def test_sentences_with_code_stay_out_of_the_mechanism(self):
        p = plan()
        self.assertEqual(p.readable(['The copy writes past skb->end into the next area of memory.', 'We break out of the loop after each record.', 'The server reads the request before it checks the account.']),
                         ['The server reads the request before it checks the account.'])

    def test_names_of_functions_are_refused(self):
        g = C.gref
        s = BASE['evidence_snapshot']
        self.assertEqual(g.code_name('The kernel calls check_access before it reads.', s), 'check_access')
        self.assertEqual(g.code_name('The kernel calls checkAccess() before it reads.', s), 'checkAccess()')
        self.assertIsNone(g.code_name('The server checks the access before it reads.', s))

    def test_advice_belongs_to_what_to_do(self):
        p = plan()
        sents = p._sentences({'text': 'Users need to update any libraries to the latest version of the product. An attacker could open the store of another user without an account.'})
        self.assertEqual(sents, ['An attacker could open the store of another user without an account.'])


class Courses(unittest.TestCase):
    """Not only the same sentence, also the same course of a scene is a repetition."""
    HABIT = ('Imagine you run a shop on the server. You trust the login page to keep strangers away. But the check is missing. An attacker needs no account. This means he could read the orders.')
    OTHER = ('Imagine a request on its way to the server. It arrives at a page nobody opens any more. The check is missing there. An attacker could send it from anywhere. You would only see a slow morning.')

    def test_same_course_other_words(self):
        again = 'Imagine you look after a mail server. You believe that the filter stops everything. However the filter reads the header first. An attacker sends one letter. This could give him the mailbox.'
        self.assertTrue(usefulstory.same_move(usefulstory.move(self.HABIT), usefulstory.move(again)))
        self.assertFalse(usefulstory.same_move(usefulstory.move(self.HABIT), usefulstory.move(self.OTHER)))

    def test_memory_of_courses(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        r = Repeats(pathlib.Path(d.name) / 'told.jsonl')
        for i in range(8):
            r.add(['move:habit%d:you-belief-turn' % i], ['CVE-2026-%d' % (10000 + i)])
        again = Repeats(r.path)
        self.assertEqual([m for m, _s in again.moves(['CVE-2026-1'])], ['habit%d' % i for i in range(1, 8)])
        self.assertEqual(len(again.moves(['CVE-2026-10007'])), 7)
        p = plan(repeats=again)
        self.assertEqual(len(set(usefulstory.moves(p))), 2)

    def test_the_used_course_is_chosen_last(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        r = Repeats(pathlib.Path(d.name) / 'told.jsonl')
        first = usefulstory.moves(plan(repeats=r))[0]
        r.add(['move:%s:you-thing' % first], ['CVE-2026-77777'])
        self.assertNotIn(first, usefulstory.moves(plan(repeats=r)))

    def test_an_article_hands_over_its_course(self):
        _doc, _p, diag = run()
        self.assertEqual(len([x for x in diag['told'] if x.startswith('move:')]), 1)

    def test_a_scene_without_its_opening_word(self):
        scene = SCENE.replace('Imagine you keep', 'You keep')
        doc, _p, diag = run(fake=Fake(scenes=(scene, scene)))
        self.assertIsNotNone(doc, diag)
        self.assertTrue(doc['what_this_means'][0]['text'].startswith('Imagine you keep'))

    def test_a_wrong_sentence_is_replaced_by_one_of_the_other_scene(self):
        bad = SCENE.replace('An attacker needs no account to open the store of another user.', 'An attacker encrypts every backup tape in the basement of the school.')
        doc, _p, diag = run(fake=Fake(scenes=(bad, bad.replace('Teachers open it each morning', 'Teachers use it all week'))))
        self.assertIsNotNone(doc, diag)
        self.assertNotIn('backup tape', doc['what_this_means'][0]['text'])


class SecondLook(unittest.TestCase):
    """The model reads its own texts against the facts; what it calls invented or wrong does not stay in an explanation or the scene."""

    def own(self, text, field='/what_this_means/0/text', strict=True, doubts=None):
        p = plan()
        p.strict, p.doubts = strict, {usefulstory.plainly(k): v for k, v in (doubts or {}).items()}
        doc = {'what_it_is': [], 'what_happened': [], 'how_attack_works': [], 'what_this_means': [{'kind': 'scene', 'text': text}], 'what_to_do': [], 'unknowns': [], 'hook': 'x', 'cover_line': 'x'}
        return {c: s for f, c, s in usefulstory.own_findings(p, doc, None) if f == field}

    def test_a_doubted_sentence(self):
        wrong = 'An attacker could then lock every teacher out of the building.'
        text = SCENE + ' ' + wrong
        self.assertEqual(self.own(text, doubts={wrong: 'invented'}, strict=False)['DOUBTED'], [wrong])
        self.assertNotIn('DOUBTED', self.own(text, doubts={story.split_sentences(SCENE)[1]: 'invented'}))      # the people of a scene are made up on purpose
        self.assertNotIn('DOUBTED', self.own(text, doubts={wrong: 'empty'}, strict=False))

    def test_nobody_knows_whether_somebody_would_notice(self):
        for s in ('The screen looks normal while he works.', 'You see no warning.', 'It happens without anyone noticing it.', 'Nothing on the screen tells you.'):
            self.assertEqual(self.own(SCENE + ' ' + s)['SCENE_GUESS'], [s])

    def test_a_person_nobody_spoke_of(self):
        self.assertEqual(self.own(SCENE + ' This librarian sorts the files.')['POINTS_TO_NOBODY'], ['This librarian sorts the files.'])
        self.assertNotIn('POINTS_TO_NOBODY', self.own(SCENE + ' This mistake opens the store.'))

    def test_an_attack_begins_with_an_attacker(self):
        out, _wrong = usefulstory.pointing(['Imagine a school with a store.', 'A pupil sends a file.', 'This action could allow the attacker to read files.'])
        self.assertEqual(out[-1], 'An attacker could read files.')

    def test_the_same_words_again(self):
        self.assertTrue(usefulstory.same_run('The flaw lets an attacker elevate privileges locally.', 'This action could elevate privileges locally on the computer.'))
        self.assertFalse(usefulstory.same_run('The flaw lets an attacker read files.', 'He could then read the files of others.'))

    def test_a_verdict_for_every_sentence_and_the_last_word_is_a_look(self):
        fake = Fake()
        doc, _prov, diag = run(fake=fake)
        self.assertIsNotNone(doc, diag)
        looks = [(k, x) for k, x in fake.asked if 'verdicts' in k]
        self.assertEqual([('fixes' in k) for k, _x in looks], [True, False])
        self.assertTrue(all('THE FACTS' in x for _k, x in looks))
        self.assertIn('verdicts', fake.asked[-1][0])

    def test_what_the_last_look_calls_wrong_goes(self):
        bad = 'The rebuilt object can then start actions nobody asked for'
        doc, _prov, diag = run(fake=Fake(objections={bad: 'wrong'}))
        self.assertIsNotNone(doc, diag)
        self.assertNotIn(bad, json.dumps(doc))
        self.assertIn('trouble starts', json.dumps(doc))

    def test_objections_to_every_headline_do_not_lose_the_story(self):
        doc, _prov, diag = run(fake=Fake(objections={'QuillStore flaw': 'condition', 'Attackers can': 'condition'}))
        self.assertIsNotNone(doc, diag)

    def test_notes_about_the_flaw_come_first(self):
        fake = Fake()
        run(fake=fake)
        self.assertIn('ALL FACTS ABOUT THE FLAW', fake.asked[0][1])
        self.assertIn('Your notes about the flaw', fake.asked[1][1])

    def test_nobody_switched_anything_on(self):
        text = 'The office manager once switched on the endpoint for the pupils.'
        self.assertIsNotNone(usefulstory.SWITCHED.search(text))
        self.assertIsNone(usefulstory.SWITCHED.search('Teachers open the store each morning.'))
        self.assertNotIn('SCENE_PRECONDITION', self.own(SCENE + ' ' + text))      # here the vendor names a setting, and a scene may live on it

    def test_an_explanation_claims_only_what_a_fact_says(self):
        p = plan()
        p.doubts = {}
        field = next(f for f, k, _u in p.slots() if k == 'explainer' and f.startswith('/how_attack_works/') and f != p.words_field)
        i = int(field.split('/')[2])
        doc = {'what_it_is': [], 'what_happened': [], 'how_attack_works': [{'kind': 'explainer', 'text': 'x.'}] * i + [{'kind': 'explainer', 'text': 'An attacker guesses the number of the bank safe. An attacker could open the store of another user.'}],
               'what_this_means': [], 'what_to_do': [], 'unknowns': [], 'hook': 'x', 'cover_line': 'x'}
        found = {c: s for f, c, s in usefulstory.own_findings(p, doc, None) if f == field}
        self.assertEqual(found['CLAIM_UNSUPPORTED'], ['An attacker guesses the number of the bank safe.'])

    def test_what_the_text_leaves_out_is_asked_for_once(self):
        fake = Fake()
        fake.missing = ['A remote attacker needs the name of the store.']
        doc, _prov, diag = run(fake=fake)
        self.assertIsNotNone(doc, diag)
        self.assertTrue(any('needs the name of the store' in x for k, x in fake.asked if k == ['fixes']))

    def test_two_articles_never_share_a_headline(self):
        with tempfile.TemporaryDirectory() as d:
            store = Repeats(pathlib.Path(d) / 'told.jsonl')
            store.add([TEXTS['/hook']], ['CVE-2020-1111'])
            doc, _prov, diag = run(repeats=store)
        self.assertIsNotNone(doc, diag)
        self.assertNotEqual(bare([{'text': doc['hook']}])[0], TEXTS['/hook'])

    def test_a_workplace_by_the_cve(self):
        self.assertEqual(len(usefulstory.place(plan())), 2)
        self.assertGreaterEqual(len(set(usefulstory.PLACES)), 40)

    def test_catalogue_names_and_the_comparisons_of_every_article(self):
        self.assertIn('JARGON', self.own(SCENE + ' The software has a limitation of a pathname.'))
        self.assertIn('SIMILE_STOCK', self.own(SCENE + ' It is like a guard who lets somebody in.'))


class LongStory(unittest.TestCase):
    def test_the_explanations_give_way_never_a_step(self):
        def change(s):
            u = next(x for x in s['article_support']['step_support'] if x['kind'] == 'workaround')
            src = next(x for x in s['sources'] if x['id'] == u['source_id'])
            f = next(x for x in src['fragments'] if x['id'] == u['fragment_ids'][0])
            for i in range(8):
                more = 'Administrators should write down setting %s of the store before the change, compare it with the list of the school, and keep the copy in a safe place that is not on the same server.' % 'abcdefgh'[i]
                f['text'] += '\n' + (more + ' ' + more.replace('Administrators', 'Teachers').replace('server', 'desk')) * 1
                s['article_support']['step_support'].append(dict(u, id='ST%d' % (60 + i), text=more + ' ' + more.replace('Administrators', 'Teachers').replace('server', 'desk')))
        doc, _prov, diag = run(job(change=change))
        self.assertIsNotNone(doc, diag)
        self.assertLessEqual(diag['words'], 900)
        self.assertGreater(diag['shortened'], 0)
        self.assertEqual(sum('write down setting' in x['text'] for x in doc['what_to_do']), 8)


class OldRules(unittest.TestCase):
    def test_jobs_without_the_marker_keep_them(self):
        self.assertIsNone(C.use(G.group_job(1, C)['input']['evidence_snapshot']).rules)
        C.use(BASE['evidence_snapshot'])
        self.assertEqual(C.rules['document']['word_count'], [450, 900])


if __name__ == '__main__':
    unittest.main()
