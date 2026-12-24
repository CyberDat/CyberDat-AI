"""Owner task of 24.12: useful and living drafts under c2-story-derivation/3.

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

    def __init__(self, texts=None, scenes=(SCENE, SCENE), fixes=()):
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
            fields = list(p['fixes']['properties'])
            value = {'fixes': {f: t for f, t in (self.fixes.pop(0) if self.fixes else {}).items() if f in fields}}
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
        self.assertEqual(sum(x['kind'] == 'explainer' for s in ('what_it_is', 'how_attack_works') for x in doc[s]), 2)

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


class OldRules(unittest.TestCase):
    def test_jobs_without_the_marker_keep_them(self):
        self.assertIsNone(C.use(G.group_job(1, C)['input']['evidence_snapshot']).rules)
        C.use(BASE['evidence_snapshot'])
        self.assertEqual(C.rules['document']['word_count'], [450, 900])


if __name__ == '__main__':
    unittest.main()
