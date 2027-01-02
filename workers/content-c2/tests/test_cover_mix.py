"""Old shots and scenes of story-scenes.json in one batch (owner, 02.01.2027): the set, the choice, the circle, the history, the look."""
import functools
import io
import re
import unittest
from collections import Counter
from unittest import mock

from helpers import DOC, make_store
from PIL import Image
from test_illustrations import FakeComfy, dark_left, green_scene
from test_realistic import busy_left
from test_scenes3 import GOOD as SHOTS_OF_GEMMA

from c2worker import illustrate, images, realistic, stories

TOPIC = {'kind': 'cve', 'primary_cve': 'CVE-2026-0001', 'product': 'Xen Orchestra'}
SCENES = stories.CATALOGUE['scenes']
BY_ID = {s['id']: s for s in SCENES}
SYSTEMS, ATTACKS = list(stories.CATALOGUE['systems']), list(stories.CATALOGUE['attacks'])
SEES = {'people': 0, 'face_visible': False, 'weapon_like': False, 'readable': ''}


class Gemma:
    """Answers by the schema of the question: the kind of product, the scenes (by default the last ones offered), the looks in their order."""

    def __init__(self, looks=(), fail=(), system='virtualization', attack='takeover', pick=None):
        self.looks, self.fail, self.what, self.pick = list(looks), fail, {'system': system, 'attack': attack}, pick
        self.calls, self.log = [], []

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        need = schema['required']
        self.calls.append((schema, messages))
        if need == ['system', 'attack']:
            what, got = 'what', self.what
        elif need == ['attack', 'person']:
            what, got = 'which', self.pick or {k: schema['properties'][k]['enum'][-1] for k in need}
        elif 'face_visible' in need:
            what, person = 'look', sum('face_visible' in s['required'] for s, _m in self.calls) % 2 == 0
            got = dict(SEES, people=int(person)) | (self.looks.pop(0) if self.looks else {})
        else:
            what = 'shots'
            shots = schema['properties']['scenes']['items']['properties']['shot']['enum']
            got = {'system_type': 'virtualization', 'scenes': [s for s in SHOTS_OF_GEMMA if s['shot'] in shots]}
        self.log.append(what)
        if what in self.fail:
            raise TimeoutError()
        return got, '{}', {}

    def unload(self, model):
        self.log.append('unload')

    def warm(self, model, timeout_s=600):
        self.log.append('warm')
        return 1


@functools.lru_cache(None)
def frame(busy):
    """One frame is enough for every picture of these tests: small, with the dark left side or without it."""
    buf = io.BytesIO()
    (busy_left() if busy else dark_left(green_scene(quads=()))).resize((1216, 640)).save(buf, format='PNG')
    return buf.getvalue()


EXPORT = images.export_pair


@functools.lru_cache(None)
def pair(policy):
    return EXPORT(Image.open(io.BytesIO(frame(False))), 'image/webp', policy)


class Comfy(FakeComfy):
    def __init__(self, busy=()):
        super().__init__([])
        self.upsampler, self.with_upsampler, self.seeds, self.busy = True, [], [], set(busy)

    def generate(self, prompt, seed, upsampler_seed):
        self.with_upsampler.append(self.upsampler)
        self.seeds.append(seed)
        return frame(len(self.seeds) in self.busy), ''


class Up:
    t = type('T', (), {'image_policy': 'c2-illustrations/2'})()


def draw(job=1, gemma=None, comfy=None, store=None, attacked=True, sha='ab' * 32, version=1):
    """(what each picture is: a shot, 'attack' or 'person'; the variants; the timings; the store)"""
    store = store or make_store()
    ill = illustrate.Illustrator(gemma or Gemma(), 'm', comfy or Comfy(), Up(), store)
    with mock.patch.object(illustrate.images, 'export_pair', lambda im, prefer, policy: pair(policy)):
        variants, timings = ill.make(job, version, DOC, sha, topic=TOPIC, attacked=attacked)
    local = [v['local'] for v in variants]
    return [x['scene_type'] if x['scene_type'] in stories.KINDS else x['setting'].split('/')[-1] for x in local], variants, timings, store


def scenes_of(variants):
    return {v['local']['scene_type']: v['local'] for v in variants if v['local']['scene_type'] in stories.KINDS}


class Catalogue(unittest.TestCase):
    """The rules of the owner for the set itself. The night only chooses, so they are checked here once and for all."""

    def text(self, s):
        return ' '.join([s['prompt'], s['light'], s['label']])

    def test_the_numbers(self):
        self.assertEqual(Counter(s['kind'] for s in SCENES), {'attack': 18, 'person': 14})
        self.assertEqual([s['number'] for s in SCENES], list(range(1, 33)))
        self.assertEqual(len(BY_ID), 32)
        family = Counter(s['family'] for s in SCENES)
        self.assertLessEqual(family['printer'], 4)
        self.assertLessEqual(family['screen'], 4)

    def test_every_kind_of_product_has_five_attacks_and_four_persons_left(self):
        self.assertEqual(sorted(SYSTEMS), sorted(set(realistic.system_types()) - {'ai'}))
        for system in SYSTEMS:
            n = Counter(s['kind'] for s in SCENES if system in s['systems'] and s['number'] not in stories.CATALOGUE['off'])
            self.assertGreaterEqual(n['attack'], 5, system)
            self.assertGreaterEqual(n['person'], 4, system)
        for a in ATTACKS:
            self.assertTrue([s for s in SCENES if a in s['attacks']], a)
        for s in SCENES:
            self.assertTrue(s['systems'] and set(s['systems']) <= set(SYSTEMS), s['id'])
            self.assertTrue(s['attacks'] and set(s['attacks']) <= set(ATTACKS), s['id'])

    def test_no_symbols_no_halls_no_writing_no_weapon(self):
        never = re.compile(r'\b(shields?|gears?|cogs?|parcels?|bugs?|beetles?|skulls?|doors?|windows?|helmets?|padlocks?|locks?|keys|vaults?|safes?|envelopes?|'
                           r'ladders?|gates?|fences?|turnstiles?|bridges?|puzzles?|chains?|masks?|server rooms?|data cent\w+|racks?|network cabinets?|logos?|violet|'
                           r'purple|torch|flashlight|gun|knife|hammer|drill|mug|hood|hoodie|uniform|guard|belt|gloves?)\b', re.I)
        for s in SCENES:
            self.assertIsNone(never.search(self.text(s)), s['id'])
            self.assertIsNone(re.search(r'\d|["\u201c\u201d]', self.text(s)), s['id'])
            self.assertIsNone(realistic.FORBIDDEN.search(self.text(s)), s['id'])
            self.assertIn(s['alt'], illustrate.ALTS)

    def test_the_colour_of_the_event_is_a_gap(self):
        for s in SCENES:
            self.assertIn('{glow}', s['prompt'], s['id'])
            self.assertIn('{glow}', s['light'], s['id'])
            self.assertIsNone(re.search(r'\b(red|scarlet|crimson|amber|orange)\b', self.text(s), re.I), s['id'])
            red, amber = (stories.drawing(s, a)['prompt'] for a in (True, False))
            self.assertIn('red-orange', red)
            self.assertNotIn('{', red + amber)
            self.assertNotIn('red-orange', amber)
            self.assertNotIn('scarlet', amber)

    def test_one_person_from_behind_with_empty_hands(self):
        for s in SCENES:
            if s['kind'] == 'person':
                self.assertRegex(s['prompt'], 'seen (straight )?from behind', s['id'])
                self.assertRegex(s['prompt'], r'(^(A|An)|one small figure, an) ', s['id'])
                self.assertIn('nothing in the hands and nothing on the belt', stories.drawing(s, True)['prompt'])
            else:
                self.assertIsNone(re.search(r'\b(person|man|woman|worker|hands?)\b', s['prompt'], re.I), s['id'])
                self.assertIn(realistic.NO_PEOPLE, stories.drawing(s, True)['prompt'])

    def test_the_style_is_the_style_of_every_cover(self):
        for s in SCENES:
            p = stories.drawing(s, True)['prompt']
            self.assertIn(realistic.STYLE_TECH, p)
            self.assertIn(realistic.COMPOSITION_TECH, p)

    def test_what_the_owner_crossed_out_is_never_offered(self):
        self.assertEqual(stories.CATALOGUE['off'], [7, 27, 29])
        with mock.patch.object(stories, 'OFFER', 99):
            there = {s['number'] for system in SYSTEMS for kind in stories.KINDS for s in stories.offered([], 1, kind, system)}
        self.assertEqual(there, set(range(1, 33)) - {7, 27, 29})

    def test_a_number_in_the_line_off_switches_a_scene_off(self):
        s = next(s for s in SCENES if s['kind'] == 'attack')
        names = lambda: [x['id'] for x in stories.offered([], 1, 'attack', s['systems'][0], s['attacks'][0])]
        with mock.patch.object(stories, 'OFFER', 99):
            self.assertIn(s['id'], names())
            with mock.patch.dict(stories.CATALOGUE, off=[s['number']]):
                self.assertNotIn(s['id'], names())


class Choice(unittest.TestCase):
    def test_at_most_five_that_fit_the_product(self):
        for system in SYSTEMS:
            for kind in stories.KINDS:
                there = stories.offered([], 1, kind, system, 'leak')
                self.assertTrue(3 <= len(there) <= 5, (system, kind))
                self.assertTrue(all(s['kind'] == kind and system in s['systems'] for s in there))
                fits = ['leak' in s['attacks'] for s in there]
                self.assertEqual(fits, sorted(fits, reverse=True))

    def test_not_again_within_twelve_articles(self):
        all_ = [s['id'] for s in SCENES if s['kind'] == 'attack' and 'cloud' in s['systems']]
        h = [{'job_id': 0, 'settings': [all_[0]]}] + [{'job_id': i, 'settings': []} for i in range(1, 12)]
        with mock.patch.object(stories, 'OFFER', 99):
            self.assertNotIn(all_[0], [s['id'] for s in stories.offered(h, 50, 'attack', 'cloud')])
            self.assertIn(all_[0], [s['id'] for s in stories.offered(h + [{'job_id': 12, 'settings': []}], 50, 'attack', 'cloud')])
            self.assertIn(all_[0], [s['id'] for s in stories.offered(h, 0, 'attack', 'cloud')])           # the article itself does not count

    def test_all_used_the_one_that_was_away_longest(self):
        ids = [s['id'] for s in SCENES if s['kind'] == 'person' and 'iot' in s['systems'] and not s.get('triangle')]
        h = [{'job_id': i, 'settings': [x]} for i, x in enumerate(reversed(ids))]
        self.assertEqual([s['id'] for s in stories.offered(h[-12:], 99, 'person', 'iot')][0], h[-12:][0]['settings'][0])

    def test_a_triangle_on_one_of_ten_articles(self):
        s = next(s for s in SCENES if s.get('triangle'))
        h = [{'job_id': i, 'settings': [], 'triangle': i == 0} for i in range(10)]
        with mock.patch.object(stories, 'OFFER', 99):
            there = lambda h: [x['id'] for x in stories.offered(h, 50, s['kind'], s['systems'][0])]
            self.assertNotIn(s['id'], there(h[:9]))
            self.assertIn(s['id'], there(h))
        with mock.patch.object(stories, 'OFFER', 99):
            _g, _v, _t, store = draw(gemma=Gemma(system=s['systems'][0], pick={'attack': 'x', 'person': 'x', s['kind']: s['id']}))
        self.assertTrue(store.scene_history()[-1]['triangle'])

    def test_gemma_chooses_and_the_description_stays(self):
        g = Gemma(system='email', attack='leak')
        _got, variants, timings, _s = draw(gemma=g)
        story, by = timings['story'], scenes_of(variants)
        self.assertEqual((story['system'], story['attack']), ('email', 'leak'))
        for k in stories.KINDS:
            self.assertEqual(by[k]['setting'], story['offered'][k][-1])
            self.assertEqual(by[k]['subject'], BY_ID[by[k]['setting']]['prompt'].replace('{glow}', stories.CATALOGUE['glow']['true']))
        asked = [m for s, m in g.calls if s['required'] == ['attack', 'person']][0][-1]['content']
        self.assertNotIn(BY_ID[by['attack']['setting']]['prompt'][:60], asked)                            # only the names and the short labels

    def test_a_wrong_answer_takes_the_first_scene_that_fits(self):
        for g in (Gemma(pick={'attack': 'nonsense', 'person': None}), Gemma(fail=('which',)), Gemma(fail=('what', 'which')), Gemma(system='toaster', fail=('which',))):
            got, variants, timings, _s = draw(gemma=g)
            self.assertNotIn('story_failed', timings)
            self.assertEqual(timings['story']['system'], 'virtualization')
            by = scenes_of(variants)
            self.assertEqual(by['attack']['setting'], timings['story']['offered']['attack'][0])
            self.assertIn(by['person']['setting'], timings['story']['offered']['person'])

    def test_not_twice_the_same_thing_in_one_article(self):
        attack = next(s for s in SCENES if s['kind'] == 'attack' and s['family'] in {x['family'] for x in SCENES if x['kind'] == 'person'})
        person = next(s for s in SCENES if s['kind'] == 'person' and s['family'] == attack['family'])
        system = next(iter(set(attack['systems']) & set(person['systems'])))
        with mock.patch.object(stories, 'OFFER', 99):
            chosen, _said = stories.choose(Gemma(system=system, pick={'attack': attack['id'], 'person': person['id']}), 'm', DOC, system, [], 1)
        self.assertEqual(chosen[0]['id'], attack['id'])
        self.assertNotEqual(chosen[1]['family'], attack['family'])


class Batch(unittest.TestCase):
    def test_two_old_shots_and_two_story_scenes(self):
        gemma, comfy = Gemma(), Comfy()
        got, variants, timings, store = draw(gemma=gemma, comfy=comfy)
        self.assertEqual(sorted(got), ['attack', 'closeup', 'person', 'wide'])
        self.assertEqual(comfy.with_upsampler, [True, True, False, False])               # off for the new scenes only
        self.assertTrue(comfy.upsampler)
        self.assertEqual(gemma.log, ['shots', 'what', 'which', 'unload', 'look', 'look'])
        self.assertEqual(len(set(comfy.seeds)), 4)
        self.assertNotIn('story_failed', timings)
        self.assertEqual(len(illustrate.prepare_variants(variants)), 4)
        self.assertEqual(store.load_illustrations(1, 1)[0][0]['variant_id'], variants[0]['variant_id'])   # the same order after a reload
        for v in variants:
            if v['local']['scene_type'] != 'person':
                self.assertIn(realistic.NO_PEOPLE, v['local']['prompt'])

    def test_red_only_when_attacks_are_confirmed(self):
        for attacked, there, not_there in ((True, 'red-orange', 'strong warm amber'), (False, 'strong warm amber', 'red-orange')):
            _got, variants, _t, _s = draw(attacked=attacked)
            for x in scenes_of(variants).values():
                self.assertIn(there, x['prompt'])
                self.assertNotIn(not_there, x['prompt'])

    def test_ai_news_and_three_pictures_stay_as_they_were(self):
        for kw in ({'style': 'ai_news'}, {'count': 3}):
            gemma = Gemma()
            ill = illustrate.Illustrator(gemma, 'm', Comfy(), Up(), make_store(), **kw)
            ill.make(1, 1, DOC, 'ab' * 32, topic=TOPIC)
            self.assertNotIn('which', gemma.log)


class Circle(unittest.TestCase):
    def test_the_first_picture_goes_round(self):
        store, first, used = make_store(), [], []
        for job in range(1, 9):
            got, variants, timings, _s = draw(job, Gemma(system=SYSTEMS[job % 8]), store=store, sha='%064x' % job)
            self.assertNotIn('story_failed', timings, job)
            first.append(got[0])
            used += [x['setting'] for x in scenes_of(variants).values()]
        self.assertEqual([f if f in stories.KINDS else 'old' for f in first], list(stories.CIRCLE) * 2)
        self.assertEqual(len(set(used)), 16)
        old = [f for f in first if f not in stories.KINDS]
        for i in range(len(old)):
            self.assertNotIn(old[i], old[max(0, i - 2):i])
        self.assertEqual([h['turn'] for h in store.scene_history()], list(range(8)))

    def test_drawing_an_article_again_does_not_move_the_circle(self):
        store = make_store()
        draw(1, store=store)
        draw(2, store=store)
        got, _v, timings, _s = draw(1, store=store, sha='cd' * 32, version=2)
        self.assertEqual((timings['story']['turn'], timings['story']['wanted']), (0, 'old'))
        self.assertEqual([(h['job_id'], h['turn']) for h in store.scene_history()], [(2, 1), (1, 0)])         # newest drawing last, same turn
        got, _v, timings, _s = draw(3, store=store)
        self.assertEqual(timings['story']['turn'], 2)
        self.assertNotIn(got[0], stories.KINDS)

    def test_an_upload_again_draws_nothing_and_notes_nothing(self):
        store, comfy = make_store(), Comfy()
        draw(1, comfy=comfy, store=store)
        before = store.scene_history()
        draw(1, comfy=comfy, store=store)
        self.assertEqual((len(comfy.seeds), store.scene_history()), (4, before))

    def test_old_shots_are_the_ones_that_were_away_longest(self):
        before = [{'job_id': i, 'settings': ['web_cms/%s' % s for s in realistic.SHOTS]} for i in (1, 2)]       # before the circle: wide was first
        self.assertEqual(stories.old_shots([], 9), ['wide', 'closeup'])
        self.assertEqual(stories.old_shots(before, 9), ['closeup', 'wide'])
        h = before + [{'job_id': 3, 'settings': ['x/closeup', 'x/wide', SCENES[0]['id'], SCENES[-1]['id']], 'turn': 0}]
        self.assertEqual(stories.old_shots(h, 9), ['workstation', 'cabinet'])
        h.append({'job_id': 4, 'settings': [SCENES[1]['id'], 'x/workstation', 'x/cabinet', SCENES[-2]['id']], 'turn': 1})
        self.assertNotIn(stories.old_shots(h, 9)[0], ('wide', 'closeup'))                                       # the last two old covers
        self.assertEqual(stories.old_shots(before, 2), ['closeup', 'wide'])
        self.assertEqual(sorted(stories.old_shots(h, 9, 4)), sorted(realistic.SHOTS))

    def test_the_history_is_long_and_has_one_entry_per_article(self):
        store = make_store()
        for i in range(305):
            store.note_scenes({'job_id': i, 'turn': i})
        store.note_scenes({'job_id': 100, 'turn': 100, 'again': True})
        h = store.scene_history()
        self.assertEqual((len(h), h[0]['job_id'], h[-1]['job_id']), (300, 5, 100))
        self.assertTrue(h[-1]['again'])
        self.assertEqual(sum(x['job_id'] == 100 for x in h), 1)

    def test_a_scene_of_an_old_article_drawn_again_is_not_offered_to_the_next_one(self):
        store = make_store()
        for i in range(20):
            store.note_scenes({'job_id': i, 'turn': i, 'settings': ['web_cms/wide']})
        first = stories.offered(store.scene_history(), 50, 'person', 'os_endpoint')[0]['id']
        store.note_scenes({'job_id': 2, 'turn': 2, 'settings': ['web_cms/wide', first]})
        h = store.scene_history()
        self.assertNotIn(first, [s['id'] for s in stories.offered(h, 50, 'person', 'os_endpoint')])
        self.assertEqual((stories.turn_of(h, 2), stories.turn_of(h, 50)), (2, 20))


class Refusals(unittest.TestCase):
    """An error on the way of the new scenes: four old shots, a line in the log, no error."""

    def four(self, gemma, why, comfy=None):
        with self.assertLogs('c2worker.covers', 'WARNING') as logs:
            got, variants, timings, store = draw(gemma=gemma, comfy=comfy)
        self.assertEqual(sorted(got), sorted(realistic.SHOTS))
        self.assertIn(why, timings['story_failed'])
        self.assertIn('four old shots', logs.output[0])
        last = store.scene_history()[-1]
        self.assertEqual((last['turn'], last['triangle'], stories.cover_of(last)), (0, False, 'wide'))

    def test_gemma_cannot_look(self):
        self.four(Gemma(fail=('look',)), 'TimeoutError')

    def test_every_scene_is_switched_off(self):
        with mock.patch.dict(stories.CATALOGUE, off=list(range(1, 33))):
            self.four(Gemma(), 'IndexError')

    def test_the_first_drawing_fails(self):
        class Once(Comfy):
            def start(self):
                self.starts = getattr(self, 'starts', 0) + 1
                if self.starts == 1:
                    raise OSError('down')
                return 0.1
        self.four(Gemma(), 'OSError', Once())


class Looks(unittest.TestCase):
    def second(self, looks, turn=1, busy=()):
        store = make_store()
        store.put_scene_history([{'job_id': 90 + i, 'turn': i, 'settings': []} for i in range(turn)])
        comfy = Comfy(busy)
        got, variants, timings, _s = draw(1, Gemma(looks=looks), comfy, store)
        return got, variants, timings, comfy

    def test_only_plain_faults_count(self):
        im = Image.new('RGB', (64, 36))
        for fault, name in (({'face_visible': True}, 'face'), ({'weapon_like': True}, 'weapon'), ({'readable': 'LOGIN'}, 'letters'), ({'people': 1}, 'people')):
            g = Gemma(looks=[fault])
            self.assertEqual(stories.look_at(g, 'm', im, 'attack')['faults'], [name])
            self.assertTrue(g.calls[0][1][0]['images'][0])
        self.assertEqual(stories.look_at(Gemma(looks=[{'readable': '||| --'}]), 'm', im, 'attack')['faults'], [])
        self.assertEqual(stories.look_at(Gemma(looks=[{'people': 1}]), 'm', im, 'person')['faults'], [])
        for n in (0, 2):
            self.assertEqual(stories.look_at(Gemma(looks=[{'people': n}]), 'm', im, 'person')['faults'], ['people'])

    def test_a_faulty_picture_is_drawn_once_more_with_another_seed(self):
        got, variants, timings, comfy = self.second([{'weapon_like': True}])
        self.assertEqual((got[0], len(comfy.seeds), timings['story']['faulty']), ('attack', 5, []))
        self.assertEqual(timings['story']['redrawn'], [variants[0]['local']['setting']])
        self.assertEqual(comfy.seeds[4] - comfy.seeds[2], 2 * realistic.REDRAW_SEED)
        self.assertEqual([x['faults'] for x in variants[0]['local']['looks']], [['weapon'], []])

    def test_faulty_again_an_old_shot_comes_first_and_the_faulty_one_last(self):
        got, variants, timings, comfy = self.second([{'weapon_like': True}, {}, {'people': 0, 'weapon_like': True}])
        self.assertNotIn(got[0], stories.KINDS)
        self.assertEqual((got[-1], len(comfy.seeds), timings['story']['faulty']), ('attack', 5, [variants[-1]['local']['setting']]))

    def test_a_busy_left_side_is_a_fault(self):
        _got, variants, timings, _c = self.second([], busy=(3, 4))             # the attack scene and its redraw for the plate
        self.assertEqual(len(timings['story']['redrawn']), 1)
        self.assertEqual(variants[0]['local']['looks'][0]['faults'], ['plate'])

    def test_the_second_drawing_fails(self):
        class Twice(Comfy):
            def start(self):
                self.starts = getattr(self, 'starts', 0) + 1
                if self.starts == 2:
                    raise OSError('down')
                return 0.1
        store = make_store()
        store.put_scene_history([{'job_id': 90, 'turn': 0, 'settings': []}])
        g = Gemma(looks=[{'weapon_like': True}])
        with self.assertLogs('c2worker.covers', 'WARNING'):
            got, _v, timings, _s = draw(1, g, Twice(), store)
        self.assertNotIn(got[0], stories.KINDS)
        self.assertEqual((got[-1], timings['redraw_failed'], g.log[-1]), ('attack', 'OSError', 'warm'))


class Step(unittest.TestCase):
    def test_the_worker_tells_whether_attacks_are_confirmed(self):
        from test_stepapi import Steps
        from helpers import Env
        env = Env()
        steps = Steps(env)
        seen = {}

        class Ill:
            def make(self, *a, **kw):
                seen.update(kw)
                raise OSError('enough')
        try:
            steps.runner.illustrator = Ill()
            steps.runner.startup()
            for s in ('claim', 'generate', 'verify', 'submit', 'illustrate'):
                steps(s, **({} if s == 'claim' else {'job_id': 1}))
            sources = steps.runner.record['job']['input']['evidence_snapshot']['sources'] if hasattr(steps.runner, 'record') else None
        finally:
            steps.close()
            env.close()
        self.assertIsInstance(seen['attacked'], bool)
        if sources is not None:
            self.assertEqual(seen['attacked'], any(s['role'] == 'cisa_kev' for s in sources))


if __name__ == '__main__':
    unittest.main()
