"""Old shots and story scenes in one batch (owner, 02.01.2027): the circle, the history, the rules of a scene, the look at the picture."""
import functools
import io
import unittest
from unittest import mock

from helpers import DOC, make_store
from PIL import Image
from test_illustrations import FakeComfy, dark_left, green_scene
from test_realistic import busy_left
from test_scenes3 import GOOD as SHOTS_OF_GEMMA

from c2worker import illustrate, images, realistic

TOPIC = {'kind': 'cve', 'primary_cve': 'CVE-2026-0001', 'product': 'Xen Orchestra'}
ANSWERS = {'product': 'a console for virtual machines', 'where_it_stands': 'in a small company', 'attack_does': 'strangers start machines',
           'who_depends': 'the people at the till', 'ideas': 'paper, a till, a ticket machine', 'visible_thing': 'the till'}


def words(text, n=70):
    fill = 'matte grey plastic, scratched paint, soft haze behind it and a quiet floor of polished stone under calm teal light, '
    while len(text.split()) < n:
        text += ' ' + fill
    return text.strip(' ,') + '.'


def attack(**kw):
    s = {'main_object': 'ticket machine', 'place': 'station hall', 'what_happens': 'The ticket machine prints tickets without end.',
         'label': 'ticket machine prints by itself', 'light': 'the red-orange glow of the slot', 'alt': illustrate.ALTS[4],
         'prompt': words('A ticket machine in a station hall pours a long strip of blank tickets out of its slot, which glows red-orange.')}
    return dict(s, **kw)


def person(**kw):
    s = {'main_object': 'till', 'place': 'small grocery shop', 'what_happens': 'The till has gone dark in front of the clerk.',
         'label': 'clerk at a dead till', 'light': 'the red-orange lamp of the till', 'alt': illustrate.ALTS[4],
         'prompt': words('A shop clerk in a grey sweater is seen from behind and has stopped in front of a till in a small grocery shop; its display '
                         'has gone dark and one lamp glows red-orange.')}
    return dict(s, **kw)


SEES = {'seen': 'A machine that pours out paper.', 'goes_wrong': 'It does not stop.', 'people': 0, 'face_visible': False, 'arms': 2,
        'weapon_like': False, 'readable': '', 'triangle': False, 'server_racks': False}


class Gemma:
    """Answers by the schema of the question; scenes and looks can be given one after the other."""

    def __init__(self, attacks=None, persons=None, looks=(), same=True, fail=None, amber=False, belongs=()):
        self.scenes = {'attack': list(attacks or [attack()]), 'person': list(persons or [person()])}
        self.looks, self.same, self.fail = list(looks), same, fail
        self.calls, self.log, self.kind, self.belongs = [], [], None, list(belongs)

    def next(self, kind):
        box = self.scenes[kind]
        return box.pop(0) if len(box) > 1 else box[0]

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        need = schema['required']
        self.calls.append((schema, messages))
        if 'ideas' in need:
            what, got = 'answers', ANSWERS
        elif 'what_happens' in need:
            ask = next(m['content'] for m in reversed(messages) if m['role'] == 'user' and m['content'].startswith('Write the scene ') and 'problems' not in m['content'])
            what = 'person' if 'with one person' in ask else 'attack'
            got = self.next(what)
        elif 'face_visible' in need:
            what, person_ = 'look', sum('face_visible' in s['required'] for s, _m in self.calls) % 2 == 0
            got = dict(SEES, people=1 if person_ else 0) | (self.looks.pop(0) if self.looks else {})
        elif 'belongs' in need:
            what, got = 'belongs', {'how': 'The product runs it.', 'belongs': self.belongs.pop(0) if self.belongs else True}
        elif need == ['same']:
            what, got = 'same', {'same': self.same}
        else:
            what = 'shots'
            shots = schema['properties']['scenes']['items']['properties']['shot']['enum']
            got = {'system_type': 'virtualization', 'scenes': [s for s in SHOTS_OF_GEMMA if s['shot'] in shots]}
        self.log.append(what)
        if self.fail == what:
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
    store = store or make_store()
    ill = illustrate.Illustrator(gemma or Gemma(), 'm', comfy or Comfy(), Up(), store)
    with mock.patch.object(illustrate.images, 'export_pair', lambda im, prefer, policy: pair(policy)):
        variants, timings = ill.make(job, version, DOC, sha, topic=TOPIC, attacked=attacked)
    return [v['local']['scene_type'] if v['local'].get('main_object') else v['local']['setting'].split('/')[-1] for v in variants], variants, timings, store


def check(s, kind='attack', attacked=True, triangle=True, used=((), ()), cables=True):
    return ' | '.join(realistic.story_problems(s, kind, illustrate.forbidden_words(DOC), {
        'attacked': attacked, 'triangle': triangle, 'recent': list(used[0]), 'samples': list(used[1]), 'cables': cables}))


class Batch(unittest.TestCase):
    def test_two_old_shots_and_two_story_scenes(self):
        gemma, comfy = Gemma(), Comfy()
        got, variants, timings, store = draw(gemma=gemma, comfy=comfy)
        self.assertEqual(sorted(got), ['attack', 'closeup', 'person', 'wide'])
        self.assertEqual(comfy.with_upsampler, [True, True, False, False])               # off for the new scenes only
        self.assertTrue(comfy.upsampler)
        self.assertEqual(gemma.log, ['answers', 'attack', 'belongs', 'person', 'belongs', 'shots', 'unload', 'look', 'same', 'look', 'same'])
        self.assertEqual(len(set(comfy.seeds)), 4)
        self.assertNotIn('story_failed', timings)
        self.assertEqual(len(illustrate.prepare_variants(variants)), 4)
        self.assertTrue(all(v['alt'] in illustrate.ALTS for v in variants))
        self.assertEqual(store.load_illustrations(1, 1)[0][0]['variant_id'], variants[0]['variant_id'])   # the same order after a reload

    def test_the_prompts_keep_the_style_and_the_rules_for_people(self):
        _got, variants, _t, _s = draw()
        by = {v['local']['scene_type']: v['local']['prompt'] for v in variants if v['local'].get('main_object')}
        for p in by.values():
            self.assertIn(realistic.STYLE_TECH, p)
            self.assertIn(realistic.COMPOSITION_TECH, p)
            self.assertIn('no readable words', p)
        self.assertIn(realistic.NO_PEOPLE, by['attack'])
        self.assertNotIn(realistic.NO_PEOPLE, by['person'])
        self.assertIn('back of the head', by['person'])
        for v in variants:
            if not v['local'].get('main_object'):
                self.assertIn(realistic.NO_PEOPLE, v['local']['prompt'])

    def test_ai_news_and_three_pictures_stay_as_they_were(self):
        for kw in ({'style': 'ai_news'}, {'count': 3}):
            gemma = Gemma()
            ill = illustrate.Illustrator(gemma, 'm', Comfy(), Up(), make_store(), **kw)
            ill.make(1, 1, DOC, 'ab' * 32, topic=TOPIC)
            self.assertNotIn('answers', gemma.log)


class Circle(unittest.TestCase):
    def test_the_first_picture_goes_round(self):
        store, first = make_store(), []
        for job in range(1, 9):
            g = Gemma([attack(main_object='ticket machine', place='hall number %s' % 'abcdefghi'[job])], [person(place='shop %s' % 'abcdefghi'[job])])
            got, _v, timings, _s = draw(job, g, store=store, sha='%064x' % job)
            self.assertNotIn('story_failed', timings, job)
            first.append(got[0])
        self.assertEqual([f if f in realistic.KINDS else 'old' for f in first], list(realistic.CIRCLE) * 2)
        old = [f for f in first if f not in realistic.KINDS]
        for i in range(len(old)):
            self.assertNotIn(old[i], old[max(0, i - 2):i])
        self.assertEqual([h['turn'] for h in store.scene_history()], list(range(8)))

    def test_drawing_an_article_again_does_not_move_the_circle(self):
        store = make_store()
        draw(1, store=store)
        draw(2, Gemma([attack(place='airport')], [person(place='library')]), store=store)
        got, _v, timings, _s = draw(1, store=store, sha='cd' * 32, version=2)
        self.assertEqual((timings['story']['turn'], timings['story']['wanted']), (0, 'old'))
        self.assertEqual([h['job_id'] for h in store.scene_history()], [1, 2])
        got, _v, timings, _s = draw(3, Gemma([attack(place='garage')], [person(place='school')]), store=store)
        self.assertEqual(timings['story']['turn'], 2)
        self.assertNotIn(got[0], realistic.KINDS)

    def test_an_upload_again_draws_nothing_and_notes_nothing(self):
        store, comfy = make_store(), Comfy()
        draw(1, comfy=comfy, store=store)
        before = store.scene_history()
        draw(1, comfy=comfy, store=store)
        self.assertEqual((len(comfy.seeds), store.scene_history()), (4, before))

    def test_old_shots_are_the_ones_that_were_away_longest(self):
        before = [{'job_id': i, 'settings': ['web_cms/%s' % s for s in realistic.SHOTS]} for i in (1, 2)]       # before the circle: wide was first
        self.assertEqual(realistic.old_shots([], 9), ['wide', 'closeup'])
        self.assertEqual(realistic.old_shots(before, 9), ['closeup', 'wide'])
        h = before + [{'job_id': 3, 'settings': ['x/closeup', 'x/wide', 'story/attack', 'story/person'], 'cover': 'closeup', 'turn': 0}]
        self.assertEqual(realistic.old_shots(h, 9), ['workstation', 'cabinet'])
        h.append({'job_id': 4, 'settings': ['story/attack', 'x/workstation', 'x/cabinet', 'story/person'], 'cover': 'attack', 'turn': 1})
        self.assertNotIn(realistic.old_shots(h, 9)[0], ('wide', 'closeup'))                                     # the last two old covers
        self.assertEqual(realistic.old_shots(before, 2), ['closeup', 'wide'])
        self.assertEqual(sorted(realistic.old_shots(h, 9, 4)), sorted(realistic.SHOTS))

    def test_the_history_is_long_and_has_one_entry_per_article(self):
        store = make_store()
        for i in range(305):
            store.note_scenes({'job_id': i, 'turn': i})
        store.note_scenes({'job_id': 100, 'turn': 100, 'again': True})
        h = store.scene_history()
        self.assertEqual((len(h), h[0]['job_id'], h[-1]['job_id']), (300, 5, 304))
        self.assertTrue(h[95]['again'])


class Rules(unittest.TestCase):
    def test_good_scenes_pass(self):
        self.assertEqual(check(attack()), '')
        self.assertEqual(check(person(), 'person'), '')

    def test_no_symbols(self):
        for thing in ('shield', 'gear', 'parcel', 'beetle', 'padlock', 'door', 'helmet', 'mask', 'keys', 'gate'):
            self.assertIn('symbolic', check(attack(prompt=attack()['prompt'] + ' A %s lies beside it.' % thing)), thing)

    def test_no_server_halls(self):
        for thing in ('a server room', 'a row of racks', 'a data center', 'a network cabinet'):
            self.assertIn('no server room', check(attack(prompt=attack()['prompt'] + ' Behind it is %s.' % thing)), thing)

    def test_red_only_when_attacks_are_confirmed(self):
        self.assertIn('not confirmed', check(attack(), attacked=False))
        amber = attack(prompt=attack()['prompt'].replace('red-orange', 'amber'), light='the amber glow of the slot')
        self.assertEqual(check(amber, attacked=False), '')
        self.assertIn('say what glows red-orange', check(amber))
        self.assertIn('not confirmed', check(dict(amber, light='a scarlet lamp'), attacked=False))
        gemma = Gemma([amber], [person(prompt=person()['prompt'].replace('red-orange', 'amber'), light='the amber lamp of the till')])
        _got, variants, timings, _s = draw(gemma=gemma, attacked=False)
        self.assertNotIn('story_failed', timings)
        for v in variants:
            if v['local'].get('main_object'):
                self.assertIsNone(realistic.RED.search(v['local']['prompt']))
                self.assertIn('warm amber light of the trouble', v['local']['prompt'])
        system = gemma.calls[0][1][0]['content']
        self.assertIn('glows warm amber', system)
        self.assertNotIn('red-orange', system)

    def test_a_triangle_on_one_of_ten_articles(self):
        s = attack(prompt=attack()['prompt'] + ' Its display shows one big warning triangle.')
        self.assertEqual(check(s), '')
        self.assertIn('no warning triangle', check(s, triangle=False))
        h = [{'job_id': i, 'triangle': i == 1} for i in range(1, 11)]
        self.assertFalse(realistic.triangle_free(h[:9], 50))
        self.assertTrue(realistic.triangle_free(h, 50))
        self.assertTrue(realistic.triangle_free(h[:9], 1))                                # the article itself does not count
        store = make_store()
        draw(1, Gemma([s]), store=store)
        self.assertTrue(store.scene_history()[-1]['triangle'])
        _got, _v, timings, _s = draw(2, Gemma([dict(s, place='airport')], [person(place='library')]), store=store)
        self.assertTrue(timings['story_failed'].startswith('StoryRefused attack'))

    def test_one_person_from_behind_without_a_face_a_hood_or_a_torch(self):
        p = person()['prompt']
        for text, why in ((' A colleague stands beside.', 'one person only'), (' The face is lit.', 'face is never'), (' A black hoodie.', 'everyday clothes'),
                          (' A guard in uniform.', 'guard: leave this word out'), (' It is the work of an attacker.', 'attacker: leave this word out'),
                          (' One hand holds a torch.', 'weapon'), (' A barcode scanner hangs there.', 'weapon'), (' A cable glows.', 'no cables')):
            self.assertIn(why, check(person(prompt=p + text), 'person'), text)
        self.assertIn('seen from behind', check(person(prompt=p.replace('seen from behind', 'standing')), 'person'))
        self.assertIn('mentions a person', check(attack(prompt=attack()['prompt'] + ' A person watches.')))

    def test_same_object_in_the_same_place_is_refused(self):
        used = ([('ticket machines', 'large station hall')], [])
        self.assertIn('an earlier article had', check(attack(), used=used))
        self.assertEqual(check(attack(place='airport'), used=used), '')
        self.assertEqual(check(attack(), used=([('printer', 'station hall')], [])), '')
        self.assertTrue(realistic.same_thing('computer screen', 'monitor'))
        self.assertFalse(realistic.same_thing('printer', 'projector'))
        h = [{'job_id': i, 'scenes': [{'kind': 'attack', 'object': 'thing %d' % i, 'place': 'x'}]} for i in range(20)]
        recent, samples = realistic.used_scenes(h, 19)
        self.assertEqual((len(recent), recent[0][0], len(samples)), (12, 'thing 18', len(realistic.SAMPLES)))

    def test_the_examples_are_not_copied(self):
        _recent, samples = realistic.used_scenes([], 1)
        s = attack(main_object='office printer', place='office', prompt=attack()['prompt'].replace('ticket machine', 'office printer'))
        self.assertIn('an earlier article had', check(s, used=([], samples)))
        text = attack()['prompt'] + ' ' + realistic.SAMPLES[3][3].replace('{light}', 'red-orange')
        self.assertIn('copied', check(attack(prompt=text)))

    def test_glowing_cables_not_in_the_next_four_articles(self):
        s = attack(prompt=attack()['prompt'] + ' A cable glows.')
        self.assertEqual(check(s), '')
        self.assertIn('without any cable', check(s, cables=False))
        h = [{'job_id': i, 'cables': i == 1} for i in range(1, 6)]
        self.assertFalse(realistic.story_rules(h[:4], 50, True)['cables'])
        self.assertTrue(realistic.story_rules(h, 50, True)['cables'])

    def test_dark_walls_and_one_screen_for_an_article(self):
        self.assertIn('walls are dark', check(attack(prompt=attack()['prompt'] + ' Behind it is a white tiled wall.')))
        tablet = person(main_object='tablet', prompt=person()['prompt'].replace('till', 'tablet'))
        self.assertEqual(check(tablet, 'person'), '')
        kiosk = attack(main_object='information kiosk', prompt=attack()['prompt'].replace('ticket machine', 'information kiosk'))
        got, _v, timings, _s = draw(gemma=Gemma([kiosk], [tablet, person()]))
        self.assertIn('person', got)
        self.assertIn('shows a screen already', ' '.join(timings['story']['problems']['person'][0]))

    def test_everyday_words_of_a_product_name_may_be_used(self):
        ill = illustrate.Illustrator(Gemma([attack(prompt=attack()['prompt'] + ' It stands beside an information board of the portal.')]), 'm', Comfy(),
                                     Up(), make_store())
        with mock.patch.object(illustrate.images, 'export_pair', lambda im, prefer, policy: pair(policy)):
            _v, t = ill.make(1, 1, DOC, 'ab' * 32, ['Internet Information Services', 'Liferay Portal'], TOPIC, attacked=True)
            self.assertNotIn('story_failed', t)
            ill.ollama = Gemma([attack(prompt=attack()['prompt'] + ' It is a liferay machine.')])
            _v, t = ill.make(2, 1, DOC, 'ab' * 32, ['Internet Information Services', 'Liferay Portal'], TOPIC, attacked=True)
            self.assertEqual(t['story_failed'], 'StoryRefused attack')

    def test_the_named_object_stands_in_the_prompt(self):
        self.assertIn('main_object does not stand', check(attack(main_object='projector')))


class Refusals(unittest.TestCase):
    """Gemma, ComfyUI or a rule fails: four old shots, a line in the log, no error."""

    def four(self, gemma, why, comfy=None):
        with self.assertLogs('c2worker.covers', 'WARNING') as logs:
            got, variants, timings, store = draw(gemma=gemma, comfy=comfy)
        self.assertEqual(sorted(got), sorted(realistic.SHOTS))
        self.assertIn(why, timings['story_failed'])
        self.assertIn('four old shots', logs.output[0])
        self.assertEqual((store.scene_history()[-1]['turn'], store.scene_history()[-1]['cover']), (0, 'wide'))

    def test_gemma_does_not_answer(self):
        self.four(Gemma(fail='answers'), 'TimeoutError')
        self.four(Gemma(fail='person'), 'TimeoutError')

    def test_gemma_cannot_look(self):
        self.four(Gemma(fail='look'), 'TimeoutError')

    def test_a_scene_that_never_keeps_the_rules(self):
        g = Gemma([attack(prompt=attack()['prompt'] + ' A shield.')])
        self.four(g, 'StoryRefused attack')
        self.assertEqual(g.log.count('attack'), 1 + realistic.STORY_REWRITES)

    def test_a_thing_that_has_nothing_to_do_with_the_product(self):
        g = Gemma(belongs=[False])
        _got, _v, timings, _s = draw(gemma=g)
        self.assertEqual([len(x) for x in timings['story']['problems']['attack']], [1, 0])
        self.assertIn('nothing to do with this product', timings['story']['problems']['attack'][0][0])
        self.four(Gemma(belongs=[False] * 20), 'StoryRefused attack')

    def test_a_broken_scene_is_written_again(self):
        g = Gemma([attack(prompt=attack()['prompt'] + ' A shield.'), attack()])
        got, _v, timings, _s = draw(gemma=g)
        self.assertIn('attack', got)
        self.assertEqual([len(x) for x in timings['story']['problems']['attack']], [1, 0])

    def test_the_first_drawing_fails(self):
        class Once(Comfy):
            def start(self):
                self.starts = getattr(self, 'starts', 0) + 1
                if self.starts == 1:
                    raise OSError('down')
                return 0.1
        self.four(Gemma(), 'OSError', Once())


class Looks(unittest.TestCase):
    def second(self, looks, turn=1, **kw):
        store = make_store()
        store.put_scene_history([{'job_id': 90 + i, 'turn': i, 'settings': []} for i in range(turn)])
        comfy = Comfy(kw.pop('busy', ()))
        got, variants, timings, _s = draw(1, Gemma(looks=looks, **kw), comfy, store)
        return got, variants, timings, comfy

    def test_every_fault_is_seen(self):
        for fault, name in (({'face_visible': True}, 'face'), ({'arms': 3}, 'hands'), ({'weapon_like': True}, 'weapon'),
                            ({'readable': 'LOGIN'}, 'letters'), ({'people': 2}, 'people'), ({'server_racks': True}, 'racks')):
            seen = realistic.look_at(Gemma(looks=[{}, fault]), 'm', Image.new('RGB', (64, 36)), {'scene_type': 'attack', 'why_matches_article': 'x'}, True)
            self.assertEqual(seen['faults'], [])
            g = Gemma(looks=[fault])
            self.assertEqual(realistic.look_at(g, 'm', Image.new('RGB', (64, 36)), {'scene_type': 'attack', 'why_matches_article': 'x'}, True)['faults'], [name])
            self.assertTrue(g.calls[0][1][0]['images'][0])
        scene = {'scene_type': 'attack', 'why_matches_article': 'x'}
        im = Image.new('RGB', (64, 36))
        self.assertEqual(realistic.look_at(Gemma(same=False), 'm', im, scene, True)['faults'], ['unclear'])
        self.assertEqual(realistic.look_at(Gemma(looks=[{'triangle': True}]), 'm', im, scene, False)['faults'], ['triangle'])
        self.assertEqual(realistic.look_at(Gemma(looks=[{'triangle': True, 'readable': '||| --'}]), 'm', im, scene, True)['faults'], [])

    def test_a_faulty_picture_is_drawn_once_more_with_another_seed(self):
        got, variants, timings, comfy = self.second([{'weapon_like': True}])
        self.assertEqual((got[0], len(comfy.seeds), timings['story']['redrawn'], timings['story']['faulty']), ('attack', 5, ['attack'], []))
        self.assertEqual(comfy.seeds[4] - comfy.seeds[2], 2 * realistic.REDRAW_SEED)
        self.assertEqual([x['faults'] for x in variants[0]['local']['looks']], [['weapon'], []])

    def test_faulty_again_an_old_shot_comes_first_and_the_faulty_one_last(self):
        got, _v, timings, comfy = self.second([{'weapon_like': True}, {}, {'people': 0, 'weapon_like': True}])
        self.assertNotIn(got[0], realistic.KINDS)
        self.assertEqual((got[-1], len(comfy.seeds), timings['story']['faulty']), ('attack', 5, ['attack']))

    def test_a_busy_left_side_is_a_fault(self):
        got, variants, timings, _c = self.second([], busy=(3, 4))             # the attack scene and its redraw for the plate
        self.assertEqual(timings['story']['redrawn'], ['attack'])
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
        self.assertNotIn(got[0], realistic.KINDS)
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
