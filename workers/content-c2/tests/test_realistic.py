"""Realistic cover backgrounds (style realistic-v2), upsampler switch and export per image profile."""
import io
import unittest

import numpy as np
from PIL import Image

from helpers import DOC
from test_illustrations import FakeComfy, green_scene, png_bytes

from c2worker import comfy, illustrate, images, realistic


def scene(t, setting, prompt=None, light='cold fluorescent server room light', alt=0):
    return {'scene_type': t, 'setting': setting, 'label': '%s scene' % t, 'why_matches_article': 'The article says so.',
            'prompt': prompt or ('A tall server rack seen close up, rows of servers with small green indicator lights, '
                                 'neatly bundled grey network cables and brushed metal rails.'),
            'light': light, 'alt': illustrate.ALTS[alt]}


GOOD = [scene('place', 'corporate_campus', 'A dark glass office building at night, rain running down the facade, a few '
                                           'lit windows high up and wet asphalt reflecting the light in front of it.'),
        scene('product', 'server_rack_closeup'),
        scene('metaphor', 'server_room_door', 'A heavy steel server room door left half open at night, a strip of cold '
                                              'light across the concrete floor and scratched paint on the frame.'),
        scene('product', 'admin_desk', 'An empty office chair in front of a desk with an out-of-focus monitor, a coffee '
                                       'mug and a closed notebook, cables along the desk edge.', 'cold monitor glow')]


class Ollama:
    """Answers the given scene sets in turn (the last one repeats)."""

    def __init__(self, *answers, fail=False):
        self.answers = list(answers)
        self.calls = []
        self.fail = fail

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        self.calls.append(messages)
        if self.fail:
            raise TimeoutError()
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return {'scenes': a}, '{"scenes": "..."}', {}

    def unload(self, model):
        pass

    def warm(self, model, timeout_s=600):
        return 1


CVE_TOPIC = {'kind': 'cve', 'primary_cve': 'CVE-2026-0001', 'product': 'Xen Orchestra'}
PEOPLE_TOPIC = {'kind': 'campaign', 'primary_cve': None, 'product': None}


class Prompt(unittest.TestCase):
    def test_style_words_light_plate_space_and_bans(self):
        for s in GOOD:
            p = realistic.flux_prompt(dict(s, subject=s['prompt']), 'cyber')
            self.assertTrue(p.startswith(s['prompt'].rstrip('.')))                       # main object first
            for w in ('editorial photography', 'still from a cybersecurity thriller movie', 'shot on 35mm lens',
                      'shallow depth of field', 'natural film grain', 'moody cinematic lighting'):
                self.assertIn(w, p.lower())
            self.assertIn('Lit by ' + s['light'], p)
            self.assertIn('main subject on the right side of the frame, calm dark negative space on the left', p.lower())
            for w in ('no logos', 'no brand names', 'no readable text', 'no numbers', 'no signage', 'out of focus',
                      'blurred interface', 'no people'):
                self.assertIn(w, p.lower())
            self.assertIsNone(realistic.FORBIDDEN.search(p))
            self.assertNotIn('chroma-key', p)

    def test_ai_news_has_violet_light(self):
        p = realistic.flux_prompt(dict(GOOD[1], subject=GOOD[1]['prompt']), 'ai_news')
        self.assertIn('#B49CFF', p)
        self.assertNotIn('#B49CFF', realistic.flux_prompt(dict(GOOD[1], subject=GOOD[1]['prompt']), 'cyber'))

    def test_person_prompt(self):
        p = realistic.flux_prompt(dict(GOOD[0], subject=GOOD[0]['prompt'], scene_type='person'), 'cyber')
        self.assertIn('seen from behind, face never visible, at life-size correct human scale', p)
        self.assertNotIn('No people', p)


class Scenes(unittest.TestCase):
    def test_good_scenes_kept_in_one_call(self):
        o = Ollama(GOOD)
        got, meta = realistic.ask_scenes(o, 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertEqual([s['source'] for s in got], ['gemma'] * 4)
        self.assertEqual((meta['attempts'], meta['fallback']), (1, 0))
        user = o.calls[0][1]['content']
        self.assertIn('Person scenes allowed: 0', user)
        self.assertIn('What happened:', user)                       # the whole document, not only the headline
        self.assertIn(DOC['about_product'].split('[')[0][:40], user)

    def test_person_in_a_product_vulnerability_is_rewritten(self):
        bad = [scene('person', 'admin_desk', 'An administrator seen from behind at a desk, typing on a keyboard in front '
                                             'of an out-of-focus monitor in a dark office at night.')] + GOOD[1:]
        o = Ollama(bad, GOOD)
        got, meta = realistic.ask_scenes(o, 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertEqual(meta['attempts'], 2)
        self.assertIn('person scenes: 1, allowed 0', ' '.join(meta['problems'][0]))
        self.assertIn('Check and rewrite', o.calls[1][-1]['content'])
        self.assertNotIn('person', [s['scene_type'] for s in got])

    def test_person_still_there_after_rewrites_is_replaced(self):
        bad = [scene('person', 'admin_desk', 'An administrator seen from behind at a desk, typing on a keyboard in front '
                                             'of an out-of-focus monitor in a dark office at night.')] + GOOD[1:]
        got, meta = realistic.ask_scenes(Ollama(bad), 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertEqual(meta['attempts'], realistic.REWRITES + 1)
        types = [s['scene_type'] for s in got]
        self.assertNotIn('person', types)
        self.assertIn('place', types)
        self.assertEqual(len(got), 4)

    def test_person_allowed_for_articles_about_people(self):
        withp = [scene('person', 'admin_desk', 'A person seen from behind at a desk in a dark office, hood up, typing on '
                                               'a laptop next to a cold cup of coffee and a stack of papers.')] + GOOD[:3]
        got, meta = realistic.ask_scenes(Ollama(withp), 'm', DOC, 'cyber', 4, topic=PEOPLE_TOPIC)
        self.assertEqual(meta['attempts'], 1)
        self.assertEqual([s['scene_type'] for s in got].count('person'), 1)

    def test_forbidden_words_names_digits_length_order_and_settings(self):
        name = DOC['key_facts']['product'].split()[-1]
        cases = [
            (dict(GOOD[0], prompt=GOOD[0]['prompt'].replace('A dark glass', 'A neon-lit cyberpunk glass')), 'forbidden word'),
            (dict(GOOD[0], prompt=GOOD[0]['prompt'] + ' A worker wears a gas mask.'), 'forbidden word'),
            (dict(GOOD[1], prompt=GOOD[1]['prompt'] + ' The %s logo glows.' % name), 'names'),
            (dict(GOOD[1], prompt=GOOD[1]['prompt'] + ' Rack 42.'), 'digit'),
            (dict(GOOD[1], prompt='A rack with lights and cables in a room.'), 'words, write 20 to 55'),
            (dict(GOOD[0], prompt='In a dark street ' + GOOD[0]['prompt'][2:]), 'begin with the main visible object'),
            (dict(GOOD[1], prompt=GOOD[1]['prompt'] + ' A technician checks it.'), 'mentions a person'),
        ]
        banned = illustrate.forbidden_words(DOC)
        for s, want in cases:
            self.assertIn(want, ' '.join(realistic.scene_problems(s, banned)), s['prompt'])
        dup = [GOOD[0], GOOD[1], GOOD[2], dict(GOOD[3], setting='server_rack_closeup')]
        self.assertIn('setting server_rack_closeup is used twice', ' '.join(realistic.problems(dup, 0, banned)))
        two = [GOOD[0], GOOD[1], GOOD[2], dict(GOOD[3], scene_type='metaphor')]
        self.assertIn('metaphor scenes: 2', ' '.join(realistic.problems(two, 0, banned)))

    def test_fallbacks_obey_every_rule(self):
        banned = illustrate.forbidden_words(DOC)
        for section in illustrate.STYLES:
            got, meta = realistic.ask_scenes(Ollama(fail=True), 'm', DOC, section, 4, topic=CVE_TOPIC)
            self.assertEqual((len(got), meta['fallback'], meta['outcome']), (4, 4, 'TimeoutError'))
            self.assertEqual(realistic.problems([dict(s, prompt=s['subject'], setting='other') for s in got], 0, banned), [])
            for s in got:
                self.assertEqual(realistic.scene_problems(dict(s, prompt=s['subject']), banned), [])


class Pipeline(unittest.TestCase):
    def test_realistic_run_has_no_montage_and_keeps_the_exact_prompt(self):
        log = []

        class GreenComfy(FakeComfy):
            def generate(self, prompt, seed, upsampler_seed):     # even a green panel is not filled in this style
                self.log.append('comfy.generate')
                self.prompts.append(prompt)
                return png_bytes(green_scene(seed=seed)), 'upsampled caption'

        c = GreenComfy(log)
        variants, t = illustrate.run(Ollama(GOOD), 'm', c, DOC, 'cd' * 32, 'cyber', 4, look='realistic',
                                     topic=CVE_TOPIC, policy='c2-illustrations/2')
        self.assertEqual(log, ['comfy.start'] + ['comfy.generate'] * 4 + ['comfy.stop'])
        for v, sent in zip(variants, c.prompts):
            L = v['local']
            self.assertEqual((L['look'], L['montage'], L['screens'], L['policy']), ('realistic', [], False, 'c2-illustrations/2'))
            self.assertEqual(L['prompt'], sent)                     # verbatim
            self.assertEqual(L['flux_text'], 'upsampled caption')
            self.assertIn('negative space on the left', sent)
        body = illustrate.prepare_variants(variants)
        self.assertNotIn('prompt', str(body))

    def test_cyberpunk_look_still_fills_screens(self):
        log = []
        variants, _t = illustrate.run(Ollama(fail=True), 'm', FakeComfy(log), DOC, 'cd' * 32, 'cyber', 4, look='cyberpunk')
        self.assertTrue(any(r for v in variants for r in v['local']['montage']))

    def test_illustrator_default_look_is_realistic(self):
        ill = illustrate.Illustrator(None, 'm', None, None, None)
        self.assertEqual(ill.look, 'realistic')
        with self.assertRaises(ValueError):
            illustrate.Illustrator(None, 'm', None, None, None, look='watercolour')


class Upsampler(unittest.TestCase):
    def test_graph_with_and_without_upsampler(self):
        tg = {'max_length': 512, 'sampling_mode': 'on'}
        on = comfy.graph('PROMPT', 1, 2, 'SYS', tg)
        self.assertEqual(on['14']['inputs']['text'], ['2', 0])
        self.assertEqual(on['2']['inputs']['prompt'], 'PROMPT')
        off = comfy.graph('PROMPT', 1, 2, 'SYS', tg, upsampler=False)
        self.assertEqual(off['14']['inputs']['text'], 'PROMPT')
        self.assertFalse({'1', '2', '3'} & set(off))
        self.assertEqual(off['17'], on['17'])

    def test_comfy_default_upsampler_on(self):
        self.assertTrue(comfy.Comfy().upsampler)
        self.assertFalse(comfy.Comfy(upsampler=False).upsampler)


class ExportProfile(unittest.TestCase):
    def frame(self, rows):
        rng = np.random.default_rng(7)
        a = np.zeros((900, 1600, 3), dtype=np.uint8)
        a[:] = np.linspace(20, 200, 1600, dtype=np.uint8)[None, :, None]
        a[:rows] = rng.integers(0, 256, (rows, 1600, 3), dtype=np.uint8)
        return Image.fromarray(a)

    def test_profile_2_needs_no_smoothing_where_profile_1_does(self):
        im = self.frame(460)                                # a noisy hero frame: lossless re-encode 1.5-2 MiB
        _m, _d, _h, step1 = images.export_one(im, images.HERO, 'image/webp', 'c2-illustrations/1')
        _m, data, digest, step2 = images.export_one(im, images.HERO, 'image/webp', 'c2-illustrations/2')
        self.assertGreater(step1, 1)                        # profile 1 has to smooth
        self.assertEqual(step2, 0)                          # profile 2: quality 90, no smoothing
        images.check(data, 'image/webp', 1600, 900, digest, 'c2-illustrations/2')
        with self.assertRaises(images.ImageRejected):
            images.check(b'x', 'image/webp', 1600, 900, '0' * 64, 'c2-illustrations/9')

    def test_unknown_profile_is_unsupported(self):
        with self.assertRaises(images.ImageRejected) as c:
            images.limit('c2-illustrations/3')
        self.assertEqual(c.exception.code, 'UNSUPPORTED_PROTOCOL')


if __name__ == '__main__':
    unittest.main()
