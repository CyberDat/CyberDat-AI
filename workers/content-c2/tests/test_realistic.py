"""Realistic cover backgrounds (style realistic-v2), upsampler switch and export per image profile."""
import io
import unittest

import numpy as np
from PIL import Image

from helpers import DOC, make_store
from test_illustrations import FakeComfy, dark_left, green_scene, png_bytes

from c2worker import comfy, illustrate, images, realistic


def scene(t, setting, prompt=None, light='cold fluorescent server room light', alt=0):
    return {'scene_type': t, 'setting': setting, 'label': '%s scene' % t, 'why_matches_article': 'The article says so.',
            'prompt': prompt or ('A tall server rack seen close up, rows of servers with small green indicator lights, '
                                 'neatly bundled grey network cables and brushed metal rails.'),
            'light': light, 'alt': illustrate.ALTS[alt]}


GOOD = [scene('place', 'virt_host_room', 'A dark glass office building at night, rain running down the facade, a few '
                                           'lit windows high up and wet asphalt reflecting the light in front of it.'),
        scene('product', 'virt_blade_chassis'),
        scene('metaphor', 'metaphor_object', 'A heavy steel server room door left half open at night, a strip of cold '
                                              'light across the concrete floor and scratched paint on the frame.'),
        scene('product', 'virt_infra_office', 'An empty office chair in front of a desk with an out-of-focus monitor, a coffee '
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
        bad = [scene('person', 'virt_server_room_entrance', 'An administrator seen from behind at a desk, typing on a keyboard in front '
                                             'of an out-of-focus monitor in a dark office at night.')] + GOOD[1:]
        o = Ollama(bad, GOOD)
        got, meta = realistic.ask_scenes(o, 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertEqual(meta['attempts'], 2)
        self.assertIn('person scenes: 1, allowed 0', ' '.join(meta['problems'][0]))
        self.assertIn('Check and rewrite', o.calls[1][-1]['content'])
        self.assertNotIn('person', [s['scene_type'] for s in got])

    def test_person_still_there_after_rewrites_is_replaced(self):
        bad = [scene('person', 'virt_server_room_entrance', 'An administrator seen from behind at a desk, typing on a keyboard in front '
                                             'of an out-of-focus monitor in a dark office at night.')] + GOOD[1:]
        got, meta = realistic.ask_scenes(Ollama(bad), 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertEqual(meta['attempts'], realistic.REWRITES + 1)
        types = [s['scene_type'] for s in got]
        self.assertNotIn('person', types)
        self.assertIn('place', types)
        self.assertEqual(len(got), 4)

    def test_person_allowed_for_articles_about_people(self):
        withp = [scene('person', 'virt_server_room_entrance', 'A person seen from behind at a desk in a dark office, hood up, typing on '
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
            (dict(GOOD[1], prompt='A rack with lights and cables in a room.'), 'words, write 25 to 45'),
            (dict(GOOD[0], prompt='In a dark street ' + GOOD[0]['prompt'][2:]), 'begin with the main visible object'),
            (dict(GOOD[1], prompt=GOOD[1]['prompt'] + ' A technician checks it.'), 'mentions a person'),
        ]
        banned = illustrate.forbidden_words(DOC)
        for s, want in cases:
            self.assertIn(want, ' '.join(realistic.scene_problems(s, banned)), s['prompt'])
        dup = [GOOD[0], GOOD[1], GOOD[2], dict(GOOD[3], setting='virt_blade_chassis')]
        self.assertIn('setting virt_blade_chassis is used twice', ' '.join(realistic.problems(dup, 0, banned)))
        two = [GOOD[0], GOOD[1], GOOD[2], dict(GOOD[3], scene_type='metaphor')]
        self.assertIn('metaphor scenes: 2', ' '.join(realistic.problems(two, 0, banned)))

    def test_fallbacks_obey_every_rule(self):
        banned = illustrate.forbidden_words(DOC)
        for section in illustrate.STYLES:
            got, meta = realistic.ask_scenes(Ollama(fail=True), 'm', DOC, section, 4, topic=CVE_TOPIC)
            self.assertEqual((len(got), meta['fallback'], meta['outcome']), (4, 4, 'TimeoutError'))
            self.assertEqual(realistic.problems([dict(s, prompt=s['subject']) for s in got], 0, banned), [])
            for s in got:
                self.assertEqual(realistic.scene_problems(dict(s, prompt=s['subject']), banned), [])


class Pipeline(unittest.TestCase):
    def test_realistic_run_has_no_montage_and_keeps_the_exact_prompt(self):
        log = []

        class GreenComfy(FakeComfy):
            def generate(self, prompt, seed, upsampler_seed):     # even a green panel is not filled in this style
                self.log.append('comfy.generate')
                self.prompts.append(prompt)
                return png_bytes(dark_left(green_scene(seed=seed), 0.6)), 'upsampled caption'

        c = GreenComfy(log)
        from test_scenes3 import Ollama as Tech
        variants, t = illustrate.run(Tech(), 'm', c, DOC, 'cd' * 32, 'cyber', 4, look='realistic',
                                     topic=CVE_TOPIC, policy='c2-illustrations/2')
        self.assertEqual(log, ['comfy.start'] + ['comfy.generate'] * 4 + ['comfy.stop'])
        for v, sent in zip(variants, c.prompts):
            L = v['local']
            self.assertEqual((L['look'], L['montage'], L['policy']), ('realistic', [], 'c2-illustrations/2'))
            self.assertEqual(L['screens'], L['setting'].endswith('/workstation'))   # screens stay as drawn: no montage
            self.assertEqual(L['prompt'], sent)                     # verbatim
            self.assertEqual(L['flux_text'], 'upsampled caption')
            self.assertIn('negative space on the left', sent)
            self.assertEqual((L['plate']['ok'], L['plate']['redrawn']), (True, False))
        self.assertEqual(t['plate_redraws'], 0)
        self.assertEqual(t['scenes']['rewrites'], 0)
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


def busy_left(seed=1):
    """A frame with a bright, busy object in the plate area."""
    from PIL import ImageDraw
    im = dark_left(green_scene(quads=(), seed=seed), 0.47)
    d = ImageDraw.Draw(im)
    for x in range(40, 1100, 60):
        d.rectangle((x, 200, x + 30, 1100), fill=(230, 230, 230))
    return im


class PlateSpace(unittest.TestCase):
    def test_check_passes_a_dark_left_and_fails_a_busy_or_bright_one(self):
        self.assertTrue(realistic.plate_check(dark_left(green_scene(quads=(), seed=3)))[0])
        ok, m = realistic.plate_check(busy_left())
        self.assertFalse(ok)
        self.assertGreater(m['score'], 1)
        bright = Image.new('RGB', (2432, 1280), (150, 150, 150))
        self.assertFalse(realistic.plate_check(bright)[0])

    def comfy(self, frames):
        log = []

        class Seq(FakeComfy):
            def generate(self, prompt, seed, upsampler_seed):
                self.log.append('comfy.generate')
                self.prompts.append((seed, prompt))
                return png_bytes(frames.pop(0)), 'caption'
        return Seq(log), log

    def test_busy_frame_is_drawn_once_more_with_another_seed(self):
        good = dark_left(green_scene(quads=(), seed=5))
        c, log = self.comfy([busy_left(), good, good, good, good])
        variants, t = illustrate.run(Ollama(GOOD), 'm', c, DOC, 'cd' * 32, 'cyber', 4, look='realistic',
                                     topic=CVE_TOPIC)
        self.assertEqual(log.count('comfy.generate'), 5)
        self.assertEqual(t['plate_redraws'], 1)
        p = variants[0]['local']['plate']
        self.assertEqual((p['redrawn'], p['ok'], p['kept']), (True, True, 'second'))
        self.assertEqual(c.prompts[1][0], c.prompts[0][0] + realistic.REDRAW_SEED)
        self.assertEqual(c.prompts[1][1], c.prompts[0][1])              # same prompt, other seed
        self.assertEqual(variants[0]['local']['seed'], c.prompts[1][0])

    def test_only_one_redraw_and_the_calmer_frame_is_kept(self):
        bright = Image.new('RGB', (2432, 1280), (235, 235, 235))      # too bright, but calmer than the stripes
        good = dark_left(green_scene(quads=(), seed=5))
        c, log = self.comfy([bright, busy_left(), good, good, good])
        variants, t = illustrate.run(Ollama(GOOD), 'm', c, DOC, 'cd' * 32, 'cyber', 4, look='realistic',
                                     topic=CVE_TOPIC)
        self.assertEqual(log.count('comfy.generate'), 5)
        p = variants[0]['local']['plate']
        self.assertEqual((p['redrawn'], p['ok'], p['kept']), (True, False, 'first'))

    def test_cyberpunk_has_no_plate_check(self):
        variants, _t = illustrate.run(Ollama(fail=True), 'm', FakeComfy([]), DOC, 'cd' * 32, 'cyber', 4,
                                      look='cyberpunk')
        self.assertIsNone(variants[0]['local']['plate'])


class ThemeMap(unittest.TestCase):
    def test_every_type_has_six_to_eight_valid_settings(self):
        t = realistic.themes()
        self.assertEqual(set(t['types']), {'web_cms', 'cloud', 'virtualization', 'email', 'vpn_firewall',
                                           'network_device', 'os_endpoint', 'ai'})
        ids = [s['id'] for v in t['types'].values() for s in v]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertNotIn(realistic.METAPHOR_SETTING, ids)
        for kind, settings in t['types'].items():
            self.assertTrue(6 <= len(settings) <= 8, kind)
            self.assertTrue({'place', 'product'} <= {s['kind'] for s in settings}, kind)
            for s in settings:
                sc = {'scene_type': s['kind'], 'prompt': s['prompt'], 'light': s['light'], 'label': s['id'],
                      'alt': illustrate.ALTS[0]}
                self.assertEqual(realistic.scene_problems(sc, set()), [], s['id'])
        for kind in list(t['contexts'].values()) + [k for k, _w in t['keywords']] + [t['default_type']]:
            self.assertIn(kind, t['types'])

    def test_product_type(self):
        pt = realistic.product_type
        self.assertEqual(pt('Microsoft Exchange Server', ['microsoft-exchange']), 'email')
        self.assertEqual(pt('anything', ['xen-orchestra']), 'virtualization')
        self.assertEqual(pt('Azure API Management', ['azure-api-management']), 'cloud')
        self.assertEqual(pt('Drupal core'), 'web_cms')
        self.assertEqual(pt('FortiOS SSL-VPN'), 'vpn_firewall')
        self.assertEqual(pt('Cisco IOS XE router'), 'network_device')
        self.assertEqual(pt('Microsoft Exchange Server'), 'email')       # by name when no context
        self.assertEqual(pt('Xen Orchestra', section_style='ai_news'), 'ai')
        self.assertEqual(pt('Some Unknown Thing'), realistic.themes()['default_type'])

    def test_recent_settings_are_not_offered(self):
        hist = [{'job_id': 1, 'settings': ['virt_kvm_console', 'metaphor_object']},
                {'job_id': 2, 'settings': ['virt_blade_chassis']},
                {'job_id': 3, 'settings': ['virt_host_room']},
                {'job_id': 4, 'settings': ['virt_storage_array', 'virt_rack_back']}]
        recent = realistic.recent_settings(hist, job_id=9)
        self.assertEqual(recent, ['virt_storage_array', 'virt_rack_back', 'virt_host_room', 'virt_blade_chassis'])
        self.assertEqual(realistic.recent_settings(hist, job_id=4), ['virt_host_room', 'virt_blade_chassis',
                                                                     'virt_kvm_console'])
        ids = [s['id'] for s in realistic.offered_settings('virtualization', recent)]
        self.assertEqual(set(ids), {'virt_kvm_console', 'virt_infra_office', 'virt_server_room_entrance'} |
                         {'virt_blade_chassis'})                        # too few left: the oldest comes back
        o = Ollama(GOOD)
        _got, meta = realistic.ask_scenes(o, 'm', DOC, 'cyber', 4, topic=CVE_TOPIC, recent=['virt_storage_array'])
        self.assertNotIn('virt_storage_array', meta['offered'])
        self.assertEqual(meta['excluded'], ['virt_storage_array'])
        self.assertNotIn('virt_storage_array', o.calls[0][1]['content'])
        self.assertIn('virt_kvm_console', o.calls[0][1]['content'])

    def test_settings_must_come_from_the_list_and_differ(self):
        ids = [s['id'] for s in realistic.offered_settings('virtualization')]
        banned = illustrate.forbidden_words(DOC)
        foreign = [GOOD[0], dict(GOOD[1], setting='mail_reception'), GOOD[2], GOOD[3]]
        self.assertIn('setting mail_reception is not in the list', ' '.join(realistic.problems(foreign, 0, banned, ids)))
        two_free = [GOOD[0], dict(GOOD[1], setting='metaphor_object'), GOOD[2], GOOD[3]]
        msg = ' '.join(realistic.problems(two_free, 0, banned, ids))
        self.assertIn('needs a setting from the list', msg)
        self.assertIn('only 2 different settings from the list; use at least 3', msg)
        self.assertEqual(realistic.problems(GOOD, 0, banned, ids), [])
        schema = realistic.scene_schema(4, ids)
        enum = schema['properties']['scenes']['items']['properties']['setting']['enum']
        self.assertEqual(enum, ids + ['metaphor_object'])

    def test_fallback_uses_unused_settings_of_the_list(self):
        got, meta = realistic.ask_scenes(Ollama(fail=True), 'm', DOC, 'cyber', 4, topic=CVE_TOPIC,
                                         context_keys=['microsoft-exchange'])
        self.assertEqual(meta['product_type'], 'email')
        sts = [s['setting'] for s in got]
        self.assertEqual(len(set(sts)), 4)
        self.assertTrue(all(s.startswith('mail_') for s in sts if s != 'metaphor_object'))
        self.assertEqual([s['scene_type'] for s in got].count('metaphor'), 1)

    def test_system_prompt_shows_the_length(self):
        n = len(realistic.EXAMPLE.split())
        self.assertTrue(25 <= n <= 45)
        self.assertIn('(%d words)' % n, realistic.SYSTEM)
        self.assertIn(realistic.EXAMPLE, realistic.SYSTEM)

    def test_illustrator_keeps_a_local_history(self):
        store = make_store()
        from test_scenes3 import Ollama as Tech
        o = Tech()

        class Up:
            t = type('T', (), {'image_policy': 'c2-illustrations/2'})()
        ill = illustrate.Illustrator(o, 'm', FakeComfy([]), Up(), store)
        ill.make(41, 1, DOC, 'ab' * 32, topic=CVE_TOPIC)
        h = store.scene_history()
        self.assertEqual(h[-1]['job_id'], 41)
        self.assertEqual(h[-1]['settings'], ['virtualization/' + sh for sh in realistic.SHOTS])   # realistic-v3-tech
        ill.make(42, 1, DOC, 'cd' * 32, topic=CVE_TOPIC)
        self.assertEqual([x['job_id'] for x in store.scene_history()], [41, 42])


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
