"""realistic-v3-tech: real technical scenes only (owner 19.12: no metaphors), one per shot, STYLE.md palette."""
import unittest

from helpers import DOC

from c2worker import illustrate, realistic

CVE_TOPIC = {'kind': 'cve', 'primary_cve': 'CVE-2026-0001', 'product': 'Xen Orchestra'}


def long_prompt(start):
    return (start + ' in a dim server room, brushed steel rails and dense black and teal cables around it, rows of '
            'small green and amber status lights, scratched paint on the metal frame, a thin haze catching teal and '
            'magenta light from the ceiling, a polished floor reflecting the glow, the left two fifths of the frame '
            'a dark plain wall in deep calm shadow.')


def sc(shot, start, light='teal LED strips along the rack'):
    return {'shot': shot, 'label': 'view of the %s' % shot, 'light': light,
            'why_matches_article': 'The article is about these hosts.', 'prompt': long_prompt(start),
            'alt': illustrate.ALTS[0]}


GOOD = [sc('wide', 'A long row of hypervisor racks'), sc('closeup', 'A blade chassis seen close up'),
        sc('workstation', 'An empty IT desk with two monitors showing a management console'),
        sc('cabinet', 'An open server cabinet with a fold-out console drawer')]


class Ollama:
    def __init__(self, *answers, system='virtualization', fail=False):
        self.answers, self.system, self.fail = list(answers) or [GOOD], system, fail
        self.calls = []

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        self.calls.append((schema, messages))
        if self.fail:
            raise TimeoutError()
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return {'system_type': self.system, 'scenes': a}, '{"scenes": "..."}', {}

    def unload(self, model):
        pass

    def warm(self, model, timeout_s=600):
        return 1


class Planner(unittest.TestCase):
    def test_one_call_four_shots_of_real_equipment(self):
        o = Ollama()
        got, meta = realistic.plan_scenes(o, 'm', DOC, 'cyber', 4, topic=CVE_TOPIC, context_keys=['xen-orchestra'])
        self.assertEqual(len(o.calls), 1)
        self.assertEqual((meta['planner'], meta['system_type'], meta['product_type']),
                         ('realistic-v3-tech', 'virtualization', 'virtualization'))
        self.assertEqual([s['shot'] for s in got], list(realistic.SHOTS))
        self.assertEqual([s['source'] for s in got], ['gemma'] * 4)
        self.assertEqual(got[0]['setting'], 'virtualization/wide')
        system, user = o.calls[0][1][0]['content'], o.calls[0][1][1]['content']
        self.assertIn('Never a symbolic object or a metaphor', system)
        self.assertIn(realistic.tech_catalogue()['virtualization']['closeup']['prompt'], user)
        self.assertEqual(o.calls[0][0]['properties']['scenes']['items']['properties']['shot']['enum'],
                         list(realistic.SHOTS))
        p = realistic.flux_prompt_tech(got[2], 'cyber')
        self.assertTrue(p.startswith(got[2]['subject'].rstrip('.')))
        for w in ('teal and magenta light with warm amber accents', 'smoke haze', 'crisp sharp focus',
                  'left two fifths of the frame', 'no readable words', 'No people', 'No logos'):
            self.assertIn(w, p)
        self.assertIsNone(realistic.FORBIDDEN.search(p))
        self.assertIn(realistic.FRAMING['workstation'], p)
        self.assertLess(p.index('Framing:'), p.index('Lit by'))              # framing right after the subject
        self.assertIn('begins right of the centre of the frame', system)

    def test_metaphors_are_rewritten_then_replaced(self):
        door = dict(GOOD[0], prompt=long_prompt('A heavy server room door left wide open'))
        o = Ollama([door] + GOOD[1:], GOOD)
        got, meta = realistic.plan_scenes(o, 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertIn('symbolic object (door)', ' '.join(meta['problems'][0]))
        self.assertIn('Check and rewrite', o.calls[1][1][-1]['content'])
        self.assertEqual(meta['fallback'], 0)
        got, meta = realistic.plan_scenes(Ollama([door] + GOOD[1:]), 'm', DOC, 'cyber', 4, topic=CVE_TOPIC)
        self.assertEqual((got[0]['source'], meta['fallback']), ('fallback', 1))
        self.assertEqual(got[0]['subject'], realistic.tech_catalogue()['virtualization']['wide']['prompt'])

    def test_each_shot_once_and_different_views(self):
        banned = illustrate.forbidden_words(DOC)
        two_wide = [GOOD[0], dict(GOOD[1], shot='wide'), GOOD[2], GOOD[3]]
        self.assertIn('shot wide appears 2 times', ' '.join(realistic.scene3_set_problems(two_wide, banned,
                                                                                          realistic.SHOTS)))
        same = [GOOD[0], dict(GOOD[1], prompt=GOOD[0]['prompt']), GOOD[2], GOOD[3]]
        self.assertIn('four different views', ' '.join(realistic.scene3_set_problems(same, banned, realistic.SHOTS)))

    def test_scene_rules(self):
        banned = illustrate.forbidden_words(DOC)
        name = DOC['key_facts']['product'].split()[-1]
        for s, want in [(dict(GOOD[0], prompt='A rack with lights in a dark room and cables.'), 'write 60 to 100'),
                        (dict(GOOD[2], prompt=GOOD[2]['prompt'] + ' An administrator types.'), 'mentions a person'),
                        (dict(GOOD[0], prompt=GOOD[0]['prompt'] + ' The %s logo glows.' % name), 'names'),
                        (dict(GOOD[0], prompt=GOOD[0]['prompt'] + ' Rack 42.'), 'digit'),
                        (dict(GOOD[0], prompt='In ' + GOOD[0]['prompt']), 'begin with the main visible object'),
                        (dict(GOOD[0], prompt=GOOD[0]['prompt'] + ' Scaffolding stands beside it.'), 'symbolic'),
                        (dict(GOOD[0], light='a construction lamp'), 'symbolic')]:
            self.assertIn(want, ' '.join(realistic.scene3_problems(s, banned)), s['prompt'][-40:])
        ok = dict(GOOD[2], prompt=GOOD[2]['prompt'] + ' One screen shows an admin panel, another terminal windows '
                                                      'under cable ladders.')
        self.assertEqual(realistic.scene3_problems(ok, banned), [])      # real screens and cable ladders are fine

    def test_failed_call_gives_the_catalogue_of_the_guessed_type(self):
        got, meta = realistic.plan_scenes(Ollama(fail=True), 'm', DOC, 'cyber', 4, topic=CVE_TOPIC,
                                          context_keys=['drupal-core'])
        self.assertEqual((meta['outcome'], meta['fallback'], meta['product_type']), ('TimeoutError', 4, 'web_cms'))
        self.assertEqual([s['setting'] for s in got], ['web_cms/%s' % sh for sh in realistic.SHOTS])
        self.assertTrue(got[2]['screens'])
        three, _m = realistic.plan_scenes(Ollama(fail=True), 'm', DOC, 'cyber', 3, topic=CVE_TOPIC)
        self.assertEqual([s['shot'] for s in three], list(realistic.SHOTS[:3]))

    def test_render_uses_the_technical_prompt(self):
        from test_illustrations import FakeComfy
        variants, _t = illustrate.run(Ollama(), 'm', FakeComfy([]), DOC, 'ab' * 32, 'cyber', 4, look='realistic',
                                      topic=CVE_TOPIC)
        self.assertIn('teal and magenta light', variants[0]['local']['prompt'])
        self.assertEqual(variants[0]['local']['setting'], 'virtualization/wide')
        self.assertEqual(variants[0]['local']['montage'], [])                 # realistic: never a montage


class Catalogue(unittest.TestCase):
    def test_every_type_has_four_clean_detailed_shots(self):
        cat = realistic.tech_catalogue()
        t = realistic.themes()
        for kind in list(t['types']) + ['iot']:
            self.assertEqual(sorted(cat[kind]), sorted(realistic.SHOTS), kind)
        for kind, shots in cat.items():
            for sh, x in shots.items():
                s = {'prompt': x['prompt'], 'light': x['light'], 'label': x['label'], 'alt': illustrate.ALTS[0]}
                self.assertEqual(realistic.scene3_problems(s, set()), [], (kind, sh))
                self.assertIn('right half of the frame; the left two fifths', x['prompt'])
                self.assertIsNone(realistic.SYMBOLIC.search(x['prompt']), (kind, sh))
        n = len(realistic.EXAMPLE3.split())
        self.assertTrue(60 <= n <= 100)
        self.assertIn('(%d words)' % n, realistic.TECH_SYSTEM)


if __name__ == '__main__':
    unittest.main()
