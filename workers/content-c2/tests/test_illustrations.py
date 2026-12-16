"""c2-illustrations/1 on the worker side: scenes, FLUX prompt, VRAM order, montage, export, upload with recovery."""
import io
import json
import unittest

import numpy as np
from PIL import Image, ImageDraw

from helpers import CYCLE, SCHEMAS, Env, make_store

from c2worker import illustrate, images, montage
from c2worker.illustrations import Uploader, UploadFailed
from c2worker.jsonutil import sha256_jcs
from c2worker.transport import Transport
from c2worker.vault import Secret

DOC = CYCLE['complete']['result']['document']


class Clock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


def green_scene(size=(2432, 1280), quads=((300, 200, 1300, 800), (1500, 300, 1900, 600)), seed=1):
    """A smooth synthetic frame (gradient + a few shapes; real FLUX frames are far from white noise)."""
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:size[1], 0:size[0]]
    arr = np.stack([(xx * 120 // size[0]), (yy * 90 // size[1]) + 20, ((xx + yy) * 100 // (size[0] + size[1])) + 40],
                   axis=-1).astype('uint8')
    im = Image.fromarray(arr)
    d0 = ImageDraw.Draw(im)
    for _ in range(6):
        x, y = int(rng.integers(0, size[0])), int(rng.integers(0, size[1]))
        d0.ellipse((x, y, x + size[0] // 8, y + size[1] // 8), fill=(200, 40, 160))
    d = ImageDraw.Draw(im)
    for q in quads:
        d.rectangle(q, fill=(0, 255, 0))
    return im


def dark_left(im, part=0.47):
    """The frame with its left part a plain dark wall (what a good realistic frame leaves for the plate)."""
    im = im.convert('RGB').copy()
    ImageDraw.Draw(im).rectangle((0, 0, int(im.width * part), im.height), fill=(14, 15, 20))
    return im


def png_bytes(im):
    buf = io.BytesIO()
    im.save(buf, format='PNG')
    return buf.getvalue()


class FakeComfy:
    def __init__(self, log, green=False):
        self.log = log
        self.green = green
        self.prompts = []

    def start(self):
        self.log.append('comfy.start')
        return 0.1

    def generate(self, prompt, seed, upsampler_seed):
        self.log.append('comfy.generate')
        self.prompts.append(prompt)
        im = green_scene(seed=seed) if 'chroma-key green' in prompt else green_scene(quads=(), seed=seed)
        if 'negative space on the left' in prompt:              # realistic: FLUX keeps the plate side dark and calm
            im = dark_left(im)
        return png_bytes(im), 'caption'

    def stop(self):
        self.log.append('comfy.stop')


class SceneOllama:
    def __init__(self, log, scenes=None, fail=False):
        self.log = log
        self.scenes = scenes
        self.fail = fail

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        self.log.append('ollama.chat')
        if self.fail:
            raise TimeoutError()
        return {'scenes': self.scenes}, '', {}

    def unload(self, model):
        self.log.append('ollama.unload')

    def warm(self, model, timeout_s=600):
        self.log.append('ollama.warm')
        return 1


GOOD = [
    {'label': 'open server rack', 'subject': 'A tall open server rack in a flooded hall, thick cables pouring out of it '
     'like vines, one glowing junction box in front.', 'alt': illustrate.ALTS[0], 'screens': False},
    {'label': 'cracked padlock', 'subject': 'A huge rusty padlock hanging on a chain-link fence of fibre cables, its '
     'shackle cracked open and glowing from inside.', 'alt': illustrate.ALTS[4], 'screens': False},
    {'label': 'operator desk', 'subject': 'An operator desk in a dim bunker: one large monitor seen almost frontally fills '
     'a third of the frame, a smaller second monitor beside it; nobody sits there.', 'alt': illustrate.ALTS[3],
     'screens': True},
    {'label': 'glowing chip', 'subject': 'Close-up of a large processor chip on a scratched board, a thin crack of light '
     'running across it, smoke drifting in the beams.', 'alt': illustrate.ALTS[2], 'screens': False},
]


class Scenes(unittest.TestCase):
    def test_good_scenes_are_kept(self):
        got, meta = illustrate.ask_scenes(SceneOllama([], GOOD), 'm', DOC, 'cyber', 4)
        self.assertEqual([s['source'] for s in got], ['gemma'] * 4)
        self.assertEqual((meta['refused'], meta['fallback']), (0, 0))

    def test_facts_names_and_second_screen_scene_are_refused(self):
        name = DOC['key_facts']['product'].split()[-1]          # 'Orchestra' of 'Xen Orchestra'
        bad = [dict(GOOD[0], subject=GOOD[0]['subject'] + ' Version 11 glows.'),
               dict(GOOD[1], subject='A %s server tower, cables around it, glowing door in the haze behind it all.' % name),
               dict(GOOD[2]), dict(GOOD[2], label='second desk')]
        got, meta = illustrate.ask_scenes(SceneOllama([], bad), 'm', DOC, 'cyber', 4)
        self.assertEqual(len(got), 4)
        self.assertEqual(meta['refused'], 3)
        self.assertEqual(sum(s['screens'] for s in got), 1)
        for s in got:
            self.assertIsNone(illustrate.BANNED.search(s['subject']))
            self.assertIn(s['alt'], illustrate.ALTS)

    def test_model_failure_gives_style_fallbacks(self):
        for style in illustrate.STYLES:
            got, meta = illustrate.ask_scenes(SceneOllama([], fail=True), 'm', DOC, style, 3)
            self.assertEqual((len(got), meta['fallback'], meta['outcome']), (3, 3, 'TimeoutError'))

    def test_prompt_follows_style_md(self):
        plain, desk = GOOD[0], GOOD[2]
        p = illustrate.flux_prompt(plain, 'cyber')
        self.assertTrue(p.startswith(plain['subject']) and illustrate.PALETTE_CYBER in p and illustrate.SCREENS in p)
        p = illustrate.flux_prompt(plain, 'ai_news')
        self.assertIn(illustrate.PALETTE_AI, p)
        self.assertNotIn(illustrate.PALETTE_CYBER, p)
        p = illustrate.flux_prompt(desk, 'cyber')
        self.assertIn(illustrate.GREEN, p)
        self.assertIn(illustrate.KEYBOARD, p)
        self.assertNotIn(illustrate.SCREENS, p)

    def test_seeds_are_deterministic_and_distinct(self):
        a = [illustrate.seeds('ab' * 32, i) for i in range(4)]
        self.assertEqual(a, [illustrate.seeds('ab' * 32, i) for i in range(4)])
        self.assertEqual(len({x for pair in a for x in pair}), 8)


class Pipeline(unittest.TestCase):
    def test_vram_order_text_then_pictures_then_text_model_back(self):
        log = []
        variants, t = illustrate.run(SceneOllama(log, GOOD), 'gemma4:31b', FakeComfy(log), DOC, 'cd' * 32, 'cyber', 4)
        self.assertEqual(log, ['ollama.chat', 'ollama.unload', 'comfy.start'] + ['comfy.generate'] * 4 +
                         ['comfy.stop', 'ollama.warm'])
        self.assertEqual(len(variants), 4)
        for k in ('scenes_s', 'gemma_unload_s', 'comfy_start_s', 'images_s', 'comfy_stop_s', 'gemma_warm_s', 'total_s'):
            self.assertIn(k, t)
        desk = variants[2]
        self.assertTrue(desk['local']['screens'])
        self.assertEqual(sum(1 for r in desk['local']['montage'] if 'inserted' in r), 2)
        for v in variants:
            for r, (w, h) in (('hero', images.HERO), ('social', images.SOCIAL)):
                f = v[r]
                images.check(f['data'], f['mime'], w, h, f['sha256'])
                self.assertLessEqual(f['bytes'], images.MAX_BYTES)
                im = Image.open(io.BytesIO(f['data'])).convert('RGB')
                self.assertEqual(int(montage.green_mask(np.asarray(im)).sum()), 0)
        body = illustrate.prepare_variants(variants)
        self.assertNotIn('data', json.dumps(body))
        self.assertNotIn('local', body[0])

    def test_comfy_failure_still_frees_and_warms(self):
        log = []

        class Broken(FakeComfy):
            def generate(self, *a):
                raise RuntimeError('boom')
        with self.assertRaises(RuntimeError):
            illustrate.run(SceneOllama(log, GOOD), 'm', Broken(log), DOC, 'cd' * 32, 'cyber', 3)
        self.assertEqual(log[-2:], ['comfy.stop', 'ollama.warm'])


class Montage(unittest.TestCase):
    def test_screens_filled_no_green_left_max_four(self):
        quads = [(100 + i * 450, 200, 500 + i * 450, 500) for i in range(5)]
        out, report = montage.composite(green_scene(quads=quads), 'cyber', 1)
        self.assertEqual(sum(1 for r in report if 'inserted' in r), 4)
        self.assertEqual(int(montage.green_mask(np.asarray(out)).sum()), 0)

    def test_hidden_corners_become_dark_panel(self):
        im = green_scene(quads=((400, 300, 1400, 900),))
        d = ImageDraw.Draw(im)
        d.polygon([(400, 300), (1400, 300), (400, 900)], fill=(30, 30, 30))   # half of the screen covered
        out, report = montage.composite(im, 'ai_news', 2)
        self.assertEqual(int(montage.green_mask(np.asarray(out)).sum()), 0)


class MontageNested(unittest.TestCase):
    def test_green_patch_inside_a_filled_screen_is_not_a_second_screen(self):
        im = green_scene(quads=((300, 200, 1500, 900),))
        ImageDraw.Draw(im).rectangle((700, 400, 1000, 600), fill=(10, 10, 10))   # a dark sticker splits the panel
        ImageDraw.Draw(im).rectangle((750, 450, 950, 550), fill=(0, 255, 0))     # green again inside it
        out, report = montage.composite(im, 'cyber', 3)
        self.assertEqual(sum(1 for r in report if 'inserted' in r), 1)
        self.assertEqual(int(montage.green_mask(np.asarray(out)).sum()), 0)


class Letterbox(unittest.TestCase):
    def test_black_bars_are_trimmed_before_export(self):
        im = green_scene(quads=())
        ImageDraw.Draw(im).rectangle((0, 0, im.size[0], 119), fill=(0, 0, 0))
        ImageDraw.Draw(im).rectangle((0, im.size[1] - 120, im.size[0], im.size[1]), fill=(3, 3, 3))
        self.assertEqual(images.trim_letterbox(im).size, (im.size[0], im.size[1] - 240))
        hero = images.fit(im, images.HERO)
        top = np.asarray(hero.convert('L'))[:5].max()
        self.assertGreater(int(top), 14)
        plain = green_scene(quads=())
        self.assertEqual(images.trim_letterbox(plain).size, plain.size)


class Export(unittest.TestCase):
    def test_pair_sizes_mime_cap_no_metadata(self):
        im = green_scene(quads=())
        im.info['exif'] = b'Exif\x00\x00junk'
        pair = images.export_pair(im)
        self.assertEqual(set(pair), {'hero', 'social'})
        for name, f in pair.items():
            self.assertEqual(f['mime'], 'image/webp')
            self.assertNotIn(b'EXIF', f['data'])
            self.assertNotIn(b'XMP ', f['data'])
            self.assertNotIn(b'ICCP', f['data'])
        png = images.export_pair(im, 'image/png')
        self.assertEqual(png['hero']['mime'], 'image/png')


def fake_variants(n=3, style='cyber'):
    out = []
    for i in range(n):
        pair = images.export_pair(green_scene(quads=(), seed=i, size=(800, 450)))
        out.append({'variant_id': '00000000-0000-4000-8000-%012d' % (i + 1), 'section_style': style,
                    'scene': 'synthetic scene %d' % i, 'alt': illustrate.ALTS[i % 5], 'caption': illustrate.CAPTION,
                    'hero': pair['hero'], 'social': pair['social']})
    return out


class Upload(unittest.TestCase):
    """Uploader against the local mock (real HTTP on 127.0.0.1)."""

    def setUp(self):
        self.env = Env()
        self.clock = Clock()
        self.t = Transport('local-mock', self.env.origin, self.env.worker_id, self.env.key_id, Secret(self.env.token),
                           self.env.basic_user, Secret(self.env.basic_secret), SCHEMAS, sleep=self.clock.sleep,
                           monotonic=self.clock.monotonic)
        # an accepted draft version 1 for job 1 (as after complete)
        self.doc = DOC
        j = self.env.mock.jobs[1]
        j['versions'].append({'document': self.doc})
        j['state'] = 'draft_ready'
        self.sha = sha256_jcs(self.doc)
        self.events = []
        self.up = Uploader(self.t, SCHEMAS, clock=self.env.mock.now, log=lambda e, **kw: self.events.append((e, kw)))

    def tearDown(self):
        self.env.close()

    def test_happy_path_ready_with_matching_receipts(self):
        vs = fake_variants(4)
        r = self.up.upload(1, 1, self.sha, vs)
        self.assertEqual((r['state'], r['batches'], r['puts'], r['reprepared']), ('ready', 1, 8, 0))
        self.assertEqual({(x['variant_id'], x['rendition']) for x in r['receipts']},
                         {(v['variant_id'], k) for v in vs for k in ('hero', 'social')})
        kinds = [k for k, _ in self.env.mock.image_log]
        self.assertEqual(kinds, ['prepare'] + ['put'] * 8 + ['commit'])
        self.assertTrue(all(st == 201 for k, st in self.env.mock.image_log if k == 'put'))
        b = self.env.mock.batches[r['batch_id']]
        self.assertEqual(b['state'], 'ready')
        self.assertTrue(all(v['scene'].startswith('synthetic') for v in b['variants']))   # private label only
        self.assertNotIn('batch_token', json.dumps(self.events))
        self.assertNotIn('token', json.dumps(r))

    def test_refused_token_reprepares_same_batch_and_continues(self):
        self.env.mock.image_inject.append(('put', 'WORKER_FORBIDDEN'))
        r = self.up.upload(1, 1, self.sha, fake_variants(3))
        self.assertEqual((r['state'], r['batches'], r['reprepared']), ('ready', 1, 1))
        self.assertEqual(len(self.env.mock.batches), 1)
        prepares = [st for k, st in self.env.mock.image_log if k == 'prepare']
        self.assertEqual(prepares, [201, 200])               # idempotent retry: same batch, rotated token

    def test_old_token_is_invalid_after_rotation(self):
        vs = fake_variants(3)
        body = self.up.prepare_body(1, 1, self.sha, vs, self.t.image_policy)
        _s, first = self.t.image_call('illustrations/prepare', body)
        _s, second = self.t.image_call('illustrations/prepare', body)
        self.assertEqual(first['batch_id'], second['batch_id'])
        self.assertNotEqual(first['batch_token'], second['batch_token'])
        self.assertEqual(first['expires_at'], second['expires_at'])
        from c2worker.transport import AuthFailure
        with self.assertRaises(AuthFailure):
            self.t.image_put(first['batch_id'], vs[0]['variant_id'], 'hero', vs[0]['hero']['data'], vs[0]['hero']['mime'],
                             vs[0]['hero']['sha256'], first['batch_token'])

    def test_expired_batch_gives_new_batch_from_same_files(self):
        self.env.mock.image_inject.append(('put', 'IMAGE_BATCH_EXPIRED'))
        vs = fake_variants(3)
        r = self.up.upload(1, 1, self.sha, vs)
        self.assertEqual((r['state'], r['batches']), ('ready', 2))
        self.assertEqual(len(self.env.mock.batches), 2)
        self.assertNotEqual(r['variant_ids'], [v['variant_id'] for v in vs])     # new ids, same bytes
        b = self.env.mock.batches[r['batch_id']]
        self.assertEqual(sorted(x['original_sha256'] for x in b['receipts'].values()),
                         sorted(v[k]['sha256'] for v in vs for k in ('hero', 'social')))

    def test_local_expiry_check_avoids_late_put(self):
        self.env.mock.batch_ttl = 60                          # less than the safety margin: never PUT into it
        with self.assertRaises(UploadFailed) as c:
            self.up.upload(1, 1, self.sha, fake_variants(3))
        self.assertEqual((c.exception.code, c.exception.batches), ('IMAGE_BATCH_LIMIT', 3))
        self.assertEqual(sum(1 for k, _ in self.env.mock.image_log if k == 'put'), 0)

    def test_slot_conflict_new_batch_and_limit_of_three(self):
        for _ in range(3):
            self.env.mock.image_inject.append(('put', 'IMAGE_SLOT_CONFLICT'))
        with self.assertRaises(UploadFailed) as c:
            self.up.upload(1, 1, self.sha, fake_variants(3))
        self.assertEqual((c.exception.code, c.exception.batches), ('IMAGE_BATCH_LIMIT', 3))

    def test_final_refusals_keep_local_files(self):
        for code in ('DRAFT_NOT_READY', 'ILLUSTRATION_DISABLED', 'IMAGE_METADATA'):
            kind = 'put' if code == 'IMAGE_METADATA' else 'prepare'
            self.env.mock.image_inject.append((kind, code))
            with self.assertRaises(UploadFailed) as c:
                self.up.upload(1, 1, self.sha, fake_variants(3))
            self.assertEqual(c.exception.code, code)

    def test_changed_document_is_input_changed(self):
        with self.assertRaises(UploadFailed) as c:
            self.up.upload(1, 1, 'ef' * 32, fake_variants(3))
        self.assertEqual(c.exception.code, 'INPUT_CHANGED')

    def test_local_file_change_is_detected_before_upload(self):
        vs = fake_variants(3)
        vs[1]['social'] = dict(vs[1]['social'], data=vs[1]['social']['data'][:-1] + bytes([vs[1]['social']['data'][-1] ^ 1]))
        with self.assertRaises(UploadFailed) as c:
            self.up.upload(1, 1, self.sha, vs)
        self.assertEqual(c.exception.code, 'LOCAL_FILE_CHANGED')

    def test_mock_rejects_metadata_and_wrong_hash(self):
        vs = fake_variants(3)
        body = self.up.prepare_body(1, 1, self.sha, vs, self.t.image_policy)
        _s, p = self.t.image_call('illustrations/prepare', body)
        from c2worker.transport import ApiError
        with self.assertRaises(ApiError) as c:
            self.t.image_put(p['batch_id'], vs[0]['variant_id'], 'hero', vs[1]['hero']['data'], 'image/webp',
                             vs[0]['hero']['sha256'], p['batch_token'])
        self.assertEqual(c.exception.code, 'IMAGE_HASH')

    def test_batch_uses_profile_2_on_every_image_request(self):
        r = self.up.upload(1, 1, self.sha, fake_variants(3))
        self.assertEqual(r['state'], 'ready')
        self.assertEqual(self.env.mock.batches[r['batch_id']]['policy'], 'c2-illustrations/2')
        image = [a for route, a in self.env.mock.policy_log if route and route.startswith('illustrations/')]
        self.assertEqual(set(image), {'c2-illustrations/2'})

    def test_profile_1_batch_and_local_limit(self):
        self.t.image_policy = 'c2-illustrations/1'
        r = self.up.upload(1, 1, self.sha, fake_variants(3))
        self.assertEqual(self.env.mock.batches[r['batch_id']]['policy'], 'c2-illustrations/1')
        vs = fake_variants(3)
        vs[0]['hero'] = dict(vs[0]['hero'], bytes=1572865)              # drawn for profile 2, VPS now on profile 1
        n = len(self.env.mock.image_log)
        with self.assertRaises(UploadFailed) as c:
            self.up.upload(1, 1, self.sha, vs)
        self.assertEqual(c.exception.code, 'IMAGE_PROFILE_LIMIT')
        self.assertEqual(len(self.env.mock.image_log), n)                 # refused before any request

    def test_a_batch_cannot_be_reopened_through_the_other_profile(self):
        vs = fake_variants(3)
        body = self.up.prepare_body(1, 1, self.sha, vs, 'c2-illustrations/2')
        _s, p = self.t.image_call('illustrations/prepare', body)
        from c2worker.transport import ApiError
        with self.assertRaises(ApiError) as c:
            self.t.image_put(p['batch_id'], vs[0]['variant_id'], 'hero', vs[0]['hero']['data'], vs[0]['hero']['mime'],
                             vs[0]['hero']['sha256'], p['batch_token'], policy='c2-illustrations/1')
        self.assertEqual(c.exception.status, 426)

    def test_prepare_with_freeform_alt_is_refused_locally(self):
        vs = fake_variants(3)
        vs[0]['alt'] = 'Screenshot of the exploited server.'
        with self.assertRaises(UploadFailed) as c:
            self.up.upload(1, 1, self.sha, vs)
        self.assertEqual(c.exception.code, 'PREPARE_SCHEMA')


class LocalFiles(unittest.TestCase):
    def test_saved_files_reload_and_tamper_detected(self):
        store = make_store()
        vs = fake_variants(3)
        store.save_illustrations(7, 2, vs, {'document_sha256': 'aa' * 32, 'timings': {},
                                             'variants': [{k: v[k] for k in ('variant_id', 'section_style', 'scene', 'alt',
                                                                             'caption')} |
                                                          {r: {k: v[r][k] for k in ('mime', 'width', 'height', 'bytes',
                                                                                    'sha256')} for r in ('hero', 'social')}
                                                          for v in vs]})
        got, manifest = store.load_illustrations(7, 2)
        self.assertEqual([v['hero']['data'] for v in got], [v['hero']['data'] for v in vs])
        p = store.illustrations_dir(7, 2) / ('%s-hero.webp' % vs[0]['variant_id'])
        p.write_bytes(p.read_bytes()[:-1] + b'\x01')
        from c2worker.storage import StorageError
        with self.assertRaises(StorageError):
            store.load_illustrations(7, 2)


if __name__ == '__main__':
    unittest.main()


class StepIllustrate(unittest.TestCase):
    """claim -> generate -> verify -> submit -> illustrate -> notify through the local step API and the mock VPS."""

    def setUp(self):
        from test_stepapi import Steps
        self.env = Env()
        self.s = Steps(self.env)
        self.log = []
        up = Uploader(self.env.transport, SCHEMAS, clock=self.env.mock.now)
        self.ill = illustrate.Illustrator(SceneOllama(self.log, GOOD[:3]), 'gemma4:31b', FakeComfy(self.log), up,
                                          self.env.store, 'cyber', 3)
        self.s.runner.illustrator = self.ill
        self.s.runner.startup()

    def tearDown(self):
        self.s.close()
        self.env.close()

    def test_illustrate_after_submit_uploads_and_repeat_does_not_redraw(self):
        st, r = self.s('illustrate', job_id=1)
        self.assertEqual((st, r['error']['code']), (409, 'NO_JOB'))
        self.s('claim')
        self.s('generate', job_id=1)
        self.s('verify', job_id=1)
        st, r = self.s('illustrate', job_id=1)
        self.assertEqual((st, r['error']['code']), (409, 'STEP_ORDER'))
        self.assertEqual(self.s('submit', job_id=1)[1]['status'], 'sent')
        st, r = self.s('illustrate', job_id=1)
        self.assertEqual((st, r['status'], r['state'], r['variants'], r['files'], r['batches']),
                         (200, 'uploaded', 'ready', 3, 6, 1))
        text = json.dumps(r)
        for g in GOOD[:3]:
            self.assertNotIn(g['label'], text)                  # no scene in the step answer
            self.assertNotIn(g['subject'][:30], text)
        self.assertNotIn('token', text)
        self.assertEqual(self.log.count('comfy.generate'), 3)
        st, r2 = self.s('illustrate', job_id=1)
        self.assertEqual((st, r2['repeated'], self.log.count('comfy.generate')), (200, True, 3))
        b = self.env.mock.batches[r['batch_id']]
        self.assertEqual((b['state'], b['job_id'], b['version']), ('ready', 1, 1))

    def test_failed_upload_keeps_files_and_retry_reuses_them(self):
        self.s('claim')
        self.s('generate', job_id=1)
        self.s('verify', job_id=1)
        self.s('submit', job_id=1)
        self.env.mock.illustrations_enabled = False
        st, r = self.s('illustrate', job_id=1)
        self.assertEqual((st, r['status'], r['code']), (200, 'not_uploaded', 'ILLUSTRATION_DISABLED'))
        self.env.mock.illustrations_enabled = True
        st, r = self.s('illustrate', job_id=1)
        self.assertEqual((st, r['state']), (200, 'ready'))
        self.assertEqual(self.log.count('comfy.generate'), 3)        # drawn once, uploaded from local files

    def test_telegram_line_has_counts_only(self):
        from c2worker import telegram
        line = telegram.illustrations_line({'state': 'ready', 'variants': 4})
        self.assertIn('4', line)
        self.assertIn('редактор', line)
        self.assertIn('не загружены', telegram.illustrations_line({'state': 'not_uploaded', 'code': 'DRAFT_NOT_READY'}))


class StoryDocument(unittest.TestCase):
    """Pilot 6 #18: document/5 (news_story) reached the scene step after an accepted submit and failed with a
    TypeError (the scene prompt read document/4 keys only). Synthetic contract example only."""

    def test_story_view_feeds_both_scene_prompts(self):
        import json as _j
        from pathlib import Path
        from c2worker import realistic
        cyc = _j.loads(Path(__file__).resolve().parents[3].joinpath(
            'schemas', 'content-agent-c2', 'v2.4', 'example.story-cycle.json').read_text(encoding='utf-8'))
        story = cyc['complete']['result']['document']
        v = illustrate.illustration_view(story)
        self.assertEqual(v['headline_hook'], story['hook'])
        self.assertTrue(all(isinstance(p, str) for p in v['what_happened']))
        text, _facts = realistic.article_text(v)
        self.assertIn(story['what_happened'][0]['text'].split()[0], text)
        self.assertIs(illustrate.illustration_view(DOC), DOC)          # document/4 unchanged
        illustrate.forbidden_words(v, ['Xen Orchestra'])
