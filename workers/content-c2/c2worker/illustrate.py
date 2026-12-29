"""Illustrations for one accepted document (c2-illustrations/1, STYLE.md).

Order on this one-GPU machine (text -> pictures):
  1. Gemma (already warm after the text) writes 3-4 scenes in the section style: a private label, an English subject for
     FLUX, an alt from the finite c2-alt/1 list and whether the scene shows monitors.
  2. Gemma is unloaded from video memory; ComfyUI (127.0.0.1 only) is started or reused.
  3. FLUX 3 Image Klein draws every scene (STYLE.md section 2); monitors are drawn chroma-key green and filled by the
     montage (STYLE.md section 3); every variant is exported as hero 1600x900 + social 1200x630 without metadata.
  4. ComfyUI frees its models (and stops if this worker started it); Gemma is warmed again, as after start-up.

Looks (config illustrations.style): realistic (default, realistic-v2: a realistic thriller-still background with
space for the VPS product plate on the left, scenes from the whole document, no montage; c2worker/realistic.py) or
cyberpunk (STYLE.md sections 1-8, below). Files are exported for the negotiated image profile (c2-illustrations/2:
2 MiB, normally no smoothing step; c2-illustrations/1: 1.5 MiB). The exact prompt sent to ComfyUI is kept locally.

Nothing here contains a fact: scenes are visual metaphors; any digit, quote, CVE id or name from the article is refused
and replaced by a fixed fallback scene. The scene label goes only to the private prepare body; the FLUX prompt and the
upsampler caption stay on this PC.
"""
import hashlib
import io
import re
import time
import uuid

import numpy as np
from PIL import Image

from . import ILLUSTRATIONS_POLICY, images, montage

CAPTION = 'Illustration: AI-generated'
ALTS = ('AI-generated illustration of a server room.', 'AI-generated illustration of a network.',
        'AI-generated illustration of a computer chip.', 'AI-generated illustration of a terminal.',
        'AI-generated abstract illustration.')
STYLES = ('cyber', 'ai_news')

# STYLE.md section 1 (prefix), section 8 (AI News palette), section 3 (chroma key), section 4 (keyboard)
PREFIX = ('Cinematic cyberpunk post-apocalypse, concept art, a still frame from a film. Richly detailed scene; neon magenta '
          'and teal light with amber accents; volumetric light beams through smoke and rain haze; high contrast without '
          'empty black areas; tactile materials: metal, glass, cables, rust, improvised hardware. Tense and driven, '
          'energetic, not sad. Composition: two to four large, clearly drawn main objects in the foreground and middle '
          'ground, rendered in crisp sharp focus with clean well-defined shapes; small details only far in the background, '
          'softly fading into haze, cinematic depth. Do not overload the frame with small clutter. Hands out of frame where '
          'possible. Screens show crisp glyphs, charts and interface blocks with no readable words, letters or numbers. '
          'Signs and billboards in the scene show only abstract glowing shapes and stripes, with no readable letters or '
          'numbers. No logos, no brand marks, no recognisable faces: any person is seen from behind, in profile in shadow, '
          'or wears a mask or respirator.')
PALETTE_CYBER = 'neon magenta and teal light with amber accents'
PALETTE_AI = ('dominant violet and electric purple neon light (lavender #B49CFF and electric purple #9B5CFF) with teal '
              'accents and only small warm amber highlights, little to no red')
SCREENS = 'Screens show crisp glyphs, charts and interface blocks with no readable words, letters or numbers.'
GREEN = ('Every monitor screen is a perfectly flat, uniform, featureless, bright chroma-key green (#00FF00) panel, filled '
         'edge to edge with the same flat green, with crisp straight screen edges and a dark bezel around each screen; '
         'nothing is drawn on the screens.')
KEYBOARD = ('A mechanical keyboard with blank keycaps that carry no letters or symbols at all, straight even rows of '
            'identical keys, soft underglow backlight, and a computer mouse beside it, at a slight angle; the nearest '
            'foreground is slightly out of focus.')
NO_MARKS = 'No logos, brand marks or lettering on any device.'
assert PALETTE_CYBER in PREFIX and SCREENS in PREFIX

# STYLE.md best examples (trial 3 / trial 5): used when Gemma's scenes are refused
FALLBACK = {
    'cyber': [
        ('abandoned server hall', 'An abandoned server hall: long rows of tall server racks with open doors, loose cables '
         'hanging from the ceiling, one large rack in the foreground glowing from inside.',
         ALTS[0], False),
        ('vault door with cables', 'A massive round vault door, half open, wrapped in thick improvised cables and glowing '
         'circuit boards; light spills out of the gap.', ALTS[4], False),
        ('night network of light', 'A dark city at night seen from above, its rooftops connected by a few thick glowing '
         'cables of light that meet in one large bright junction box in the middle ground.', ALTS[1], False),
        ('hacker desk', 'A hacker desk in a dim workshop: one large monitor seen almost frontally fills about a third of '
         'the frame, a smaller second monitor stands at its side; nobody sits at the desk.', ALTS[3], True),
    ],
    'ai_news': [
        ('AI compute hall', 'A vast AI compute cluster hall: long rows of tall GPU server racks glowing from inside, thick '
         'bundles of cables and cooling pipes overhead; one open rack in the foreground shows stacked glowing '
         'accelerator cards.', ALTS[0], False),
        ('accelerator chip close-up', 'Extreme close-up of a large AI accelerator chip on a rusty, scratched circuit board, '
         'its die glowing from within, copper traces and capacitors around it, dust and thin smoke in the light; the chip '
         'and board carry no markings or text.', ALTS[2], False),
        ('light brain above the city', 'A huge glowing brain-shaped neural network woven from luminous light threads floats '
         'above a neon city at night, one large clear form in the middle ground; a few thick beams of light connect it to '
         'the rooftops below.', ALTS[4], False),
        ('local AI desk', 'The desk of a local AI developer: a PC tower with a glass side panel shows a large graphics card '
         'glowing inside; next to it one large monitor seen almost frontally fills about a third of the frame, and a '
         'smaller second monitor stands at its side; nobody sits at the desk.', ALTS[3], True),
    ],
}

SCENE_SYSTEM = (
    'You are the art director of a cybersecurity news site. You suggest pictures for an article. The picture style is '
    'fixed elsewhere: cinematic cyberpunk post-apocalypse concept art. You only write WHAT is in the frame.\n'
    'Rules for every scene:\n'
    '- A visual metaphor of the topic (servers, networks, doors, locks, cables, chips, terminals, machines), never an '
    'illustration of a real event, a real company, product, person, place or attack.\n'
    '- No names of companies, products, people or places; no numbers or digits; no CVE identifiers; no quotation marks; '
    'no words, letters or text visible in the frame; no logos; no faces; no weapons, no blood.\n'
    '- Two to four large main objects, clear composition. One or two sentences in English, 25 to 60 words.\n'
    '- At most one scene may show computer monitors (screens=true). Then describe one large monitor seen almost '
    'frontally that fills about a third of the frame, at most one smaller second monitor, and nobody covering their '
    'corners. All other scenes: screens=false and no monitors.\n'
    '- label: three to six plain English words that name the scene for an editor.\n'
    '- alt: choose the closest item of the list; it must not claim anything about the article.\n'
    'Make the scenes clearly different from each other.')

SCENE_STYLE = {'cyber': 'Section: Cyber security. Neutral palette words are not needed.',
               'ai_news': 'Section: AI News. Prefer AI hardware, compute halls, chips and abstract neural forms.'}


def scene_schema(count):
    return {'type': 'object', 'additionalProperties': False, 'required': ['scenes'],
            'properties': {'scenes': {'type': 'array', 'minItems': count, 'maxItems': count, 'items': {
                'type': 'object', 'additionalProperties': False, 'required': ['label', 'subject', 'alt', 'screens'],
                'properties': {'label': {'type': 'string', 'minLength': 3, 'maxLength': 60},
                               'subject': {'type': 'string', 'minLength': 60, 'maxLength': 420},
                               'alt': {'enum': list(ALTS)},
                               'screens': {'type': 'boolean'}}}}}}


SCENE_PARAMETERS = {'num_ctx': 4096, 'temperature': 0.7, 'max_output_tokens': 900}

BANNED = re.compile(r'\d|["“”«»`]|\bcve\b|\bcwe\b|\bkev\b|%|https?:|www\.|\.com\b|@', re.I)
WORDS = re.compile(r"[A-Za-z][A-Za-z'-]+")
COMMON = {'the', 'a', 'an', 'and', 'of', 'in', 'on', 'for', 'to', 'with', 'by', 'from', 'at', 'as', 'is', 'are', 'its',
          'new', 'update', 'updates', 'fix', 'fixes', 'flaw', 'flaws', 'vulnerability', 'vulnerabilities', 'server',
          'servers', 'core', 'security', 'remote', 'code', 'attack', 'attacks', 'patch', 'patches', 'critical', 'access',
          'network', 'data', 'users', 'user', 'web', 'cloud', 'api', 'management'}


def forbidden_words(doc, extra=()):
    """Names that may not appear in a scene: every word of the product / vendor names (extra, key_facts.product) and
    the capitalised words of the headline and dek that do not start a sentence."""
    out = set()
    for name in [(doc.get('key_facts') or {}).get('product') or ''] + list(extra):
        out |= {w.lower() for w in WORDS.findall(name or '') if len(w) >= 3 and w.lower() not in COMMON}
    for text in (doc.get('headline_hook', ''), doc.get('dek', '')):
        for sentence in re.split(r'(?<=[.!?:])\s+', text or ''):
            for w in WORDS.findall(sentence)[1:]:
                if (w[0].isupper() or any(c.isupper() for c in w[1:])) and w.lower() not in COMMON and len(w) >= 3:
                    out.add(w.lower())
    return out


def scene_ok(scene, banned_words):
    for field in ('label', 'subject'):
        text = scene.get(field) or ''
        if not text.strip() or BANNED.search(text):
            return False
        if any(w.lower() in banned_words for w in WORDS.findall(text)):
            return False
    if scene.get('alt') not in ALTS or not isinstance(scene.get('screens'), bool):
        return False
    return 60 <= len(scene['subject']) <= 420 and 3 <= len(scene['label']) <= 60


def ask_scenes(ollama, model, doc, style, count=4, timeout_s=180, extra_names=()):
    """Gemma writes count scenes. Returns (scenes, meta). Refused / missing scenes are replaced by STYLE.md fallbacks,
    and at most one scene keeps screens=true."""
    if style not in STYLES:
        raise ValueError('section_style')
    article = {'headline': doc.get('headline_hook', ''), 'dek': doc.get('dek', ''),
               'what_happened': ' '.join(re.sub(r'\[\d+\]', '', p) for p in (doc.get('what_happened') or [])[:2])}
    user = ('%s\nWrite exactly %d scenes for this article. Article (for the topic only; do not copy names or numbers):\n'
            'Headline: %s\nDek: %s\nSummary: %s' % (SCENE_STYLE[style], count, article['headline'], article['dek'],
                                                    article['what_happened']))
    meta = {'duration_ms': 0, 'outcome': 'ok', 'refused': 0, 'fallback': 0}
    got = []
    t0 = time.monotonic()
    try:
        value, _raw, _m = ollama.chat(model, [{'role': 'system', 'content': SCENE_SYSTEM}, {'role': 'user', 'content': user}],
                                      SCENE_PARAMETERS, scene_schema(count), timeout_s)
        got = list(value.get('scenes') or [])
    except Exception as e:  # noqa: BLE001 - any failure falls back to fixed scenes, text is never redone
        meta['outcome'] = getattr(e, 'outcome', type(e).__name__)
    meta['duration_ms'] = int((time.monotonic() - t0) * 1000)
    banned = forbidden_words(doc, extra_names)
    out, screens_used, labels = [], False, set()
    for s in got[:count]:
        if not scene_ok(s, banned) or s['label'].lower() in labels or (s['screens'] and screens_used):
            meta['refused'] += 1
            continue
        screens_used = screens_used or s['screens']
        labels.add(s['label'].lower())
        out.append({'label': s['label'].strip(), 'subject': s['subject'].strip(), 'alt': s['alt'],
                    'screens': s['screens'], 'source': 'gemma'})
    for label, subject, alt, screens in FALLBACK[style]:
        if len(out) >= count:
            break
        if label in labels or (screens and screens_used):
            continue
        screens_used = screens_used or screens
        labels.add(label)
        out.append({'label': label, 'subject': subject, 'alt': alt, 'screens': screens, 'source': 'fallback'})
        meta['fallback'] += 1
    return out, meta


def flux_prompt(scene, style):
    prefix = PREFIX if style == 'cyber' else PREFIX.replace(PALETTE_CYBER, PALETTE_AI)
    subject = scene['subject']
    if scene['screens']:
        prefix = prefix.replace(SCREENS, GREEN)
        subject = '%s %s %s' % (subject, KEYBOARD, NO_MARKS)
    return '%s %s' % (subject, prefix)


def seeds(document_sha256, index):
    base = int(hashlib.sha256(('c2-illustrations/1:' + document_sha256).encode('ascii')).hexdigest()[:8], 16)
    return base + 2 * index, base + 2 * index + 1


def render(comfy, scenes, style, document_sha256, prefer='image/webp', on_image=None, look='cyberpunk',
           policy=ILLUSTRATIONS_POLICY, check=None):
    """Draws every scene with a started Comfy client; returns variants (without network ids) and per-image timings."""
    from . import realistic
    check = check or realistic.plate_check
    variants = []
    deck = montage.ScreenDeck(style, seeds(document_sha256, 0)[0])     # one deck per article: no repeat until all used
    for i, scene in enumerate(scenes):
        seed, up_seed = seeds(document_sha256, i)
        prompt = scene['prompt'] if scene.get('prompt') else (realistic.flux_prompt_tech(scene, style) if scene.get('shot') else realistic.flux_prompt(scene, style)) \
            if look == 'realistic' else flux_prompt(scene, style)
        t0 = time.monotonic()
        png, caption = comfy.generate(prompt, seed, up_seed)
        im = Image.open(io.BytesIO(png))
        im.load()
        plate = None
        if look == 'realistic':
            # the left 45 % carries the VPS plate: too bright or busy there -> drawn once more with another seed; the
            # calmer of the two frames is kept
            ok, m = check(im)
            plate = {'first': m, 'redrawn': False, 'ok': ok}
            if not ok:
                seed2, up2 = seed + realistic.REDRAW_SEED, up_seed + realistic.REDRAW_SEED
                png2, caption2 = comfy.generate(prompt, seed2, up2)
                im2 = Image.open(io.BytesIO(png2))
                im2.load()
                ok2, m2 = check(im2)
                plate.update(redrawn=True, second=m2, ok=ok2)
                if m2['score'] < m['score']:
                    im, caption, seed, up_seed = im2, caption2, seed2, up2
                    plate['kept'] = 'second'
                else:
                    plate['kept'] = 'first'
        t1 = time.monotonic()
        # cyberpunk: monitors of a screens scene get the montage; a stray green panel elsewhere never reaches a file
        # either. realistic: no montage at all (screens stay out of focus, as drawn)
        report = []
        if look != 'realistic':
            green = int(montage.green_mask(np.asarray(im.convert('RGB'))).sum())
            if scene['screens'] or green > 0.002 * im.size[0] * im.size[1]:
                im, report = montage.composite(im, style, seed, deck)
        pair = images.export_pair(im, prefer, policy)
        t2 = time.monotonic()
        v = {'variant_id': str(uuid.uuid4()), 'section_style': style, 'scene': scene['label'][:500], 'alt': scene['alt'],
             'caption': CAPTION, 'hero': pair['hero'], 'social': pair['social'],
             'local': {'seed': seed, 'upsampler_seed': up_seed, 'subject': scene['subject'], 'source': scene['source'],
                       'look': look, 'scene_type': scene.get('scene_type'), 'setting': scene.get('setting'),
                       'why_matches_article': scene.get('why_matches_article'), 'policy': policy, 'plate': plate,
                       'screens': scene['screens'], 'montage': [{k: r[k] for k in r if k != 'quad'} for r in report],
                       'prompt': prompt, 'upsampler': bool(caption), 'upsampler_caption': caption,
                       'flux_text': caption or prompt,
                       'ladder_steps': [pair['hero']['ladder_step'], pair['social']['ladder_step']],
                       'generate_s': round(t1 - t0, 1), 'post_s': round(t2 - t1, 1), 'full': im}}
        variants.append(v)
        if on_image:
            on_image(i, v)
    return variants


def illustration_view(doc):
    """The fields the scene prompts read, for both document formats. document/4 (news_brief) is returned unchanged;
    document/5 (news_story, protocol 2.4: hook + paragraph lists {text}) is mapped onto the same keys (pilot 6 #18:
    the scene step read document/4 keys only and failed with a TypeError after an accepted submit)."""
    if 'headline' in doc:                                 # document 8: one text for each place of the page
        return {'headline_hook': doc['headline'], 'dek': doc['subheadline'], 'what_happened': [*doc['what_happened'], *doc.get('explanation', [])], 'attack_steps': doc['steps'] or [{'title': '', 'text': t} for t in (doc['attack'], doc['attacker_gets']) if t],
                'why_it_matters': [doc['what_this_means']] if doc['what_this_means'] else [], 'what_to_do': [{'text': t} for t in doc['what_to_do']], 'unknowns': [doc['unknowns']] if doc['unknowns'] else [], 'about_product': doc['what_it_is']}
    if 'hook' not in doc or 'headline_hook' in doc:
        return doc
    def texts(key):
        v = doc.get(key) or []
        return [p.get('text', '') for p in v if isinstance(p, dict)] if isinstance(v, list) else []
    wtm = doc.get('what_this_means') or {}
    return {'headline_hook': doc.get('hook', ''), 'dek': '', 'what_happened': texts('what_happened'),
            'attack_steps': [{'title': '', 'text': t} for t in texts('how_attack_works')],
            'why_it_matters': [wtm.get('text', '')] if isinstance(wtm, dict) and wtm.get('text') else [],
            'what_to_do': [{'text': t} for t in texts('what_to_do') if '{{' not in t.strip()[:2]],
            'unknowns': texts('unknowns'), 'about_product': ' '.join(texts('what_it_is'))}


def run(ollama, model, comfy, doc, document_sha256, style='cyber', count=4, prefer='image/webp', extra_names=(),
        warm_after=True, look='cyberpunk', topic=None, policy=ILLUSTRATIONS_POLICY, context_keys=(), recent=()):
    """Text is done -> scenes (Gemma) -> unload Gemma -> ComfyUI -> FLUX + montage + export -> free ComfyUI -> warm Gemma.
    Returns (variants, timings)."""
    if not 3 <= count <= 4:
        raise ValueError('count')
    doc = illustration_view(doc)
    t = {}
    t0 = time.monotonic()
    if look == 'realistic':
        from . import realistic
        scenes, meta = realistic.plan_scenes(ollama, model, doc, style, count, topic=topic, extra_names=extra_names,
                                             context_keys=context_keys, recent=recent)
    else:
        scenes, meta = ask_scenes(ollama, model, doc, style, count, extra_names=extra_names)
    t['scenes_s'] = round(time.monotonic() - t0, 1)
    t['scenes'] = meta
    t1 = time.monotonic()
    ollama.unload(model)
    t['gemma_unload_s'] = round(time.monotonic() - t1, 1)
    try:
        t['comfy_start_s'] = round(comfy.start(), 1)
        t2 = time.monotonic()
        variants = render(comfy, scenes, style, document_sha256, prefer, look=look, policy=policy)
        t['images_s'] = round(time.monotonic() - t2, 1)
        if look == 'realistic':
            t['plate_redraws'] = sum(1 for v in variants if (v['local'].get('plate') or {}).get('redrawn'))
    finally:
        t3 = time.monotonic()
        comfy.stop()
        t['comfy_stop_s'] = round(time.monotonic() - t3, 1)
        if warm_after:
            t4 = time.monotonic()
            try:
                ollama.warm(model)
            except Exception:  # noqa: BLE001 - the next text job warms again; reported in timings
                t['gemma_warm_failed'] = True
            t['gemma_warm_s'] = round(time.monotonic() - t4, 1)
    t['total_s'] = round(time.monotonic() - t0, 1)
    return variants, t


def prepare_variants(variants):
    """The wire part of the variants (prepare body): no bytes, no prompt, no local data."""
    return [{'variant_id': v['variant_id'], 'section_style': v['section_style'], 'scene': v['scene'], 'alt': v['alt'],
             'caption': v['caption'],
             'hero': {k: v['hero'][k] for k in ('mime', 'width', 'height', 'bytes', 'sha256')},
             'social': {k: v['social'][k] for k in ('mime', 'width', 'height', 'bytes', 'sha256')}} for v in variants]


class Illustrator:
    """Step glue: draw once (files + encrypted manifest stay local), upload as often as needed without redrawing."""

    def __init__(self, ollama, model, comfy, uploader, store, style='cyber', count=4, prefer='image/webp',
                 look='realistic'):
        from .realistic import LOOKS
        if style not in STYLES or not 3 <= count <= 4 or look not in LOOKS:
            raise ValueError('illustrations config')
        self.look = look
        self.ollama, self.model, self.comfy = ollama, model, comfy
        self.uploader, self.store = uploader, store
        self.style, self.count, self.prefer = style, count, prefer

    def policy(self):
        return getattr(getattr(self.uploader, 't', None), 'image_policy', ILLUSTRATIONS_POLICY)

    def make(self, job_id, version, doc, document_sha256, extra_names=(), topic=None, context_keys=()):
        policy = self.policy()
        cap = images.limit(policy)
        got = self.store.load_illustrations(job_id, version)
        if got is not None and got[1].get('document_sha256') == document_sha256 and \
                all(v[r]['bytes'] <= cap for v in got[0] for r in ('hero', 'social')):
            return got[0], dict(got[1]['timings'], reused_local_files=True)
        # (files drawn for the 2 MiB profile that no longer fit after the VPS fell back to 1.5 MiB are drawn again)
        from .realistic import recent_settings
        history = self.store.scene_history() if hasattr(self.store, 'scene_history') else []
        variants, timings = run(self.ollama, self.model, self.comfy, doc, document_sha256, self.style, self.count,
                                self.prefer, extra_names, look=self.look, topic=topic, policy=policy,
                                context_keys=context_keys, recent=recent_settings(history, job_id))
        if self.look == 'realistic' and hasattr(self.store, 'put_scene_history'):
            # local history: the next articles are not offered these settings (one entry per job, last ten kept)
            entry = {'job_id': job_id, 'product_type': timings.get('scenes', {}).get('product_type'),
                     'settings': [v['local'].get('setting') for v in variants]}
            self.store.put_scene_history([h for h in history if h.get('job_id') != job_id][-9:] + [entry])
        self.keep(job_id, version, document_sha256, variants, timings, policy)
        return variants, timings

    def keep(self, job_id, version, document_sha256, variants, timings, policy):
        """The drawn files and what is known about them, for a repeated upload."""
        manifest = {'document_sha256': document_sha256, 'timings': timings, 'policy': policy, 'look': self.look,
                    'variants': [{k: v[k] for k in ('variant_id', 'section_style', 'scene', 'alt', 'caption')} |
                                 {'hero': {k: v['hero'][k] for k in ('mime', 'width', 'height', 'bytes', 'sha256')},
                                  'social': {k: v['social'][k] for k in ('mime', 'width', 'height', 'bytes', 'sha256')},
                                  'local': {k: v['local'][k] for k in v['local'] if k != 'full'}}
                                 for v in variants]}
        self.store.save_illustrations(job_id, version, variants, manifest)

    def upload(self, job_id, version, document_sha256, variants):
        return self.uploader.upload(job_id, version, document_sha256, variants)
