"""Realistic cover backgrounds, style realistic-v2 (STYLE.md section 9; owner decision 2026-12-12); scenes planned by
realistic-v3-tech (plan_scenes, end of this file; 2026-12-19: real technical shots only, STYLE.md section 1
palette); the v2 planner below is kept but no longer called by illustrate.run.

The cover is a realistic FLUX photograph used as the BACKGROUND; the VPS draws the product plate on top of it. So:
  * the main subject stands in the right half of the frame and the left ~45 % stays calm dark negative space for the
    plate (a dark wall, night sky or an out-of-focus background); after drawing, plate_check() measures the left 45 %
    and a frame that is too bright or too busy there is drawn once more with another seed;
  * every prompt carries the editorial thriller-still words and one concrete light source; illustration / art /
    painting / neon city / floating windows / hologram / cyberpunk / gas mask / respirator never appear;
  * no logos, brand names, readable text, numbers or signage; screens only out of focus with a blurred interface; no
    screen montage in this style.

Scenes come from the whole document: Gemma reads the full text + key facts and writes four scenes of the types place /
product / metaphor / person. The setting of every place / product / person scene is chosen FROM the list of the
article's product type in theme-map.json (data, not code; the type comes from the product context key, else from the
product name, ai_news always 'ai'); settings used by the last three articles are not offered (local history). At least
count-1 different settings of the list, exactly one metaphor (free setting 'metaphor_object'), person only for
articles about people (topic kinds incident, campaign, research: at most one, seen from behind, face never visible,
life-size scale), none for a product vulnerability. Prompt 20-55 words, main visible object first. Gemma checks and
rewrites its own scenes (the problems found by code are sent back, at most REWRITES times) before any picture is drawn;
what still breaks a rule is replaced by the list's own prompt of an unused setting (or a fixed metaphor).
"""
import base64
import io
import json
import re
import time
from pathlib import Path

import numpy as np
from PIL import Image

from . import illustrate

LOOKS = ('realistic', 'cyberpunk')
DEFAULT_LOOK = 'realistic'
TYPES = ('place', 'product', 'metaphor', 'person')
PEOPLE_TOPICS = ('incident', 'campaign', 'research')     # articles about people (campaign incl. phishing)
REWRITES = 2
HISTORY = 3                                              # settings of the last three articles are not offered
METAPHOR_SETTING = 'metaphor_object'

STYLE = ('Editorial photography, still from a cybersecurity thriller movie, shot on 35mm lens, shallow depth of field, '
         'natural film grain, moody cinematic lighting.')
COMPOSITION = ('Main subject on the right side of the frame, calm dark negative space on the left: the left part of '
               'the frame is a plain dark wall, night sky or soft out-of-focus background with nothing in it.')
LIGHT_AI = 'The light has a soft violet tint (lavender #B49CFF) mixed with cold white.'
NO_PEOPLE = 'No people, no human figures, no hands.'
PERSON = 'The person is seen from behind, face never visible, at life-size correct human scale.'
NO_MARKS = ('No logos, no brand names, no readable text, no numbers, no signage. Any screen is out of focus with a '
            'blurred interface.')
FORBIDDEN = re.compile(r'\b(illustrations?|art|artwork|digital painting|paintings?|painted|neon city|neon|floating windows?|'
                       r'holograms?|holographic|cyberpunk|gas masks?|respirators?|masks?|concept)\b', re.I)
PEOPLE_WORDS = re.compile(r'\b(person|people|man|men|woman|women|silhouettes?|figures?|administrators?|admins?|engineers?|'
                          r'hackers?|attackers?|developers?|someone|users?|workers?|operators?|hands?|faces?|staff|'
                          r'employees?|technicians?|editors?|journalists?|guards?|researchers?|analysts?)\b', re.I)
FIRST_WORD_BAD = {'in', 'at', 'on', 'inside', 'under', 'during', 'from', 'with', 'within', 'behind', 'through', 'across',
                  'there', 'this', 'it'}

# plate space (left 45 % of the frame, rows 9-91 %, measured on a 192x108 box-filtered grey copy so film grain does not
# count): mean brightness, 95th percentile (a bright object) and mean neighbour difference (edges of an object).
# Tuned on the realistic demo of 2026-12-12: the frames with racks / a lit wall / a cabinet edge in the plate area fail.
PLATE = {'width': 0.45, 'mean': 0.20, 'p95': 0.30, 'grad': 0.014}
REDRAW_SEED = 1000003

EXAMPLE = ('A heavy steel server room door left half open at night, a thin strip of cold light across the scratched '
           'concrete floor, a card reader with a dark display beside the frame, dust hanging in the still air.')

SYSTEM = (
    'You are the photo editor of a cybersecurity news site. You read the WHOLE article and plan realistic photographs '
    'that will be the background of its cover; the site lays a plate with the product name over the left side, so the '
    'left part of every frame stays empty and dark. Each scene has a scene_type:\n'
    '- place (at least one) and product (at least one): take the setting from the list of settings given with the '
    'article (setting = its id) and write the scene on the base of that setting, with details that fit this article.\n'
    '- metaphor (exactly one): a real object as a metaphor of the attack, shot as a photo, for example a site takeover '
    'as a server room door left wide open at night; a token or login flaw as a key card left in a reader; changes in a '
    'console as an empty admin chair with a red warning glowing on an out-of-focus screen. Its setting is '
    'metaphor_object, or a setting of the list.\n'
    '- person: only if the article type below allows it (articles about people: a campaign, phishing, an incident and '
    'the response, a researcher); the person is seen from behind, the face is never visible; setting from the list.\n'
    'Every scene uses a different setting.\n'
    'prompt: 25 to 45 words in English (20 is the minimum, under 20 is refused). Begin with the main visible object (a '
    'noun phrase, never with In, At, On or There), then three or four details: real textures and materials. Example of '
    'the right length (%d words): "%s"\n' % (len(EXAMPLE.split()), EXAMPLE) +
    'Do not describe the photographic style, the composition or the light in prompt; light is a separate field: ONE '
    'concrete light source (for example cold monitor glow in a dim room, fluorescent server room light, city light '
    'through blinds at night, sodium street lights). Without a person scene: no people at all. Never the words '
    'illustration, art, painting, neon, hologram, floating windows, cyberpunk, mask or respirator. No names of '
    'companies, products, people or places, no logos, no brand names, no readable text, no signage, no digits, no CVE '
    'identifiers, no quotation marks. Screens only out of focus with a blurred interface.\n'
    'label: three to six plain words for the editor. why_matches_article: one sentence that refers to what the article '
    'says. alt: the closest item of the list; it must not claim anything about the article.')

SCENE_PARAMETERS = {'num_ctx': 8192, 'temperature': 0.7, 'max_output_tokens': 2000}

_THEMES = None


def themes():
    global _THEMES
    if _THEMES is None:
        _THEMES = json.loads((Path(__file__).with_name('theme-map.json')).read_text(encoding='utf-8'))
    return _THEMES


def product_type(product=None, context_keys=(), section_style='cyber'):
    """The theme-map type of an article: ai_news -> ai; else the first mapped context key; else the first keyword
    found in the product name; else the default type."""
    t = themes()
    if section_style in t['section_types']:
        return t['section_types'][section_style]
    for k in context_keys or ():
        if k in t['contexts']:
            return t['contexts'][k]
    name = ' %s ' % re.sub(r'[^a-z0-9.+-]+', ' ', (product or '').lower())
    for kind, words in t['keywords']:
        if any(re.search(r'(?<![a-z0-9])%s(?![a-z0-9])' % re.escape(w), name) for w in words):
            return kind
    return t['default_type']


def offered_settings(ptype, recent=(), count=4):
    """The settings of the type minus those used by the recent articles; if fewer than count stay, the least recently
    used ones come back (recent: newest first)."""
    all_ = themes()['types'][ptype]
    used = [s for s in recent if s]
    out = [s for s in all_ if s['id'] not in used]
    for sid in reversed(used):                         # oldest first
        if len(out) >= count:
            break
        s = next((x for x in all_ if x['id'] == sid), None)
        if s is not None and s not in out:
            out.append(s)
    return out


def recent_settings(history, job_id=None, n=HISTORY):
    """Settings of the last n articles of the local history (other than job_id), newest first."""
    out = []
    for h in [h for h in reversed(history or []) if h.get('job_id') != job_id][:n]:
        out += [s for s in h.get('settings') or [] if s and s != METAPHOR_SETTING]
    return out


def scene_schema(count, setting_ids):
    return {'type': 'object', 'additionalProperties': False, 'required': ['scenes'],
            'properties': {'scenes': {'type': 'array', 'minItems': count, 'maxItems': count, 'items': {
                'type': 'object', 'additionalProperties': False,
                'required': ['scene_type', 'setting', 'label', 'why_matches_article', 'prompt', 'light', 'alt'],
                'properties': {'scene_type': {'enum': list(TYPES)},
                               'setting': {'enum': list(setting_ids) + [METAPHOR_SETTING]},
                               'label': {'type': 'string', 'minLength': 3, 'maxLength': 60},
                               'why_matches_article': {'type': 'string', 'minLength': 10, 'maxLength': 300},
                               'prompt': {'type': 'string', 'minLength': 60, 'maxLength': 420},
                               'light': {'type': 'string', 'minLength': 8, 'maxLength': 90},
                               'alt': {'enum': list(illustrate.ALTS)}}}}}}


# fixed metaphor per section (the place / product fallbacks are the theme-map prompts of unused settings)
FALLBACK_METAPHOR = {
    'cyber': ('server room door ajar', 'A heavy steel server room door left half open at night, a thin strip of cold '
              'light spilling across the concrete floor, scratched paint on the frame.', 'a single cold lamp in the '
              'corridor', 4),
    'ai_news': ('chip on a lab bench', 'A large accelerator chip resting on an anti-static mat on a lab bench, tweezers '
                'and a magnifying lamp beside it, dust in the air.', 'a magnifying lamp with cold light', 2),
}
FALLBACK_ALT = {'place': 4, 'product': 0}


def people_allowed(topic):
    return 1 if (topic or {}).get('kind') in PEOPLE_TOPICS else 0


def article_text(doc):
    """The whole document as plain text for Gemma (markers [n] removed)."""
    def clean(t):
        return re.sub(r'\s*\[\d+\]', '', t or '')
    kf = doc.get('key_facts') or {}
    parts = [doc.get('headline_hook', ''), doc.get('dek', '')] + list(doc.get('tldr') or [])
    parts += ['Why it matters: ' + ' '.join(doc.get('why_it_matters') or []),
              'What happened: ' + ' '.join(doc.get('what_happened') or [])]
    parts += ['Attack step: %s. %s' % (s.get('title', ''), s.get('text', '')) for s in doc.get('attack_steps') or []]
    parts += ['How to check: ' + c.get('text', '') for c in doc.get('how_to_check') or []]
    parts += ['What to do: ' + a.get('text', '') for a in doc.get('what_to_do') or []]
    parts += ['Unknown: ' + u for u in doc.get('unknowns') or []]
    parts.append('About the product: ' + (doc.get('about_product') or ''))
    facts = {'product': kf.get('product'), 'cwe': kf.get('cwe'), 'impact': kf.get('impact')}
    return '\n'.join(clean(p) for p in parts if p), facts


def problems(scenes, people, banned_words, setting_ids=None):
    """Rule violations of a scene set, as short English lines for the rewrite request."""
    out = []
    types = [s.get('scene_type') for s in scenes]
    if types.count('person') > people:
        out.append('person scenes: %d, allowed %d for this article: replace them by place, product or metaphor scenes'
                   % (types.count('person'), people))
    if types.count('place') < 1:
        out.append('no place scene: add one')
    if types.count('product') < 1:
        out.append('no product scene: add one')
    if types.count('metaphor') != 1:
        out.append('metaphor scenes: %d, need exactly one' % types.count('metaphor'))
    settings = [s.get('setting') for s in scenes]
    for st in sorted(set(settings)):
        if settings.count(st) > 1:
            out.append('setting %s is used twice: every scene needs its own setting' % st)
    for i, s in enumerate(scenes, 1):
        st = s.get('setting')
        if s.get('scene_type') != 'metaphor' and st == METAPHOR_SETTING:
            out.append('scene %d: a %s scene needs a setting from the list, not %s'
                       % (i, s.get('scene_type'), METAPHOR_SETTING))
        elif setting_ids is not None and st != METAPHOR_SETTING and st not in setting_ids:
            out.append('scene %d: setting %s is not in the list' % (i, st))
    listed = {st for st in settings if st != METAPHOR_SETTING and (setting_ids is None or st in setting_ids)}
    if scenes and len(listed) < len(scenes) - 1:
        out.append('only %d different settings from the list; use at least %d' % (len(listed), len(scenes) - 1))
    for i, s in enumerate(scenes, 1):
        out += ['scene %d: %s' % (i, m) for m in scene_problems(s, banned_words)]
    return out


def scene_problems(s, banned_words):
    out = []
    p, light = s.get('prompt') or '', s.get('light') or ''
    words = p.split()
    if not 20 <= len(words) <= 55:
        out.append('prompt has %d words, write 25 to 45' % len(words))
    if words and words[0].lower().strip(',.') in FIRST_WORD_BAD:
        out.append('prompt starts with %s; begin with the main visible object' % words[0])
    for field, text in (('prompt', p), ('light', light), ('label', s.get('label') or '')):
        m = FORBIDDEN.search(text)
        if m:
            out.append('%s uses the forbidden word %s' % (field, m.group(0)))
        if illustrate.BANNED.search(text):
            out.append('%s contains a digit, a quotation mark or an identifier' % field)
        names = sorted({w for w in illustrate.WORDS.findall(text) if w.lower() in banned_words})
        if names:
            out.append('%s names %s; describe it without names' % (field, ', '.join(names)))
    if s.get('scene_type') != 'person':
        m = PEOPLE_WORDS.search(p + ' ' + light)
        if m:
            out.append('mentions a person (%s) in a scene without people; remove every person' % m.group(0))
    if s.get('alt') not in illustrate.ALTS:
        out.append('alt is not from the list')
    return out


def ask_scenes(ollama, model, doc, section_style, count=4, topic=None, timeout_s=300, extra_names=(),
               context_keys=(), recent=(), monotonic=time.monotonic):
    """Returns (scenes, meta). Each scene: label, subject (the prompt), light, alt, scene_type, setting,
    why_matches_article, source ('gemma' | 'fallback'), screens False. recent: settings of the last articles."""
    text, facts = article_text(doc)
    people = people_allowed(topic)
    banned = illustrate.forbidden_words(doc, extra_names)
    ptype = product_type((topic or {}).get('product') or facts.get('product'), context_keys, section_style)
    offered = offered_settings(ptype, recent, count)
    ids = [s['id'] for s in offered]
    listing = '\n'.join('- %s (%s): %s' % (s['id'], s['kind'], s['prompt']) for s in offered)
    user = ('Article type: %s. Person scenes allowed: %d.\nWrite exactly %d scenes.\nSettings for this article (product '
            'type %s; choose from these only, each at most once):\n%s\nKey facts: %s\n\nFull article text (read it all; '
            'never copy names, numbers or identifiers into the scenes):\n%s'
            % ('about people (%s)' % topic.get('kind') if people else 'a vulnerability in a product', people, count,
               ptype, listing, facts, text))
    messages = [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user}]
    meta = {'duration_ms': 0, 'outcome': 'ok', 'attempts': 0, 'problems': [], 'refused': 0, 'fallback': 0,
            'product_type': ptype, 'offered': ids, 'excluded': [s for s in dict.fromkeys(recent) if s not in ids]}
    t0 = monotonic()
    got = []
    try:
        for attempt in range(REWRITES + 1):
            left = timeout_s - (monotonic() - t0)
            if left <= 5:
                break
            value, raw, _m = ollama.chat(model, messages, SCENE_PARAMETERS, scene_schema(count, ids), left)
            got = list(value.get('scenes') or [])
            meta['attempts'] = attempt + 1
            bad = problems(got, people, banned, ids)
            meta['problems'].append(bad)
            if not bad:
                break
            messages += [{'role': 'assistant', 'content': raw},
                         {'role': 'user', 'content': 'Check and rewrite the scenes before any picture is made. Problems:\n- '
                          + '\n- '.join(bad) + '\nKeep the scenes that have no problem unchanged.'}]
    except Exception as e:  # noqa: BLE001 - any model failure falls back to fixed scenes, text is never redone
        meta['outcome'] = getattr(e, 'outcome', type(e).__name__)
    meta['rewrites'] = max(0, meta['attempts'] - 1)
    meta['duration_ms'] = int((monotonic() - t0) * 1000)
    return complete(got, people, banned, section_style, count, meta, offered), meta


def complete(got, people, banned, section_style, count, meta, offered):
    """Keep the valid scenes (type limits respected, settings from the list, no repeat), then add the list's own
    scenes of unused settings (and the fixed metaphor) for the missing types."""
    ids = {s['id'] for s in offered}
    out, settings = [], set()
    persons = 0
    for s in got[:count]:
        st, kind = s.get('setting'), s.get('scene_type')
        if scene_problems(s, banned) or st in settings or (st != METAPHOR_SETTING and st not in ids) or \
                (st == METAPHOR_SETTING and kind != 'metaphor') or \
                (kind == 'person' and persons >= people) or \
                (kind == 'metaphor' and any(x['scene_type'] == 'metaphor' for x in out)):
            meta['refused'] += 1
            continue
        persons += kind == 'person'
        settings.add(st)
        out.append({'label': s['label'].strip(), 'subject': s['prompt'].strip(), 'light': s['light'].strip(),
                    'alt': s['alt'], 'scene_type': kind, 'setting': st,
                    'why_matches_article': s.get('why_matches_article', ''), 'screens': False, 'source': 'gemma'})
    need = [t for t in ('place', 'product', 'metaphor') if not any(x['scene_type'] == t for x in out)]
    need += ['place', 'product'] * count
    for t in need:
        if len(out) >= count:
            break
        if t == 'metaphor':
            label, subject, light, alt = FALLBACK_METAPHOR.get(section_style, FALLBACK_METAPHOR['cyber'])
            st = METAPHOR_SETTING
        else:
            pick = next((s for s in offered if s['kind'] == t and s['id'] not in settings), None) or \
                next((s for s in offered if s['id'] not in settings), None)
            if pick is None:
                continue
            label, subject, light, alt, st = pick['id'].replace('_', ' '), pick['prompt'], pick['light'], \
                FALLBACK_ALT[t], pick['id']
        settings.add(st)
        out.append({'label': label, 'subject': subject, 'light': light, 'alt': illustrate.ALTS[alt], 'scene_type': t,
                    'setting': st, 'why_matches_article': '', 'screens': False, 'source': 'fallback'})
        meta['fallback'] += 1
    return out[:count]


def flux_prompt(scene, section_style):
    """The exact text sent to ComfyUI (upsampler or FLUX): main object first, light, composition for the plate, the
    editorial style words, the people rule and the marks rule."""
    parts = [scene['subject'].rstrip('.') + '.', 'Lit by %s.' % scene['light'].rstrip('.')]
    if section_style == 'ai_news':
        parts.append(LIGHT_AI)
    parts += [COMPOSITION, STYLE, PERSON if scene.get('scene_type') == 'person' else NO_PEOPLE, NO_MARKS]
    return ' '.join(parts)


def plate_check(im):
    """(ok, metrics) for the plate space: the left 45 % must be dark and calm."""
    g = im.convert('L').resize((192, 108), Image.BOX)
    a = np.asarray(g, dtype=np.float32) / 255.0
    left = a[10:98, :int(192 * PLATE['width'])]
    grad = float(np.abs(np.diff(left, axis=1)).mean() + np.abs(np.diff(left, axis=0)).mean())
    m = {'mean': round(float(left.mean()), 4), 'p95': round(float(np.percentile(left, 95)), 4), 'grad': round(grad, 4)}
    m['score'] = round(max(m['mean'] / PLATE['mean'], m['p95'] / PLATE['p95'], m['grad'] / PLATE['grad']), 3)
    return m['score'] <= 1.0, m


# ---------------------------------------------------------------- realistic-v3: real technical scenes (owner, 19.12)
# Owner, 19.12 (after a first metaphor trial): no symbolic objects or metaphors at all (no doors, windows, helmets,
# building sites, scaffolding). Every cover shows real technology, like the approved cover of #19 (a server rack, cables,
# status lights): four different shots of real equipment - a wide shot of the server room, a hardware close-up, an
# admin / SOC workstation with screens, a network cabinet - in the light of STYLE.md section 1 (teal and magenta with
# amber accents, haze, crisp focus) and with the dark calm left part for the plate. Gemma names the system type and
# writes one detailed prompt per shot from the article; the catalogue in theme-map.json (tech_scenes) gives the
# reference prompts and the fallback scenes.
PLANNER = 'realistic-v3-tech'
SHOTS = ('wide', 'closeup', 'workstation', 'cabinet')
SHOT_TEXT = {'wide': 'a wide shot of the room where the system runs (server room, data center aisle, mail server room)',
             'closeup': 'a close-up of real hardware (boards, ports, status LEDs, a router, a firewall appliance, drives)',
             'workstation': 'the empty workstation of an administrator or a SOC analyst: monitors with consoles, logs '
                            'and dashboards (for a website or CMS: an admin panel and code), the server room behind',
             'cabinet': 'a network or server cabinet: patch panels, switches, cable bundles, the open cabinet seen '
                        'from close by'}
# per-shot framing (owner 19.12: the plate zone passed in 4 of 8 frames): the equipment begins in the right half
FRAMING = {
    'wide': 'Framing: the row of racks begins right of the centre of the frame and runs away from the camera on the '
            'right side only; the whole left half of the frame is the dark end wall and the dark floor in haze, with '
            'no rack, cable or light in it.',
    'closeup': 'Framing: the hardware sits right of the centre of the frame, seen at an angle from the right, and fills '
               'only the right half; the whole left half of the frame is deep dark out-of-focus shadow with no '
               'hardware in it.',
    'workstation': 'Framing: the desk with one or two monitors stands right of the centre of the frame; the whole left '
                   'half of the frame is a dark empty wall and dark floor with no screen, desk edge or light in it.',
    'cabinet': 'Framing: the cabinet stands right of the centre of the frame; the whole left half of the frame is a '
               'dark plain wall in haze with no cable, rack or light in it.',
}
TECH_PARAMETERS = {'num_ctx': 12288, 'temperature': 0.7, 'max_output_tokens': 3000}
WORDS3 = (45, 130)                      # accepted prompt length (asked: 60 to 100)
STYLE_TECH = ('Photo-realistic cinematic still from a cybersecurity thriller, shot on 35mm lens, the main hardware in '
              'crisp sharp focus with clean well-defined shapes, dark moody scene lit by teal and magenta light with '
              'warm amber accents, thin smoke haze catching volumetric light beams, high contrast, small details '
              'fading into the haze in the background.')
COMPOSITION_TECH = ('Main subject on the right side of the frame, calm dark negative space on the left: the left two '
                    'fifths of the frame are a plain dark wall, deep shadow or soft dark haze with nothing in it.')
SCREENS_TECH = ('Screens show crisp glyphs, charts, log lines and interface blocks with no readable words, letters or '
                'numbers.')
NO_MARKS_TECH = 'No logos, no brand names, no readable text, no numbers, no signage.'
# symbolic objects the owner ruled out (19.12): a scene with one of them is rewritten
SYMBOLIC = re.compile(r'\b(doors?|doorways?|(?<!terminal )windows?|helmets?|hard hats?|scaffold(?:ing)?|construction|cranes?|'
                      r'padlocks?|locks?|keys|key rings?|key cards?|vaults?|safes?|envelopes?|mailboxes|levers?|'
                      r'(?<!cable )ladders?|gates?|fences?|turnstiles?|bridges?|puzzles?|chains?|masks?|metaphors?)\b', re.I)

ADMIN_UI = re.compile(r'\badmin(?:istration)?[ -](?:panel|console|page|interface|dashboard|area)s?\b', re.I)

EXAMPLE3 = ('A tall server rack seen from close by, rows of slim hypervisor hosts with blinking green and amber '
            'status lights, dense bundles of black and teal network cables dropping into the cable manager, brushed '
            'steel rails with small scratches, warm air shimmering behind the fans, a thin haze lit by teal and '
            'magenta light from the ceiling, the left two fifths of the frame a dark plain wall in deep shadow.')

TECH_SYSTEM = (
    'You are the photo editor of a cybersecurity news site and write prompts for a photo-realistic image model. The '
    'images are the BACKGROUND of the cover: the site lays a plate with the product name over the left side, so the '
    'left two fifths of every frame stay dark, calm and empty (a dark wall, deep shadow or soft dark haze) and the '
    'main subject stands in the right part of the frame.\n'
    'Only real technology, shown as it is: server rooms, racks, data centers, network equipment, cables, hardware '
    'close-ups (boards, ports, LEDs, routers, firewalls, drives), the workstation of an administrator or a SOC analyst '
    'with monitors showing consoles, logs and dashboards. Never a symbolic object or a metaphor: no doors, windows, '
    'keys, locks, gates, helmets, building sites, scaffolding, ladders, letters or envelopes. No people at all: '
    'describe the empty desk, never the person (never the words administrator, analyst, engineer or operator).\n'
    'First system_type: the kind of system the article is about. Then exactly one scene per shot:\n'
    + ''.join('- %s: %s\n' % (k, v) for k, v in SHOT_TEXT.items()) +
    'Fit the scenes to the article: what the system is and where it runs (for a website or CMS the workstation screens '
    'show an admin panel and code with a server room behind; for email the mail servers; for cloud a data center; for '
    'virtualization the hosts and the management console with many virtual machines).\n'
    'Framing is strict: the equipment (row of racks, server, monitors, cabinet) begins right of the centre of the '
    'frame; the whole left half is only a dark wall, dark floor or dark haze, never part of a rack, a desk or a '
    'screen. The workstation has one or two monitors, never a curved row of three or more.\n'
    'prompt: 60 to 100 words in English, one paragraph. Begin with the main visible object (a noun phrase, never with '
    'In, At, On or There), say that it stands right of the centre of the frame. Then real materials and textures (brushed steel, scratched paint, braided cables, dusty '
    'vents, glossy screens), status lights and their colours, the surroundings, how the teal, magenta and amber light '
    'falls and where the haze is, and that the left part of the frame is in deep calm shadow. Example of the right '
    'detail (%d words): "%s"\n'
    'light: ONE concrete light source in a few words (teal LED strips along the rack, magenta glow of a status panel, '
    'amber light of a monitor). Screens show glyphs, charts and interface blocks without readable words. Never the '
    'words illustration, art, painting, neon, hologram, floating windows, cyberpunk, mask or respirator. No names of '
    'companies, products, people or places, no logos, no brand names, no readable text, no digits, no CVE identifiers, '
    'no quotation marks.\n'
    'label: three to six plain words for the editor. why_matches_article: one sentence that refers to the article. '
    'alt: the closest item of the list.' % (len(EXAMPLE3.split()), EXAMPLE3))


def tech_catalogue():
    """{system type: {shot: {label, prompt, light}}} from theme-map.json."""
    return themes()['tech_scenes']


def system_types():
    return list(tech_catalogue())


def tech_schema(shots):
    return {'type': 'object', 'additionalProperties': False, 'required': ['system_type', 'scenes'],
            'properties': {'system_type': {'enum': system_types()},
                           'scenes': {'type': 'array', 'minItems': len(shots), 'maxItems': len(shots), 'items': {
                               'type': 'object', 'additionalProperties': False,
                               'required': ['shot', 'label', 'why_matches_article', 'prompt', 'light', 'alt'],
                               'properties': {'shot': {'enum': list(shots)},
                                              'label': {'type': 'string', 'minLength': 3, 'maxLength': 60},
                                              'why_matches_article': {'type': 'string', 'minLength': 10, 'maxLength': 300},
                                              'prompt': {'type': 'string', 'minLength': 200, 'maxLength': 900},
                                              'light': {'type': 'string', 'minLength': 8, 'maxLength': 90},
                                              'alt': {'enum': list(illustrate.ALTS)}}}}}}


def scene3_problems(s, banned_words):
    """Rule violations of one technical scene (no people, no symbolic object, the v2 word and name rules)."""
    out = []
    p = s.get('prompt') or ''
    words = p.split()
    if not WORDS3[0] <= len(words) <= WORDS3[1]:
        out.append('prompt has %d words, write 60 to 100' % len(words))
    tech = {f: ADMIN_UI.sub('control panel', s.get(f) or '') for f in ('prompt', 'light', 'label')}   # a screen, not a person
    out += [m for m in scene_problems(dict(s, scene_type='product', **tech), banned_words) if not m.startswith('prompt has')]
    for field in ('prompt', 'light', 'label'):
        m = SYMBOLIC.search(tech[field])
        if m:
            out.append('%s shows a symbolic object (%s): only real technology, no metaphor' % (field, m.group(0)))
    return out


def scene3_set_problems(scenes, banned_words, shots):
    out = []
    got = [s.get('shot') for s in scenes]
    for sh in shots:
        if got.count(sh) != 1:
            out.append('shot %s appears %d times: exactly one scene per shot (%s)' % (sh, got.count(sh), ', '.join(shots)))
    starts = [' '.join((s.get('prompt') or '').lower().split()[:4]) for s in scenes]
    for st in sorted(set(starts)):
        if starts.count(st) > 1:
            out.append('two scenes begin with "%s": four different views of the equipment' % st)
    for i, s in enumerate(scenes, 1):
        out += ['scene %d (%s): %s' % (i, s.get('shot'), m) for m in scene3_problems(s, banned_words)]
    return out


def plan_scenes(ollama, model, doc, section_style, count=4, topic=None, timeout_s=360, extra_names=(),
                context_keys=(), recent=(), monotonic=time.monotonic, shots=None, parameters=None):
    """realistic-v3-tech: one call (system type + one scene per shot), checked and rewritten at most REWRITES times;
    missing or broken scenes come from the catalogue of the system type. Returns (scenes, meta); scene 'setting' is
    '<system type>/<shot>'."""
    text, facts = article_text(doc)
    banned = illustrate.forbidden_words(doc, extra_names)
    guess = product_type((topic or {}).get('product') or facts.get('product'), context_keys, section_style)
    if guess not in tech_catalogue():
        guess = 'os_endpoint'
    shots = tuple(shots or SHOTS[:count])
    cat = tech_catalogue()
    refs = '\n'.join('- %s (%s): %s Light: %s.' % (sh, cat[guess][sh]['label'], cat[guess][sh]['prompt'],
                                                   cat[guess][sh]['light']) for sh in shots)
    user = ('Product type guessed from the product name: %s (change system_type if the article says otherwise).\n'
            'Reference prompts for this type (write your own for this article, as detailed as these):\n%s\n\n'
            'Write exactly %d scenes: one per shot %s.\nKey facts: %s\n\nFull article text (never copy names, numbers '
            'or identifiers):\n%s' % (guess, refs, len(shots), ', '.join(shots), facts, text))
    messages = [{'role': 'system', 'content': TECH_SYSTEM}, {'role': 'user', 'content': user}]
    meta = {'planner': PLANNER, 'duration_ms': 0, 'outcome': 'ok', 'attempts': 0, 'problems': [], 'refused': 0,
            'fallback': 0, 'product_type': guess, 'system_type': None}
    t0 = monotonic()
    got = []
    try:
        for attempt in range(REWRITES + 1):
            left = timeout_s - (monotonic() - t0)
            if left <= 5:
                break
            value, raw, _m = ollama.chat(model, messages, parameters or TECH_PARAMETERS, tech_schema(shots), left)
            if value.get('system_type') in cat:
                meta['system_type'] = value['system_type']
            got = list(value.get('scenes') or [])
            meta['attempts'] = attempt + 1
            bad = scene3_set_problems(got, banned, shots)
            meta['problems'].append(bad)
            if not bad:
                break
            messages += [{'role': 'assistant', 'content': raw},
                         {'role': 'user', 'content': 'Check and rewrite the scenes before any picture is made. Problems:\n- '
                          + '\n- '.join(bad) + '\nKeep the scenes that have no problem unchanged.'}]
    except Exception as e:  # noqa: BLE001 - the catalogue scenes fill in
        meta['outcome'] = getattr(e, 'outcome', type(e).__name__)
    meta['rewrites'] = max(0, meta['attempts'] - 1)
    meta['duration_ms'] = int((monotonic() - t0) * 1000)
    return complete3(got, meta['system_type'] or guess, banned, shots, meta), meta


def complete3(got, system, banned, shots, meta):
    """Keep the valid scenes (one per shot, different starts), then the catalogue scene of each missing shot."""
    cat = tech_catalogue()[system]
    by_shot = {}
    for s in got:
        sh = s.get('shot')
        if sh not in shots or sh in by_shot or scene3_problems(s, banned):
            meta['refused'] += 1
            continue
        start = ' '.join(s['prompt'].lower().split()[:4])
        if any(' '.join(x['subject'].lower().split()[:4]) == start for x in by_shot.values()):
            meta['refused'] += 1
            continue
        by_shot[sh] = {'label': s['label'].strip(), 'subject': s['prompt'].strip(), 'light': s['light'].strip(),
                       'alt': s['alt'], 'scene_type': 'product', 'setting': '%s/%s' % (system, sh), 'shot': sh,
                       'screens': sh == 'workstation', 'why_matches_article': s.get('why_matches_article', ''),
                       'source': 'gemma'}
    for sh in shots:
        if sh not in by_shot:
            x = cat[sh]
            by_shot[sh] = {'label': x['label'], 'subject': x['prompt'], 'light': x['light'],
                           'alt': illustrate.ALTS[3 if sh == 'workstation' else 1 if sh == 'cabinet' else 0],
                           'scene_type': 'product', 'setting': '%s/%s' % (system, sh), 'shot': sh,
                           'screens': sh == 'workstation', 'why_matches_article': '', 'source': 'fallback'}
            meta['fallback'] += 1
    return [by_shot[sh] for sh in shots]


def flux_prompt_tech(scene, section_style):
    """The text sent to ComfyUI for a technical scene: subject, light, (ai_news violet), plate space, STYLE.md
    palette and haze, screens rule, no people, no marks."""
    parts = [scene['subject'].rstrip('.') + '.']
    if scene.get('shot') in FRAMING:
        parts.append(FRAMING[scene['shot']])
    parts.append('Lit by %s.' % scene['light'].rstrip('.'))
    if section_style == 'ai_news':
        parts.append(LIGHT_AI)
    parts += [COMPOSITION_TECH, STYLE_TECH, SCREENS_TECH, NO_PEOPLE, NO_MARKS_TECH]
    return ' '.join(parts)


# ---------------------------------------------------------------- story scenes beside the old shots (owner, 02.01.2027)
# An article gets two pictures of the old kind (the two shots that were away longest) and two that tell its story: 'attack'
# (the product, or a machine next to it, and what the attack does to it) and 'person' (one person from behind, in an
# ordinary place, notices what came of it). The site takes the first picture of a batch as the cover, so the first one goes
# round the CIRCLE from article to article. Gemma thinks of the story scenes, the code holds the rules, and Gemma looks at
# the finished pictures. Everything that is remembered stands in the local history, one entry per article.
CIRCLE = ('old', 'attack', 'old', 'person')
KINDS = ('attack', 'person')
BACK = 12                               # a scene of these last articles (same main object, same place) is refused
CABLE_BACK = 4                          # glowing cables are the easy way out: not in the next four articles
COVERS = 10                             # a warning triangle on one of so many articles at most
STORY_PARAMETERS = {'num_ctx': 16384, 'temperature': 0.7, 'max_output_tokens': 1200}      # the context the writer has loaded
STORY_WORDS = (50, 135)                 # accepted prompt length (asked: 65 to 110)
STORY_REWRITES = 5

STORY_SYMBOLIC = re.compile(SYMBOLIC.pattern[:-len(r')\b')] + r'|shields?|gears?|gearwheels?|cogs?|cogwheels?|parcels?|packages?|bugs?|beetles?|'
                            r'insects?|spiders?|skulls?)\b', re.I)
RED = re.compile(r'\b(?:red|reddish|scarlet|crimson|ruby|vermilion)\b', re.I)
VIOLET = re.compile(r'\b(?:violet|purple|lavender|lilac)\b', re.I)
TRIANGLE = re.compile(r'\b(?:triang\w*|exclamation|warning (?:sign|symbol|icon)s?|hazard (?:sign|symbol)s?)\b', re.I)
HALLS = re.compile(r'\b(?:racks?|servers|server (?:rooms?|halls?|farms?|cabinets?|modules?|blades?)|data ?cent(?:er|re)s?|network cabinets?|rows? of servers)\b', re.I)
ARMED = re.compile(r'\b(?:torch(?:es)?|flashlights?|guns?|pistols?|rifles?|weapons?|knife|knives|daggers?|hammers?|axes?|crowbars?|drills?|'
                   r'wrench(?:es)?|screwdrivers?|scissors|bats?|handheld|hand-held|(?:barcode|laser) scanners?)\b', re.I)
CROWD = re.compile(r"\b(?:people|persons|men|women|colleagues?|co-?workers?|crowds?|teams?|customers|visitors|guests|workers|employees|"
                   r"technicians|operators|engineers|passengers|patients|students|(?:an)?other (?:person|man|woman)|someone else)\b", re.I)
FACE = re.compile(r'\b(?:faces?|eyes?|smil\w+|cheeks?|mouth|forehead|beard|in profile|toward(?:s)? the camera|at the camera)\b', re.I)
HOOD = re.compile(r'\b(?:hood(?:s|ed|ie|ies)?|balaclavas?|hackers?|attackers?|gloves?|uniforms?|guards?|police\w*|officers?|soldiers?|holsters?|'
                  r'(?:tool|utility|duty) belts?)\b', re.I)
BRIGHT = re.compile(r'\b(?:white|bright|beige|cream|sunlit|light)(?:[- ]\w+){0,2} walls?\b', re.I)
SCREEN = re.compile(r'\b(?:screens?|monitors?|displays?|tablets?|laptops?|kiosks?|dashboards?|signage|phones?|smartphones?|projectors?|panels?|boards?)\b', re.I)
CABLES = re.compile(r'\b(?:cables?|wires?|cabling)\b', re.I)
BEHIND = re.compile(r'\b(?:from behind|from the back|back to (?:the camera|us)|back turned)\b', re.I)

STORY_FRAMING = ('Framing: everything described stands in the right half of the frame, its centre at seventy per cent of the width; the whole left '
                 'two fifths of the frame are an unlit, almost black empty wall and floor in deep calm shadow, with no object, furniture, cable, screen or light in it.')
REAL = 'everything is a real photographed object made of metal, glass, cable, fabric or paper.'
EVENT = {True: 'The only red in the picture is the saturated red-orange light of the attack, clearly different from the magenta; ' + REAL,
         False: 'The strongest colour in the picture is the warm amber light of the trouble, clearly different from the magenta; ' + REAL}
PERSON_STORY = ('Exactly one person in the picture, photographed from behind: only the back of the head, the hair and the back of the shoulders are '
                'seen, the face points away from the camera, no profile, no nose, no cheek, ordinary everyday clothes, natural posture, correct '
                'life-size human proportions, natural hands.')
SCREENS_STORY = 'Screens show only plain shapes, thin glowing bars and blocks, with no readable words, letters or numbers.'
NO_HALL = 'No server room, no rows of racks, no network cabinet.'

# The level the owner liked in the trial of 02.01.2027, told in one sentence each: examples of the thinking. Their object and place
# count as used, so none of them comes back. {light} is the colour of the event.
SAMPLES = (
    ('server', 'table', 'strangers read closed data of a website', 'out of one port of a web server on a dark table pours a stream of small glowing '
     'glass blocks, teal near the port, {light} further out'),
    ('network device', 'table', 'one request is read as several', 'one teal beam of light goes into a small network device on a dark table, two come '
     'out, and the second is {light}'),
    ('network appliance', 'table', 'strangers run commands on the box that steers the offices of a company', 'one port of a flat appliance glows '
     '{light}, and the glow runs along clear cables into the small boxes connected to it, three of them already caught, two not yet'),
    ('conveyor', 'warehouse', 'the software that runs a company is taken over', 'plastic crates are jammed and tilted on a warehouse conveyor exactly '
     'where a {light} cable touches it, the rest of the line is still calm teal'),
    ('printer', 'office', 'strangers run code on the print server', 'a big office printer prints by itself, blank sheets lie all over the floor, '
     'and its glowing cable leads to laptops that have just changed colour'),
    ('printer', 'corridor', 'strangers run code on the print server', 'one person with a mug has stopped in a corridor in front of a printer that '
     'shoots out paper by itself'),
    ('monitor', 'support office', 'code breaks out of its closed area on a support platform', 'one support worker with a headset stands at a high desk, '
     'and the list of requests on the monitor is covered by one {light} warning'))

STORY_SYSTEM = (
    'You are the photo editor of a cybersecurity news site. For every article you think of photographs that tell its story: a reader who has no '
    'caption understands within two seconds that something goes wrong, and with what. Everything in the picture is real and could be photographed: '
    'machines, cables, paper, screens, rooms where people live and work. It is no drawing and no diagram, nothing floats in the air.\n'
    'How to think: what is this product and where does it really stand or get used? What does the attack do, in one sentence? Which visible thing '
    'shows exactly that: what pours out, splits, spreads, stops, jams, empties, goes dark, starts by itself? One clear event, one main object, '
    'large in the frame. Surroundings stay simple.\n'
    'A box with a glowing cable beside it, or a screen with a few coloured blocks, only says that it is about computers: that is the weakest picture, '
    'readers take it for a machine that works. '
    'Look for the thing that this product moves, prints, opens, counts, delivers, shows or keeps in the real world, and let the attack happen to that '
    'thing: paper, goods, machines, cables that lead somewhere, a whole wall of phones, a till, a ticket machine, a projector.\n'
    'The thing has to belong to this product: the product runs it, feeds it or is used on it. A coffee machine, a fan or a lamp that has nothing to do '
    'with it is a wrong picture. A thing that only glows is no event: something moves, piles up, splits, empties, goes dark or stops as well.\n'
    'Examples of the thinking (never use them again, neither the objects nor the sentences):\n%s\n'
    'Rules:\n'
    '- Never a symbol: no doors, windows, locks, keys, shields, helmets, gates, walls with holes, gears, parcels, bugs, masks, chains, envelopes.\n'
    '- No server room, no data center, no racks, no cabinets: other pictures show them. A single machine in an ordinary place is fine.\n'
    '- {colour}\n'
    '- {triangle}\n'
    '- Walls are dark. No violet or purple. Other light is calm teal with a little magenta.\n'
    '- No names of companies, products, people or places, no logos, no digits, no CVE identifiers, no quotation marks. Nothing on a screen can be '
    'read: describe rows, bars and blocks.\n'
    '- Never the words illustration, art, painting, neon, hologram, floating windows, cyberpunk, mask, respirator, concept.\n'
    '- Do not describe the style or the left side of the frame, both are added later.')
COLOUR = {True: 'The attack is the only red-orange light in the picture: say what glows red-orange. Nothing else is red.',
          False: 'No attacks are confirmed, the flaw is only known. What goes wrong glows warm amber: say what glows amber. Never use the words red, '
                 'scarlet or crimson.'}
TRIANGLES = {True: 'A warning triangle on a screen is allowed once, if nothing else tells the story.',
             False: 'No warning triangle, no exclamation mark and no warning sign. Show coloured rows, a screen gone dark or a machine that has '
                    'stopped instead.'}
KIND_TEXT = {
    'attack': 'Write the scene of the attack: the product itself, or a machine right next to it, and what the attack does to it, visible while it '
              'happens. No people, no hands.',
    'person': 'Write the scene with one person: somebody who uses, looks after or depends on this product, in an ordinary place of their day, notices '
              'what came of the attack. Take another event than in the first scene. Choose the place that fits the product and say what stopped, '
              'changed or started there, without any cable; a desk with a monitor is the last choice. Say what the person was doing, the posture, plain '
              'everyday clothes. The person is alone and seen from behind (write: seen from behind); never describe the face. What has gone wrong '
              'stands to the right of the person in full view and is not covered. Nothing in the hands that could look like a weapon or a torch; '
              'no hood, no gloves, no uniform, nothing on the belt.'}
SCENE_FIELDS = (
    'main_object: the thing the picture is about, one to three words, and the same words stand in the prompt. place: where it stands, one to three '
    'words. what_happens: one plain sentence, what a reader sees going wrong. label: three to six plain words. prompt: 65 to 110 words in English, '
    'one paragraph, beginning with %s (never with In, At, On or There): what it looks like, what happens to it, where the coloured light falls, '
    'real materials, the place behind it. It stands right of the centre of the frame. light: where the light comes from, in a few words. '
    'alt: the closest item of the list.')


# Everyday words that are also parts of product names (Information Services, Portal, Movable Type): a scene may use them
EVERYDAY = set('information internet service services portal office exchange print printer mail manager desktop home phone point backup monitor '
               'gateway switch station paper cut movable type machine table time sign page image business system systems platform control center '
               'centre open edge workspace meeting room store shop cloud file files drive camera router firewall desk central global smart'.split())


class StoryRefused(Exception):
    """No story scene that keeps the rules: the article gets its four old shots."""


def turn_of(history, job_id):
    """The place of the article on the circle: the one it has already, else the next one."""
    for h in history:
        if h.get('job_id') == job_id and isinstance(h.get('turn'), int):
            return h['turn']
    return max((h['turn'] for h in history if isinstance(h.get('turn'), int)), default=-1) + 1


def cover_of(entry):
    """What the first picture of an article was: a shot, 'attack' or 'person'. Before the circle it was the first shot."""
    return entry.get('cover') or str((entry.get('settings') or [''])[0]).split('/')[-1]


def old_shots(history, job_id, count=2):
    """The shots that were away longest. The first of them may be the cover: it is not the shot of the last two old covers."""
    others = [h for h in history if h.get('job_id') != job_id]
    seen = {sh: -1 for sh in SHOTS}
    for i, h in enumerate(others):
        seen.update({sh: i for sh in (str(s).split('/')[-1] for s in h.get('settings') or []) if sh in seen})
    covers = [c for c in map(cover_of, others) if c in SHOTS][-2:]
    by_age = sorted(SHOTS, key=seen.get)
    first = next(sh for sh in by_age if sh not in covers)
    return [first] + [sh for sh in by_age if sh != first][:count - 1]


def triangle_free(history, job_id):
    """A warning triangle may be shown: none of the last nine articles had one."""
    return not any(h.get('triangle') for h in [h for h in history if h.get('job_id') != job_id][-(COVERS - 1):])


# Words for the same thing, and words that only describe it
SAME = {w: to for to, words in {
    'monitor': 'monitor screen display workstation computer pc', 'laptop': 'laptop notebook', 'network box': 'device appliance router switch firewall gateway modem box',
    'server': 'server tower chassis', 'table': 'table desk bench workbench counter desktop', 'office': 'office workplace cubicle', 'corridor': 'corridor hallway hall',
    'home': 'home sofa couch apartment', 'warehouse': 'warehouse depot', 'printer': 'printer copier', 'phone': 'phone smartphone', 'workshop': 'workshop garage',
}.items() for w in words.split()}
PLAIN = set('a an the of in on at with for and its his her dark dim small large big old new single open black grey gray steel metal wooden plain quiet empty night late '
            'evening modern real one wall-mounted industrial local busy wide tall compact heavy thick low high'.split())


def core(name):
    """The words of a name that say what it is, each in one form."""
    out = set()
    for w in re.findall(r'[a-z][a-z-]*', re.split(r'\b(?:in|on|at|near|beside|behind|under|with|of|next)\b', (name or '').lower())[0]):
        if w in PLAIN:
            continue
        w = w[:-1] if len(w) > 3 and w.endswith('s') and not w.endswith('ss') else w
        out.add(SAME.get(w, w))
    return out


def same_thing(a, b):
    a, b = core(a), core(b)
    return bool(a and b) and (a <= b or b <= a)


def used_scenes(history, job_id):
    """[(main object, place)] of the last articles, newest first, and of the examples."""
    others = [h for h in history if h.get('job_id') != job_id][-BACK:]
    return [(s['object'], s['place']) for h in reversed(others) for s in h.get('scenes') or []], [(o, p) for o, p, _a, _t in SAMPLES]


def runs(text, n=7):
    w = re.findall(r'[a-z]+', text.lower())
    return {' '.join(w[i:i + n]) for i in range(len(w) - n + 1)}


def story_rules(history, job_id, attacked):
    """What the history and the evidence allow this article."""
    recent, samples = used_scenes(history, job_id)
    return {'attacked': bool(attacked), 'triangle': triangle_free(history, job_id), 'recent': recent, 'samples': samples,
            'cables': not any(h.get('cables') for h in [h for h in history if h.get('job_id') != job_id][-CABLE_BACK:])}


def story_problems(s, kind, banned_words, rules):
    """What is wrong with one story scene, as short lines for Gemma."""
    out = []
    p, light = s.get('prompt') or '', s.get('light') or ''
    n = len(p.split())
    if not STORY_WORDS[0] <= n <= STORY_WORDS[1]:
        out.append('prompt has %d words, write 65 to 110' % n)
    plain = {f: ADMIN_UI.sub('control panel', s.get(f) or '') for f in ('prompt', 'light', 'label')}
    out += [m for m in scene_problems(dict(s, scene_type='person' if kind == 'person' else 'product', **plain), banned_words)
            if not m.startswith('prompt has')]
    text = ' '.join([*plain.values(), s.get('main_object') or '', s.get('place') or ''])

    def no(rule, why):
        m = rule.search(text)
        if m:
            out.append('%s: %s' % (m.group(0), why))
    no(STORY_SYMBOLIC, 'a symbolic object, use a real machine or thing')
    no(HALLS, 'no server room and no racks, put one machine into an ordinary place')
    no(VIOLET, 'no violet or purple')
    no(BRIGHT, 'the walls are dark, never white or bright')
    if rules.get('screen') and SCREEN.search(s.get('main_object') or ''):
        out.append('the other picture of this article shows a screen already: take a thing without a screen as the main object')
    no(ARMED, 'looks like a weapon or a torch, leave it out')
    if not rules['triangle']:
        no(TRIANGLE, 'no warning triangle this time, show coloured rows, a dark screen or a stopped machine')
    if not rules['attacked']:
        no(RED, 'attacks are not confirmed, the light of the trouble is amber')
        if 'amber' not in (p + light).lower():
            out.append('say what glows amber')
    elif not RED.search(p):
        out.append('say what glows red-orange')
    if kind == 'attack' and not rules['cables']:
        no(CABLES, 'the last pictures had glowing cables, show another event without any cable')
    if kind == 'person':
        no(CROWD, 'one person only, alone')
        no(FACE, 'the face is never seen and never described')
        no(HOOD, 'leave this word out of every field; the person is an ordinary one in everyday clothes, without a uniform')
        no(CABLES, 'no cables in the scene with the person: show what stopped, changed or started in the place itself')
        if not BEHIND.search(p):
            out.append('write that the person is seen from behind')
    if not core(s.get('main_object')) or not core(s.get('main_object')) & core(re.sub(r'\b(?:in|on|at|near|beside|behind|under|with|of|next)\b', ' ', p)):
        out.append('main_object does not stand in the prompt')
    if not core(s.get('place')):
        out.append('place: say where it stands')
    for thing, place in rules['recent'] + rules['samples']:
        if same_thing(s.get('main_object'), thing) and same_thing(s.get('place'), place):
            out.append('%s, %s: an earlier article had this object in this place, think of another object or another place' % (thing, place))
            break
    if runs(p) & set().union(*(runs(t) for _o, _p, _a, t in SAMPLES)):
        out.append('a sentence of an example is copied, describe your own scene')
    return out


def _text(low, high):
    return {'type': 'string', 'minLength': low, 'maxLength': high}


ANSWERS = ('product', 'where_it_stands', 'who_depends', 'attack_does', 'ideas', 'visible_thing')
ANSWER_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': list(ANSWERS), 'properties': {k: _text(3, 900 if k == 'ideas' else 400) for k in ANSWERS}}
STORY_SCHEMA = {'type': 'object', 'additionalProperties': False,
                'required': ['main_object', 'place', 'what_happens', 'label', 'prompt', 'light', 'alt'],
                'properties': {'main_object': _text(3, 60), 'place': _text(3, 60), 'what_happens': _text(10, 300), 'label': _text(3, 60),
                               'prompt': _text(200, 1000), 'light': _text(8, 140), 'alt': {'enum': list(illustrate.ALTS)}}}


BELONGS_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['how', 'belongs'],
                  'properties': {'how': _text(3, 300), 'belongs': {'type': 'boolean'}}}
BELONGS = ('You know how companies use their software and devices. A product: %s It runs or is used here: %s\n\nA photographer wants to show this '
           'thing in an article about a flaw of that product: %s (%s). Event: %s The photographer may invent a link, do not believe it.\n\n'
           'how: what normally runs this thing, in one sentence. belongs: true when in most companies with this product the thing is the product itself, '
           'a device it runs or manages, a device on which its users work with it, or something it puts out. false for a thing that runs without this '
           'product, such as a coffee machine, a fan, a lamp or a lift, and for every link that has to be explained.')


def belongs(ollama, model, answers, s, timeout_s):
    got, _raw, _m = ollama.chat(model, [{'role': 'user', 'content': BELONGS % (
        answers['product'], answers['where_it_stands'], s['main_object'], s['place'], s['what_happens'])}],
        dict(STORY_PARAMETERS, temperature=0), BELONGS_SCHEMA, timeout_s)
    return [] if got['belongs'] else ['%s has nothing to do with this product: take a thing that it really runs, feeds or is used on' % s['main_object'].strip()]


def plan_story(ollama, model, doc, attacked, history=(), job_id=None, extra_names=(), timeout_s=420, monotonic=time.monotonic):
    """([attack scene, person scene], meta). StoryRefused when a scene still breaks a rule after STORY_REWRITES."""
    text, facts = article_text(doc)
    banned = illustrate.forbidden_words(doc, extra_names) - EVERYDAY
    rules = story_rules(history, job_id, attacked)
    colour = 'red-orange' if attacked else 'amber'
    system = (STORY_SYSTEM % '\n'.join('- %s: %s.' % (a, t.replace('{light}', colour)) for _o, _p, a, t in SAMPLES)).replace(
        '{colour}', COLOUR[bool(attacked)]).replace('{triangle}', TRIANGLES[rules['triangle']])
    t0 = monotonic()
    meta = {'attacked': bool(attacked), 'triangle_allowed': rules['triangle'], 'cables_allowed': rules['cables'], 'problems': {k: [] for k in KINDS}}

    def ask(messages, schema):
        left = timeout_s - (monotonic() - t0)
        if left <= 5:
            raise StoryRefused('time')
        value, raw, _m = ollama.chat(model, messages, STORY_PARAMETERS, schema, min(left, 150))
        if not isinstance(value, dict) or any(not isinstance(value.get(k), str) for k in schema['required']):
            raise StoryRefused('answer')
        return value, raw
    talk = [{'role': 'system', 'content': system},
            {'role': 'user', 'content': 'The article (never copy names, numbers or identifiers):\nKey facts: %s\n%s\n\nFirst answer. product: what '
             'kind of thing is this, in plain words, no name. where_it_stands: in which real place it runs or is used. who_depends: who works with it or '
             'needs it every day, and which things in their hands or in front of them stop, change or get lost without it. attack_does: what the attack '
             'does, in one sentence. ideas: three very different visible events that could show this in a photograph, at least two of them with a thing '
             'that is no computer, no network box, no cable and no monitor. visible_thing: the one of them that a reader understands fastest without a caption, and why.' % (facts, text)}]
    answers, raw = ask(talk, ANSWER_SCHEMA)
    meta['answers'] = {k: answers[k] for k in ANSWERS}
    talk.append({'role': 'assistant', 'content': raw})
    out = []
    for kind in KINDS:
        seen = ['%s, %s' % x for x in rules['recent'] + [(s['main_object'], s['place']) for s in out]]
        ours = talk + [{'role': 'user', 'content': '%s\n%s%s' % (
            KIND_TEXT[kind] + (' This time without any cable.' if kind == 'attack' and not rules['cables'] else ''), SCENE_FIELDS % ('the person' if kind == 'person' else 'the main object'),
            '\nEarlier pictures had these objects and places, take others: ' + '; '.join(seen) + '.' if seen else '')}]
        for attempt in range(STORY_REWRITES + 1):
            if attempt == 3:
                rules['screen'] = False  # a second screen is better than a thing that is not of this product
            s, raw = ask(ours, STORY_SCHEMA)
            bad = story_problems(s, kind, banned, rules) or belongs(ollama, model, answers, s, max(5, min(timeout_s - (monotonic() - t0), 60)))
            meta['problems'][kind].append(bad)
            if not bad:
                break
            ours += [{'role': 'assistant', 'content': raw},
                     {'role': 'user', 'content': 'Write the scene again without these problems:\n- ' + '\n- '.join(bad)}]
        else:
            refused = StoryRefused(kind)
            refused.problems = meta['problems']
            raise refused
        scene = {'label': s['label'].strip(), 'subject': s['prompt'].strip(), 'light': s['light'].strip(), 'alt': s['alt'], 'scene_type': kind,
                 'setting': 'story/' + kind, 'screens': False, 'why_matches_article': s['what_happens'].strip(), 'source': 'gemma',
                 'main_object': s['main_object'].strip(), 'place': s['place'].strip(), 'triangle': bool(TRIANGLE.search(s['prompt'])), 'cables': bool(CABLES.search(s['prompt'])),
                 'upsampler': False}
        rules['screen'] = rules.get('screen') or bool(SCREEN.search(s['main_object']))
        out.append(dict(scene, prompt=story_prompt(scene, attacked)))
    meta['duration_ms'] = int((monotonic() - t0) * 1000)
    return out, meta


def story_prompt(scene, attacked):
    """The text sent to ComfyUI for a story scene: what happens, where it stands, the light of the event, then the style of every cover."""
    person = scene['scene_type'] == 'person'
    return ' '.join([scene['subject'].rstrip('.') + '.', STORY_FRAMING, 'Lit by %s.' % scene['light'].rstrip('.'), EVENT[bool(attacked)],
                     COMPOSITION_TECH, STYLE_TECH, SCREENS_STORY, PERSON_STORY if person else NO_PEOPLE, NO_HALL, NO_MARKS_TECH])


# ------------------------------------------------ Gemma looks at a finished picture
LOOK_FIELDS = {
    'seen': _text(10, 500), 'goes_wrong': _text(3, 300), 'people': {'type': 'integer', 'minimum': 0, 'maximum': 9}, 'face_visible': {'type': 'boolean'},
    'arms': {'type': 'integer', 'minimum': 0, 'maximum': 9}, 'weapon_like': {'type': 'boolean'}, 'readable': {'type': 'string', 'maxLength': 120},
    'triangle': {'type': 'boolean'}, 'server_racks': {'type': 'boolean'}}
LOOK_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': list(LOOK_FIELDS), 'properties': LOOK_FIELDS}
LOOK = ('A photograph from a news site. Nobody tells you its caption. Take it as a real photograph of a real moment, not as a made picture.\n'
        'seen: what is in the picture, two sentences. goes_wrong: what is happening to the thing in the middle of the event, what is not as it should be '
        'in this place, one sentence; write nothing if everything is normal. people: how many people are in the picture. face_visible: the eyes, the nose '
        'or the mouth of a person can be seen; the back of a head, an ear or the edge of a cheek is not a face. arms: how many arms one person has here, '
        'an arm that is hidden does not count. weapon_like: somebody holds a thing that looks like a gun, a baton or another weapon, or wears one or a holster on the belt. readable: words or numbers in '
        'the picture that can really be read, copied letter for letter; leave it empty when there are only strokes, blocks or blurred signs. triangle: a '
        'warning triangle is in the picture. server_racks: tall racks or cabinets full of network equipment stand in the picture.')
TELLS_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['same'], 'properties': {'same': {'type': 'boolean'}}}
TELLS = ('A news photograph was made to show this:\n%s\n\nA reader who saw only the picture wrote:\n%s\nWhat goes wrong in it, in their words: %s\n\n'
         'Did the reader understand the event? same is true when they saw the same trouble with the same thing, in whatever words: another name for a similar '
         'machine does not matter, and extra remarks about smoke or light do not either. It is false when they saw nothing wrong with the thing, or only smoke '
         'or light, or another trouble.')


def look_at(ollama, model, im, scene, triangle, timeout_s=120):
    """{'faults': [...], ...} of one story picture: what Gemma sees without knowing the scene, and whether that is the scene."""
    buf = io.BytesIO()
    small = im.convert('RGB')
    small.thumbnail((1600, 900), Image.LANCZOS)
    small.save(buf, 'JPEG', quality=92)
    ask = dict(STORY_PARAMETERS, temperature=0)
    got, _raw, _m = ollama.chat(model, [{'role': 'user', 'content': LOOK, 'images': [base64.b64encode(buf.getvalue()).decode('ascii')]}], ask,
                                LOOK_SCHEMA, timeout_s)
    told, _raw, _m = ollama.chat(model, [{'role': 'user', 'content': TELLS % (scene['why_matches_article'], got['seen'], got['goes_wrong'])}], ask,
                                 TELLS_SCHEMA, timeout_s)
    person = scene['scene_type'] == 'person'
    faults = [name for name, wrong in (
        ('face', got['face_visible']), ('hands', got['arms'] > 2), ('weapon', got['weapon_like']),
        ('letters', bool(re.search(r'[^\W_]{3}', got['readable']))), ('people', got['people'] != (1 if person else 0)),
        ('triangle', got['triangle'] and not triangle),
        ('racks', got['server_racks']), ('unclear', not told['same'])) if wrong]
    return dict(got, understood=told['same'], faults=faults)
