"""Realistic cover backgrounds, style realistic-v2 (STYLE.md section 9; owner decision 2026-12-12).

The cover is a realistic FLUX photograph used as the BACKGROUND; the VPS draws the product plate on top of it. So:
  * the main subject stands in the right half of the frame and the left ~45 % stays calm dark negative space for the
    plate (a dark wall, night sky or an out-of-focus background);
  * every prompt carries the editorial thriller-still words and one concrete light source; illustration / art /
    painting / neon city / floating windows / hologram / cyberpunk / gas mask / respirator never appear;
  * no logos, brand names, readable text, numbers or signage; screens only out of focus with a blurred interface; no
    screen montage in this style.

Scenes come from the whole document (the trial-thematic-2 method): Gemma reads the full text + key facts and writes
four scenes of the types place / product / metaphor / person. person only for articles about people (topic kinds
incident, campaign, research: at most one, seen from behind, face never visible, life-size scale); a product
vulnerability (topic kind cve) gets none. At least one place and one product scene, exactly one metaphor, four
different settings, prompt 20-55 words with the main visible object first. Gemma checks and rewrites its own scenes
(the problems found by code are sent back, at most REWRITES times) before any picture is drawn; what still breaks a rule
is replaced by a fixed fallback scene of the missing type.
"""
import re
import time

from . import illustrate

LOOKS = ('realistic', 'cyberpunk')
DEFAULT_LOOK = 'realistic'
TYPES = ('place', 'product', 'metaphor', 'person')
PEOPLE_TOPICS = ('incident', 'campaign', 'research')     # articles about people (campaign incl. phishing)
REWRITES = 2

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
SETTINGS = ('university_building', 'government_building', 'corporate_campus', 'newsroom', 'web_studio', 'hosting_office',
            'datacenter_exterior', 'datacenter_aisle', 'server_rack_closeup', 'server_room_door', 'access_reader',
            'admin_desk', 'mail_server_room', 'network_closet', 'home_office', 'lab_bench', 'street_at_night', 'other')

SYSTEM = (
    'You are the photo editor of a cybersecurity news site. You read the WHOLE article and plan realistic photographs '
    'that will be the background of its cover; the site lays a plate with the product name over the left side, so the '
    'left part of every frame stays empty and dark. Each scene has a scene_type:\n'
    '- place (at least one): where those affected work according to the article, for example a university or '
    'government building at night, a glass corporate campus at night, a newsroom, a hosting office, a cloud data center '
    'from outside. No signs, logos or lettering.\n'
    '- product (at least one): the product or the object itself, for example for a content management system an open '
    'website on a monitor in an empty office; for virtualization a close-up of a rack of hypervisor servers; for a cloud '
    'service rows of racks with cables and indicator lights; for e-mail a mail server in a server room.\n'
    '- metaphor (exactly one): a real object as a metaphor of the attack, shot as a photo, for example a site takeover '
    'as a server room door left wide open at night; a token or login flaw as a key card left in a reader; changes in a '
    'console as an empty admin chair with a red warning glowing on an out-of-focus screen.\n'
    '- person: only if the article type below allows it (articles about people: a campaign, phishing, an incident and '
    'the response, a researcher); the person is seen from behind, the face is never visible.\n'
    'prompt: 20 to 55 words in English. Begin with the main visible object (a noun phrase, never with In, At, On or '
    'There), then at most three or four details: real textures and materials. Do not describe the photographic style, '
    'the composition or the light in prompt; light is a separate field: ONE concrete light source (for example cold '
    'monitor glow in a dim room, fluorescent server room light, city light through blinds at night, sodium street '
    'lights). Without a person scene: no people at all. Never the words illustration, art, painting, neon, hologram, '
    'floating windows, cyberpunk, mask or respirator. No names of companies, products, people or places, no logos, no '
    'brand names, no readable text, no signage, no digits, no CVE identifiers, no quotation marks. Screens only out of '
    'focus with a blurred interface.\n'
    'setting: the closest item of the list; the four scenes use four different settings.\n'
    'label: three to six plain words for the editor. why_matches_article: one sentence that refers to what the article '
    'says. alt: the closest item of the list; it must not claim anything about the article.')

SCENE_PARAMETERS = {'num_ctx': 8192, 'temperature': 0.7, 'max_output_tokens': 2000}


def scene_schema(count):
    return {'type': 'object', 'additionalProperties': False, 'required': ['scenes'],
            'properties': {'scenes': {'type': 'array', 'minItems': count, 'maxItems': count, 'items': {
                'type': 'object', 'additionalProperties': False,
                'required': ['scene_type', 'setting', 'label', 'why_matches_article', 'prompt', 'light', 'alt'],
                'properties': {'scene_type': {'enum': list(TYPES)}, 'setting': {'enum': list(SETTINGS)},
                               'label': {'type': 'string', 'minLength': 3, 'maxLength': 60},
                               'why_matches_article': {'type': 'string', 'minLength': 10, 'maxLength': 300},
                               'prompt': {'type': 'string', 'minLength': 60, 'maxLength': 420},
                               'light': {'type': 'string', 'minLength': 8, 'maxLength': 90},
                               'alt': {'enum': list(illustrate.ALTS)}}}}}}


# fixed scenes per type (section cyber / ai_news), used when Gemma's scenes still break a rule after the rewrites
FALLBACK = {
    'cyber': {
        'place': ('glass office at night', 'A dark glass office building at night, rain on the facade, a few lit windows '
                  'on the upper floors, wet asphalt reflecting the light.', 'sodium street lights in the rain', 4),
        'product': ('server rack close-up', 'A tall server rack seen close up, rows of servers with small green and amber '
                    'indicator lights, neatly bundled network cables, brushed metal rails.', 'cold fluorescent server room '
                    'light', 0),
        'metaphor': ('server room door ajar', 'A heavy steel server room door left half open at night, a thin strip of '
                     'cold light spilling across the concrete floor, scratched paint on the frame.', 'a single cold lamp '
                     'in the corridor', 4),
        'place2': ('empty admin desk', 'An empty office chair in front of a desk with an out-of-focus monitor, a coffee mug '
                   'and a closed notebook, cables along the desk edge.', 'cold monitor glow in a dim room', 3),
    },
    'ai_news': {
        'place': ('data center at night', 'A large windowless data center building at night, cooling units on the roof, '
                  'a security fence and wet concrete in the foreground.', 'cold perimeter floodlights', 4),
        'product': ('GPU servers close-up', 'A rack of GPU servers seen close up, thick power cables and cooling pipes, '
                    'rows of small status lights, brushed aluminium front panels.', 'cold fluorescent server room light', 0),
        'metaphor': ('chip on a lab bench', 'A large accelerator chip resting on an anti-static mat on a lab bench, '
                     'tweezers and a magnifying lamp beside it, dust in the air.', 'a magnifying lamp with cold light', 2),
        'place2': ('empty research desk', 'An empty desk in a dark research lab with an out-of-focus monitor, a notebook '
                   'and a cup of tea, cables running to a workstation under the desk.', 'cold monitor glow in a dim room', 3),
    },
}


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


def problems(scenes, people, banned_words):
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
        if st != 'other' and settings.count(st) > 1:
            out.append('setting %s is used twice: every scene needs its own setting' % st)
    for i, s in enumerate(scenes, 1):
        out += ['scene %d: %s' % (i, m) for m in scene_problems(s, banned_words)]
    return out


def scene_problems(s, banned_words):
    out = []
    p, light = s.get('prompt') or '', s.get('light') or ''
    words = p.split()
    if not 20 <= len(words) <= 55:
        out.append('prompt has %d words, write 20 to 55' % len(words))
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


def ask_scenes(ollama, model, doc, section_style, count=4, topic=None, timeout_s=300, extra_names=(), monotonic=time.monotonic):
    """Returns (scenes, meta). Each scene: label, subject (the prompt), light, alt, scene_type, setting,
    why_matches_article, source ('gemma' | 'fallback'), screens False."""
    text, facts = article_text(doc)
    people = people_allowed(topic)
    banned = illustrate.forbidden_words(doc, extra_names)
    user = ('Article type: %s. Person scenes allowed: %d.\nWrite exactly %d scenes.\nKey facts: %s\n\nFull article text '
            '(read it all; never copy names, numbers or identifiers into the scenes):\n%s'
            % ('about people (%s)' % topic.get('kind') if people else 'a vulnerability in a product', people, count,
               facts, text))
    messages = [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user}]
    meta = {'duration_ms': 0, 'outcome': 'ok', 'attempts': 0, 'problems': [], 'refused': 0, 'fallback': 0}
    t0 = monotonic()
    got = []
    try:
        for attempt in range(REWRITES + 1):
            left = timeout_s - (monotonic() - t0)
            if left <= 5:
                break
            value, raw, _m = ollama.chat(model, messages, SCENE_PARAMETERS, scene_schema(count), left)
            got = list(value.get('scenes') or [])
            meta['attempts'] = attempt + 1
            bad = problems(got, people, banned)
            meta['problems'].append(bad)
            if not bad:
                break
            messages += [{'role': 'assistant', 'content': raw},
                         {'role': 'user', 'content': 'Check and rewrite the scenes before any picture is made. Problems:\n- '
                          + '\n- '.join(bad) + '\nKeep the scenes that have no problem unchanged.'}]
    except Exception as e:  # noqa: BLE001 - any model failure falls back to fixed scenes, text is never redone
        meta['outcome'] = getattr(e, 'outcome', type(e).__name__)
    meta['duration_ms'] = int((monotonic() - t0) * 1000)
    return complete(got, people, banned, section_style, count, meta), meta


def complete(got, people, banned, section_style, count, meta):
    """Keep the valid scenes (type limits respected), then add fallbacks for the missing types."""
    out, settings = [], set()
    persons = 0
    for s in got[:count]:
        st = s.get('setting')
        if scene_problems(s, banned) or (st in settings and st != 'other') or \
                (s.get('scene_type') == 'person' and persons >= people) or \
                (s.get('scene_type') == 'metaphor' and any(x['scene_type'] == 'metaphor' for x in out)):
            meta['refused'] += 1
            continue
        persons += s.get('scene_type') == 'person'
        settings.add(st)
        out.append({'label': s['label'].strip(), 'subject': s['prompt'].strip(), 'light': s['light'].strip(),
                    'alt': s['alt'], 'scene_type': s['scene_type'], 'setting': st,
                    'why_matches_article': s.get('why_matches_article', ''), 'screens': False, 'source': 'gemma'})
    fb = FALLBACK.get(section_style, FALLBACK['cyber'])
    need = [t for t in ('place', 'product', 'metaphor') if not any(x['scene_type'] == t for x in out)]
    need += ['place2', 'product', 'place'] * count
    for t in need:
        if len(out) >= count:
            break
        label, subject, light, alt = fb[t]
        if any(x['label'] == label for x in out):
            continue
        kind = 'place' if t == 'place2' else t
        if kind == 'metaphor' and any(x['scene_type'] == 'metaphor' for x in out):
            continue
        out.append({'label': label, 'subject': subject, 'light': light, 'alt': illustrate.ALTS[alt], 'scene_type': kind,
                    'setting': 'other', 'why_matches_article': '', 'screens': False, 'source': 'fallback'})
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
