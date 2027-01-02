"""The two story pictures beside the two old shots (owner, 02.01.2027): 'attack', a real thing and what the attack does to it, and
'person', one person from behind who notices what came of it. They come from story-scenes.json, drawings the owner has seen. At night
Gemma only says what kind of product it is, what the attack does and which of the offered scenes fits; it never changes a description.
The site takes the first picture of a batch as the cover, so the first one goes round the CIRCLE from article to article. A scene is
switched off with its number in the line "off" of story-scenes.json."""
import base64
import io
import json
import re
from pathlib import Path

from PIL import Image

from . import realistic
from .realistic import COMPOSITION_TECH, NO_MARKS_TECH, NO_PEOPLE, SHOTS, STYLE_TECH

CATALOGUE = json.loads(Path(__file__).with_name('story-scenes.json').read_text(encoding='utf-8'))
CIRCLE = ('old', 'attack', 'old', 'person')
KINDS = ('attack', 'person')
BACK, OFFER = 12, 5                     # a scene of the last twelve articles is not offered; at most five are
COVERS = 10                             # a warning triangle in one of so many articles at most
PARAMETERS = {'num_ctx': 16384, 'temperature': 0, 'max_output_tokens': 300}      # the context the writer has loaded
WHAT = ('An article of a cybersecurity news site:\n{facts}\n{text}\n\nsystem: what kind of product it is about.\n{systems}\n'
        'attack: what the attack does above all.\n{attacks}')
WHICH = ('Now choose the two photographs that fit this article best, one of each list. Send their names.\nattack:\n{attack}\nperson:\n{person}')
LOOK = ('A photograph from a news site. people: how many people are in it. face_visible: the eyes, the nose or the mouth of a person can be seen; the back '
        'of a head, an ear or the edge of a cheek is not a face. weapon_like: a person holds a thing that looks like a gun, a baton or another weapon, or '
        'wears one or a holster on the belt. readable: words in the picture that can really be read, copied letter for letter; leave it empty when there '
        'are only strokes, blocks or blurred signs.')
LOOK_FIELDS = {'people': {'type': 'integer', 'minimum': 0, 'maximum': 9}, 'face_visible': {'type': 'boolean'}, 'weapon_like': {'type': 'boolean'},
               'readable': {'type': 'string', 'maxLength': 120}}


def shape(**fields):
    return {'type': 'object', 'additionalProperties': False, 'required': list(fields), 'properties': fields}


def others(history, job_id):
    return [h for h in history if h.get('job_id') != job_id]


def turn_of(history, job_id):
    """The place of the article on the circle: the one it has already, else the next one."""
    for h in history:
        if h.get('job_id') == job_id and isinstance(h.get('turn'), int):
            return h['turn']
    return max((h['turn'] for h in history if isinstance(h.get('turn'), int)), default=-1) + 1


def cover_of(entry):
    """What the first picture of an article was: a shot of the old kind or the name of a scene."""
    return str((entry.get('settings') or [''])[0]).split('/')[-1]


def old_shots(history, job_id, count=2):
    """The shots that were away longest. The first of them may be the cover: it is not the shot of the last two old covers."""
    before = others(history, job_id)
    seen = {sh: -1 for sh in SHOTS}
    for i, h in enumerate(before):
        seen.update({sh: i for sh in (str(s).split('/')[-1] for s in h.get('settings') or []) if sh in seen})
    covers = [c for c in map(cover_of, before) if c in SHOTS][-2:]
    by_age = sorted(SHOTS, key=seen.get)
    first = next(sh for sh in by_age if sh not in covers)
    return [first] + [sh for sh in by_age if sh != first][:count - 1]


def offered(history, job_id, kind, system, attack=None):
    """Up to five scenes for this product that the last twelve articles did not have, those that show this attack first. When all of
    them were used, the one that was away longest."""
    before = others(history, job_id)
    last = {sid: i for i, h in enumerate(before) for sid in h.get('settings') or []}
    no_triangle = any(h.get('triangle') for h in before[-(COVERS - 1):])
    fit = [s for s in CATALOGUE['scenes'] if s['kind'] == kind and system in s['systems'] and s['number'] not in CATALOGUE['off']
           and not (s.get('triangle') and no_triangle)]
    fresh = [s for s in fit if last.get(s['id'], -BACK - 1) < len(before) - BACK]
    fresh.sort(key=lambda s: (attack not in s['attacks'], last.get(s['id'], -1)))
    return fresh[:OFFER] or sorted(fit, key=lambda s: last[s['id']])[:1]


def choose(ollama, model, doc, guess, history, job_id, timeout_s=90):
    """([attack scene, person scene], what Gemma said). An answer that is missing or wrong: the first scene that fits."""
    said, talk = {'system': guess, 'attack': None}, []

    def ask(text, fields):
        talk.append({'role': 'user', 'content': text})
        got, raw, _m = ollama.chat(model, talk, PARAMETERS, shape(**{k: {'enum': v} for k, v in fields.items()}), timeout_s)
        talk.append({'role': 'assistant', 'content': raw})
        return {k: got.get(k) for k, v in fields.items() if got.get(k) in v}
    lines = lambda d: '\n'.join('- %s: %s' % x for x in d.items())
    try:
        text, facts = realistic.article_text(doc)
        said.update(ask(WHAT.format(facts=facts, text=text, systems=lines(CATALOGUE['systems']), attacks=lines(CATALOGUE['attacks'])),
                        {'system': list(CATALOGUE['systems']), 'attack': list(CATALOGUE['attacks'])}))
    except Exception as e:  # noqa: BLE001 - the product name and the order of the list decide
        said['failed'] = type(e).__name__
    there = {k: offered(history, job_id, k, said['system'], said['attack']) for k in KINDS}
    said['offered'] = {k: [s['id'] for s in there[k]] for k in KINDS}
    names = {}
    try:
        names = ask(WHICH.format(**{k: '\n'.join('- %s: %s' % (s['id'], s['label']) for s in there[k]) for k in KINDS}), said['offered'])
    except Exception as e:  # noqa: BLE001 - the first scene that fits
        said['failed'] = type(e).__name__
    said['answer'] = names
    out = []
    for k in KINDS:
        wanted = [s for s in there[k] if s['id'] == names.get(k)] + there[k]
        out.append(next((s for s in wanted if s['family'] not in {x['family'] for x in out}), wanted[0]))
    return out, said


def drawing(s, attacked):
    """A scene of the catalogue for illustrate.render: the colour of the event is put in, nothing else changes."""
    flag = 'true' if attacked else 'false'
    glow = CATALOGUE['glow'][flag]
    text, light = (s[k].replace('{glow}', glow) for k in ('prompt', 'light'))
    person = s['kind'] == 'person'
    return {'label': s['label'], 'subject': text, 'light': light, 'alt': s['alt'], 'scene_type': s['kind'], 'setting': s['id'], 'screens': False,
            'why_matches_article': '', 'source': 'catalogue', 'triangle': bool(s.get('triangle')), 'upsampler': False,
            'prompt': ' '.join([text, CATALOGUE['framing'], 'Lit by %s.' % light, CATALOGUE['event'][flag], COMPOSITION_TECH, STYLE_TECH,
                                CATALOGUE['screens'], CATALOGUE['person'] if person else NO_PEOPLE, CATALOGUE['no_hall'], NO_MARKS_TECH])}


def look_at(ollama, model, im, kind, timeout_s=120):
    """What Gemma sees in a finished picture. Only plain faults count: a face, a wrong number of people, a weapon, words that can be read."""
    buf = io.BytesIO()
    small = im.convert('RGB')
    small.thumbnail((1600, 900), Image.LANCZOS)
    small.save(buf, 'JPEG', quality=92)
    got, _raw, _m = ollama.chat(model, [{'role': 'user', 'content': LOOK, 'images': [base64.b64encode(buf.getvalue()).decode('ascii')]}], PARAMETERS,
                                shape(**LOOK_FIELDS), timeout_s)
    return dict(got, faults=[name for name, wrong in (
        ('face', got['face_visible']), ('people', got['people'] != (kind == 'person')), ('weapon', got['weapon_like']),
        ('letters', bool(re.search(r'[^\W_]{3}', got['readable'])))) if wrong])
