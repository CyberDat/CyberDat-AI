"""The four backgrounds of a story: real chips, wafers, accelerators, robots and the glowing structure of a neural network
(scenes.json, the pictures the owner accepted). Gemma only chooses which four fit the story, one of each family; what is drawn stands in
the catalogue. A scene of the last stories is not offered again. No server halls, no people, no violet light and no writing."""
import json
from pathlib import Path

import numpy as np

from ..illustrate import ALTS
from ..realistic import plate_check
from ..writer_page import shape_of, some

CATALOGUE = json.loads(Path(__file__).with_name('scenes.json').read_text(encoding='utf-8'))
COUNT, HISTORY, EDGE = 4, 3, 0.35
QUESTION = ('You choose the pictures for a news page about AI. Every picture shows one real object, photographed close up. The story:\n{story}\n\n'
            'The pictures there are:\n{scenes}\n\nWhich four fit this story best? Take them from four different families, the best first. Send their names.')
NO = 'No people, no hands. No logos, no brand names, no readable text, no numbers, no signage. No screens.'


def offered(history, job):
    """The scenes the last stories did not have, at least one of every family."""
    used = {s for h in [h for h in history if h.get('job_id') != job][-HISTORY:] for s in h.get('settings') or []}
    fresh = [s for s in CATALOGUE['scenes'] if s['id'] not in used]
    have = {s['family'] for s in fresh}
    return fresh + [s for s in CATALOGUE['scenes'] if s['family'] not in have]


def four(chosen, there):
    """Four scenes of four families: the chosen ones first, then the others in the order of the catalogue."""
    by_id, out = {s['id']: s for s in there}, []
    for s in [by_id[i] for i in chosen if i in by_id] + there:
        if len(out) < COUNT and s['family'] not in {x['family'] for x in out}:
            out.append(s)
    return out


def prompt(s):
    return ' '.join([s['prompt'], CATALOGUE['framing'][s['kind']], 'Lit by %s.' % s['light'], CATALOGUE['composition'], CATALOGUE['style'], NO])


def hard_edge(im):
    """The share of rows in which the picture begins at one straight upright line beside plain black, as if it were cut off there."""
    a = np.asarray(im.convert('L').resize((800, 450)), dtype=np.int16)
    step = (a[:, 14:640] - a[:, 12:638] > 14).mean(axis=0)
    black = np.array([(a[:, x:x + 10] < 14).mean() for x in range(step.size)])
    return round(float((step * (black > 0.97)).max()), 2)


def check(im):
    """The check of every background, and no picture that is cut off in the middle: drawn once more, the better one stays."""
    ok, m = plate_check(im)
    m['edge'] = hard_edge(im)
    if m['edge'] >= EDGE:
        m['score'] = round(m['score'] + 1 + m['edge'], 3)
        ok = False
    return ok, m


def plan(model, doc, history, job):
    """[scene] for illustrate.render, each with its finished prompt."""
    there = offered(history, job)
    story = '\n'.join([doc['headline'], doc['dek'], *doc['what_is_new'][:2]])
    got = None
    try:
        name = {'type': 'string', 'enum': [s['id'] for s in there]}
        got = model.json('draft', QUESTION.format(story=story, scenes='\n'.join('- %s (family %s): %s' % (s['id'], s['family'], s['label']) for s in there)), 200, shape_of(names=some(name, 4, 6)))
    except Exception:  # noqa: BLE001 - without an answer the first scene of every family is drawn
        pass
    return [{'label': s['label'], 'subject': s['prompt'], 'prompt': prompt(s), 'alt': ALTS[4 if s['family'] in ('neural', 'robot') else 2], 'screens': False, 'source': 'catalogue', 'setting': s['id'],
             'scene_type': s['family'], 'why_matches_article': ''} for s in four((got or {}).get('names') or [], there)]
