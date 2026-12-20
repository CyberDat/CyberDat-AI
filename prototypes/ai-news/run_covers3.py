"""AI News covers v3, 'silicon and intelligence': python run_covers3.py <worker_dir> <proto_dir> [story,...|sheet] [outdir]
Scenes come from scenes-ai.json (chip and wafer macro, accelerators as hero objects, glowing neural structures, robot
arms, mini-PCs and graphics cards); no server halls, racks, cabinets or desks with monitors. One Gemma call per story
picks 4 different scenes from the categories of the story type and fits each prompt to the article; a prompt that
fails the checks is rewritten at most twice, then the catalogue prompt is used. Images are drawn with the C2 worker
code read-only (FLUX via the local ComfyUI, plate check of the left 45 % with one redraw); the worker's framing and
palette are replaced in this process only: teal with warm amber, no violet, no magenta, no haze.
Writes <proto_dir>/<outdir>/<story>-vN-full.png, -hero.webp, <story>.covers.json and contact-sheet.png."""
import json
import re
import sys
import textwrap
import time
import urllib.request
from pathlib import Path

import gpu_guard

HERE = Path(__file__).resolve().parent
CATALOGUE = json.loads((HERE / 'scenes-ai.json').read_text(encoding='utf-8'))
MODEL, NUM_CTX = 'gemma4:31b', 16384
COUNT = 4
REWRITES = 2

STYLE_AI = ('Photo-realistic macro and product photograph, shot on a 100mm macro lens, the main object in crisp sharp '
            'focus with clean well-defined edges, dark studio scene lit by teal light with warm amber accents, clear '
            'air without smoke, fog or haze, high contrast, deep black background.')
COMPOSITION_AI = ('Main subject on the right side of the frame, calm dark negative space on the left: the left two '
                  'fifths of the frame are pure unlit black with nothing in it.')
# Cybersecurity News language and other subjects the owner ruled out for AI News (2026-12-20)
FORBIDDEN_AI = re.compile(
    r'\b(server (?:rooms?|halls?)|data ?cent(?:er|re)s?|racks?|cabinets?|desks?|monitors?|screens?|keyboards?|'
    r'workstations?|violet|purple|magenta|lavender|smoke|haze|hazy|fog|mist|neon|holograms?|faces?|eyes|humanoid|'
    r'android|handshakes?|anatomical|skull|human brain)\b', re.I)


def chat(system, user, schema, temperature=0.5, timeout=600):
    body = {'model': MODEL, 'stream': False, 'keep_alive': '30m', 'format': schema, 'think': False,
            'options': {'temperature': temperature, 'num_ctx': NUM_CTX},
            'messages': [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]}
    req = urllib.request.Request('http://127.0.0.1:11434/api/chat', data=json.dumps(body).encode('utf-8'),
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
        out = json.loads(r.read().decode('utf-8'))
    return json.loads(out['message']['content'])


def article(doc):
    parts = [doc['headline'], doc['dek']] + list(doc.get('short_version') or [])
    for paras in (doc.get('sections') or {}).values():
        for p in paras:
            parts.append(' '.join(s['text'] for s in p['sentences']))
    parts += ['%s: %s' % (k['field'], k['value']) for k in doc.get('key_facts') or []]
    return '\n'.join(parts)


def allowed(story_type):
    out = []
    for cat in CATALOGUE['type_category'][story_type]:
        out += [dict(s, category=cat) for s in CATALOGUE['categories'][cat]]
    return out


SYSTEM = (
    'You plan cover photographs for an AI news site. The visual language is "silicon and intelligence": real '
    'chips, dies, wafers, accelerator modules, graphics cards, mini PCs, edge devices, robot arms and sensors, or a '
    'neural network drawn as a glowing structure of light nodes and links. You get the article and a list of '
    'catalogue scenes. Choose exactly 4 different scene ids, the ones that fit the article best, and for each write '
    'a prompt of 60 to 100 words for a photo-realistic image: start with the main object, describe its materials, '
    'surface detail and the light on it. Keep the scene of the chosen id, only fit its details to the article (for '
    'example the form factor of the hardware in the news). If the article is about a hardware product, that product '
    'is the main object in at least two of the 4 prompts. Rules: no people, hands or faces; no readable text, '
    'numbers, logos or brand, company or product names; no server rooms, racks, cabinets, desks, monitors or '
    'screens; no doors, locks, keys, helmets, construction; no anatomical brain, no humanoid robot; no violet or '
    'purple light, no smoke or haze. The light is teal with warm amber accents.')


def schema(ids):
    return {'type': 'object', 'required': ['scenes'], 'properties': {'scenes': {
        'type': 'array', 'minItems': COUNT, 'maxItems': COUNT, 'items': {
            'type': 'object', 'required': ['id', 'prompt', 'why'],
            'properties': {'id': {'type': 'string', 'enum': ids}, 'prompt': {'type': 'string'},
                           'why': {'type': 'string'}}}}}}


STOP = {'with', 'under', 'into', 'from', 'shape', 'close', 'itself', 'glowing', 'opened', 'identical', 'light'}


def anchors(scene):
    """Words of the catalogue label that the fitted prompt must keep (v3 run 1: a 'board on a test bench' id came
    back as a layered neural structure)."""
    words = re.findall(r'[a-z]{4,}', scene['label'].lower())
    return [w for w in words if w not in STOP] or words


def problems(prompt, banned, realistic, scene=None):
    out = []
    if scene is not None:
        low = prompt.lower()
        keep = anchors(scene)
        if not any(re.search(r'\b%s' % re.escape(w[:4]), low) for w in keep):
            out.append('the prompt must show the scene "%s" (mention: %s)' % (scene['label'], ', '.join(keep)))
    n = len(prompt.split())
    if not 45 <= n <= 130:
        out.append('%d words; write 60 to 100' % n)
    for rx, what in ((FORBIDDEN_AI, 'forbidden for AI News'), (realistic.SYMBOLIC, 'symbolic object'),
                     (realistic.PEOPLE_WORDS, 'people')):
        m = rx.search(prompt)
        if m:
            out.append('"%s" is %s' % (m.group(0), what))
    for name in banned:
        if re.search(r'\b%s\b' % re.escape(name), prompt, re.I):
            out.append('name "%s" must not appear' % name)
    return out


def names(story, doc):
    """Brand and product names that must not be written into an image prompt."""
    text = ' '.join([doc['headline'], story['publisher'], story.get('title', '')] +
                    [k['value'] for k in doc.get('key_facts') or [] if k['field'] in
                     ('Model', 'Maker', 'Product', 'Authors/Lab', 'Body', 'Law')])
    out = set(re.findall(r'\b[A-Z][A-Za-z0-9-]*[A-Z0-9][A-Za-z0-9-]*\b|\b[A-Z][a-z]{2,}\b', text))
    common = {'The', 'New', 'And', 'For', 'With', 'News', 'Model', 'Price', 'Prices', 'Pricing', 'Context', 'AI',
              'API', 'GPU', 'CPU', 'Q4', 'M.2', 'From', 'Into', 'Delivers', 'Releases', 'Shipped', 'Says', 'How',
              'What', 'Why', 'Cuts', 'Raises', 'Adds', 'Launches', 'Opens', 'Its', 'Will', 'Now', 'Over', 'After',
              'Deal', 'Act', 'Parliament', 'European', 'Commission', 'Council', 'Accelerators', 'Accelerator'}
    return sorted(n for n in out if n not in common and len(n) > 2)


def plan(story, doc, realistic):
    """4 scenes: (scenes, meta). Gemma chooses and fits; a failed prompt is rewritten, then the catalogue one is used."""
    cat = allowed(story['type'])
    by_id = {s['id']: s for s in cat}
    banned = names(story, doc)
    listing = '\n'.join('- %s (%s, %s): %s' % (s['id'], s['category'], s['label'], s['prompt']) for s in cat)
    user = 'Article:\n%s\n\nCatalogue scenes:\n%s\n\nNames that must not appear in a prompt: %s' % (
        article(doc), listing, ', '.join(banned) or 'none')
    meta = {'banned_names': banned, 'rewrites': 0, 'fallback': 0, 'choice': 'gemma'}
    t0 = time.time()
    try:
        out = chat(SYSTEM, user, schema(sorted(by_id)))['scenes']
    except Exception as e:  # noqa: BLE001 - a failed planning call falls back to the catalogue
        meta['error'] = repr(e)[:200]
        out = []
    chosen, seen = [], set()
    for s in out:
        if s['id'] in by_id and s['id'] not in seen:
            seen.add(s['id'])
            chosen.append(s)
    if len(chosen) < COUNT:                      # fill with catalogue scenes in order, one per category first
        meta['choice'] = 'gemma+catalogue' if chosen else 'catalogue'
        order = sorted(cat, key=lambda s: [x['id'] for x in CATALOGUE['categories'][s['category']]].index(s['id']))
        for s in order:
            if len(chosen) >= COUNT:
                break
            if s['id'] not in seen:
                seen.add(s['id'])
                chosen.append({'id': s['id'], 'prompt': s['prompt'], 'why': 'catalogue', 'source': 'catalogue'})
    scenes = []
    for s in chosen[:COUNT]:
        base = by_id[s['id']]
        prompt, source = s['prompt'], s.get('source', 'gemma')
        for _ in range(REWRITES):
            bad = problems(prompt, banned, realistic, base)
            if not bad or source == 'catalogue':
                break
            meta['rewrites'] += 1
            try:
                prompt = chat(SYSTEM, user + '\n\nRewrite the prompt for scene %s. Problems: %s.\nPrompt: %s' % (
                    s['id'], '; '.join(bad), prompt), {'type': 'object', 'required': ['prompt'],
                                                       'properties': {'prompt': {'type': 'string'}}})['prompt']
            except Exception:  # noqa: BLE001
                break
        if source != 'catalogue' and problems(prompt, banned, realistic, base):
            meta['fallback'] += 1
            prompt, source = base['prompt'], 'catalogue'
        scenes.append({'label': base['label'], 'subject': prompt, 'light': base['light'],
                       'alt': 'AI-generated illustration: %s.' % base['label'], 'scene_type': 'product',
                       'setting': '%s/%s' % (base['category'], s['id']), 'shot': 'ai_' + base['kind'],
                       'screens': False, 'why_matches_article': s.get('why', ''), 'source': source,
                       'scene_id': s['id'], 'category': base['category'], 'kind': base['kind']})
    meta['plan_s'] = round(time.time() - t0, 1)
    return scenes, meta


def apply_overrides(realistic):
    """In this process only: the AI kinds as framing, teal/amber palette without haze, no screens rule."""
    for kind, text in CATALOGUE['kinds'].items():
        realistic.FRAMING['ai_' + kind] = text
    realistic.STYLE_TECH = STYLE_AI
    realistic.COMPOSITION_TECH = COMPOSITION_AI
    realistic.SCREENS_TECH = 'No screens.'


def sheet(out, stories):
    from PIL import Image, ImageDraw, ImageFont
    W, H, pad, head, cap = 480, 270, 12, 34, 40
    font = ImageFont.truetype('C:/Windows/Fonts/segoeui.ttf', 15)
    bold = ImageFont.truetype('C:/Windows/Fonts/segoeuib.ttf', 22)
    small = ImageFont.truetype('C:/Windows/Fonts/segoeui.ttf', 13)
    rows = []
    for name, title in stories:
        p = out / ('%s.covers.json' % name)
        if not p.exists():
            continue
        data = json.loads(p.read_text(encoding='utf-8'))
        items, ok = [], 0
        for v in data['variants']:
            im = Image.open(out / ('%s-v%d-full.png' % (name, v['v']))).convert('RGB')
            im = im.resize((W, int(im.height * W / im.width)))
            if im.height > H:
                t = (im.height - H) // 2
                im = im.crop((0, t, W, t + H))
            ImageDraw.Draw(im).rectangle([2, 2, int(W * 0.40), H - 3], outline=(255, 210, 0), width=1)
            pl = v['plate']
            ok += bool(pl['ok'])
            kept = pl.get('second') if pl.get('kept') == 'second' else pl.get('first')
            items.append((im, pl['ok'], 'v%d %s: %s%s (score %.2f%s)' % (
                v['v'], v['label'], 'плашка OK' if pl['ok'] else 'плашка НЕТ',
                '' if v['source'] == 'gemma' else ', каталог', kept['score'], ', перерисован' if pl['redrawn'] else '')))
        rows.append(('%s: зона плашки %d из %d' % (title, ok, len(items)), items))
    img = Image.new('RGB', (pad + 4 * (W + pad), pad + len(rows) * (head + H + cap + pad) + 24), (14, 20, 22))
    d = ImageDraw.Draw(img)
    y = pad
    for title, items in rows:
        d.text((pad, y), title, font=bold, fill=(220, 240, 236))
        y += head
        for i, (im, good, label) in enumerate(items):
            x = pad + i * (W + pad)
            img.paste(im, (x, y))
            d.multiline_text((x, y + H + 2), '\n'.join(textwrap.wrap(label, 58)[:2]), font=font,
                             fill=(140, 220, 140) if good else (240, 140, 120), spacing=1)
        y += H + cap + pad
    d.text((pad, y), 'AI News v3 «кремний и интеллект», бирюза + тёплый янтарь, без фиолетового и дымки. '
                     'Жёлтая рамка — левые 40 % под плашку; проверка мерит левые 45 %.', font=small, fill=(255, 210, 0))
    img.save(out / 'contact-sheet.png')
    return [r[0] for r in rows]


def main():
    worker_dir, proto = sys.argv[1], Path(sys.argv[2])
    out = proto / (sys.argv[4] if len(sys.argv) > 4 else 'covers-v3')
    out.mkdir(exist_ok=True)
    texts = proto / 'texts-v3'
    all_names = sorted(p.stem for p in texts.glob('*.json') if not p.stem.endswith('.check'))
    arg = sys.argv[3] if len(sys.argv) > 3 else ''
    which = [] if arg == 'sheet' else (arg.split(',') if arg else all_names)
    gpu_guard.c2(worker_dir)
    from c2worker import illustrate, realistic
    from c2worker.comfy import Comfy, DEFAULT_ROOT, DEFAULT_WORKFLOW
    from c2worker.jsonutil import sha256_jcs
    from c2worker.ollama import Ollama
    apply_overrides(realistic)
    titles = [(n, json.loads((texts / (n + '.json')).read_text(encoding='utf-8'))['headline']) for n in all_names]
    for name in which:
        ok, why = gpu_guard.check(worker_dir, needed_min=20)
        print(name, 'guard:', why, flush=True)
        if not ok:
            print('STOP: GPU guard', flush=True)
            break
        story = json.loads((proto / 'inputs' / (name + '.json')).read_text(encoding='utf-8'))
        doc = json.loads((texts / (name + '.json')).read_text(encoding='utf-8'))
        t0 = time.time()
        scenes, meta = plan(story, doc, realistic)
        print(name, 'scenes', [s['scene_id'] + ('' if s['source'] == 'gemma' else '*') for s in scenes], flush=True)
        ollama = Ollama()
        ollama.unload(MODEL)
        comfy = Comfy(port=8188, root=DEFAULT_ROOT, workflow=DEFAULT_WORKFLOW, log_dir=out / 'comfyui', upsampler=True)
        try:
            comfy.start()
            variants = illustrate.render(comfy, scenes, 'cyber', sha256_jcs(doc), look='realistic')
        finally:
            comfy.stop()
            try:
                ollama.warm(MODEL, num_ctx=NUM_CTX)
            except Exception:  # noqa: BLE001 - the next text call loads it again
                meta['gemma_warm_failed'] = True
        rows = []
        for i, (v, s) in enumerate(zip(variants, scenes), 1):
            v['local']['full'].save(out / ('%s-v%d-full.png' % (name, i)))
            (out / ('%s-v%d-hero.%s' % (name, i, 'webp' if v['hero']['mime'] == 'image/webp' else 'jpg'))).write_bytes(
                v['hero']['data'])
            rows.append({'v': i, 'label': s['label'], 'scene_id': s['scene_id'], 'category': s['category'],
                         'kind': s['kind'], 'source': s['source'], 'why': s['why_matches_article'],
                         'subject': s['subject'], 'flux_text': v['local']['flux_text'], 'plate': v['local']['plate'],
                         'generate_s': v['local']['generate_s']})
        data = {'plan': meta, 'variants': rows, 'wall_s': round(time.time() - t0, 1)}
        (out / ('%s.covers.json' % name)).write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str),
                                                     encoding='utf-8')
        print(name, 'plate', sum(1 for r in rows if r['plate']['ok']), '/', len(rows), 'wall', data['wall_s'], 's',
              flush=True)
    print('\n'.join(sheet(out, titles)))


if __name__ == '__main__':
    main()
