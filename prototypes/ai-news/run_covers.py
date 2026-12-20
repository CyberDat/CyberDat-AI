"""Offline covers in the AI News violet style: python run_covers.py <worker_dir> <proto_dir> [story,...]
Uses the C2 worker illustration code read-only (realistic-v3-tech planner, FLUX via the local ComfyUI, per-shot
framing for the plate, plate check with one redraw) with section_style 'ai_news' (STYLE.md section 8, violet light).
Writes <proto_dir>/covers/<story>-vN-full.png, -hero.webp, <story>.covers.json and contact-sheet.png."""
import json
import re
import sys
import textwrap
import time
from pathlib import Path

import gpu_guard


# AI News overrides, applied in this process only (the C2 worker files are not changed): stricter plate framing and
# violet light kept on the equipment, so the haze does not light the plate side. Proposed for the AI profile.
AI_FRAMING = {
    'wide': 'Framing: the row of racks starts at the centre line of the frame and recedes to the right; the whole left '
            'half is an unlit matte black wall and black floor, no rack, cable, light or haze in it.',
    'closeup': 'Framing: the hardware sits in the right half of the frame only, seen at an angle from the right; the '
               'whole left half is an unlit matte black background, nothing in it.',
    'workstation': 'Framing: the desk and one or two monitors stand in the right half of the frame only; the whole '
                   'left half is an unlit matte black wall, no desk edge, screen or light in it.',
    'cabinet': 'Framing: the cabinet stands in the right half of the frame only; the whole left half is an unlit '
               'matte black wall, no cable, glow or haze in it.',
}
AI_LIGHT = ('The violet light (lavender #B49CFF and electric purple #9B5CFF) with cold white falls only on the '
            'equipment; the left half of the frame receives no light and no glowing haze.')
SUBJECT_HINT = {
    'hardware': 'Visual subject: the hardware product itself (for example an accelerator card or module on an '
                'anti-static mat on a lab bench, or inside an edge device), not a data center hall.',
    'research': 'Visual subject: a research lab workstation and compute hardware.',
    'pricing': 'Visual subject: cloud data center hardware that serves an AI API.',
    'model_release': 'Visual subject: GPU servers and an AI compute hall where models run.',
    'regulation': 'Visual subject: AI data center hardware, calm and documentary.',
}


def apply_overrides(realistic):
    realistic.FRAMING.update(AI_FRAMING)
    realistic.LIGHT_AI = AI_LIGHT


def view(doc, story_type=None):
    """The AI News document in the keys the scene planner reads (realistic.article_text)."""
    return {'headline_hook': doc['headline'], 'dek': doc['lead'], 'tldr': [],
            'what_happened': [f['text'] for f in doc['key_facts']], 'why_it_matters': doc['why_it_matters'],
            'unknowns': doc.get('unknowns') or [],
            'about_product': ' '.join([SUBJECT_HINT.get(story_type, '')] + [c['text'] for c in doc.get('context') or []]).strip()}


def names(story, doc):
    """Brand and product names that must not be written into an image prompt."""
    out = set(re.findall(r'\b[A-Z][A-Za-z0-9-]{2,}\b', doc['headline'] + ' ' + story['publisher']))
    return sorted(n for n in out if n.lower() not in {'the', 'new', 'and', 'for', 'with', 'news'})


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
                v['v'], v['setting'].split('/')[-1], 'плашка OK' if pl['ok'] else 'плашка НЕТ',
                '' if v['source'] == 'gemma' else ', запасная', kept['score'], ', перерисован' if pl['redrawn'] else '')))
        rows.append(('%s: зона плашки %d из %d' % (title, ok, len(items)), items))
    img = Image.new('RGB', (pad + 4 * (W + pad), pad + len(rows) * (head + H + cap + pad) + 24), (22, 18, 30))
    d = ImageDraw.Draw(img)
    y = pad
    for title, items in rows:
        d.text((pad, y), title, font=bold, fill=(236, 230, 255))
        y += head
        for i, (im, ok, label) in enumerate(items):
            x = pad + i * (W + pad)
            img.paste(im, (x, y))
            d.multiline_text((x, y + H + 2), '\n'.join(textwrap.wrap(label, 58)[:2]), font=font,
                             fill=(140, 220, 140) if ok else (240, 140, 120), spacing=1)
        y += H + cap + pad
    d.text((pad, y), 'AI News, фиолетовый стиль (STYLE.md §8). Жёлтая рамка — левые 40 % под плашку; проверка мерит левые 45 %.',
           font=small, fill=(255, 210, 0))
    img.save(out / 'contact-sheet.png')
    return [r[0] for r in rows]


def main():
    worker_dir, proto = sys.argv[1], Path(sys.argv[2])
    out = proto / (sys.argv[4] if len(sys.argv) > 4 else 'covers')
    out.mkdir(exist_ok=True)
    overrides = out.name != 'covers'
    all_names = sorted(p.stem for p in (proto / 'texts').glob('*.json') if not p.stem.endswith('.check'))
    which = sys.argv[3].split(',') if len(sys.argv) > 3 and sys.argv[3] not in ('sheet', '') else all_names
    if len(sys.argv) > 3 and sys.argv[3] == 'sheet':
        which = []
    gpu_guard.c2(worker_dir)
    from c2worker import illustrate
    from c2worker.comfy import Comfy, DEFAULT_ROOT, DEFAULT_WORKFLOW
    from c2worker.jsonutil import sha256_jcs
    from c2worker.ollama import Ollama
    from c2worker.worker import MODELS
    from c2worker import realistic
    if overrides:
        apply_overrides(realistic)
    titles = []
    for name in all_names:
        doc = json.loads((proto / 'texts' / (name + '.json')).read_text(encoding='utf-8'))
        titles.append((name, doc['headline']))
    for name in which:
        ok, why = gpu_guard.check(worker_dir, needed_min=20)
        print(name, 'guard:', why, flush=True)
        if not ok:
            print('STOP: GPU guard', flush=True)
            break
        story = json.loads((proto / 'inputs' / (name + '.json')).read_text(encoding='utf-8'))
        doc = json.loads((proto / 'texts' / (name + '.json')).read_text(encoding='utf-8'))
        comfy = Comfy(port=8188, root=DEFAULT_ROOT, workflow=DEFAULT_WORKFLOW, log_dir=out / 'comfyui', upsampler=True)
        t0 = time.time()
        variants, timings = illustrate.run(Ollama(), MODELS[0], comfy, view(doc, story['type'] if overrides else None), sha256_jcs(doc), 'ai_news', 4,
                                           look='realistic', topic={}, extra_names=names(story, doc), recent=())
        rows = []
        for i, v in enumerate(variants, 1):
            v['local']['full'].save(out / ('%s-v%d-full.png' % (name, i)))
            (out / ('%s-v%d-hero.%s' % (name, i, 'webp' if v['hero']['mime'] == 'image/webp' else 'jpg'))).write_bytes(
                v['hero']['data'])
            rows.append({'v': i, 'label': v['scene'], 'setting': v['local']['setting'], 'source': v['local']['source'],
                         'subject': v['local']['subject'], 'flux_text': v['local']['flux_text'],
                         'plate': v['local']['plate'], 'generate_s': v['local']['generate_s']})
        data = {'timings': timings, 'variants': rows, 'wall_s': round(time.time() - t0, 1)}
        (out / ('%s.covers.json' % name)).write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str),
                                                     encoding='utf-8')
        print(name, 'plate', sum(1 for r in rows if r['plate']['ok']), '/', len(rows), 'wall', data['wall_s'], 's',
              'system', (timings.get('scenes') or {}).get('system_type'), flush=True)
    print('\n'.join(sheet(out, titles)))


if __name__ == '__main__':
    main()
