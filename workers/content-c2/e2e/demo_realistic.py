"""Demo of the realistic-v2 cover backgrounds (STYLE.md section 9) on the three saved fixtures (Drupal, Vates, MSRC RSS).

Reads the documents of an earlier run_bench4.py demo (no text step), then for each: Gemma scenes from the whole
document -> unload Gemma -> FLUX 3 Klein via the loopback ComfyUI (no montage) -> hero 1600x900 + social 1200x630
under the image profile given (default c2-illustrations/2) -> warm Gemma. No VPS, no queue, no claim, no upload.

Usage: python -X utf8 e2e/demo_realistic.py <documents_dir> <out_dir> [--policy c2-illustrations/2] [--no-upsampler]
       [--exchange] [name ...]
--exchange adds e2e/fixtures/exchange-synthetic.document.json (SYNTHETIC document, context key microsoft-exchange).
The articles run in order with one shared local scene history (as the worker keeps it), so settings of the last three
articles are not offered again.
Writes <name>-v<k>-hero.webp / -social.webp, <name>-v<k>-full.png, <name>.illustrations.json (scenes, the verbatim
FLUX prompt, upsampler caption, timings; local only), contact-sheet.png, preview-overlay.png (a plain TEST plate on
the left of every hero: product name + one line, only to see that the space is free; not the final design) and
summary.json.
"""
import argparse
import json
import sys
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from c2worker import ILLUSTRATIONS_POLICY_V2, ILLUSTRATIONS_LIMITS, WORKER_VERSION, facts, illustrate, realistic  # noqa: E402
from c2worker.comfy import Comfy  # noqa: E402
from c2worker.jsonutil import sha256_jcs  # noqa: E402
from c2worker.ollama import Ollama  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402
import bench4  # noqa: E402

MODEL = 'gemma4:31b'
FONT = 'C:/Windows/Fonts/segoeuib.ttf'
FONT_LIGHT = 'C:/Windows/Fonts/segoeui.ttf'


def font(path, size):
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def label(im, text, size=22):
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, im.width, size + 12), fill=(0, 0, 0))
    d.text((8, 4), text, fill=(255, 255, 255), font=font(FONT_LIGHT, size))


def contact_sheet(rows, path, w=480):
    """rows: [(name, [Image hero, ...])] -> one grid, one row per article."""
    h = w * 9 // 16
    cols = max(len(r[1]) for r in rows)
    sheet = Image.new('RGB', (cols * (w + 8) + 8, len(rows) * (h + 8) + 8), (24, 24, 24))
    for y, (name, ims) in enumerate(rows):
        for x, im in enumerate(ims):
            t = im.convert('RGB').resize((w, h), Image.LANCZOS)
            label(t, '%s v%d' % (name, x + 1), 16)
            sheet.paste(t, (8 + x * (w + 8), 8 + y * (h + 8)))
    sheet.save(path)


def plate(im, product, line):
    """A plain TEST plate on the left 45 % (not the final VPS design)."""
    im = im.convert('RGB').copy()
    d = ImageDraw.Draw(im, 'RGBA')
    W, H = im.size
    x0, x1 = int(W * 0.05), int(W * 0.45)
    d.rectangle((x0, int(H * 0.30), x1, int(H * 0.70)), fill=(10, 12, 20, 200), outline=(180, 156, 255, 255), width=3)
    big, small = font(FONT, int(H * 0.075)), font(FONT_LIGHT, int(H * 0.035))
    words, lines, cur = product.split(), [], ''
    for wd in words:                                                # wrap the product name into the plate
        t = (cur + ' ' + wd).strip()
        if d.textlength(t, font=big) > (x1 - x0) * 0.88 and cur:
            lines.append(cur)
            cur = wd
        else:
            cur = t
    lines.append(cur)
    y = int(H * 0.34)
    for ln in lines[:2]:
        d.text((x0 + 24, y), ln, fill=(255, 255, 255), font=big)
        y += int(H * 0.085)
    d.text((x0 + 24, y + 6), line, fill=(180, 156, 255), font=small)
    d.line((int(W * 0.45), 0, int(W * 0.45), H), fill=(255, 80, 80, 140), width=2)  # the 45 % border, for review
    return im


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('docs')
    ap.add_argument('out')
    ap.add_argument('names', nargs='*')
    ap.add_argument('--policy', default=ILLUSTRATIONS_POLICY_V2, choices=sorted(ILLUSTRATIONS_LIMITS))
    ap.add_argument('--no-upsampler', action='store_true')
    ap.add_argument('--count', type=int, default=4, choices=(3, 4))
    ap.add_argument('--exchange', action='store_true')
    a = ap.parse_args()
    docs, out = Path(a.docs), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    schemas = Schemas()
    scanner = facts.Scanner(facts.load_caps(schemas.root))
    ollama = Ollama()
    jobs = bench4.build_all(schemas.root, scanner, ollama.digests())
    summary = {'worker': WORKER_VERSION, 'look': 'realistic', 'policy': a.policy, 'upsampler': not a.no_upsampler,
               'runs': {}}
    t0 = time.monotonic()
    ollama.warm(MODEL)
    sheet, overlay, history = [], [], []
    names = (a.names or list(jobs)) + (['exchange'] if a.exchange else [])
    for n_job, name in enumerate(names):
        if name == 'exchange':
            doc = json.loads((HERE / 'fixtures' / 'exchange-synthetic.document.json').read_text(encoding='utf-8'))
            doc.pop('_note', None)
            topic = {'kind': 'cve', 'product': 'Microsoft Exchange Server'}
            ctx, extra, style = ['microsoft-exchange'], ['Microsoft Exchange Server', 'Microsoft'], 'cyber'
        else:
            job = jobs[name]
            doc = json.loads((docs / (name + '.document.json')).read_text(encoding='utf-8'))
            snap = job['input']['evidence_snapshot']
            topic = snap['topic']
            ctx = [x['context_provenance']['key'] for x in snap['sources'] if x.get('role') == 'cyberdat_context']
            extra = [topic['product'], job['input']['brief']['target']['vendor']]
            style = job['input']['brief'].get('section_style') or 'cyber'
            if style not in illustrate.STYLES:
                style = 'cyber'
        comfy = Comfy(log_dir=out / 'comfyui', upsampler=not a.no_upsampler)
        variants, timings = illustrate.run(ollama, MODEL, comfy, doc, sha256_jcs(doc), style, a.count,
                                           extra_names=extra, look='realistic', topic=topic, policy=a.policy,
                                           context_keys=ctx, recent=realistic.recent_settings(history))
        history.append({'job_id': n_job, 'settings': [v['local'].get('setting') for v in variants]})
        files, heroes, plated = [], [], []
        for k, v in enumerate(variants, 1):
            for r in ('hero', 'social'):
                p = out / ('%s-v%d-%s.webp' % (name, k, r))
                p.write_bytes(v[r]['data'])
                files.append({'file': p.name, 'bytes': v[r]['bytes'], 'ladder_step': v[r]['ladder_step']})
            v['local']['full'].save(out / ('%s-v%d-full.png' % (name, k)))
            hero = Image.open(out / ('%s-v%d-hero.webp' % (name, k)))
            heroes.append(hero)
            plated.append(plate(hero, doc['key_facts']['product'], 'TEST plate - not the final design'))
        sheet.append((name, heroes))
        overlay.append((name, plated))
        (out / (name + '.illustrations.json')).write_text(json.dumps(
            {'topic_kind': topic.get('kind'), 'section_style': style,
             'variants': [{'scene': v['scene'], 'alt': v['alt'], 'caption': v['caption'],
                           'local': {k2: v['local'][k2] for k2 in v['local'] if k2 != 'full'}} for v in variants],
             'timings': timings, 'files': files}, ensure_ascii=False, indent=1), encoding='utf-8')
        summary['runs'][name] = {'topic_kind': topic.get('kind'), 'timings': timings, 'files': files,
                                 'product_type': timings['scenes'].get('product_type'),
                                 'rewrites': timings['scenes'].get('rewrites'),
                                 'fallback': timings['scenes'].get('fallback'),
                                 'plate_redraws': timings.get('plate_redraws'),
                                 'plate': [v['local'].get('plate') for v in variants],
                                 'scene_types': [v['local'].get('scene_type') for v in variants],
                                 'settings': [v['local'].get('setting') for v in variants]}
        print(name, len(variants), timings.get('total_s'), 's', flush=True)
        contact_sheet(sheet, out / 'contact-sheet.png')
        contact_sheet(overlay, out / 'preview-overlay.png')
        (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding='utf-8')
    summary['total_s'] = round(time.monotonic() - t0, 1)
    (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding='utf-8')


if __name__ == '__main__':
    main()
