"""Demo / benchmark of worker v3.1 on the three saved fixtures (Drupal, Vates, MSRC RSS): document/4 text with the local
model, the full local result check, then c2-illustrations/1 pictures (Gemma scenes -> FLUX 3 Klein via the loopback
ComfyUI -> montage -> hero + social), with times. No VPS, no queue, no claim, no upload: the jobs are the local synthetic
benchmark jobs of bench4.py; the prepare body is only validated against the contract schema.

Usage: python -X utf8 e2e/run_bench4.py <out_dir> [--style cyber|ai_news] [--count 3|4] [name ...]
Writes per job: <name>.document.json, <name>.txt, <name>.result.json, <name>-v<k>-hero.webp / -social.webp,
<name>-v<k>-full.png (montaged frame before export, for review), <name>.illustrations.json (scenes, subjects, seeds,
timings; local only) and summary.json. Raw prompts/responses only under <out_dir>/raw.
"""
import argparse
import json
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from c2worker import WORKER_VERSION, article, facts, illustrate, validate  # noqa: E402
from c2worker.article import Pipeline, PipelineFailed  # noqa: E402
from c2worker.comfy import Comfy  # noqa: E402
from c2worker.contexts import Contexts  # noqa: E402
from c2worker.jsonutil import sha256_jcs  # noqa: E402
from c2worker.ollama import Ollama  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402
import bench4  # noqa: E402

MODEL = 'gemma4:31b'


class MemoryStore:
    def __init__(self):
        self.raw = []

    def journal(self, job_id, attempt, index, stage, record):
        self.raw.append(record)


def _src_label(snap, sid):
    s = next(x for x in snap['sources'] if x['id'] == sid)
    if s['role'] == 'cyberdat_context':
        p = s['context_provenance']
        return 'CyberDat owner-approved context: %s (record %s, %s)' % (p['key'], p['record_revision'], p['release_id'])
    return '%s (%s) %s' % (s['publisher'], s['role'], s['url'] or '')


def text_view(doc, job):
    snap = job['input']['evidence_snapshot']
    kf = doc['key_facts']
    out = [doc['headline_hook'], '=' * min(len(doc['headline_hook']), 100), '', doc['dek'], '', 'In 30 seconds']
    out += ['- ' + t for t in doc['tldr']]
    out += ['', 'Why it matters'] + [p + '\n' for p in doc['why_it_matters']]
    out += ['What happened'] + [p + '\n' for p in doc['what_happened']]
    if doc.get('attack_steps'):
        out.append('How the attack works')
        out += ['%d. %s. %s' % (i + 1, s['title'].rstrip('.'), s['text']) for i, s in enumerate(doc['attack_steps'])]
        out.append('')
    if doc.get('affected_table'):
        out.append('Affected and fixed versions')
        out.append('| Component | Vulnerable | Fixed |')
        out += ['| %s | %s | %s |' % (r['component'], r['vulnerable'], r['fixed']) for r in doc['affected_table']]
        out.append('')
    out.append('How to check')
    out += ['- ' + c['text'] for c in doc['how_to_check']]
    out += ['', 'What to do'] + ['[ ] ' + a['text'] for a in doc['what_to_do']]
    out += ['', 'What the sources do not say'] + ['- ' + u for u in doc['unknowns']]
    nf = 'not supplied by the frozen sources'
    out += ['', 'Fact card', '  CVE: %s' % kf['cve'], '  Status: %s' % kf['status'], '  Product: %s' % kf['product'],
            '  Impact: %s' % (kf['impact'] if kf['impact'] is not None else nf),
            '  Fixed in: %s' % (', '.join(kf['fixed_in']) if kf['fixed_in'] else nf),
            '  CWE: %s' % (', '.join(kf['cwe']) if kf['cwe'] else nf)]
    related = article.card_related_cves(doc, snap['topic'].get('primary_cve'))
    if related:                                                   # never the task's own CVE; no line when none is left
        out.append('  Related CVE: %s' % ', '.join(related))
    out += ['', 'About ' + kf['product'], doc['about_product']]
    out += ['', 'Sources'] + ['[%d] %s' % (s['number'], _src_label(snap, s['source_id'])) for s in doc['sources']]
    return '\n'.join(out) + '\n'


def lengths(doc):
    cp = len
    return {'why_it_matters': [cp(p) for p in doc['why_it_matters']], 'what_happened': [cp(p) for p in doc['what_happened']],
            'how_to_check': len(doc['how_to_check']), 'what_to_do': len(doc['what_to_do']), 'unknowns': len(doc['unknowns'])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('out')
    ap.add_argument('names', nargs='*')
    ap.add_argument('--style', default='cyber', choices=illustrate.STYLES)
    ap.add_argument('--count', type=int, default=4, choices=(3, 4))
    ap.add_argument('--text-only', action='store_true')
    a = ap.parse_args()
    out = Path(a.out)
    (out / 'raw').mkdir(parents=True, exist_ok=True)
    schemas = Schemas()
    caps = facts.load_caps(schemas.root)
    scanner = facts.Scanner(caps)
    contexts = Contexts(schemas.root)
    ollama = Ollama()
    jobs = bench4.build_all(schemas.root, scanner, ollama.digests())
    summary = {'worker': WORKER_VERSION, 'ollama': ollama.version(), 'style': a.style, 'runs': {}}
    t0 = time.monotonic()
    warm_ms = ollama.warm(MODEL)
    summary['gemma_warm_s_first'] = round(warm_ms / 1000, 1)
    for name in a.names or list(jobs):
        job = jobs[name]
        validate.validate_job(job, schemas, scanner, contexts)
        validate.check_local_digests(job, ollama.digests())
        store = MemoryStore()
        pipe = Pipeline(ollama, store, scanner, caps, contexts, WORKER_VERSION, ollama.version())
        entry = {'format': job['input']['brief']['allowed_format'],
                 'admission': job['input']['evidence_snapshot']['admission']['decision']}
        ts = time.monotonic()
        try:
            doc, prov, diag = pipe.run(job, time.monotonic() + 855)
            entry['outcome'] = 'document'
        except PipelineFailed as e:
            doc, prov, diag = None, None, e.detail.get('diagnostics', {})
            entry['outcome'] = 'fail %s at %s' % (e.code, e.stage)
            entry['final_code'] = diag.get('final_code')
        entry['text_s'] = round(time.monotonic() - ts, 1)
        entry['calls'] = diag.get('calls')
        entry['findings_final'] = diag.get('final')
        (out / 'raw' / (name + '.json')).write_text(json.dumps(store.raw, ensure_ascii=False, indent=1), encoding='utf-8')
        if doc is None:
            summary['runs'][name] = entry
            print(name, entry['outcome'], entry['text_s'], 's', flush=True)
            continue
        result = {'schema': 'cyberdat-content-result/2.3', 'input_sha256': job['input_sha256'],
                  'evidence_sha256': job['input']['evidence_sha256'], 'document': doc, 'provenance': prov,
                  'local_checks': dict(validate.LOCAL_CHECKS)}
        try:
            validate.validate_result(result, job, schemas, scanner, contexts, [job['lease']['lease_token']])
            entry['local_result_check'] = 'PASS'
        except validate.Invalid as e:
            entry['local_result_check'] = 'REJECT ' + e.code
        entry['tokens'] = prov['tokens']
        entry['lengths_cp'] = lengths(doc)
        entry['cwe'] = doc['key_facts']['cwe']
        entry['related_cve'] = doc['related_cve']
        (out / (name + '.document.json')).write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding='utf-8')
        (out / (name + '.result.json')).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding='utf-8')
        (out / (name + '.txt')).write_text(text_view(doc, job), encoding='utf-8')
        print(name, entry['outcome'], entry['text_s'], 's', entry['local_result_check'], flush=True)
        if not a.text_only:
            dsha = sha256_jcs(doc)
            topic = job['input']['evidence_snapshot']['topic']
            comfy = Comfy(log_dir=out / 'comfyui')
            variants, timings = illustrate.run(ollama, MODEL, comfy, doc, dsha, a.style, a.count,
                                               extra_names=[topic['product'], job['input']['brief']['target']['vendor']])
            files = []
            for k, v in enumerate(variants, 1):
                for r in ('hero', 'social'):
                    ext = 'webp' if v[r]['mime'] == 'image/webp' else 'png'
                    p = out / ('%s-v%d-%s.%s' % (name, k, r, ext))
                    p.write_bytes(v[r]['data'])
                    files.append({'file': p.name, 'bytes': v[r]['bytes'], 'sha256': v[r]['sha256'],
                                  'ladder_step': v[r]['ladder_step']})
                v['local']['full'].save(out / ('%s-v%d-full.png' % (name, k)))
            body = {'schema': 'cyberdat-content-illustration-prepare/1', 'protocol': '2.3', 'request_id': str(uuid.uuid4()),
                    'idempotency_key': str(uuid.uuid4()), 'job_id': job['input']['job_id'], 'draft_version': 1,
                    'document_sha256': dsha, 'policy': 'c2-illustrations/1', 'variants': illustrate.prepare_variants(variants)}
            entry['prepare_schema_valid'] = schemas.is_valid('illustration-prepare.schema.json', body)
            entry['illustrations'] = {'timings': timings, 'files': files,
                                      'per_image_generate_s': [v['local']['generate_s'] for v in variants],
                                      'per_image_post_s': [v['local']['post_s'] for v in variants]}
            (out / (name + '.illustrations.json')).write_text(json.dumps(
                {'variants': [{'scene': v['scene'], 'alt': v['alt'], 'caption': v['caption'],
                               'local': {k2: v['local'][k2] for k2 in v['local'] if k2 != 'full'}} for v in variants],
                 'timings': timings, 'prepare_body_without_bytes': body}, ensure_ascii=False, indent=1), encoding='utf-8')
            print(name, 'illustrations', len(variants), timings.get('total_s'), 's', flush=True)
        summary['runs'][name] = entry
        (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding='utf-8')
    summary['total_s'] = round(time.monotonic() - t0, 1)
    (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding='utf-8')


if __name__ == '__main__':
    main()
