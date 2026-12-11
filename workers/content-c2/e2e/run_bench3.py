"""Generation benchmark for document/3 on the three saved fixtures (Drupal, Vates, MSRC RSS) with the local models.

Runs the worker's real 2.2 pipeline (plan -> draft -> verify, gemma4:31b, the job's frozen budget: 6 calls, 90 s per
call, 840 s total, 2048 output tokens per call) and then the full local result check (schemas, provenance, credentials,
document3). No VPS, no queue, no claim: the jobs are the local synthetic benchmark jobs of bench3.py.

Usage: python -X utf8 e2e/run_bench3.py <out_dir> [name ...]
Writes <name>.document.json, <name>.txt (text view), <name>.result.json and budget.json. Raw prompts/responses are
kept only in memory and in <out_dir>/raw (local, for the owner's review; never sent anywhere).
"""
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from c2worker import WORKER_VERSION, facts, validate  # noqa: E402
from c2worker.article import Pipeline, PipelineFailed  # noqa: E402
from c2worker.contexts import Contexts  # noqa: E402
from c2worker.ollama import Ollama  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402
import bench3  # noqa: E402
import render3  # noqa: E402


class MemoryStore:
    def __init__(self):
        self.raw = []

    def journal(self, job_id, attempt, index, stage, record):
        self.raw.append(record)


def main(out, names):
    out = Path(out)
    (out / 'raw').mkdir(parents=True, exist_ok=True)
    schemas = Schemas()
    caps = facts.load_caps(schemas.root)
    scanner = facts.Scanner(caps)
    contexts = Contexts(schemas.root)
    ollama = Ollama()
    jobs = bench3.build_all(schemas.root, scanner, ollama.digests())
    budget = {}
    for name in names or list(jobs):
        job = jobs[name]
        validate.validate_job(job, schemas, scanner, contexts)
        validate.check_local_digests(job, ollama.digests())
        store = MemoryStore()
        pipe = Pipeline(ollama, store, scanner, caps, contexts, WORKER_VERSION, ollama.version())
        t0 = time.monotonic()
        entry = {'format': job['input']['brief']['allowed_format']}
        try:
            doc, prov, diag = pipe.run(job, time.monotonic() + 855)
            entry['outcome'] = 'document'
        except PipelineFailed as e:
            doc, prov, diag = None, None, e.detail.get('diagnostics', {})
            entry['outcome'] = 'fail ' + e.code + ' at ' + e.stage
            entry['final_code'] = diag.get('final_code')
        entry['wall_seconds'] = round(time.monotonic() - t0, 1)
        entry['calls'] = diag.get('calls')
        entry['findings_after_plan'] = diag.get('after_plan')
        entry['lead_fixes_kept'] = diag.get('lead_fixes_kept')
        entry['findings_after_draft'] = diag.get('after_draft')
        entry['verify_fixes'] = diag.get('verify_fixes')
        entry['reverted'] = diag.get('reverted')
        entry['findings_final'] = diag.get('final')
        (out / 'raw' / (name + '.json')).write_text(json.dumps(store.raw, ensure_ascii=False, indent=1), encoding='utf-8')
        if doc is not None:
            result = {'schema': 'cyberdat-content-result/2.2', 'input_sha256': job['input_sha256'],
                      'evidence_sha256': job['input']['evidence_sha256'], 'document': doc, 'provenance': prov,
                      'local_checks': dict(validate.LOCAL_CHECKS)}
            try:
                validate.validate_result(result, job, schemas, scanner, contexts, [job['lease']['lease_token']])
                entry['local_result_check'] = 'PASS'
            except validate.Invalid as e:
                entry['local_result_check'] = 'REJECT ' + e.code
            entry['provenance_duration_ms'] = prov['duration_ms']
            entry['tokens'] = prov['tokens']
            (out / (name + '.document.json')).write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding='utf-8')
            (out / (name + '.result.json')).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding='utf-8')
            (out / (name + '.txt')).write_text(render3.text_view(doc, job), encoding='utf-8')
        budget[name] = entry
        print(name, entry['outcome'], entry['wall_seconds'], 's', entry.get('local_result_check'), flush=True)
    gen = next(iter(jobs.values()))['input']['generation']
    report = {'budget': {k: gen[k] for k in ('max_calls', 'call_timeout_seconds', 'total_generation_seconds')} | {
        'max_output_tokens': gen['parameters']['max_output_tokens'], 'num_ctx': gen['parameters']['num_ctx']},
              'ollama_version': ollama.version(), 'runs': budget}
    (out / 'budget.json').write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding='utf-8')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2:])
