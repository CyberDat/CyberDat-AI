"""End-to-end run: real loopback Ollama (pinned local digests) against the local mock VPS.

  python e2e/run_e2e.py <output dir outside the repository> [base|facts4|spec] [cards.local.json ...]

base = the synthetic cards with a CVE target; facts4 = the five long-name cards; spec = only the cards in the given
local JSON files (a list of cards in the cards.py structure, kept outside the repository, e.g. pilot-like cards with
synthetic bulletin fixtures). All inputs are C2 v2.1 (cards.build_input).

Writes to the output directory only: summary.json, results.csv, rejections.csv (rule codes + excerpts, local),
drafts/<job>.md (accepted synthetic drafts), fields.json (all final article fields, for tools/diff_vps_php.py),
and data/ (owner-only, DPAPI-encrypted spool + 30-day journal with prompts and raw responses).
"""
import csv
import json
import re
import secrets
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'e2e'))

import cards  # noqa: E402
from c2mock.server import MockVPS  # noqa: E402
from c2worker import facts  # noqa: E402
from c2worker.ollama import Ollama  # noqa: E402
from c2worker.pipeline import draft_doc  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402
from c2worker.storage import Store  # noqa: E402
from c2worker.transport import Transport  # noqa: E402
from c2worker.vault import Secret  # noqa: E402
from c2worker.worker import Stop, Worker  # noqa: E402

PLURAL_ACRONYM = re.compile(r'^(?:[A-Z]{2,}|[A-Z][a-z]?[A-Z]+)s$')  # APIs, CVEs, URLs, IoCs, DDoSs


class RecordingWorker(Worker):
    def run_job(self, job):
        self.last_result = self.last_failure = None
        jid = job['input']['job_id']
        t0 = time.monotonic()
        try:
            return super().run_job(job)
        finally:
            self.per_job[jid] = {'result': self.last_result, 'failure': self.last_failure, 'wall_s': round(time.monotonic() - t0, 1),
                                 'attempt': job['lease']['attempt']}


def main(out, card_set='base', frozen=()):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    schemas = Schemas()
    caps = facts.load_caps(schemas.dir)
    scanner = facts.Scanner(caps)
    ollama = Ollama(keep_alive='30m')
    pins = {m: d for m, d in ollama.digests().items() if m in ('gemma4:31b', 'qwen3.8:27b')}
    worker_id, key_id, token, user, basic = 'pc-e2e', str(uuid.uuid4()), secrets.token_hex(32), 'c2-worker-e2e', secrets.token_urlsafe(18)
    mock = MockVPS(schemas, scanner, worker_id, key_id, token, user, basic)
    inputs, jobs = {}, []
    chosen = {'base': cards.CARDS, 'facts4': cards.CARDS_FACTS4, 'spec': []}[card_set]
    for path in frozen:
        chosen = chosen + json.loads(Path(path).read_text(encoding='utf-8'))
    for card in chosen:
        jid = len(jobs) + 1
        inp = cards.build_input(card, jid, scanner, pins)
        if inp is None:
            continue          # no CVE target: not a v2.1 news/vulnerability job
        inputs[jid] = inp
        jobs.append((jid, card['type'] + '/' + card['format'], card['subject']))
    for jid in sorted(inputs):
        mock.add_job(inputs[jid])
    origin = mock.serve()
    transport = Transport('local-mock', origin, worker_id, key_id, Secret(token), user, Secret(basic), schemas)
    store = Store(out / 'data')
    w = RecordingWorker(transport, store, schemas, scanner, caps, ollama, heartbeat_interval=45, idle_status_seconds=60)
    w.per_job = {}
    w.control['poll_after_seconds'] = 30
    t0 = time.time()
    try:
        w.run(max_iterations=2 * len(jobs) + 2, idle_stop=True)
        stop = 'ITERATIONS'
    except Stop as e:
        stop = e.reason
    finally:
        mock.shutdown()
        for m in pins:
            ollama.unload(m)
    rows, rej, fields_dump = [], [], []
    (out / 'drafts').mkdir(exist_ok=True)
    for jid, ctype, subject in jobs:
        j = mock.jobs[jid]
        info = w.per_job.get(jid, {})
        res, fail = info.get('result'), info.get('failure')
        prov = j['versions'][0]['provenance'] if j['versions'] else None
        after_draft = sorted({c for _f, c in (res or {}).get('diagnostics', {}).get('after_draft', [])} |
                             {c for _f, c in (fail.detail.get('diagnostics', {}).get('after_draft', []) if fail else [])})
        final = fail.detail.get('findings', []) if fail else []
        for item in final:
            field, off, code, excerpt = item[:4]
            rej.append({'job': jid, 'field': field, 'offset': off, 'code': code, 'excerpt': excerpt,
                        'cause': item[4] if len(item) > 4 else None,
                        'plural_acronym': bool(code == 'UNKNOWN_NAME' and PLURAL_ACRONYM.match(excerpt or ''))})
        calls = prov['calls'] if prov else (fail.detail.get('calls', []) if fail else [])
        rows.append({'job': jid, 'type': ctype, 'subject': subject, 'state': j['state'],
                     'accepted_by_mock': bool(j['versions']), 'fail_codes': ' '.join(j['fails']),
                     'model': prov['model'] if prov else (calls[-1]['model'] if calls else ''),
                     'calls': len(calls), 'duration_s': round(prov['duration_ms'] / 1000, 1) if prov else '',
                     'wall_s': info.get('wall_s', ''),
                     'input_tokens': prov['tokens']['input'] if prov else '', 'output_tokens': prov['tokens']['output'] if prov else '',
                     'codes_after_draft': ' '.join(after_draft), 'codes_final': ' '.join(sorted({r['code'] for r in rej if r['job'] == jid}))})
        if j['versions']:
            d = j['versions'][0]['document']
            md = ['# ' + d['title'], '', d['summary'], '']
            for s in d['sections']:
                md += ['## ' + s['id'], '', s['body'], '']
            md += ['---', 'format: ' + d['format'], 'sources: ' + json.dumps(d['sources']),
                   'attributions: ' + json.dumps([(a['field'], a['claim'], a['source_id'], a['fragment_ids']) for a in d['attributions']]),
                   'reference links without text: %d' % sum(1 for r in inputs[jid]['evidence_snapshot']['reference_links'] if r['retrieval'] != 'received'),
                   'bindings: %d' % len(d['fact_bindings']),
                   'model: %s %s' % (prov['model'], prov['model_digest'])]
            (out / 'drafts' / ('job-%d.md' % jid)).write_text('\n'.join(md), encoding='utf-8')
            for f, t in facts.article_fields(d):
                fields_dump.append({'id': 'J%d%s' % (jid, f.replace('/', '_')), 'text': t, 'ledger': inputs[jid]['evidence_snapshot']['fact_ledger']})
    for r in [x for x in w.per_job.values() if x.get('failure')]:
        f = r['failure']
        if 'findings' in f.detail:
            pass
    # all verify outputs (accepted or not) are in the journal; failed ones are also added to the diff corpus
    for jid, info in w.per_job.items():
        fail = info.get('failure')
        if fail and fail.detail.get('findings') is not None:
            for name in sorted(p.name for p in (out / 'data' / 'journal').iterdir() if p.name.endswith('-verify.bin') and ('-%d-a' % jid) in p.name):
                rec = store.read_journal(name)
                try:
                    v = json.loads(rec['raw_response'])
                except (TypeError, ValueError):
                    continue
                try:
                    doc = draft_doc(v, inputs[jid]['brief'], inputs[jid]['evidence_snapshot']['fact_ledger'])
                except (KeyError, TypeError):
                    continue
                for f, t in facts.article_fields(doc):
                    fields_dump.append({'id': 'J%d%s-rejected' % (jid, f.replace('/', '_')), 'text': t,
                                        'ledger': inputs[jid]['evidence_snapshot']['fact_ledger']})
    with open(out / 'results.csv', 'w', newline='', encoding='utf-8') as fh:
        wr = csv.DictWriter(fh, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)
    with open(out / 'rejections.csv', 'w', newline='', encoding='utf-8') as fh:
        wr = csv.DictWriter(fh, fieldnames=['job', 'field', 'offset', 'code', 'excerpt', 'cause', 'plural_acronym'])
        wr.writeheader()
        wr.writerows(rej)
    (out / 'fields.json').write_text(json.dumps(fields_dump, ensure_ascii=False, indent=1), encoding='utf-8')
    # accepted exchanges (job input + complete result) for an offline VPS-side cross-check of the whole result
    exchange = [{'job_id': jid, 'input': mock.jobs[jid]['input'], 'input_sha256': mock.jobs[jid]['input_sha256'], 'result': v['result']}
                for jid, _t, _s in jobs for v in mock.jobs[jid]['versions']]
    (out / 'exchange.json').write_text(json.dumps(exchange, ensure_ascii=False, indent=1), encoding='utf-8')
    summary = {'stop': stop, 'wall_seconds': round(time.time() - t0), 'pins': pins, 'jobs': rows,
               'accepted': sum(r['accepted_by_mock'] for r in rows), 'rejected': sum(not r['accepted_by_mock'] for r in rows),
               'rejection_codes': {c: sum(1 for r in rej if r['code'] == c) for c in sorted({r['code'] for r in rej})},
               'plural_acronym_rejections': sum(r['plural_acronym'] for r in rej),
               'heartbeats': sum(1 for x in mock.log if x[0] == 'heartbeat' and x[1] == 200),
               'mock_log': [list(x) for x in mock.log if x[0] != 'error' or x[1] != 200]}
    (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding='utf-8')
    print(json.dumps({k: summary[k] for k in ('stop', 'wall_seconds', 'accepted', 'rejected', 'rejection_codes', 'plural_acronym_rejections', 'heartbeats')}))
    for r in rows:
        print(r)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'base', sys.argv[3:])
