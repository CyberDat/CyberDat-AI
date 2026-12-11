"""Job and result validation beyond JSON Schema.

Protocol 2.2 (the only wire protocol of this worker): validate_job / validate_result, PROTOCOL-v2.2, ARTICLE-v3,
FACT-CHECK-v6, CONTEXT-v1. The document itself is checked by document3.check (independent of local_checks flags).
Protocol 2.1 (validate_job_21 / validate_result_21) is kept unchanged for the immutable historical contract vectors
only; it is never used for a job.

Codes are the contract error codes; the worker maps them to its bounded fail codes (to_fail_code).
"""
import datetime
import json
import re
import urllib.parse

from . import (CAPS_REVISION, CONTEXT_REVISION, DOCUMENT_REVISION, FACTS_POLICY, STYLE_POLICY, SUPPORT_POLICY,
               attribution, document3, facts)
from .contexts import ContextRejected
from .jsonutil import jcs_bytes, sha256_jcs

JOB_LIMIT = 240000
DOCUMENT_LIMIT = 60000
BODY_LIMIT = 65000
PRIMARY, BACKUP = 'gemma4:31b', 'qwen3.8:27b'
FALLBACK_FOR = {'unavailable': 'primary_unavailable', 'timeout': 'primary_timeout', 'invalid_json': 'primary_invalid_json'}
_PEM = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
_BEARER = re.compile(r'Bearer\s+\S')


class Invalid(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def need(ok, code):
    if not ok:
        raise Invalid(code)


def parse_utc(s):
    return datetime.datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)


def resolve_pointer(doc, pointer):
    cur = doc
    for raw in pointer.split('/')[1:]:
        part = raw.replace('~1', '/').replace('~0', '~')
        if isinstance(cur, list):
            need(re.fullmatch(r'0|[1-9][0-9]*', part) is not None and int(part) < len(cur), 'INPUT_CHANGED')
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            need(part in cur, 'INPUT_CHANGED')
            cur = cur[part]
        else:
            raise Invalid('INPUT_CHANGED')
    return cur


def verify_snapshot(snap, scanner):
    """Rebuild/verify the frozen ledger from its exact locations; cross-field invariants. Corrupt -> INPUT_CHANGED."""
    srcs = snap['sources']
    need(len({s['id'] for s in srcs}) == len(srcs), 'INPUT_CHANGED')
    frag_ids = [f['id'] for s in srcs for f in s['fragments']]
    need(len(frag_ids) == len(set(frag_ids)) and len(frag_ids) <= 200, 'INPUT_CHANGED')
    ledger = snap['fact_ledger']
    need(len({f['id'] for f in ledger}) == len(ledger) and len(ledger) <= 1000, 'INPUT_CHANGED')
    for f in ledger:
        try:
            for a in f['aliases']:
                need(facts.canonical(f['kind'], a) == f['canonical'], 'INPUT_CHANGED')
            located = False
            for loc in f['locations']:
                m = re.fullmatch(r'/sources/([0-9]+)/.*', loc['pointer'])
                idx = int(m[1])
                need(idx < len(srcs) and srcs[idx]['id'] == loc['source_id'], 'INPUT_CHANGED')
                text = resolve_pointer(snap, loc['pointer'])
                need(isinstance(text, str) and 0 <= loc['start'] < loc['end'] <= len(text), 'INPUT_CHANGED')
                piece = text[loc['start']:loc['end']]
                need(facts.canonical(f['kind'], piece) == f['canonical'], 'INPUT_CHANGED')
                located = True
            need(located, 'INPUT_CHANGED')
        except facts.FactRejected:
            raise Invalid('INPUT_CHANGED')
    links = snap['reference_links']
    need(len({r['id'] for r in links}) == len(links), 'INPUT_CHANGED')
    by_id = {s['id']: s for s in srcs}
    for r in links:
        # a reference link is a pointer, never evidence: only a received link names its bulletin source (same host)
        need(r['source_id'] in by_id, 'INPUT_CHANGED')
        if r['retrieval'] == 'received':
            b = by_id.get(r['bulletin_source_id'])
            need(b is not None and b['role'] == 'vendor_advisory' and b['vendor_bulletin'] is not None, 'INPUT_CHANGED')
            need(urllib.parse.urlsplit(b['vendor_bulletin']['final_url']).hostname == urllib.parse.urlsplit(r['url']).hostname, 'INPUT_CHANGED')
        else:
            need(r['bulletin_source_id'] is None, 'INPUT_CHANGED')
    for f in ledger:
        for loc in f['locations']:   # v2.1: facts come only from topic-selected fragments
            need(re.fullmatch(r'/sources/[0-9]+/fragments/[0-9]+/text', loc['pointer']) is not None, 'INPUT_CHANGED')
    return True


def validate_job_21(job, schemas, scanner):
    need(schemas.is_valid('job.schema.json', job), 'INVALID_SCHEMA')
    need(len(jcs_bytes(job)) <= JOB_LIMIT, 'JOB_TOO_LARGE')
    inp = job['input']
    need(sha256_jcs(inp['evidence_snapshot']) == inp['evidence_sha256'], 'INPUT_CHANGED')
    need(sha256_jcs(inp) == job['input_sha256'], 'INPUT_CHANGED')
    verify_snapshot(inp['evidence_snapshot'], scanner)
    need(job['lease']['attempt'] >= 1, 'INVALID_SCHEMA')
    brief, snap = inp['brief'], inp['evidence_snapshot']
    # v2.1: the target keys select evidence; brief and snapshot scope must name the same target
    need(brief['target'] == snap['scope']['target'], 'INPUT_CHANGED')
    if brief['allowed_format'] == 'news_explained':
        need(brief['article_type'] == 'news' and any(s['role'] == 'vendor_advisory' for s in snap['sources']), 'EVIDENCE_INSUFFICIENT')
    # subject/guidance are instructions; their factual values must already be in the snapshot ledger
    ledger = inp['evidence_snapshot']['fact_ledger']
    for text in [inp['brief']['subject']] + inp['brief']['editorial_guidance']:
        try:
            _spans, failures = scanner.scan(text, ledger)
        except facts.FactRejected:
            raise Invalid('EVIDENCE_INSUFFICIENT')
        need(not failures, 'EVIDENCE_INSUFFICIENT')
    return True


def pinned(job):
    return {m['name']: m['digest'] for m in job['input']['generation']['allowed_models']}


def check_local_digests(job, local_digests):
    """Both approved models must be installed with exactly the pinned digests before any call."""
    for name, digest in pinned(job).items():
        need(local_digests.get(name) == digest, 'MODEL_NOT_ALLOWED')


def _sum_tokens(calls):
    if all(c['tokens']['unavailable_reason'] is None for c in calls):
        return {'input': sum(c['tokens']['input'] for c in calls), 'output': sum(c['tokens']['output'] for c in calls), 'unavailable_reason': None}
    return {'input': None, 'output': None, 'unavailable_reason': 'not_reported'}


def check_provenance(prov, job):
    gen = job['input']['generation']
    pins = pinned(job)
    params = gen['parameters']
    need(prov['model'] in pins and prov['model_digest'] == pins[prov['model']], 'MODEL_NOT_ALLOWED')
    need(prov['parameters'] == params, 'MODEL_NOT_ALLOWED')
    calls = prov['calls']
    for c in calls:
        need(c['model'] in pins and c['model_digest'] == pins[c['model']] and c['parameters'] == params, 'MODEL_NOT_ALLOWED')
    need([c['index'] for c in calls] == list(range(1, len(calls) + 1)) and len(calls) <= gen['max_calls'], 'INVALID_PROVENANCE')
    final = calls[-3:]
    need([c['stage'] for c in final] == ['plan', 'draft', 'verify'], 'INVALID_PROVENANCE')
    need(all(c['outcome'] == 'ok' and c['model'] == prov['model'] for c in final), 'INVALID_PROVENANCE')
    earlier = calls[:-3]
    if prov['model'] == PRIMARY:
        need(prov['fallback_reason'] is None and not earlier, 'INVALID_PROVENANCE')
    else:
        need(prov['model'] == BACKUP and prov['fallback_reason'] is not None and earlier, 'INVALID_PROVENANCE')
        need(all(c['model'] == PRIMARY for c in earlier), 'INVALID_PROVENANCE')
        stages = ['plan', 'draft', 'verify']
        need([c['stage'] for c in earlier] == stages[:len(earlier)], 'INVALID_PROVENANCE')
        need(all(c['outcome'] == 'ok' for c in earlier[:-1]) and earlier[-1]['outcome'] != 'ok', 'INVALID_PROVENANCE')
        need(FALLBACK_FOR[earlier[-1]['outcome']] == prov['fallback_reason'], 'INVALID_PROVENANCE')
    for c in calls:
        t = c['tokens']
        if t['input'] is not None:
            need(t['input'] <= params['num_ctx'] and t['output'] <= params['max_output_tokens'], 'INVALID_PROVENANCE')
        need(c['duration_ms'] <= gen['call_timeout_seconds'] * 1000, 'INVALID_PROVENANCE')
    need(prov['tokens'] == _sum_tokens(calls), 'INVALID_PROVENANCE')
    started, completed = parse_utc(prov['started_at']), parse_utc(prov['completed_at'])
    need(started <= completed, 'INVALID_PROVENANCE')
    need(abs((completed - started).total_seconds() * 1000 - prov['duration_ms']) <= 5000, 'INVALID_PROVENANCE')
    need(sum(c['duration_ms'] for c in calls) <= prov['duration_ms'] + 1000, 'INVALID_PROVENANCE')
    need(prov['duration_ms'] <= gen['total_generation_seconds'] * 1000, 'INVALID_PROVENANCE')


def credentials_absent(value, secrets):
    text = jcs_bytes(value).decode('utf-8')
    for s in secrets:
        if s and s in text:
            return False
    return not (_PEM.search(text) or _BEARER.search(text))


def check_references(doc, snap):
    by_id = {s['id']: s for s in snap['sources']}
    seen = set()
    for ref in doc['sources']:
        need(ref['source_id'] in by_id and ref['source_id'] not in seen, 'UNBOUND_FACT')
        seen.add(ref['source_id'])
        own = {f['id'] for f in by_id[ref['source_id']]['fragments']}
        need(len(set(ref['fragment_ids'])) == len(ref['fragment_ids']) and set(ref['fragment_ids']) <= own, 'UNBOUND_FACT')
    ledger = {f['id']: f for f in snap['fact_ledger']}
    for bd in doc['fact_bindings']:
        need(bd['fact_id'] in ledger, 'UNBOUND_FACT')
        need(any(loc['source_id'] in seen for loc in ledger[bd['fact_id']]['locations']), 'UNBOUND_FACT')


def validate_result_21(result, job, schemas, scanner, secrets=()):
    need(schemas.is_valid('result.schema.json', result), 'INVALID_SCHEMA')
    inp = job['input']
    need(result['input_sha256'] == job['input_sha256'] and result['evidence_sha256'] == inp['evidence_sha256'], 'INPUT_CHANGED')
    doc = result['document']
    need(len(jcs_bytes(doc)) <= DOCUMENT_LIMIT, 'RESULT_TOO_LARGE')
    check_provenance(result['provenance'], job)
    need('\n' not in doc['title'] and '\t' not in doc['title'], 'ACTIVE_CONTENT')
    need(credentials_absent(result, secrets), 'CREDENTIAL_LIKE_TEXT')
    brief = inp['brief']
    need(doc['format'] == brief['allowed_format'], 'EVIDENCE_INSUFFICIENT')
    need([s['id'] for s in doc['sections']] == brief['required_sections'], 'EVIDENCE_INSUFFICIENT')
    try:
        facts.check_document(scanner, doc, inp['evidence_snapshot']['fact_ledger'])
    except facts.FactRejected as e:
        raise Invalid(e.code)
    check_references(doc, inp['evidence_snapshot'])
    try:
        attribution.check(doc, inp['evidence_snapshot'])
    except attribution.AttributionRejected:
        raise Invalid('EVIDENCE_INSUFFICIENT_ATTRIBUTION')
    return True


# ------------------------------------------------------------------ protocol 2.2 / document 3
SECTIONS = {'news_explained': ['what_happened', 'attack_steps', 'affected_table', 'how_to_check', 'what_to_do', 'unknowns',
                               'about_product'],
            'news_brief': ['what_happened', 'how_to_check', 'what_to_do', 'unknowns', 'about_product']}
CHECK_CONTEXT_FIELDS = ('check_version', 'check_exposure', 'after_patching')


def _units_ok(snap, units, roles=None, context_fields=None):
    by_id = {s['id']: s for s in snap['sources']}
    ids = [u['id'] for u in units if 'id' in u]
    need(len(ids) == len(set(ids)), 'INPUT_CHANGED')
    for u in units:
        src = by_id.get(u['source_id'])
        need(src is not None, 'INPUT_CHANGED')
        own = {f['id'] for f in src['fragments']}
        need(len(set(u['fragment_ids'])) == len(u['fragment_ids']) and set(u['fragment_ids']) <= own, 'INPUT_CHANGED')
        if src['role'] == 'cyberdat_context':
            fmap = src['context_provenance']['field_map']
            need(context_fields is not None and all(fmap.get(f) in context_fields for f in u['fragment_ids']), 'INPUT_CHANGED')
        elif roles is not None:
            need(src['role'] in roles, 'INPUT_CHANGED')


def verify_support(snap):
    """Frozen article_support (c2-article-support/1) against the immutable snapshot: IDs, roles, fragments and the
    literal vendor row cells. The worker never adds or widens support; it only refuses a corrupt one."""
    sup = snap['article_support']
    need(sup['policy'] == SUPPORT_POLICY, 'INPUT_CHANGED')
    _units_ok(snap, sup['paragraph_support'], {'cisa_kev', 'nvd', 'vendor_advisory', 'other_official'}, ('about', 'why_it_matters', 'how_fixes_work'))
    _units_ok(snap, sup['attack_step_support'], {'nvd', 'vendor_advisory'})
    _units_ok(snap, sup['affected_rows'], {'vendor_advisory'})
    _units_ok(snap, sup['how_to_check_support'], {'vendor_advisory'}, CHECK_CONTEXT_FIELDS)
    _units_ok(snap, sup['action_support'], {'vendor_advisory'})
    by_id = {s['id']: s for s in snap['sources']}
    for row in sup['affected_rows']:
        texts = [f['text'] for f in by_id[row['source_id']]['fragments'] if f['id'] in row['fragment_ids']]
        for k in ('component', 'vulnerable', 'fixed'):
            need(any(row[k] in t for t in texts), 'INPUT_CHANGED')
    om = [u['id'] for u in sup['omissions']]
    need(len(om) == len(set(om)), 'INPUT_CHANGED')
    for u in sup['omissions']:
        need(all(sid in by_id and by_id[sid]['role'] != 'cyberdat_context' for sid in u['sources_reviewed']), 'INPUT_CHANGED')
    if 'exploited' in sup['allowed_cover_hints']:
        need(any(s['role'] == 'cisa_kev' for s in snap['sources']), 'INPUT_CHANGED')
    if 'versions' in sup['allowed_cover_hints']:
        need(bool(sup['affected_rows']), 'INPUT_CHANGED')
    cloud = sup['context_key'] == document3.CLOUD_KEY
    need((sup['cloud_action_state'] == 'not_cloud') != cloud, 'INPUT_CHANGED')


_CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}', re.I)


def kev_cves(source):
    """Every CVE ID a CISA KEV source names: CVE IDs in its fragment texts plus the cves / cveID of its cve_metadata
    fragments. Unparsable cve_metadata -> None (the record cannot be bound to a CVE)."""
    ids = set()
    for fr in source['fragments']:
        ids |= {m.upper() for m in _CVE.findall(fr['text'])}
        if fr['kind'] == 'cve_metadata':
            try:
                data = json.loads(fr['text'])
            except ValueError:
                return None
            if not isinstance(data, dict):
                return None
            listed = data.get('cves', [])
            if isinstance(data.get('cveID'), str):
                listed = list(listed) + [data['cveID']]
            if not isinstance(listed, list) or not all(isinstance(c, str) for c in listed):
                return None
            ids |= {c.upper() for c in listed}
    return ids


def check_kev_binding(snap):
    """Worker-local guard (not a contract rule): a CISA KEV record is used only for the job's target CVE. Each source
    with role cisa_kev must name exactly the target CVE (cveID / cve_metadata / CVE IDs in its fragments) and no other;
    otherwise the job is refused with KEV_CVE_MISMATCH and nothing is generated."""
    target = snap['scope']['target']['cve'].upper()
    for src in snap['sources']:
        if src['role'] == 'cisa_kev':
            need(kev_cves(src) == {target}, 'KEV_CVE_MISMATCH')


def validate_job(job, schemas, scanner, contexts):
    """A protocol 2.2 job: schema, size, hashes, ledger rebuild, target, revisions, context, article support, gate."""
    need(schemas.is_valid('job.schema.json', job), 'INVALID_SCHEMA')
    need(len(jcs_bytes(job)) <= JOB_LIMIT, 'JOB_TOO_LARGE')
    inp = job['input']
    need(sha256_jcs(inp['evidence_snapshot']) == inp['evidence_sha256'], 'INPUT_CHANGED')
    need(sha256_jcs(inp) == job['input_sha256'], 'INPUT_CHANGED')
    snap, brief = inp['evidence_snapshot'], inp['brief']
    verify_snapshot(snap, scanner)
    need(job['lease']['attempt'] >= 1, 'INVALID_SCHEMA')
    need(brief['target'] == snap['scope']['target'], 'INPUT_CHANGED')
    check_kev_binding(snap)
    need(brief['document_revision'] == DOCUMENT_REVISION and brief['context_revision'] == CONTEXT_REVISION, 'INVALID_SCHEMA')
    need(snap['facts_policy'] == FACTS_POLICY and snap['caps_revision'] == CAPS_REVISION
         and snap['context_revision'] == CONTEXT_REVISION, 'INVALID_SCHEMA')
    need(brief['required_sections'] == SECTIONS[brief['allowed_format']], 'INVALID_SCHEMA')
    try:
        contexts.verify(snap, lambda v: facts.canonical('name', v))
    except ContextRejected as e:
        raise Invalid(e.code)
    verify_support(snap)
    sup = snap['article_support']
    need(brief['allowed_format'] in sup['allowed_formats'], 'EVIDENCE_INSUFFICIENT')
    if brief['allowed_format'] == 'news_explained':
        need(len(sup['paragraph_support']) >= 2 and len(sup['attack_step_support']) >= 3 and sup['affected_rows']
             and sup['action_support'], 'EVIDENCE_INSUFFICIENT')
    for text in [brief['subject']] + brief['editorial_guidance']:
        try:
            _spans, failures = scanner.scan(text, snap['fact_ledger'])
        except facts.FactRejected:
            raise Invalid('EVIDENCE_INSUFFICIENT')
        need(not failures, 'EVIDENCE_INSUFFICIENT')
    return True


LOCAL_CHECKS = {'policy': FACTS_POLICY, 'schema_valid': True, 'input_hash_match': True, 'facts_valid': True,
                'no_active_content': True, 'credentials_absent': True, 'violations': [], 'article_structure_valid': True,
                'citations_valid': True, 'context_scope_valid': True, 'style_valid': True, 'style_policy': STYLE_POLICY}


def validate_result(result, job, schemas, scanner, contexts, secrets=()):
    """Every worker-side check of a 2.2 result before /complete. The flags in local_checks are only set after this
    passed; they never replace a check (the VPS repeats all of them)."""
    need(schemas.is_valid('result.schema.json', result), 'INVALID_SCHEMA')
    inp = job['input']
    need(result['input_sha256'] == job['input_sha256'] and result['evidence_sha256'] == inp['evidence_sha256'], 'INPUT_CHANGED')
    doc = result['document']
    need(len(jcs_bytes(doc)) <= DOCUMENT_LIMIT, 'RESULT_TOO_LARGE')
    check_provenance(result['provenance'], job)
    need(credentials_absent(result, secrets), 'CREDENTIAL_LIKE_TEXT')
    brief = inp['brief']
    need(doc['format'] == brief['allowed_format'], 'EVIDENCE_INSUFFICIENT')
    explained = doc['format'] == 'news_explained'
    need(('attack_steps' in doc) == explained and ('affected_table' in doc) == explained, 'INVALID_SCHEMA')
    try:
        document3.check(doc, inp['evidence_snapshot'], scanner, contexts)
    except document3.Rejected as e:
        raise Invalid(e.code)
    return True


SCHEMA_LIKE = {'INVALID_SCHEMA', 'INPUT_CHANGED', 'RESULT_TOO_LARGE', 'MODEL_NOT_ALLOWED', 'INVALID_PROVENANCE',
               'JOB_TOO_LARGE', 'EVIDENCE_INSUFFICIENT', 'CONTEXT_REQUIRED', 'CONTEXT_INTEGRITY', 'CONTEXT_PRODUCT_MISMATCH'}


def wire_code(code):
    """Local code -> contract error code (EVIDENCE_INSUFFICIENT_ATTRIBUTION is the local name of a failed attribution)."""
    return 'EVIDENCE_INSUFFICIENT' if code == 'EVIDENCE_INSUFFICIENT_ATTRIBUTION' else code


def to_fail_code(code):
    if code == 'KEV_CVE_MISMATCH':
        return 'LOCAL_FACT_CHECK_FAILED'
    if code == 'CREDENTIAL_LIKE_TEXT':
        return 'LOCAL_CREDENTIAL_CHECK_FAILED'
    if code in SCHEMA_LIKE:
        return 'LOCAL_SCHEMA_FAILED'
    return 'LOCAL_FACT_CHECK_FAILED'
