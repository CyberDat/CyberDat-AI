"""Bounded generation: plan -> draft -> verify on one model; at most one fallback restart on the approved backup.

Fact bindings are computed by this code after generation (facts.Scanner.bindings_for), never by the model.
Behaviour when the final text has a fact or name without ledger support: no regeneration (PROTOCOL-v2 s.7 allows no
model-level retry beyond plan/draft/verify plus one fallback restart, and a fact problem is not a fallback reason).
Instead the deterministic checker runs after the draft call and its findings are given to the verify call, which is the
in-pipeline correction step. If the verified text still fails, the job ends with fail LOCAL_FACT_CHECK_FAILED.
"""
import datetime
import re
import time

from . import attribution, facts, prompts
from .ollama import CallFailed
from .validate import BACKUP, FALLBACK_FOR, PRIMARY

STAGES = ('plan', 'draft', 'verify')


class PipelineFailed(Exception):
    def __init__(self, code, stage, retryable=False, detail=None):
        super().__init__(code)
        self.code = code
        self.stage = stage
        self.retryable = retryable
        self.detail = detail or {}


def utc_now(clock=time.time):
    return datetime.datetime.fromtimestamp(int(clock()), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _shape_ok(stage, value, snapshot, sections=None):
    sections = list(sections or prompts.BRIEF_SECTIONS)
    if not isinstance(value, dict):
        return False
    valid_frag = set(prompts.fragment_ids(snapshot))
    if stage == 'plan':
        return isinstance(value.get('points'), list) and all(
            isinstance(p, dict) and p.get('section') in sections and isinstance(p.get('point'), str)
            and isinstance(p.get('fragment_ids'), list) for p in value['points'])
    keys = ['title', 'summary'] + sections
    return all(isinstance(value.get(k), str) and value[k].strip() for k in keys) and isinstance(value.get('fragment_ids'), list) \
        and all(f in valid_frag for f in value['fragment_ids'])


def _clean(text, single_line=False):
    t = text.replace('\r\n', '\n').replace('\r', '\n').strip()
    if single_line:
        t = ' '.join(t.split())
    return t


def _illustration(text, ledger):
    """in_practice starts with the exact label 'Illustration: ' (NEWS-FORMATS-v2.1). A missing/variant label is put in
    its exact form, and an ordinary capitalised first word after it is lowercased (after a colon it would be read as a
    name). An allowed name or a word with inner capitals is left alone; the checker still decides."""
    t = re.sub(r'^(?:illustration|example|scenario)\s*[:\-\u2013\u2014]\s*', '', text, flags=re.I)
    m = re.match(r'([A-Z])([a-z]+)\b', t)
    if m and not re.search(r'[A-Z]', m.group(2)):
        word = m.group(0)
        names = {facts.fold(a.split()[0]) for f in ledger if f['kind'] == 'name' for a in f['aliases']}
        if facts.fold(word) not in names:
            t = word[0].lower() + t[1:]
    return prompts.ILLUSTRATION + t


def draft_doc(value, brief, ledger=()):
    """The article fields of a model output in the brief's format (title single-line, label normalized)."""
    sections = prompts.section_ids(brief)
    doc = {'title': _clean(value['title'], True), 'summary': _clean(value['summary']),
           'sections': [{'id': sid, 'body': _clean(value[sid])} for sid in sections]}
    for sec in doc['sections']:
        if sec['id'] == 'in_practice':
            sec['body'] = _illustration(sec['body'], ledger)
    return doc


def build_document(verified, snapshot, scanner, brief=None):
    """Document from the verified JSON; sources, bindings and attributions computed by code.
    Raises facts.FactRejected or attribution.AttributionRejected."""
    brief = brief or {'allowed_format': 'news_brief', 'required_sections': prompts.BRIEF_SECTIONS}
    ledger = snapshot['fact_ledger']
    doc = draft_doc(verified, brief, ledger)
    bindings = []
    for field, text in facts.article_fields(doc):
        facts.assert_text(text)
    for field, text in facts.article_fields(doc):
        bindings += scanner.bindings_for(text, ledger, field)
    by_source = {s['id']: [] for s in snapshot['sources']}
    frag_source = {f['id']: s['id'] for s in snapshot['sources'] for f in s['fragments']}
    for fid in verified.get('fragment_ids', []):
        if fid in frag_source and fid not in by_source[frag_source[fid]]:
            by_source[frag_source[fid]].append(fid)
    facts_by_id = {f['id']: f for f in ledger}
    srcs = snapshot['sources']
    for bd in bindings:
        locs = facts_by_id[bd['fact_id']]['locations']
        if any(by_source[loc['source_id']] for loc in locs):
            continue
        loc = locs[0]
        idx = int(loc['pointer'].split('/')[2])
        parts = loc['pointer'].split('/')
        fid = srcs[idx]['fragments'][int(parts[4])]['id'] if len(parts) > 4 and parts[3] == 'fragments' else srcs[idx]['fragments'][0]['id']
        by_source[loc['source_id']].append(fid)
    doc['fact_bindings'] = bindings
    doc['format'] = brief['allowed_format']
    entries, cite = attribution.build(doc, snapshot)
    for sid, fids in cite.items():
        by_source[sid] += [f for f in fids if f not in by_source[sid]]
    order = [s['id'] for s in srcs]
    refs = [{'source_id': sid, 'fragment_ids': sorted(by_source[sid], key=lambda x: int(x[1:]))} for sid in order if by_source[sid]]
    if not refs:
        refs = [{'source_id': srcs[0]['id'], 'fragment_ids': [f['id'] for f in srcs[0]['fragments']]}]
    doc['sources'] = refs
    doc['fact_bindings'] = bindings
    doc['illustration_prompt'] = None
    doc['format'] = brief['allowed_format']
    doc['attributions'] = entries
    return doc


class Pipeline:
    def __init__(self, ollama, store, scanner, caps, worker_version, ollama_version, clock=time.time, monotonic=time.monotonic):
        self.ollama = ollama
        self.store = store
        self.scanner = scanner
        self.caps = caps
        self.worker_version = worker_version
        self.ollama_version = ollama_version
        self.clock = clock
        self.monotonic = monotonic

    def run(self, job, deadline_mono, set_phase=lambda p: None, cancel=None):
        inp = job['input']
        gen = inp['generation']
        snap = inp['evidence_snapshot']
        brief = inp['brief']
        sections = prompts.section_ids(brief)
        params = gen['parameters']
        pins = {m['name']: m['digest'] for m in gen['allowed_models']}
        started_at, t0 = utc_now(self.clock), self.monotonic()
        deadline = min(deadline_mono, t0 + gen['total_generation_seconds'] - 1)
        calls, fallback_reason, diagnostics = [], None, {}
        final_model, outputs = None, None
        for model in (PRIMARY, BACKUP):
            if model == BACKUP and fallback_reason is None:
                break
            self.ollama.only(model)
            outputs = {}
            failed = None
            for stage in STAGES:
                if len(calls) >= gen['max_calls']:
                    raise PipelineFailed('MODEL_TIMEOUT', stage, True)
                remaining = deadline - self.monotonic()
                if remaining < 5:
                    raise PipelineFailed('MODEL_TIMEOUT', stage, True)
                set_phase(stage)
                if stage == 'plan':
                    messages, schema = prompts.plan_messages(job, self.caps), prompts.plan_schema(snap, sections)
                elif stage == 'draft':
                    messages, schema = prompts.draft_messages(job, self.caps, outputs['plan']), prompts.draft_schema(snap, sections)
                else:
                    findings = self._findings(outputs['draft'], snap, brief)
                    diagnostics['after_draft'] = [(f[0], f[2]) for f in findings]
                    messages, schema = prompts.verify_messages(job, self.caps, outputs['draft'], findings), prompts.draft_schema(snap, sections)
                index = len(calls) + 1
                call = {'index': index, 'stage': stage, 'model': model, 'model_digest': pins[model], 'parameters': params}
                raw, meta = None, {}
                try:
                    value, raw, meta = self.ollama.chat(model, messages, params, schema, min(gen['call_timeout_seconds'] - 1, remaining), cancel)
                    if not _shape_ok(stage, value, snap, sections):
                        raise CallFailed('invalid_json', meta['duration_ms'], raw, meta)
                    outcome = 'ok'
                    outputs[stage] = value
                except CallFailed as e:
                    outcome, raw, meta = e.outcome, e.raw, e.meta or {'duration_ms': e.duration_ms}
                    if outcome == 'cancelled':
                        raise PipelineFailed('CANCELLED', stage)
                    failed = outcome
                call['outcome'] = outcome
                call['duration_ms'] = min(int(meta.get('duration_ms', 0)), gen['call_timeout_seconds'] * 1000)
                ti, to = meta.get('input_tokens'), meta.get('output_tokens')
                call['tokens'] = ({'input': ti, 'output': to, 'unavailable_reason': None}
                                  if isinstance(ti, int) and isinstance(to, int) and outcome == 'ok'
                                  else {'input': None, 'output': None, 'unavailable_reason': 'not_reported'})
                calls.append(call)
                self.store.journal(inp['job_id'], job['lease']['attempt'], index, stage, {
                    'job_id': inp['job_id'], 'input_sha256': job['input_sha256'], 'model': model, 'stage': stage,
                    'messages': messages, 'raw_response': raw, 'outcome': outcome, 'meta': meta})
                if failed:
                    break
            if failed is None:
                final_model = model
                break
            if model == PRIMARY:
                fallback_reason = FALLBACK_FOR[failed]
                continue
            code = {'unavailable': 'MODEL_UNAVAILABLE', 'timeout': 'MODEL_TIMEOUT', 'invalid_json': 'INVALID_MODEL_JSON'}[failed]
            raise PipelineFailed(code, calls[-1]['stage'], code != 'INVALID_MODEL_JSON', {'calls': calls})
        set_phase('submitting')
        try:
            doc = build_document(outputs['verify'], snap, self.scanner, brief)
        except (facts.FactRejected, attribution.AttributionRejected):
            findings = self._findings(outputs['verify'], snap, brief)
            diagnostics['final'] = [(f[0], f[2]) for f in findings]
            raise PipelineFailed('LOCAL_FACT_CHECK_FAILED', 'verify', False, {'calls': calls, 'diagnostics': diagnostics, 'findings': findings})
        duration = int((self.monotonic() - t0) * 1000)
        tokens = ({'input': sum(c['tokens']['input'] for c in calls), 'output': sum(c['tokens']['output'] for c in calls), 'unavailable_reason': None}
                  if all(c['tokens']['unavailable_reason'] is None for c in calls)
                  else {'input': None, 'output': None, 'unavailable_reason': 'not_reported'})
        provenance = {'worker_version': self.worker_version, 'ollama_version': self.ollama_version, 'model': final_model,
                      'model_digest': pins[final_model], 'parameters': params, 'prompt_template_revision': prompts.REVISION,
                      'started_at': started_at, 'completed_at': utc_now(self.clock), 'duration_ms': duration,
                      'fallback_reason': fallback_reason, 'calls': calls, 'tokens': tokens}
        return doc, provenance, diagnostics

    def _findings(self, value, snapshot, brief=None):
        """Local findings (field, offset, code, excerpt, cause): c2-facts/5 problems with their concrete cause, then
        attribution problems (only when the facts are clean, since bindings are needed for versions)."""
        brief = brief or {'allowed_format': 'news_brief', 'required_sections': prompts.BRIEF_SECTIONS}
        ledger = snapshot['fact_ledger']
        doc = draft_doc(value, brief, ledger)
        out = []
        for field, text in facts.article_fields(doc):
            for off, code, excerpt in self.scanner.diagnose(text, ledger):
                cause = None
                if code == 'UNKNOWN_NAME':
                    cause = prompts.name_cause(text, off, excerpt, ledger, self.caps)
                elif code == 'FACT_NOT_IN_EVIDENCE':
                    cause = 'the evidence fragments do not contain this value'
                out.append((field, off, code, excerpt, cause))
        if not out:
            try:
                bindings = []
                for field, text in facts.article_fields(doc):
                    bindings += self.scanner.bindings_for(text, ledger, field)
                attribution.required(dict(doc, fact_bindings=bindings, format=brief['allowed_format']), snapshot)
            except facts.FactRejected:
                pass
            except attribution.AttributionRejected as e:
                out.append(prompts.attribution_finding(e))
        return out
